// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Session lifecycle: opening files, tracking active Rizin sessions, and
//! serialising per-session command access.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};

use crate::backend::{Backend, check, parse_json};
use crate::config::{ServerConfig, Transport};
use crate::error::RizinError;
use crate::pipe::RizinPipe;
#[cfg(feature = "api")]
use crate::rzcore::RizinCore;
use crate::status::CmdOutput;

/// The `open_file` path that opens a session without a file.
pub const EMPTY_SESSION: &str = "-";

/// Largest sample [`SessionManager::open_bytes`] accepts.
pub const MAX_DATA_BYTES: usize = 64 << 20;

tokio::task_local! {
    /// Optional session ID bound for the current MCP tool or resource call.
    static SCOPED_SESSION: Option<String>;
}

/// How much automatic analysis to run when opening a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AnalysisLevel {
    /// Do not analyse; just load the file (fastest).
    None,
    /// `aa` — analyse symbol/flagged functions (the default).
    #[default]
    Basic,
    /// `aaa` — functions, cross-references, strings, and more.
    Full,
    /// `aaaa` — experimental, deeper (and slower) analysis.
    Experimental,
}

impl AnalysisLevel {
    /// The Rizin command implementing this level, if any.
    pub fn command(self) -> Option<&'static str> {
        match self {
            AnalysisLevel::None => None,
            AnalysisLevel::Basic => Some("aa"),
            AnalysisLevel::Full => Some("aaa"),
            AnalysisLevel::Experimental => Some("aaaa"),
        }
    }
}

/// Options controlling how [`SessionManager::open_with_options`] opens a
/// session.
#[derive(Clone, Debug)]
pub struct OpenOptions {
    /// Initial analysis depth to run after opening.
    pub analysis: AnalysisLevel,
    /// Open in write mode (requires `allow_write`).
    pub write: bool,
    /// Open as an additional concurrent session instead of replacing the active
    /// session (requires `--transport pipe` when another session is open).
    pub new_session: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            analysis: AnalysisLevel::Basic,
            write: false,
            new_session: false,
        }
    }
}

/// A single open Rizin session.
struct Session {
    backend: Backend,
    file: String,
    write: bool,
    analysis: AnalysisLevel,
    /// The file holding bytes opened with [`SessionManager::open_bytes`];
    /// declared after `backend` so Rizin closes it before it is deleted.
    _data: Option<TempFile>,
}

/// A file created for the session and deleted with it.
struct TempFile(PathBuf);

impl TempFile {
    /// Write `bytes` to a new private file named after `name`.
    fn create(name: &str, bytes: &[u8]) -> Result<Self, RizinError> {
        use std::io::Write;
        static NEXT: AtomicU64 = AtomicU64::new(0);

        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("rizin-mcp-{}-{n}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| RizinError::Io(format!("cannot create {}: {e}", dir.display())))?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| RizinError::Io(e.to_string()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir(&dir)
                .map_err(|e| RizinError::Io(format!("cannot create {}: {e}", dir.display())))?;
        }
        // Keep a recognizable but harmless file name.
        let safe: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(64)
            .collect();
        let safe = safe.trim_start_matches('.');
        let safe = if safe.is_empty() { "sample.bin" } else { safe };
        let path = dir.join(format!("{n}-{safe}"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&path) {
            Ok(f) => f,
            Err(e) => {
                let _ = std::fs::remove_dir(&dir);
                return Err(RizinError::Io(format!(
                    "cannot create {}: {e}",
                    path.display()
                )));
            }
        };
        let file_guard = TempFile(path);
        file.write_all(bytes)
            .map_err(|e| RizinError::Io(e.to_string()))?;
        Ok(file_guard)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        if let Some(parent) = self.0.parent() {
            let _ = std::fs::remove_dir(parent);
        }
    }
}

/// Inspectable metadata mirrored outside the per-session command mutex so
/// `list_sessions` never blocks on in-flight Rizin commands.
struct SessionMeta {
    file: String,
    write: bool,
    analysis: AnalysisLevel,
    alive: bool,
}

/// One managed session entry in the pool, with its own command mutex.
struct ManagedSession {
    id: String,
    meta: std::sync::RwLock<SessionMeta>,
    inner: Mutex<Slot>,
}

impl ManagedSession {
    fn read_meta(&self) -> std::sync::RwLockReadGuard<'_, SessionMeta> {
        self.meta.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_meta(&self) -> std::sync::RwLockWriteGuard<'_, SessionMeta> {
        self.meta.write().unwrap_or_else(|e| e.into_inner())
    }

    fn mark_meta_dead(&self) {
        self.write_meta().alive = false;
    }
}

/// The live backend and journal of one session.
#[derive(Default)]
struct Slot {
    session: Option<Session>,
    ended: Option<String>,
    /// The file the journal belongs to.
    journal_file: Option<String>,
    /// The state-changing commands run through the tools since the file was
    /// opened.
    journal: Vec<String>,
}

impl Slot {
    /// Drop a session that is no longer usable, remembering why.
    fn end(&mut self, reason: String) {
        self.session = None;
        self.ended = Some(reason);
    }
}

/// Pool metadata (never held across Rizin command I/O or process spawn).
#[derive(Default)]
struct PoolState {
    sessions: HashMap<String, Arc<ManagedSession>>,
    order: Vec<String>,
    active: Option<String>,
    /// Why the most recently ended active session died, until another opens.
    last_ended: Option<String>,
    /// Journal preserved past closing the active session so `export_annotations`
    /// keeps working after `close_file`.
    last_journal_file: Option<String>,
    last_journal: Vec<String>,
}

impl PoolState {
    fn insert(&mut self, managed: Arc<ManagedSession>, make_active: bool) {
        let id = managed.id.clone();
        self.sessions.insert(id.clone(), managed);
        if !self.order.contains(&id) {
            self.order.push(id.clone());
        }
        if make_active || self.active.is_none() {
            self.active = Some(id);
            self.last_ended = None;
        }
    }

    fn remove(&mut self, id: &str) -> Option<Arc<ManagedSession>> {
        self.order.retain(|s| s != id);
        let removed = self.sessions.remove(id);
        if self.active.as_deref() == Some(id) {
            self.active = self.order.last().cloned();
        }
        removed
    }
}

/// Owns active Rizin sessions and brokers access to them.
///
/// Commands targeting the same session are serialised by holding that session's
/// lock; commands targeting different sessions (under `Transport::Pipe`) run
/// concurrently. Opening and closing sessions are serialised by `open_lock` so
/// concurrent `open_file`/`open_data` calls cannot race and the in-process API
/// backend never creates two overlapping cores.
pub struct SessionManager {
    config: ServerConfig,
    open_lock: Mutex<()>,
    pool: RwLock<PoolState>,
    next_id: AtomicU64,
}

/// Information returned after successfully opening a file.
#[derive(Debug, Clone, Serialize)]
pub struct OpenInfo {
    /// Stable identifier for this session (pass as `session_id` to target it).
    pub session_id: String,
    /// The opened path or URI.
    pub file: String,
    /// Whether write mode is enabled.
    pub write: bool,
    /// The analysis level that was applied.
    pub analysis: AnalysisLevel,
    /// The parsed output of `ij` (binary info), or `null` if unavailable.
    pub info: Value,
    /// Why the requested analysis failed, if Rizin reported a failure. The
    /// file is open either way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analysis_error: Option<String>,
}

/// A snapshot of a session's state.
#[derive(Debug, Clone, Serialize)]
pub struct SessionState {
    /// Whether a file is currently open.
    pub open: bool,
    /// Session identifier, if a session is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// The open path/URI, if any.
    pub file: Option<String>,
    /// Whether write mode is enabled.
    pub write: bool,
    /// The applied analysis level, if a file is open.
    pub analysis: Option<AnalysisLevel>,
    /// Why the previous session ended on its own (e.g. a command timed out
    /// and the session was killed), until another file is opened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
}

/// Summary of one session returned by [`SessionManager::list_sessions`].
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    /// Stable session identifier.
    pub session_id: String,
    /// Opened file path or URI.
    pub file: String,
    /// Whether write mode is enabled.
    pub write: bool,
    /// Applied analysis level.
    pub analysis: AnalysisLevel,
    /// Whether this is the default active session when `session_id` is omitted.
    pub active: bool,
    /// Whether the underlying Rizin backend is alive.
    pub alive: bool,
}

/// Result of [`SessionManager::close_session`].
#[derive(Debug, Clone, Serialize)]
pub struct CloseInfo {
    /// Whether an open Rizin session was torn down.
    pub closed: bool,
    /// The targeted session ID, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

impl SessionManager {
    /// Create a manager with no open session.
    pub fn new(config: ServerConfig) -> Self {
        Self {
            config,
            open_lock: Mutex::new(()),
            pool: RwLock::new(PoolState::default()),
            next_id: AtomicU64::new(1),
        }
    }

    /// Access the configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Run `fut` with `session_id` scoped as the default target for all
    /// session-scoped operations inside `fut`.
    pub async fn scope_session<F, T>(&self, session_id: Option<String>, fut: F) -> T
    where
        F: Future<Output = T>,
    {
        SCOPED_SESSION.scope(session_id, fut).await
    }

    fn current_scoped_session() -> Option<String> {
        SCOPED_SESSION.try_with(Clone::clone).ok().flatten()
    }

    fn alloc_session_id(&self) -> String {
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        format!("s{n}")
    }

    /// Effective session limit for the configured transport (`1` for `api`,
    /// `--max-sessions` for `pipe`).
    pub fn effective_max_sessions(&self) -> usize {
        match self.config.transport {
            Transport::Api => 1,
            Transport::Pipe => self.config.max_sessions.max(1),
        }
    }

    /// Open `path` (a filesystem path or Rizin URI, or `-` for an empty
    /// session), optionally enabling write mode, and run the requested analysis
    /// level. Replaces any current active session.
    ///
    /// # Errors
    /// Returns an error if write mode is requested but disabled, a plain path
    /// does not exist, the backend cannot be created, or analysis fails.
    pub async fn open(
        &self,
        path: &str,
        analysis: AnalysisLevel,
        write: bool,
    ) -> Result<OpenInfo, RizinError> {
        self.open_with_options(
            path,
            OpenOptions {
                analysis,
                write,
                new_session: false,
            },
        )
        .await
    }

    /// Open a session with multi-session options.
    ///
    /// # Errors
    /// Returns [`RizinError::NotPermitted`] if capability, `--allowed-root`, or
    /// session-limit policies disallow the request, or any backend/open error.
    pub async fn open_with_options(
        &self,
        path: &str,
        opts: OpenOptions,
    ) -> Result<OpenInfo, RizinError> {
        self.open_internal(path, opts, None).await
    }

    /// Open `bytes` (e.g. a sample sent by the client) as a file named after
    /// `name`, which lives as long as the session.
    ///
    /// # Errors
    /// [`RizinError::InvalidArgument`] for empty or oversized data, plus the
    /// errors of [`Self::open`].
    pub async fn open_bytes(
        &self,
        bytes: &[u8],
        name: &str,
        analysis: AnalysisLevel,
        write: bool,
    ) -> Result<OpenInfo, RizinError> {
        self.open_bytes_with_options(
            bytes,
            name,
            OpenOptions {
                analysis,
                write,
                new_session: false,
            },
        )
        .await
    }

    /// Open in-memory sample bytes with multi-session options.
    ///
    /// # Errors
    /// [`RizinError::InvalidArgument`] for empty or oversized data, plus the
    /// errors of [`Self::open_with_options`].
    pub async fn open_bytes_with_options(
        &self,
        bytes: &[u8],
        name: &str,
        opts: OpenOptions,
    ) -> Result<OpenInfo, RizinError> {
        if bytes.is_empty() || bytes.len() > MAX_DATA_BYTES {
            return Err(RizinError::InvalidArgument {
                arg: format!("{} bytes", bytes.len()),
                reason: format!("data must hold 1 to {MAX_DATA_BYTES} bytes"),
            });
        }
        if opts.write && !self.config.allow_write {
            return Err(RizinError::NotPermitted(
                "write mode is disabled; start the server with --allow-write".into(),
            ));
        }
        let data = TempFile::create(name, bytes)?;
        let path = data.0.to_string_lossy().into_owned();
        self.open_internal(&path, opts, Some(data)).await
    }

    /// Validate URI scheme capabilities (`--allow-debug`, `--no-raw`) and
    /// filesystem containment (`--allowed-root`) before opening `path`.
    fn validate_open_target(&self, path: &str, is_temp_data: bool) -> Result<(), RizinError> {
        if path == EMPTY_SESSION || is_temp_data {
            return Ok(());
        }
        if let Some(scheme) = uri_scheme(path) {
            let lower = scheme.to_ascii_lowercase();
            let rest = &path[scheme.len() + 3..];
            match lower.as_str() {
                // Process execution, debugger attach, and host process/FD/SHM
                // inspection URIs require explicit --allow-debug.
                "dbg" | "debug" | "pidof" | "waitfor" | "ptrace" | "attach" | "procpid"
                | "self" | "fd" | "shm" | "gdb" | "qnx" | "bochs" | "winedbg" | "windbg"
                | "winkd" | "frida" | "mach" | "gprobe" | "rap" | "raps" => {
                    if !self.config.allow_debug {
                        return Err(RizinError::NotPermitted(format!(
                            "URI scheme '{scheme}://' requires --allow-debug"
                        )));
                    }
                    return Ok(());
                }
                // Pure in-memory / synthetic URIs do not touch the filesystem
                // or network.
                "malloc" | "hex" | "null" | "zero" | "sparse" | "vfile" => {
                    return Ok(());
                }
                // Local file-wrapper URIs must honor --allowed-root when set.
                "file" | "nocache" | "gzip" | "dmp" | "ihex" | "srec" | "titxt" => {
                    crate::util::validate_contained_path(rest, &self.config.allowed_roots)?;
                    return Ok(());
                }
                // Archive URIs (`zip://<archive>//<member>`) must honor
                // --allowed-root on the underlying archive path.
                "ar" | "lib" | "zip" | "apk" | "ipa" | "jar" | "zipall" | "apkall" | "ipaall"
                | "jarall" => {
                    let archive = archive_uri_path(rest);
                    crate::util::validate_contained_path(archive, &self.config.allowed_roots)?;
                    return Ok(());
                }
                // Network and arbitrary/unknown URI schemes are disallowed
                // under --no-raw or when --allowed-root confines file access.
                _ => {
                    if !self.config.allow_raw {
                        return Err(RizinError::NotPermitted(format!(
                            "URI scheme '{scheme}://' is disabled under --no-raw"
                        )));
                    }
                    if !self.config.allowed_roots.is_empty() {
                        return Err(RizinError::NotPermitted(format!(
                            "URI scheme '{scheme}://' is not permitted when --allowed-root is set"
                        )));
                    }
                    return Ok(());
                }
            }
        }

        // Plain filesystem path: enforce --allowed-root before probing existence.
        crate::util::validate_contained_path(path, &self.config.allowed_roots)?;
        if !Path::new(path).exists() {
            return Err(RizinError::FileNotFound(path.to_string()));
        }
        // The `rizin` CLI refuses directories, but the library opens one as
        // an endless file.
        if Path::new(path).is_dir() {
            return Err(RizinError::InvalidArgument {
                arg: path.to_string(),
                reason: "is a directory, not a file".into(),
            });
        }
        Ok(())
    }

    /// Fetch `ij` binary info while propagating transport death/timeout errors.
    async fn fetch_open_info(backend: &Backend) -> Result<Value, RizinError> {
        match backend.cmdj("ij").await {
            Ok(v) => Ok(v),
            Err(
                RizinError::EmptyJson { .. }
                | RizinError::Json { .. }
                | RizinError::CommandFailed { .. },
            ) if backend.is_alive() => Ok(Value::Null),
            Err(e) => Err(e),
        }
    }

    /// Prune any idle dead sessions from `pool` (recording `last_ended` if the
    /// active session died). Uses `try_lock` so busy sessions running long
    /// commands never block concurrent opens or closes. Caller must hold
    /// `open_lock`.
    async fn prune_dead_sessions(&self) {
        let entries: Vec<Arc<ManagedSession>> = {
            let pool = self.pool.read().await;
            pool.sessions.values().cloned().collect()
        };
        for entry in entries {
            let dead_info = {
                let Ok(mut slot) = entry.inner.try_lock() else {
                    continue;
                };
                if slot.session.as_ref().is_some_and(|s| !s.backend.is_alive()) {
                    slot.end(RizinError::SessionClosed.to_string());
                    entry.mark_meta_dead();
                }
                if slot.session.is_none() {
                    Some((
                        slot.ended.clone(),
                        slot.journal_file.clone(),
                        slot.journal.clone(),
                    ))
                } else {
                    None
                }
            };
            if let Some((ended, jfile, journal)) = dead_info {
                let mut pool = self.pool.write().await;
                let was_active = pool.active.as_deref() == Some(entry.id.as_str());
                pool.remove(&entry.id);
                if was_active {
                    if let Some(reason) = ended {
                        pool.last_ended = Some(reason);
                    }
                    pool.last_journal_file = jfile;
                    pool.last_journal = journal;
                }
            }
        }
    }

    async fn open_internal(
        &self,
        path: &str,
        opts: OpenOptions,
        data: Option<TempFile>,
    ) -> Result<OpenInfo, RizinError> {
        if opts.write && !self.config.allow_write {
            return Err(RizinError::NotPermitted(
                "write mode is disabled; start the server with --allow-write".into(),
            ));
        }
        self.validate_open_target(path, data.is_some())?;

        // Serialize open/close mutations so concurrent opens cannot race and
        // `Transport::Api` never allocates two overlapping cores.
        let _open_guard = self.open_lock.lock().await;
        self.prune_dead_sessions().await;

        let replacing_active = !opts.new_session;
        let (current_active, live_count) = {
            let pool = self.pool.read().await;
            let active_entry = pool
                .active
                .as_deref()
                .and_then(|id| pool.sessions.get(id))
                .cloned();
            (active_entry, pool.sessions.len())
        };
        let will_replace = replacing_active && current_active.is_some();
        let resulting_count = if will_replace {
            live_count
        } else {
            live_count + 1
        };

        if resulting_count > self.effective_max_sessions() {
            return Err(RizinError::NotPermitted(
                match self.config.transport {
                    Transport::Api => {
                        "multiple concurrent sessions require --transport pipe (the in-process api backend supports one live core at a time)".into()
                    }
                    Transport::Pipe => format!(
                        "maximum concurrent sessions ({}) reached; close an existing session or raise --max-sessions",
                        self.effective_max_sessions()
                    ),
                },
            ));
        }

        // Tear down the replaced active session BEFORE spawning the new backend
        // (mandatory for Transport::Api so the previous core is freed first).
        if will_replace && let Some(old) = current_active {
            let removed = {
                let mut pool = self.pool.write().await;
                pool.last_ended = None;
                pool.remove(&old.id)
            };
            if let Some(old) = removed {
                let mut slot = old.inner.lock().await;
                slot.ended = None;
                slot.session = None;
                old.mark_meta_dead();
            }
        }

        let backend = self.spawn_backend(path, opts.write).await?;
        if let Some(dir) = &self.config.sigdb_path {
            let cmd = format!("e flirt.sigdb.path={}", crate::util::quote_arg(dir)?);
            check(&cmd, backend.exec(&cmd).await?)?;
        }

        let mut analysis_error = None;
        if let Some(cmd) = opts.analysis.command() {
            // A hard failure (backend died/timeout) fails the open; a failure
            // reported by Rizin leaves a usable, partly analyzed file.
            let out = backend.exec(cmd).await?;
            if let Err(e) = check(cmd, out) {
                analysis_error = Some(e.to_string());
            }
        }
        let info = Self::fetch_open_info(&backend).await?;

        let session_id = self.alloc_session_id();
        let session = Session {
            backend,
            file: path.to_string(),
            write: opts.write,
            analysis: opts.analysis,
            _data: data,
        };
        let managed = Arc::new(ManagedSession {
            id: session_id.clone(),
            meta: std::sync::RwLock::new(SessionMeta {
                file: path.to_string(),
                write: opts.write,
                analysis: opts.analysis,
                alive: true,
            }),
            inner: Mutex::new(Slot {
                session: Some(session),
                ended: None,
                journal_file: Some(path.to_string()),
                journal: Vec::new(),
            }),
        });

        {
            let mut pool = self.pool.write().await;
            let make_active = !opts.new_session || pool.active.is_none();
            pool.insert(managed, make_active);
            pool.last_ended = None;
            if !opts.new_session {
                pool.last_journal_file = Some(path.to_string());
                pool.last_journal.clear();
            }
        }

        Ok(OpenInfo {
            session_id,
            file: path.to_string(),
            write: opts.write,
            analysis: opts.analysis,
            info,
            analysis_error,
        })
    }

    /// Construct the configured backend for `path`.
    async fn spawn_backend(&self, path: &str, write: bool) -> Result<Backend, RizinError> {
        let target = (path != EMPTY_SESSION).then_some(path);
        match self.config.transport {
            #[cfg(feature = "api")]
            Transport::Api => Ok(Backend::Api(
                RizinCore::open(
                    target,
                    write,
                    self.config.startup_timeout,
                    self.config.command_timeout,
                )
                .await?,
            )),
            #[cfg(not(feature = "api"))]
            Transport::Api => Err(RizinError::NotPermitted(
                "this build has no in-process API backend (compiled with \
                 --no-default-features); use --transport pipe"
                    .into(),
            )),
            Transport::Pipe => {
                let mut extra: Vec<String> = Vec::new();
                if write {
                    extra.push("-w".to_string());
                }
                Ok(Backend::Pipe(
                    RizinPipe::spawn(
                        &self.config.rizin_binary,
                        target,
                        &extra,
                        self.config.startup_timeout,
                        self.config.command_timeout,
                    )
                    .await?,
                ))
            }
        }
    }

    async fn resolve_entry(
        &self,
        session_id: Option<&str>,
    ) -> Result<Option<Arc<ManagedSession>>, RizinError> {
        let explicit = session_id.map(str::trim).filter(|s| !s.is_empty());
        let scoped = if explicit.is_some() {
            None
        } else {
            Self::current_scoped_session()
        };
        let requested = explicit.or(scoped.as_deref());
        let pool = self.pool.read().await;
        match requested {
            Some(id) => match pool.sessions.get(id) {
                Some(entry) => Ok(Some(entry.clone())),
                None => Err(RizinError::InvalidArgument {
                    arg: id.to_string(),
                    reason: "unknown session_id; call list_sessions to see open sessions".into(),
                }),
            },
            None => Ok(pool
                .active
                .as_deref()
                .and_then(|id| pool.sessions.get(id))
                .cloned()),
        }
    }

    /// Close the active session, if any. Returns whether one was open.
    pub async fn close(&self) -> bool {
        self.close_session(None).await.is_ok_and(|c| c.closed)
    }

    /// Close `session_id` (or the active/scoped session) and tear down its
    /// backend.
    ///
    /// # Errors
    /// Returns [`RizinError::InvalidArgument`] for an unknown `session_id`.
    pub async fn close_session(&self, session_id: Option<&str>) -> Result<CloseInfo, RizinError> {
        let _open_guard = self.open_lock.lock().await;
        let Some(managed) = self.resolve_entry(session_id).await? else {
            self.pool.write().await.last_ended = None;
            return Ok(CloseInfo {
                closed: false,
                session_id: None,
            });
        };

        let mut slot = managed.inner.lock().await;
        if slot.session.is_none() {
            managed.mark_meta_dead();
            drop(slot);
            self.pool.write().await.remove(&managed.id);
            return Ok(CloseInfo {
                closed: false,
                session_id: Some(managed.id.clone()),
            });
        }

        let jfile = slot.journal_file.clone();
        let journal = slot.journal.clone();
        slot.ended = None;
        slot.session = None;
        managed.mark_meta_dead();
        drop(slot);

        {
            let mut pool = self.pool.write().await;
            let was_active = pool.active.as_deref() == Some(managed.id.as_str());
            pool.remove(&managed.id);
            if was_active {
                pool.last_ended = None;
                pool.last_journal_file = jfile;
                pool.last_journal = journal;
            }
        }

        Ok(CloseInfo {
            closed: true,
            session_id: Some(managed.id.clone()),
        })
    }

    /// List all open sessions with their active/alive flags.
    ///
    /// Reads mirrored session metadata so in-flight Rizin commands on one
    /// session do not stall `list_sessions`.
    pub async fn list_sessions(&self) -> Vec<SessionSummary> {
        let (entries, active) = {
            let pool = self.pool.read().await;
            let list: Vec<Arc<ManagedSession>> = pool
                .order
                .iter()
                .filter_map(|id| pool.sessions.get(id).cloned())
                .collect();
            (list, pool.active.clone())
        };
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let (file, write, analysis, mut alive) = {
                let meta = entry.read_meta();
                if !meta.alive {
                    continue;
                }
                (meta.file.clone(), meta.write, meta.analysis, meta.alive)
            };
            // Opportunistically refresh `alive` when the session is idle without
            // blocking on an in-flight command.
            if let Ok(slot) = entry.inner.try_lock() {
                match slot.session.as_ref() {
                    Some(sess) => alive = sess.backend.is_alive(),
                    None => continue,
                }
            }
            out.push(SessionSummary {
                session_id: entry.id.clone(),
                file,
                write,
                analysis,
                active: active.as_deref() == Some(entry.id.as_str()),
                alive,
            });
        }
        out
    }

    /// Return the currently active session ID, if any.
    pub async fn active_session_id(&self) -> Option<String> {
        self.pool.read().await.active.clone()
    }

    /// Record a command that changed the analysis or the bytes, for
    /// [`Self::journal`].
    pub async fn record(&self, cmd: String) {
        if let Ok(Some(managed)) = self.resolve_entry(None).await {
            managed.inner.lock().await.journal.push(cmd);
        }
    }

    /// The file of the target (or last closed active) session and the
    /// state-changing commands recorded for it, in order.
    ///
    /// # Errors
    /// Returns [`RizinError::InvalidArgument`] if an explicit scoped
    /// `session_id` is unknown.
    pub async fn journal(&self) -> Result<(Option<String>, Vec<String>), RizinError> {
        if let Some(managed) = self.resolve_entry(None).await? {
            let slot = managed.inner.lock().await;
            return Ok((slot.journal_file.clone(), slot.journal.clone()));
        }
        let pool = self.pool.read().await;
        Ok((pool.last_journal_file.clone(), pool.last_journal.clone()))
    }

    /// A snapshot of the active (or scoped) session state.
    pub async fn state(&self) -> SessionState {
        match self.state_for(None).await {
            Ok(st) => st,
            Err(_) => SessionState {
                open: false,
                session_id: None,
                file: None,
                write: false,
                analysis: None,
                ended: None,
            },
        }
    }

    /// A snapshot of the state of `session_id` (or the scoped/active session).
    ///
    /// # Errors
    /// Returns [`RizinError::InvalidArgument`] if an explicit `session_id` is
    /// unknown.
    pub async fn state_for(&self, session_id: Option<&str>) -> Result<SessionState, RizinError> {
        let Some(managed) = self.resolve_entry(session_id).await? else {
            let ended = self.pool.read().await.last_ended.clone();
            return Ok(SessionState {
                open: false,
                session_id: None,
                file: None,
                write: false,
                analysis: None,
                ended,
            });
        };
        let mut slot = managed.inner.lock().await;
        if slot.session.as_ref().is_some_and(|s| !s.backend.is_alive()) {
            let reason = RizinError::SessionClosed.to_string();
            slot.end(reason.clone());
            managed.mark_meta_dead();
            let jfile = slot.journal_file.clone();
            let journal = slot.journal.clone();
            drop(slot);
            self.mark_dead_in_pool(&managed.id, reason.clone(), jfile, journal)
                .await;
            return Ok(SessionState {
                open: false,
                session_id: None,
                file: None,
                write: false,
                analysis: None,
                ended: Some(reason),
            });
        }
        match slot.session.as_ref() {
            Some(s) => Ok(SessionState {
                open: true,
                session_id: Some(managed.id.clone()),
                file: Some(s.file.clone()),
                write: s.write,
                analysis: Some(s.analysis),
                ended: None,
            }),
            None => Ok(SessionState {
                open: false,
                session_id: None,
                file: None,
                write: false,
                analysis: None,
                ended: slot.ended.clone(),
            }),
        }
    }

    async fn mark_dead_in_pool(
        &self,
        id: &str,
        reason: String,
        jfile: Option<String>,
        journal: Vec<String>,
    ) {
        let mut pool = self.pool.write().await;
        let was_active = pool.active.as_deref() == Some(id);
        pool.remove(id);
        if was_active {
            pool.last_ended = Some(reason);
            pool.last_journal_file = jfile;
            pool.last_journal = journal;
        }
    }

    /// Run a command against `session_id` (or the scoped/active session) and
    /// return its output, status, and diagnostics.
    ///
    /// # Errors
    /// [`RizinError::NoFileOpen`] if nothing is open,
    /// [`RizinError::InvalidArgument`] for an unknown `session_id`,
    /// [`RizinError::SessionClosed`] if the backend has died, plus any
    /// transport error.
    pub async fn exec_in(
        &self,
        session_id: Option<&str>,
        cmd: &str,
    ) -> Result<CmdOutput, RizinError> {
        let Some(managed) = self.resolve_entry(session_id).await? else {
            return Err(RizinError::NoFileOpen);
        };
        let mut slot = managed.inner.lock().await;
        let Some(session) = slot.session.as_ref() else {
            return Err(RizinError::NoFileOpen);
        };
        if !session.backend.is_alive() {
            let reason = RizinError::SessionClosed.to_string();
            slot.end(reason.clone());
            managed.mark_meta_dead();
            let jfile = slot.journal_file.clone();
            let journal = slot.journal.clone();
            drop(slot);
            self.mark_dead_in_pool(&managed.id, reason, jfile, journal)
                .await;
            return Err(RizinError::SessionClosed);
        }
        let result = session.backend.exec(cmd).await;
        if !session.backend.is_alive() {
            let reason = match &result {
                Err(e) => e.to_string(),
                Ok(_) => RizinError::SessionClosed.to_string(),
            };
            slot.end(reason.clone());
            managed.mark_meta_dead();
            let jfile = slot.journal_file.clone();
            let journal = slot.journal.clone();
            drop(slot);
            self.mark_dead_in_pool(&managed.id, reason, jfile, journal)
                .await;
        }
        result
    }

    /// Run a command against the active (or scoped) session and return its
    /// output, status, and diagnostics; a failure reported by Rizin is not an
    /// error.
    ///
    /// # Errors
    /// As [`Self::exec_in`].
    pub async fn exec(&self, cmd: &str) -> Result<CmdOutput, RizinError> {
        self.exec_in(None, cmd).await
    }

    /// Run a command against `session_id` (or active/scoped) and return its
    /// text output.
    ///
    /// # Errors
    /// As [`Self::exec_in`], plus [`RizinError::CommandFailed`] if Rizin
    /// reports a failure.
    pub async fn cmd_in(&self, session_id: Option<&str>, cmd: &str) -> Result<String, RizinError> {
        Ok(check(cmd, self.exec_in(session_id, cmd).await?)?.output)
    }

    /// Run a command against the active (or scoped) session and return its text
    /// output.
    ///
    /// # Errors
    /// As [`Self::cmd_in`].
    pub async fn cmd(&self, cmd: &str) -> Result<String, RizinError> {
        self.cmd_in(None, cmd).await
    }

    /// Run a JSON command against `session_id` (or active/scoped) and parse its
    /// output.
    ///
    /// # Errors
    /// As [`Self::cmd_in`], plus [`RizinError::EmptyJson`] or
    /// [`RizinError::Json`].
    pub async fn cmdj_in(&self, session_id: Option<&str>, cmd: &str) -> Result<Value, RizinError> {
        let out = check(cmd, self.exec_in(session_id, cmd).await?)?;
        parse_json(cmd, &out)
    }

    /// Run a JSON command against the active (or scoped) session and parse its
    /// output.
    ///
    /// # Errors
    /// As [`Self::cmdj_in`].
    pub async fn cmdj(&self, cmd: &str) -> Result<Value, RizinError> {
        self.cmdj_in(None, cmd).await
    }
}

/// Extract the scheme prefix from a Rizin URI of the form `scheme://...`.
fn uri_scheme(path: &str) -> Option<&str> {
    match path.find("://") {
        Some(idx)
            if idx > 0
                && path[..idx]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) =>
        {
            Some(&path[..idx])
        }
        _ => None,
    }
}

/// Extract the filesystem archive path from the body of an archive URI
/// (`<archive>//<member>` or `<archive>`), preserving leading slashes.
fn archive_uri_path(rest: &str) -> &str {
    let non_slash = rest.find(|c| c != '/').unwrap_or(rest.len());
    match rest[non_slash..].find("//") {
        Some(rel) => &rest[..non_slash + rel],
        None => rest,
    }
}

/// Heuristically detect a Rizin URI of the form `scheme://...`.
#[cfg(test)]
fn is_rizin_uri(path: &str) -> bool {
    uri_scheme(path).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analysis_level_commands() {
        assert_eq!(AnalysisLevel::None.command(), None);
        assert_eq!(AnalysisLevel::Basic.command(), Some("aa"));
        assert_eq!(AnalysisLevel::Full.command(), Some("aaa"));
        assert_eq!(AnalysisLevel::Experimental.command(), Some("aaaa"));
        assert_eq!(AnalysisLevel::default(), AnalysisLevel::Basic);
    }

    #[test]
    fn analysis_level_serde() {
        assert_eq!(
            serde_json::from_str::<AnalysisLevel>("\"full\"").unwrap(),
            AnalysisLevel::Full
        );
        assert_eq!(
            serde_json::to_string(&AnalysisLevel::Experimental).unwrap(),
            "\"experimental\""
        );
    }

    #[test]
    fn uri_detection() {
        assert!(is_rizin_uri("malloc://512"));
        assert!(is_rizin_uri("hex://90909090"));
        assert!(is_rizin_uri("rzhttp://host"));
        assert!(!is_rizin_uri("/bin/ls"));
        assert!(!is_rizin_uri("./relative/path"));
        assert!(!is_rizin_uri("C:/win/path"));
        assert!(!is_rizin_uri("://nope"));
    }

    #[tokio::test]
    async fn commands_without_open_file_error() {
        let mgr = SessionManager::new(ServerConfig::default());
        assert!(matches!(mgr.cmd("px").await, Err(RizinError::NoFileOpen)));
        assert!(matches!(mgr.cmdj("ij").await, Err(RizinError::NoFileOpen)));
        assert!(!mgr.close().await);
        let st = mgr.state().await;
        assert!(!st.open);
        assert!(st.file.is_none());
        assert!(st.ended.is_none());
    }

    #[tokio::test]
    async fn write_open_rejected_when_disabled() {
        let mgr = SessionManager::new(ServerConfig {
            allow_write: false,
            ..Default::default()
        });
        let err = mgr.open("/bin/ls", AnalysisLevel::None, true).await;
        assert!(matches!(err, Err(RizinError::NotPermitted(_))));
    }

    #[test]
    fn temp_files_are_private_and_removed() {
        let t = TempFile::create("../../etc/passwd x", b"abc").expect("create");
        let path = t.0.clone();
        let dir = path.parent().unwrap().to_path_buf();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.ends_with("-etcpasswdx"), "{name}");
        assert_eq!(std::fs::read(&path).unwrap(), b"abc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(file_mode & 0o777, 0o600);
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(dir_mode & 0o777, 0o700);
        }
        drop(t);
        assert!(!path.exists());
        assert!(!dir.exists());
    }

    #[tokio::test]
    async fn open_missing_file_reports_not_found() {
        let mgr = SessionManager::new(ServerConfig::default());
        let err = mgr
            .open("/definitely/not/here/xyzzy.bin", AnalysisLevel::None, false)
            .await;
        assert!(matches!(err, Err(RizinError::FileNotFound(_))));
    }

    #[tokio::test]
    async fn unknown_session_id_errors_clearly() {
        let mgr = SessionManager::new(ServerConfig::default());
        let err = mgr.cmd_in(Some("s999"), "ij").await;
        assert!(matches!(err, Err(RizinError::InvalidArgument { .. })));
        let err = mgr.state_for(Some("s999")).await;
        assert!(matches!(err, Err(RizinError::InvalidArgument { .. })));
        let err = mgr.close_session(Some("s999")).await;
        assert!(matches!(err, Err(RizinError::InvalidArgument { .. })));
        let err = mgr
            .scope_session(Some("s999".into()), async { mgr.journal().await })
            .await;
        assert!(matches!(err, Err(RizinError::InvalidArgument { .. })));
        // Whitespace/empty session_id normalizes to active session (no file open).
        assert!(mgr.state_for(Some("   ")).await.is_ok());
        assert!(mgr.close_session(Some("")).await.is_ok());
    }

    #[tokio::test]
    async fn uri_policy_gates_debug_network_and_roots() {
        let locked = SessionManager::new(ServerConfig {
            allow_raw: false,
            allow_debug: false,
            ..Default::default()
        });
        for uri in [
            "dbg:///usr/bin/true",
            "DBG:///usr/bin/true",
            "self://",
            "ptrace://1",
            "procpid://1",
            "fd://0",
            "gdb://127.0.0.1:1234",
            "http://127.0.0.1:1/test",
            "tcp://127.0.0.1:1",
            "rzhttp://localhost/test",
        ] {
            let err = locked.open(uri, AnalysisLevel::None, false).await;
            assert!(
                matches!(err, Err(RizinError::NotPermitted(_))),
                "locked server must reject {uri}: {err:?}"
            );
        }

        // Default config (allow_raw=true, allow_debug=false) still blocks debug URIs.
        let default_mgr = SessionManager::new(ServerConfig::default());
        for uri in ["dbg:///usr/bin/true", "self://", "procpid://1"] {
            let err = default_mgr.open(uri, AnalysisLevel::None, false).await;
            assert!(
                matches!(err, Err(RizinError::NotPermitted(_))),
                "default server must reject {uri}: {err:?}"
            );
        }

        // Archive URI extraction preserves leading slashes and strips member suffix.
        assert_eq!(
            archive_uri_path("/tmp/allowed/a.zip//entry.bin"),
            "/tmp/allowed/a.zip"
        );
        assert_eq!(archive_uri_path("/tmp/allowed/a.zip"), "/tmp/allowed/a.zip");
        assert_eq!(
            archive_uri_path("//tmp/allowed/a.zip//entry.bin"),
            "//tmp/allowed/a.zip"
        );

        // --allowed-root confines plain paths, file://, and archive URIs, while
        // still allowing pure in-memory URIs (`malloc://`).
        let base =
            std::env::temp_dir().join(format!("rizin-mcp-session-root-{}", std::process::id()));
        let allowed = base.join("allowed");
        let outside = base.join("outside");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("benign.bin");
        std::fs::write(&outside_file, b"benign").unwrap();

        let confined = SessionManager::new(ServerConfig {
            allowed_roots: vec![allowed.clone()],
            ..Default::default()
        });
        for blocked in [
            outside_file.to_string_lossy().into_owned(),
            format!("file://{}", outside_file.display()),
            format!("zip://{}//member.bin", outside_file.display()),
            "http://127.0.0.1:1/test".to_string(),
        ] {
            let err = confined.open(&blocked, AnalysisLevel::None, false).await;
            assert!(
                matches!(err, Err(RizinError::NotPermitted(_))),
                "confined server must reject {blocked}: {err:?}"
            );
        }
        // Safe in-memory URI still passes validation under --allowed-root.
        assert!(confined.validate_open_target("malloc://64", false).is_ok());

        let _ = std::fs::remove_dir_all(&base);
    }
}

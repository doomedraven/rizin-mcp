// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Session lifecycle: opening files/projects, tracking active Rizin sessions,
//! managing refcounted leases, and serialising per-session command access.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::backend::{Backend, check, check_strict, parse_json};
use crate::config::{ServerConfig, Transport};
use crate::error::RizinError;
use crate::pipe::RizinPipe;
use crate::rpc::RizinRpc;
#[cfg(feature = "api")]
use crate::rzcore::RizinCore;
use crate::status::{CmdOutput, CmdStatus};

/// The `open_file` path that opens a session without a file.
pub const EMPTY_SESSION: &str = "-";

/// Largest sample [`SessionManager::open_bytes`] accepts.
pub const MAX_DATA_BYTES: usize = 64 << 20;

tokio::task_local! {
    /// Optional session ID bound for the current MCP tool or resource call.
    static SCOPED_SESSION: Option<String>;
    /// Optional cancellation token bound for the current MCP request.
    static SCOPED_CANCEL: Option<CancellationToken>;
    /// Optional per-call output-byte cap (`<= config.max_output_bytes`).
    static SCOPED_MAX_OUTPUT: Option<usize>;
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

    /// Monotonic depth rank (`None < Basic < Full < Experimental`).
    pub fn rank(self) -> u8 {
        match self {
            AnalysisLevel::None => 0,
            AnalysisLevel::Basic => 1,
            AnalysisLevel::Full => 2,
            AnalysisLevel::Experimental => 3,
        }
    }
}

/// Options controlling how [`SessionManager::open_with_options`] opens or
/// attaches to a session.
#[derive(Clone, Debug)]
pub struct OpenOptions {
    /// Initial analysis depth to run after opening. `None` defaults to
    /// [`AnalysisLevel::None`] when loading an existing `project` `.rzdb` or
    /// setting `arch`, and [`AnalysisLevel::Basic`] otherwise.
    pub analysis: Option<AnalysisLevel>,
    /// When `reuse` attaches to a live session whose current analysis level is
    /// shallower than `analysis`, upgrade analysis in place and invalidate
    /// cached views (defaults to `true`; MCP `open_file` sets this when the
    /// caller explicitly provides `analysis`).
    pub upgrade_on_reuse: bool,
    /// Open in write mode (requires `allow_write`).
    pub write: bool,
    /// Optional Rizin `.rzdb` project file to load (if existing) and bind for
    /// future saves.
    pub project: Option<String>,
    /// Optional append-only `.rz` mutation journal on disk (requires
    /// `allow_write`). Replayed if present on open and appended on mutations.
    pub journal_path: Option<String>,
    /// Discard any existing on-disk `project` (`.rzdb`) or `journal_path`
    /// (`.rz`) instead of loading/replaying it, and bypass session reuse.
    /// Requires `allow_write` and at least one of `project` or `journal_path`.
    pub overwrite: bool,
    /// Open as an additional concurrent session instead of replacing the active
    /// session (requires `--transport pipe` when another session is open).
    pub new_session: bool,
    /// Reuse an existing live session matching the same file/mode/project and
    /// acquire an additional refcounted lease on it.
    pub reuse: bool,
    /// Optional caller label associated with the acquired lease.
    pub client_id: Option<String>,
    /// Optional Rizin architecture override (`-a` / `e asm.arch=...`) for raw
    /// shellcode or headerless blobs.
    pub arch: Option<String>,
    /// Optional bitness override (`8`, `16`, `32`, or `64`).
    pub bits: Option<u32>,
    /// Optional virtual base/load address (`-m` when `arch` is set, `-B`
    /// otherwise).
    pub base_addr: Option<u64>,
    /// Build a compact binary triage summary (`counts`, `sections`,
    /// `suspicious_imports`, `top_functions`) in [`OpenInfo::summary`].
    pub include_summary: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            analysis: None,
            upgrade_on_reuse: true,
            write: false,
            project: None,
            journal_path: None,
            overwrite: false,
            new_session: false,
            reuse: false,
            client_id: None,
            arch: None,
            bits: None,
            base_addr: None,
            include_summary: false,
        }
    }
}
/// A single open Rizin session.
struct Session {
    backend: Backend,
    file: String,
    project: Option<String>,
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

/// Key used to match an existing live session when `reuse: true`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReuseKey {
    target: String,
    write: bool,
    project: Option<String>,
    arch: Option<String>,
    bits: Option<u32>,
    base_addr: Option<u64>,
}

/// Inspectable metadata mirrored outside the per-session command mutex so
/// `list_sessions` and reuse matching never block on in-flight Rizin commands.
struct SessionMeta {
    file: String,
    project: Option<String>,
    journal_path: Option<String>,
    write: bool,
    analysis: AnalysisLevel,
    leases: BTreeMap<String, String>,
    reuse_key: Option<ReuseKey>,
    alive: bool,
}

/// One managed session entry in the pool, with its own command mutex,
/// refcounted leases, and lease-isolated Python REPL workers.
struct ManagedSession {
    id: String,
    meta: std::sync::RwLock<SessionMeta>,
    /// Monotonic usage sequence updated on open, reuse, and command dispatch
    /// so `--evict-lru` evicts the least-recently-used session deterministically.
    last_used_seq: AtomicU64,
    inner: Mutex<Slot>,
    /// Lease-scoped persistent Python 3 REPL workers (`lease_id` or `"default"`).
    /// Stored outside `inner` so Python `rz.*` callbacks into `SessionManager`
    /// never deadlock on `inner`.
    repls: Mutex<BTreeMap<String, Arc<Mutex<crate::python::PythonRepl>>>>,
}

impl ManagedSession {
    fn read_meta(&self) -> std::sync::RwLockReadGuard<'_, SessionMeta> {
        self.meta.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_meta(&self) -> std::sync::RwLockWriteGuard<'_, SessionMeta> {
        self.meta.write().unwrap_or_else(|e| e.into_inner())
    }

    fn mark_meta_dead(&self) {
        let mut meta = self.write_meta();
        meta.alive = false;
        meta.leases.clear();
    }
}

/// Maximum number of full decompilation outputs cached per session for
/// zero-recomputation `start_line`/`end_line` pagination.
const MAX_DECOMPILE_CACHE_ENTRIES: usize = 64;

/// Cache key for per-session decompilation pagination:
/// `(normalized_target, requested_decompiler, include_prefix)`.
pub type DecompileCacheKey = (String, String, bool);

/// Cached full decompilation result bound to a session's `mutation_rev`.
#[derive(Clone, Debug)]
pub struct CachedDecompile {
    /// Engine that produced `full_text` (e.g. `"ghidra"`, `"jsdec"`, `"pseudo"`).
    pub engine: String,
    /// Full decompiled output (pre-prefixed when `include_prefix` is true).
    pub full_text: String,
    /// Skipped engines map returned alongside `decompiler`.
    pub skipped: Value,
    /// Non-fatal rz-ghidra warnings stripped from the output.
    pub warnings: Vec<String>,
}

/// The live backend, journal, and refcounted leases of one session.
#[derive(Default)]
struct Slot {
    session: Option<Session>,
    ended: Option<String>,
    /// The file the journal belongs to.
    journal_file: Option<String>,
    /// Optional on-disk append-only `.rz` journal path.
    journal_path: Option<PathBuf>,
    /// The state-changing commands run through the tools since the file was
    /// opened.
    journal: Vec<String>,
    /// Active lease IDs mapped to their caller label (`"default"` if omitted).
    leases: BTreeMap<String, String>,
    /// Cached flattened `?+j` command reference entries for this session.
    command_tree: Option<Arc<Vec<Value>>>,
    /// Monotonic revision bumped whenever analysis, annotations, or bytes
    /// change, used to invalidate the per-session SQLite mirror and decompile
    /// pagination cache automatically.
    mutation_rev: u64,
    /// `mutation_rev` at which `decompile_cache` was populated.
    decompile_cache_rev: u64,
    /// Bounded LRU cache (oldest at front, most recently used at back) of full
    /// decompilations for fast `start_line`/`end_line` pagination.
    decompile_cache: Vec<(DecompileCacheKey, CachedDecompile)>,
    /// Lazily populated read-only SQLite WAL mirror for `sql_query`.
    #[cfg(feature = "sqlite")]
    sqlite: Option<crate::sqlite::SqliteMirror>,
}

impl Slot {
    /// Drop a session that is no longer usable, remembering why.
    fn end(&mut self, reason: String) {
        self.session = None;
        self.ended = Some(reason);
        self.leases.clear();
        self.command_tree = None;
        self.decompile_cache.clear();
        #[cfg(feature = "sqlite")]
        {
            self.sqlite = None;
        }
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
    next_lease: AtomicU64,
    use_seq: AtomicU64,
}

/// Information returned after successfully opening or attaching to a session.
#[derive(Debug, Clone, Serialize)]
pub struct OpenInfo {
    /// Stable identifier for this session (pass as `session_id` to target it).
    pub session_id: String,
    /// Refcounted lease token (pass as `lease_id` to `close_file`).
    pub lease_id: String,
    /// Total active leases currently held on this session.
    pub lease_count: usize,
    /// Whether an existing live session was reused instead of spawning a new one.
    pub reused: bool,
    /// Session ID evicted under `--evict-lru` to make room for this open, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evicted_session_id: Option<String>,
    /// The opened path or URI.
    pub file: String,
    /// Bound `.rzdb` project file path, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Bound append-only `.rz` mutation journal path, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub journal_path: Option<String>,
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
    /// Optional compact triage summary card (`counts`, `sections`,
    /// `suspicious_imports`, `top_functions`) when `include_summary` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<Value>,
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
    /// Bound `.rzdb` project file path, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Bound append-only `.rz` mutation journal path, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub journal_path: Option<String>,
    /// Whether write mode is enabled.
    pub write: bool,
    /// The applied analysis level, if a file is open.
    pub analysis: Option<AnalysisLevel>,
    /// Number of active leases held on this session.
    pub lease_count: usize,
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
    /// Bound `.rzdb` project path, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Bound append-only `.rz` mutation journal path, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub journal_path: Option<String>,
    /// Whether write mode is enabled.
    pub write: bool,
    /// Applied analysis level.
    pub analysis: AnalysisLevel,
    /// Whether this is the default active session when `session_id` is omitted.
    pub active: bool,
    /// Whether the underlying Rizin backend is alive.
    pub alive: bool,
    /// Active refcounted lease count.
    pub lease_count: usize,
    /// Distinct caller labels currently holding leases.
    pub clients: Vec<String>,
}

/// Result of [`SessionManager::close_session`].
#[derive(Debug, Clone, Serialize)]
pub struct CloseInfo {
    /// Whether the underlying Rizin session was torn down (`false` if no
    /// session was open or other leases remain).
    pub closed: bool,
    /// The targeted session ID, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Active leases still remaining on the session (`0` once closed).
    pub remaining_leases: usize,
    /// Path saved to when `save: true` was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_project: Option<String>,
}

impl SessionManager {
    /// Create a manager with no open session.
    pub fn new(config: ServerConfig) -> Self {
        Self {
            config,
            open_lock: Mutex::new(()),
            pool: RwLock::new(PoolState::default()),
            next_id: AtomicU64::new(1),
            next_lease: AtomicU64::new(1),
            use_seq: AtomicU64::new(1),
        }
    }

    fn next_use_seq(&self) -> u64 {
        self.use_seq.fetch_add(1, Ordering::Relaxed)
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
        self.scope_request(session_id, None, fut).await
    }

    /// Run `fut` with both `session_id` and a request `cancel` token scoped for
    /// all Rizin commands executed inside `fut`.
    pub async fn scope_request<F, T>(
        &self,
        session_id: Option<String>,
        cancel: Option<CancellationToken>,
        fut: F,
    ) -> T
    where
        F: Future<Output = T>,
    {
        self.scope_request_with_limits(session_id, cancel, None, fut)
            .await
    }

    /// Run `fut` with `session_id`, `cancel`, and an optional per-call output
    /// byte cap (`max_output_bytes`) scoped for the request.
    pub async fn scope_request_with_limits<F, T>(
        &self,
        session_id: Option<String>,
        cancel: Option<CancellationToken>,
        max_output_bytes: Option<usize>,
        fut: F,
    ) -> T
    where
        F: Future<Output = T>,
    {
        SCOPED_SESSION
            .scope(
                session_id,
                SCOPED_CANCEL.scope(cancel, SCOPED_MAX_OUTPUT.scope(max_output_bytes, fut)),
            )
            .await
    }

    /// Effective output byte ceiling for the current request (honoring any
    /// per-call override clamped to `<= config.max_output_bytes`).
    pub fn effective_max_output_bytes(&self) -> usize {
        let ceiling = self.config.max_output_bytes;
        match SCOPED_MAX_OUTPUT.try_with(|v| *v).ok().flatten() {
            Some(req) => req.clamp(256, ceiling.max(256)),
            None => ceiling,
        }
    }

    fn current_scoped_session() -> Option<String> {
        SCOPED_SESSION.try_with(Clone::clone).ok().flatten()
    }

    fn current_scoped_cancel() -> Option<CancellationToken> {
        SCOPED_CANCEL.try_with(Clone::clone).ok().flatten()
    }

    fn alloc_session_id(&self) -> String {
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        format!("s{n}")
    }

    fn alloc_lease_id(&self) -> String {
        let n = self.next_lease.fetch_add(1, Ordering::Relaxed);
        format!("l{n}")
    }

    /// Effective session limit for the configured transport (`1` for `api`,
    /// `--max-sessions` for `pipe`).
    pub fn effective_max_sessions(&self) -> usize {
        match self.config.transport {
            Transport::Api => 1,
            Transport::Pipe | Transport::Rpc => self.config.max_sessions.max(1),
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
                analysis: Some(analysis),
                write,
                ..Default::default()
            },
        )
        .await
    }

    /// Open or attach to a session with full multi-session, lease, and `.rzdb`
    /// project options.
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
                analysis: Some(analysis),
                write,
                ..Default::default()
            },
        )
        .await
    }

    /// Open in-memory sample bytes with multi-session and lease options.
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
    /// filesystem containment (`--allowed-root`) for `path` without requiring
    /// plain paths to exist on disk.
    fn validate_open_target_policy(&self, path: &str) -> Result<(), RizinError> {
        if path == EMPTY_SESSION {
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
        Ok(())
    }

    /// Validate URI scheme capabilities (`--allow-debug`, `--no-raw`),
    /// filesystem containment (`--allowed-root`), and existence before opening
    /// `path`.
    fn validate_open_target(&self, path: &str, is_temp_data: bool) -> Result<(), RizinError> {
        if path == EMPTY_SESSION || is_temp_data {
            return Ok(());
        }
        self.validate_open_target_policy(path)?;
        if uri_scheme(path).is_some() {
            return Ok(());
        }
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

    /// Inspect a plain-text `.rzdb` project's `/core/file` section before
    /// executing `Po` so disallowed URIs (`dbg://`, `http://`, `file://`, ...)
    /// and out-of-root targets are rejected before Rizin opens them.
    fn validate_project_file_pre_open(&self, proj: &str) -> Result<(), RizinError> {
        use std::io::{BufRead, BufReader, Read};
        let mut file = std::fs::File::open(proj)
            .map_err(|e| RizinError::Io(format!("cannot open project '{proj}': {e}")))?;
        let mut magic = [0u8; 2];
        let n = file
            .read(&mut magic)
            .map_err(|e| RizinError::Io(format!("cannot read project '{proj}': {e}")))?;
        // Gzip-compressed `.rzdb` (`prj.compress=true`): post-`Po` `olj` check
        // enforces URI and `--allowed-root` policy on every opened descriptor.
        if n == 2 && magic == [0x1f, 0x8b] {
            return Ok(());
        }
        drop(file);

        let file = std::fs::File::open(proj)
            .map_err(|e| RizinError::Io(format!("cannot open project '{proj}': {e}")))?;
        let proj_dir = Path::new(proj).parent();
        let mut in_core_file = false;
        let mut plain_candidates: Vec<(String, bool)> = Vec::new();
        for line in BufReader::new(file).lines() {
            let Ok(line) = line else {
                return Ok(());
            };
            let trimmed = line.trim();
            if trimmed.starts_with('/') {
                if in_core_file {
                    break;
                }
                in_core_file = trimmed == "/core/file";
                continue;
            }
            if !in_core_file {
                continue;
            }
            let Some((key, val)) = trimmed.split_once('=') else {
                continue;
            };
            let val = val.trim();
            if val.is_empty() || val == EMPTY_SESSION {
                continue;
            }
            if matches!(key, "raw" | "absolute" | "relative") {
                if uri_scheme(val).is_some() {
                    self.validate_open_target_policy(val)?;
                } else {
                    let resolved = if key == "relative"
                        && !Path::new(val).is_absolute()
                        && let Some(dir) = proj_dir
                    {
                        dir.join(val).to_string_lossy().into_owned()
                    } else {
                        val.to_string()
                    };
                    let exists = Path::new(&resolved).exists();
                    plain_candidates.push((resolved, exists));
                }
            }
        }
        if !self.config.allowed_roots.is_empty() && !plain_candidates.is_empty() {
            let mut any_allowed = false;
            let mut first_err = None;
            for (cand, exists) in &plain_candidates {
                match crate::util::validate_contained_path(cand, &self.config.allowed_roots) {
                    Ok(()) => any_allowed = true,
                    Err(e) => {
                        if *exists {
                            return Err(e);
                        }
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            if !any_allowed && let Some(err) = first_err {
                return Err(err);
            }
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

    fn validate_project_path(&self, project: &str) -> Result<String, RizinError> {
        if project.is_empty() || project.len() > 4096 {
            return Err(RizinError::InvalidArgument {
                arg: project.to_string(),
                reason: "project path is empty or too long".into(),
            });
        }
        crate::util::validate_contained_path(project, &self.config.allowed_roots)?;
        crate::util::validate_project_extension(project)?;
        crate::util::quote_arg(project)?;
        Ok(project.to_string())
    }

    fn reuse_key(
        path: &str,
        write: bool,
        project: &Option<String>,
        arch: &Option<String>,
        bits: Option<u32>,
        base_addr: Option<u64>,
        is_temp: bool,
    ) -> Option<ReuseKey> {
        if is_temp {
            return None;
        }
        let target = if path == EMPTY_SESSION || uri_scheme(path).is_some() {
            path.to_string()
        } else {
            crate::util::resolve_path_for_key(path)
        };
        let proj = project
            .as_ref()
            .map(|p| crate::util::resolve_path_for_key(p));
        Some(ReuseKey {
            target,
            write,
            project: proj,
            arch: arch.clone(),
            bits,
            base_addr,
        })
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
        let project = match opts.project.as_deref() {
            Some(p) if !p.trim().is_empty() => Some(self.validate_project_path(p.trim())?),
            _ => None,
        };
        let existing_project =
            !opts.overwrite && project.as_deref().is_some_and(|p| Path::new(p).is_file());
        if let Some(ref proj) = project
            && existing_project
        {
            self.validate_project_file_pre_open(proj)?;
        }
        let journal_path = match opts.journal_path.as_deref() {
            Some(jp) if !jp.trim().is_empty() => {
                if !self.config.allow_write {
                    return Err(RizinError::NotPermitted(
                        "journal_path writes to disk; start the server with --allow-write".into(),
                    ));
                }
                let trimmed = jp.trim();
                crate::util::validate_contained_path(trimmed, &self.config.allowed_roots)?;
                crate::util::validate_script_extension(trimmed)?;
                Some(PathBuf::from(trimmed))
            }
            _ => None,
        };
        if opts.overwrite {
            if !self.config.allow_write {
                return Err(RizinError::NotPermitted(
                    "overwrite deletes existing project/journal files on disk; start the server with --allow-write"
                        .into(),
                ));
            }
            if project.is_none() && journal_path.is_none() {
                return Err(RizinError::InvalidArgument {
                    arg: "overwrite".into(),
                    reason: "overwrite requires a project (.rzdb) or journal_path (.rz)".into(),
                });
            }
        }
        let arch = match opts.arch.as_deref() {
            Some(a) if !a.trim().is_empty() => Some(crate::util::validate_arch(a)?),
            _ => None,
        };
        let bits = match opts.bits {
            Some(b) => Some(crate::util::validate_bits(b)?),
            None => None,
        };
        let base_addr = opts.base_addr;
        let analysis = opts
            .analysis
            .unwrap_or(if existing_project || arch.is_some() {
                AnalysisLevel::None
            } else {
                AnalysisLevel::Basic
            });
        let reuse_key = Self::reuse_key(
            path,
            opts.write,
            &project,
            &arch,
            bits,
            base_addr,
            data.is_some(),
        );
        let client_label = opts
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();

        // Serialize open/close mutations so concurrent opens cannot race and
        // `Transport::Api` never allocates two overlapping cores.
        let _open_guard = self.open_lock.lock().await;
        self.prune_dead_sessions().await;

        // 1. Reuse path: attach a new refcounted lease to an existing matching
        // live session without re-spawning. If a deeper analysis level is
        // requested (e.g. upgrading an existing `none` session to `basic`),
        // run that analysis in place and invalidate cached views.
        if opts.reuse
            && !opts.overwrite
            && let Some(ref key) = reuse_key
        {
            let existing = {
                let pool = self.pool.read().await;
                pool.order
                    .iter()
                    .filter_map(|id| pool.sessions.get(id))
                    .find(|m| {
                        let meta = m.read_meta();
                        meta.alive && meta.reuse_key.as_ref() == Some(key)
                    })
                    .cloned()
            };
            if let Some(managed) = existing {
                let mut slot = managed.inner.lock().await;
                if slot.session.as_ref().is_some_and(|s| s.backend.is_alive()) {
                    let mut analysis_error = None;
                    let mut upgraded = false;
                    let target_analysis = opts.analysis.unwrap_or(analysis);
                    if opts.upgrade_on_reuse
                        && let Some(sess) = slot.session.as_mut()
                        && target_analysis.rank() > sess.analysis.rank()
                        && let Some(cmd) = target_analysis.command()
                    {
                        let out = sess.backend.exec(cmd).await?;
                        match check(cmd, out) {
                            Ok(_) => {
                                sess.analysis = target_analysis;
                                managed.write_meta().analysis = target_analysis;
                            }
                            Err(e) => {
                                analysis_error = Some(e.to_string());
                            }
                        }
                        upgraded = true;
                    }
                    if upgraded {
                        slot.mutation_rev = slot.mutation_rev.saturating_add(1);
                        slot.decompile_cache.clear();
                        #[cfg(feature = "sqlite")]
                        {
                            slot.sqlite = None;
                        }
                    }
                    let sess = slot.session.as_ref().expect("checked above");
                    managed
                        .last_used_seq
                        .store(self.next_use_seq(), Ordering::Relaxed);
                    let info = match Self::fetch_open_info(&sess.backend).await {
                        Ok(info) => info,
                        Err(e) => {
                            if !sess.backend.is_alive() {
                                let reason = e.to_string();
                                slot.end(reason.clone());
                                managed.mark_meta_dead();
                                let jfile = slot.journal_file.clone();
                                let journal = slot.journal.clone();
                                drop(slot);
                                self.mark_dead_in_pool(&managed.id, reason, jfile, journal)
                                    .await;
                            }
                            return Err(e);
                        }
                    };
                    let file = sess.file.clone();
                    let bound_project = sess.project.clone();
                    let write = sess.write;
                    let sess_analysis = sess.analysis;
                    let lease_id = self.alloc_lease_id();
                    slot.leases.insert(lease_id.clone(), client_label.clone());
                    let lease_count = slot.leases.len();
                    managed
                        .write_meta()
                        .leases
                        .insert(lease_id.clone(), client_label);
                    let sess = slot.session.as_ref().expect("checked above");
                    let summary = if opts.include_summary {
                        Some(Self::collect_triage_summary(&sess.backend).await)
                    } else {
                        None
                    };
                    return Ok(OpenInfo {
                        session_id: managed.id.clone(),
                        lease_id,
                        lease_count,
                        reused: true,
                        evicted_session_id: None,
                        file,
                        project: bound_project,
                        journal_path: slot
                            .journal_path
                            .as_ref()
                            .map(|p| p.to_string_lossy().into_owned()),
                        write,
                        analysis: sess_analysis,
                        info,
                        analysis_error,
                        summary,
                    });
                }
            }
        }

        // 2. Replacement vs concurrent session policy.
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

        let mut evicted_session_id: Option<String> = None;
        if resulting_count > self.effective_max_sessions() {
            if matches!(self.config.transport, Transport::Pipe | Transport::Rpc)
                && self.config.evict_lru
            {
                let victim_id = {
                    let pool = self.pool.read().await;
                    pool.sessions
                        .values()
                        .min_by_key(|m| {
                            (
                                m.inner.try_lock().is_err(),
                                m.last_used_seq.load(Ordering::Relaxed),
                            )
                        })
                        .map(|m| m.id.clone())
                };
                if let Some(vid) = victim_id {
                    let removed = {
                        let mut pool = self.pool.write().await;
                        pool.remove(&vid)
                    };
                    if let Some(victim) = removed {
                        tracing::warn!(
                            evicted_session_id = %victim.id,
                            max_sessions = self.effective_max_sessions(),
                            "evicting least-recently-used session to satisfy --evict-lru"
                        );
                        {
                            let mut slot = victim.inner.lock().await;
                            slot.end("evicted (LRU max_sessions)".into());
                            victim.mark_meta_dead();
                        }
                        victim.repls.lock().await.clear();
                        evicted_session_id = Some(victim.id.clone());
                    }
                }
            } else {
                return Err(RizinError::NotPermitted(
                    match self.config.transport {
                        Transport::Api => {
                            "multiple concurrent sessions require --transport rpc or --transport pipe (the in-process api backend supports one live core at a time)".into()
                        }
                        Transport::Pipe | Transport::Rpc => format!(
                            "maximum concurrent sessions ({}) reached; close an existing session, raise --max-sessions, or pass --evict-lru",
                            self.effective_max_sessions()
                        ),
                    },
                ));
            }
        }

        // Refuse to silently replace a session shared by multiple active leases.
        if will_replace && let Some(ref old) = current_active {
            let active_leases = {
                let meta = old.read_meta();
                if meta.alive { meta.leases.len() } else { 0 }
            };
            if active_leases > 1 {
                return Err(RizinError::NotPermitted(format!(
                    "active session '{}' has {active_leases} active leases; pass new_session=true or release/force-close its leases first",
                    old.id
                )));
            }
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
                {
                    let mut slot = old.inner.lock().await;
                    slot.ended = None;
                    slot.session = None;
                    slot.leases.clear();
                    old.mark_meta_dead();
                    #[cfg(feature = "sqlite")]
                    {
                        slot.sqlite = None;
                    }
                }
                old.repls.lock().await.clear();
            }
        }

        // 3. Spawn backend, apply canonical agentic config + optional --rizinrc,
        // configure sigdb, load optional `.rzdb`, re-apply config after `Po`,
        // then run analysis.
        let backend = self
            .spawn_backend(path, opts.write, arch.as_deref(), bits, base_addr)
            .await?;
        self.apply_agent_config(&backend).await?;
        if let Some(ref a) = arch {
            let cmd = format!("e asm.arch={a}");
            check(&cmd, backend.exec(&cmd).await?)?;
        }
        if let Some(b) = bits {
            let cmd = format!("e asm.bits={b}");
            check(&cmd, backend.exec(&cmd).await?)?;
        }
        if let Some(addr) = base_addr {
            let _ = backend.exec(&format!("s 0x{addr:x}")).await;
        }
        if let Some(dir) = &self.config.sigdb_path {
            let cmd = format!("e flirt.sigdb.path={}", crate::util::quote_arg(dir)?);
            check(&cmd, backend.exec(&cmd).await?)?;
        }

        if opts.overwrite {
            let remove_regular_file = |p: &Path, label: &str| -> Result<(), RizinError> {
                match std::fs::symlink_metadata(p) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(RizinError::NotPermitted(format!(
                                "refusing to overwrite symlinked {label}: {}",
                                p.display()
                            )));
                        }
                        if !meta.file_type().is_file() {
                            return Err(RizinError::InvalidArgument {
                                arg: p.to_string_lossy().into_owned(),
                                reason: format!("overwrite target {label} is not a regular file"),
                            });
                        }
                        std::fs::remove_file(p).map_err(|e| {
                            RizinError::Io(format!(
                                "failed to remove stale {label} {}: {e}",
                                p.display()
                            ))
                        })?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(RizinError::Io(format!(
                            "cannot stat {label} {}: {e}",
                            p.display()
                        )));
                    }
                }
                Ok(())
            };
            if let Some(ref proj) = project {
                remove_regular_file(Path::new(proj), "project")?;
            }
            if let Some(ref jpath) = journal_path {
                remove_regular_file(jpath, "journal")?;
            }
        }

        if let Some(ref proj) = project
            && existing_project
        {
            let qproj = crate::util::quote_arg(proj)?;
            let cmd = format!("Po {qproj}");
            check_strict(&cmd, backend.exec(&cmd).await?)?;
            // Loading a `.rzdb` project can overwrite `scr.*`/`asm.*`/`hex.*`
            // eval vars with whatever was saved; re-apply our agentic defaults
            // and optional `--rizinrc` so output stays clean and deterministic.
            self.apply_agent_config(&backend).await?;
            // Fail-closed: validate every IO descriptor reopened by `Po`
            // against URI capability and `--allowed-root` policies.
            let opened = backend.cmdj("olj").await?;
            let descs = opened.as_array().ok_or_else(|| {
                RizinError::NotPermitted(
                    "could not verify files opened by project (olj did not return an array)".into(),
                )
            })?;
            for desc in descs {
                if let Some(uri) = desc.get("uri").and_then(Value::as_str)
                    && !uri.is_empty()
                    && uri != EMPTY_SESSION
                {
                    self.validate_open_target_policy(uri)?;
                }
            }
        }

        let mut analysis_error = None;
        if let Some(cmd) = analysis.command() {
            // A hard failure (backend died/timeout) fails the open; a failure
            // reported by Rizin leaves a usable, partly analyzed file.
            let out = backend.exec(cmd).await?;
            if let Err(e) = check(cmd, out) {
                analysis_error = Some(e.to_string());
            }
        }
        // Replay any existing on-disk `.rz` journal so annotations survive crashes/restarts.
        let mut replayed_journal: Vec<String> = Vec::new();
        if !opts.overwrite
            && let Some(ref jpath) = journal_path
            && jpath.is_file()
        {
            let meta = std::fs::metadata(jpath).map_err(|e| {
                RizinError::Io(format!("cannot stat journal {}: {e}", jpath.display()))
            })?;
            if meta.len() > 2 * 1024 * 1024 {
                return Err(RizinError::InvalidArgument {
                    arg: jpath.to_string_lossy().into_owned(),
                    reason: "journal_path exceeds 2 MiB replay limit".into(),
                });
            }
            let content = std::fs::read_to_string(jpath).map_err(|e| {
                RizinError::Io(format!("cannot read journal {}: {e}", jpath.display()))
            })?;
            for line in content.lines() {
                if let Some(cmd) = crate::util::filter_script_line(line, self.config.allow_raw)? {
                    let out = backend.exec(cmd).await?;
                    if check(cmd, out).is_ok() {
                        replayed_journal.push(cmd.to_string());
                    }
                }
            }
        }
        let info = Self::fetch_open_info(&backend).await?;
        let summary = if opts.include_summary {
            Some(Self::collect_triage_summary(&backend).await)
        } else {
            None
        };

        let effective_file = if path == EMPTY_SESSION
            && existing_project
            && let Some(loaded) = info
                .get("core")
                .and_then(|c| c.get("file"))
                .and_then(Value::as_str)
            && !loaded.is_empty()
            && loaded != EMPTY_SESSION
        {
            loaded.to_string()
        } else {
            path.to_string()
        };

        let session_id = self.alloc_session_id();
        let lease_id = self.alloc_lease_id();
        let mut leases = BTreeMap::new();
        leases.insert(lease_id.clone(), client_label);

        let journal_path_str = journal_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        let session = Session {
            backend,
            file: effective_file.clone(),
            project: project.clone(),
            write: opts.write,
            analysis,
            _data: data,
        };
        let managed = Arc::new(ManagedSession {
            id: session_id.clone(),
            meta: std::sync::RwLock::new(SessionMeta {
                file: effective_file.clone(),
                project: project.clone(),
                journal_path: journal_path_str.clone(),
                write: opts.write,
                analysis,
                leases: leases.clone(),
                reuse_key,
                alive: true,
            }),
            last_used_seq: AtomicU64::new(self.next_use_seq()),
            inner: Mutex::new(Slot {
                session: Some(session),
                ended: None,
                journal_file: Some(effective_file.clone()),
                journal_path,
                journal: replayed_journal,
                leases,
                command_tree: None,
                mutation_rev: 0,
                decompile_cache_rev: 0,
                decompile_cache: Vec::new(),
                #[cfg(feature = "sqlite")]
                sqlite: None,
            }),
            repls: Mutex::new(BTreeMap::new()),
        });

        {
            let mut pool = self.pool.write().await;
            let make_active = !opts.new_session || pool.active.is_none();
            pool.insert(managed, make_active);
            pool.last_ended = None;
            if !opts.new_session {
                pool.last_journal_file = Some(effective_file.clone());
                pool.last_journal.clear();
            }
        }

        Ok(OpenInfo {
            session_id,
            lease_id,
            lease_count: 1,
            reused: false,
            evicted_session_id,
            file: effective_file,
            project,
            journal_path: journal_path_str,
            write: opts.write,
            analysis,
            info,
            analysis_error,
            summary,
        })
    }

    async fn collect_triage_summary(backend: &Backend) -> Value {
        const FUNC_FIELDS: &[&str] = &["offset", "name", "size", "nbbs"];
        const STR_FIELDS: &[&str] = &["string", "value", "section"];
        const IMP_FIELDS: &[&str] = &["name", "libname"];
        const EXP_FIELDS: &[&str] = &["name"];
        const SEC_FIELDS: &[&str] = &["name", "vaddr", "size", "vsize", "perm", "entropy"];

        let array_of = |v: Result<Value, RizinError>| match v {
            Ok(Value::Array(a)) => a,
            _ => Vec::new(),
        };
        let funcs = array_of(
            backend
                .cmdj_projected_streamed("aflj", Some(FUNC_FIELDS), None)
                .await,
        );
        let strings = array_of(
            backend
                .cmdj_projected_streamed("izzj", Some(STR_FIELDS), None)
                .await,
        );
        let imports = array_of(
            backend
                .cmdj_projected_streamed("iij", Some(IMP_FIELDS), None)
                .await,
        );
        let exports = array_of(
            backend
                .cmdj_projected_streamed("iEj", Some(EXP_FIELDS), None)
                .await,
        );
        let sections = array_of(
            backend
                .cmdj_projected_streamed("iSj", Some(SEC_FIELDS), None)
                .await,
        );
        crate::util::build_triage_summary_from_json(&funcs, &strings, &imports, &exports, &sections)
    }

    /// Apply [`crate::config::AGENT_CONFIG_COMMANDS`] and any configured
    /// `--rizinrc` file to `backend`.
    ///
    /// Runs all built-in config commands in a single `;`-chained round-trip and
    /// tolerates individual missing-key errors on older Rizin releases, while
    /// propagating transport failures and missing `--rizinrc` paths.
    async fn apply_agent_config(&self, backend: &Backend) -> Result<(), RizinError> {
        if matches!(backend, Backend::Rpc(_)) {
            let cmds: Vec<String> = crate::config::AGENT_CONFIG_COMMANDS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let _ = backend.exec_batch(&cmds, false).await?;
        } else {
            let batch = crate::config::AGENT_CONFIG_COMMANDS.join("; ");
            let _ = backend.exec(&batch).await?;
        }
        if let Some(rc_path) = &self.config.rizinrc {
            if !rc_path.is_file() {
                return Err(RizinError::FileNotFound(rc_path.display().to_string()));
            }
            let rc_str = rc_path.to_string_lossy();
            let q = crate::util::quote_arg(&rc_str)?;
            let cmd = format!(". {q}");
            let out = backend.exec(&cmd).await?;
            if out.status.is_failure() || out.messages.iter().any(|m| m.starts_with("ERROR")) {
                tracing::warn!(
                    rizinrc = %rc_path.display(),
                    status = ?out.status,
                    detail = %out.detail(),
                    "non-fatal warning while sourcing --rizinrc"
                );
            }
        }
        Ok(())
    }

    /// Re-apply [`crate::config::AGENT_CONFIG_COMMANDS`] and any configured
    /// `--rizinrc` to the active/scoped session (e.g. after a raw `Po` project
    /// load that may overwrite saved `scr.*`/`asm.*`/`hex.*` eval settings).
    ///
    /// # Errors
    /// Returns [`RizinError::NoFileOpen`] or any backend transport error.
    pub async fn reapply_agent_config(&self) -> Result<(), RizinError> {
        let Some(managed) = self.resolve_entry(None).await? else {
            return Err(RizinError::NoFileOpen);
        };
        let slot = managed.inner.lock().await;
        let Some(sess) = slot.session.as_ref() else {
            return Err(RizinError::NoFileOpen);
        };
        self.apply_agent_config(&sess.backend).await
    }

    /// Construct the configured backend for `path`.
    async fn spawn_backend(
        &self,
        path: &str,
        write: bool,
        arch: Option<&str>,
        bits: Option<u32>,
        base_addr: Option<u64>,
    ) -> Result<Backend, RizinError> {
        let target = (path != EMPTY_SESSION).then_some(path);
        match self.config.transport {
            #[cfg(feature = "api")]
            Transport::Api => Ok(Backend::Api(
                RizinCore::open_with_options(
                    target,
                    write,
                    arch,
                    bits,
                    base_addr,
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
                // Apply `bin.relocs=true` before binary load to match the
                // in-process API backend (`Core::configure` before load).
                let extra = build_spawn_extra_args(write, arch, bits, base_addr);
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
            Transport::Rpc => {
                let extra = build_spawn_extra_args(write, arch, bits, base_addr);
                Ok(Backend::Rpc(
                    RizinRpc::spawn(
                        &self.config.rizin_binary,
                        target,
                        &extra,
                        self.config.no_shell,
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
        let resolved = match requested {
            Some(id) => match pool.sessions.get(id) {
                Some(entry) => Some(entry.clone()),
                None => {
                    return Err(RizinError::InvalidArgument {
                        arg: id.to_string(),
                        reason: "unknown session_id; call list_sessions to see open sessions"
                            .into(),
                    });
                }
            },
            None => pool
                .active
                .as_deref()
                .and_then(|id| pool.sessions.get(id))
                .cloned(),
        };
        if let Some(ref entry) = resolved {
            entry
                .last_used_seq
                .store(self.next_use_seq(), Ordering::Relaxed);
        }
        Ok(resolved)
    }

    /// Close the active session unconditionally (legacy single-session helper).
    /// Returns whether a session was open.
    pub async fn close(&self) -> bool {
        self.close_session(None, None, false, true)
            .await
            .is_ok_and(|c| c.closed)
    }

    /// Release a lease on a session and tear down the backend once no leases
    /// remain (or immediately when `force` is true). Optionally saves to the
    /// session's bound `.rzdb` project before closing.
    ///
    /// # Errors
    /// Returns [`RizinError::InvalidArgument`] for an unknown `session_id` or
    /// `lease_id` (or `save=true` without a bound project), or
    /// [`RizinError::NotPermitted`] if `save=true` without `--allow-write` or
    /// closing a multi-lease session without `lease_id` or `force=true`.
    pub async fn close_session(
        &self,
        session_id: Option<&str>,
        lease_id: Option<&str>,
        save: bool,
        force: bool,
    ) -> Result<CloseInfo, RizinError> {
        let _open_guard = self.open_lock.lock().await;
        let Some(managed) = self.resolve_entry(session_id).await? else {
            self.pool.write().await.last_ended = None;
            return Ok(CloseInfo {
                closed: false,
                session_id: None,
                remaining_leases: 0,
                saved_project: None,
            });
        };

        let mut slot = managed.inner.lock().await;
        if slot.session.is_none() {
            drop(slot);
            self.pool.write().await.remove(&managed.id);
            return Ok(CloseInfo {
                closed: false,
                session_id: Some(managed.id.clone()),
                remaining_leases: 0,
                saved_project: None,
            });
        }

        // Validate lease release BEFORE performing any disk write or teardown.
        if let Some(lid) = lease_id {
            if !slot.leases.contains_key(lid) {
                return Err(RizinError::InvalidArgument {
                    arg: lid.to_string(),
                    reason: format!("unknown lease_id for session '{}'", managed.id),
                });
            }
        } else if !force && slot.leases.len() > 1 {
            return Err(RizinError::NotPermitted(format!(
                "session '{}' has {} active leases; pass lease_id to release your lease or force=true to close it",
                managed.id,
                slot.leases.len()
            )));
        }

        let mut saved_project = None;
        if save {
            if !self.config.allow_write {
                return Err(RizinError::NotPermitted(
                    "close_file with save=true writes to disk; start the server with --allow-write"
                        .into(),
                ));
            }
            let Some(proj) = slot.session.as_ref().and_then(|s| s.project.clone()) else {
                return Err(RizinError::InvalidArgument {
                    arg: "save".into(),
                    reason: "no project path is bound to this session; call save_project with an explicit path first".into(),
                });
            };
            self.validate_project_path(&proj)?;
            let quoted = crate::util::quote_arg(&proj)?;
            let cmd = format!("Ps {quoted}");
            if let Some(sess) = slot.session.as_ref() {
                let res = sess.backend.exec(&cmd).await;
                if !sess.backend.is_alive() {
                    let reason = match &res {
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
                    return Err(match res {
                        Err(e) => e,
                        Ok(_) => RizinError::SessionClosed,
                    });
                }
                check_strict(&cmd, res?)?;
                std::fs::metadata(&proj).map_err(|e| {
                    RizinError::Io(format!("the project was not written to {proj}: {e}"))
                })?;
            }
            saved_project = Some(proj);
        }

        if let Some(lid) = lease_id {
            slot.leases.remove(lid);
        } else {
            slot.leases.clear();
        }
        if force {
            slot.leases.clear();
        }
        managed.write_meta().leases = slot.leases.clone();

        if !slot.leases.is_empty() {
            let remaining = slot.leases.len();
            drop(slot);
            if let Some(lid) = lease_id {
                managed.repls.lock().await.remove(lid);
            }
            return Ok(CloseInfo {
                closed: false,
                session_id: Some(managed.id.clone()),
                remaining_leases: remaining,
                saved_project,
            });
        }

        // Last lease released (or forced): preserve journal and drop backend.
        let jfile = slot.journal_file.clone();
        let journal = slot.journal.clone();
        slot.ended = None;
        slot.session = None;
        managed.mark_meta_dead();
        #[cfg(feature = "sqlite")]
        {
            slot.sqlite = None;
        }
        drop(slot);
        managed.repls.lock().await.clear();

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
            remaining_leases: 0,
            saved_project,
        })
    }

    /// List all open sessions with their active/alive flags and lease counts.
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
            let (file, project, journal_path, write, analysis, lease_count, clients, mut alive) = {
                let meta = entry.read_meta();
                if !meta.alive {
                    continue;
                }
                let mut clients: Vec<String> = meta.leases.values().cloned().collect();
                clients.sort();
                clients.dedup();
                (
                    meta.file.clone(),
                    meta.project.clone(),
                    meta.journal_path.clone(),
                    meta.write,
                    meta.analysis,
                    meta.leases.len(),
                    clients,
                    meta.alive,
                )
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
                project,
                journal_path,
                write,
                analysis,
                active: active.as_deref() == Some(entry.id.as_str()),
                alive,
                lease_count,
                clients,
            });
        }
        out
    }

    /// Return the currently active session ID, if any.
    pub async fn active_session_id(&self) -> Option<String> {
        self.pool.read().await.active.clone()
    }

    /// Return the bound `.rzdb` project path of the target session, if any.
    pub async fn project_path_for(
        &self,
        session_id: Option<&str>,
    ) -> Result<Option<String>, RizinError> {
        let Some(managed) = self.resolve_entry(session_id).await? else {
            return Ok(None);
        };
        let slot = managed.inner.lock().await;
        Ok(slot.session.as_ref().and_then(|s| s.project.clone()))
    }

    /// Bind or update the `.rzdb` project path of the target session.
    pub async fn set_project_path(
        &self,
        session_id: Option<&str>,
        project: String,
    ) -> Result<(), RizinError> {
        let Some(managed) = self.resolve_entry(session_id).await? else {
            return Err(RizinError::NoFileOpen);
        };
        let mut slot = managed.inner.lock().await;
        let Some(sess) = slot.session.as_mut() else {
            return Err(RizinError::SessionClosed);
        };
        sess.project = Some(project.clone());
        let mut meta = managed.write_meta();
        meta.project = Some(project.clone());
        if let Some(ref mut key) = meta.reuse_key {
            key.project = Some(crate::util::resolve_path_for_key(&project));
        }
        Ok(())
    }

    /// Record a command that changed the analysis or the bytes, for
    /// [`Self::journal`], append it to any configured on-disk `.rz` journal,
    /// and invalidate the session's SQLite mirror.
    pub async fn record(&self, cmd: String) {
        if let Ok(Some(managed)) = self.resolve_entry(None).await {
            let disk_path = {
                let mut slot = managed.inner.lock().await;
                slot.journal.push(cmd.clone());
                slot.mutation_rev = slot.mutation_rev.wrapping_add(1);
                slot.decompile_cache.clear();
                slot.journal_path.clone()
            };
            if let Some(path) = disk_path {
                use std::io::Write;
                let mut opts = std::fs::OpenOptions::new();
                opts.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                if let Ok(mut f) = opts.open(&path) {
                    let _ = writeln!(f, "{cmd}");
                }
            }
        }
    }

    /// Return the current MCP request cancellation token, if any.
    pub fn current_cancel_token(&self) -> Option<CancellationToken> {
        Self::current_scoped_cancel()
    }

    /// Acquire (or spawn) the lease-scoped [`crate::python::PythonRepl`] for
    /// the active/scoped session together with its [`crate::python::ReplContext`]
    /// and internal map key.
    ///
    /// # Errors
    /// Returns [`RizinError::NoFileOpen`], [`RizinError::SessionClosed`],
    /// [`RizinError::InvalidArgument`] (unknown `lease_id`), or [`RizinError::Io`].
    pub async fn acquire_python_repl(
        &self,
        lease_id: Option<&str>,
    ) -> Result<
        (
            Arc<Mutex<crate::python::PythonRepl>>,
            crate::python::ReplContext,
            String,
        ),
        RizinError,
    > {
        let Some(managed) = self.resolve_entry(None).await? else {
            return Err(RizinError::NoFileOpen);
        };
        let (ctx, key) = {
            let slot = managed.inner.lock().await;
            let Some(sess) = slot.session.as_ref() else {
                return Err(RizinError::NoFileOpen);
            };
            if !sess.backend.is_alive() {
                return Err(RizinError::SessionClosed);
            }
            let key = match lease_id.map(str::trim).filter(|s| !s.is_empty()) {
                Some(lid) => {
                    if !slot.leases.contains_key(lid) {
                        return Err(RizinError::InvalidArgument {
                            arg: lid.to_string(),
                            reason: format!("unknown lease_id for session '{}'", managed.id),
                        });
                    }
                    lid.to_string()
                }
                None => "default".to_string(),
            };
            let bits = sess
                .backend
                .cmdj("ij")
                .await
                .ok()
                .and_then(|v| v.get("bin")?.get("bits")?.as_u64())
                .and_then(|b| u32::try_from(b).ok())
                .unwrap_or(64);
            let ctx = crate::python::ReplContext {
                session_id: managed.id.clone(),
                file: sess.file.clone(),
                project: sess.project.clone(),
                bits,
            };
            (ctx, key)
        };

        let existing = { managed.repls.lock().await.get(&key).cloned() };
        if let Some(repl) = existing {
            if repl.lock().await.is_alive() {
                return Ok((repl, ctx, key));
            }
            managed.repls.lock().await.remove(&key);
        }

        let spawned = Arc::new(Mutex::new(crate::python::PythonRepl::spawn(
            &self.config.python_binary,
        )?));
        let mut map = managed.repls.lock().await;
        let entry = map
            .entry(key.clone())
            .or_insert_with(|| spawned.clone())
            .clone();
        Ok((entry, ctx, key))
    }

    /// Discard a lease's Python REPL worker (e.g. after timeout, cancellation,
    /// or worker crash) so the next call spawns a fresh process.
    pub async fn drop_python_repl(&self, key: &str) {
        if let Ok(Some(managed)) = self.resolve_entry(None).await {
            managed.repls.lock().await.remove(key);
        }
    }

    /// Increment the session's mutation revision so the next `sql_query`
    /// rebuilds its SQLite mirror and cached decompilations are invalidated.
    pub async fn bump_mutation_rev(&self) {
        if let Ok(Some(managed)) = self.resolve_entry(None).await {
            let mut slot = managed.inner.lock().await;
            slot.mutation_rev = slot.mutation_rev.wrapping_add(1);
            slot.decompile_cache.clear();
        }
    }

    /// Look up a cached full decompilation in the active (or scoped) session
    /// when its `mutation_rev` matches.
    pub async fn get_cached_decompile(&self, key: &DecompileCacheKey) -> Option<CachedDecompile> {
        let managed = self.resolve_entry(None).await.ok()??;
        let mut slot = managed.inner.lock().await;
        if slot.decompile_cache_rev != slot.mutation_rev {
            slot.decompile_cache.clear();
            slot.decompile_cache_rev = slot.mutation_rev;
            return None;
        }
        let pos = slot.decompile_cache.iter().position(|(k, _)| k == key)?;
        let entry = slot.decompile_cache.remove(pos);
        let cloned = entry.1.clone();
        slot.decompile_cache.push(entry);
        Some(cloned)
    }

    /// Store a full decompilation in the active (or scoped) session's bounded
    /// LRU cache, bound to its current `mutation_rev`.
    pub async fn put_cached_decompile(&self, key: DecompileCacheKey, value: CachedDecompile) {
        if let Ok(Some(managed)) = self.resolve_entry(None).await {
            let mut slot = managed.inner.lock().await;
            if slot.decompile_cache_rev != slot.mutation_rev {
                slot.decompile_cache.clear();
                slot.decompile_cache_rev = slot.mutation_rev;
            }
            if let Some(pos) = slot.decompile_cache.iter().position(|(k, _)| k == &key) {
                slot.decompile_cache.remove(pos);
            }
            slot.decompile_cache.push((key, value));
            while slot.decompile_cache.len() > MAX_DECOMPILE_CACHE_ENTRIES {
                slot.decompile_cache.remove(0);
            }
        }
    }

    /// Execute one or more validated read-only SQL statements against the
    /// active (or scoped) session's lazily populated SQLite WAL mirror.
    ///
    /// # Errors
    /// Returns [`RizinError::NoFileOpen`], [`RizinError::SessionClosed`],
    /// [`RizinError::NotPermitted`], [`RizinError::InvalidArgument`],
    /// [`RizinError::Cancelled`], or [`RizinError::Io`].
    #[cfg(feature = "sqlite")]
    pub async fn sql_query(
        &self,
        statements: &[String],
        max_rows: usize,
        refresh: bool,
        format_hex: bool,
    ) -> Result<Value, RizinError> {
        for stmt in statements {
            crate::sqlite::validate_readonly_statement(stmt)?;
        }
        let Some(managed) = self.resolve_entry(None).await? else {
            return Err(RizinError::NoFileOpen);
        };
        let mut slot = managed.inner.lock().await;
        if slot.session.as_ref().is_none() {
            return Err(RizinError::NoFileOpen);
        }
        if slot.session.as_ref().is_some_and(|s| !s.backend.is_alive()) {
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

        let needed = crate::sqlite::extract_referenced_tables(statements);
        let rev = slot.mutation_rev;
        let cancel = Self::current_scoped_cancel();
        if slot.sqlite.is_none() {
            slot.sqlite = Some(crate::sqlite::SqliteMirror::create(rev)?);
        }
        let (sync_res, alive, db_path) = {
            let Slot {
                session, sqlite, ..
            } = &mut *slot;
            let sess = session.as_ref().expect("checked above");
            let mirror = sqlite.as_mut().expect("initialized above");
            let res = mirror
                .sync_tables(&sess.backend, rev, refresh, &needed, cancel.as_ref())
                .await;
            let alive = sess.backend.is_alive();
            (res, alive, mirror.path().to_path_buf())
        };
        if !alive {
            let reason = match &sync_res {
                Err(e) => e.to_string(),
                Ok(()) => RizinError::SessionClosed.to_string(),
            };
            slot.end(reason.clone());
            managed.mark_meta_dead();
            let jfile = slot.journal_file.clone();
            let journal = slot.journal.clone();
            drop(slot);
            self.mark_dead_in_pool(&managed.id, reason, jfile, journal)
                .await;
            return Err(match sync_res {
                Err(e) => e,
                Ok(()) => RizinError::SessionClosed,
            });
        }
        sync_res?;

        let stmts = statements.to_vec();
        tokio::task::spawn_blocking(move || {
            crate::sqlite::run_readonly_queries(&db_path, &stmts, max_rows, format_hex, cancel)
        })
        .await
        .map_err(|e| RizinError::Io(format!("sqlite query task failed: {e}")))?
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
                project: None,
                journal_path: None,
                write: false,
                analysis: None,
                lease_count: 0,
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
                project: None,
                journal_path: None,
                write: false,
                analysis: None,
                lease_count: 0,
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
                project: None,
                journal_path: None,
                write: false,
                analysis: None,
                lease_count: 0,
                ended: Some(reason),
            });
        }
        match slot.session.as_ref() {
            Some(s) => Ok(SessionState {
                open: true,
                session_id: Some(managed.id.clone()),
                file: Some(s.file.clone()),
                project: s.project.clone(),
                journal_path: slot
                    .journal_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                write: s.write,
                analysis: Some(s.analysis),
                lease_count: slot.leases.len(),
                ended: None,
            }),
            None => Ok(SessionState {
                open: false,
                session_id: None,
                file: None,
                project: None,
                journal_path: None,
                write: false,
                analysis: None,
                lease_count: 0,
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

    /// Return the cached flattened `?+j` command tree for `session_id` (or the
    /// scoped/active session), fetching it from Rizin on first access.
    ///
    /// # Errors
    /// Returns [`RizinError::NotPermitted`] on Rizin versions prior to 0.10
    /// that lack `?+j`, or any session/transport error.
    pub async fn command_tree_in(
        &self,
        session_id: Option<&str>,
    ) -> Result<Arc<Vec<Value>>, RizinError> {
        let Some(managed) = self.resolve_entry(session_id).await? else {
            return Err(RizinError::NoFileOpen);
        };
        let mut slot = managed.inner.lock().await;
        if let Some(tree) = slot.command_tree.as_ref() {
            return Ok(tree.clone());
        }
        let Some(session) = slot.session.as_ref() else {
            return Err(RizinError::NoFileOpen);
        };
        if !session.backend.is_alive() {
            return Err(RizinError::SessionClosed);
        }
        let cancel = Self::current_scoped_cancel();
        let out = session
            .backend
            .exec_cancellable("?+j", cancel.as_ref())
            .await?;
        let checked = match check("?+j", out) {
            Ok(out) => out,
            Err(RizinError::CommandFailed {
                status: CmdStatus::NonExistingCmd | CmdStatus::Failed,
                ..
            }) => {
                return Err(RizinError::NotPermitted(
                    "live command reference (`?+j`) requires Rizin 0.10 or newer".into(),
                ));
            }
            Err(e) => return Err(e),
        };
        let parsed = match parse_json("?+j", &checked) {
            Ok(v) => v,
            Err(RizinError::EmptyJson { .. }) => {
                return Err(RizinError::NotPermitted(
                    "live command reference (`?+j`) requires Rizin 0.10 or newer".into(),
                ));
            }
            Err(e) => return Err(e),
        };
        let flat = Arc::new(crate::util::flatten_command_tree(&parsed));
        slot.command_tree = Some(flat.clone());
        Ok(flat)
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
        let cancel = Self::current_scoped_cancel();
        self.exec_in_cancellable(session_id, cmd, cancel.as_ref())
            .await
    }

    /// Run a command against `session_id` (or the scoped/active session),
    /// honoring cooperative cancellation via `cancel`.
    ///
    /// # Errors
    /// As [`Self::exec_in`], plus [`RizinError::Cancelled`] when `cancel`
    /// fires.
    pub async fn exec_in_cancellable(
        &self,
        session_id: Option<&str>,
        cmd: &str,
        cancel: Option<&CancellationToken>,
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
        let result = session.backend.exec_cancellable(cmd, cancel).await;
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
    /// output. Uses native `cmdj` on `Transport::Rpc` to avoid double-parsing.
    ///
    /// # Errors
    /// As [`Self::cmd_in`], plus [`RizinError::EmptyJson`] or
    /// [`RizinError::Json`].
    pub async fn cmdj_in(&self, session_id: Option<&str>, cmd: &str) -> Result<Value, RizinError> {
        let cancel = self.current_cancel_token();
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
        let result = session.backend.cmdj_cancellable(cmd, cancel.as_ref()).await;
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

    /// Read raw bytes at a numeric address via native RPC `io.read` when the
    /// active backend supports it. Returns `Ok(None)` when the backend does
    /// not expose native binary I/O (caller should fall back to `p8`).
    pub async fn try_io_read(
        &self,
        session_id: Option<&str>,
        addr: u64,
        size: usize,
    ) -> Result<Option<Vec<u8>>, RizinError> {
        Ok(self
            .try_io_read_mapped(session_id, addr, size)
            .await?
            .map(|r| r.data))
    }

    /// Read raw bytes and IO mapping telemetry at a numeric address via native
    /// RPC `io.read` when supported. Returns `Ok(None)` when unsupported.
    pub async fn try_io_read_mapped(
        &self,
        session_id: Option<&str>,
        addr: u64,
        size: usize,
    ) -> Result<Option<crate::rpc::RpcIoRead>, RizinError> {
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
        let Some(result) = session.backend.io_read_mapped(addr, size).await else {
            return Ok(None);
        };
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
        result.map(Some)
    }

    /// Write raw bytes at a numeric address via native RPC `io.write` when the
    /// active backend supports it. Returns `Ok(false)` when unsupported.
    pub async fn try_io_write(
        &self,
        session_id: Option<&str>,
        addr: u64,
        data: &[u8],
    ) -> Result<bool, RizinError> {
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
        let Some(result) = session.backend.io_write(addr, data).await else {
            return Ok(false);
        };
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
        result.map(|()| true)
    }

    /// Run a JSON command against the active (or scoped) session and parse its
    /// output.
    ///
    /// # Errors
    /// As [`Self::cmdj_in`].
    pub async fn cmdj(&self, cmd: &str) -> Result<Value, RizinError> {
        self.cmdj_in(None, cmd).await
    }

    /// Run a JSON command against the active (or scoped) session returning its
    /// raw [`CmdOutput`] and any natively parsed JSON payload from `Backend::Rpc`,
    /// without converting non-OK statuses into errors.
    pub async fn cmdj_raw(&self, cmd: &str) -> Result<(CmdOutput, Option<Value>), RizinError> {
        let cancel = self.current_cancel_token();
        let Some(managed) = self.resolve_entry(None).await? else {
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
        let result = session
            .backend
            .cmdj_raw_cancellable(cmd, cancel.as_ref())
            .await;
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

    /// Run a JSON listing command against the active (or scoped) session with
    /// server-side `offset`/`limit` pagination and `rizin.chunk` streaming when
    /// supported by `Transport::Rpc`.
    pub async fn cmdj_paged(
        &self,
        cmd: &str,
        page: crate::output::Page,
    ) -> Result<crate::backend::PagedCmdj, RizinError> {
        let cancel = self.current_cancel_token();
        let Some(managed) = self.resolve_entry(None).await? else {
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
        let result = session.backend.cmdj_paged(cmd, page, cancel.as_ref()).await;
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

    /// Execute multiple commands in order against the active (or scoped)
    /// session, using native JSON-RPC `batch` in a single round-trip on
    /// `Transport::Rpc` when supported.
    pub async fn exec_batch(
        &self,
        cmds: &[String],
        stop_on_error: bool,
    ) -> Result<Vec<CmdOutput>, RizinError> {
        let Some(managed) = self.resolve_entry(None).await? else {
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
        let result = session.backend.exec_batch(cmds, stop_on_error).await;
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
}

fn build_spawn_extra_args(
    write: bool,
    arch: Option<&str>,
    bits: Option<u32>,
    base_addr: Option<u64>,
) -> Vec<String> {
    let mut extra: Vec<String> = vec!["-e".to_string(), "bin.relocs=true".to_string()];
    if write {
        extra.push("-w".to_string());
    }
    if let Some(a) = arch {
        extra.push("-a".to_string());
        extra.push(a.to_string());
    }
    if let Some(b) = bits {
        extra.push("-b".to_string());
        extra.push(b.to_string());
    }
    if let Some(addr) = base_addr {
        extra.push(if arch.is_some() { "-m" } else { "-B" }.to_string());
        extra.push(format!("0x{addr:x}"));
    }
    extra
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
        let err = mgr.close_session(Some("s999"), None, false, false).await;
        assert!(matches!(err, Err(RizinError::InvalidArgument { .. })));
        let err = mgr
            .scope_session(Some("s999".into()), async { mgr.journal().await })
            .await;
        assert!(matches!(err, Err(RizinError::InvalidArgument { .. })));
        // Whitespace/empty session_id normalizes to active session (no file open).
        assert!(mgr.state_for(Some("   ")).await.is_ok());
        assert!(
            mgr.close_session(Some(""), None, false, false)
                .await
                .is_ok()
        );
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
        // Project path outside --allowed-root is rejected.
        let err = confined
            .open_with_options(
                "malloc://16",
                OpenOptions {
                    analysis: Some(AnalysisLevel::None),
                    project: Some(outside.join("escape.rzdb").to_string_lossy().into_owned()),
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(err, Err(RizinError::NotPermitted(_))));

        // Plain-text `.rzdb` referencing disallowed URIs or outside files is
        // rejected before `Po` executes.
        let file_out_uri = format!("file://{}", outside.display());
        let plain_out_uri = outside.to_string_lossy();
        for (name, target_uri) in [
            ("dbg.rzdb", "dbg:///bin/sh"),
            ("http.rzdb", "http://127.0.0.1/payload"),
            ("file_out.rzdb", file_out_uri.as_str()),
            ("plain_out.rzdb", plain_out_uri.as_ref()),
        ] {
            let proj = allowed.join(name);
            std::fs::write(
                &proj,
                format!("type=rizin rz-db project\n/core/file\nraw={target_uri}\n"),
            )
            .unwrap();
            let err = confined
                .validate_project_file_pre_open(&proj.to_string_lossy())
                .unwrap_err();
            assert!(
                matches!(err, RizinError::NotPermitted(_)),
                "{name} ({target_uri}): {err:?}"
            );
        }
        // Even without --allowed-root, dbg:// in `.rzdb` requires --allow-debug
        // and network schemes fail under --no-raw.
        let dbg_proj = allowed.join("dbg.rzdb");
        assert!(matches!(
            locked.validate_project_file_pre_open(&dbg_proj.to_string_lossy()),
            Err(RizinError::NotPermitted(_))
        ));
        let http_proj = allowed.join("http.rzdb");
        assert!(matches!(
            locked.validate_project_file_pre_open(&http_proj.to_string_lossy()),
            Err(RizinError::NotPermitted(_))
        ));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn analysis_level_rank_is_strictly_monotonic() {
        assert!(AnalysisLevel::None.rank() < AnalysisLevel::Basic.rank());
        assert!(AnalysisLevel::Basic.rank() < AnalysisLevel::Full.rank());
        assert!(AnalysisLevel::Full.rank() < AnalysisLevel::Experimental.rank());
    }

    #[tokio::test]
    async fn overwrite_requires_allow_write_and_target_path() {
        let ro_mgr = SessionManager::new(ServerConfig::default());
        let err = ro_mgr
            .open_with_options(
                "malloc://16",
                OpenOptions {
                    analysis: Some(AnalysisLevel::None),
                    project: Some("analysis.rzdb".into()),
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(err, Err(RizinError::NotPermitted(_))));

        let rw_mgr = SessionManager::new(ServerConfig {
            allow_write: true,
            ..Default::default()
        });
        let err2 = rw_mgr
            .open_with_options(
                "malloc://16",
                OpenOptions {
                    analysis: Some(AnalysisLevel::None),
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(err2, Err(RizinError::InvalidArgument { .. })));
    }

    #[tokio::test]
    async fn reuse_upgrades_analysis_and_overwrite_replaces_stale_project() {
        if std::process::Command::new("rizin")
            .arg("-v")
            .output()
            .is_err()
        {
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "rizin-mcp-upgrade-overwrite-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let proj = base.join("stage.rzdb");
        let journal = base.join("stage.rz");
        let proj_str = proj.to_string_lossy().into_owned();
        let journal_str = journal.to_string_lossy().into_owned();

        let mgr = SessionManager::new(ServerConfig {
            allow_write: true,
            allowed_roots: vec![base.clone()],
            ..Default::default()
        });

        // 1. Open with AnalysisLevel::None, then reuse without upgrade -> stays None.
        let o1 = mgr
            .open_with_options(
                "malloc://64",
                OpenOptions {
                    analysis: Some(AnalysisLevel::None),
                    upgrade_on_reuse: false,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(o1.analysis, AnalysisLevel::None);

        let o2 = mgr
            .open_with_options(
                "malloc://64",
                OpenOptions {
                    analysis: Some(AnalysisLevel::Basic),
                    upgrade_on_reuse: false,
                    reuse: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(o2.reused);
        assert_eq!(o2.session_id, o1.session_id);
        assert_eq!(o2.analysis, AnalysisLevel::None);

        // 2. Reuse with explicit upgrade_on_reuse=true + AnalysisLevel::Basic -> upgrades in place.
        let o3 = mgr
            .open_with_options(
                "malloc://64",
                OpenOptions {
                    analysis: Some(AnalysisLevel::Basic),
                    upgrade_on_reuse: true,
                    reuse: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(o3.reused);
        assert_eq!(o3.session_id, o1.session_id);
        assert_eq!(o3.analysis, AnalysisLevel::Basic);
        assert!(o3.analysis_error.is_none());

        // 3. Overwrite removes stale .rzdb/.rz on disk instead of loading via Po.
        std::fs::write(&proj, b"corrupt-stale-project-bytes").unwrap();
        std::fs::write(&journal, b"afn stale_fn @ 0x0\n").unwrap();
        let o4 = mgr
            .open_with_options(
                "malloc://64",
                OpenOptions {
                    analysis: Some(AnalysisLevel::Basic),
                    project: Some(proj_str),
                    journal_path: Some(journal_str),
                    overwrite: true,
                    reuse: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(!o4.reused);
        assert!(
            !proj.exists(),
            "stale project file must be removed on overwrite"
        );
        assert!(
            !journal.exists(),
            "stale journal file must be removed on overwrite"
        );

        let _ = mgr.close().await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(all(unix, feature = "sqlite"))]
    #[tokio::test]
    async fn sql_query_surfaces_backend_crash_and_evicts_dead_session() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "rizin-mcp-sql-crash-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake_rizin_sql_crash.sh");
        // Succeeds on startup, config, and `ij`, then crashes (EOF) on `aflj`.
        std::fs::write(
            &script,
            r#"#!/bin/sh
printf '\0'
while IFS= read -r cmd; do
  if [ "$cmd" = "_sj" ]; then
    printf '{"status":"OK"}\0'
    continue
  fi
  case "$cmd" in
    ij)
      printf '{"core":{"file":"mock"},"bin":{"bits":64}}\0'
      ;;
    aflj)
      exit 1
      ;;
    *)
      printf '\0'
      ;;
  esac
done
"#,
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mgr = SessionManager::new(ServerConfig {
            transport: Transport::Pipe,
            rizin_binary: script.to_string_lossy().into_owned(),
            startup_timeout: std::time::Duration::from_secs(5),
            command_timeout: std::time::Duration::from_secs(5),
            ..Default::default()
        });
        mgr.open("malloc://64", AnalysisLevel::None, false)
            .await
            .expect("open mock session");
        assert_eq!(mgr.list_sessions().await.len(), 1);

        let err = mgr
            .sql_query(
                &["SELECT addr, name, is_lib FROM functions".into()],
                50,
                false,
                true,
            )
            .await
            .expect_err("backend crash during sql_query must return error, not 0 rows");
        assert!(
            matches!(err, RizinError::Io(_) | RizinError::SessionClosed),
            "expected backend error, got {err:?}"
        );
        assert!(
            mgr.list_sessions().await.is_empty(),
            "dead session must be removed from pool after sql_query failure"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Session lifecycle: opening files, tracking the active Rizin process, and
//! serialising command access through it.

use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::backend::{Backend, check, parse_json};
use crate::config::{ServerConfig, Transport};
use crate::error::RizinError;
use crate::pipe::RizinPipe;
#[cfg(feature = "api")]
use crate::rzcore::RizinCore;
use crate::status::CmdOutput;

/// The `open_file` path that opens a session without a file.
pub const EMPTY_SESSION: &str = "-";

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

/// Largest sample [`SessionManager::open_bytes`] accepts.
pub const MAX_DATA_BYTES: usize = 64 << 20;

/// A file created for the session and deleted with it.
struct TempFile(PathBuf);

impl TempFile {
    /// Write `bytes` to a new private file named after `name`.
    fn create(name: &str, bytes: &[u8]) -> Result<Self, RizinError> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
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

/// Owns the (at most one) active Rizin session and brokers access to it.
///
/// Commands are serialised by holding the session lock for the duration of each
/// command, so multiple concurrent tool calls queue rather than race. This is
/// also what keeps the in-process API backend safe, since Rizin's global state
/// must never be touched from two threads at once.
pub struct SessionManager {
    config: ServerConfig,
    inner: Mutex<Slot>,
}

/// The session, if any, and why the last one ended on its own.
#[derive(Default)]
struct Slot {
    session: Option<Session>,
    ended: Option<String>,
    /// The file the journal belongs to.
    journal_file: Option<String>,
    /// The state-changing commands run through the tools since the file was
    /// opened. Kept past a close, so the work can still be exported.
    journal: Vec<String>,
}

impl Slot {
    /// Drop a session that is no longer usable, remembering why.
    fn end(&mut self, reason: String) {
        self.session = None;
        self.ended = Some(reason);
    }
}

/// Information returned after successfully opening a file.
#[derive(Debug, Clone, Serialize)]
pub struct OpenInfo {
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

/// A snapshot of the current session state.
#[derive(Debug, Clone, Serialize)]
pub struct SessionState {
    /// Whether a file is currently open.
    pub open: bool,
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

impl SessionManager {
    /// Create a manager with no open session.
    pub fn new(config: ServerConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(Slot::default()),
        }
    }

    /// Access the configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Open `path` (a filesystem path or Rizin URI, or `-` for an empty
    /// session), optionally enabling write mode, and run the requested analysis
    /// level. Replaces any current session (closing the previous backend).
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
        self.open_with(path, analysis, write, None).await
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
        if bytes.is_empty() || bytes.len() > MAX_DATA_BYTES {
            return Err(RizinError::InvalidArgument {
                arg: format!("{} bytes", bytes.len()),
                reason: format!("data must hold 1 to {MAX_DATA_BYTES} bytes"),
            });
        }
        if write && !self.config.allow_write {
            return Err(RizinError::NotPermitted(
                "write mode is disabled; start the server with --allow-write".into(),
            ));
        }
        let data = TempFile::create(name, bytes)?;
        let path = data.0.to_string_lossy().into_owned();
        self.open_with(&path, analysis, write, Some(data)).await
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

    async fn open_with(
        &self,
        path: &str,
        analysis: AnalysisLevel,
        write: bool,
        data: Option<TempFile>,
    ) -> Result<OpenInfo, RizinError> {
        if write && !self.config.allow_write {
            return Err(RizinError::NotPermitted(
                "write mode is disabled; start the server with --allow-write".into(),
            ));
        }
        self.validate_open_target(path, data.is_some())?;

        // Hold the session lock across teardown, backend spawn, and initial
        // analysis so concurrent `open_file`/`open_data` calls cannot race and
        // at most one backend is ever live at a time. This matters for the
        // in-process API backend, where Rizin's global state does not tolerate
        // two cores at once; the synchronous `Drop` ensures the old core is
        // fully freed before the new one is created. (A consequence is that a
        // failed open leaves nothing open, rather than preserving the previous
        // session.)
        let mut slot = self.inner.lock().await;
        slot.ended = None;
        slot.session = None;

        let backend = self.spawn_backend(path, write).await?;
        if let Some(dir) = &self.config.sigdb_path {
            let cmd = format!("e flirt.sigdb.path={}", crate::util::quote_arg(dir)?);
            check(&cmd, backend.exec(&cmd).await?)?;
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
        let info = backend.cmdj("ij").await.unwrap_or(Value::Null);

        let session = Session {
            backend,
            file: path.to_string(),
            write,
            analysis,
            _data: data,
        };

        *slot = Slot {
            session: Some(session),
            ended: None,
            journal_file: Some(path.to_string()),
            journal: Vec::new(),
        };

        Ok(OpenInfo {
            file: path.to_string(),
            write,
            analysis,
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

    /// Close the current session, if any. Returns whether one was open.
    pub async fn close(&self) -> bool {
        let mut slot = self.inner.lock().await;
        slot.ended = None;
        slot.session.take().is_some()
    }

    /// Record a command that changed the analysis or the bytes, for
    /// [`Self::journal`].
    pub async fn record(&self, cmd: String) {
        self.inner.lock().await.journal.push(cmd);
    }

    /// The file of the last opened session and the state-changing commands
    /// recorded for it, in order.
    pub async fn journal(&self) -> (Option<String>, Vec<String>) {
        let slot = self.inner.lock().await;
        (slot.journal_file.clone(), slot.journal.clone())
    }

    /// A snapshot of the current session state. A session that died (e.g.
    /// killed after a command timeout) is reported closed, with the reason.
    pub async fn state(&self) -> SessionState {
        let mut slot = self.inner.lock().await;
        if slot.session.as_ref().is_some_and(|s| !s.backend.is_alive()) {
            slot.end(RizinError::SessionClosed.to_string());
        }
        match slot.session.as_ref() {
            Some(s) => SessionState {
                open: true,
                file: Some(s.file.clone()),
                write: s.write,
                analysis: Some(s.analysis),
                ended: None,
            },
            None => SessionState {
                open: false,
                file: None,
                write: false,
                analysis: None,
                ended: slot.ended.clone(),
            },
        }
    }

    /// Run a command against the current session and return its output,
    /// status, and diagnostics; a failure reported by Rizin is not an error.
    ///
    /// The session lock is held for the duration of the command, which
    /// serialises access (and keeps the in-process backend safe). A session
    /// that dies meanwhile (timeout, broken pipe) is cleared, and the reason
    /// kept for [`Self::state`].
    ///
    /// # Errors
    /// [`RizinError::NoFileOpen`] if nothing is open, [`RizinError::SessionClosed`]
    /// if the backend has died, plus any transport error.
    pub async fn exec(&self, cmd: &str) -> Result<CmdOutput, RizinError> {
        let mut slot = self.inner.lock().await;
        let Some(session) = slot.session.as_ref() else {
            return Err(RizinError::NoFileOpen);
        };
        if !session.backend.is_alive() {
            slot.end(RizinError::SessionClosed.to_string());
            return Err(RizinError::SessionClosed);
        }
        let result = session.backend.exec(cmd).await;
        if !session.backend.is_alive() {
            let reason = match &result {
                Err(e) => e.to_string(),
                Ok(_) => RizinError::SessionClosed.to_string(),
            };
            slot.end(reason);
        }
        result
    }

    /// Run a command against the current session and return its text output.
    ///
    /// # Errors
    /// As [`Self::exec`], plus [`RizinError::CommandFailed`] if Rizin reports a
    /// failure.
    pub async fn cmd(&self, cmd: &str) -> Result<String, RizinError> {
        Ok(check(cmd, self.exec(cmd).await?)?.output)
    }

    /// Run a JSON command against the current session and parse its output.
    ///
    /// # Errors
    /// As [`Self::cmd`], plus [`RizinError::EmptyJson`] or
    /// [`RizinError::Json`] if there is no JSON to parse.
    pub async fn cmdj(&self, cmd: &str) -> Result<Value, RizinError> {
        let out = check(cmd, self.exec(cmd).await?)?;
        parse_json(cmd, &out)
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

// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Low-level asynchronous Rizin JSON-RPC 2.0 client (`rizin --rpc`).
//!
//! A [`RizinRpc`] owns a spawned `rizin -N -q --rpc [extra...] <target>`
//! process and communicates with it over LSP `Content-Length` framed
//! JSON-RPC 2.0 messages on `stdin`/`stdout`.
//!
//! Compared to [`crate::pipe::RizinPipe`] (`-q0` NUL-delimited framing):
//!
//! * `rizin --rpc` isolates its RPC `stdout` file descriptor from stray plugin
//!   writes (`dup` + `dup2(2, 1)`), preventing stream desynchronization.
//! * Command status (`status`/`status_str`), `timed_out`, `diagnostics`, and
//!   structured command `suggestion`s arrive in a single round-trip (no 2nd
//!   `_sj` query).
//! * `cmdj` validates RFC 8259 JSON server-side and embeds native JSON `data`.
//! * `batch` executes up to 256 commands per round-trip.
//! * `io.read` / `io.write` transfer binary buffers via RFC 4648 base64
//!   (NUL-safe, up to 1 MiB per call).
//! * Cooperative `cmd.timeout` aborts leave the session open and reusable
//!   instead of killing the subprocess.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::error::RizinError;
use crate::pipe::validate_command;
use crate::status::{CmdOutput, CmdStatus, clean_messages};

/// Grace period after sending `SIGINT` to a running `rizin --rpc` subprocess
/// before escalating to `SIGKILL`.
const INTERRUPT_GRACE: Duration = Duration::from_secs(2);

/// Extra wall-clock slack above cooperative `cmd.timeout` so in-process
/// timeouts (including `rz-ghidra` cooperative aborts) finish cleanly before
/// the hard process-kill watchdog fires.
const COOPERATIVE_TIMEOUT_SLACK: Duration = Duration::from_secs(2);

/// Maximum incoming LSP frame payload accepted from `rizin --rpc` (64 MiB).
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Maximum bytes per `io.read` / `io.write` RPC call (matches Rizin's 1 MiB cap).
pub const RPC_MAX_IO_BYTES: usize = 1024 * 1024;

/// Maximum commands per `batch` RPC call (matches Rizin's 256-cmd cap).
pub const RPC_MAX_BATCH_CMDS: usize = 256;

/// Upper bound on raw stderr buffered per request.
const STDERR_LIMIT: usize = 64 * 1024;

/// Server capabilities and hardening telemetry reported by `ping`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcCapabilities {
    /// Rizin version string reported by `ping`.
    pub version: String,
    /// Value of `cfg.shell` reported by `ping` (`None` on older `--rpc`).
    pub shell_enabled: Option<bool>,
    /// Value of `cfg.headless` reported by `ping`.
    pub headless: Option<bool>,
    /// Value of `scr.maxbuf` reported by `ping`.
    pub maxbuf: Option<i64>,
    /// Whether `batch` / `rizin.batch` is supported.
    pub batch: bool,
    /// Whether `io.read` / `rizin.io.read` is supported.
    pub io_read: bool,
    /// Whether `io.write` / `rizin.io.write` is supported.
    pub io_write: bool,
    /// Whether per-request `timeout` param is supported.
    pub timeout: bool,
    /// Whether per-request `diagnostics` param is supported.
    pub diagnostics: bool,
    /// Whether structured `suggestion` objects are emitted on errors.
    pub suggestions: bool,
    /// Whether `cmdj` supports server-side `offset`/`limit`/`fields`/element-boundary `max_bytes`.
    pub cmdj_paginate: bool,
    /// Whether `cmd`/`cmdj` supports `stream: true` (`rizin.chunk` notifications).
    pub stream: bool,
}

impl RpcCapabilities {
    fn from_ping_result(result: &Value) -> Self {
        let version = result
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let shell_enabled = result.get("shell_enabled").and_then(Value::as_bool);
        let headless = result.get("headless").and_then(Value::as_bool);
        let maxbuf = result.get("maxbuf").and_then(Value::as_i64);
        let caps: HashSet<&str> = result
            .get("capabilities")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        Self {
            version,
            shell_enabled,
            headless,
            maxbuf,
            batch: caps.contains("batch"),
            io_read: caps.contains("io.read"),
            io_write: caps.contains("io.write"),
            timeout: caps.contains("timeout"),
            diagnostics: caps.contains("diagnostics"),
            suggestions: caps.contains("suggestions"),
            cmdj_paginate: caps.contains("cmdj.paginate"),
            stream: caps.contains("stream"),
        }
    }
}

/// Pagination metadata returned by `cmdj` when array slicing or element-boundary
/// truncation is active.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcPageInfo {
    /// 0-based start index requested.
    pub offset: u64,
    /// Total number of elements in the source JSON array.
    pub total: u64,
    /// Number of elements returned in this response (or streamed chunks).
    pub returned: u64,
    /// Whether more elements remain after this page.
    pub has_more: bool,
    /// Next 0-based offset to pass for the following page.
    pub next_offset: u64,
}

impl RpcPageInfo {
    fn from_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            offset: obj.get("offset").and_then(Value::as_u64).unwrap_or(0),
            total: obj.get("total").and_then(Value::as_u64).unwrap_or(0),
            returned: obj.get("returned").and_then(Value::as_u64).unwrap_or(0),
            has_more: obj
                .get("has_more")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            next_offset: obj.get("next_offset").and_then(Value::as_u64).unwrap_or(0),
        })
    }
}

/// Optional server-side pagination, field projection, and streaming controls
/// for `cmdj` requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcCmdjOptions {
    /// 0-based start index into a top-level JSON array.
    pub offset: Option<u64>,
    /// Maximum number of elements to return from a top-level JSON array.
    pub limit: Option<u64>,
    /// Optional object key projection list (up to 64 keys).
    pub fields: Option<Vec<String>>,
    /// Element-boundary byte budget (keeps `json_valid: true` on arrays).
    pub max_bytes: Option<u64>,
    /// Stream response in `rizin.chunk` notifications to avoid monolithic frames.
    pub stream: bool,
    /// Optional per-chunk byte target when `stream` is true (1 KiB..4 MiB).
    pub chunk_bytes: Option<usize>,
}

/// Output of a native `cmdj` JSON-RPC call.
#[derive(Clone, Debug)]
pub struct RpcCmdjOutput {
    /// Parsed JSON payload when `json_valid == true`.
    pub data: Option<Value>,
    /// Underlying command text/status/diagnostics (used for errors and fallback).
    pub cmd_output: CmdOutput,
    /// Pagination metadata when array slicing/truncation/streaming was active.
    pub page: Option<RpcPageInfo>,
    /// Whether the response was truncated by `limit` or `max_bytes`.
    pub truncated: bool,
    /// Original un-truncated output byte size when reported by the server.
    pub total_bytes: Option<u64>,
    /// Whether the payload arrived via `rizin.chunk` notifications.
    pub streamed: bool,
    /// Number of `rizin.chunk` notifications received.
    pub chunks: u64,
}

/// Output of a native `io.read` JSON-RPC call, preserving Rizin's `mapped`
/// indicator alongside the raw bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcIoRead {
    /// Raw bytes returned by `rz_io_read_at_mapped`.
    pub data: Vec<u8>,
    /// Whether the requested range was mapped in IO (`None` if omitted by server).
    pub mapped: Option<bool>,
}

/// Internal request routed to the `rizin-rpc` worker thread.
enum RpcRequest {
    Cmd {
        cmd: String,
        timeout_secs: Option<u64>,
        max_bytes: Option<u64>,
        stream: bool,
        chunk_bytes: Option<usize>,
        reply: oneshot::Sender<Result<CmdOutput, RizinError>>,
    },
    Cmdj {
        cmd: String,
        timeout_secs: Option<u64>,
        options: RpcCmdjOptions,
        reply: oneshot::Sender<Result<RpcCmdjOutput, RizinError>>,
    },
    Batch {
        cmds: Vec<String>,
        stop_on_error: bool,
        timeout_secs: Option<u64>,
        reply: oneshot::Sender<Result<Vec<CmdOutput>, RizinError>>,
    },
    IoRead {
        addr: u64,
        size: usize,
        reply: oneshot::Sender<Result<RpcIoRead, RizinError>>,
    },
    IoWrite {
        addr: u64,
        data: Vec<u8>,
        reply: oneshot::Sender<Result<(), RizinError>>,
    },
    Quit,
}

/// An asynchronous handle to a running `rizin --rpc` process.
pub struct RizinRpc {
    tx: mpsc::UnboundedSender<RpcRequest>,
    child: Mutex<Child>,
    alive: AtomicBool,
    cmd_timeout: Duration,
    caps: RpcCapabilities,
    // Detached on drop like RizinPipe.
    _join: JoinHandle<()>,
}

impl RizinRpc {
    /// Spawn `rizin -N -q [--no-shell] --rpc [extra_args...] [target]` and
    /// complete the `ping` handshake.
    ///
    /// # Errors
    /// Returns an error if the process cannot be spawned, Rizin does not
    /// support `--rpc`, target opening fails, `--no-shell` verification fails,
    /// or startup exceeds `startup_timeout`.
    pub async fn spawn(
        binary: &str,
        target: Option<&str>,
        extra_args: &[String],
        no_shell: bool,
        startup_timeout: Duration,
        cmd_timeout: Duration,
    ) -> Result<Self, RizinError> {
        let mut command = Command::new(binary);
        command.arg("-N").arg("-q");
        if no_shell {
            command.arg("--no-shell");
        }
        command
            .arg("--rpc")
            .args(extra_args)
            .args(target)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if cfg!(unix) {
                Stdio::piped()
            } else {
                Stdio::inherit()
            });

        let mut child = command.spawn().map_err(|source| RizinError::Spawn {
            binary: binary.to_string(),
            source,
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RizinError::Io("child process has no stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RizinError::Io("child process has no stdout".into()))?;
        let stderr = child.stderr.take();
        let target_owned = target.map(str::to_string);

        let (tx, rx) = mpsc::unbounded_channel::<RpcRequest>();
        let (ready_tx, ready_rx) = oneshot::channel::<Result<RpcCapabilities, RizinError>>();

        let join = std::thread::Builder::new()
            .name("rizin-rpc".into())
            .spawn(move || {
                worker_loop(
                    stdin,
                    RpcIo::new(stdout, stderr),
                    target_owned,
                    no_shell,
                    ready_tx,
                    rx,
                )
            })
            .map_err(|e| RizinError::Io(format!("failed to spawn rpc worker thread: {e}")))?;

        match tokio::time::timeout(startup_timeout, ready_rx).await {
            Ok(Ok(Ok(caps))) => {
                tracing::info!(
                    version = %caps.version,
                    shell_enabled = ?caps.shell_enabled,
                    headless = ?caps.headless,
                    maxbuf = ?caps.maxbuf,
                    batch = caps.batch,
                    io_read = caps.io_read,
                    timeout = caps.timeout,
                    diagnostics = caps.diagnostics,
                    "connected to rizin --rpc"
                );
                Ok(Self {
                    tx,
                    child: Mutex::new(child),
                    alive: AtomicBool::new(true),
                    cmd_timeout,
                    caps,
                    _join: join,
                })
            }
            Ok(Ok(Err(e))) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(e)
            }
            Ok(Err(_canceled)) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(RizinError::WorkerGone)
            }
            Err(_elapsed) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(RizinError::StartupTimeout {
                    secs: startup_timeout.as_secs(),
                })
            }
        }
    }

    /// Capabilities and hardening telemetry reported by the server `ping`.
    pub fn capabilities(&self) -> &RpcCapabilities {
        &self.caps
    }

    /// Whether the underlying `rizin --rpc` process is still usable.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// Send `SIGINT` to cooperatively abort an in-flight command.
    fn interrupt(&self) -> bool {
        #[cfg(unix)]
        {
            if let Ok(c) = self.child.lock() {
                let pid = c.id() as libc::pid_t;
                if pid > 0 {
                    // SAFETY: `pid` belongs to our live child process.
                    return unsafe { libc::kill(pid, libc::SIGINT) == 0 };
                }
            }
            false
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Terminate the subprocess and mark this RPC session dead.
    fn kill(&self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
        }
    }

    /// Timeout parameter passed to `rizin --rpc` (`cmd.timeout` in seconds).
    fn rpc_timeout_secs(&self) -> Option<u64> {
        if self.caps.timeout && self.cmd_timeout.as_secs() > 0 {
            Some(self.cmd_timeout.as_secs())
        } else {
            None
        }
    }

    /// Outer wall-clock watchdog deadline. When Rizin supports cooperative
    /// `cmd.timeout`, add [`COOPERATIVE_TIMEOUT_SLACK`] so cooperative aborts
    /// preserve the session rather than racing the hard kill.
    fn watchdog_duration(&self) -> Duration {
        if self.caps.timeout {
            self.cmd_timeout.saturating_add(COOPERATIVE_TIMEOUT_SLACK)
        } else {
            self.cmd_timeout
        }
    }

    /// Run a single command via JSON-RPC `cmd`.
    pub async fn exec(&self, cmd: &str) -> Result<CmdOutput, RizinError> {
        self.exec_cancellable(cmd, None).await
    }

    /// Run a single command via JSON-RPC `cmd`, honoring cooperative
    /// cancellation and per-request timeouts.
    pub async fn exec_cancellable(
        &self,
        cmd: &str,
        cancel: Option<&CancellationToken>,
    ) -> Result<CmdOutput, RizinError> {
        validate_command(cmd)?;
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(RizinError::Cancelled {
                cmd: cmd.to_string(),
            });
        }
        if !self.is_alive() {
            return Err(RizinError::SessionClosed);
        }

        let (reply, rx) = oneshot::channel();
        self.tx
            .send(RpcRequest::Cmd {
                cmd: cmd.to_string(),
                timeout_secs: self.rpc_timeout_secs(),
                max_bytes: None,
                stream: false,
                chunk_bytes: None,
                reply,
            })
            .map_err(|_| RizinError::WorkerGone)?;

        self.await_reply(cmd, rx, cancel).await
    }

    /// Run a single command via JSON-RPC `cmd` using `rizin.chunk` streaming
    /// (and optional `max_bytes` cap) so large text outputs avoid monolithic frames.
    pub async fn exec_streamed(
        &self,
        cmd: &str,
        chunk_bytes: Option<usize>,
        max_bytes: Option<u64>,
        cancel: Option<&CancellationToken>,
    ) -> Result<CmdOutput, RizinError> {
        validate_command(cmd)?;
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(RizinError::Cancelled {
                cmd: cmd.to_string(),
            });
        }
        if !self.is_alive() {
            return Err(RizinError::SessionClosed);
        }

        let (reply, rx) = oneshot::channel();
        self.tx
            .send(RpcRequest::Cmd {
                cmd: cmd.to_string(),
                timeout_secs: self.rpc_timeout_secs(),
                max_bytes,
                stream: self.caps.stream,
                chunk_bytes,
                reply,
            })
            .map_err(|_| RizinError::WorkerGone)?;

        self.await_reply(cmd, rx, cancel).await
    }

    /// Run a single JSON command via native JSON-RPC `cmdj` (server-side RFC
    /// 8259 validation and native JSON embedding without double-parsing).
    pub async fn cmdj_cancellable(
        &self,
        cmd: &str,
        cancel: Option<&CancellationToken>,
    ) -> Result<RpcCmdjOutput, RizinError> {
        self.cmdj_with_options(cmd, RpcCmdjOptions::default(), cancel)
            .await
    }

    /// Run a JSON command via native JSON-RPC `cmdj` with server-side array
    /// pagination (`offset`/`limit`), key `fields` projection, element-boundary
    /// `max_bytes`, and/or `rizin.chunk` streaming.
    pub async fn cmdj_with_options(
        &self,
        cmd: &str,
        options: RpcCmdjOptions,
        cancel: Option<&CancellationToken>,
    ) -> Result<RpcCmdjOutput, RizinError> {
        validate_command(cmd)?;
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(RizinError::Cancelled {
                cmd: cmd.to_string(),
            });
        }
        if !self.is_alive() {
            return Err(RizinError::SessionClosed);
        }

        let (reply, rx) = oneshot::channel();
        self.tx
            .send(RpcRequest::Cmdj {
                cmd: cmd.to_string(),
                timeout_secs: self.rpc_timeout_secs(),
                options,
                reply,
            })
            .map_err(|_| RizinError::WorkerGone)?;

        self.await_reply(cmd, rx, cancel).await
    }

    /// Run up to [`RPC_MAX_BATCH_CMDS`] commands in one JSON-RPC `batch` RTT.
    pub async fn exec_batch(
        &self,
        cmds: &[String],
        stop_on_error: bool,
    ) -> Result<Vec<CmdOutput>, RizinError> {
        for cmd in cmds {
            validate_command(cmd)?;
        }
        if !self.is_alive() {
            return Err(RizinError::SessionClosed);
        }
        if !self.caps.batch || cmds.is_empty() || cmds.len() > RPC_MAX_BATCH_CMDS {
            let mut out = Vec::with_capacity(cmds.len());
            for cmd in cmds {
                let res = self.exec(cmd).await?;
                let failed = res.status.is_failure();
                out.push(res);
                if stop_on_error && failed {
                    break;
                }
            }
            return Ok(out);
        }

        let (reply, rx) = oneshot::channel();
        self.tx
            .send(RpcRequest::Batch {
                cmds: cmds.to_vec(),
                stop_on_error,
                timeout_secs: self.rpc_timeout_secs(),
                reply,
            })
            .map_err(|_| RizinError::WorkerGone)?;

        let label = format!("batch({} cmds)", cmds.len());
        self.await_reply(&label, rx, None).await
    }

    /// Read `size` raw bytes (`1..=1 MiB`) at `addr` using native `io.read`.
    pub async fn io_read(&self, addr: u64, size: usize) -> Result<Vec<u8>, RizinError> {
        self.io_read_mapped(addr, size).await.map(|r| r.data)
    }

    /// Read `size` raw bytes (`1..=1 MiB`) at `addr` using native `io.read`,
    /// preserving the server's `mapped` flag alongside the bytes.
    pub async fn io_read_mapped(&self, addr: u64, size: usize) -> Result<RpcIoRead, RizinError> {
        if !self.is_alive() {
            return Err(RizinError::SessionClosed);
        }
        if size == 0 || size > RPC_MAX_IO_BYTES {
            return Err(RizinError::InvalidArgument {
                arg: size.to_string(),
                reason: format!("io.read size must be 1..={RPC_MAX_IO_BYTES}"),
            });
        }
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(RpcRequest::IoRead { addr, size, reply })
            .map_err(|_| RizinError::WorkerGone)?;

        let label = format!("io.read @ 0x{addr:x} ({size} bytes)");
        self.await_reply(&label, rx, None).await
    }

    /// Write raw bytes (`1..=1 MiB`) at `addr` using native `io.write`.
    pub async fn io_write(&self, addr: u64, data: &[u8]) -> Result<(), RizinError> {
        if !self.is_alive() {
            return Err(RizinError::SessionClosed);
        }
        if data.is_empty() || data.len() > RPC_MAX_IO_BYTES {
            return Err(RizinError::InvalidArgument {
                arg: data.len().to_string(),
                reason: format!("io.write size must be 1..={RPC_MAX_IO_BYTES}"),
            });
        }
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(RpcRequest::IoWrite {
                addr,
                data: data.to_vec(),
                reply,
            })
            .map_err(|_| RizinError::WorkerGone)?;

        let label = format!("io.write @ 0x{addr:x} ({} bytes)", data.len());
        self.await_reply(&label, rx, None).await
    }

    async fn await_reply<T>(
        &self,
        cmd_label: &str,
        mut rx: oneshot::Receiver<Result<T, RizinError>>,
        cancel: Option<&CancellationToken>,
    ) -> Result<T, RizinError> {
        let cancel_fut = async {
            match cancel {
                Some(ct) => ct.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            () = cancel_fut => {
                // Cooperative SIGINT: with idle-SIGINT immunity + rz-ghidra
                // checkInterrupt, the interrupted command returns a framed
                // response and keeps the session intact.
                let drained = if self.interrupt() {
                    matches!(
                        tokio::time::timeout(INTERRUPT_GRACE, &mut rx).await,
                        Ok(Ok(Ok(_))) | Ok(Ok(Err(RizinError::CommandTimeout { .. })))
                    )
                } else {
                    false
                };
                if !drained {
                    self.kill();
                }
                Err(RizinError::Cancelled {
                    cmd: cmd_label.to_string(),
                })
            }
            res = tokio::time::timeout(self.watchdog_duration(), &mut rx) => {
                match res {
                    Ok(Ok(Ok(val))) => Ok(val),
                    // Cooperative timeout or application-level RPC error: the
                    // framing is still synchronized, so keep the session alive!
                    Ok(Ok(Err(e @ RizinError::CommandTimeout { .. })))
                    | Ok(Ok(Err(e @ RizinError::InvalidArgument { .. })))
                    | Ok(Ok(Err(e @ RizinError::WriteFailed { .. }))) => Err(e),
                    // Transport / framing error: tear down the subprocess.
                    Ok(Ok(Err(e))) => {
                        self.kill();
                        Err(e)
                    }
                    Ok(Err(_)) => {
                        self.kill();
                        Err(RizinError::WorkerGone)
                    }
                    Err(_elapsed) => {
                        // Outer watchdog fired (e.g. non-interruptible `!sleep`).
                        // Try SIGINT briefly; if still wedged, SIGKILL.
                        let drained = if self.interrupt() {
                            matches!(
                                tokio::time::timeout(Duration::from_millis(250), &mut rx).await,
                                Ok(Ok(Ok(_))) | Ok(Ok(Err(RizinError::CommandTimeout { .. })))
                            )
                        } else {
                            false
                        };
                        if !drained {
                            self.kill();
                        }
                        Err(RizinError::CommandTimeout {
                            cmd: cmd_label.to_string(),
                            secs: self.cmd_timeout.as_secs(),
                        })
                    }
                }
            }
        }
    }
}

impl Drop for RizinRpc {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
        let _ = self.tx.send(RpcRequest::Quit);
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Worker thread loop: runs the `ping` handshake and then services RPC jobs
/// sequentially over the LSP-framed stdin/stdout channel.
fn worker_loop(
    mut stdin: ChildStdin,
    mut io: RpcIo,
    target: Option<String>,
    expect_no_shell: bool,
    ready_tx: oneshot::Sender<Result<RpcCapabilities, RizinError>>,
    mut rx: mpsc::UnboundedReceiver<RpcRequest>,
) {
    let mut next_id: u64 = 1;

    // Handshake: send `ping` and verify capabilities / hardening state.
    let ping_req = json!({
        "jsonrpc": "2.0",
        "id": next_id,
        "method": "ping",
    });
    let ping_id = next_id;
    next_id += 1;

    let caps = match rpc_round_trip(&mut stdin, &mut io, &ping_req, ping_id) {
        Ok(resp) => match resp.get("result") {
            Some(result) if result.get("pong").and_then(Value::as_bool) == Some(true) => {
                let caps = RpcCapabilities::from_ping_result(result);
                if expect_no_shell && caps.shell_enabled != Some(false) {
                    let _ = ready_tx.send(Err(RizinError::Handshake(
                        "rizin --no-shell was requested, but ping did not report shell_enabled=false"
                            .into(),
                    )));
                    return;
                }
                caps
            }
            _ => {
                let _ = ready_tx.send(Err(RizinError::Handshake(format!(
                    "unexpected ping response: {resp}"
                ))));
                return;
            }
        },
        Err(e) => {
            let detail = io.take_stderr().join("\n");
            let err = match target {
                Some(t) if !detail.is_empty() => RizinError::OpenFailed { target: t, detail },
                Some(t) if e.to_string().contains("EOF") => RizinError::OpenFailed {
                    target: t,
                    detail: String::new(),
                },
                _ if !detail.is_empty() => {
                    RizinError::Handshake(format!("rizin --rpc startup failed: {detail}"))
                }
                _ => RizinError::Handshake(e.to_string()),
            };
            let _ = ready_tx.send(Err(err));
            return;
        }
    };

    for line in io.take_stderr() {
        tracing::warn!(target: "rizin", "{line}");
    }

    if ready_tx.send(Ok(caps.clone())).is_err() {
        return;
    }

    while let Some(req) = rx.blocking_recv() {
        match req {
            RpcRequest::Quit => {
                let id = next_id;
                let quit = json!({"jsonrpc": "2.0", "id": id, "method": "quit"});
                let _ = write_lsp_frame(&mut stdin, &quit);
                break;
            }
            RpcRequest::Cmd {
                cmd,
                timeout_secs,
                max_bytes,
                stream,
                chunk_bytes,
                reply,
            } => {
                let id = next_id;
                next_id += 1;
                let res = handle_cmd(
                    &mut stdin,
                    &mut io,
                    &caps,
                    id,
                    &cmd,
                    timeout_secs,
                    max_bytes,
                    stream,
                    chunk_bytes,
                );
                let fatal = is_transport_error(&res);
                let _ = reply.send(res);
                if fatal {
                    break;
                }
            }
            RpcRequest::Cmdj {
                cmd,
                timeout_secs,
                options,
                reply,
            } => {
                let id = next_id;
                next_id += 1;
                let res = handle_cmdj(&mut stdin, &mut io, &caps, id, &cmd, timeout_secs, &options);
                let fatal = is_transport_error(&res);
                let _ = reply.send(res);
                if fatal {
                    break;
                }
            }
            RpcRequest::Batch {
                cmds,
                stop_on_error,
                timeout_secs,
                reply,
            } => {
                let id = next_id;
                next_id += 1;
                let res = handle_batch(
                    &mut stdin,
                    &mut io,
                    &caps,
                    id,
                    &cmds,
                    stop_on_error,
                    timeout_secs,
                );
                let fatal = is_transport_error(&res);
                let _ = reply.send(res);
                if fatal {
                    break;
                }
            }
            RpcRequest::IoRead { addr, size, reply } => {
                let id = next_id;
                next_id += 1;
                let res = handle_io_read(&mut stdin, &mut io, id, addr, size);
                let fatal = is_transport_error(&res);
                let _ = reply.send(res);
                if fatal {
                    break;
                }
            }
            RpcRequest::IoWrite { addr, data, reply } => {
                let id = next_id;
                next_id += 1;
                let res = handle_io_write(&mut stdin, &mut io, id, addr, &data);
                let fatal = is_transport_error(&res);
                let _ = reply.send(res);
                if fatal {
                    break;
                }
            }
        }
    }
}

fn is_transport_error<T>(res: &Result<T, RizinError>) -> bool {
    matches!(
        res,
        Err(RizinError::Io(_) | RizinError::WorkerGone | RizinError::Handshake(_))
    )
}

fn build_cmd_params(cmd: &str, caps: &RpcCapabilities, timeout_secs: Option<u64>) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("cmd".into(), Value::String(cmd.to_string()));
    if caps.diagnostics {
        obj.insert("diagnostics".into(), Value::Bool(true));
    }
    if caps.timeout
        && let Some(secs) = timeout_secs
    {
        obj.insert("timeout".into(), Value::from(secs));
    }
    Value::Object(obj)
}

fn extract_cmd_output(
    result: &Value,
    cmd: &str,
    timeout_secs: Option<u64>,
    stderr_lines: Vec<String>,
) -> Result<CmdOutput, RizinError> {
    if result.get("timed_out").and_then(Value::as_bool) == Some(true) {
        return Err(RizinError::CommandTimeout {
            cmd: cmd.to_string(),
            secs: timeout_secs.unwrap_or(0),
        });
    }

    let status = result
        .get("status_str")
        .and_then(Value::as_str)
        .map(CmdStatus::from_name)
        .or_else(|| {
            result
                .get("status")
                .and_then(Value::as_i64)
                .map(|c| CmdStatus::from_code(c as i32))
        })
        .unwrap_or(CmdStatus::Unknown);

    let output = result
        .get("output")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut messages = Vec::new();
    if let Some(diags) = result.get("diagnostics").and_then(Value::as_array) {
        for entry in diags {
            let level = entry
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("ERROR");
            let msg = entry.get("message").and_then(Value::as_str).unwrap_or("");
            if !msg.is_empty() {
                messages.push(format!("{level}: {msg}"));
            }
        }
    }
    // Append stderr lines that were not already captured via RPC diagnostics.
    for line in stderr_lines {
        if !messages
            .iter()
            .any(|m| m.contains(&line) || line.contains(m))
        {
            messages.push(line);
        }
    }
    if let Some(sug) = result.get("suggestion").and_then(Value::as_object)
        && let Some(sug_line) = format_suggestion(sug)
    {
        messages.push(sug_line);
    }

    Ok(CmdOutput {
        output,
        status,
        messages,
    }
    .with_legacy_status())
}

fn format_suggestion(sug: &serde_json::Map<String, Value>) -> Option<String> {
    let cmd = sug.get("command").and_then(Value::as_str)?;
    let mut parts = vec![format!("SUGGESTION: closest command `{cmd}`")];
    if let Some(args) = sug.get("args_str").and_then(Value::as_str)
        && !args.is_empty()
    {
        parts.push(format!("usage: `{cmd} {args}`"));
    }
    if let Some(summary) = sug.get("summary").and_then(Value::as_str)
        && !summary.is_empty()
    {
        parts.push(summary.to_string());
    }
    if let Some(subs) = sug.get("subcommands").and_then(Value::as_array) {
        let names: Vec<&str> = subs.iter().filter_map(Value::as_str).take(8).collect();
        if !names.is_empty() {
            parts.push(format!("subcommands: {}", names.join(", ")));
        }
    }
    Some(parts.join(" — "))
}

fn check_rpc_error_mut(resp: &mut Value) -> Result<&mut Value, RizinError> {
    if let Some(err) = resp.get("error") {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32603);
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown RPC error");
        if code == -32602 {
            return Err(RizinError::InvalidArgument {
                arg: "rpc".into(),
                reason: msg.to_string(),
            });
        }
        return Err(RizinError::Io(format!("rizin --rpc error ({code}): {msg}")));
    }
    if resp.get("result").is_none() {
        return Err(RizinError::Io(format!(
            "malformed RPC response (missing result): {resp}"
        )));
    }
    Ok(resp.get_mut("result").expect("checked above"))
}

fn check_rpc_error(resp: &Value) -> Result<&Value, RizinError> {
    if let Some(err) = resp.get("error") {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32603);
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown RPC error");
        if code == -32602 {
            return Err(RizinError::InvalidArgument {
                arg: "rpc".into(),
                reason: msg.to_string(),
            });
        }
        return Err(RizinError::Io(format!("rizin --rpc error ({code}): {msg}")));
    }
    resp.get("result")
        .ok_or_else(|| RizinError::Io(format!("malformed RPC response (missing result): {resp}")))
}

#[allow(clippy::too_many_arguments)]
fn handle_cmd(
    stdin: &mut ChildStdin,
    io: &mut RpcIo,
    caps: &RpcCapabilities,
    id: u64,
    cmd: &str,
    timeout_secs: Option<u64>,
    max_bytes: Option<u64>,
    stream: bool,
    chunk_bytes: Option<usize>,
) -> Result<CmdOutput, RizinError> {
    let mut params = match build_cmd_params(cmd, caps, timeout_secs) {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    if let Some(mb) = max_bytes {
        params.insert("max_bytes".into(), Value::from(mb));
    }
    if stream && caps.stream {
        params.insert("stream".into(), Value::Bool(true));
        if let Some(cb) = chunk_bytes {
            params.insert("chunk_bytes".into(), Value::from(cb as u64));
        }
    }
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "cmd",
        "params": Value::Object(params),
    });
    let (resp, chunks) = rpc_round_trip_with_chunks(stdin, io, &req, id)?;
    let stderr_lines = io.take_stderr();
    let result = check_rpc_error(&resp)?;
    let mut out = extract_cmd_output(result, cmd, timeout_secs, stderr_lines)?;
    if result.get("streamed").and_then(Value::as_bool) == Some(true) {
        out.output = chunks.into_text();
    }
    Ok(out)
}

fn handle_cmdj(
    stdin: &mut ChildStdin,
    io: &mut RpcIo,
    caps: &RpcCapabilities,
    id: u64,
    cmd: &str,
    timeout_secs: Option<u64>,
    options: &RpcCmdjOptions,
) -> Result<RpcCmdjOutput, RizinError> {
    let mut params = match build_cmd_params(cmd, caps, timeout_secs) {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    if let Some(mb) = options.max_bytes {
        params.insert("max_bytes".into(), Value::from(mb));
    }
    if caps.cmdj_paginate {
        if let Some(off) = options.offset {
            params.insert("offset".into(), Value::from(off));
        }
        if let Some(lim) = options.limit {
            params.insert("limit".into(), Value::from(lim));
        }
        if let Some(fields) = &options.fields {
            params.insert("fields".into(), json!(fields));
        }
    }
    if options.stream && caps.stream {
        params.insert("stream".into(), Value::Bool(true));
        if let Some(cb) = options.chunk_bytes {
            params.insert("chunk_bytes".into(), Value::from(cb as u64));
        }
    }
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "cmdj",
        "params": Value::Object(params),
    });
    let (mut resp, chunks) = rpc_round_trip_with_chunks(stdin, io, &req, id)?;
    let stderr_lines = io.take_stderr();
    let result = check_rpc_error_mut(&mut resp)?;
    let mut cmd_output = extract_cmd_output(result, cmd, timeout_secs, stderr_lines)?;
    let page = result.get("page").and_then(RpcPageInfo::from_value);
    let truncated = result
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let total_bytes = result.get("total_bytes").and_then(Value::as_u64);
    let streamed = result
        .get("streamed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let chunk_count = result
        .get("chunks")
        .and_then(Value::as_u64)
        .unwrap_or(chunks.count);
    let json_valid = result.get("json_valid").and_then(Value::as_bool) == Some(true);

    let data = if streamed {
        if chunks.has_array {
            Some(Value::Array(chunks.array_items))
        } else if chunks.count == 0 && json_valid {
            result.get_mut("data").map(Value::take)
        } else {
            let text = chunks.into_text();
            if json_valid {
                serde_json::from_str::<Value>(&text).ok()
            } else {
                cmd_output.output = text;
                None
            }
        }
    } else if json_valid {
        result.get_mut("data").map(Value::take)
    } else {
        None
    };

    Ok(RpcCmdjOutput {
        data,
        cmd_output,
        page,
        truncated,
        total_bytes,
        streamed,
        chunks: chunk_count,
    })
}

fn handle_batch(
    stdin: &mut ChildStdin,
    io: &mut RpcIo,
    caps: &RpcCapabilities,
    id: u64,
    cmds: &[String],
    stop_on_error: bool,
    timeout_secs: Option<u64>,
) -> Result<Vec<CmdOutput>, RizinError> {
    let mut params = serde_json::Map::new();
    params.insert("cmds".into(), json!(cmds));
    params.insert("stop_on_error".into(), Value::Bool(stop_on_error));
    if caps.diagnostics {
        params.insert("diagnostics".into(), Value::Bool(true));
    }
    if caps.timeout
        && let Some(secs) = timeout_secs
    {
        params.insert("timeout".into(), Value::from(secs));
    }
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "batch",
        "params": Value::Object(params),
    });
    let resp = rpc_round_trip(stdin, io, &req, id)?;
    let stderr_lines = io.take_stderr();
    let result = check_rpc_error(&resp)?;
    let items = result
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| RizinError::Io("malformed batch RPC response (missing results)".into()))?;
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let cmd_ref = cmds.get(idx).map(String::as_str).unwrap_or("");
        let extra_err = if idx + 1 == items.len() {
            stderr_lines.clone()
        } else {
            Vec::new()
        };
        out.push(extract_cmd_output(item, cmd_ref, timeout_secs, extra_err)?);
    }
    Ok(out)
}

fn parse_io_read_result(result: &Value) -> Result<RpcIoRead, RizinError> {
    let b64 = result
        .get("data_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            RizinError::Io("malformed io.read RPC response (missing data_b64)".into())
        })?;
    let data = BASE64
        .decode(b64)
        .map_err(|e| RizinError::Io(format!("invalid base64 in io.read response: {e}")))?;
    let mapped = result.get("mapped").and_then(Value::as_bool);
    Ok(RpcIoRead { data, mapped })
}

fn handle_io_read(
    stdin: &mut ChildStdin,
    io: &mut RpcIo,
    id: u64,
    addr: u64,
    size: usize,
) -> Result<RpcIoRead, RizinError> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "io.read",
        "params": {
            "addr": addr,
            "size": size as u64,
        },
    });
    let resp = rpc_round_trip(stdin, io, &req, id)?;
    let _ = io.take_stderr();
    let result = check_rpc_error(&resp)?;
    parse_io_read_result(result)
}

fn handle_io_write(
    stdin: &mut ChildStdin,
    io: &mut RpcIo,
    id: u64,
    addr: u64,
    data: &[u8],
) -> Result<(), RizinError> {
    let b64 = BASE64.encode(data);
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "io.write",
        "params": {
            "addr": addr,
            "data_b64": b64,
        },
    });
    let resp = rpc_round_trip(stdin, io, &req, id)?;
    let _ = io.take_stderr();
    let result = check_rpc_error(&resp)?;
    if result.get("written").and_then(Value::as_bool) != Some(true) {
        return Err(RizinError::WriteFailed {
            at: format!("0x{addr:x}"),
            len: data.len(),
            detail: "rizin io.write returned written=false (open with write=true)".into(),
        });
    }
    Ok(())
}

fn write_lsp_frame(stdin: &mut ChildStdin, payload: &Value) -> Result<(), RizinError> {
    let body = serde_json::to_vec(payload)
        .map_err(|e| RizinError::Io(format!("failed to serialize RPC request: {e}")))?;
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    stdin
        .write_all(header.as_bytes())
        .map_err(|e| RizinError::Io(e.to_string()))?;
    stdin
        .write_all(&body)
        .map_err(|e| RizinError::Io(e.to_string()))?;
    stdin.flush().map_err(|e| RizinError::Io(e.to_string()))?;
    Ok(())
}

#[derive(Default)]
struct ChunkAccumulator {
    text: String,
    array_items: Vec<Value>,
    has_array: bool,
    count: u64,
}

impl ChunkAccumulator {
    fn push(&mut self, params: &mut Value) {
        self.count += 1;
        match params.get_mut("data").map(Value::take) {
            Some(Value::Array(arr)) => {
                self.has_array = true;
                self.array_items.extend(arr);
            }
            Some(Value::String(s)) => {
                self.text.push_str(&s);
            }
            _ => {}
        }
    }

    fn into_text(self) -> String {
        self.text
    }
}

fn rpc_round_trip(
    stdin: &mut ChildStdin,
    io: &mut RpcIo,
    req: &Value,
    expected_id: u64,
) -> Result<Value, RizinError> {
    let (resp, _) = rpc_round_trip_with_chunks(stdin, io, req, expected_id)?;
    Ok(resp)
}

fn rpc_round_trip_with_chunks(
    stdin: &mut ChildStdin,
    io: &mut RpcIo,
    req: &Value,
    expected_id: u64,
) -> Result<(Value, ChunkAccumulator), RizinError> {
    for line in io.take_stderr() {
        tracing::warn!(target: "rizin", "{line}");
    }
    write_lsp_frame(stdin, req)?;
    let mut chunks = ChunkAccumulator::default();
    loop {
        let raw = match io.read_frame().map_err(|e| RizinError::Io(e.to_string()))? {
            Some(bytes) => bytes,
            None => return Err(RizinError::Io("rizin --rpc closed stdout (EOF)".into())),
        };
        let mut resp: Value = serde_json::from_slice(&raw)
            .map_err(|e| RizinError::Io(format!("invalid JSON from rizin --rpc: {e}")))?;
        if resp.get("id").is_none()
            && resp.get("method").and_then(Value::as_str) == Some("rizin.chunk")
        {
            if let Some(params) = resp.get_mut("params")
                && params.get("request_id").and_then(Value::as_u64) == Some(expected_id)
            {
                chunks.push(params);
            }
            continue;
        }
        if resp.get("id").and_then(Value::as_u64) != Some(expected_id) {
            return Err(RizinError::Io(format!(
                "RPC id mismatch: expected {expected_id}, got {:?}",
                resp.get("id")
            )));
        }
        return Ok((resp, chunks));
    }
}

/// Pure byte-stream parser for LSP `Content-Length` framed messages (with
/// NDJSON fallback).
#[derive(Default)]
struct LspFramer {
    pending: Vec<u8>,
    read_pos: usize,
}

impl LspFramer {
    fn unread(&self) -> &[u8] {
        &self.pending[self.read_pos..]
    }

    fn maybe_compact(&mut self) {
        if self.read_pos == 0 {
            return;
        }
        if self.read_pos >= self.pending.len() {
            self.pending.clear();
            self.read_pos = 0;
            if self.pending.capacity() > 256 * 1024 {
                self.pending.shrink_to(64 * 1024);
            }
        } else if self.read_pos >= 64 * 1024 && self.read_pos * 2 >= self.pending.len() {
            self.pending.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.maybe_compact();
        self.pending.extend_from_slice(bytes);
    }

    /// Extract the next complete frame payload if buffered.
    ///
    /// Returns `Ok(None)` if more bytes are needed, `Err` on malformed headers
    /// or oversized `Content-Length`.
    fn next_frame(&mut self) -> Result<Option<Vec<u8>>, String> {
        // Advance past leading blank lines / whitespace between frames without shifting.
        let unread = self.unread();
        let trim = unread
            .iter()
            .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(unread.len());
        self.read_pos += trim;
        if self.read_pos >= self.pending.len() {
            self.maybe_compact();
            return Ok(None);
        }

        let buf = self.unread();
        // Check if this begins an LSP header block (`Content-Length:` / `Content-Type:`).
        let is_header = buf.starts_with(b"Content-")
            || buf.starts_with(b"content-")
            || buf
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"content-"));

        if !is_header {
            // If we have fewer than 8 bytes and they could still be a prefix of "content-", wait.
            if buf.len() < 8 && b"content-".starts_with(&buf.to_ascii_lowercase()) {
                return Ok(None);
            }
            // NDJSON fallback line.
            if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                let mut end = nl;
                while end > 0 && matches!(buf[end - 1], b'\n' | b'\r') {
                    end -= 1;
                }
                let line = buf[..end].to_vec();
                self.read_pos += nl + 1;
                self.maybe_compact();
                return Ok(Some(line));
            }
            if buf.len() > MAX_FRAME_BYTES {
                return Err("NDJSON frame exceeds maximum size".into());
            }
            return Ok(None);
        }

        // Find header/body delimiter (`\r\n\r\n` or `\n\n`).
        let (hdr_end, sep_len) = match find_header_end(buf) {
            Some(pos) => pos,
            None => {
                if buf.len() > 8192 {
                    return Err("LSP header block too large".into());
                }
                return Ok(None);
            }
        };

        let header_text = std::str::from_utf8(&buf[..hdr_end])
            .map_err(|e| format!("non-UTF-8 LSP header: {e}"))?;
        let mut content_len: Option<usize> = None;
        for line in header_text.split('\n') {
            let line = line.trim_end_matches('\r').trim();
            if line.is_empty() {
                continue;
            }
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-length")
            {
                let parsed: usize = val
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid Content-Length: {val:?}"))?;
                if parsed == 0 || parsed > MAX_FRAME_BYTES {
                    return Err(format!("Content-Length out of bounds: {parsed}"));
                }
                if let Some(prev) = content_len
                    && prev != parsed
                {
                    return Err("conflicting Content-Length headers".into());
                }
                content_len = Some(parsed);
            }
        }
        let Some(body_len) = content_len else {
            return Err("missing Content-Length header".into());
        };

        let body_start = hdr_end + sep_len;
        let frame_end = body_start
            .checked_add(body_len)
            .ok_or_else(|| "Content-Length overflow".to_string())?;
        if buf.len() < frame_end {
            return Ok(None);
        }
        let body = buf[body_start..frame_end].to_vec();
        self.read_pos += frame_end;
        self.maybe_compact();
        Ok(Some(body))
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

/// Rizin's RPC stdout + stderr reader with concurrent Unix `poll` draining.
struct RpcIo {
    stdout: ChildStdout,
    stderr: Option<ChildStderr>,
    framer: LspFramer,
    stderr_buf: Vec<u8>,
}

impl RpcIo {
    fn new(stdout: ChildStdout, stderr: Option<ChildStderr>) -> Self {
        Self {
            stdout,
            stderr,
            framer: LspFramer::default(),
            stderr_buf: Vec::new(),
        }
    }

    fn read_frame(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            match self.framer.next_frame() {
                Ok(Some(frame)) => {
                    self.drain_stderr()?;
                    return Ok(Some(frame));
                }
                Ok(None) => {}
                Err(msg) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, msg));
                }
            }
            if !self.wait_and_read()? {
                self.drain_stderr()?;
                return Ok(None);
            }
        }
    }

    fn take_stderr(&mut self) -> Vec<String> {
        let raw = std::mem::take(&mut self.stderr_buf);
        clean_messages(&String::from_utf8_lossy(&raw))
    }

    fn keep_stderr(&mut self, bytes: &[u8]) {
        let room = STDERR_LIMIT.saturating_sub(self.stderr_buf.len());
        self.stderr_buf
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    #[cfg(unix)]
    fn wait_and_read(&mut self) -> std::io::Result<bool> {
        use std::os::fd::AsRawFd;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let mut fds = [
                libc::pollfd {
                    fd: self.stdout.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.stderr.as_ref().map_or(-1, |e| e.as_raw_fd()),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: valid pollfd array of length 2.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let ready = libc::POLLIN | libc::POLLHUP | libc::POLLERR;
            if fds[1].revents & ready != 0 {
                self.read_stderr_once(&mut buf)?;
            }
            if fds[0].revents & ready != 0 {
                let n = self.stdout.read(&mut buf)?;
                if n == 0 {
                    return Ok(false);
                }
                self.framer.push(&buf[..n]);
                return Ok(true);
            }
        }
    }

    #[cfg(not(unix))]
    fn wait_and_read(&mut self) -> std::io::Result<bool> {
        let mut buf = [0u8; 64 * 1024];
        let n = self.stdout.read(&mut buf)?;
        if n == 0 {
            return Ok(false);
        }
        self.framer.push(&buf[..n]);
        Ok(true)
    }

    #[cfg(unix)]
    fn read_stderr_once(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        let Some(stderr) = self.stderr.as_mut() else {
            return Ok(());
        };
        let n = stderr.read(buf)?;
        if n == 0 {
            self.stderr = None;
        } else {
            self.keep_stderr(&buf[..n]);
        }
        Ok(())
    }

    #[cfg(unix)]
    fn drain_stderr(&mut self) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let mut buf = [0u8; 64 * 1024];
        while let Some(stderr) = self.stderr.as_ref() {
            let mut fd = libc::pollfd {
                fd: stderr.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid pollfd, timeout 0 never blocks.
            let rc = unsafe { libc::poll(&mut fd, 1, 0) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 || fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
                break;
            }
            self.read_stderr_once(&mut buf)?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn drain_stderr(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn frames_of(stream: &[u8], chunk: usize) -> Result<Vec<Vec<u8>>, String> {
        let mut framer = LspFramer::default();
        let mut out = Vec::new();
        for piece in stream.chunks(chunk.max(1)) {
            framer.push(piece);
            while let Some(f) = framer.next_frame()? {
                out.push(f);
            }
        }
        Ok(out)
    }

    #[test]
    fn lsp_framer_parses_content_type_before_length() {
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{"pong":true}}"#;
        let wire = format!(
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        for chunk in [1, 3, 7, 64, 1024] {
            let frames = frames_of(wire.as_bytes(), chunk).unwrap();
            assert_eq!(frames, vec![body.to_vec()]);
        }
    }

    #[test]
    fn lsp_framer_rejects_bad_headers() {
        for bad in [
            b"Content-Length: 0\r\n\r\n".as_slice(),
            b"Content-Length: abc\r\n\r\n{}".as_slice(),
            b"Content-Type: application/json\r\n\r\n{}".as_slice(),
            b"Content-Length: 2\r\nContent-Length: 4\r\n\r\n{}".as_slice(),
        ] {
            assert!(frames_of(bad, 64).is_err(), "expected err for {bad:?}");
        }
    }

    #[test]
    fn lsp_framer_supports_ndjson_fallback() {
        let wire = b"{\"id\":1}\n{\"id\":2}\r\n";
        let frames = frames_of(wire, 5).unwrap();
        assert_eq!(frames, vec![b"{\"id\":1}".to_vec(), b"{\"id\":2}".to_vec()]);
    }

    #[test]
    fn extract_cmd_output_formats_diagnostics_and_suggestions() {
        let result = json!({
            "status": 4,
            "status_str": "NONEXISTINGCMD",
            "timed_out": false,
            "output": "",
            "diagnostics": [
                {"level": "ERROR", "message": "Command 'agfj_bad' does not exist."}
            ],
            "suggestion": {
                "command": "agf",
                "summary": "Show function graph",
                "args_str": "[addr]",
                "subcommands": ["agfj", "agfd"]
            }
        });
        let out = extract_cmd_output(&result, "agfj_bad", Some(10), vec![]).unwrap();
        assert_eq!(out.status, CmdStatus::NonExistingCmd);
        assert!(out.messages[0].starts_with("ERROR:"));
        assert!(out.messages.iter().any(|m| m.contains("`agf`")));
        assert!(out.messages.iter().any(|m| m.contains("agfj, agfd")));
    }

    #[test]
    fn extract_cmd_output_maps_timed_out_to_timeout_error() {
        let result = json!({
            "status": 2,
            "status_str": "ERROR",
            "timed_out": true,
            "output": ""
        });
        let err = extract_cmd_output(&result, "pdgj", Some(5), vec![]).unwrap_err();
        assert!(matches!(err, RizinError::CommandTimeout { secs: 5, .. }));
    }

    #[test]
    fn chunk_accumulator_takes_ownership_for_array_and_text_chunks() {
        let mut acc = ChunkAccumulator::default();
        let mut p1 = json!({ "request_id": 1, "seq": 0, "data": [{"a": 1}, {"a": 2}] });
        let mut p2 = json!({ "request_id": 1, "seq": 1, "data": [{"a": 3}] });
        acc.push(&mut p1);
        acc.push(&mut p2);
        assert!(acc.has_array);
        assert_eq!(acc.count, 2);
        assert_eq!(
            acc.array_items,
            vec![json!({"a": 1}), json!({"a": 2}), json!({"a": 3})]
        );
        // Ownership moved via Value::take(): source params["data"] is now Null.
        assert_eq!(p1["data"], Value::Null);
        assert_eq!(p2["data"], Value::Null);

        let mut txt = ChunkAccumulator::default();
        let mut t1 = json!({ "request_id": 2, "seq": 0, "data": "hello " });
        let mut t2 = json!({ "request_id": 2, "seq": 1, "data": "world" });
        txt.push(&mut t1);
        txt.push(&mut t2);
        assert!(!txt.has_array);
        assert_eq!(txt.count, 2);
        assert_eq!(txt.into_text(), "hello world");
    }

    #[test]
    fn lsp_framer_cursor_advances_and_compacts_across_large_bursts() {
        let mut framer = LspFramer::default();
        let mut expected = Vec::new();
        let mut wire = Vec::new();
        // Exceed the 64 KiB compaction threshold inside a single burst while leaving
        // a trailing partial frame so mid-buffer compaction is exercised too.
        for i in 0..80usize {
            let body = format!("{{\"seq\":{i},\"pad\":\"{}\"}}", "x".repeat(1200));
            wire.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            wire.extend_from_slice(body.as_bytes());
            expected.push(body.into_bytes());
        }
        let split = wire.len() - 40;
        framer.push(&wire[..split]);
        let mut got = Vec::new();
        while let Some(f) = framer.next_frame().unwrap() {
            got.push(f);
        }
        assert_eq!(got.len(), expected.len() - 1);
        // Compaction must have shrunk read_pos back below half the buffer.
        assert!(framer.read_pos < 64 * 1024);
        framer.push(&wire[split..]);
        while let Some(f) = framer.next_frame().unwrap() {
            got.push(f);
        }
        assert_eq!(got, expected);
        assert_eq!(framer.read_pos, 0);
        assert!(framer.pending.is_empty());
    }

    #[test]
    fn parse_io_read_result_preserves_mapped_flag() {
        let b64 = BASE64.encode(b"\x7fELF");
        let mapped_true = parse_io_read_result(&json!({
            "addr": 0x1000,
            "size": 4,
            "mapped": true,
            "data_b64": b64,
        }))
        .unwrap();
        assert_eq!(mapped_true.data, b"\x7fELF");
        assert_eq!(mapped_true.mapped, Some(true));

        let mapped_false = parse_io_read_result(&json!({
            "addr": 0xdeadbeefu64,
            "size": 4,
            "mapped": false,
            "data_b64": BASE64.encode([0xffu8; 4]),
        }))
        .unwrap();
        assert_eq!(mapped_false.data, vec![0xffu8; 4]);
        assert_eq!(mapped_false.mapped, Some(false));

        let legacy = parse_io_read_result(&json!({
            "data_b64": BASE64.encode(b"ok"),
        }))
        .unwrap();
        assert_eq!(legacy.data, b"ok");
        assert_eq!(legacy.mapped, None);
    }

    proptest! {
        #[test]
        fn lsp_multi_frame_round_trip(
            payloads in proptest::collection::vec(
                proptest::collection::vec(0x20u8..=0x7eu8, 1..128),
                1..8,
            ),
            chunk in 1usize..64,
        ) {
            let mut stream = Vec::new();
            for p in &payloads {
                stream.extend_from_slice(format!("Content-Length: {}\r\n\r\n", p.len()).as_bytes());
                stream.extend_from_slice(p);
            }
            prop_assert_eq!(frames_of(&stream, chunk).unwrap(), payloads);
        }
    }
}

// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Transport abstraction over the two Rizin backends.
//!
//! [`Backend`] dispatches commands to either the in-process C library
//! ([`crate::rzcore::RizinCore`], the fast default) or a spawned `rizin`
//! process ([`crate::pipe::RizinPipe`]). Status handling and JSON parsing are
//! shared here so both backends behave identically.

use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::error::RizinError;
use crate::output::Page;
use crate::pipe::RizinPipe;
use crate::rpc::{RizinRpc, RpcCmdjOptions, RpcIoRead};
use crate::status::CmdOutput;
use crate::util::truncate;

/// Result of a potentially server-side paginated JSON command.
pub enum PagedCmdj {
    /// Server-side pagination was performed (`Backend::Rpc` with `cmdj.paginate`):
    /// `items` is already sliced to `[offset, offset + limit)` and `total` is
    /// the full array length before slicing.
    Paged {
        /// Elements in the requested page slice.
        items: Vec<Value>,
        /// Total element count reported by Rizin before slicing.
        total: usize,
        /// Clamped 0-based start offset of `items`.
        offset: usize,
    },
    /// Full un-sliced JSON value (non-RPC backend, older RPC server without
    /// `cmdj.paginate`, or non-array JSON response).
    Full(Value),
}

/// A live Rizin command channel: in-process API, `-q0` pipe, or `--rpc`.
pub enum Backend {
    /// In-process via Rizin's C library (requires the `api` feature).
    #[cfg(feature = "api")]
    Api(crate::rzcore::RizinCore),
    /// Out-of-process via a spawned `rizin -q0` and its pipe protocol.
    Pipe(RizinPipe),
    /// Out-of-process via a spawned `rizin --rpc` JSON-RPC 2.0 server.
    Rpc(RizinRpc),
}

impl Backend {
    /// Run a command and return its output, status, and diagnostics. A
    /// command Rizin reports as failed is not an error here.
    pub async fn exec(&self, cmd: &str) -> Result<CmdOutput, RizinError> {
        self.exec_cancellable(cmd, None).await
    }

    /// Run a command, honoring cooperative cancellation via `cancel`.
    pub async fn exec_cancellable(
        &self,
        cmd: &str,
        cancel: Option<&CancellationToken>,
    ) -> Result<CmdOutput, RizinError> {
        match self {
            #[cfg(feature = "api")]
            Backend::Api(c) => c.exec_cancellable(cmd, cancel).await,
            Backend::Pipe(p) => p.exec_cancellable(cmd, cancel).await,
            Backend::Rpc(r) => r.exec_cancellable(cmd, cancel).await,
        }
    }

    /// Run a command and return its text output.
    ///
    /// # Errors
    /// [`RizinError::CommandFailed`] if Rizin reports a failure, in addition to
    /// any transport error.
    pub async fn cmd(&self, cmd: &str) -> Result<String, RizinError> {
        Ok(check(cmd, self.exec(cmd).await?)?.output)
    }

    /// Run a JSON command and parse its output (uses native JSON-RPC `cmdj`
    /// on `Backend::Rpc` to avoid double-parsing).
    ///
    /// # Errors
    /// [`RizinError::CommandFailed`] if Rizin reports a failure,
    /// [`RizinError::EmptyJson`] if it succeeded without output, or
    /// [`RizinError::Json`] if the output did not parse, in addition to any
    /// transport error.
    pub async fn cmdj(&self, cmd: &str) -> Result<Value, RizinError> {
        self.cmdj_cancellable(cmd, None).await
    }

    /// Run a JSON command with cooperative cancellation support.
    pub async fn cmdj_cancellable(
        &self,
        cmd: &str,
        cancel: Option<&CancellationToken>,
    ) -> Result<Value, RizinError> {
        match self {
            Backend::Rpc(r) => {
                let res = r.cmdj_cancellable(cmd, cancel).await?;
                let out = check(cmd, res.cmd_output)?;
                if let Some(val) = res.data {
                    return Ok(val);
                }
                parse_json(cmd, &out)
            }
            _ => {
                let out = check(cmd, self.exec_cancellable(cmd, cancel).await?)?;
                parse_json(cmd, &out)
            }
        }
    }

    /// Run a JSON command returning both its raw [`CmdOutput`] (status and
    /// diagnostics) and any natively parsed JSON payload from `Backend::Rpc`,
    /// without failing on non-OK command status.
    pub async fn cmdj_raw_cancellable(
        &self,
        cmd: &str,
        cancel: Option<&CancellationToken>,
    ) -> Result<(CmdOutput, Option<Value>), RizinError> {
        match self {
            Backend::Rpc(r) => {
                let res = r.cmdj_cancellable(cmd, cancel).await?;
                Ok((res.cmd_output, res.data))
            }
            _ => {
                let out = self.exec_cancellable(cmd, cancel).await?;
                Ok((out, None))
            }
        }
    }

    /// Run a JSON command with optional field projection and `rizin.chunk`
    /// streaming on `Backend::Rpc` (avoiding unused keys and the 64 MiB
    /// single-frame ceiling on large tables). Falls back to plain `cmdj` on
    /// other backends or older RPC servers.
    pub async fn cmdj_projected_streamed(
        &self,
        cmd: &str,
        fields: Option<&[&str]>,
        cancel: Option<&CancellationToken>,
    ) -> Result<Value, RizinError> {
        match self {
            Backend::Rpc(r) => {
                let caps = r.capabilities();
                let opts = RpcCmdjOptions {
                    fields: if caps.cmdj_paginate {
                        fields.map(|fs| fs.iter().map(|s| (*s).to_string()).collect())
                    } else {
                        None
                    },
                    stream: caps.stream,
                    ..Default::default()
                };
                let res = r.cmdj_with_options(cmd, opts, cancel).await?;
                let out = check(cmd, res.cmd_output)?;
                if let Some(val) = res.data {
                    return Ok(val);
                }
                parse_json(cmd, &out)
            }
            _ => self.cmdj_cancellable(cmd, cancel).await,
        }
    }

    /// Run a JSON listing command with server-side `offset`/`limit` slicing
    /// and `rizin.chunk` streaming when `Backend::Rpc` advertises
    /// `cmdj.paginate`. Falls back to returning [`PagedCmdj::Full`] on other
    /// backends or non-array payloads.
    pub async fn cmdj_paged(
        &self,
        cmd: &str,
        page: Page,
        cancel: Option<&CancellationToken>,
    ) -> Result<PagedCmdj, RizinError> {
        match self {
            Backend::Rpc(r) if r.capabilities().cmdj_paginate => {
                let opts = RpcCmdjOptions {
                    offset: Some(page.offset as u64),
                    limit: page.limit.map(|l| l as u64),
                    stream: r.capabilities().stream,
                    ..Default::default()
                };
                let res = r.cmdj_with_options(cmd, opts, cancel).await?;
                let out = check(cmd, res.cmd_output)?;
                let val = match res.data {
                    Some(v) => v,
                    None => parse_json(cmd, &out)?,
                };
                if let (Value::Array(_), Some(pinfo)) = (&val, res.page) {
                    let total = usize::try_from(pinfo.total).unwrap_or(usize::MAX);
                    let offset = usize::try_from(pinfo.offset)
                        .unwrap_or(usize::MAX)
                        .min(total);
                    let Value::Array(items) = val else {
                        unreachable!()
                    };
                    return Ok(PagedCmdj::Paged {
                        items,
                        total,
                        offset,
                    });
                }
                Ok(PagedCmdj::Full(val))
            }
            _ => Ok(PagedCmdj::Full(self.cmdj_cancellable(cmd, cancel).await?)),
        }
    }

    /// Execute multiple commands in order; uses native JSON-RPC `batch` in a
    /// single RTT on `Backend::Rpc` when supported.
    pub async fn exec_batch(
        &self,
        cmds: &[String],
        stop_on_error: bool,
    ) -> Result<Vec<CmdOutput>, RizinError> {
        match self {
            Backend::Rpc(r) => r.exec_batch(cmds, stop_on_error).await,
            _ => {
                let mut out = Vec::with_capacity(cmds.len());
                for cmd in cmds {
                    let res = self.exec(cmd).await?;
                    let failed = res.status.is_failure();
                    out.push(res);
                    if stop_on_error && failed {
                        break;
                    }
                }
                Ok(out)
            }
        }
    }

    /// Read raw bytes via native `io.read` when supported by the backend (`Rpc`).
    /// Returns `None` when the backend does not support native binary I/O.
    pub async fn io_read(&self, addr: u64, size: usize) -> Option<Result<Vec<u8>, RizinError>> {
        self.io_read_mapped(addr, size)
            .await
            .map(|res| res.map(|r| r.data))
    }

    /// Read raw bytes and IO mapping telemetry via native `io.read` when
    /// supported by the backend (`Rpc`). Returns `None` when unsupported.
    pub async fn io_read_mapped(
        &self,
        addr: u64,
        size: usize,
    ) -> Option<Result<RpcIoRead, RizinError>> {
        match self {
            Backend::Rpc(r) if r.capabilities().io_read => Some(r.io_read_mapped(addr, size).await),
            _ => None,
        }
    }

    /// Write raw bytes via native `io.write` when supported by the backend (`Rpc`).
    /// Returns `None` when the backend does not support native binary I/O.
    pub async fn io_write(&self, addr: u64, data: &[u8]) -> Option<Result<(), RizinError>> {
        match self {
            Backend::Rpc(r) if r.capabilities().io_write => Some(r.io_write(addr, data).await),
            _ => None,
        }
    }

    /// Whether the underlying session is still usable.
    pub fn is_alive(&self) -> bool {
        match self {
            #[cfg(feature = "api")]
            Backend::Api(c) => c.is_alive(),
            Backend::Pipe(p) => p.is_alive(),
            Backend::Rpc(r) => r.is_alive(),
        }
    }
}

/// Turn a failure status into [`RizinError::CommandFailed`].
pub fn check(cmd: &str, out: CmdOutput) -> Result<CmdOutput, RizinError> {
    if out.status.is_failure() {
        return Err(RizinError::CommandFailed {
            cmd: cmd.to_string(),
            status: out.status,
            detail: out.detail(),
        });
    }
    Ok(out)
}

/// Like [`check`], but also treats any `ERROR` diagnostic logged by Rizin as a
/// failure (used for state-changing and project commands where Rizin before
/// 0.10 or `pipe` returns [`crate::status::CmdStatus::Unknown`]).
pub fn check_strict(cmd: &str, out: CmdOutput) -> Result<CmdOutput, RizinError> {
    let out = check(cmd, out)?;
    let errors: Vec<&str> = out
        .messages
        .iter()
        .map(String::as_str)
        .filter(|m| m.starts_with("ERROR"))
        .collect();
    if !errors.is_empty() {
        return Err(RizinError::CommandFailed {
            cmd: cmd.to_string(),
            status: crate::status::CmdStatus::Error,
            detail: errors.join("\n"),
        });
    }
    Ok(out)
}

/// Parse the output of a successful JSON command.
pub fn parse_json(cmd: &str, out: &CmdOutput) -> Result<Value, RizinError> {
    if out.output.trim().is_empty() {
        return Err(RizinError::EmptyJson {
            cmd: cmd.to_string(),
            detail: out.detail(),
        });
    }
    serde_json::from_str(&out.output).map_err(|source| RizinError::Json {
        cmd: cmd.to_string(),
        source,
        raw: truncate(out.output.trim(), 400),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::CmdStatus;

    fn out(output: &str, status: CmdStatus, messages: &[&str]) -> CmdOutput {
        CmdOutput {
            output: output.into(),
            status,
            messages: messages.iter().map(|m| m.to_string()).collect(),
        }
    }

    #[test]
    fn failure_status_is_an_error_even_with_output() {
        // `/Rj pop rdi; ret`: the first statement printed JSON, `ret` failed.
        let res = check(
            "/Rj pop rdi; ret",
            out(
                "[]",
                CmdStatus::NonExistingCmd,
                &["ERROR: Command 'ret' does not exist."],
            ),
        );
        match res {
            Err(RizinError::CommandFailed { status, detail, .. }) => {
                assert_eq!(status, CmdStatus::NonExistingCmd);
                assert!(detail.contains("'ret'"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn unknown_status_is_judged_by_output() {
        assert!(check("p8 1", out("00\n", CmdStatus::Unknown, &[])).is_ok());
        let e = parse_json("ij", &out("", CmdStatus::Unknown, &["ERROR: oops"])).unwrap_err();
        assert!(matches!(e, RizinError::EmptyJson { ref detail, .. } if detail == "ERROR: oops"));
    }

    #[test]
    fn check_strict_rejects_logged_errors_even_with_unknown_status() {
        assert!(check_strict("Ps \"a.rzdb\"", out("", CmdStatus::Unknown, &[])).is_ok());
        let err = check_strict(
            "Ps \"/nope/a.rzdb\"",
            out(
                "",
                CmdStatus::Unknown,
                &["WARNING: heads up", "ERROR: Failed to save project"],
            ),
        )
        .unwrap_err();
        match err {
            RizinError::CommandFailed { status, detail, .. } => {
                assert_eq!(status, CmdStatus::Error);
                assert!(detail.contains("Failed to save project"), "{detail}");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_successful_json() {
        let v = parse_json("ij", &out("{\"a\":1}\n", CmdStatus::Ok, &[])).unwrap();
        assert_eq!(v["a"], 1);
        assert!(matches!(
            parse_json("ij", &out("{nope", CmdStatus::Ok, &[])),
            Err(RizinError::Json { .. })
        ));
    }
}

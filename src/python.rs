// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Lease-scoped persistent Python 3 REPL subprocess (`execute_python`).
//!
//! Each `(session_id, lease_id)` gets an isolated `python3` child process that
//! retains variables across calls while forwarding `rz.*` helper calls back to
//! the Rust [`crate::server::RizinServer`] over a private newline-delimited
//! JSON channel (duplicated from fd 1 before redirecting C/Python stdout so
//! user `print()` output and native extensions cannot corrupt protocol framing).

use std::future::Future;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio_util::sync::CancellationToken;

use crate::error::RizinError;

/// Default cap on captured `stdout`/`stderr` characters per execution.
pub const DEFAULT_MAX_OUTPUT_CHARS: usize = 65_536;
/// Hard cap on captured `stdout`/`stderr` characters per execution.
pub const HARD_MAX_OUTPUT_CHARS: usize = 262_144;
/// Maximum byte length accepted by `rz.read_bytes` in one call.
pub const MAX_READ_BYTES: usize = 1 << 20;

/// Embedded Python 3 REPL worker script.
///
/// Communicates with Rust over `_proto_in` (stdin) and `_proto_out` (duplicated
/// original stdout fd, after redirecting fd 1 to stderr so native C writes
/// never collide with JSON frames).
const WORKER_SCRIPT: &str = r#"
import ast
import base64
import json
import os
import sys
import traceback

_proto_fd = os.dup(1)
try:
    os.dup2(2, 1)
except OSError:
    pass
_proto_out = os.fdopen(_proto_fd, "w", buffering=1, encoding="utf-8")
_proto_in = sys.stdin


def _send(obj):
    _proto_out.write(json.dumps(obj, ensure_ascii=False) + "\n")
    _proto_out.flush()


class _OutputLimitExceeded(Exception):
    pass


class _BoundedStream:
    def __init__(self, limit, label):
        self._limit = limit
        self._label = label
        self._chunks = []
        self._len = 0

    def write(self, data):
        if not isinstance(data, str):
            data = str(data)
        if self._len + len(data) > self._limit:
            rem = max(0, self._limit - self._len)
            if rem > 0:
                self._chunks.append(data[:rem])
                self._len += rem
            raise _OutputLimitExceeded(
                f"{self._label} exceeded max_output_chars ({self._limit}); narrow prints or slice output"
            )
        self._chunks.append(data)
        self._len += len(data)
        return len(data)

    def flush(self):
        pass

    def isatty(self):
        return False

    def getvalue(self):
        return "".join(self._chunks)


class _RzProxy:
    def __init__(self, bits=64):
        self.bits = bits
        self.mutated = False

    def _rpc(self, method, **kwargs):
        _send({"op": "call", "method": method, "args": kwargs})
        line = _proto_in.readline()
        if not line:
            raise RuntimeError("rizin-mcp callback channel closed")
        resp = json.loads(line)
        if not resp.get("ok"):
            raise RuntimeError(resp.get("error") or f"{method} failed")
        if resp.get("mutated"):
            self.mutated = True
        return resp.get("value")

    def cmd(self, command):
        return self._rpc("cmd", command=str(command))

    def cmdj(self, command):
        return self._rpc("cmdj", command=str(command))

    def sql(self, query, *, max_rows=200, refresh=False, format_hex=True):
        return self._rpc(
            "sql",
            query=str(query),
            max_rows=int(max_rows),
            refresh=bool(refresh),
            format_hex=bool(format_hex),
        )

    def read_bytes(self, addr, length):
        b64 = self._rpc("read_bytes", addr=str(addr), length=int(length))
        return base64.b64decode(b64) if b64 else b""

    def mapped_segments(self, max_total_bytes=8 * 1024 * 1024):
        raw = self._rpc("mapped_segments", max_total_bytes=int(max_total_bytes))
        return [(int(s["base"]), str(s["name"]), base64.b64decode(s["data_b64"])) for s in raw]

    def decompile(self, addr=None, *, decompiler="auto", start_line=None, end_line=None, include_line_prefix=True, include_callees=False, force_decompile=False):
        return self._rpc(
            "decompile",
            at=None if addr is None else str(addr),
            decompiler=str(decompiler),
            start_line=start_line,
            end_line=end_line,
            include_line_prefix=bool(include_line_prefix),
            include_callees=bool(include_callees),
            force_decompile=bool(force_decompile),
        )

    def decompile_batch(self, addresses, *, decompiler="auto", max_lines_per_func=150, include_callees=True, include_line_prefix=True, force_decompile=False):
        return self._rpc(
            "decompile_batch",
            addresses=[str(a) for a in addresses],
            decompiler=str(decompiler),
            max_lines_per_func=int(max_lines_per_func),
            include_callees=bool(include_callees),
            include_line_prefix=bool(include_line_prefix),
            force_decompile=bool(force_decompile),
        )

    def disassemble(self, addr=None, count=32):
        return self._rpc("disassemble", at=None if addr is None else str(addr), count=int(count))

    def hexdump(self, addr=None, length=128):
        return self._rpc("hexdump", at=None if addr is None else str(addr), length=int(length))

    def view_memory(self, addr=None, length=128, *, mode="auto", struct_type=None):
        return self._rpc(
            "view_memory",
            at=None if addr is None else str(addr),
            length=int(length),
            mode=str(mode),
            struct_type=struct_type,
        )

    def search_memory(self, query="", *, mode="hex", width=None, max_hits=50, case_sensitive=False, encoding="ascii"):
        return self._rpc(
            "search_memory",
            query=str(query),
            mode=str(mode),
            width=width,
            max_hits=int(max_hits),
            case_sensitive=bool(case_sensitive),
            encoding=str(encoding),
        )

    def annotate_batch(self, *, renames=None, comments=None, var_renames=None, signatures=None, flags=None, rz_script_path=None, save=False):
        return self._rpc(
            "annotate_batch",
            renames=renames or [],
            comments=comments or [],
            var_renames=var_renames or [],
            signatures=signatures or [],
            flags=flags or [],
            rz_script_path=rz_script_path,
            save=bool(save),
        )

    def save(self, path=None):
        return self._rpc("save", path=path)

    def emulate_snippet(
        self,
        start_addr,
        end_addr=0,
        *,
        count=200000,
        regs=None,
        stack_args=None,
        mem_writes=None,
        read_ranges=None,
    ):
        s_addr = int(start_addr, 0) if isinstance(start_addr, str) else int(start_addr)
        e_addr = int(end_addr, 0) if isinstance(end_addr, str) else int(end_addr)
        eff_count = max(1, min(int(count), 2_000_000))
        try:
            import unicorn
            from unicorn import x86_const
        except ImportError as exc:
            raise RuntimeError("unicorn is not installed in this Python environment") from exc

        bits = int(self.bits or 64)
        mode = unicorn.UC_MODE_64 if bits >= 64 else unicorn.UC_MODE_32
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, mode)
        mapped = set()

        def _map_range(addr, size):
            lo = addr & ~0xFFF
            hi = (addr + max(1, size) + 0xFFF) & ~0xFFF
            for pg in range(lo, hi, 0x1000):
                if pg not in mapped:
                    mu.mem_map(pg, 0x1000)
                    mapped.add(pg)

        for seg_base, _name, seg_bytes in self.mapped_segments():
            _map_range(seg_base, len(seg_bytes))
            mu.mem_write(seg_base, seg_bytes)

        stack_base = 0x7FFF0000 if bits < 64 else 0x00007FFFFF000000
        stack_size = 0x20000
        _map_range(stack_base, stack_size)
        ret_sentinel = stack_base + 0x100
        sp = stack_base + stack_size - 0x2000
        ptr_sz = 8 if bits >= 64 else 4
        if stack_args:
            for arg in reversed(list(stack_args)):
                sp -= ptr_sz
                mu.mem_write(sp, int(arg).to_bytes(ptr_sz, "little", signed=False))
        sp -= ptr_sz
        mu.mem_write(sp, ret_sentinel.to_bytes(ptr_sz, "little", signed=False))
        mu.reg_write(x86_const.UC_X86_REG_RSP if bits >= 64 else x86_const.UC_X86_REG_ESP, sp)
        mu.reg_write(x86_const.UC_X86_REG_RBP if bits >= 64 else x86_const.UC_X86_REG_EBP, sp + 0x400)

        if mem_writes:
            for m_addr, m_data in mem_writes.items():
                _map_range(int(m_addr), len(m_data))
                mu.mem_write(int(m_addr), bytes(m_data))

        reg_map = {
            "eax": x86_const.UC_X86_REG_EAX, "ebx": x86_const.UC_X86_REG_EBX,
            "ecx": x86_const.UC_X86_REG_ECX, "edx": x86_const.UC_X86_REG_EDX,
            "esi": x86_const.UC_X86_REG_ESI, "edi": x86_const.UC_X86_REG_EDI,
            "esp": x86_const.UC_X86_REG_ESP, "ebp": x86_const.UC_X86_REG_EBP,
            "rax": x86_const.UC_X86_REG_RAX, "rbx": x86_const.UC_X86_REG_RBX,
            "rcx": x86_const.UC_X86_REG_RCX, "rdx": x86_const.UC_X86_REG_RDX,
            "rsi": x86_const.UC_X86_REG_RSI, "rdi": x86_const.UC_X86_REG_RDI,
            "rsp": x86_const.UC_X86_REG_RSP, "rbp": x86_const.UC_X86_REG_RBP,
            "r8": x86_const.UC_X86_REG_R8, "r9": x86_const.UC_X86_REG_R9,
            "r10": x86_const.UC_X86_REG_R10, "r11": x86_const.UC_X86_REG_R11,
        }
        if regs:
            for rname, rval in regs.items():
                rid = reg_map.get(str(rname).lower())
                if rid is not None:
                    mu.reg_write(rid, int(rval))

        stop_pc = e_addr if e_addr else ret_sentinel
        emu_err = ""
        try:
            mu.emu_start(s_addr, stop_pc, count=eff_count)
        except Exception as exc:
            emu_err = str(exc)

        out_regs = {
            k: hex(mu.reg_read(v))
            for k, v in reg_map.items()
            if (bits >= 64 and k.startswith("r")) or (bits < 64 and k.startswith("e"))
        }
        out_mem = {}
        if read_ranges:
            for r_addr, r_len in read_ranges:
                out_mem[hex(int(r_addr))] = bytes(mu.mem_read(int(r_addr), int(r_len)))
        return {
            "success": not emu_err,
            "error": emu_err,
            "bits": bits,
            "regs": out_regs,
            "memory": out_mem,
        }


def _trim_traceback(exc):
    tb = traceback.extract_tb(exc.__traceback__)
    filtered = [f for f in tb if f.filename == "<rizin_repl>"]
    lines = ["Traceback (most recent call last):"]
    for f in filtered:
        lines.append(f'  File "{f.filename}", line {f.lineno}, in {f.name}')
        if f.line:
            lines.append(f"    {f.line}")
    for line in traceback.format_exception_only(type(exc), exc):
        lines.append(line.rstrip("\n"))
    return "\n".join(lines).rstrip()


_persistent_ns = {"__builtins__": __builtins__}

while True:
    raw = _proto_in.readline()
    if not raw:
        break
    req = json.loads(raw)
    if req.get("op") != "exec":
        continue

    code = str(req.get("code") or "")
    persist = bool(req.get("persist_globals", True))
    limit = int(req.get("max_output_chars") or 65536)
    bits = int(req.get("bits") or 64)
    ns = _persistent_ns if persist else {"__builtins__": __builtins__}
    proxy = _RzProxy(bits=bits)
    ns["rz"] = proxy
    ns["session_id"] = req.get("session_id") or ""
    ns["file_path"] = req.get("file") or ""
    ns["project_path"] = req.get("project") or ""

    out_buf = _BoundedStream(limit, "stdout")
    err_buf = _BoundedStream(limit, "stderr")
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out_buf, err_buf
    result_repr = None
    result_type = None
    error_msg = None
    limit_exceeded = False

    try:
        tree = ast.parse(code, filename="<rizin_repl>", mode="exec")
        last_expr = None
        if tree.body and isinstance(tree.body[-1], ast.Expr):
            last_node = tree.body.pop()
            last_expr = ast.Expression(body=last_node.value)
            ast.fix_missing_locations(last_expr)
        if tree.body:
            exec(compile(tree, "<rizin_repl>", "exec"), ns, ns)
        if last_expr is not None:
            val = eval(compile(last_expr, "<rizin_repl>", "eval"), ns, ns)
            if val is not None:
                result_repr = repr(val)
                if len(result_repr) > limit:
                    result_repr = result_repr[:limit] + "... [truncated]"
                result_type = type(val).__name__
    except _OutputLimitExceeded as exc:
        limit_exceeded = True
        error_msg = str(exc)
    except Exception as exc:
        error_msg = _trim_traceback(exc)
    finally:
        sys.stdout, sys.stderr = old_out, old_err

    _send({
        "op": "done",
        "ok": error_msg is None,
        "stdout": out_buf.getvalue(),
        "stderr": err_buf.getvalue(),
        "result": result_repr,
        "result_type": result_type,
        "output_limit_exceeded": limit_exceeded,
        "error": error_msg,
        "mutated": proxy.mutated,
    })
"#;

/// Metadata supplied to the Python REPL namespace on each execution.
#[derive(Debug, Clone)]
pub struct ReplContext {
    /// Active session identifier.
    pub session_id: String,
    /// Open file path or URI.
    pub file: String,
    /// Bound `.rzdb` project path, if any.
    pub project: Option<String>,
    /// Binary bitness (`32` or `64`).
    pub bits: u32,
}

/// Parameters for a single [`PythonRepl::exec`] invocation.
#[derive(Debug, Clone)]
pub struct ReplRequest<'a> {
    /// Python 3 source code to run.
    pub code: &'a str,
    /// Retain globals across executions in this lease's worker.
    pub persist_globals: bool,
    /// Character cap on captured `stdout` and `stderr`.
    pub max_output_chars: usize,
    /// Session metadata exposed in the Python namespace.
    pub ctx: &'a ReplContext,
    /// Wall-clock timeout for this execution.
    pub timeout: Duration,
}

/// Result returned by [`PythonRepl::exec`].
#[derive(Debug, Clone)]
pub struct ReplOutput {
    /// Whether the Python snippet completed without raising an exception.
    pub ok: bool,
    /// Captured `stdout` text (bounded by `max_output_chars`).
    pub stdout: String,
    /// Captured `stderr` text (bounded by `max_output_chars`).
    pub stderr: String,
    /// `repr()` of the final expression statement, if non-`None`.
    pub result: Option<String>,
    /// Python type name of `result`.
    pub result_type: Option<String>,
    /// Whether execution aborted due to exceeding `max_output_chars`.
    pub output_limit_exceeded: bool,
    /// Formatted `<rizin_repl>` traceback or error string when `!ok`.
    pub error: Option<String>,
    /// Whether any `rz.*` callback mutated session state.
    pub mutated: bool,
}

/// Persistent lease-scoped Python 3 subprocess worker.
pub struct PythonRepl {
    child: Child,
    stdin: ChildStdin,
    lines: Lines<BufReader<ChildStdout>>,
}

impl PythonRepl {
    /// Spawn a new Python 3 REPL worker process.
    ///
    /// # Errors
    /// Returns [`RizinError::Io`] if `python_binary` cannot be launched.
    pub fn spawn(python_binary: &str) -> Result<Self, RizinError> {
        let mut cmd = Command::new(python_binary);
        cmd.arg("-u")
            .arg("-c")
            .arg(WORKER_SCRIPT)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| RizinError::Io(format!("cannot spawn '{python_binary}': {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RizinError::Io("python worker stdin unavailable".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RizinError::Io("python worker stdout unavailable".into()))?;
        let lines = BufReader::new(stdout).lines();
        Ok(Self {
            child,
            stdin,
            lines,
        })
    }

    /// Whether the worker subprocess is still running.
    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Force-kill the worker subprocess (used on timeout or cancellation).
    pub async fn kill(&mut self) {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
    }

    /// Execute `req.code` inside this worker, dispatching any `rz.*` callbacks
    /// through `on_call`.
    ///
    /// # Errors
    /// Returns [`RizinError::CommandTimeout`], [`RizinError::Cancelled`], or
    /// [`RizinError::Io`] if the worker hangs, is cancelled, or exits
    /// unexpectedly.
    pub async fn exec<F, Fut>(
        &mut self,
        req: &ReplRequest<'_>,
        cancel: Option<&CancellationToken>,
        mut on_call: F,
    ) -> Result<ReplOutput, RizinError>
    where
        F: FnMut(String, Value) -> Fut,
        Fut: Future<Output = Result<(Value, bool), String>>,
    {
        let payload = json!({
            "op": "exec",
            "code": req.code,
            "persist_globals": req.persist_globals,
            "max_output_chars": req.max_output_chars,
            "session_id": req.ctx.session_id,
            "file": req.ctx.file,
            "project": req.ctx.project.as_deref().unwrap_or(""),
            "bits": req.ctx.bits,
        });
        let mut wire = serde_json::to_string(&payload)
            .map_err(|e| RizinError::Io(format!("failed to encode REPL request: {e}")))?;
        wire.push('\n');
        self.stdin
            .write_all(wire.as_bytes())
            .await
            .map_err(|e| RizinError::Io(format!("python worker write failed: {e}")))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| RizinError::Io(format!("python worker flush failed: {e}")))?;

        let timeout = req.timeout;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let line = match cancel {
                Some(tok) => {
                    tokio::select! {
                        biased;
                        () = tok.cancelled() => {
                            self.kill().await;
                            return Err(RizinError::Cancelled { cmd: "execute_python".into() });
                        }
                        res = tokio::time::timeout_at(deadline, self.lines.next_line()) => {
                            match res {
                                Ok(Ok(Some(l))) => l,
                                Ok(Ok(None)) => {
                                    return Err(RizinError::Io("python worker exited unexpectedly".into()));
                                }
                                Ok(Err(e)) => {
                                    return Err(RizinError::Io(format!("python worker read failed: {e}")));
                                }
                                Err(_) => {
                                    self.kill().await;
                                    return Err(RizinError::CommandTimeout {
                                        cmd: "execute_python".into(),
                                        secs: timeout.as_secs(),
                                    });
                                }
                            }
                        }
                    }
                }
                None => match tokio::time::timeout_at(deadline, self.lines.next_line()).await {
                    Ok(Ok(Some(l))) => l,
                    Ok(Ok(None)) => {
                        return Err(RizinError::Io("python worker exited unexpectedly".into()));
                    }
                    Ok(Err(e)) => {
                        return Err(RizinError::Io(format!("python worker read failed: {e}")));
                    }
                    Err(_) => {
                        self.kill().await;
                        return Err(RizinError::CommandTimeout {
                            cmd: "execute_python".into(),
                            secs: timeout.as_secs(),
                        });
                    }
                },
            };

            let msg: Value = serde_json::from_str(&line)
                .map_err(|e| RizinError::Io(format!("invalid JSON from python worker: {e}")))?;
            match msg.get("op").and_then(Value::as_str) {
                Some("call") => {
                    let method = msg
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let args = msg.get("args").cloned().unwrap_or_else(|| json!({}));
                    let reply = match on_call(method, args).await {
                        Ok((val, mutated)) => json!({
                            "op": "result",
                            "ok": true,
                            "value": val,
                            "mutated": mutated,
                        }),
                        Err(err) => json!({
                            "op": "result",
                            "ok": false,
                            "error": err,
                        }),
                    };
                    let mut reply_wire = serde_json::to_string(&reply)
                        .map_err(|e| RizinError::Io(format!("failed to encode reply: {e}")))?;
                    reply_wire.push('\n');
                    self.stdin
                        .write_all(reply_wire.as_bytes())
                        .await
                        .map_err(|e| RizinError::Io(format!("python worker write failed: {e}")))?;
                    self.stdin
                        .flush()
                        .await
                        .map_err(|e| RizinError::Io(format!("python worker flush failed: {e}")))?;
                }
                Some("done") => {
                    return Ok(ReplOutput {
                        ok: msg.get("ok").and_then(Value::as_bool).unwrap_or(false),
                        stdout: msg
                            .get("stdout")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        stderr: msg
                            .get("stderr")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        result: msg
                            .get("result")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        result_type: msg
                            .get("result_type")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        output_limit_exceeded: msg
                            .get("output_limit_exceeded")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        error: msg.get("error").and_then(Value::as_str).map(str::to_string),
                        mutated: msg.get("mutated").and_then(Value::as_bool).unwrap_or(false),
                    });
                }
                other => {
                    return Err(RizinError::Io(format!(
                        "unexpected op from python worker: {other:?}"
                    )));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn python_available() -> bool {
        std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[tokio::test]
    async fn repl_persists_globals_handles_callbacks_and_bounds_stdout() {
        if !python_available() {
            return;
        }
        let mut repl = PythonRepl::spawn("python3").expect("spawn python3");
        let ctx = ReplContext {
            session_id: "s1".into(),
            file: "/tmp/sample.bin".into(),
            project: None,
            bits: 64,
        };

        // Persistent variable + callback + AST last-expression eval.
        let out1 = repl
            .exec(
                &ReplRequest {
                    code: "x = rz.cmd('echo hi')\nprint('got:', x)\nlen(x)",
                    persist_globals: true,
                    max_output_chars: 4096,
                    ctx: &ctx,
                    timeout: Duration::from_secs(10),
                },
                None,
                |method, args| async move {
                    assert_eq!(method, "cmd");
                    assert_eq!(args["command"], "echo hi");
                    Ok((json!("hello"), false))
                },
            )
            .await
            .expect("exec 1");
        assert!(out1.ok);
        assert_eq!(out1.stdout, "got: hello\n");
        assert_eq!(out1.result.as_deref(), Some("5"));
        assert_eq!(out1.result_type.as_deref(), Some("int"));

        // Second call sees `x` from persistent namespace.
        let out2 = repl
            .exec(
                &ReplRequest {
                    code: "x.upper()",
                    persist_globals: true,
                    max_output_chars: 4096,
                    ctx: &ctx,
                    timeout: Duration::from_secs(10),
                },
                None,
                |_m, _a| async { Ok((Value::Null, false)) },
            )
            .await
            .expect("exec 2");
        assert!(out2.ok);
        assert_eq!(out2.result.as_deref(), Some("'HELLO'"));

        // Runaway stdout loop aborts cleanly without killing the worker.
        let out3 = repl
            .exec(
                &ReplRequest {
                    code: "for i in range(10000): print('A' * 64)",
                    persist_globals: true,
                    max_output_chars: 512,
                    ctx: &ctx,
                    timeout: Duration::from_secs(10),
                },
                None,
                |_m, _a| async { Ok((Value::Null, false)) },
            )
            .await
            .expect("exec 3");
        assert!(!out3.ok);
        assert!(out3.output_limit_exceeded);
        assert!(out3.stdout.len() <= 512);
        assert!(repl.is_alive());
    }
}

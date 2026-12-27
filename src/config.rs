// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Runtime configuration for the server.

use std::path::PathBuf;
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Verified Rizin configuration commands applied on startup (both `Api` and
/// `Pipe` backends) and re-applied after `.rzdb` project loads (`Po`) so
/// human-oriented visual bloat (ANSI color, UTF-8 box drawing, ASCII jump
/// arrows, hex opcode columns, banners) never pollutes MCP output.
pub const AGENT_CONFIG_COMMANDS: &[&str] = &[
    "e scr.color=0",
    "e scr.interactive=false",
    "e scr.html=false",
    "e scr.utf8=false",
    "e scr.prompt=false",
    "e scr.null=false",
    "e scr.pager=",
    "e scr.columns=240",
    "e scr.last=false",
    "e scr.histsave=false",
    "e scr.pf.short=true",
    "e cfg.fortunes=false",
    "e cfg.seek.silent=true",
    "e log.colors=false",
    "e asm.lines=false",
    "e asm.lines.fcn=false",
    "e asm.lines.bb=false",
    "e asm.lines.out=false",
    "e asm.bytes=false",
    "e asm.marks=false",
    "e asm.tabs=0",
    "e asm.tabs.off=0",
    "e asm.var.summary=2",
    "e asm.sub.varonly=true",
    "e asm.sub.rel=true",
    "e asm.cmt.col=1",
    "e asm.cmt.off=false",
    "e asm.xrefs.max=5",
    "e asm.xrefs.fold=5",
    "e asm.flags.limit=3",
    "e asm.flags.inline=true",
    "e asm.hints=false",
    "e asm.noisy=false",
    "e asm.emu=false",
    "e hex.compact=true",
    "e hex.cols=16",
    "e hex.header=false",
    "e io.unalloc=true",
    "e io.unalloc.ch=?",
    "e search.show_progress=false",
    "e search.maxhits=500",
    "e bin.relocs=true",
    "e bin.demangle=true",
    "e prj.compress=true",
];

/// Output representation for disassembly and hexdump tools.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Structured JSON (the default, preserving backwards compatibility).
    #[default]
    Json,
    /// Compact multi-line plain text optimized for LLM token budgets.
    Text,
}

/// Tool catalog profile controlling which tools are advertised in `tools/list`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ToolProfile {
    /// Advertise all tools permitted by enabled capabilities (default).
    #[default]
    Full,
    /// Advertise only the compact 16-tool agentic core set (session lifecycle,
    /// SQLite mirror, decompile/batch, disasm, hexdump, view/search memory,
    /// annotate_batch, execute_python, reference, raw command/batch) to reduce
    /// `tools/list` schema token overhead.
    Core,
}

/// Which backend the server uses to talk to Rizin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Transport {
    /// In-process via Rizin's C library (fast). Requires the `api` feature.
    /// This is the default when compiled in.
    #[cfg_attr(feature = "api", default)]
    Api,
    /// Out-of-process via a spawned `rizin` and its `-q0` pipe protocol. The
    /// default when the `api` feature is disabled.
    #[cfg_attr(not(feature = "api"), default)]
    Pipe,
    /// Out-of-process via a spawned `rizin --rpc` using LSP `Content-Length`
    /// framed JSON-RPC 2.0 on isolated stdio.
    Rpc,
}

/// Configuration controlling how the server talks to Rizin and which
/// capabilities are exposed.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Which backend to use (in-process API or a spawned process).
    pub transport: Transport,
    /// Path or name of the `rizin` executable to spawn (pipe backend only).
    pub rizin_binary: String,
    /// Whether files may be opened in write mode and write tools used.
    ///
    /// Writing can modify the in-memory buffer and, for files opened with
    /// write access, the file on disk. Disabled by default.
    pub allow_write: bool,
    /// Whether the raw `command` / `command_json` passthrough tools are exposed.
    ///
    /// These give access to the full Rizin command surface (including shell
    /// escapes via `!` and the debugger), so they can be disabled for
    /// locked-down deployments.
    pub allow_raw: bool,
    /// Whether the debugger tools are permitted. Debugging **executes the target
    /// binary**, so this is off by default and separate from `allow_write`.
    pub allow_debug: bool,
    /// Whether the lease-scoped `execute_python` REPL tool is exposed.
    /// Executes arbitrary Python code in a child interpreter, so this is off
    /// by default.
    pub allow_python: bool,
    /// Path or name of the Python 3 executable used by `execute_python`.
    pub python_binary: String,
    /// Optional local path to Rizin's `skills/rizin-analysis/SKILL.md`
    /// exposed via `rizin://docs/rizin-analysis` (no network fetches).
    pub rizin_skill: Option<PathBuf>,
    /// How long to wait for Rizin to become ready after spawning (and for the
    /// optional initial analysis to finish).
    pub startup_timeout: Duration,
    /// How long any single Rizin command may run before it is considered hung;
    /// on timeout the Rizin process is killed and the session is invalidated.
    pub command_timeout: Duration,
    /// Upper bound on the number of bytes a single read/hexdump may return.
    pub max_bytes: u64,
    /// Upper bound on instruction counts for disassembly-style commands.
    pub max_count: u64,
    /// Upper bound on the size of one tool result, in bytes of serialized
    /// output: listings are cut to what fits, text is truncated, and a larger
    /// object is refused.
    pub max_output_bytes: usize,
    /// Number of items a listing returns when the caller gives no `limit`.
    pub default_limit: usize,
    /// An extra FLIRT signature database directory (Rizin's
    /// `flirt.sigdb.path`), e.g. a clone of rizinorg/sigdb.
    pub sigdb_path: Option<String>,
    /// Optional list of directories that filesystem path arguments
    /// (`open_file`, `compare_file`, `flirt_*`, `save_project`) must reside
    /// within. Empty means unrestricted (the default).
    pub allowed_roots: Vec<PathBuf>,
    /// Maximum number of concurrent live sessions (pipe backend; the in-process
    /// API backend always allows at most one live core at a time).
    pub max_sessions: usize,
    /// Optional Rizin startup script (`rizinrc`) sourced via `. <path>` after
    /// applying [`AGENT_CONFIG_COMMANDS`]. By default the pipe backend passes
    /// `-N` so host `~/.rizinrc` files cannot perturb MCP output.
    pub rizinrc: Option<PathBuf>,
    /// Default output format for `disassemble`, `disassemble_function`, and
    /// `hexdump` when the tool call omits `format`.
    pub default_format: OutputFormat,
    /// Tool catalog profile (`full` default, or `core` for a compact 16-tool
    /// schema surface).
    pub tool_profile: ToolProfile,
    /// Explicit tool names removed from `tools/list` and refused if called.
    pub disabled_tools: Vec<String>,
    /// Guard raw `command`/`command_json`/`command_batch` against timeout-prone
    /// patterns (`aaa`/`aaaa`, `pdg`/`pdd` `@@` iterators, `;`-chained
    /// decompilers, `af`/`aa` + `pdg` chains, single-line `*j~` line-greps,
    /// and oversized-CFG `pdg` calls). Disabled by default for passthrough
    /// backwards compatibility.
    pub guard_raw: bool,
    /// Evict the least-recently-used session when `max_sessions` is reached on
    /// `Transport::Pipe` with `new_session: true` instead of failing with
    /// `NotPermitted`. Useful for long-lived shared Streamable HTTP daemons.
    pub evict_lru: bool,
    /// Pass `--no-shell` to `rizin --rpc` (blocks `!`, `!!`, `|`, `>`, `#!`,
    /// and debugging at the Rizin C engine level with a one-way `cfg.shell`
    /// latch, verified via the `ping` handshake). Only applies to
    /// `Transport::Rpc` on Rizin builds supporting `--no-shell`.
    pub no_shell: bool,
    /// Redact suspected LLM prompt-injection bait and cap oversized string
    /// values in text/JSON tool responses (`list_strings`, `exports`,
    /// `decompile`, `disassemble`, `sql_query`, string `search_memory`, and raw
    /// text/JSON commands), while leaving raw hex/memory tools untouched.
    /// Disabled by default for backwards compatibility.
    pub sanitize_prompt_bait: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            transport: Transport::default(),
            rizin_binary: "rizin".to_string(),
            allow_write: false,
            allow_raw: true,
            allow_debug: false,
            allow_python: false,
            python_binary: "python3".to_string(),
            rizin_skill: None,
            startup_timeout: Duration::from_secs(60),
            command_timeout: Duration::from_secs(120),
            max_bytes: 1 << 20, // 1 MiB
            max_count: 100_000,
            max_output_bytes: 128 << 10, // 128 KiB, roughly 32k tokens
            default_limit: 100,
            sigdb_path: None,
            allowed_roots: Vec::new(),
            max_sessions: 8,
            rizinrc: None,
            default_format: OutputFormat::Json,
            tool_profile: ToolProfile::Full,
            disabled_tools: Vec::new(),
            guard_raw: false,
            evict_lru: false,
            no_shell: false,
            sanitize_prompt_bait: false,
        }
    }
}

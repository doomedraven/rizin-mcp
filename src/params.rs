// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Typed parameter structs for the MCP tools.
//!
//! Each struct derives [`serde::Deserialize`] and [`schemars::JsonSchema`] so
//! the `#[tool]` macro can both deserialize incoming arguments and publish a
//! JSON Schema for them. Optional fields use `Option<T>` with defaults applied
//! in the tool body, which keeps every field optional in the schema unless it
//! is genuinely required.

use schemars::JsonSchema;
use serde::Deserialize;

use crate::config::OutputFormat;
use crate::session::AnalysisLevel;

/// Parameters for `open_file`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenFileParams {
    /// Path to the binary/file to open, or a Rizin URI (e.g. `malloc://512`,
    /// `hex://9090`). Use `-` for an empty session (or with `project` to open
    /// a saved `.rzdb` project directly).
    pub path: String,
    /// Analysis depth to run immediately after opening. Defaults to `basic`
    /// (or `none` when loading an existing `project` `.rzdb`).
    #[serde(default)]
    pub analysis: Option<AnalysisLevel>,
    /// Open in write mode. Requires the server to be started with
    /// `--allow-write`.
    #[serde(default)]
    pub write: Option<bool>,
    /// Optional Rizin project file (`.rzdb`). If it already exists it is loaded
    /// via `Po`; otherwise the path is remembered for `save_project` and
    /// `close_file(save=true)`.
    #[serde(default)]
    pub project: Option<String>,
    /// Optional append-only `.rz` mutation journal file on disk (requires
    /// `--allow-write` and honors `--allowed-root`). Replays safe recorded
    /// commands if the file already exists on open and appends new mutations.
    #[serde(default)]
    pub journal_path: Option<String>,
    /// Open as an additional concurrent session instead of replacing the active
    /// session (requires `--transport pipe` when another session is open).
    #[serde(default)]
    pub new_session: Option<bool>,
    /// Reuse an existing live session matching the same file/mode and acquire
    /// an additional refcounted lease on it. If `analysis` is explicitly set to
    /// a deeper level than the reused session, analysis is upgraded in place.
    #[serde(default)]
    pub reuse: Option<bool>,
    /// Discard any existing on-disk `project` (`.rzdb`) or `journal_path`
    /// (`.rz`) and bypass session reuse instead of loading stale state.
    /// Requires `--allow-write` and at least one of `project` or `journal_path`.
    #[serde(default)]
    pub overwrite: Option<bool>,
    /// Optional caller label recorded with the acquired lease (shown in
    /// `list_sessions`).
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional Rizin architecture override for raw shellcode / flat blobs
    /// (e.g. `x86`, `arm`, `mips`, `riscv`).
    #[serde(default)]
    pub arch: Option<String>,
    /// Optional bitness override (`8`, `16`, `32`, or `64`).
    #[serde(default)]
    pub bits: Option<u32>,
    /// Optional base/load address (hex like `0x10000000` or decimal). Maps raw
    /// blobs at this virtual address (`-m`) when `arch` is set, or rebases
    /// structured binaries (`-B`).
    #[serde(default)]
    pub base_addr: Option<String>,
    /// Include a compact triage summary card (`counts`, `sections`,
    /// `suspicious_imports`, `top_functions`) in the open response.
    #[serde(default)]
    pub include_summary: Option<bool>,
}

/// Paging of a listing.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct PageParams {
    /// Index of the first item to return (default 0). Pass the
    /// `next_offset` of the previous page to continue.
    #[serde(default)]
    pub offset: Option<u64>,
    /// Maximum number of items to return (default 100). The server's output
    /// limit may return fewer; `truncated` then says more remain.
    #[serde(default)]
    pub limit: Option<u64>,
}

/// Parameters for `open_data`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenDataParams {
    /// The file's bytes, encoded as `encoding` says.
    pub data: String,
    /// `base64` (default) or `hex`.
    #[serde(default)]
    pub encoding: Option<String>,
    /// A file name to show for it, e.g. `sample.exe`. Defaults to
    /// `sample.bin`.
    #[serde(default)]
    pub name: Option<String>,
    /// Analysis depth to run immediately after opening. Defaults to `basic`.
    #[serde(default)]
    pub analysis: Option<AnalysisLevel>,
    /// Open in write mode (changes stay in the temporary copy). Requires the
    /// server to be started with `--allow-write`.
    #[serde(default)]
    pub write: Option<bool>,
    /// Open as an additional concurrent session instead of replacing the active
    /// session (requires `--transport pipe` when another session is open).
    #[serde(default)]
    pub new_session: Option<bool>,
    /// Optional caller label recorded with the acquired lease.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional Rizin architecture override for raw shellcode / flat blobs
    /// (e.g. `x86`, `arm`, `mips`).
    #[serde(default)]
    pub arch: Option<String>,
    /// Optional bitness override (`8`, `16`, `32`, or `64`).
    #[serde(default)]
    pub bits: Option<u32>,
    /// Optional base/load address (hex like `0x10000000` or decimal).
    #[serde(default)]
    pub base_addr: Option<String>,
    /// Include a compact triage summary card in the open response.
    #[serde(default)]
    pub include_summary: Option<bool>,
}

/// Parameters for `close_file`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct CloseFileParams {
    /// Target session ID returned by `open_file`/`list_sessions`. Defaults to
    /// the active session.
    #[serde(default)]
    pub session_id: Option<String>,
    /// Lease ID returned by `open_file`/`open_data`. When other leases remain,
    /// releases only this lease and keeps the session warm unless `force=true`.
    #[serde(default)]
    pub lease_id: Option<String>,
    /// Save the session to its bound `.rzdb` project before closing (requires
    /// `--allow-write` and a bound project path).
    #[serde(default)]
    pub save: Option<bool>,
    /// Force-close the session immediately even if other leases remain.
    #[serde(default)]
    pub force: Option<bool>,
}

/// Parameters for `session_info`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SessionInfoParams {
    /// Optional session ID returned by `open_file`/`list_sessions`. Defaults to
    /// the active session.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for tools that operate at an optional location.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct AtParams {
    /// Optional location: a hex address (e.g. `0x401000`) or a flag/symbol name
    /// (e.g. `main`, `sym.main`, `entry0`). Defaults to the current seek.
    #[serde(default)]
    pub at: Option<String>,
}

/// Parameters for instruction-count disassembly.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct DisasmParams {
    /// Optional location (hex address or flag/symbol). Defaults to current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Number of instructions to disassemble (default 32).
    #[serde(default)]
    pub count: Option<u64>,
    /// Output representation: `json` (structured `pdj`) or `text` (compact
    /// multi-line disassembly with labels/xrefs). Defaults to the server's
    /// `--default-format` (`json`).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

/// Parameters for hexdumps.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct HexdumpParams {
    /// Optional location (hex address or flag/symbol). Defaults to current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Number of bytes to dump (default 64).
    #[serde(default)]
    pub count: Option<u64>,
    /// Output representation: `json` (byte array `pxj`) or `text` (canonical
    /// 16-byte rows with `??`/`?` markers for unmapped holes via `omlj`).
    /// Defaults to the server's `--default-format` (`json`).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

/// Parameters for raw byte reads.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ReadBytesParams {
    /// Optional location (hex address or flag/symbol). Defaults to current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Number of bytes to read (default 64).
    #[serde(default)]
    pub count: Option<u64>,
    /// Output encoding: `hex` (default) or `base64`.
    #[serde(default)]
    pub encoding: Option<String>,
}

/// Parameters for instruction-level analysis.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct InstructionAnalysisParams {
    /// Optional location (hex address or flag/symbol). Defaults to current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Number of instructions to analyse (default 1).
    #[serde(default)]
    pub count: Option<u64>,
}

/// Parameters for tools requiring an explicit target address.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AddressParams {
    /// Target address (hex like `0x401000`) or a flag/symbol name.
    pub address: String,
}

/// Parameters for the cross-reference listings.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct XrefParams {
    /// Target address (hex like `0x401000`) or a flag/symbol name.
    pub address: String,
    /// Paging.
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for `disassemble_function`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct FunctionPageParams {
    /// Optional location: a hex address (e.g. `0x401000`) or a flag/symbol name
    /// (e.g. `main`, `sym.main`, `entry0`). Defaults to the current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Optional inclusive start address (hex or flag) for mid-function slicing.
    #[serde(default)]
    pub start_addr: Option<String>,
    /// Optional inclusive end address (hex or flag) for mid-function slicing.
    #[serde(default)]
    pub end_addr: Option<String>,
    /// Output representation: `json` (structured `pdfj`) or `text` (compact
    /// multi-line disassembly with labels/xrefs). Defaults to the server's
    /// `--default-format` (`json`).
    #[serde(default)]
    pub format: Option<OutputFormat>,
    /// Paging of the function's instructions.
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for `function_summary`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FunctionSummaryParams {
    /// A location inside the function (hex address or flag/symbol name).
    pub at: String,
    /// Maximum number of callers, callees and strings listed (default 20,
    /// at most 100).
    #[serde(default)]
    pub max_items: Option<u64>,
    /// Number of decompiled lines included (default 30, at most 500).
    #[serde(default)]
    pub snippet_lines: Option<u64>,
}

/// Parameters for `analyze`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct AnalyzeParams {
    /// Analysis depth to run. Defaults to `full` (`aaa`).
    #[serde(default)]
    pub level: Option<AnalysisLevel>,
}

/// Parameters for the raw command tools.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CommandParams {
    /// A single Rizin command line. Chain multiple commands with `;`
    /// (embedded newlines are rejected).
    pub command: String,
}

/// Parameters for `list_strings`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct StringsParams {
    /// Scan the whole file (`izz`) rather than only data sections (`iz`).
    /// Defaults to `true`.
    #[serde(default)]
    pub all: Option<bool>,
    /// Paging.
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for `list_flags`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct FlagsParams {
    /// Restrict to a single flag space (e.g. `symbols`, `strings`, `imports`).
    #[serde(default)]
    pub space: Option<String>,
    /// Paging.
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for `search_string`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchStringParams {
    /// String to search for. Matched as its raw UTF-8 bytes, so any characters
    /// are safe.
    pub query: String,
    /// Paging.
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for `search_bytes`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchBytesParams {
    /// Hex byte pattern, e.g. `90 90`, `9090`, or `0xdeadbeef`.
    pub hex: String,
    /// Paging.
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for `rename_function`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenameFunctionParams {
    /// A location inside the function (hex address or flag/symbol name).
    pub at: String,
    /// The new name, e.g. `parse_args`.
    pub name: String,
}

/// Parameters for `rename_variable`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenameVariableParams {
    /// A location inside the function (hex address or flag/symbol name).
    pub at: String,
    /// The current name of the argument or local variable (see
    /// `function_variables`).
    pub old_name: String,
    /// The new name.
    pub new_name: String,
}

/// Parameters for `set_comment`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetCommentParams {
    /// Address (hex) or flag/symbol name.
    pub address: String,
    /// The comment text (one line).
    pub text: String,
    /// Append to an existing comment instead of replacing it. Defaults to
    /// `false`.
    #[serde(default)]
    pub append: Option<bool>,
}

/// Parameters for `set_flag`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetFlagParams {
    /// Flag name, made of `[A-Za-z0-9_.:]`, e.g. `crypto.key_schedule`.
    pub name: String,
    /// Address (hex) or flag/symbol name the flag marks.
    pub address: String,
    /// Size in bytes of the flagged item. Defaults to 1.
    #[serde(default)]
    pub size: Option<u64>,
}

/// Parameters for `remove_flag`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FlagNameParams {
    /// Flag name.
    pub name: String,
}

/// Parameters for `set_function_signature`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetSignatureParams {
    /// A location inside the function (hex address or flag/symbol name).
    pub at: String,
    /// C prototype, e.g. `int parse_args(int argc, char **argv)`.
    pub signature: String,
}

/// Parameters for `save_project`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SaveProjectParams {
    /// Where to write the Rizin project (`.rzdb`), e.g. `/tmp/sample.rzdb`.
    /// Optional when the session already has a bound `project` path.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional session ID returned by `open_file`/`list_sessions`. Defaults to
    /// the active session.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `write_hex` (write mode only).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteHexParams {
    /// Destination address (hex) or flag/symbol name.
    pub address: String,
    /// Hex bytes to write, e.g. `90 90` or `9090`.
    pub hex: String,
}

/// Parameters for `write_string` (write mode only).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteStringParams {
    /// Destination address (hex) or flag/symbol name.
    pub address: String,
    /// Text to write; written as its raw UTF-8 bytes.
    pub text: String,
}

/// Parameters for `write_assembly` (write mode only).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteAssemblyParams {
    /// Destination address (hex) or flag/symbol name.
    pub address: String,
    /// Assembly to assemble and write, e.g. `mov eax, 1`. Separate several
    /// instructions with `;` or newlines. Assembled for the destination
    /// address, so relative branches are encoded for it.
    pub assembly: String,
}

// --- Hashing ---------------------------------------------------------------

/// Parameters for `hash`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct HashParams {
    /// Digest/checksum/entropy algorithm, e.g. `md5`, `sha256`, `crc32`,
    /// `entropy`. See `hash_algorithms` for the full list.
    pub algo: String,
    /// Optional location (hex address or flag/symbol). Defaults to current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Number of bytes to hash. Defaults to the current block size (256).
    #[serde(default)]
    pub size: Option<u64>,
}

// --- Function signatures ---------------------------------------------------

/// Parameters for value search.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchValueParams {
    /// Integer value to search for, in decimal (`1234`) or hex (`0x401000`).
    pub value: String,
    /// Width in bytes: 1, 2, 4 (default) or 8.
    #[serde(default)]
    pub size: Option<u64>,
    /// Paging.
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for ROP gadget search.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchRopParams {
    /// Gadget to look for, as one or more `;`-separated instructions, e.g.
    /// `pop rdi; ret` or `pop rdi`. Each instruction matches as a substring
    /// (`pop r` matches `pop rdi`), in order; other instructions may come in
    /// between unless `exact` is set.
    pub query: String,
    /// Only return gadgets made of exactly these instructions, in this order,
    /// each matching in full (ignoring case and spacing). Defaults to `false`.
    #[serde(default)]
    pub exact: Option<bool>,
    /// Search from this address on (hex address or flag/symbol name, e.g.
    /// `section..text`). Defaults to the start of the address space.
    #[serde(default)]
    pub from: Option<String>,
    /// Search below this address (hex address or flag/symbol name,
    /// exclusive). Defaults to the end of the address space.
    #[serde(default)]
    pub to: Option<String>,
    /// Paging.
    #[serde(flatten)]
    pub page: PageParams,
}

// --- Diffing ---------------------------------------------------------------

/// Parameters for `compare_bytes`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CompareBytesParams {
    /// Hex byte pattern to compare against, e.g. `90 90` or `9090`.
    pub hex: String,
    /// Optional location (hex address or flag/symbol). Defaults to current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Paging of the differences.
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for `compare_file`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CompareFileParams {
    /// Path to the other file whose contents are compared against the bytes at
    /// the location.
    pub path: String,
    /// Optional location (hex address or flag/symbol). Defaults to current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Paging of the differences.
    #[serde(flatten)]
    pub page: PageParams,
}

// --- RzIL ------------------------------------------------------------------

/// Parameters for `emulate_il`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct EmulateIlParams {
    /// Optional location to start emulation (hex address or flag/symbol).
    /// Defaults to the current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Number of instructions to step (default 1).
    #[serde(default)]
    pub steps: Option<u64>,
}

// --- Debugging -------------------------------------------------------------

/// Parameters for `debug_step`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct DebugStepParams {
    /// Number of instructions to step (default 1).
    #[serde(default)]
    pub count: Option<u64>,
}

// --- Decompilation & plugins -----------------------------------------------

/// Parameters for `decompile`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct DecompileParams {
    /// Optional location (hex address or flag/symbol). Defaults to current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Which decompiler to use: `auto` (default; tries ghidra, then jsdec, then
    /// pseudo-disassembly), `ghidra` (rz-ghidra `pdg`), `jsdec` (`pdd`), or
    /// `pseudo` (built-in pseudo-disassembly, always available).
    #[serde(default)]
    pub decompiler: Option<String>,
    /// Optional 1-based inclusive start line for paginating large functions.
    #[serde(default)]
    pub start_line: Option<u64>,
    /// Optional 1-based inclusive end line for paginating large functions.
    #[serde(default)]
    pub end_line: Option<u64>,
    /// Prefix each returned line with `[L:<n>][0x<addr>]| ` (using rz-ghidra
    /// `pdgj`/`pdgo` offset annotations when available, or `[L:<n>]| `).
    /// Defaults to `false`.
    #[serde(default)]
    pub include_line_prefix: Option<bool>,
    /// Include a list of unique call targets (`afxj`) in `structuredContent`.
    /// Defaults to `false`.
    #[serde(default)]
    pub include_callees: Option<bool>,
    /// Bypass the oversized-function CFG guard (`realsz > 25000`, `nbbs > 400`,
    /// or `edges > 600`) when invoking `rz-ghidra` (`pdg`). Defaults to `false`.
    #[serde(default)]
    pub force_decompile: Option<bool>,
}

/// Parameters for `decompile_batch`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DecompileBatchParams {
    /// 1 to 8 function locations (hex addresses or flag/symbol names) to
    /// decompile in one call.
    pub addresses: Vec<String>,
    /// Decompiler engine: `auto` (default), `ghidra`, `jsdec`, or `pseudo`.
    #[serde(default)]
    pub decompiler: Option<String>,
    /// Maximum lines kept per function (default 150, range 10..=1000).
    #[serde(default)]
    pub max_lines_per_func: Option<u64>,
    /// Include unique call targets (`afxj`) per function (default `true`).
    #[serde(default)]
    pub include_callees: Option<bool>,
    /// Prefix each decompiled line with `[L:<n>][0x<addr>]| ` (default `true`).
    #[serde(default)]
    pub include_line_prefix: Option<bool>,
    /// Output representation: `text` (compact multi-function C dump) or `json`.
    /// Defaults to the server's `--default-format`.
    #[serde(default)]
    pub format: Option<OutputFormat>,
    /// Bypass the oversized-function CFG guard when invoking `rz-ghidra`.
    /// Defaults to `false`.
    #[serde(default)]
    pub force_decompile: Option<bool>,
}

/// One function rename entry for `annotate_batch`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnnotateRename {
    /// Function location (hex address or existing symbol/flag name).
    pub address: String,
    /// New function name.
    pub name: String,
}

/// One comment entry for `annotate_batch`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnnotateComment {
    /// Target location (hex address or symbol/flag name).
    pub address: String,
    /// Comment text (encoded via `CCu base64:...` so any punctuation is safe).
    pub text: String,
}

/// One local variable / parameter rename entry for `annotate_batch`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnnotateVarRename {
    /// Function location (hex address or symbol/flag name).
    pub address: String,
    /// Existing variable or argument name.
    pub old_name: String,
    /// New variable or argument name.
    pub new_name: String,
}

/// One function signature entry for `annotate_batch`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnnotateSignature {
    /// Function location (hex address or symbol/flag name).
    pub address: String,
    /// C prototype, e.g. `int parse_header(const uint8_t *buf, size_t len)`.
    pub signature: String,
}

/// One flag entry for `annotate_batch` (created collision-safely via `f+`).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnnotateFlag {
    /// Target location (hex address or symbol/flag name).
    pub address: String,
    /// Flag name.
    pub name: String,
    /// Optional flag size in bytes (default 1).
    #[serde(default)]
    pub size: Option<u64>,
}

/// Parameters for `annotate_batch`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct AnnotateBatchParams {
    /// Function renames (`afn`).
    #[serde(default)]
    pub renames: Vec<AnnotateRename>,
    /// Address comments (`CCu base64:...`).
    #[serde(default)]
    pub comments: Vec<AnnotateComment>,
    /// Function variable/argument renames (`afvn <new> <old>`).
    #[serde(default)]
    pub var_renames: Vec<AnnotateVarRename>,
    /// Function C signatures (`afs`).
    #[serde(default)]
    pub signatures: Vec<AnnotateSignature>,
    /// Collision-safe flags (`f+`).
    #[serde(default)]
    pub flags: Vec<AnnotateFlag>,
    /// Optional `.rz` script file to apply (confined to `--allowed-root` when
    /// set; restricted to annotation commands under `--no-raw`).
    #[serde(default)]
    pub rz_script_path: Option<String>,
    /// Flush the session's bound `.rzdb` project (`Ps`) after applying changes
    /// (default `false`; requires a bound project path).
    #[serde(default)]
    pub save: Option<bool>,
}

/// Parameters for `command_batch`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CommandBatchParams {
    /// 1 to 50 Rizin commands to execute sequentially in one call.
    pub commands: Vec<String>,
    /// Stop executing remaining commands on the first error (default `false`).
    #[serde(default)]
    pub stop_on_error: Option<bool>,
    /// Output representation: `text` or `json` (defaults to `--default-format`).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

/// Parameters for `view_memory`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ViewMemoryParams {
    /// Optional location (hex address or flag/symbol). Defaults to current seek.
    #[serde(default)]
    pub at: Option<String>,
    /// Number of bytes (or instructions for `code` mode, capped at 200) to render
    /// (default 128, max 4096).
    #[serde(default)]
    pub length: Option<u64>,
    /// Inspection mode: `auto` (default), `code`, `data`, `strings`, or `struct`.
    #[serde(default)]
    pub mode: Option<String>,
    /// C struct/type name when `mode` is `struct` (or `auto` with a struct).
    #[serde(default)]
    pub struct_type: Option<String>,
    /// Output representation: `text` (default WYSIWYG view) or `json`.
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

/// Parameters for `search_memory`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SearchMemoryParams {
    /// Pattern to search for (hex bytes with `?`/`.` wildcards, integer/hex
    /// immediate, ASCII/UTF-16LE string, or XOR string; optional for `crypto`).
    #[serde(default)]
    pub query: Option<String>,
    /// Search mode: `hex` (default), `value`, `string`, `crypto`, or `xor`
    /// (single-byte `0x01..=0xff` XOR brute-force).
    #[serde(default)]
    pub mode: Option<String>,
    /// Integer width in bytes (`1`, `2`, `4`, or `8`) for `value` mode.
    #[serde(default)]
    pub width: Option<u64>,
    /// Maximum hits to return (default 50, max 500).
    #[serde(default)]
    pub max_hits: Option<u64>,
    /// Case-sensitive match for `string` mode (default `false`).
    #[serde(default)]
    pub case_sensitive: Option<bool>,
    /// String encoding for `string` and `xor` modes: `ascii` (default) or
    /// `utf16le`.
    #[serde(default)]
    pub encoding: Option<String>,
    /// Output representation: `text` or `json` (defaults to `--default-format`).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

/// Parameters for `reference`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReferenceParams {
    /// Command prefix or keyword to search in Rizin's live command tree
    /// (e.g. `pdf`, `flirt`, `xref`, `ax`).
    pub query: String,
    /// Paging.
    #[serde(flatten)]
    pub page: PageParams,
}

/// Parameters for `sql_query`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SqlQueryParams {
    /// Read-only SQL statement (`SELECT`, `WITH ...`, or schema `PRAGMA
    /// table_info`/`table_list`). Multiple `;`-separated statements are
    /// executed as a batch. Supports `0x...` hex literals and unsigned 64-bit
    /// comparisons.
    #[serde(default)]
    pub query: Option<String>,
    /// Optional list of up to 16 read-only SQL statements to run in one call.
    #[serde(default)]
    pub queries: Option<Vec<String>>,
    /// Maximum rows returned per statement (default 200, max 2000).
    #[serde(default)]
    pub max_rows: Option<u64>,
    /// Force rebuilding the session's SQLite mirror from Rizin before running
    /// the query (default `false`; mutations invalidate automatically).
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Format address columns as `0x...` hex strings (default `true`).
    #[serde(default)]
    pub format_hex: Option<bool>,
    /// Output representation: `text` or `json` (defaults to `--default-format`).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

/// Parameters for `execute_python`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExecutePythonParams {
    /// Python 3 source code to run in the lease-scoped REPL namespace.
    /// Pre-populated helpers: `rz` (`cmd`, `cmdj`, `sql`, `read_bytes`,
    /// `mapped_segments`, `decompile`, `disassemble`, `hexdump`,
    /// `search_memory`, `annotate_batch`, `save`, `emulate_snippet`),
    /// `session_id`, `file_path`, and `project_path`.
    pub code: String,
    /// Optional lease ID returned by `open_file` to isolate persistent globals
    /// per lease (defaults to the session's shared default namespace).
    #[serde(default)]
    pub lease_id: Option<String>,
    /// Keep variables across `execute_python` calls for this lease (default `true`).
    #[serde(default)]
    pub persist_globals: Option<bool>,
    /// Maximum captured `stdout`/`stderr` characters before aborting a runaway
    /// loop (default 65536, max 262144).
    #[serde(default)]
    pub max_output_chars: Option<u64>,
    /// Flush the session's bound `.rzdb` project (`Ps`) if code mutated the
    /// session (default `false`; requires `--allow-write` and a bound project).
    #[serde(default)]
    pub save: Option<bool>,
}

/// Parameters for FLIRT tools that take a signature file path.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FlirtFileParams {
    /// Path to a FLIRT signature file (`.sig` or `.pat`).
    pub path: String,
}

/// Parameters for `flirt_apply_sigdb`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct FlirtSigdbParams {
    /// Optional filter selecting the signature files whose sigdb path contains
    /// it (e.g. `elf/x86/64` or `libc`); without one, the files matching the
    /// binary's format, architecture, and bits are applied.
    #[serde(default)]
    pub filter: Option<String>,
}

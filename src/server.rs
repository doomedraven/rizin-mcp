// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! The MCP server: every Rizin-backed tool, resource, and prompt.
//!
//! [`RizinServer`] is cheap to clone (it holds an `Arc<SessionManager>`), as
//! required by the rmcp handler model. Tools are grouped roughly as: session
//! lifecycle, binary information, analysis/functions, disassembly/printing,
//! searching, and (optionally) writing.

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::*;
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler};
use rmcp::{prompt, prompt_handler, prompt_router, tool, tool_handler, tool_router};
use serde_json::{Value, json};

use crate::backend::PagedCmdj;
use crate::config::{OutputFormat, ServerConfig, ToolProfile};
use crate::error::{IntoMcp, RizinError};
use crate::output::{Page, paginate, paginate_slice, truncate_text};
use crate::params::*;
use crate::session::{AnalysisLevel, CachedDecompile, OpenOptions, SessionManager};
use crate::status::CmdStatus;
use crate::util::{
    CRYPTO_CONSTANT_PATTERNS, at_suffix, check_decompile_cfg_guard, clamp_count,
    contains_project_load, extract_io_map_ranges, extract_single_pdg_target, filter_script_line,
    format_decompile_annotated, format_decompile_lines, format_decompile_v1_lines,
    format_disasm_ops_text, format_hexdump_text, format_search_memory_text, gadget_matches_exactly,
    is_mutating_raw_command, lookup_containing_function, parse_address_u64, parse_hex_bytes,
    parse_instructions, parse_rop_query, quote_arg, scan_xor_single_byte, search_command_tree,
    strip_rz_ghidra_warnings, to_hex, validate_algo, validate_contained_path, validate_flag_name,
    validate_location, validate_number, validate_project_extension, validate_raw_command_guard,
    validate_script_extension, validate_type_name,
};

/// Resources exposed by the server: `(uri, display name, rizin JSON command)`.
const RESOURCES: &[(&str, &str, &str)] = &[
    ("rizin://info", "binary information (ij)", "ij"),
    ("rizin://functions", "analyzed functions (aflj)", "aflj"),
    ("rizin://strings", "strings (izzj)", "izzj"),
    ("rizin://sections", "sections (iSj)", "iSj"),
    ("rizin://imports", "imports (iij)", "iij"),
    ("rizin://exports", "exports (iEj)", "iEj"),
    ("rizin://symbols", "symbols (isj)", "isj"),
    ("rizin://entrypoints", "entry points (iej)", "iej"),
    ("rizin://headers", "structured header fields (iHj)", "iHj"),
];

/// Static documentation resources readable without an open session:
/// `(uri, display name, markdown body)`.
const DOCS_RESOURCES: &[(&str, &str, &str)] = &[
    (
        "rizin://docs/workflow",
        "Rizin MCP workflow guide and Rizin 0.10 syntax rules",
        crate::docs::WORKFLOW_DOC,
    ),
    (
        "rizin://docs/sql-schema",
        "Read-only SQLite WAL mirror DDL and example queries",
        crate::docs::SQL_SCHEMA_DOC,
    ),
];

/// Internal request bundle for [`RizinServer::decompile_one`].
struct DecompileRequest<'a> {
    suffix: &'a str,
    which: &'a str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    include_prefix: bool,
    include_callees: bool,
    force_decompile: bool,
}

/// Why the sigdb may be empty, and how to fill it.
const SIGDB_HINT: &str = "The sigdb is empty: Rizin installs it only when built with \
    `meson -Dinstall_sigdb=true`. Alternatively clone https://github.com/rizinorg/sigdb and \
    start the server with `--sigdb <dir>` (Rizin's `flirt.sigdb.path`).";

/// Human-readable usage instructions advertised to clients.
const INSTRUCTIONS: &str = "\
Drive the Rizin reverse-engineering framework. Start by calling `open_file` with \
a path (analysis defaults to `basic`/`aa`; pass `project` to load/bind a `.rzdb` \
project, `new_session: true` for concurrent sessions on the `pipe` backend, or \
`reuse: true` to attach a refcounted lease; use `list_sessions` and optional \
`session_id` on any tool or `?session_id=` on resources to target a specific session, \
and `analyze` for deeper passes). Then \
explore with `list_functions`, `function_summary` (a function at a glance), \
`disassemble_function`, `decompile`, `binary_info`, \
`headers`, `list_strings`, `imports`/`exports`/`symbols`, `xrefs_to`/`xrefs_from`, \
and the search tools (`search_string`, `search_bytes`, `search_value`, `search_rop`, \
`search_magic`, `search_crypto`). Inspect function signatures with \
`function_signature`/`function_signature_bytes`, hash regions with `hash`, lift to \
RzIL with `il_function`/`emulate_il`, and diff bytes with `compare_bytes`/`compare_file`. \
Listings are paged: they return `items` with `total` and, when more remain, \
`truncated: true` and `next_offset` to pass as `offset` (use `limit` to change the \
page size). `decompile` uses rz-ghidra or jsdec when installed (see `decompilers`), else built-in \
pseudo-disassembly, and supports `start_line`/`end_line` pagination and `include_line_prefix`. \
`disassemble`, `disassemble_function`, and `hexdump` support `format=\"text\"` for compact \
token-efficient output (or `--default-format text` server-wide). Name library functions with \
the `flirt_*` tools (FLIRT signatures) \
and, when the rz-silhouette plugin is configured, with `silhouette`. \
With --allow-write, record findings with `rename_function`, `rename_variable`, \
`set_comment`, `set_flag`, and `set_function_signature`. \
Dynamic analysis is available via the `debug_*` tools when the server is started with \
--allow-debug. Addresses may be hex (e.g. 0x401000) or flag/symbol names (e.g. main, \
sym.imp.printf). For anything not covered by a dedicated tool, use `command` (text) or \
`command_json` (parsed JSON) to run a raw Rizin command.";

/// The raw passthrough tools, offered only without `--no-raw`.
pub const RAW_TOOLS: &[&str] = &["command", "command_json", "command_batch"];

/// The tools that modify the file or write to disk, offered only with
/// `--allow-write`.
pub const WRITE_TOOLS: &[&str] = &[
    "write_hex",
    "write_string",
    "write_assembly",
    "flirt_create",
    "save_project",
];

/// The tools that change the analysis (names, comments, flags, types),
/// offered only with `--allow-write`. They do not modify the file.
pub const ANNOTATION_TOOLS: &[&str] = &[
    "rename_function",
    "rename_variable",
    "set_comment",
    "remove_comment",
    "set_flag",
    "remove_flag",
    "set_function_signature",
    "annotate_batch",
];

/// The debugger tools, offered only with `--allow-debug`.
pub const DEBUG_TOOLS: &[&str] = &[
    "debug_start",
    "debug_stop",
    "debug_continue",
    "debug_step",
    "debug_registers",
    "debug_breakpoint",
    "debug_breakpoint_remove",
    "debug_breakpoints",
    "debug_backtrace",
    "debug_maps",
    "debug_status",
];

/// The Python REPL tool, offered only with `--allow-python`.
pub const PYTHON_TOOLS: &[&str] = &["execute_python"];

/// Compact 16-tool core catalog selected by `--tool-profile core` (still
/// subject to capability gates such as `--allow-write`, `--allow-python`,
/// `--no-raw`, and the `sqlite` Cargo feature).
pub const CORE_TOOLS: &[&str] = &[
    "open_file",
    "list_sessions",
    "save_project",
    "close_file",
    "sql_query",
    "decompile",
    "decompile_batch",
    "disassemble_function",
    "hexdump",
    "view_memory",
    "search_memory",
    "annotate_batch",
    "execute_python",
    "reference",
    "command",
    "command_batch",
];

/// A Model Context Protocol server backed by a Rizin session pool.
#[derive(Clone)]
pub struct RizinServer {
    manager: Arc<SessionManager>,
    /// The tools this configuration offers.
    tool_router: Arc<ToolRouter<Self>>,
    /// Pre-annotated tool catalog returned by `tools/list` (session-scoped
    /// tools include an optional `session_id` parameter in their JSON schema).
    listed_tools: Arc<Vec<Tool>>,
}

/// Tools that manage sessions globally or declare `session_id` explicitly in
/// their typed parameter struct.
const EXPLICIT_SESSION_TOOLS: &[&str] = &[
    "open_file",
    "open_data",
    "list_sessions",
    "close_file",
    "session_info",
    "save_project",
];

/// Attach an optional `session_id` property to a session-scoped tool's JSON
/// schema so clients discover multi-session targeting via `tools/list`.
fn annotate_session_schema(mut tool: Tool) -> Tool {
    if EXPLICIT_SESSION_TOOLS.contains(&tool.name.as_ref()) {
        return tool;
    }
    let mut schema = (*tool.input_schema).clone();
    let props = schema.entry("properties").or_insert_with(|| json!({}));
    if let Some(obj) = props.as_object_mut() {
        obj.entry("session_id".to_string()).or_insert_with(|| {
            json!({
                "type": ["string", "null"],
                "description": "Optional session ID returned by open_file/list_sessions. Defaults to the active session."
            })
        });
    }
    tool.input_schema = Arc::new(schema);
    tool
}

impl RizinServer {
    /// Create a server with the given configuration and no open file.
    ///
    /// Tools whose capability is disabled are left out of the catalog, so
    /// clients neither see nor try them; their guards stay as a second line.
    pub fn new(config: ServerConfig) -> Self {
        let mut router = Self::tool_router();
        for (enabled, tools) in [
            (config.allow_raw, RAW_TOOLS),
            (config.allow_write, WRITE_TOOLS),
            (config.allow_write, ANNOTATION_TOOLS),
            (config.allow_debug, DEBUG_TOOLS),
            (config.allow_python, PYTHON_TOOLS),
        ] {
            if !enabled {
                for name in tools {
                    router.remove_route(name);
                }
            }
        }
        #[cfg(not(feature = "sqlite"))]
        router.remove_route("sql_query");
        if config.tool_profile == ToolProfile::Core {
            let to_remove: Vec<String> = router
                .list_all()
                .into_iter()
                .map(|t| t.name.into_owned())
                .filter(|name| !CORE_TOOLS.contains(&name.as_str()))
                .collect();
            for name in to_remove {
                router.remove_route(&name);
            }
        }
        for name in &config.disabled_tools {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                router.remove_route(trimmed);
            }
        }
        let listed_tools: Vec<Tool> = router
            .list_all()
            .into_iter()
            .map(annotate_session_schema)
            .collect();
        Self {
            manager: Arc::new(SessionManager::new(config)),
            tool_router: Arc::new(router),
            listed_tools: Arc::new(listed_tools),
        }
    }

    /// Access the shared session manager (used by the binary to open a startup
    /// file before serving).
    pub fn manager(&self) -> Arc<SessionManager> {
        self.manager.clone()
    }

    /// Build a JSON tool result within the output ceiling: an array is cut to
    /// what fits (see [`Self::listing`]); an object over the ceiling becomes an
    /// error result asking for a narrower request.
    fn json_result(&self, value: Value) -> CallToolResult {
        if value.is_array() {
            return self.page_result(value, Page::ALL);
        }
        let value = as_structured(value);
        let size = serde_json::to_string(&value).map_or(0, |s| s.len());
        let max = self.manager.effective_max_output_bytes();
        if size > max {
            return CallToolResult::error(vec![ContentBlock::text(format!(
                "the result is {size} bytes, over the {max}-byte output limit; \
                 narrow the request (e.g. a smaller count or a smaller function), \
                 or raise the server's --max-output-bytes"
            ))]);
        }
        structured_result(value)
    }

    /// Return one page of a listing (`offset`, `limit`, at most
    /// `default_limit` items unless asked otherwise) as `{"items", "total",
    /// "offset", "returned", "truncated"[, "next_offset"]}`.
    fn listing(&self, value: Value, p: &PageParams) -> CallToolResult {
        if value.is_array() {
            self.page_result(value, self.page(p))
        } else {
            self.json_result(value)
        }
    }

    /// Run a JSON listing command using server-side RPC `offset`/`limit`
    /// pagination and `rizin.chunk` streaming when supported, preserving the
    /// exact [`Self::listing`] envelope and byte ceiling.
    async fn listing_cmdj(
        &self,
        cmd: &str,
        p: &PageParams,
        sanitize_max_chars: Option<usize>,
    ) -> Result<CallToolResult, ErrorData> {
        let page = self.page(p);
        match self.manager.cmdj_paged(cmd, page).await.mcp()? {
            PagedCmdj::Paged {
                mut items,
                total,
                offset,
            } => {
                if let Some(max_chars) = sanitize_max_chars {
                    let val = self.maybe_sanitize_json(Value::Array(items), max_chars);
                    items = match val {
                        Value::Array(a) => a,
                        _ => Vec::new(),
                    };
                }
                Ok(structured_result(paginate_slice(
                    items,
                    total,
                    offset,
                    self.manager.effective_max_output_bytes(),
                )))
            }
            PagedCmdj::Full(mut val) => {
                if let Some(max_chars) = sanitize_max_chars {
                    val = self.maybe_sanitize_json(val, max_chars);
                }
                Ok(self.listing(val, p))
            }
        }
    }

    /// The page requested by `p`, with the configured default limit.
    fn page(&self, p: &PageParams) -> Page {
        let to_usize = |v: u64| usize::try_from(v).unwrap_or(usize::MAX);
        Page {
            offset: p.offset.map_or(0, to_usize),
            limit: Some(
                p.limit
                    .map_or(self.manager.config().default_limit, to_usize)
                    .max(1),
            ),
        }
    }

    fn page_result(&self, value: Value, page: Page) -> CallToolResult {
        let items = match value {
            Value::Array(items) => items,
            other => vec![other],
        };
        structured_result(paginate(
            items,
            page,
            self.manager.effective_max_output_bytes(),
        ))
    }

    /// Build a plain-text tool result within the output ceiling.
    fn text_result(&self, text: impl Into<String>) -> CallToolResult {
        let (text, _) = truncate_text(text.into(), self.manager.effective_max_output_bytes());
        CallToolResult::success(vec![ContentBlock::text(text)])
    }

    /// Build a tool result whose body is plain text (e.g. decompiled code, kept
    /// pristine for reading) but which also carries structured metadata.
    fn text_result_meta(&self, text: impl Into<String>, meta: Value) -> CallToolResult {
        let (text, truncated) =
            truncate_text(text.into(), self.manager.effective_max_output_bytes());
        let mut meta = as_structured(meta);
        if truncated {
            meta["truncated"] = json!(true);
        }
        let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
        result.structured_content = Some(meta);
        result
    }

    fn maybe_sanitize_json(&self, mut value: Value, max_string_chars: usize) -> Value {
        if self.manager.config().sanitize_prompt_bait {
            crate::anti_llm::sanitize_json_value(&mut value, max_string_chars);
        }
        value
    }

    fn maybe_sanitize_text(&self, text: String, max_line_chars: usize) -> String {
        if self.manager.config().sanitize_prompt_bait {
            crate::anti_llm::redact_prompt_bait_text(&text, max_line_chars).0
        } else {
            text
        }
    }

    /// Guard used by the write tools.
    async fn ensure_write(&self) -> Result<(), ErrorData> {
        if !self.manager.config().allow_write {
            return Err(RizinError::NotPermitted(
                "write tools are disabled; start the server with --allow-write".into(),
            )
            .to_error_data());
        }
        let state = self.manager.state_for(None).await.mcp()?;
        if !state.open {
            return Err(RizinError::NoFileOpen.to_error_data());
        }
        if !state.write {
            return Err(RizinError::NotPermitted(
                "the current file was opened read-only; reopen with write=true".into(),
            )
            .to_error_data());
        }
        Ok(())
    }

    /// Guard used by the annotation tools: they change the analysis, not the
    /// file, so a read-only file is fine.
    async fn ensure_annotate(&self) -> Result<(), ErrorData> {
        if !self.manager.config().allow_write {
            return Err(RizinError::NotPermitted(
                "annotation tools are disabled; start the server with --allow-write".into(),
            )
            .to_error_data());
        }
        if !self.manager.state_for(None).await.mcp()?.open {
            return Err(RizinError::NoFileOpen.to_error_data());
        }
        Ok(())
    }

    /// Validate a filesystem path argument (non-empty, bounded length, within
    /// `--allowed-root` when configured) and return it double-quoted for Rizin.
    fn check_file_arg(&self, path: &str) -> Result<String, ErrorData> {
        if path.is_empty() || path.len() > 4096 {
            return Err(RizinError::InvalidArgument {
                arg: path.to_string(),
                reason: "path is empty or too long".into(),
            }
            .to_error_data());
        }
        validate_contained_path(path, &self.manager.config().allowed_roots).mcp()?;
        quote_arg(path).mcp()
    }

    /// Format a resource JSON value within `max_output_bytes`.
    ///
    /// Arrays are paginated with [`Page::ALL`]; `rizin://disasm/` objects have
    /// their `ops` array paginated to fit; oversized non-array objects are
    /// rejected with a clear hint.
    fn format_resource(&self, uri: &str, mut value: Value) -> Result<String, ErrorData> {
        let max = self.manager.config().max_output_bytes;
        if uri.starts_with("rizin://disasm/")
            && let Some(Value::Array(ops)) = value.get_mut("ops").map(Value::take)
        {
            let rest = serde_json::to_string(&value).map_or(0, |s| s.len()) + 256;
            let budget = max.saturating_sub(rest);
            let mut page = paginate(ops, Page::ALL, budget);
            value["ops"] = page["items"].take();
            if let Some(obj) = page.as_object_mut() {
                obj.remove("items");
            }
            value["ops_page"] = page;
        }
        if let Value::Array(items) = value {
            let paged = paginate(items, Page::ALL, max);
            return Ok(serde_json::to_string(&paged).unwrap_or_else(|_| paged.to_string()));
        }
        let compact = serde_json::to_string(&value).unwrap_or_else(|_| value.to_string());
        if compact.len() > max {
            return Err(ErrorData::invalid_params(
                format!(
                    "resource {uri} is {} bytes, over the {max}-byte output limit; \
                     use the paged tools instead, or raise the server's --max-output-bytes",
                    compact.len()
                ),
                None,
            ));
        }
        let pretty = serde_json::to_string_pretty(&value).unwrap_or_else(|_| compact.clone());
        Ok(if pretty.len() <= max { pretty } else { compact })
    }

    /// Run a command that changes state, failing also when Rizin logs an
    /// error but reports success, as `f`, `afvn`, `wx` and `Fs` do before
    /// Rizin 0.10. A successful command is recorded for `export_annotations`.
    async fn cmd_strict(&self, cmd: &str) -> Result<String, ErrorData> {
        let out = self.manager.exec(cmd).await.mcp()?;
        let out = crate::backend::check_strict(cmd, out).mcp()?;
        self.manager.record(cmd.to_string()).await;
        Ok(out.output)
    }

    /// The address `loc` (a hex address or flag) stands for, as `0x...`.
    async fn resolve(&self, loc: &str) -> Result<String, ErrorData> {
        let loc = validate_location(loc).mcp()?;
        let addr = self.manager.cmd(&format!("s @ {loc}")).await.mcp()?;
        let addr = addr.trim();
        // A pipe to Rizin before 0.10 prints nothing for an unknown flag.
        if !addr.starts_with("0x") {
            return Err(RizinError::InvalidArgument {
                arg: loc,
                reason: "not a known address or flag".into(),
            }
            .to_error_data());
        }
        Ok(addr.to_string())
    }

    /// The `@e:` settings that restrict a `/R` search to `[from, to)`, each
    /// bound a location; empty when neither is given.
    async fn search_range(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<String, ErrorData> {
        let address = |loc: &str, addr: String| {
            u64::from_str_radix(addr.trim_start_matches("0x"), 16).map_err(|_| {
                RizinError::InvalidArgument {
                    arg: loc.to_string(),
                    reason: format!("Rizin resolved it to `{addr}`, not an address"),
                }
                .to_error_data()
            })
        };
        let mut bounds = String::new();
        let mut start = 0;
        if let Some(from) = from {
            start = address(from, self.resolve(from).await?)?;
            bounds.push_str(&format!(" @e:search.from=0x{start:x}"));
        }
        if let Some(to) = to {
            let end = address(to, self.resolve(to).await?)?;
            // Rizin only warns about `search.to=0` and then searches
            // everything from `from` on.
            if end <= start {
                return Err(RizinError::InvalidArgument {
                    arg: to.to_string(),
                    reason: format!("`to` (0x{end:x}) must be above `from` (0x{start:x})"),
                }
                .to_error_data());
            }
            bounds.push_str(&format!(" @e:search.to=0x{end:x}"));
        }
        Ok(bounds)
    }

    /// The start address and `afij` entry of the function covering `loc`.
    async fn function_at(&self, loc: &str) -> Result<(String, Value), ErrorData> {
        let addr = self.resolve(loc).await?;
        let info = self.manager.cmdj(&format!("afij @ {addr}")).await.mcp()?;
        let Some(func) = info.as_array().and_then(|a| a.first()).cloned() else {
            return Err(RizinError::InvalidArgument {
                arg: loc.to_string(),
                reason: "no function there (analyze it first, e.g. with analyze_function)".into(),
            }
            .to_error_data());
        };
        let start = func
            .get("offset")
            .and_then(Value::as_u64)
            .map_or(addr, |o| format!("0x{o:x}"));
        Ok((start, func))
    }

    /// Decompile the function at `suffix` (an `at_suffix`) with the engine
    /// selection `which`, returning the engine used, its text, and the
    /// engines skipped and why.
    async fn decompile_text(
        &self,
        suffix: &str,
        which: &str,
    ) -> Result<(&'static str, String, serde_json::Map<String, Value>), ErrorData> {
        // (engine name, command) candidates for each selection.
        let ghidra = ("ghidra", format!("pdg{suffix}"));
        let jsdec = ("jsdec", format!("pdd{suffix}"));
        // Pseudo-disassembly of the whole function, with temporary evals so the
        // global settings are left untouched. Without the jump arrows
        // (`asm.lines`), which Rizin omits from captured in-process output, the
        // text is the same on both backends. `pdr` walks the basic blocks:
        // `pdf` spends seconds per pointer operand in a large function.
        let pseudo = (
            "pseudo",
            format!("pdr @e:asm.pseudo=true @e:asm.lines=false{suffix}"),
        );

        let candidates: Vec<(&'static str, String)> = match which {
            "auto" => vec![ghidra, jsdec, pseudo],
            "ghidra" => vec![ghidra],
            "jsdec" => vec![jsdec],
            "pseudo" => vec![pseudo],
            other => {
                return Err(RizinError::InvalidArgument {
                    arg: other.to_string(),
                    reason: "decompiler must be auto, ghidra, jsdec, or pseudo".into(),
                }
                .to_error_data());
            }
        };

        // Only a missing plugin (or an empty result) moves on to the next
        // engine: an engine that ran and failed (e.g. no function there,
        // guardrail, interrupt, or error diagnostic) would fail the same way
        // in the next one, and a timeout or dead session must not be retried.
        let mut skipped = serde_json::Map::new();
        for (engine, cmd) in candidates {
            let out = self.manager.exec(&cmd).await.mcp()?;
            match crate::backend::check(&cmd, out) {
                Ok(out) if !out.output.trim().is_empty() => {
                    return Ok((engine, out.output, skipped));
                }
                // A pipe to Rizin before 0.10 sees a failure only as no output
                // and an error message, and rz-ghidra prints guardrail/error
                // lines to stderr with status OK.
                Ok(out) => {
                    if let Some(err) =
                        classify_decompiler_messages(&cmd, engine, out.status, &out.messages)
                    {
                        return Err(err);
                    }
                    skipped.insert(engine.to_string(), json!("no output"));
                }
                Err(RizinError::CommandFailed {
                    status: CmdStatus::NonExistingCmd,
                    ..
                }) => {
                    skipped.insert(engine.to_string(), json!("not installed"));
                }
                Err(e) => return Err(e.to_error_data()),
            }
        }

        let missing = skipped.values().any(|v| v == "not installed");
        let hint = if missing {
            "no decompiler output: the requested engine is not installed. Install the \
             rz-ghidra (pdg) or jsdec (pdd) plugin, or use decompiler=\"pseudo\"."
        } else {
            "no decompiler output for the function at this location."
        };
        Err(RizinError::NotPermitted(hint.into()).to_error_data())
    }

    /// Resolve flag names (`fd @ 0x...`) for a slice of addresses, batching
    /// deduplicated lookups into a single RPC `batch` RTT when supported.
    async fn names_at(&self, addrs: &[u64]) -> Vec<String> {
        if addrs.is_empty() {
            return Vec::new();
        }
        let mut unique: Vec<u64> = Vec::with_capacity(addrs.len());
        let mut index: std::collections::HashMap<u64, usize> =
            std::collections::HashMap::with_capacity(addrs.len());
        for &a in addrs {
            if let std::collections::hash_map::Entry::Vacant(e) = index.entry(a) {
                e.insert(unique.len());
                unique.push(a);
            }
        }
        let cmds: Vec<String> = unique.iter().map(|a| format!("fd @ 0x{a:x}")).collect();
        let mut resolved = vec![String::new(); unique.len()];
        if let Ok(outputs) = self.manager.exec_batch(&cmds, false).await {
            for (slot, out) in resolved.iter_mut().zip(outputs) {
                if !out.status.is_failure() {
                    *slot = out.output.trim().to_string();
                }
            }
        }
        addrs.iter().map(|a| resolved[index[a]].clone()).collect()
    }

    /// Guard used by the raw command tools.
    fn ensure_raw(&self) -> Result<(), ErrorData> {
        if !self.manager.config().allow_raw {
            return Err(RizinError::NotPermitted(
                "raw command tools are disabled (server started with --no-raw)".into(),
            )
            .to_error_data());
        }
        Ok(())
    }

    /// Guard used by the debugger tools.
    async fn ensure_debug(&self) -> Result<(), ErrorData> {
        if !self.manager.config().allow_debug {
            return Err(RizinError::NotPermitted(
                "debugger tools are disabled; start the server with --allow-debug \
                 (note: debugging executes the target binary)"
                    .into(),
            )
            .to_error_data());
        }
        if !self.manager.state_for(None).await.mcp()?.open {
            return Err(RizinError::NoFileOpen.to_error_data());
        }
        Ok(())
    }

    /// Guard used by the `execute_python` REPL tool.
    fn ensure_python(&self) -> Result<(), ErrorData> {
        if !self.manager.config().allow_python {
            return Err(RizinError::NotPermitted(
                "execute_python is disabled; start the server with --allow-python".into(),
            )
            .to_error_data());
        }
        Ok(())
    }

    /// Dispatch a callback invoked by the lease-scoped Python REPL worker
    /// (`rz.*` proxy methods) while enforcing all server capability policies.
    async fn dispatch_python_callback(
        &self,
        method: &str,
        args: Value,
    ) -> Result<(Value, bool), String> {
        let err_str = |e: ErrorData| e.message.into_owned();
        let extract = |res: CallToolResult| -> Result<Value, String> {
            if res.is_error == Some(true) {
                let msg = res
                    .content
                    .first()
                    .and_then(|c| c.as_text())
                    .map(|t| t.text.clone())
                    .unwrap_or_else(|| "tool returned error".into());
                return Err(msg);
            }
            if let Some(sc) = res.structured_content {
                return Ok(sc);
            }
            let text = res
                .content
                .first()
                .and_then(|c| c.as_text())
                .map(|t| t.text.clone())
                .unwrap_or_default();
            Ok(json!(text))
        };

        match method {
            "cmd" => {
                self.ensure_raw().map_err(err_str)?;
                let cmd = args
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let out = self.manager.cmd(cmd).await.map_err(|e| e.to_string())?;
                self.manager.bump_mutation_rev().await;
                Ok((json!(out), true))
            }
            "cmdj" => {
                self.ensure_raw().map_err(err_str)?;
                let cmd = args
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let val = self.manager.cmdj(cmd).await.map_err(|e| e.to_string())?;
                self.manager.bump_mutation_rev().await;
                Ok((val, true))
            }
            "sql" => {
                #[cfg(not(feature = "sqlite"))]
                {
                    let _ = args;
                    Err("sql_query requires the sqlite Cargo feature".into())
                }
                #[cfg(feature = "sqlite")]
                {
                    let q = args
                        .get("query")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let stmts = crate::sqlite::split_sql_statements(q);
                    if stmts.is_empty() {
                        return Err("empty SQL query".into());
                    }
                    let max_rows = usize::try_from(
                        args.get("max_rows")
                            .and_then(Value::as_u64)
                            .unwrap_or(crate::sqlite::DEFAULT_MAX_ROWS as u64)
                            .clamp(1, crate::sqlite::HARD_MAX_ROWS as u64),
                    )
                    .unwrap_or(crate::sqlite::DEFAULT_MAX_ROWS);
                    let refresh = args
                        .get("refresh")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let format_hex = args
                        .get("format_hex")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let val = self
                        .manager
                        .sql_query(&stmts, max_rows, refresh, format_hex)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok((val, false))
                }
            }
            "read_bytes" => {
                let addr_raw = args.get("addr").and_then(Value::as_str).unwrap_or("0");
                let total = usize::try_from(
                    args.get("length")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        .min(crate::python::MAX_READ_BYTES as u64),
                )
                .unwrap_or(0);
                if total == 0 {
                    return Ok((json!(""), false));
                }
                let resolved = self.resolve(addr_raw).await.map_err(err_str)?;
                let base = parse_address_u64(&resolved);
                let mut out = Vec::with_capacity(total);
                let mut off = 0usize;
                const CHUNK: usize = 32 * 1024;
                while off < total {
                    let take = (total - off).min(CHUNK);
                    let loc = match base {
                        Some(b) => format!("0x{:x}", b.saturating_add(off as u64)),
                        None if off == 0 => resolved.clone(),
                        None => format!("{resolved}+0x{off:x}"),
                    };
                    let hex_str = self
                        .manager
                        .cmd(&format!("p8 {take} @ {loc}"))
                        .await
                        .map_err(|e| e.to_string())?;
                    let chunk = parse_hex_bytes(hex_str.trim()).map_err(|e| e.to_string())?;
                    if chunk.is_empty() {
                        break;
                    }
                    let got = chunk.len();
                    out.extend_from_slice(&chunk);
                    if got < take {
                        break;
                    }
                    off += got;
                }
                out.truncate(total);
                Ok((json!(BASE64.encode(out)), false))
            }
            "mapped_segments" => {
                let budget = usize::try_from(
                    args.get("max_total_bytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(8 * 1024 * 1024)
                        .clamp(1024, 16 * 1024 * 1024),
                )
                .unwrap_or(8 * 1024 * 1024);
                let segs = self.read_mapped_segments(budget).await;
                let arr: Vec<Value> = segs
                    .into_iter()
                    .map(|(base, name, bytes)| {
                        json!({
                            "base": base,
                            "name": name,
                            "data_b64": BASE64.encode(bytes),
                        })
                    })
                    .collect();
                Ok((Value::Array(arr), false))
            }
            "decompile" => {
                let p: DecompileParams = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let res = self.decompile(Parameters(p)).await.map_err(err_str)?;
                let text = res
                    .content
                    .first()
                    .and_then(|c| c.as_text())
                    .map(|t| t.text.clone())
                    .unwrap_or_default();
                let mut val = res.structured_content.unwrap_or_else(|| json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("code".into(), json!(text));
                }
                Ok((val, false))
            }
            "decompile_batch" => {
                let p: DecompileBatchParams =
                    serde_json::from_value(args).map_err(|e| e.to_string())?;
                let res = self.decompile_batch(Parameters(p)).await.map_err(err_str)?;
                Ok((extract(res)?, false))
            }
            "disassemble" => {
                let p: DisasmParams = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let res = self.disassemble(Parameters(p)).await.map_err(err_str)?;
                Ok((extract(res)?, false))
            }
            "hexdump" => {
                let p: HexdumpParams = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let res = self.hexdump(Parameters(p)).await.map_err(err_str)?;
                Ok((extract(res)?, false))
            }
            "view_memory" => {
                let p: ViewMemoryParams =
                    serde_json::from_value(args).map_err(|e| e.to_string())?;
                let res = self.view_memory(Parameters(p)).await.map_err(err_str)?;
                Ok((extract(res)?, false))
            }
            "search_memory" => {
                let p: SearchMemoryParams =
                    serde_json::from_value(args).map_err(|e| e.to_string())?;
                let res = self.search_memory(Parameters(p)).await.map_err(err_str)?;
                Ok((extract(res)?, false))
            }
            "annotate_batch" => {
                let p: AnnotateBatchParams =
                    serde_json::from_value(args).map_err(|e| e.to_string())?;
                let res = self.annotate_batch(Parameters(p)).await.map_err(err_str)?;
                let val = extract(res)?;
                let mutated = val.get("applied").and_then(Value::as_u64).unwrap_or(0) > 0;
                Ok((val, mutated))
            }
            "save" => {
                let p: SaveProjectParams =
                    serde_json::from_value(args).map_err(|e| e.to_string())?;
                let res = self.save_project(Parameters(p)).await.map_err(err_str)?;
                Ok((extract(res)?, false))
            }
            other => Err(format!("unknown rz helper method: '{other}'")),
        }
    }

    /// Run a JSON command, returning `default` when the command produced no
    /// output or failed while running. Used for optional metadata (absent on
    /// some formats; `iCj` fails on an unsigned ELF before Rizin 0.10) and for
    /// scans whose database may be unavailable, so "no data" is not an error.
    /// A command that does not exist or was called wrongly is still an error.
    async fn cmdj_optional(&self, cmd: &str, default: Value) -> Result<Value, ErrorData> {
        match self.manager.cmdj(cmd).await {
            Ok(value) => Ok(value),
            Err(RizinError::EmptyJson { .. })
            | Err(RizinError::CommandFailed {
                status: CmdStatus::Error | CmdStatus::Failed,
                ..
            }) => Ok(default),
            Err(e) => Err(e.to_error_data()),
        }
    }

    /// Write `bytes` at `loc` and read them back. Before Rizin 0.10, `wx`
    /// reports success even when it could not write (an unmapped address, a
    /// read-only map), saying so only in an error message.
    async fn write_verified(&self, loc: &str, bytes: &[u8]) -> Result<(), ErrorData> {
        let cmd = format!("wx {} @ {loc}", to_hex(bytes));
        let out = self.manager.exec(&cmd).await.mcp()?;
        let failed = |detail: String| {
            RizinError::WriteFailed {
                at: loc.to_string(),
                len: bytes.len(),
                detail,
            }
            .to_error_data()
        };
        // The same error whether the status or only the message says so.
        if matches!(out.status, CmdStatus::Error | CmdStatus::Failed) {
            return Err(failed(out.detail()));
        }
        let out = crate::backend::check(&cmd, out).mcp()?;
        let errors: Vec<&str> = out
            .messages
            .iter()
            .map(String::as_str)
            .filter(|m| m.starts_with("ERROR"))
            .collect();
        if !errors.is_empty() {
            return Err(failed(errors.join("\n")));
        }
        let back = self
            .manager
            .cmd(&format!("p8 {} @ {loc}", bytes.len()))
            .await
            .mcp()?;
        if parse_hex_bytes(back.trim()).ok().as_deref() != Some(bytes) {
            return Err(failed(format!(
                "read back {} instead of {}",
                back.trim(),
                to_hex(bytes)
            )));
        }
        let addr = self.resolve(loc).await?;
        self.manager
            .record(format!("wx {} @ {addr}", to_hex(bytes)))
            .await;
        Ok(())
    }

    /// Whether a function covers the location of `suffix` (an `at_suffix`).
    async fn has_function(&self, suffix: &str) -> bool {
        self.manager
            .cmdj(&format!("afij{suffix}"))
            .await
            .is_ok_and(|v| v.as_array().is_some_and(|a| !a.is_empty()))
    }

    /// The number of flags in the `flirt` flag space, which FLIRT matches
    /// create.
    async fn flirt_flag_count(&self) -> Result<u64, ErrorData> {
        let spaces = self.cmdj_optional("fslj", json!([])).await?;
        Ok(spaces
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s.get("name").and_then(Value::as_str) == Some("flirt"))
            .and_then(|s| s.get("count").and_then(Value::as_u64))
            .unwrap_or(0))
    }

    /// Map a missing plugin command to a hint naming the plugin.
    fn plugin_hint(e: RizinError, hint: &str) -> ErrorData {
        match e {
            RizinError::CommandFailed {
                status: CmdStatus::NonExistingCmd | CmdStatus::Failed,
                ..
            } => RizinError::NotPermitted(hint.into()).to_error_data(),
            e => e.to_error_data(),
        }
    }
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

#[tool_router]
impl RizinServer {
    // --- Session lifecycle ------------------------------------------------

    /// Open a binary/file (or Rizin URI / `.rzdb` project) and run initial
    /// analysis.
    #[tool(
        description = "Open a binary file (or Rizin URI like malloc://512) and run \
        initial analysis. Returns session_id, lease_id, and binary info. Pass `project` \
        to load/bind a `.rzdb` project, `new_session: true` to open alongside existing \
        sessions (pipe backend), or `reuse: true` to acquire a shared refcounted lease.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn open_file(
        &self,
        Parameters(p): Parameters<OpenFileParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let overwrite = p.overwrite.unwrap_or(false);
        let upgrade_on_reuse = p.analysis.is_some();
        let base_addr = match p.base_addr.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                Some(parse_address_u64(raw).ok_or_else(|| {
                    RizinError::InvalidArgument {
                        arg: raw.to_string(),
                        reason: "base_addr must be a decimal or 0x-hexadecimal unsigned integer"
                            .into(),
                    }
                    .to_error_data()
                })?)
            }
            _ => None,
        };
        let info = self
            .manager
            .open_with_options(
                &p.path,
                OpenOptions {
                    analysis: p.analysis,
                    upgrade_on_reuse,
                    write: p.write.unwrap_or(false),
                    project: p.project,
                    journal_path: p.journal_path,
                    overwrite,
                    new_session: p.new_session.unwrap_or(false),
                    reuse: p.reuse.unwrap_or(false),
                    client_id: p.client_id,
                    arch: p.arch,
                    bits: p.bits,
                    base_addr,
                    include_summary: p.include_summary.unwrap_or(false),
                },
            )
            .await
            .mcp()?;
        Ok(self.json_result(serde_json::to_value(info).unwrap_or(Value::Null)))
    }

    /// Open bytes sent by the client.
    #[tool(
        description = "Open a file sent as data (base64 by default, or hex) instead of a path, \
        e.g. a sample attached in the chat, and run initial analysis like open_file. The bytes \
        go to a private temporary file deleted when the session ends. Up to 64 MiB.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn open_data(
        &self,
        Parameters(p): Parameters<OpenDataParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let encoding = p.encoding.as_deref().unwrap_or("base64").to_lowercase();
        let bytes = match encoding.as_str() {
            // Accept line-wrapped base64.
            "base64" => {
                let compact: String = p.data.split_whitespace().collect();
                BASE64.decode(compact).map_err(|e| {
                    RizinError::InvalidArgument {
                        arg: "data".into(),
                        reason: format!("invalid base64: {e}"),
                    }
                    .to_error_data()
                })?
            }
            "hex" => parse_hex_bytes(&p.data).mcp()?,
            other => {
                return Err(RizinError::InvalidArgument {
                    arg: other.to_string(),
                    reason: "encoding must be 'base64' or 'hex'".into(),
                }
                .to_error_data());
            }
        };
        let name = p.name.as_deref().unwrap_or("sample.bin");
        let has_raw_arch = p.arch.as_deref().is_some_and(|a| !a.trim().is_empty());
        let analysis = p.analysis.unwrap_or(if has_raw_arch {
            AnalysisLevel::None
        } else {
            AnalysisLevel::default()
        });
        let base_addr = match p.base_addr.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                Some(parse_address_u64(raw).ok_or_else(|| {
                    RizinError::InvalidArgument {
                        arg: raw.to_string(),
                        reason: "base_addr must be a decimal or 0x-hexadecimal unsigned integer"
                            .into(),
                    }
                    .to_error_data()
                })?)
            }
            _ => None,
        };
        let info = self
            .manager
            .open_bytes_with_options(
                &bytes,
                name,
                OpenOptions {
                    analysis: Some(analysis),
                    write: p.write.unwrap_or(false),
                    new_session: p.new_session.unwrap_or(false),
                    client_id: p.client_id,
                    arch: p.arch,
                    bits: p.bits,
                    base_addr,
                    include_summary: p.include_summary.unwrap_or(false),
                    ..Default::default()
                },
            )
            .await
            .mcp()?;
        Ok(self.json_result(serde_json::to_value(info).unwrap_or(Value::Null)))
    }

    /// List all open sessions and their active leases.
    #[tool(
        description = "List all open Rizin sessions with their session_id, file/project path, \
        lease_count, caller labels, and whether each session is active and alive.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_sessions(&self) -> Result<CallToolResult, ErrorData> {
        let items = self.manager.list_sessions().await;
        let active = self.manager.active_session_id().await;
        let max_sessions = self.manager.effective_max_sessions();
        Ok(self.json_result(json!({
            "items": items,
            "total": items.len(),
            "active_session_id": active,
            "max_sessions": max_sessions,
        })))
    }

    /// Release a lease or close a session.
    #[tool(
        description = "Close an open file/session or release a single refcounted lease_id. \
        When other leases remain, keeps the session warm unless force=true. Pass save=true \
        (requires --allow-write and a bound project) to save the .rzdb project first.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn close_file(
        &self,
        Parameters(p): Parameters<CloseFileParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let info = self
            .manager
            .close_session(
                p.session_id.as_deref(),
                p.lease_id.as_deref(),
                p.save.unwrap_or(false),
                p.force.unwrap_or(false),
            )
            .await
            .mcp()?;
        Ok(self.json_result(serde_json::to_value(info).unwrap_or(Value::Null)))
    }

    /// Report session state and binary info.
    #[tool(
        description = "Report whether a file is open, its session_id, path/project/mode, \
        lease count, and binary info (ij).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn session_info(
        &self,
        Parameters(p): Parameters<SessionInfoParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let state = self
            .manager
            .state_for(p.session_id.as_deref())
            .await
            .mcp()?;
        let info = if state.open {
            self.manager
                .cmdj_in(state.session_id.as_deref(), "ij")
                .await
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        Ok(self.json_result(json!({ "session": state, "info": info })))
    }

    /// Search Rizin's live command reference (`?+j`).
    #[tool(
        description = "Search Rizin's live command reference tree (`?+j`, Rizin 0.10+) by \
        command prefix or keyword (e.g. `pdf`, `flirt`, `xref`), plus radare2-to-Rizin \
        syntax trap hints. Cached per session.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn reference(
        &self,
        Parameters(p): Parameters<ReferenceParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let tree = self.manager.command_tree_in(None).await.mcp()?;
        let hits = search_command_tree(&tree, &p.query).mcp()?;
        let hints = crate::docs::lookup_trap_hints(&p.query);
        let mut res = self.listing(Value::Array(hits), &p.page);
        if !hints.is_empty()
            && let Some(sc) = res.structured_content.as_mut()
            && let Some(obj) = sc.as_object_mut()
        {
            obj.insert("hints".into(), json!(hints));
            if let Ok(text) = serde_json::to_string(sc) {
                res.content = vec![ContentBlock::text(text)];
            }
        }
        Ok(res)
    }

    /// Run read-only SQL queries against the session's lazily populated SQLite
    /// WAL mirror (`functions`, `strings`, `imports`, `exports`, `sections`,
    /// `flags`, `xrefs`, `comments`, `entries`, `local_types` + pre-built views).
    #[tool(
        description = "Run read-only SQL (`SELECT`, `WITH ...`, or schema `PRAGMA \
        table_info`/`table_list`) against a per-session SQLite WAL mirror of Rizin \
        tables (`functions`, `strings`, `imports`, `exports`, `sections`, `flags`, \
        `xrefs`, `comments`, `entries`, `local_types`) and views (`v_function_hotspots`, \
        `v_string_xrefs`, `v_import_xrefs`, `v_callgraph`). Supports `0x...` hex \
        literals, unsigned 64-bit comparisons, batched queries, and auto-hex address \
        formatting. See resource `rizin://docs/sql-schema` for full DDL.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn sql_query(
        &self,
        Parameters(p): Parameters<SqlQueryParams>,
    ) -> Result<CallToolResult, ErrorData> {
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = p;
            return Err(RizinError::NotPermitted(
                "sql_query is unavailable (compiled without the `sqlite` feature)".into(),
            )
            .to_error_data());
        }
        #[cfg(feature = "sqlite")]
        {
            let mut statements: Vec<String> = Vec::new();
            if let Some(q) = p.query.as_deref() {
                statements.extend(crate::sqlite::split_sql_statements(q));
            }
            if let Some(qs) = p.queries.as_ref() {
                for q in qs {
                    statements.extend(crate::sqlite::split_sql_statements(q));
                }
            }
            if statements.is_empty() {
                return Err(RizinError::InvalidArgument {
                    arg: "query".into(),
                    reason: "provide a SQL statement in `query` or `queries`".into(),
                }
                .to_error_data());
            }
            if statements.len() > crate::sqlite::MAX_BATCH_QUERIES {
                return Err(RizinError::InvalidArgument {
                    arg: format!("{} statements", statements.len()),
                    reason: format!(
                        "at most {} SQL statements may be batched per call",
                        crate::sqlite::MAX_BATCH_QUERIES
                    ),
                }
                .to_error_data());
            }
            let max_rows = usize::try_from(
                p.max_rows
                    .unwrap_or(crate::sqlite::DEFAULT_MAX_ROWS as u64)
                    .clamp(1, crate::sqlite::HARD_MAX_ROWS as u64),
            )
            .unwrap_or(crate::sqlite::DEFAULT_MAX_ROWS);
            let refresh = p.refresh.unwrap_or(false);
            let format_hex = p.format_hex.unwrap_or(true);
            let mut value = self
                .manager
                .sql_query(&statements, max_rows, refresh, format_hex)
                .await
                .mcp()?;
            if self.manager.config().sanitize_prompt_bait {
                crate::anti_llm::sanitize_sql_result(
                    &mut value,
                    crate::anti_llm::DEFAULT_MAX_STRING_CHARS,
                );
            }
            let fmt = p.format.unwrap_or(self.manager.config().default_format);
            if fmt == OutputFormat::Text {
                let text = crate::sqlite::format_sql_text(&value);
                return Ok(self.text_result_meta(text, value));
            }
            Ok(self.json_result(value))
        }
    }

    /// Run Python 3 code in a persistent lease-scoped REPL with `rz.*` helpers.
    #[tool(
        description = "Execute Python 3 code in a persistent lease-scoped REPL with pre-populated \
        `rz` helpers (`cmd`, `cmdj`, `sql`, `read_bytes`, `mapped_segments`, `decompile`, \
        `disassemble`, `hexdump`, `search_memory`, `annotate_batch`, `save`, `emulate_snippet`). \
        Captures bounded stdout/stderr, evaluates final expressions, and persists variables \
        across calls for the lease. Requires --allow-python.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn execute_python(
        &self,
        Parameters(p): Parameters<ExecutePythonParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_python()?;
        if p.code.trim().is_empty() {
            return Err(RizinError::InvalidArgument {
                arg: "code".into(),
                reason: "code must not be empty".into(),
            }
            .to_error_data());
        }
        let persist_globals = p.persist_globals.unwrap_or(true);
        let max_output_chars = usize::try_from(
            p.max_output_chars
                .unwrap_or(crate::python::DEFAULT_MAX_OUTPUT_CHARS as u64)
                .clamp(256, crate::python::HARD_MAX_OUTPUT_CHARS as u64),
        )
        .unwrap_or(crate::python::DEFAULT_MAX_OUTPUT_CHARS);

        let (repl, ctx, key) = self
            .manager
            .acquire_python_repl(p.lease_id.as_deref())
            .await
            .mcp()?;
        let timeout = self.manager.config().command_timeout;
        let cancel = self.manager.current_cancel_token();
        let req = crate::python::ReplRequest {
            code: &p.code,
            persist_globals,
            max_output_chars,
            ctx: &ctx,
            timeout,
        };
        let exec_res = {
            let mut guard = repl.lock().await;
            guard
                .exec(&req, cancel.as_ref(), |method, args| async move {
                    self.dispatch_python_callback(&method, args).await
                })
                .await
        };
        let out = match exec_res {
            Ok(out) => out,
            Err(e) => {
                self.manager.drop_python_repl(&key).await;
                return Err(e.to_error_data());
            }
        };

        let mut saved_project: Option<String> = None;
        if p.save.unwrap_or(false) && out.mutated {
            let save_res = self
                .save_project(Parameters(SaveProjectParams::default()))
                .await?;
            if let Some(sc) = save_res.structured_content
                && let Some(path) = sc.get("saved").and_then(Value::as_str)
            {
                saved_project = Some(path.to_string());
            }
        }

        let mut payload = json!({
            "ok": out.ok,
            "session_id": ctx.session_id,
            "stdout": out.stdout,
            "stderr": out.stderr,
            "mutated": out.mutated,
            "output_limit_exceeded": out.output_limit_exceeded,
        });
        if let Some(obj) = payload.as_object_mut() {
            if let Some(ref res) = out.result {
                obj.insert("result".into(), json!(res));
            }
            if let Some(ref rtype) = out.result_type {
                obj.insert("result_type".into(), json!(rtype));
            }
            if let Some(ref err) = out.error {
                obj.insert("error".into(), json!(err));
            }
            if let Some(ref saved) = saved_project {
                obj.insert("saved_project".into(), json!(saved));
            }
        }
        Ok(self.json_result(payload))
    }

    /// Run analysis at a chosen depth.
    #[tool(
        description = "Run Rizin analysis at the given level (none/basic/full/experimental; \
        default full = aaa). Returns the resulting function count.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn analyze(
        &self,
        Parameters(p): Parameters<AnalyzeParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let level = p.level.unwrap_or(AnalysisLevel::Full);
        if let Some(cmd) = level.command() {
            self.manager.cmd(cmd).await.mcp()?;
            self.manager.bump_mutation_rev().await;
        } else if !self.manager.state_for(None).await.mcp()?.open {
            return Err(RizinError::NoFileOpen.to_error_data());
        }
        let functions = match self
            .manager
            .cmdj_paged(
                "aflj",
                Page {
                    offset: 0,
                    limit: Some(1),
                },
            )
            .await
        {
            Ok(PagedCmdj::Paged { total, .. }) => total,
            Ok(PagedCmdj::Full(v)) => v.as_array().map_or(0, Vec::len),
            Err(_) => 0,
        };
        Ok(self.json_result(json!({ "level": level, "functions": functions })))
    }

    /// Seek to an address/flag and report the new offset.
    #[tool(
        description = "Seek to an address or flag/symbol, returning the new current offset.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn seek(
        &self,
        Parameters(p): Parameters<AddressParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let loc = validate_location(&p.address).mcp()?;
        self.manager.cmd(&format!("s {loc}")).await.mcp()?;
        let offset = self.manager.cmd("s").await.mcp()?;
        Ok(self.json_result(json!({ "offset": offset.trim() })))
    }

    async fn enforce_raw_command_guard(&self, cmd: &str) -> Result<(), ErrorData> {
        if !self.manager.config().guard_raw {
            return Ok(());
        }
        if let Some(reason) = validate_raw_command_guard(cmd) {
            return Err(RizinError::NotPermitted(reason).to_error_data());
        }
        if let Some(target) = extract_single_pdg_target(cmd) {
            let suffix = if target.is_empty() {
                String::new()
            } else {
                format!(" @ {target}")
            };
            self.enforce_decompile_guard(&suffix, "ghidra", false)
                .await?;
        }
        Ok(())
    }

    /// Run a raw Rizin command and return its text output.
    #[tool(
        description = "Run a raw Rizin command line and return its text output. Chain \
        multiple commands with ';'. Rizin's messages (errors, warnings, usage) follow the \
        output as a separate text item. When the command fails (e.g. an unknown command \
        or wrong arguments), the result is an error carrying the status, Rizin's \
        messages, and whatever was printed before the failure. This exposes the full \
        Rizin surface (including the debugger and shell escapes), so use with care.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn command(
        &self,
        Parameters(p): Parameters<CommandParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_raw()?;
        self.enforce_raw_command_guard(&p.command).await?;
        let mut out = self.manager.exec(&p.command).await.mcp()?;
        // A pipe to Rizin before 0.10 reports no status, so a command that
        // printed nothing but an error is taken as failed.
        let legacy_failure = out.status == CmdStatus::Unknown
            && out.output.trim().is_empty()
            && out.messages.iter().any(|m| m.starts_with("ERROR"));
        if !out.status.is_failure() && !legacy_failure {
            if is_mutating_raw_command(&p.command) {
                self.manager.record(p.command.trim().to_string()).await;
            } else {
                self.manager.bump_mutation_rev().await;
            }
            if contains_project_load(&p.command) {
                let _ = self.manager.reapply_agent_config().await;
            }
            if self.manager.config().sanitize_prompt_bait {
                out.output = crate::anti_llm::sanitize_raw_rz_output(
                    &p.command,
                    &out.output,
                    crate::anti_llm::DEFAULT_MAX_STRING_CHARS,
                )
                .0;
            }
            // A command can succeed and still say something the caller needs,
            // e.g. the warnings of `ihj`.
            if out.messages.is_empty() {
                return Ok(self.text_result(out.output));
            }
            let budget = self
                .manager
                .effective_max_output_bytes()
                .saturating_sub(out.detail().len());
            let (output, _) = truncate_text(out.output, budget);
            let mut content = Vec::new();
            if !output.is_empty() {
                content.push(ContentBlock::text(output));
            }
            content.push(ContentBlock::text(format!(
                "rizin messages:\n{}",
                out.messages.join("\n")
            )));
            return Ok(CallToolResult::success(content));
        }
        self.manager.bump_mutation_rev().await;
        // A chained line may have printed useful output before failing.
        let mut content = Vec::new();
        if !out.output.is_empty() {
            content.push(ContentBlock::text(out.output.clone()));
        }
        let mut summary = if legacy_failure {
            "rizin command failed (this Rizin reports no status, but it logged an error)"
                .to_string()
        } else {
            format!("rizin command failed ({})", out.status)
        };
        if !out.messages.is_empty() {
            summary.push('\n');
            summary.push_str(&out.detail());
        }
        let trap_hint = crate::docs::lookup_trap_hint_for_command(&p.command);
        if let Some(hint) = trap_hint {
            summary.push_str("\nhint: ");
            summary.push_str(hint);
        }
        content.push(ContentBlock::text(summary));
        let mut result = CallToolResult::error(content);
        let mut sc = json!({
            "status": out.status,
            "messages": out.messages,
        });
        if let Some(hint) = trap_hint {
            sc["hint"] = json!(hint);
        }
        result.structured_content = Some(sc);
        Ok(result)
    }

    /// Run a raw Rizin command expecting JSON and return parsed output.
    #[tool(
        description = "Run a raw Rizin command that produces JSON (usually with a 'j' \
        suffix, e.g. 'pdfj', 'aflj') and return the parsed JSON.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn command_json(
        &self,
        Parameters(p): Parameters<CommandParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_raw()?;
        self.enforce_raw_command_guard(&p.command).await?;
        let mut value = match self.manager.cmdj(&p.command).await {
            Ok(v) => v,
            Err(e) => {
                let mut err = e.to_error_data();
                if let Some(hint) = crate::docs::lookup_trap_hint_for_command(&p.command) {
                    err.message = format!("{}\nhint: {hint}", err.message).into();
                }
                return Err(err);
            }
        };
        if self.manager.config().sanitize_prompt_bait
            && crate::anti_llm::should_sanitize_raw_cmd(&p.command)
        {
            crate::anti_llm::sanitize_json_value(
                &mut value,
                crate::anti_llm::DEFAULT_MAX_STRING_CHARS,
            );
        }
        if is_mutating_raw_command(&p.command) {
            self.manager.record(p.command.trim().to_string()).await;
        } else {
            self.manager.bump_mutation_rev().await;
        }
        Ok(self.json_result(value))
    }

    /// Run a batch of raw Rizin commands sequentially in one call.
    #[tool(
        description = "Execute 1 to 50 raw Rizin commands sequentially in a single call. \
        Supports `stop_on_error` and `format` (`text` or `json`). Disabled under --no-raw.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn command_batch(
        &self,
        Parameters(p): Parameters<CommandBatchParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_raw()?;
        if p.commands.is_empty() || p.commands.len() > 50 {
            return Err(RizinError::InvalidArgument {
                arg: format!("{} commands", p.commands.len()),
                reason: "command_batch requires 1 to 50 commands".into(),
            }
            .to_error_data());
        }
        let stop_on_error = p.stop_on_error.unwrap_or(false);
        let fmt = p.format.unwrap_or(self.manager.config().default_format);
        let mut results = Vec::with_capacity(p.commands.len());
        let mut ok_count = 0usize;
        let mut fail_count = 0usize;
        let mut text_sections = Vec::new();
        let total = p.commands.len();

        for (idx, cmd) in p.commands.iter().enumerate() {
            if let Err(err) = self.enforce_raw_command_guard(cmd).await {
                fail_count += 1;
                let msg = err.message.into_owned();
                results.push(json!({
                    "command": cmd,
                    "ok": false,
                    "error": msg,
                }));
                if fmt == OutputFormat::Text {
                    text_sections.push(format!(
                        "=== [{}/{}] {cmd} ===\n[ERROR] {msg}",
                        idx + 1,
                        total
                    ));
                }
                if stop_on_error {
                    break;
                }
                continue;
            }
            match self.manager.exec(cmd).await {
                Ok(mut out) => {
                    let legacy_fail = out.status == CmdStatus::Unknown
                        && out.output.trim().is_empty()
                        && out.messages.iter().any(|m| m.starts_with("ERROR"));
                    let ok = !out.status.is_failure() && !legacy_fail;
                    let trap_hint = if ok {
                        None
                    } else {
                        crate::docs::lookup_trap_hint_for_command(cmd)
                    };
                    if ok {
                        ok_count += 1;
                        if is_mutating_raw_command(cmd) {
                            self.manager.record(cmd.trim().to_string()).await;
                        }
                        if contains_project_load(cmd) {
                            let _ = self.manager.reapply_agent_config().await;
                        }
                    } else {
                        fail_count += 1;
                    }
                    if self.manager.config().sanitize_prompt_bait {
                        out.output = crate::anti_llm::sanitize_raw_rz_output(
                            cmd,
                            &out.output,
                            crate::anti_llm::DEFAULT_MAX_STRING_CHARS,
                        )
                        .0;
                    }
                    let mut entry = json!({
                        "command": cmd,
                        "ok": ok,
                        "output": out.output,
                        "status": out.status,
                    });
                    if !out.messages.is_empty() {
                        entry["messages"] = json!(out.messages);
                    }
                    if let Some(hint) = trap_hint {
                        entry["hint"] = json!(hint);
                    }
                    if fmt == OutputFormat::Text {
                        let mut block = format!("=== [{}/{}] {cmd} ===", idx + 1, total);
                        if !out.output.trim().is_empty() {
                            block.push('\n');
                            block.push_str(out.output.trim_end());
                        }
                        if !ok {
                            block.push_str(&format!("\n[ERROR] {}", out.detail()));
                            if let Some(hint) = trap_hint {
                                block.push_str(&format!("\n[HINT] {hint}"));
                            }
                        }
                        text_sections.push(block);
                    }
                    results.push(entry);
                    if !ok && stop_on_error {
                        break;
                    }
                }
                Err(e) => {
                    fail_count += 1;
                    let msg = e.to_string();
                    let trap_hint = crate::docs::lookup_trap_hint_for_command(cmd);
                    let mut entry = json!({
                        "command": cmd,
                        "ok": false,
                        "error": msg,
                    });
                    if let Some(hint) = trap_hint {
                        entry["hint"] = json!(hint);
                    }
                    results.push(entry);
                    if fmt == OutputFormat::Text {
                        let mut block =
                            format!("=== [{}/{}] {cmd} ===\n[ERROR] {msg}", idx + 1, total);
                        if let Some(hint) = trap_hint {
                            block.push_str(&format!("\n[HINT] {hint}"));
                        }
                        text_sections.push(block);
                    }
                    if stop_on_error {
                        break;
                    }
                }
            }
        }

        let summary = json!({
            "total": results.len(),
            "succeeded": ok_count,
            "failed": fail_count,
            "results": results,
        });
        if ok_count > 0 {
            self.manager.bump_mutation_rev().await;
        }
        if fmt == OutputFormat::Text {
            return Ok(self.text_result_meta(text_sections.join("\n"), summary));
        }
        Ok(self.json_result(summary))
    }

    // --- Binary information ----------------------------------------------

    /// Binary metadata (`ij`).
    #[tool(
        description = "Binary information: format, architecture, bits, endianness, entry, etc. (ij).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn binary_info(&self) -> Result<CallToolResult, ErrorData> {
        let info = self.maybe_sanitize_json(self.manager.cmdj("ij").await.mcp()?, 0);
        Ok(self.json_result(info))
    }

    /// Entry points (`iej`).
    #[tool(
        description = "List program entry points (iej).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn entrypoints(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.manager.cmdj("iej").await.mcp()?, &p))
    }

    /// Sections (`iSj`).
    #[tool(
        description = "List binary sections with addresses, sizes and permissions (iSj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn sections(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.manager.cmdj("iSj").await.mcp()?, &p))
    }

    /// Segments (`iSSj`).
    #[tool(
        description = "List binary segments (iSSj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn segments(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.manager.cmdj("iSSj").await.mcp()?, &p))
    }

    /// Relocations (`irj`).
    #[tool(
        description = "List relocations (irj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn relocations(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.listing_cmdj("irj", &p, None).await
    }

    /// Imports (`iij`).
    #[tool(
        description = "List imported symbols (iij).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn imports(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.listing_cmdj("iij", &p, None).await
    }

    /// Exports (`iEj`).
    #[tool(
        description = "List exported symbols (iEj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn exports(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.listing_cmdj("iEj", &p, Some(0)).await
    }

    /// Symbols (`isj`).
    #[tool(
        description = "List all symbols (isj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn symbols(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.listing_cmdj("isj", &p, Some(0)).await
    }

    /// Linked libraries (`ilj`).
    #[tool(
        description = "List linked/required libraries (ilj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn libraries(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.manager.cmdj("ilj").await.mcp()?, &p))
    }

    /// Classes (`icj`).
    #[tool(
        description = "List classes/methods recovered from the binary (icj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn classes(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.manager.cmdj("icj").await.mcp()?, &p))
    }

    /// Strings (`izzj`/`izj`).
    #[tool(
        description = "List strings. By default scans the whole file (izz); set all=false \
        to scan only data sections (iz).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_strings(
        &self,
        Parameters(p): Parameters<StringsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let cmd = if p.all.unwrap_or(true) { "izzj" } else { "izj" };
        self.listing_cmdj(
            cmd,
            &p.page,
            Some(crate::anti_llm::DEFAULT_MAX_STRING_CHARS),
        )
        .await
    }

    /// Flags (`fj`), optionally restricted to one flag space.
    #[tool(
        description = "List flags (named addresses). Optionally restrict to a single flag \
        space (e.g. symbols, strings, imports).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_flags(
        &self,
        Parameters(p): Parameters<FlagsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        match &p.space {
            Some(space) => {
                let space = validate_location(space).mcp()?;
                // `fs <space>` would select the space for every later `flj`,
                // and `fss+` creates a space that does not exist.
                let spaces = self.cmdj_optional("fslj", json!([])).await?;
                let exists = spaces
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|s| s.get("name").and_then(Value::as_str) == Some(space.as_str()));
                if exists {
                    self.listing_cmdj(&format!("fss+ {space};flj;fss-"), &p.page, None)
                        .await
                } else {
                    Ok(self.listing(json!([]), &p.page))
                }
            }
            None => self.listing_cmdj("flj", &p.page, None).await,
        }
    }

    /// Flag spaces (`fslj`).
    #[tool(
        description = "List flag spaces and their flag counts (fslj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn flag_spaces(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.manager.cmdj("fslj").await.mcp()?, &p))
    }

    // --- Analysis / functions --------------------------------------------

    /// Function list (`aflj`).
    #[tool(
        description = "List analyzed functions with addresses, sizes and names (aflj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_functions(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.listing_cmdj("aflj", &p, None).await
    }

    /// Aggregate view of a function in one call.
    #[tool(
        description = "Summarize the function containing a location in one call: its name, \
        address, size, blocks, signature, callers, callees, the strings it references, and \
        the start of its decompilation (best engine available). `max_items` caps each list \
        (default 20) and `snippet_lines` the decompilation (default 30); totals say what \
        was left out.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn function_summary(
        &self,
        Parameters(p): Parameters<FunctionSummaryParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let max_items = clamp_count(p.max_items, 20, 100) as usize;
        let snippet_lines = clamp_count(p.snippet_lines, 30, 500) as usize;
        let (addr, info) = self.function_at(&p.at).await?;
        let refs = |key: &str, kind: &str| -> Vec<u64> {
            let mut seen = Vec::new();
            for r in info
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if r.get("type").and_then(Value::as_str) != Some(kind) {
                    continue;
                }
                if let Some(to) = r.get("to").and_then(Value::as_u64)
                    && !seen.contains(&to)
                {
                    seen.push(to);
                }
            }
            seen
        };

        let callee_addrs = refs("callrefs", "CALL");
        let callee_slice: Vec<u64> = callee_addrs.iter().copied().take(max_items).collect();

        let xrefs = self.manager.cmdj(&format!("axtj @ {addr}")).await.mcp()?;
        let xrefs = xrefs.as_array().cloned().unwrap_or_default();
        let caller_slice: Vec<u64> = xrefs
            .iter()
            .take(max_items)
            .map(|x| x.get("from").and_then(Value::as_u64).unwrap_or(0))
            .collect();

        let mut all_addrs = Vec::with_capacity(callee_slice.len() + caller_slice.len());
        all_addrs.extend_from_slice(&callee_slice);
        all_addrs.extend_from_slice(&caller_slice);
        let all_names = self.names_at(&all_addrs).await;
        let (callee_names, caller_names) = all_names.split_at(callee_slice.len());

        let callees: Vec<Value> = callee_slice
            .iter()
            .zip(callee_names.iter())
            .map(|(&to, name)| json!({ "addr": format!("0x{to:x}"), "name": name }))
            .collect();

        let callers: Vec<Value> = xrefs
            .iter()
            .take(max_items)
            .zip(caller_slice.iter().zip(caller_names.iter()))
            .map(|(x, (&from, name))| {
                json!({
                    "from": format!("0x{from:x}"),
                    "type": x.get("type"),
                    "name": name,
                })
            })
            .collect();

        // Data references into the binary's strings. A reference often points
        // into a string whose tail another string shares, and `ps` would guess
        // its encoding anew, so the strings come from `izj`.
        let table = self.cmdj_optional("izj", json!([])).await?;
        let table: Vec<(u64, u64, &Value)> = table
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| Some((s.get("vaddr")?.as_u64()?, s.get("size")?.as_u64()?, s)))
            .collect();
        let mut strings = Vec::new();
        let mut string_refs = 0;
        for to in refs("datarefs", "DATA") {
            let Some((start, entry)) = find_string_in_table(&table, to) else {
                continue;
            };
            string_refs += 1;
            if strings.len() >= max_items {
                continue;
            }
            let text = entry.get("string").and_then(Value::as_str).unwrap_or("");
            let offset_u64 = to - start;
            let ascii = matches!(
                entry.get("type").and_then(Value::as_str),
                Some("ascii" | "utf8")
            );
            // The referenced tail, when byte offsets are character offsets.
            let tail = usize::try_from(offset_u64)
                .ok()
                .and_then(|o| text.get(o..))
                .filter(|_| ascii);
            strings.push(json!({
                "addr": format!("0x{to:x}"),
                "string": tail.unwrap_or(text),
                "offset_in_string": if tail.is_some() { 0 } else { offset_u64 },
            }));
        }

        let snippet = match self.decompile_text(&format!(" @ {addr}"), "auto").await {
            Ok((engine, text, _)) => {
                let lines: Vec<&str> = text.lines().collect();
                json!({
                    "engine": engine,
                    "total_lines": lines.len(),
                    "text": lines[..lines.len().min(snippet_lines)].join("\n"),
                })
            }
            Err(e) => json!({ "error": e.message }),
        };

        let field = |k: &str| info.get(k).cloned().unwrap_or(Value::Null);
        Ok(self.json_result(json!({
            "name": field("name"),
            "addr": addr,
            "size": field("size"),
            "blocks": field("nbbs"),
            "cyclomatic_complexity": field("cc"),
            "args": field("nargs"),
            "locals": field("nlocals"),
            "signature": field("signature"),
            "noreturn": field("noreturn"),
            "callers": { "total": xrefs.len(), "items": callers },
            "callees": { "total": callee_addrs.len(), "items": callees },
            "strings": { "total": string_refs, "items": strings },
            "decompiled": snippet,
        })))
    }

    /// Function info (`afij`).
    #[tool(
        description = "Detailed info for the function at a location: bounds, stack frame, \
        calling convention, callers/callees, etc. (afij).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn function_info(
        &self,
        Parameters(p): Parameters<AtParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let suffix = at_suffix(&p.at).mcp()?;
        Ok(self.json_result(self.manager.cmdj(&format!("afij{suffix}")).await.mcp()?))
    }

    /// Function variables (`afvlj`).
    #[tool(
        description = "List local variables and arguments of the function at a location (afvlj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn function_variables(
        &self,
        Parameters(p): Parameters<AtParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let suffix = at_suffix(&p.at).mcp()?;
        Ok(self.json_result(self.manager.cmdj(&format!("afvlj{suffix}")).await.mcp()?))
    }

    /// Analyze a single function (`af`) and return its info.
    #[tool(
        description = "Analyze (or re-analyze) the function at a location, then return its \
        info (af; afij).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn analyze_function(
        &self,
        Parameters(p): Parameters<AtParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let suffix = at_suffix(&p.at).mcp()?;
        self.manager.cmd(&format!("af{suffix}")).await.mcp()?;
        self.manager.bump_mutation_rev().await;
        Ok(self.json_result(self.manager.cmdj(&format!("afij{suffix}")).await.mcp()?))
    }

    /// Cross-references to an address (`axtj`).
    #[tool(
        description = "List cross-references TO an address or flag/symbol (who references it) (axtj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn xrefs_to(
        &self,
        Parameters(p): Parameters<XrefParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let loc = validate_location(&p.address).mcp()?;
        Ok(self.listing(
            self.manager.cmdj(&format!("axtj @ {loc}")).await.mcp()?,
            &p.page,
        ))
    }

    /// Cross-references from an address (`axfj`).
    #[tool(
        description = "List cross-references FROM an address or flag/symbol (what it references) (axfj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn xrefs_from(
        &self,
        Parameters(p): Parameters<XrefParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let loc = validate_location(&p.address).mcp()?;
        Ok(self.listing(
            self.manager.cmdj(&format!("axfj @ {loc}")).await.mcp()?,
            &p.page,
        ))
    }

    /// Function control-flow graph (`agf j`).
    #[tool(
        description = "Control-flow graph of the function at a location, as JSON nodes/edges (agf j).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn function_graph(
        &self,
        Parameters(p): Parameters<AtParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let suffix = at_suffix(&p.at).mcp()?;
        Ok(self.json_result(self.manager.cmdj(&format!("agf j{suffix}")).await.mcp()?))
    }

    // --- Disassembly / printing ------------------------------------------

    /// Disassemble N instructions (`pdj`).
    #[tool(
        description = "Disassemble a number of instructions at a location (default 32) as \
        structured JSON (`format=\"json\"`, default) or compact multi-line text \
        (`format=\"text\"`, with inline labels and xrefs).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn disassemble(
        &self,
        Parameters(p): Parameters<DisasmParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let count = clamp_count(p.count, 32, self.manager.config().max_count);
        let suffix = at_suffix(&p.at).mcp()?;
        let ops = self
            .manager
            .cmdj(&format!("pdj {count}{suffix}"))
            .await
            .mcp()?;
        // Since Rizin 0.10, `pdj` also lists what it could not read, as 0xff
        // `invalid` instructions, without a message: where nothing readable
        // is mapped, `aij` has no `read`.
        if ops[0]["opcode"] == "invalid" {
            let info = self.manager.cmdj(&format!("aij{suffix}")).await.mcp()?;
            if info.get("read").is_none() {
                return Err(RizinError::InvalidArgument {
                    arg: p.at.clone().unwrap_or_else(|| "the current seek".into()),
                    reason: "nothing readable is mapped there".into(),
                }
                .to_error_data());
            }
        }
        let ops = self.maybe_sanitize_json(ops, 0);
        let fmt = p.format.unwrap_or(self.manager.config().default_format);
        if fmt == OutputFormat::Text {
            let slice = ops.as_array().map(Vec::as_slice).unwrap_or(&[]);
            let text = format_disasm_ops_text(slice);
            return Ok(
                self.text_result_meta(text, json!({ "format": "text", "returned": slice.len() }))
            );
        }
        Ok(self.json_result(ops))
    }

    /// Disassemble a whole function (`pdfj`), its instructions paged and
    /// optionally sliced by address range or rendered as compact text.
    #[tool(
        description = "Disassemble the function at a location as structured JSON \
        (`format=\"json\"`, default) or compact multi-line text (`format=\"text\"`). \
        Supports `start_addr`/`end_addr` mid-function slicing and `offset`/`limit` paging \
        (page details are in `ops_page`).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn disassemble_function(
        &self,
        Parameters(p): Parameters<FunctionPageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let suffix = at_suffix(&p.at).mcp()?;
        let start_bound = match p.start_addr.as_deref() {
            Some(s) => {
                let resolved = self.resolve(s).await?;
                Some(parse_address_u64(&resolved).ok_or_else(|| {
                    RizinError::InvalidArgument {
                        arg: s.to_string(),
                        reason: "could not parse resolved start_addr".into(),
                    }
                    .to_error_data()
                })?)
            }
            None => None,
        };
        let end_bound = match p.end_addr.as_deref() {
            Some(s) => {
                let resolved = self.resolve(s).await?;
                Some(parse_address_u64(&resolved).ok_or_else(|| {
                    RizinError::InvalidArgument {
                        arg: s.to_string(),
                        reason: "could not parse resolved end_addr".into(),
                    }
                    .to_error_data()
                })?)
            }
            None => None,
        };
        if let (Some(lo), Some(hi)) = (start_bound, end_bound)
            && lo > hi
        {
            return Err(RizinError::InvalidArgument {
                arg: format!("0x{lo:x}..=0x{hi:x}"),
                reason: "start_addr must not exceed end_addr".into(),
            }
            .to_error_data());
        }

        let mut func =
            self.maybe_sanitize_json(self.manager.cmdj(&format!("pdfj{suffix}")).await.mcp()?, 0);
        let fmt = p.format.unwrap_or(self.manager.config().default_format);
        if let Some(Value::Array(mut ops)) = func.get_mut("ops").map(Value::take) {
            if start_bound.is_some() || end_bound.is_some() {
                ops.retain(|op| {
                    let Some(off) = op.get("offset").and_then(Value::as_u64) else {
                        return false;
                    };
                    start_bound.is_none_or(|lo| off >= lo) && end_bound.is_none_or(|hi| off <= hi)
                });
            }
            if fmt == OutputFormat::Text {
                let mut page = paginate(ops, self.page(&p.page), usize::MAX);
                let items = page["items"].take().as_array().cloned().unwrap_or_default();
                if let Some(obj) = page.as_object_mut() {
                    obj.remove("items");
                }
                let text = format_disasm_ops_text(&items);
                let mut meta = json!({
                    "format": "text",
                    "ops_page": page,
                });
                if let Some(name) = func.get("name").cloned() {
                    meta["name"] = name;
                }
                if let Some(addr) = func.get("addr").or_else(|| func.get("offset")).cloned() {
                    meta["addr"] = addr;
                }
                return Ok(self.text_result_meta(text, meta));
            }
            // Leave room for the rest of the function object and the page info.
            let rest = serde_json::to_string(&func).map_or(0, |s| s.len()) + 256;
            let budget = self.manager.config().max_output_bytes.saturating_sub(rest);
            let mut page = paginate(ops, self.page(&p.page), budget);
            func["ops"] = page["items"].take();
            if let Some(obj) = page.as_object_mut() {
                obj.remove("items");
            }
            func["ops_page"] = page;
        } else if fmt == OutputFormat::Text {
            return Ok(self.text_result_meta(String::new(), json!({ "format": "text" })));
        }
        Ok(self.json_result(func))
    }

    /// Decompile (`pdg`/`pdd`/pseudo), with optional line pagination and
    /// `[L:<n>][0x<addr>]| ` line prefixes via `pdgj`/`pdgo`.
    #[tool(
        description = "Decompile the function at a location to pseudo-C. `decompiler` selects \
        the engine: `auto` (default) tries rz-ghidra (pdg), then jsdec (pdd), then built-in \
        pseudo-disassembly of the function's basic blocks (pdr); or force `ghidra`, `jsdec`, \
        or `pseudo`. Supports 1-based `start_line`/`end_line` pagination and \
        `include_line_prefix` (`[L:<n>][0x<addr>]| ` via pdgj/pdgo). rz-ghidra and jsdec are \
        optional plugins; see `decompilers` for what is installed. The engine actually used is \
        reported in structuredContent.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn decompile(
        &self,
        Parameters(p): Parameters<DecompileParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let suffix = at_suffix(&p.at).mcp()?;
        let which = p.decompiler.as_deref().unwrap_or("auto").to_lowercase();
        let start_line = p
            .start_line
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        let end_line = p.end_line.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        if let (Some(s), Some(e)) = (start_line, end_line)
            && s > 0
            && e > 0
            && s > e
        {
            return Err(RizinError::InvalidArgument {
                arg: format!("{s}..={e}"),
                reason: "start_line must not exceed end_line".into(),
            }
            .to_error_data());
        }
        let include_prefix = p.include_line_prefix.unwrap_or(false);
        let include_callees = p.include_callees.unwrap_or(false);
        let force_decompile = p.force_decompile.unwrap_or(false);
        let (code, meta) = self
            .decompile_one(DecompileRequest {
                suffix: &suffix,
                which: &which,
                start_line,
                end_line,
                include_prefix,
                include_callees,
                force_decompile,
            })
            .await?;
        let code = self.maybe_sanitize_text(code, 0);
        Ok(self.text_result_meta(code, meta))
    }

    /// Decompile 1 to 8 functions in a single call with per-function line caps.
    #[tool(
        description = "Decompile 1 to 8 functions in one call with per-function line caps \
        (`max_lines_per_func`, default 150), `[L:n][0xaddr]| ` line prefixes, and optional \
        callee lists (`afxj`). Supports `format` (`text` or `json`).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn decompile_batch(
        &self,
        Parameters(p): Parameters<DecompileBatchParams>,
    ) -> Result<CallToolResult, ErrorData> {
        if p.addresses.is_empty() || p.addresses.len() > 8 {
            return Err(RizinError::InvalidArgument {
                arg: format!("{} addresses", p.addresses.len()),
                reason: "decompile_batch requires 1 to 8 addresses".into(),
            }
            .to_error_data());
        }
        let which = p.decompiler.as_deref().unwrap_or("auto").to_lowercase();
        let max_lines =
            usize::try_from(p.max_lines_per_func.unwrap_or(150).clamp(10, 1000)).unwrap_or(150);
        let include_callees = p.include_callees.unwrap_or(true);
        let include_prefix = p.include_line_prefix.unwrap_or(true);
        let force_decompile = p.force_decompile.unwrap_or(false);
        let fmt = p.format.unwrap_or(self.manager.config().default_format);

        let mut results = Vec::with_capacity(p.addresses.len());
        let mut ok_count = 0usize;
        let mut fail_count = 0usize;
        let mut text_blocks = Vec::new();
        let total = p.addresses.len();

        for (idx, addr) in p.addresses.iter().enumerate() {
            let suffix = match at_suffix(&Some(addr.clone())).mcp() {
                Ok(s) => s,
                Err(e) => {
                    fail_count += 1;
                    let msg = e.message.to_string();
                    results.push(json!({ "address": addr, "ok": false, "error": msg }));
                    if fmt == OutputFormat::Text {
                        text_blocks.push(format!(
                            "=== [{}/{}] {addr} ===\n[ERROR] {msg}",
                            idx + 1,
                            total
                        ));
                    }
                    continue;
                }
            };
            match self
                .decompile_one(DecompileRequest {
                    suffix: &suffix,
                    which: &which,
                    start_line: Some(1),
                    end_line: Some(max_lines),
                    include_prefix,
                    include_callees,
                    force_decompile,
                })
                .await
            {
                Ok((code, mut meta)) => {
                    let code = self.maybe_sanitize_text(code, 0);
                    ok_count += 1;
                    if let Some(obj) = meta.as_object_mut() {
                        obj.insert("address".into(), json!(addr));
                        obj.insert("ok".into(), json!(true));
                        obj.insert("code".into(), json!(code));
                    }
                    if fmt == OutputFormat::Text {
                        let engine = meta
                            .get("decompiler")
                            .and_then(Value::as_str)
                            .unwrap_or("auto");
                        let mut hdr = format!("=== [{}/{}] {addr} ({engine}) ===", idx + 1, total);
                        if let Some(callees) = meta.get("callees").and_then(Value::as_array)
                            && !callees.is_empty()
                        {
                            let names: Vec<String> = callees
                                .iter()
                                .filter_map(|c| {
                                    let a = c.get("addr")?.as_str()?;
                                    let n = c.get("name").and_then(Value::as_str).unwrap_or("");
                                    Some(if n.is_empty() {
                                        a.to_string()
                                    } else {
                                        format!("{n}@{a}")
                                    })
                                })
                                .collect();
                            if !names.is_empty() {
                                hdr.push_str(&format!("\n// callees: {}", names.join(", ")));
                            }
                        }
                        hdr.push('\n');
                        hdr.push_str(&code);
                        text_blocks.push(hdr);
                    }
                    results.push(meta);
                }
                Err(e) => {
                    fail_count += 1;
                    let msg = e.message.to_string();
                    results.push(json!({ "address": addr, "ok": false, "error": msg }));
                    if fmt == OutputFormat::Text {
                        text_blocks.push(format!(
                            "=== [{}/{}] {addr} ===\n[ERROR] {msg}",
                            idx + 1,
                            total
                        ));
                    }
                }
            }
        }

        let summary = json!({
            "count": results.len(),
            "decompiled_count": ok_count,
            "failed_count": fail_count,
            "results": results,
        });
        if fmt == OutputFormat::Text {
            let header = format!("// decompile_batch ({ok_count}/{total} ok)");
            let mut body = header;
            if !text_blocks.is_empty() {
                body.push('\n');
                body.push_str(&text_blocks.join("\n"));
            }
            return Ok(self.text_result_meta(body, summary));
        }
        Ok(self.json_result(summary))
    }

    async fn collect_callees(&self, suffix: &str) -> Vec<Value> {
        let Ok(Value::Array(xrefs)) = self
            .cmdj_optional(&format!("afxj{suffix}"), json!([]))
            .await
        else {
            return Vec::new();
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut addrs = Vec::new();
        for xr in xrefs {
            let is_call = xr
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("CALL"));
            if !is_call {
                continue;
            }
            if let Some(to) = xr.get("to").and_then(Value::as_u64)
                && seen.insert(to)
            {
                addrs.push(to);
                if addrs.len() >= 30 {
                    break;
                }
            }
        }
        let names = self.names_at(&addrs).await;
        let mut callees = Vec::with_capacity(addrs.len());
        for (a, name) in addrs.into_iter().zip(names) {
            let mut item = json!({ "addr": format!("0x{a:x}") });
            if !name.is_empty() && name != format!("0x{a:x}") {
                item["name"] = json!(name);
            }
            callees.push(item);
        }
        callees
    }

    fn enforce_decompile_guard_from_info(
        f: &Value,
        suffix: &str,
        which: &str,
        force_decompile: bool,
    ) -> Result<(), ErrorData> {
        if force_decompile || !matches!(which, "auto" | "ghidra") {
            return Ok(());
        }
        let size = f.get("size").and_then(Value::as_u64).unwrap_or(0);
        let realsz = f.get("realsz").and_then(Value::as_u64).unwrap_or(0);
        let nbbs = f.get("nbbs").and_then(Value::as_u64).unwrap_or(0);
        let edges = f.get("edges").and_then(Value::as_u64).unwrap_or(0);
        let addr_lbl = f
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                f.get("offset")
                    .and_then(Value::as_u64)
                    .map(|o| format!("0x{o:x}"))
            })
            .unwrap_or_else(|| suffix.trim().to_string());
        if let Some(msg) = check_decompile_cfg_guard(&addr_lbl, size, realsz, nbbs, edges) {
            return Err(RizinError::NotPermitted(msg).to_error_data());
        }
        Ok(())
    }

    async fn enforce_decompile_guard(
        &self,
        suffix: &str,
        which: &str,
        force_decompile: bool,
    ) -> Result<(), ErrorData> {
        if force_decompile || !matches!(which, "auto" | "ghidra") {
            return Ok(());
        }
        let Ok(Value::Array(arr)) = self
            .cmdj_optional(&format!("afij{suffix}"), json!([]))
            .await
        else {
            return Ok(());
        };
        let Some(f) = arr.first() else {
            return Ok(());
        };
        Self::enforce_decompile_guard_from_info(f, suffix, which, force_decompile)
    }

    /// Maximum `analysis.timeout` (seconds) enforced around automatic `af`
    /// fallback calls so unanalyzed functions cannot stall the session.
    const AUTO_AF_ANALYSIS_TIMEOUT_SECS: u64 = 20;

    /// Ensure a function is defined at `suffix` before decompilation; when
    /// `afij{suffix}` returns empty, run `af{suffix}` once under a bounded
    /// `analysis.timeout` (restoring the previous setting afterward) and bump
    /// the session mutation revision so subsequent CFG checks and decompilers
    /// see it. Returns `(auto_analyzed, afij_entry)` so callers reuse the
    /// fetched function info without a second `afij` round-trip.
    async fn ensure_function_defined(
        &self,
        suffix: &str,
    ) -> Result<(bool, Option<Value>), ErrorData> {
        if let Value::Array(arr) = self
            .cmdj_optional(&format!("afij{suffix}"), json!([]))
            .await?
            && let Some(func) = arr.into_iter().next()
        {
            return Ok((false, Some(func)));
        }
        let prev_timeout = self
            .manager
            .exec("e analysis.timeout")
            .await
            .ok()
            .and_then(|o| {
                o.output
                    .lines()
                    .last()
                    .and_then(|l| l.trim().parse::<u64>().ok())
            });
        let bounded = match prev_timeout {
            Some(0) => true,
            Some(v) => v > Self::AUTO_AF_ANALYSIS_TIMEOUT_SECS,
            None => false,
        };
        if bounded {
            let _ = self
                .manager
                .exec(&format!(
                    "e analysis.timeout={}",
                    Self::AUTO_AF_ANALYSIS_TIMEOUT_SECS
                ))
                .await;
        }
        let af_cmd = format!("af{suffix}");
        let af_res = self.manager.exec(&af_cmd).await;
        if bounded && let Some(prev) = prev_timeout {
            let _ = self
                .manager
                .exec(&format!("e analysis.timeout={prev}"))
                .await;
        }
        let af_ok = match af_res {
            Ok(out) => !out.status.is_failure(),
            Err(
                e @ (RizinError::CommandTimeout { .. }
                | RizinError::Cancelled { .. }
                | RizinError::SessionClosed
                | RizinError::WorkerGone
                | RizinError::Io(_)),
            ) => return Err(e.to_error_data()),
            Err(_) => false,
        };
        if af_ok {
            self.manager.bump_mutation_rev().await;
            if let Value::Array(arr) = self
                .cmdj_optional(&format!("afij{suffix}"), json!([]))
                .await?
            {
                let func = arr.into_iter().next();
                return Ok((func.is_some(), func));
            }
        }
        Ok((false, None))
    }

    async fn decompile_one(&self, req: DecompileRequest<'_>) -> Result<(String, Value), ErrorData> {
        let DecompileRequest {
            suffix,
            which,
            start_line,
            end_line,
            include_prefix,
            include_callees,
            force_decompile,
        } = req;
        let want_slice = start_line.is_some() || end_line.is_some();
        let cache_key = {
            let target = if suffix.is_empty() {
                self.manager
                    .cmd("s")
                    .await
                    .ok()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
            } else {
                Some(suffix.trim().to_ascii_lowercase())
            };
            target.map(|t| (t, which.to_string(), include_prefix))
        };

        // Fast path: serve paginated reads from the session's mutation_rev-scoped
        // LRU cache without re-running `pdgj`/`pdgo`/`pdg`.
        if let Some(ref key) = cache_key
            && let Some(cached) = self.manager.get_cached_decompile(key).await
        {
            if include_prefix || want_slice {
                let (rendered, total, rs, re) =
                    format_decompile_lines(&cached.full_text, start_line, end_line, false);
                let mut meta = json!({
                    "decompiler": cached.engine,
                    "skipped": cached.skipped,
                    "total_lines": total,
                    "start_line": rs,
                    "end_line": re,
                    "include_line_prefix": include_prefix,
                    "cached": true,
                });
                if re < total {
                    meta["truncated"] = json!(true);
                }
                if !cached.warnings.is_empty() {
                    meta["warnings"] = json!(cached.warnings);
                }
                if include_callees {
                    let callees = self.collect_callees(suffix).await;
                    if !callees.is_empty() {
                        meta["callees"] = json!(callees);
                    }
                }
                return Ok((rendered, meta));
            }
            let mut meta = json!({
                "decompiler": cached.engine,
                "skipped": cached.skipped,
                "cached": true,
            });
            if !cached.warnings.is_empty() {
                meta["warnings"] = json!(cached.warnings);
            }
            if include_callees {
                let callees = self.collect_callees(suffix).await;
                if !callees.is_empty() {
                    meta["callees"] = json!(callees);
                }
            }
            return Ok((cached.full_text, meta));
        }

        let (auto_analyzed, func_info) = self.ensure_function_defined(suffix).await?;
        if let Some(ref info) = func_info {
            Self::enforce_decompile_guard_from_info(info, suffix, which, force_decompile)?;
        }

        // When `[L:n][0xaddr]| ` prefixes are requested and rz-ghidra is an
        // eligible engine, prefer annotated `pdgj` (native RPC `cmdj` + v1
        // precomputed `lines` array when available) or `pdgo` before falling
        // back to plain decompile. Timeouts, cancellations, transport errors,
        // and rz-ghidra guardrail/interrupt/error responses propagate directly
        // instead of cascading 3x through `pdgj` -> `pdgo` -> `pdg`.
        if include_prefix && matches!(which, "auto" | "ghidra") {
            let pdgj_cmd = format!("pdgj{suffix}");
            let (out, parsed_data) = self.manager.cmdj_raw(&pdgj_cmd).await.mcp()?;
            let val = parsed_data.or_else(|| {
                let trimmed = out.output.trim();
                (!trimmed.is_empty())
                    .then(|| serde_json::from_str::<Value>(trimmed).ok())
                    .flatten()
            });
            if let Some(ref val) = val
                && let Some(err) = classify_pdgj_error(&pdgj_cmd, val)
            {
                return Err(err);
            }
            if out.status != CmdStatus::NonExistingCmd {
                if out.status.is_failure() {
                    if let Some(err) =
                        classify_decompiler_messages(&pdgj_cmd, "ghidra", out.status, &out.messages)
                    {
                        return Err(err);
                    }
                    return Err(RizinError::CommandFailed {
                        cmd: pdgj_cmd,
                        status: out.status,
                        detail: out.detail(),
                    }
                    .to_error_data());
                }
                if let Some(ref val) = val
                    && let Some((full_rendered, warnings)) = render_pdgj_prefixed(val)
                {
                    if let Some(key) = cache_key {
                        self.manager
                            .put_cached_decompile(
                                key,
                                CachedDecompile {
                                    engine: "ghidra".to_string(),
                                    full_text: full_rendered.clone(),
                                    skipped: json!({}),
                                    warnings: warnings.clone(),
                                },
                            )
                            .await;
                    }
                    let (rendered, total, rs, re) =
                        format_decompile_lines(&full_rendered, start_line, end_line, false);
                    let mut meta = json!({
                        "decompiler": "ghidra",
                        "skipped": {},
                        "total_lines": total,
                        "start_line": rs,
                        "end_line": re,
                        "include_line_prefix": true,
                    });
                    if auto_analyzed {
                        meta["auto_analyzed"] = json!(true);
                    }
                    if re < total {
                        meta["truncated"] = json!(true);
                    }
                    if !warnings.is_empty() {
                        meta["warnings"] = json!(warnings);
                    }
                    if include_callees {
                        let callees = self.collect_callees(suffix).await;
                        if !callees.is_empty() {
                            meta["callees"] = json!(callees);
                        }
                    }
                    return Ok((rendered, meta));
                }
                if let Some(err) =
                    classify_decompiler_messages(&pdgj_cmd, "ghidra", out.status, &out.messages)
                {
                    return Err(err);
                }
            }

            let pdgo_cmd = format!("pdgo{suffix}");
            let pdgo_out = self.manager.exec(&pdgo_cmd).await.mcp()?;
            match crate::backend::check(&pdgo_cmd, pdgo_out) {
                Ok(checked) if !checked.output.trim().is_empty() => {
                    let (clean_pdgo, warnings) = strip_rz_ghidra_warnings(&checked.output);
                    let (full_rendered, _, _, _) =
                        format_decompile_lines(&clean_pdgo, None, None, true);
                    if let Some(key) = cache_key {
                        self.manager
                            .put_cached_decompile(
                                key,
                                CachedDecompile {
                                    engine: "ghidra".to_string(),
                                    full_text: full_rendered.clone(),
                                    skipped: json!({}),
                                    warnings: warnings.clone(),
                                },
                            )
                            .await;
                    }
                    let (rendered, total, rs, re) =
                        format_decompile_lines(&full_rendered, start_line, end_line, false);
                    let mut meta = json!({
                        "decompiler": "ghidra",
                        "skipped": {},
                        "total_lines": total,
                        "start_line": rs,
                        "end_line": re,
                        "include_line_prefix": true,
                    });
                    if auto_analyzed {
                        meta["auto_analyzed"] = json!(true);
                    }
                    if re < total {
                        meta["truncated"] = json!(true);
                    }
                    if !warnings.is_empty() {
                        meta["warnings"] = json!(warnings);
                    }
                    if include_callees {
                        let callees = self.collect_callees(suffix).await;
                        if !callees.is_empty() {
                            meta["callees"] = json!(callees);
                        }
                    }
                    return Ok((rendered, meta));
                }
                Ok(checked) => {
                    if let Some(err) = classify_decompiler_messages(
                        &pdgo_cmd,
                        "ghidra",
                        checked.status,
                        &checked.messages,
                    ) {
                        return Err(err);
                    }
                }
                Err(RizinError::CommandFailed {
                    status: CmdStatus::NonExistingCmd,
                    ..
                }) => {}
                Err(e) => return Err(e.to_error_data()),
            }
        }

        let (engine, raw_text, skipped) = self.decompile_text(suffix, which).await?;
        let (text, warnings) = strip_rz_ghidra_warnings(&raw_text);
        let full_cached = if include_prefix {
            format_decompile_lines(&text, None, None, true).0
        } else {
            text.clone()
        };
        if let Some(key) = cache_key {
            self.manager
                .put_cached_decompile(
                    key,
                    CachedDecompile {
                        engine: engine.to_string(),
                        full_text: full_cached.clone(),
                        skipped: Value::Object(skipped.clone()),
                        warnings: warnings.clone(),
                    },
                )
                .await;
        }
        if include_prefix || want_slice {
            let (rendered, total, rs, re) =
                format_decompile_lines(&full_cached, start_line, end_line, false);
            let mut meta = json!({
                "decompiler": engine,
                "skipped": skipped,
                "total_lines": total,
                "start_line": rs,
                "end_line": re,
                "include_line_prefix": include_prefix,
            });
            if auto_analyzed {
                meta["auto_analyzed"] = json!(true);
            }
            if re < total {
                meta["truncated"] = json!(true);
            }
            if !warnings.is_empty() {
                meta["warnings"] = json!(warnings);
            }
            if include_callees {
                let callees = self.collect_callees(suffix).await;
                if !callees.is_empty() {
                    meta["callees"] = json!(callees);
                }
            }
            return Ok((rendered, meta));
        }
        let mut meta = json!({ "decompiler": engine, "skipped": skipped });
        if auto_analyzed {
            meta["auto_analyzed"] = json!(true);
        }
        if !warnings.is_empty() {
            meta["warnings"] = json!(warnings);
        }
        if include_callees {
            let callees = self.collect_callees(suffix).await;
            if !callees.is_empty() {
                meta["callees"] = json!(callees);
            }
        }
        Ok((text, meta))
    }

    /// Report which decompiler engines are available (`Lcj`).
    #[tool(
        description = "Report which decompiler engines are installed: `ghidra` (rz-ghidra), \
        `jsdec`, and `pseudo` (built-in, always true), detected from the loaded core \
        plugins; when one is missing, `hint` says how to install it.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn decompilers(&self) -> Result<CallToolResult, ErrorData> {
        let plugins = self.cmdj_optional("Lcj", json!([])).await?;
        let has = |needle: &str| {
            plugins.as_array().is_some_and(|arr| {
                arr.iter().any(|p| {
                    p.get("name")
                        .and_then(|n| n.as_str())
                        .is_some_and(|n| n.to_lowercase().contains(needle))
                })
            })
        };
        let mut result = json!({
            "ghidra": has("ghidra"),
            "jsdec": has("jsdec"),
            "pseudo": true,
        });
        if !has("ghidra") || !has("jsdec") {
            let dir = self
                .manager
                .cmd("e dir.plugins")
                .await
                .map(|d| d.trim().to_string())
                .unwrap_or_default();
            result["plugin_dir"] = json!(dir);
            result["hint"] = json!(
                "rz-ghidra (pdg) and jsdec (pdd) are separate plugins: install them with \
                 `rz-pm install rz-ghidra jsdec`, or build them against this Rizin and put \
                 them in `plugin_dir`; the server picks them up on the next open_file."
            );
        }
        Ok(self.json_result(result))
    }

    /// Hexdump (`pxj`), as structured JSON or canonical 16-byte text with
    /// `omlj`-aware `??`/`?` unmapped markers.
    #[tool(
        description = "Hexdump bytes at a location (default 64 bytes) as structured JSON \
        (`format=\"json\"`, default) or compact 16-byte canonical text (`format=\"text\"`, \
        marking unmapped holes as `??`/`?` via `omlj`).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn hexdump(
        &self,
        Parameters(p): Parameters<HexdumpParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let count = clamp_count(p.count, 64, self.manager.config().max_bytes);
        let suffix = at_suffix(&p.at).mcp()?;
        let fmt = p.format.unwrap_or(self.manager.config().default_format);
        if fmt == OutputFormat::Text {
            let base_str = match p.at.as_deref() {
                Some(loc) => self.resolve(loc).await?,
                None => self.manager.cmd("s").await.mcp()?.trim().to_string(),
            };
            let base_addr = parse_address_u64(&base_str).ok_or_else(|| {
                RizinError::InvalidArgument {
                    arg: p.at.clone().unwrap_or(base_str.clone()),
                    reason: "could not resolve starting address".into(),
                }
                .to_error_data()
            })?;
            let omlj = self.cmdj_optional("omlj", json!([])).await?;
            let maps = extract_io_map_ranges(&omlj);
            let end_excl = base_addr.saturating_add(count);
            if !maps.is_empty()
                && !maps
                    .iter()
                    .any(|&(from, to)| from < end_excl && to > base_addr)
            {
                return Err(RizinError::InvalidArgument {
                    arg: p.at.clone().unwrap_or_else(|| format!("0x{base_addr:x}")),
                    reason: "nothing readable is mapped there".into(),
                }
                .to_error_data());
            }
            let raw = self
                .manager
                .cmdj(&format!("pxj {count}{suffix}"))
                .await
                .mcp()?;
            let bytes: Vec<u8> = raw
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_u64().map(|n| (n & 0xff) as u8))
                        .collect()
                })
                .unwrap_or_default();
            let (text, unmapped) = format_hexdump_text(base_addr, &bytes, &maps);
            return Ok(self.text_result_meta(
                text,
                json!({
                    "format": "text",
                    "address": format!("0x{base_addr:x}"),
                    "length": bytes.len(),
                    "unmapped_bytes": unmapped,
                }),
            ));
        }
        Ok(self.json_result(
            self.manager
                .cmdj(&format!("pxj {count}{suffix}"))
                .await
                .mcp()?,
        ))
    }

    /// Unified WYSIWYG memory inspector (`auto`, `code`, `data`, `strings`,
    /// `struct`).
    #[tool(
        description = "Inspect memory at a location in WYSIWYG form (`mode`: `auto`, `code`, \
        `data`, `strings`, or `struct` with `struct_type`). Shows IO map permissions (`omlj`), \
        symbol label (`fd`), incoming xrefs (`axtj`), and rendered code/hexdump/strings/struct.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn view_memory(
        &self,
        Parameters(p): Parameters<ViewMemoryParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let raw_mode = p.mode.as_deref().unwrap_or("auto").trim().to_lowercase();
        if !matches!(
            raw_mode.as_str(),
            "auto" | "code" | "data" | "strings" | "struct"
        ) {
            return Err(RizinError::InvalidArgument {
                arg: raw_mode,
                reason: "mode must be one of 'auto', 'code', 'data', 'strings', or 'struct'".into(),
            }
            .to_error_data());
        }
        let length = p.length.unwrap_or(128).clamp(1, 4096);
        let struct_type = match p.struct_type.as_deref() {
            Some(st) if !st.trim().is_empty() => Some(validate_type_name(st).mcp()?),
            _ => None,
        };

        let base_str = match p.at.as_deref() {
            Some(loc) => self.resolve(loc).await?,
            None => self.manager.cmd("s").await.mcp()?.trim().to_string(),
        };
        let base_addr = parse_address_u64(&base_str).ok_or_else(|| {
            RizinError::InvalidArgument {
                arg: p.at.clone().unwrap_or(base_str.clone()),
                reason: "could not resolve starting address".into(),
            }
            .to_error_data()
        })?;
        let addr_hex = format!("0x{base_addr:x}");

        let omlj = self.cmdj_optional("omlj", json!([])).await?;
        let maps = extract_io_map_ranges(&omlj);
        let covering_map = omlj.as_array().and_then(|arr| {
            arr.iter().find_map(|m| {
                let from = m.get("from")?.as_u64()?;
                let to = m.get("to")?.as_u64()?;
                if base_addr >= from && base_addr < to {
                    Some(json!({
                        "from": format!("0x{from:x}"),
                        "to": format!("0x{to:x}"),
                        "name": m.get("name").and_then(Value::as_str).unwrap_or(""),
                        "perm": m.get("perm").and_then(Value::as_str).unwrap_or(""),
                    }))
                } else {
                    None
                }
            })
        });

        let flag_desc = self
            .manager
            .exec(&format!("fd @ {addr_hex}"))
            .await
            .ok()
            .map(|o| o.output.trim().to_string())
            .unwrap_or_default();

        let raw_xrefs = self
            .cmdj_optional(&format!("axtj @ {addr_hex}"), json!([]))
            .await?;
        let xrefs: Vec<Value> = raw_xrefs
            .as_array()
            .map(|arr| {
                arr.iter()
                    .take(10)
                    .filter_map(|xr| {
                        let from = xr.get("from")?.as_u64()?;
                        Some(json!({
                            "from": format!("0x{from:x}"),
                            "type": xr.get("type").and_then(Value::as_str).unwrap_or(""),
                            "opcode": xr.get("opcode").and_then(Value::as_str).unwrap_or(""),
                        }))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let eff_mode = if raw_mode == "auto" {
            if struct_type.is_some() {
                "struct"
            } else {
                let afi = self
                    .cmdj_optional(&format!("afij @ {addr_hex}"), json!([]))
                    .await?;
                let in_fcn = afi.as_array().is_some_and(|a| !a.is_empty());
                let is_exec = covering_map
                    .as_ref()
                    .and_then(|m| m.get("perm").and_then(Value::as_str))
                    .is_some_and(|perm| perm.contains('x'));
                if in_fcn || is_exec {
                    "code"
                } else if flag_desc.starts_with("str.") {
                    "strings"
                } else {
                    "data"
                }
            }
        } else {
            raw_mode.as_str()
        };

        let mut header_parts = vec![format!("mode={eff_mode}"), format!("addr={addr_hex}")];
        if let Some(ref cm) = covering_map {
            let name = cm.get("name").and_then(Value::as_str).unwrap_or("");
            let perm = cm.get("perm").and_then(Value::as_str).unwrap_or("");
            header_parts.push(format!("map={name}({perm})"));
        }
        if !flag_desc.is_empty() {
            header_parts.push(format!("symbol={flag_desc}"));
        }
        let mut lines = vec![format!("# view_memory ({})", header_parts.join(", "))];
        if !xrefs.is_empty() {
            let xr_str: Vec<String> = xrefs
                .iter()
                .filter_map(|x| {
                    let f = x.get("from")?.as_str()?;
                    let t = x.get("type").and_then(Value::as_str).unwrap_or("");
                    Some(if t.is_empty() {
                        f.to_string()
                    } else {
                        format!("{t}:{f}")
                    })
                })
                .collect();
            if !xr_str.is_empty() {
                lines.push(format!("; XREFS TO {addr_hex}: {}", xr_str.join(", ")));
            }
        }

        let mut meta = json!({
            "address": addr_hex,
            "mode": eff_mode,
            "symbol": flag_desc,
            "xrefs": xrefs,
        });
        if let Some(cm) = covering_map {
            meta["map"] = cm;
        }

        match eff_mode {
            "struct" => {
                let st = struct_type.ok_or_else(|| {
                    RizinError::InvalidArgument {
                        arg: "struct_type".into(),
                        reason: "view_memory mode='struct' requires a non-empty 'struct_type'"
                            .into(),
                    }
                    .to_error_data()
                })?;
                let qst = quote_arg(&st).mcp()?;
                let out = self
                    .manager
                    .cmd(&format!("tp {qst} @ {addr_hex}"))
                    .await
                    .mcp()?;
                lines.push(out.trim_end().to_string());
                meta["struct_type"] = json!(st);
            }
            "code" => {
                let max_insns = length.clamp(1, 200);
                let ops = self
                    .manager
                    .cmdj(&format!("pdj {max_insns} @ {addr_hex}"))
                    .await
                    .mcp()?;
                let arr = ops.as_array().map(Vec::as_slice).unwrap_or(&[]);
                lines.push(format_disasm_ops_text(arr));
                meta["instruction_count"] = json!(arr.len());
            }
            "strings" => {
                let slen = length.min(512);
                let raw = self
                    .manager
                    .cmdj(&format!("pxj {slen} @ {addr_hex}"))
                    .await
                    .mcp()?;
                let bytes: Vec<u8> = raw
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_u64().map(|n| (n & 0xff) as u8))
                            .collect()
                    })
                    .unwrap_or_default();
                let nul_pos = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                let ascii_slice = &bytes[..nul_pos];
                let ascii_s = if !ascii_slice.is_empty()
                    && ascii_slice
                        .iter()
                        .all(|&b| (0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\r' | b'\n'))
                {
                    String::from_utf8_lossy(ascii_slice).trim().to_string()
                } else {
                    String::new()
                };
                let mut wide_units = Vec::new();
                for pair in bytes.chunks_exact(2) {
                    let u = u16::from_le_bytes([pair[0], pair[1]]);
                    if u == 0 {
                        break;
                    }
                    wide_units.push(u);
                }
                let utf16_s = if wide_units.len() >= 2
                    && wide_units
                        .iter()
                        .all(|&u| (0x20..0x7f).contains(&u) || matches!(u, 0x09 | 0x0a | 0x0d))
                {
                    String::from_utf16_lossy(&wide_units).trim().to_string()
                } else {
                    String::new()
                };
                if !ascii_s.is_empty() {
                    lines.push(format!("ascii: {ascii_s:?}"));
                }
                if !utf16_s.is_empty() && utf16_s != ascii_s {
                    lines.push(format!("utf16le: {utf16_s:?}"));
                }
                let preview = &bytes[..bytes.len().min(128)];
                let (hx, _) = format_hexdump_text(base_addr, preview, &maps);
                if !hx.is_empty() {
                    lines.push(hx);
                }
                meta["ascii"] = json!(ascii_s);
                meta["utf16le"] = json!(utf16_s);
            }
            _ => {
                let end_excl = base_addr.saturating_add(length);
                if !maps.is_empty()
                    && !maps
                        .iter()
                        .any(|&(from, to)| from < end_excl && to > base_addr)
                {
                    return Err(RizinError::InvalidArgument {
                        arg: addr_hex,
                        reason: "nothing readable is mapped there".into(),
                    }
                    .to_error_data());
                }
                let raw = self
                    .manager
                    .cmdj(&format!("pxj {length} @ {addr_hex}"))
                    .await
                    .mcp()?;
                let bytes: Vec<u8> = raw
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_u64().map(|n| (n & 0xff) as u8))
                            .collect()
                    })
                    .unwrap_or_default();
                let (hx, unmapped) = format_hexdump_text(base_addr, &bytes, &maps);
                if unmapped > 0 {
                    meta["unmapped_bytes"] = json!(unmapped);
                }
                lines.push(hx);

                let bits = self
                    .cmdj_optional("ij", json!({}))
                    .await
                    .ok()
                    .and_then(|ij| {
                        ij.get("bin")
                            .and_then(|b| b.get("bits"))
                            .and_then(Value::as_u64)
                    })
                    .unwrap_or(64);
                let ptr_sz = if bits >= 64 { 8usize } else { 4usize };
                let mut words = Vec::new();
                for (i, chunk) in bytes.chunks_exact(ptr_sz).take(8).enumerate() {
                    let val = if ptr_sz == 8 {
                        u64::from_le_bytes([
                            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                            chunk[7],
                        ])
                    } else {
                        u64::from(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
                    };
                    let off = i * ptr_sz;
                    words.push(format!(
                        "+0x{off:02x}: 0x{val:0width$x}",
                        width = ptr_sz * 2
                    ));
                }
                if !words.is_empty() {
                    lines.push(format!("; words: {}", words.join(", ")));
                }
            }
        }

        let view = lines.join("\n");
        meta["view"] = json!(view);
        let fmt = p.format.unwrap_or(OutputFormat::Text);
        if fmt == OutputFormat::Json {
            return Ok(self.json_result(meta));
        }
        Ok(self.text_result_meta(view, meta))
    }

    /// Read raw bytes (`p8`).
    #[tool(
        description = "Read raw bytes at a location (default 64) and return them encoded as \
        hex (default) or base64.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn read_bytes(
        &self,
        Parameters(p): Parameters<ReadBytesParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let count = clamp_count(p.count, 64, self.manager.config().max_bytes);
        let encoding = p.encoding.as_deref().unwrap_or("hex").to_lowercase();
        if !matches!(encoding.as_str(), "hex" | "base64") {
            return Err(RizinError::InvalidArgument {
                arg: encoding,
                reason: "encoding must be 'hex' or 'base64'".into(),
            }
            .to_error_data());
        }
        let numeric_addr = p.at.as_deref().and_then(|s| {
            let t = s.trim();
            if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                t.parse::<u64>().ok()
            }
        });
        let (bytes, mapped) = if let Some(addr) = numeric_addr
            && (count as usize) <= crate::rpc::RPC_MAX_IO_BYTES
            && let Some(res) = self
                .manager
                .try_io_read_mapped(None, addr, count as usize)
                .await
                .mcp()?
        {
            (res.data, res.mapped)
        } else {
            let suffix = at_suffix(&p.at).mcp()?;
            let hex = self
                .manager
                .cmd(&format!("p8 {count}{suffix}"))
                .await
                .mcp()?;
            (parse_hex_bytes(hex.trim()).mcp()?, None)
        };
        let data = match encoding.as_str() {
            "hex" => to_hex(&bytes),
            "base64" => BASE64.encode(&bytes),
            _ => unreachable!(),
        };
        let mut resp = json!({
            "length": bytes.len(),
            "encoding": encoding,
            "data": data,
        });
        if let Some(m) = mapped {
            resp["mapped"] = json!(m);
        }
        Ok(self.json_result(resp))
    }

    /// Per-instruction analysis (`aoj`).
    #[tool(
        description = "Analyze instructions at a location (default 1): opcode type, ESIL, \
        operands, jump/fail targets, etc. (aoj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn instruction_analysis(
        &self,
        Parameters(p): Parameters<InstructionAnalysisParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let count = clamp_count(p.count, 1, self.manager.config().max_count);
        let suffix = at_suffix(&p.at).mcp()?;
        Ok(self.json_result(
            self.manager
                .cmdj(&format!("aoj {count}{suffix}"))
                .await
                .mcp()?,
        ))
    }

    // --- Searching --------------------------------------------------------

    /// Search for a string (`/xj` of its bytes).
    #[tool(
        description = "Search the whole address space for a string (matched as raw bytes). \
        Returns match addresses (/xj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn search_string(
        &self,
        Parameters(p): Parameters<SearchStringParams>,
    ) -> Result<CallToolResult, ErrorData> {
        if p.query.is_empty() {
            return Err(RizinError::InvalidArgument {
                arg: p.query.clone(),
                reason: "query must not be empty".into(),
            }
            .to_error_data());
        }
        let hex = to_hex(p.query.as_bytes());
        Ok(self.listing(
            self.manager.cmdj(&format!("/xj {hex}")).await.mcp()?,
            &p.page,
        ))
    }

    /// Search for a byte pattern (`/xj`).
    #[tool(
        description = "Search the whole address space for a hex byte pattern (e.g. '90 90' \
        or 'deadbeef'). Returns match addresses (/xj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn search_bytes(
        &self,
        Parameters(p): Parameters<SearchBytesParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let bytes = parse_hex_bytes(&p.hex).mcp()?;
        let hex = to_hex(&bytes);
        Ok(self.listing(
            self.manager.cmdj(&format!("/xj {hex}")).await.mcp()?,
            &p.page,
        ))
    }

    /// Unified memory search (`hex`, `value`, `string`, `crypto`, `xor`) with
    /// UTF-16LE and containing-function/section enrichment.
    #[tool(
        description = "Search mapped binary memory across 5 modes: `hex` (/xj with ?/. \
        wildcards), `value` (/v{1,2,4,8}j), `string` (ASCII or UTF-16LE, case-sensitive \
        or insensitive), `crypto` (/cmj + ChaCha20/AES/CRC32/MD5/SHA256 constants), and \
        `xor` (single-byte 0x01..=0xff XOR brute-force). Enriches hits with section and \
        containing function.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn search_memory(
        &self,
        Parameters(p): Parameters<SearchMemoryParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let mode = p.mode.as_deref().unwrap_or("hex").trim().to_lowercase();
        if !matches!(mode.as_str(), "hex" | "value" | "string" | "crypto" | "xor") {
            return Err(RizinError::InvalidArgument {
                arg: mode,
                reason: "mode must be one of 'hex', 'value', 'string', 'crypto', or 'xor'".into(),
            }
            .to_error_data());
        }
        let query = p.query.unwrap_or_default();
        let max_hits = usize::try_from(p.max_hits.unwrap_or(50).clamp(1, 500)).unwrap_or(50);
        let case_sensitive = p.case_sensitive.unwrap_or(false);
        let encoding = p
            .encoding
            .as_deref()
            .unwrap_or("ascii")
            .trim()
            .to_lowercase();
        if !matches!(encoding.as_str(), "ascii" | "utf16le") {
            return Err(RizinError::InvalidArgument {
                arg: encoding,
                reason: "encoding must be 'ascii' or 'utf16le'".into(),
            }
            .to_error_data());
        }
        let utf16le = encoding == "utf16le";

        let hit_addr = |item: &Value| -> Option<u64> {
            item.get("address")
                .or_else(|| item.get("offset"))
                .and_then(Value::as_u64)
        };
        let hit_len = |item: &Value, default: usize| -> usize {
            item.get("size")
                .or_else(|| item.get("len"))
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(default)
        };

        let mut hits: Vec<Value> = Vec::new();
        let mut truncated = false;

        match mode.as_str() {
            "hex" => {
                let compact: String = query
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .map(|c| if c == '?' { '.' } else { c })
                    .collect();
                if compact.is_empty()
                    || compact.len() > 512
                    || !compact.len().is_multiple_of(2)
                    || !compact.chars().all(|c| c.is_ascii_hexdigit() || c == '.')
                {
                    return Err(RizinError::InvalidArgument {
                        arg: query,
                        reason: "hex query must be 2..=512 even hex nibbles or '?'/'.' wildcards"
                            .into(),
                    }
                    .to_error_data());
                }
                let raw = self
                    .cmdj_optional(&format!("/xj {compact}"), json!([]))
                    .await?;
                if let Some(arr) = raw.as_array() {
                    truncated = arr.len() > max_hits;
                    for item in arr.iter().take(max_hits) {
                        let Some(off) = hit_addr(item) else {
                            continue;
                        };
                        let m = item.get("data").and_then(Value::as_str).unwrap_or(&compact);
                        hits.push(json!({
                            "offset": off,
                            "len": hit_len(item, compact.len() / 2),
                            "match": m,
                        }));
                    }
                }
            }
            "value" => {
                let val = parse_address_u64(&query).ok_or_else(|| {
                    RizinError::InvalidArgument {
                        arg: query.clone(),
                        reason: "value query must be a decimal or 0x-hex unsigned integer".into(),
                    }
                    .to_error_data()
                })?;
                let size = match p.width {
                    Some(0) | None => {
                        if val > u64::from(u32::MAX) {
                            8
                        } else {
                            4
                        }
                    }
                    Some(w @ (1 | 2 | 4 | 8)) => w,
                    Some(other) => {
                        return Err(RizinError::InvalidArgument {
                            arg: other.to_string(),
                            reason: "width must be 1, 2, 4, or 8".into(),
                        }
                        .to_error_data());
                    }
                };
                let raw = self
                    .cmdj_optional(&format!("/v{size}j 0x{val:x}"), json!([]))
                    .await?;
                if let Some(arr) = raw.as_array() {
                    truncated = arr.len() > max_hits;
                    for item in arr.iter().take(max_hits) {
                        let Some(off) = hit_addr(item) else {
                            continue;
                        };
                        hits.push(json!({
                            "offset": off,
                            "len": hit_len(item, size as usize),
                            "match": format!("0x{val:x}"),
                        }));
                    }
                }
            }
            "string" => {
                if query.is_empty() || query.len() > 256 {
                    return Err(RizinError::InvalidArgument {
                        arg: query,
                        reason: "string query must be 1..=256 characters".into(),
                    }
                    .to_error_data());
                }
                let encode_bytes = |s: &str| -> Vec<u8> {
                    if utf16le {
                        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
                    } else {
                        s.as_bytes().to_vec()
                    }
                };
                if case_sensitive {
                    let needle = encode_bytes(&query);
                    let hex = to_hex(&needle);
                    let raw = self.cmdj_optional(&format!("/xj {hex}"), json!([])).await?;
                    if let Some(arr) = raw.as_array() {
                        truncated = arr.len() > max_hits;
                        for item in arr.iter().take(max_hits) {
                            let Some(off) = hit_addr(item) else {
                                continue;
                            };
                            hits.push(json!({
                                "offset": off,
                                "len": hit_len(item, needle.len()),
                                "match": query,
                            }));
                        }
                    }
                } else {
                    let simple = query.chars().all(|c| {
                        c.is_ascii_alphanumeric()
                            || matches!(
                                c,
                                '_' | '.'
                                    | ':'
                                    | '/'
                                    | '-'
                                    | '?'
                                    | '='
                                    | '&'
                                    | '%'
                                    | '+'
                                    | '@'
                                    | ' '
                            )
                    });
                    let mut used_zj = false;
                    if simple {
                        let q = quote_arg(&query).mcp()?;
                        if let Ok(Value::Array(arr)) =
                            self.manager.cmdj(&format!("/zj {q} li {encoding}")).await
                        {
                            used_zj = true;
                            truncated = arr.len() > max_hits;
                            let def_len = query.len() * if utf16le { 2 } else { 1 };
                            for item in arr.iter().take(max_hits) {
                                let Some(off) = hit_addr(item) else {
                                    continue;
                                };
                                let m = item.get("data").and_then(Value::as_str).unwrap_or(&query);
                                hits.push(json!({
                                    "offset": off,
                                    "len": hit_len(item, def_len),
                                    "match": m,
                                }));
                            }
                        }
                    }
                    if !used_zj {
                        let needle = encode_bytes(&query.to_ascii_lowercase());
                        let nlen = needle.len();
                        let segments = self.read_mapped_segments(4 * 1024 * 1024).await;
                        'scan: for (seg_base, seg_name, seg_bytes) in segments {
                            if seg_bytes.len() < nlen {
                                continue;
                            }
                            let hay: Vec<u8> =
                                seg_bytes.iter().map(u8::to_ascii_lowercase).collect();
                            let mut pos = 0usize;
                            while pos + nlen <= hay.len() {
                                if let Some(rel) = hay[pos..]
                                    .windows(nlen)
                                    .position(|w| w == needle.as_slice())
                                {
                                    let idx = pos + rel;
                                    if hits.len() >= max_hits {
                                        truncated = true;
                                        break 'scan;
                                    }
                                    let raw_slice = &seg_bytes[idx..idx + nlen];
                                    let decoded = if utf16le {
                                        let units: Vec<u16> = raw_slice
                                            .chunks_exact(2)
                                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                            .collect();
                                        String::from_utf16_lossy(&units)
                                    } else {
                                        String::from_utf8_lossy(raw_slice).into_owned()
                                    };
                                    hits.push(json!({
                                        "offset": seg_base.saturating_add(idx as u64),
                                        "len": nlen,
                                        "section": seg_name,
                                        "match": decoded,
                                    }));
                                    pos = idx + 1;
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            "crypto" => {
                let mut seen = std::collections::BTreeSet::new();
                if let Ok(Value::Array(arr)) = self.cmdj_optional("/cmj", json!([])).await {
                    for item in arr {
                        let Some(off) = hit_addr(&item) else {
                            continue;
                        };
                        let label = item
                            .get("data")
                            .or_else(|| item.get("detail"))
                            .or_else(|| item.get("type"))
                            .or_else(|| item.get("flag"))
                            .and_then(Value::as_str)
                            .unwrap_or("crypto")
                            .to_string();
                        if !seen.insert((off, label.clone())) {
                            continue;
                        }
                        if hits.len() >= max_hits {
                            truncated = true;
                            break;
                        }
                        hits.push(json!({
                            "offset": off,
                            "len": hit_len(&item, 0),
                            "match": label,
                        }));
                    }
                }
                for (label, pat_hex) in CRYPTO_CONSTANT_PATTERNS {
                    if hits.len() >= max_hits {
                        truncated = true;
                        break;
                    }
                    if let Ok(Value::Array(arr)) = self
                        .cmdj_optional(&format!("/xj {pat_hex}"), json!([]))
                        .await
                    {
                        for item in arr {
                            let Some(off) = hit_addr(&item) else {
                                continue;
                            };
                            if !seen.insert((off, (*label).to_string())) {
                                continue;
                            }
                            if hits.len() >= max_hits {
                                truncated = true;
                                break;
                            }
                            hits.push(json!({
                                "offset": off,
                                "len": hit_len(&item, pat_hex.len() / 2),
                                "match": label,
                            }));
                        }
                    }
                }
            }
            "xor" => {
                if query.len() < 4 || query.len() > 128 {
                    return Err(RizinError::InvalidArgument {
                        arg: query,
                        reason: "xor query length must be 4..=128 characters".into(),
                    }
                    .to_error_data());
                }
                let needle: Vec<u8> = if utf16le {
                    query.encode_utf16().flat_map(u16::to_le_bytes).collect()
                } else {
                    query.as_bytes().to_vec()
                };
                let segments = self.read_mapped_segments(4 * 1024 * 1024).await;
                let (xor_hits, xor_trunc) =
                    scan_xor_single_byte(&segments, &needle, utf16le, max_hits);
                hits = xor_hits;
                truncated = xor_trunc;
            }
            _ => unreachable!(),
        }

        self.enrich_search_hits(&mut hits).await;
        let mut summary = json!({
            "mode": mode,
            "query": query,
            "hit_count": hits.len(),
            "truncated": truncated,
            "hits": hits,
        });
        if mode == "string" {
            summary = self.maybe_sanitize_json(summary, crate::anti_llm::DEFAULT_MAX_STRING_CHARS);
        }
        let fmt = p.format.unwrap_or(self.manager.config().default_format);
        if fmt == OutputFormat::Text {
            let text = format_search_memory_text(
                &mode,
                &query,
                summary["hits"].as_array().map(Vec::as_slice).unwrap_or(&[]),
                truncated,
            );
            return Ok(self.text_result_meta(text, summary));
        }
        Ok(self.json_result(summary))
    }

    async fn read_mapped_segments(&self, max_total_bytes: usize) -> Vec<(u64, String, Vec<u8>)> {
        let Ok(Value::Array(maps)) = self.cmdj_optional("omlj", json!([])).await else {
            return Vec::new();
        };
        let mut segments = Vec::new();
        let mut budget = max_total_bytes.max(1024);
        const CHUNK: usize = 32 * 1024;
        for m in maps {
            if budget == 0 {
                break;
            }
            let Some(from) = m.get("from").and_then(Value::as_u64) else {
                continue;
            };
            let Some(to) = m.get("to").and_then(Value::as_u64) else {
                continue;
            };
            if to <= from {
                continue;
            }
            let name = m
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let seg_len = usize::try_from(to - from).unwrap_or(budget).min(budget);
            let mut buf = Vec::with_capacity(seg_len);
            let mut off = 0usize;
            while off < seg_len {
                let take = (seg_len - off).min(CHUNK);
                let addr = from.saturating_add(off as u64);
                let Ok(raw_hex) = self.manager.cmd(&format!("p8 {take} @ 0x{addr:x}")).await else {
                    break;
                };
                let Ok(chunk) = parse_hex_bytes(raw_hex.trim()) else {
                    break;
                };
                if chunk.is_empty() {
                    break;
                }
                let got = chunk.len();
                buf.extend_from_slice(&chunk);
                if got < take {
                    break;
                }
                off += got;
            }
            if !buf.is_empty() {
                budget = budget.saturating_sub(buf.len());
                segments.push((from, name, buf));
            }
        }
        segments
    }

    async fn enrich_search_hits(&self, hits: &mut [Value]) {
        if hits.is_empty() {
            return;
        }
        let mut funcs: Vec<(u64, u64, String)> = match self.cmdj_optional("aflj", json!([])).await {
            Ok(Value::Array(arr)) => arr
                .into_iter()
                .filter_map(|f| {
                    let start = f.get("offset")?.as_u64()?;
                    let size = f.get("size").and_then(Value::as_u64).unwrap_or(0);
                    let name = f
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    Some((start, start.saturating_add(size.max(1)), name))
                })
                .collect(),
            _ => Vec::new(),
        };
        funcs.sort_by_key(|(s, _, _)| *s);

        let maps: Vec<(u64, u64, String)> = match self.cmdj_optional("omlj", json!([])).await {
            Ok(Value::Array(arr)) => arr
                .into_iter()
                .filter_map(|m| {
                    let from = m.get("from")?.as_u64()?;
                    let to = m.get("to")?.as_u64()?;
                    let name = m
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    Some((from, to, name))
                })
                .collect(),
            _ => Vec::new(),
        };

        for hit in hits {
            let Some(off) = hit.get("offset").and_then(Value::as_u64) else {
                continue;
            };
            if let Some(obj) = hit.as_object_mut() {
                obj.insert("addr".into(), json!(format!("0x{off:x}")));
                if !obj.contains_key("section")
                    && let Some((_, _, sec)) =
                        maps.iter().find(|(lo, hi, _)| off >= *lo && off < *hi)
                    && !sec.is_empty()
                {
                    obj.insert("section".into(), json!(sec));
                }
                if let Some((f_addr, f_name)) = lookup_containing_function(off, &funcs) {
                    obj.insert("func_addr".into(), json!(format!("0x{f_addr:x}")));
                    obj.insert("func_name".into(), json!(f_name));
                }
            }
        }
    }

    // --- Annotation (guarded by --allow-write) ----------------------------

    /// Rename a function (`afn`).
    #[tool(
        description = "Rename the function containing a location; returns the name Rizin \
        stored. Changes the analysis only, not the file. Requires --allow-write (afn).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn rename_function(
        &self,
        Parameters(p): Parameters<RenameFunctionParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_annotate().await?;
        let (addr, before) = self.function_at(&p.at).await?;
        let name = quote_arg(&p.name).mcp()?;
        self.cmd_strict(&format!("afn {name} @ {addr}")).await?;
        let (_, after) = self.function_at(&addr).await?;
        Ok(self.json_result(json!({
            "function": addr,
            "previous_name": before["name"],
            "name": after["name"],
        })))
    }

    /// Rename a function argument or local variable (`afvn`).
    #[tool(
        description = "Rename an argument or local variable of the function containing a \
        location (see function_variables for the names). Requires --allow-write (afvn).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn rename_variable(
        &self,
        Parameters(p): Parameters<RenameVariableParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_annotate().await?;
        let (addr, _) = self.function_at(&p.at).await?;
        let new = quote_arg(&p.new_name).mcp()?;
        let old = quote_arg(&p.old_name).mcp()?;
        self.cmd_strict(&format!("afvn {new} {old} @ {addr}"))
            .await?;
        let vars = self.manager.cmdj(&format!("afvlj @ {addr}")).await.mcp()?;
        let names: Vec<&str> = vars
            .as_object()
            .into_iter()
            .flat_map(|o| o.values())
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(|v| v.get("name").and_then(Value::as_str))
            .collect();
        if !names.contains(&p.new_name.as_str()) {
            return Err(RizinError::InvalidArgument {
                arg: p.old_name,
                reason: format!("no such variable in the function at {addr}"),
            }
            .to_error_data());
        }
        Ok(self.json_result(json!({
            "function": addr,
            "old_name": p.old_name,
            "new_name": p.new_name,
        })))
    }

    /// Set or append a comment (`CC`).
    #[tool(
        description = "Set the comment at an address (replacing any comment there, or \
        appending with append=true); returns the resulting comment. Requires --allow-write \
        (CC).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn set_comment(
        &self,
        Parameters(p): Parameters<SetCommentParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_annotate().await?;
        let addr = self.resolve(&p.address).await?;
        let text = quote_arg(&p.text).mcp()?;
        if !p.append.unwrap_or(false) {
            self.cmd_strict(&format!("CC- @ {addr}")).await?;
        }
        self.cmd_strict(&format!("CC {text} @ {addr}")).await?;
        let comment = self.manager.cmd(&format!("CC. @ {addr}")).await.mcp()?;
        Ok(self.json_result(json!({
            "at": addr,
            "comment": comment.trim_end_matches('\n'),
        })))
    }

    /// Remove a comment (`CC-`).
    #[tool(
        description = "Remove the comment at an address. Requires --allow-write (CC-).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn remove_comment(
        &self,
        Parameters(p): Parameters<AddressParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_annotate().await?;
        let addr = self.resolve(&p.address).await?;
        self.cmd_strict(&format!("CC- @ {addr}")).await?;
        Ok(self.json_result(json!({ "at": addr, "removed": true })))
    }

    /// Create or move a flag (`f+`).
    #[tool(
        description = "Name an address with a flag (creating it, or moving an existing flag of \
        that name), usable as a location afterwards. Requires --allow-write (f+).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_flag(
        &self,
        Parameters(p): Parameters<SetFlagParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_annotate().await?;
        let name = validate_flag_name(&p.name).mcp()?;
        let addr = self.resolve(&p.address).await?;
        let size = clamp_count(p.size, 1, u64::MAX);
        // `f` refuses an address that already has a flag; `f+` adds one in
        // any case, and moves a flag of the same name.
        self.cmd_strict(&format!("f+ {name} {size} @ {addr}"))
            .await?;
        let at = self.resolve(&name).await?;
        Ok(self.json_result(json!({ "name": name, "at": at, "size": size })))
    }

    /// Remove a flag (`f-`).
    #[tool(
        description = "Remove a flag by name. Requires --allow-write (f-).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn remove_flag(
        &self,
        Parameters(p): Parameters<FlagNameParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_annotate().await?;
        let name = validate_flag_name(&p.name).mcp()?;
        // `f-` of an unknown name succeeds silently.
        self.resolve(&name).await?;
        self.cmd_strict(&format!("f- {name}")).await?;
        Ok(self.json_result(json!({ "name": name, "removed": true })))
    }

    /// Set a function's C signature (`afs`).
    #[tool(
        description = "Set the C prototype of the function containing a location, typing its \
        arguments and return value (e.g. 'int parse_args(int argc, char **argv)'); returns \
        the resulting signature. Requires --allow-write (afs).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_function_signature(
        &self,
        Parameters(p): Parameters<SetSignatureParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_annotate().await?;
        let (addr, _) = self.function_at(&p.at).await?;
        let sig = quote_arg(&p.signature).mcp()?;
        self.cmd_strict(&format!("afs {sig} @ {addr}")).await?;
        Ok(self.json_result(self.manager.cmdj(&format!("afsj @ {addr}")).await.mcp()?))
    }

    /// Apply bulk annotations (renames, comments, variable renames, signatures,
    /// collision-safe flags, or a `.rz` script) in one call.
    #[tool(
        description = "Apply multiple renames (afn), comments (CCu base64:), variable renames \
        (afvn), signatures (afs), collision-safe flags (f+), or a `.rz` script in a single call, \
        optionally saving the bound `.rzdb` project (`save: true`). Requires --allow-write.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn annotate_batch(
        &self,
        Parameters(p): Parameters<AnnotateBatchParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_annotate().await?;
        let mut cmds: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();

        for item in &p.renames {
            match (validate_location(&item.address), quote_arg(&item.name)) {
                (Ok(addr), Ok(name)) => cmds.push(format!("afn {name} @ {addr}")),
                (Err(e), _) | (_, Err(e)) => {
                    errors.push(format!("rename({} -> {}): {e}", item.address, item.name));
                }
            }
        }

        for item in &p.comments {
            let text = item.text.replace(['\r', '\n'], " ");
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }
            match validate_location(&item.address) {
                Ok(addr) => {
                    let b64 = BASE64.encode(trimmed.as_bytes());
                    cmds.push(format!("CCu base64:{b64} @ {addr}"));
                }
                Err(e) => errors.push(format!("comment({}): {e}", item.address)),
            }
        }

        for item in &p.var_renames {
            match (
                validate_location(&item.address),
                quote_arg(&item.new_name),
                quote_arg(&item.old_name),
            ) {
                (Ok(addr), Ok(new_n), Ok(old_n)) => {
                    cmds.push(format!("afvn {new_n} {old_n} @ {addr}"));
                }
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                    errors.push(format!(
                        "var_rename({}: {} -> {}): {e}",
                        item.address, item.old_name, item.new_name
                    ));
                }
            }
        }

        for item in &p.signatures {
            let cleaned = item
                .signature
                .replace(['\r', '\n'], " ")
                .trim()
                .trim_end_matches(';')
                .trim()
                .to_string();
            if cleaned.is_empty() {
                continue;
            }
            match (validate_location(&item.address), quote_arg(&cleaned)) {
                (Ok(addr), Ok(sig)) => cmds.push(format!("afs {sig} @ {addr}")),
                (Err(e), _) | (_, Err(e)) => {
                    errors.push(format!("signature({}): {e}", item.address));
                }
            }
        }

        for item in &p.flags {
            let size = item.size.unwrap_or(1).max(1);
            match (
                validate_location(&item.address),
                validate_flag_name(&item.name),
            ) {
                (Ok(addr), Ok(name)) => cmds.push(format!("f+ {name} {size} @ {addr}")),
                (Err(e), _) | (_, Err(e)) => {
                    errors.push(format!("flag({} @ {}): {e}", item.name, item.address));
                }
            }
        }

        if let Some(raw_script) = p.rz_script_path.as_deref()
            && !raw_script.trim().is_empty()
        {
            validate_contained_path(raw_script, &self.manager.config().allowed_roots).mcp()?;
            validate_script_extension(raw_script).mcp()?;
            let meta = std::fs::metadata(raw_script).map_err(|e| {
                RizinError::FileNotFound(format!("{raw_script}: {e}")).to_error_data()
            })?;
            if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
                return Err(RizinError::InvalidArgument {
                    arg: raw_script.to_string(),
                    reason: "rz_script_path must be a regular file <= 2 MiB".into(),
                }
                .to_error_data());
            }
            let content = std::fs::read_to_string(raw_script).map_err(|e| {
                RizinError::Io(format!("cannot read {raw_script}: {e}")).to_error_data()
            })?;
            let allow_raw = self.manager.config().allow_raw;
            for line in content.lines() {
                match filter_script_line(line, allow_raw) {
                    Ok(Some(cmd)) => cmds.push(cmd.to_string()),
                    Ok(None) => {}
                    Err(e) => errors.push(e.to_string()),
                }
            }
        }

        let mut applied = 0usize;
        for cmd in &cmds {
            match self.manager.exec(cmd).await {
                Ok(out) => match crate::backend::check(cmd, out) {
                    Ok(_) => {
                        self.manager.record(cmd.clone()).await;
                        applied += 1;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let lower = msg.to_ascii_lowercase();
                        if cmd.starts_with("afn ")
                            && (lower.contains("already exists") || lower.contains("same name"))
                        {
                            warnings.push(format!("{cmd}: {msg}"));
                        } else {
                            errors.push(format!("{cmd}: {msg}"));
                        }
                    }
                },
                Err(e) => errors.push(format!("{cmd}: {e}")),
            }
        }

        let mut saved = false;
        let mut saved_project: Option<String> = None;
        let mut rzdb_size_bytes: Option<u64> = None;
        if p.save.unwrap_or(false) {
            match self.manager.project_path_for(None).await.mcp()? {
                Some(proj) => {
                    let quoted = self.check_file_arg(&proj)?;
                    validate_project_extension(&proj).mcp()?;
                    let ps_cmd = format!("Ps {quoted}");
                    let out = self.manager.exec(&ps_cmd).await.mcp()?;
                    crate::backend::check(&ps_cmd, out).mcp()?;
                    saved = true;
                    rzdb_size_bytes = std::fs::metadata(&proj).ok().map(|m| m.len());
                    saved_project = Some(proj);
                }
                None => {
                    errors.push(
                        "save=true requested, but no .rzdb project is bound to this session".into(),
                    );
                }
            }
        }

        let mut resp = json!({
            "applied": applied,
            "failed": errors.len(),
            "saved": saved,
        });
        if let Some(proj) = saved_project {
            resp["saved_project"] = json!(proj);
        }
        if let Some(sz) = rzdb_size_bytes {
            resp["rzdb_size_bytes"] = json!(sz);
        }
        if !warnings.is_empty() {
            resp["warnings"] = json!(warnings.into_iter().take(25).collect::<Vec<_>>());
        }
        if !errors.is_empty() {
            resp["errors"] = json!(errors.into_iter().take(25).collect::<Vec<_>>());
        }
        Ok(self.json_result(resp))
    }

    // --- Persistence -----------------------------------------------------

    /// The recorded changes as a Rizin script.
    #[tool(
        description = "Export the renames, comments, flags, signatures and byte writes made \
        through the tools since the file was opened, as a Rizin script (also after \
        close_file). Replay it with `. <script>` in Rizin (or the command tool) on the same \
        binary to restore that work.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn export_annotations(&self) -> Result<CallToolResult, ErrorData> {
        let (file, commands) = self.manager.journal().await.mcp()?;
        let mut script = format!(
            "# rizin-mcp changes for {}\n",
            file.as_deref().unwrap_or("(no file)")
        );
        for cmd in &commands {
            script.push_str(cmd);
            script.push('\n');
        }
        Ok(self.json_result(json!({
            "file": file,
            "commands": commands.len(),
            "script": script,
        })))
    }

    /// Save a Rizin project (`Ps`).
    #[tool(
        description = "Save the session (analysis, names, comments, flags, types) as a Rizin \
        project file (.rzdb), to reopen later with `rizin -p <file>`. Requires --allow-write \
        (it writes a file to disk) (Ps).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn save_project(
        &self,
        Parameters(p): Parameters<SaveProjectParams>,
    ) -> Result<CallToolResult, ErrorData> {
        if !self.manager.config().allow_write {
            return Err(RizinError::NotPermitted(
                "save_project writes a file to disk; start the server with --allow-write".into(),
            )
            .to_error_data());
        }
        // Snapshot the target session once so lookup, `Ps`, and binding cannot
        // drift across concurrent `open_file`/`close_file` calls.
        let target_sid = match p
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sid) => Some(sid.to_string()),
            None => self.manager.active_session_id().await,
        };
        let Some(sid) = target_sid else {
            return Err(RizinError::NoFileOpen.to_error_data());
        };
        let target_path = match p.path {
            Some(path) if !path.trim().is_empty() => path,
            _ => self
                .manager
                .project_path_for(Some(&sid))
                .await
                .mcp()?
                .ok_or_else(|| {
                    RizinError::InvalidArgument {
                        arg: "path".into(),
                        reason: "no path provided and no project is bound to this session".into(),
                    }
                    .to_error_data()
                })?,
        };
        let path = self.check_file_arg(&target_path)?;
        validate_project_extension(&target_path).mcp()?;
        let cmd = format!("Ps {path}");
        let out = self.manager.exec_in(Some(&sid), &cmd).await.mcp()?;
        crate::backend::check_strict(&cmd, out).mcp()?;
        let bytes = std::fs::metadata(&target_path)
            .map(|m| m.len())
            .map_err(|e| {
                RizinError::Io(format!("the project was not written to {target_path}: {e}"))
                    .to_error_data()
            })?;
        self.manager
            .set_project_path(Some(&sid), target_path.clone())
            .await
            .mcp()?;
        Ok(self.json_result(json!({ "path": target_path, "bytes": bytes })))
    }

    // --- Writing (guarded) ------------------------------------------------

    /// Write hex bytes (`wx`).
    #[tool(
        description = "Write raw hex bytes at an address (requires --allow-write and a file \
        opened with write=true).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn write_hex(
        &self,
        Parameters(p): Parameters<WriteHexParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_write().await?;
        let loc = validate_location(&p.address).mcp()?;
        let bytes = parse_hex_bytes(&p.hex).mcp()?;
        self.write_verified(&loc, &bytes).await?;
        Ok(self.json_result(json!({ "wrote": bytes.len(), "at": loc })))
    }

    /// Write a string (`wx` of its bytes).
    #[tool(
        description = "Write a UTF-8 string (as raw bytes) at an address (requires \
        --allow-write and a file opened with write=true).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn write_string(
        &self,
        Parameters(p): Parameters<WriteStringParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_write().await?;
        let loc = validate_location(&p.address).mcp()?;
        if p.text.is_empty() {
            return Err(RizinError::InvalidArgument {
                arg: p.text,
                reason: "text must not be empty".into(),
            }
            .to_error_data());
        }
        self.write_verified(&loc, p.text.as_bytes()).await?;
        Ok(self.json_result(json!({ "wrote": p.text.len(), "at": loc })))
    }

    /// Assemble and write (`pa`, then `wx`).
    #[tool(
        description = "Assemble one or more instructions (separated by ';' or newlines) for \
        the destination address and write the bytes there; returns the bytes written. \
        Requires --allow-write and a file opened with write=true (pa; wx).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn write_assembly(
        &self,
        Parameters(p): Parameters<WriteAssemblyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_write().await?;
        let loc = validate_location(&p.address).mcp()?;
        let insns = parse_instructions(&p.assembly).mcp()?;
        // `wa mov eax, 1` assembles each space-separated word as its own
        // instruction; one quoted, `;`-joined argument keeps them whole.
        let asm = quote_arg(&insns.join(";")).mcp()?;
        let cmd = format!("pa {asm} @ {loc}");
        let out = self.manager.exec(&cmd).await.mcp()?;
        let out = crate::backend::check(&cmd, out).mcp()?;
        let bytes = parse_hex_bytes(out.output.trim()).map_err(|_| {
            // A pipe to Rizin before 0.10 cannot report the failure, but its
            // message (e.g. "Cannot assemble") says what went wrong.
            if out.messages.is_empty() {
                RizinError::InvalidArgument {
                    arg: p.assembly.clone(),
                    reason: format!("assembled to no bytes ({:?})", out.output.trim()),
                }
            } else {
                RizinError::CommandFailed {
                    cmd: cmd.clone(),
                    status: out.status,
                    detail: out.detail(),
                }
            }
            .to_error_data()
        })?;
        self.write_verified(&loc, &bytes).await?;
        Ok(self.json_result(json!({
            "wrote": bytes.len(),
            "at": loc,
            "bytes": to_hex(&bytes),
        })))
    }

    // --- Hashing ----------------------------------------------------------

    /// Compute a digest/checksum/entropy over a region (`ph`).
    #[tool(
        description = "Compute a hash/checksum/entropy (e.g. md5, sha256, crc32, entropy) over \
        a region at a location. `size` defaults to the current block size (ph).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn hash(
        &self,
        Parameters(p): Parameters<HashParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let algo = validate_algo(&p.algo).mcp()?;
        let suffix = at_suffix(&p.at).mcp()?;
        // Temporary block size via `@!<size>` so we hash exactly `size` bytes.
        let bs = match p.size {
            Some(n) => format!(
                " @!{}",
                clamp_count(Some(n), 1, self.manager.config().max_bytes)
            ),
            None => String::new(),
        };
        let out = self
            .manager
            .cmd(&format!("ph {algo}{suffix}{bs}"))
            .await
            .mcp()?;
        let digest = out.trim();
        if digest.is_empty() {
            return Err(RizinError::InvalidArgument {
                arg: p.algo,
                reason: "no output (unknown algorithm? see hash_algorithms)".into(),
            }
            .to_error_data());
        }
        Ok(self.json_result(json!({ "algorithm": algo, "digest": digest })))
    }

    /// List supported hash algorithms (`phlj`).
    #[tool(
        description = "List all supported hash/checksum algorithms with descriptions (phlj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn hash_algorithms(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.manager.cmdj("phlj").await.mcp()?, &p))
    }

    // --- Binary parsing / headers ----------------------------------------

    /// Structured header fields (`iHj`).
    #[tool(
        description = "Show the binary's structured header fields (ELF/PE/Mach-O header), as \
        JSON (iHj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn headers(&self) -> Result<CallToolResult, ErrorData> {
        Ok(self.json_result(self.manager.cmdj("iHj").await.mcp()?))
    }

    /// Header field summary (`ihj`).
    #[tool(
        description = "Show a summary of binary header fields as JSON (ihj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn header_fields(&self) -> Result<CallToolResult, ErrorData> {
        Ok(self.json_result(self.cmdj_optional("ihj", json!(null)).await?))
    }

    /// Code-signing / entitlements (`iCj`).
    #[tool(
        description = "Show code-signing / signature info such as entitlements. Null when the \
        binary is unsigned or the format has no such data (iCj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn signature_info(&self) -> Result<CallToolResult, ErrorData> {
        let value = self.cmdj_optional("iCj", json!(null)).await?;
        // Rizin 0.10 prints this for an unsigned binary, where 0.9 fails.
        if value == json!({ "signature": null }) {
            return Ok(self.json_result(Value::Null));
        }
        Ok(self.json_result(value))
    }

    /// File version info (`iVj`).
    #[tool(
        description = "Show file version information. Null when not present (iVj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn version_info(&self) -> Result<CallToolResult, ErrorData> {
        Ok(self.json_result(self.cmdj_optional("iVj", json!(null)).await?))
    }

    /// Embedded resources (`iRj`).
    #[tool(
        description = "List embedded resources. Empty when not present (iRj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn resources(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.cmdj_optional("iRj", json!([])).await?, &p))
    }

    // --- Function signatures (FLIRT-style) -------------------------------

    /// Function C signature (`afsj`).
    #[tool(
        description = "Get the function's C signature at a location: return type, calling \
        convention, and typed arguments (afsj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn function_signature(
        &self,
        Parameters(p): Parameters<AtParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let suffix = at_suffix(&p.at).mcp()?;
        Ok(self.json_result(self.manager.cmdj(&format!("afsj{suffix}")).await.mcp()?))
    }

    /// Function signature bytes + mask (`afsbj`).
    #[tool(
        description = "Get the function's signature bytes, byte mask, and search mask at a \
        location — the masked byte pattern that identifies the function regardless of relocated \
        operands. (For actual FLIRT signature creation/application, see the flirt_* tools.) \
        (afsbj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn function_signature_bytes(
        &self,
        Parameters(p): Parameters<AtParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let suffix = at_suffix(&p.at).mcp()?;
        Ok(self.json_result(self.manager.cmdj(&format!("afsbj{suffix}")).await.mcp()?))
    }

    // --- FLIRT signatures -------------------------------------------------

    /// List signatures in the sigdb (`Flj`).
    #[tool(
        description = "List the FLIRT signature files available in Rizin's signature database \
        (sigdb), with their format, architecture, bits, module count, and description (a \
        text table before Rizin 0.10). When it is empty, `hint` says how to install it (Flj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn flirt_list(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let empty = json!({ "items": [], "total": 0, "hint": SIGDB_HINT });
        let sigdb = match self.manager.cmdj("Flj").await {
            Ok(sigdb) => sigdb,
            // `Fl` has no JSON mode before Rizin 0.10: return its table. (A
            // pipe to such a Rizin cannot report the status: no output.)
            Err(
                RizinError::CommandFailed {
                    status: CmdStatus::NonExistingCmd | CmdStatus::Failed,
                    ..
                }
                | RizinError::EmptyJson { .. },
            ) => {
                let table = self.manager.cmd("Fl").await.mcp()?;
                if table.trim().is_empty() {
                    return Ok(self.json_result(empty));
                }
                return Ok(self.text_result(table));
            }
            Err(e) => return Err(e.to_error_data()),
        };
        if sigdb.as_array().is_some_and(Vec::is_empty) {
            return Ok(self.json_result(empty));
        }
        Ok(self.listing(sigdb, &p))
    }

    /// Whether the sigdb holds no signature file.
    async fn sigdb_is_empty(&self) -> bool {
        match self.manager.cmdj("Flj").await {
            Ok(v) => v.as_array().is_some_and(Vec::is_empty),
            Err(_) => self
                .manager
                .cmd("Fl")
                .await
                .is_ok_and(|t| t.trim().is_empty()),
        }
    }

    /// Apply signatures from the sigdb (`Fa`).
    #[tool(
        description = "Apply FLIRT signatures from Rizin's signature database (sigdb) to the \
        loaded binary, naming matched library functions. An optional filter narrows which \
        signature files are tried. Returns the number of matched functions and the files \
        applied (Fa).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn flirt_apply_sigdb(
        &self,
        Parameters(p): Parameters<FlirtSigdbParams>,
    ) -> Result<CallToolResult, ErrorData> {
        // The filter is a substring of the signature files' sigdb paths
        // (e.g. `elf/x86/64`), so it is quoted rather than path-checked.
        let cmd = match &p.filter {
            Some(f) => format!("Fa {}", quote_arg(f).mcp()?),
            None => "Fa".to_string(),
        };
        let before = self.flirt_flag_count().await?;
        let out = self.manager.exec(&cmd).await.mcp()?;
        // Since Rizin 0.10, `Fa` fails when it finds no signature file to
        // apply; an empty sigdb still gives the result that says how to get one.
        if out.status.is_failure() && self.sigdb_is_empty().await {
            let empty =
                json!({ "matched_functions": 0, "signature_files": [], "hint": SIGDB_HINT });
            return Ok(self.json_result(empty));
        }
        let out = crate::backend::check(&cmd, out).mcp()?.output;
        self.manager.bump_mutation_rev().await;
        let applied = self.flirt_flag_count().await?.saturating_sub(before);
        let files: Vec<&str> = out
            .lines()
            .filter_map(|l| l.strip_prefix("Applying "))
            .map(|l| l.strip_suffix(" signature file").unwrap_or(l))
            .collect();
        let mut result = json!({
            "matched_functions": applied,
            "signature_files": files,
        });
        if applied == 0 && self.sigdb_is_empty().await {
            result["hint"] = json!(SIGDB_HINT);
        }
        Ok(self.json_result(result))
    }

    /// Apply a FLIRT signature file (`Fs`).
    #[tool(
        description = "Open a FLIRT signature file (.sig or .pat; a glob is accepted) and apply \
        its signatures to the loaded binary, naming matched functions. Returns the number of \
        matched functions (Fs).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn flirt_apply(
        &self,
        Parameters(p): Parameters<FlirtFileParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let quoted = self.check_file_arg(&p.path)?;
        // `Fs` takes a glob; a plain path must exist.
        if !p.path.contains(['*', '?', '[']) && !std::path::Path::new(&p.path).is_file() {
            return Err(RizinError::FileNotFound(p.path).to_error_data());
        }
        let cmd = format!("Fs {quoted}");
        let out = self.manager.exec(&cmd).await.mcp()?;
        let out = crate::backend::check(&cmd, out).mcp()?;
        // Before Rizin 0.10, `Fs` reports success even when it cannot read a
        // file, saying so only in an error message.
        let errors: Vec<&str> = out
            .messages
            .iter()
            .map(String::as_str)
            .filter(|m| m.starts_with("ERROR"))
            .collect();
        if !errors.is_empty() {
            return Err(RizinError::CommandFailed {
                cmd,
                status: CmdStatus::Error,
                detail: errors.join("\n"),
            }
            .to_error_data());
        }
        self.manager.bump_mutation_rev().await;
        let matched = out
            .output
            .split_whitespace()
            .nth(1)
            .and_then(|n| n.parse::<u64>().ok());
        Ok(self.json_result(json!({
            "path": p.path,
            "matched_functions": matched,
            "output": out.output.trim(),
        })))
    }

    /// Dump a FLIRT signature file (`Fd`).
    #[tool(
        description = "Open a FLIRT signature file (.sig or .pat) and dump its contents \
        (format, version, architecture, and the per-module byte patterns) (Fd).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn flirt_dump(
        &self,
        Parameters(p): Parameters<FlirtFileParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let quoted = self.check_file_arg(&p.path)?;
        let out = self.manager.cmd(&format!("Fd {quoted}")).await.mcp()?;
        if out.trim().is_empty() {
            return Err(RizinError::InvalidArgument {
                arg: p.path,
                reason: "no FLIRT data (missing or not a .sig/.pat file?)".into(),
            }
            .to_error_data());
        }
        Ok(self.text_result(out))
    }

    /// Create a FLIRT signature file (`Fc`, write).
    #[tool(
        description = "Create a FLIRT signature file (.sig or .pat) from the current analysis, \
        writing it to the given path. Requires --allow-write (it writes a file to disk) (Fc).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn flirt_create(
        &self,
        Parameters(p): Parameters<FlirtFileParams>,
    ) -> Result<CallToolResult, ErrorData> {
        // Writing a file to disk is a filesystem mutation: gate behind --allow-write.
        if !self.manager.config().allow_write {
            return Err(RizinError::NotPermitted(
                "flirt_create writes a file to disk; start the server with --allow-write".into(),
            )
            .to_error_data());
        }
        if !self.manager.state_for(None).await.mcp()?.open {
            return Err(RizinError::NoFileOpen.to_error_data());
        }
        let quoted = self.check_file_arg(&p.path)?;
        let out = self.manager.cmd(&format!("Fc {quoted}")).await.mcp()?;
        Ok(self.text_result(if out.trim().is_empty() {
            format!("Created FLIRT signature file at {}.", p.path)
        } else {
            out
        }))
    }

    // --- Silhouette (rz-silhouette plugin) --------------------------------

    /// Fetch & apply symbols from a Silhouette server (`sil`).
    #[tool(
        description = "Fetch symbols and hints from a configured Rizin Silhouette server and \
        apply them to the open binary. Requires the rz-silhouette plugin and `silhouette.*` \
        configuration (host/port/psk), e.g. set via the `command` tool or a .rizinrc (sil).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn silhouette(&self) -> Result<CallToolResult, ErrorData> {
        const HINT: &str = "no output from `sil`. Ensure the rz-silhouette plugin is \
             installed and silhouette.{host,port,psk} are configured.";
        let out = self
            .manager
            .cmd("sil")
            .await
            .map_err(|e| Self::plugin_hint(e, HINT))?;
        if out.trim().is_empty() {
            return Err(RizinError::NotPermitted(HINT.into()).to_error_data());
        }
        self.manager.bump_mutation_rev().await;
        Ok(self.text_result(out))
    }

    /// Test the Silhouette server connection (`sil test`).
    #[tool(
        description = "Test connectivity and credentials against the configured Rizin \
        Silhouette server. Requires the rz-silhouette plugin and `silhouette.*` configuration \
        (sil test).",
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    async fn silhouette_test(&self) -> Result<CallToolResult, ErrorData> {
        const HINT: &str = "no output from `sil test`. Ensure the rz-silhouette plugin is \
             installed and silhouette.{host,port,psk} are configured.";
        let out = self
            .manager
            .cmd("sil test")
            .await
            .map_err(|e| Self::plugin_hint(e, HINT))?;
        if out.trim().is_empty() {
            return Err(RizinError::NotPermitted(HINT.into()).to_error_data());
        }
        Ok(self.text_result(out))
    }

    // --- RzIL -------------------------------------------------------------

    /// RzIL listing of a function (`plf`).
    #[tool(
        description = "Print the RzIL (Rizin Intermediate Language) lifting of the function at \
        a location, instruction by instruction (plf).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn il_function(
        &self,
        Parameters(p): Parameters<AtParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let suffix = at_suffix(&p.at).mcp()?;
        let cmd = format!("plf{suffix}");
        // `plf` fails where there is no function, with or without saying so
        // (before Rizin 0.10, a pipe only sees no output); the hint to analyze
        // first is what helps.
        let no_function = || {
            RizinError::InvalidArgument {
                arg: p.at.clone().unwrap_or_else(|| "the current seek".into()),
                reason: "no function there (analyze it first, e.g. with analyze_function)".into(),
            }
            .to_error_data()
        };
        let out = match self.manager.cmd(&cmd).await {
            Ok(out) => out,
            Err(RizinError::CommandFailed { .. }) if !self.has_function(&suffix).await => {
                return Err(no_function());
            }
            Err(e) => return Err(e.to_error_data()),
        };
        if out.trim().is_empty() {
            if !self.has_function(&suffix).await {
                return Err(no_function());
            }
            return Err(RizinError::EmptyOutput { cmd }.to_error_data());
        }
        Ok(self.text_result(out))
    }

    /// Emulate instructions in the RzIL VM (`aezi` + `aezsej`).
    #[tool(
        description = "Emulate instructions in the RzIL virtual machine starting at a location, \
        stepping `steps` instructions (default 1). Returns the VM read/write changes per step \
        (register/PC/memory writes) as JSON (aezi; aezsej).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn emulate_il(
        &self,
        Parameters(p): Parameters<EmulateIlParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let loc = match &p.at {
            Some(a) => validate_location(a).mcp()?,
            None => self.manager.cmd("s").await.mcp()?.trim().to_string(),
        };
        let steps = clamp_count(p.steps, 1, self.manager.config().max_count);
        // Initialise the VM at the location, then step and capture the changes.
        self.manager.cmd(&format!("aezi @ {loc}")).await.mcp()?;
        Ok(self.json_result(self.manager.cmdj(&format!("aezsej {steps}")).await.mcp()?))
    }

    // --- Diffing ----------------------------------------------------------

    /// Compare bytes at a location with a hex pattern (`cxj`).
    #[tool(
        description = "Compare the bytes at a location against a hex pattern; returns the \
        differing offsets and values (cxj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn compare_bytes(
        &self,
        Parameters(p): Parameters<CompareBytesParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let bytes = parse_hex_bytes(&p.hex).mcp()?;
        let hex = to_hex(&bytes);
        let suffix = at_suffix(&p.at).mcp()?;
        Ok(self.listing(
            self.manager
                .cmdj(&format!("cxj {hex}{suffix}"))
                .await
                .mcp()?,
            &p.page,
        ))
    }

    /// Compare bytes at a location with another file's contents (`cfj`).
    #[tool(
        description = "Compare the bytes at a location against the contents of another file on \
        disk; returns the differing offsets and values (cfj). Useful for byte-level diffing of \
        two binaries.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn compare_file(
        &self,
        Parameters(p): Parameters<CompareFileParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let quoted = self.check_file_arg(&p.path)?;
        let suffix = at_suffix(&p.at).mcp()?;
        Ok(self.listing(
            self.manager
                .cmdj(&format!("cfj {quoted}{suffix}"))
                .await
                .mcp()?,
            &p.page,
        ))
    }

    // --- Extended search --------------------------------------------------

    /// Search for an integer value (`/v<size>j`).
    #[tool(
        description = "Search the whole address space for an integer value of a given width \
        (1/2/4/8 bytes, default 4). Value may be decimal or 0x-hex. Returns match addresses \
        (/vNj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn search_value(
        &self,
        Parameters(p): Parameters<SearchValueParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let value = validate_number(&p.value).mcp()?;
        let size = match p.size.unwrap_or(4) {
            1 | 2 | 4 | 8 => p.size.unwrap_or(4),
            other => {
                return Err(RizinError::InvalidArgument {
                    arg: other.to_string(),
                    reason: "size must be 1, 2, 4, or 8".into(),
                }
                .to_error_data());
            }
        };
        Ok(self.listing(
            self.manager
                .cmdj(&format!("/v{size}j {value}"))
                .await
                .mcp()?,
            &p.page,
        ))
    }

    /// Search for ROP gadgets (`/Rj`).
    #[tool(
        description = "Search for ROP gadgets containing one or more `;`-separated \
        instructions (e.g. 'pop rdi; ret'), matched in order, each as a substring of an \
        instruction; other instructions may sit in between. Set exact=true to only get \
        gadgets made of exactly those instructions. Searches the whole address space unless \
        from/to restrict it; the time grows with the bytes searched, so a binary with \
        megabytes of code can take minutes and exceed the command timeout: restrict it \
        there, e.g. to part of a section. Returns the gadgets with their instructions and \
        addresses (/Rj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn search_rop(
        &self,
        Parameters(p): Parameters<SearchRopParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let fields = parse_rop_query(&p.query).mcp()?;
        let filter = quote_arg(&fields.join(";")).mcp()?;
        let range = self
            .search_range(p.from.as_deref(), p.to.as_deref())
            .await?;
        // Rizin's gadget cache lists gadgets in another order than a fresh
        // search, which mixes up the pages of a listing, and it keeps only
        // the first gadget of identical bytes in the range it was built for,
        // so a narrower search served from it misses gadgets.
        let gadgets = self
            .manager
            .cmdj(&format!("/Rj {filter} @e:gadget.cache=false{range}"))
            .await
            .mcp()?;
        if !p.exact.unwrap_or(false) {
            return Ok(self.listing(gadgets, &p.page));
        }
        let exact: Vec<Value> = gadgets
            .as_array()
            .into_iter()
            .flatten()
            .filter(|g| gadget_matches_exactly(g, &fields))
            .cloned()
            .collect();
        Ok(self.listing(Value::Array(exact), &p.page))
    }

    /// Search for magic/file-format constants (`/mj`).
    #[tool(
        description = "Scan the address space for magic/file-format signatures (embedded files, \
        headers, known constants) and return their locations. Requires Rizin's magic database \
        in its data dir; empty when unavailable (/mj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn search_magic(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.cmdj_optional("/mj", json!([])).await?, &p))
    }

    /// Search for cryptographic material (`/cmj`).
    #[tool(
        description = "Scan for cryptographic material (e.g. AES key schedules, known crypto \
        constants) and return their locations. Empty when none found (/cmj).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn search_crypto(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.listing(self.cmdj_optional("/cmj", json!([])).await?, &p))
    }

    // --- Debugging (guarded by --allow-debug) ----------------------------

    /// Start debugging the open file (`ood`).
    #[tool(
        description = "Start a debug session by (re)launching the currently open file under the \
        debugger, stopped at its entry point. Requires --allow-debug. WARNING: this executes \
        the target binary (ood).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn debug_start(&self) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        let out = self.manager.cmd("ood").await.mcp()?;
        Ok(self.text_result(if out.trim().is_empty() {
            "Debug session started.".to_string()
        } else {
            out
        }))
    }

    /// Stop the debug session (`doc`).
    #[tool(
        description = "Close the current debug session, killing the debuggee (doc).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn debug_stop(&self) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        let out = self.manager.cmd("doc").await.mcp()?;
        Ok(self.text_result(if out.trim().is_empty() {
            "Debug session closed.".to_string()
        } else {
            out
        }))
    }

    /// Continue execution (`dc`).
    #[tool(
        description = "Continue execution of the debuggee until it stops (breakpoint, signal, or \
        exit). Requires an active debug session (dc).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn debug_continue(&self) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        let out = self.manager.cmd("dc").await.mcp()?;
        Ok(self.text_result(if out.trim().is_empty() {
            "Continued.".to_string()
        } else {
            out
        }))
    }

    /// Step instructions (`ds`).
    #[tool(
        description = "Single-step the debuggee `count` instructions (default 1). Requires an \
        active debug session (ds).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn debug_step(
        &self,
        Parameters(p): Parameters<DebugStepParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        let count = clamp_count(p.count, 1, self.manager.config().max_count);
        let out = self.manager.cmd(&format!("ds {count}")).await.mcp()?;
        Ok(self.text_result(if out.trim().is_empty() {
            format!("Stepped {count} instruction(s).")
        } else {
            out
        }))
    }

    /// Read debug registers (`drj`).
    #[tool(
        description = "Read the debuggee's CPU register values as JSON. Requires an active \
        debug session (drj).",
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    async fn debug_registers(&self) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        Ok(self.json_result(self.manager.cmdj("drj").await.mcp()?))
    }

    /// Set a breakpoint (`db @ addr`).
    #[tool(
        description = "Set a breakpoint at an address or flag/symbol. Requires an active debug \
        session (db).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn debug_breakpoint(
        &self,
        Parameters(p): Parameters<AddressParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        let loc = validate_location(&p.address).mcp()?;
        self.manager.cmd(&format!("db @ {loc}")).await.mcp()?;
        Ok(self.json_result(json!({ "breakpoint_set": loc })))
    }

    /// Remove a breakpoint (`db- @ addr`).
    #[tool(
        description = "Remove the breakpoint at an address or flag/symbol. Requires an active \
        debug session (db-).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn debug_breakpoint_remove(
        &self,
        Parameters(p): Parameters<AddressParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        let loc = validate_location(&p.address).mcp()?;
        self.manager.cmd(&format!("db- @ {loc}")).await.mcp()?;
        Ok(self.json_result(json!({ "breakpoint_removed": loc })))
    }

    /// List breakpoints (`dblj`).
    #[tool(
        description = "List all breakpoints as JSON. Requires an active debug session (dblj).",
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    async fn debug_breakpoints(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        Ok(self.listing(self.manager.cmdj("dblj").await.mcp()?, &p))
    }

    /// Backtrace (`dbtj`).
    #[tool(
        description = "Show the call-stack backtrace of the debuggee as JSON. Requires an active \
        debug session (dbtj).",
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    async fn debug_backtrace(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        Ok(self.listing(self.manager.cmdj("dbtj").await.mcp()?, &p))
    }

    /// Memory maps (`dmj`).
    #[tool(
        description = "List the debuggee's memory maps (regions, permissions, names) as JSON. \
        Requires an active debug session (dmj).",
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    async fn debug_maps(
        &self,
        Parameters(p): Parameters<PageParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        Ok(self.listing(self.manager.cmdj("dmj").await.mcp()?, &p))
    }

    /// Debuggee status (`dij`).
    #[tool(
        description = "Report the debuggee's status as JSON (PID, stop reason, signal, current \
        PC, etc.). Requires an active debug session (dij).",
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    async fn debug_status(&self) -> Result<CallToolResult, ErrorData> {
        self.ensure_debug().await?;
        Ok(self.json_result(self.manager.cmdj("dij").await.mcp()?))
    }
}

// ---------------------------------------------------------------------------
// Prompts
// ---------------------------------------------------------------------------

#[prompt_router]
impl RizinServer {
    /// First-pass triage workflow.
    #[prompt(
        name = "triage_binary",
        description = "Guided first-pass triage of the currently open binary"
    )]
    async fn prompt_triage(&self) -> Vec<PromptMessage> {
        vec![PromptMessage::new_text(
            Role::User,
            "Perform a first-pass triage of the binary that is currently open in Rizin. \
             Use `binary_info` for format/arch/entry, `entrypoints`, `sections`, \
             `imports`/`exports`, and `list_strings` to characterize it. Then run \
             `list_functions` and inspect the entry function and `main` with \
             `disassemble_function` or `decompile`. Summarize: what the binary is, its \
             likely purpose, notable imports/strings, and anything that warrants deeper \
             analysis.",
        )]
    }

    /// Deep dive on one function.
    #[prompt(
        name = "analyze_function",
        description = "Analyze a specific function in depth"
    )]
    async fn prompt_analyze_function(
        &self,
        Parameters(p): Parameters<AddressParams>,
    ) -> GetPromptResult {
        let mut result = GetPromptResult::default();
        result.description = Some(format!(
            "In-depth analysis of the function at {}",
            p.address
        ));
        result.messages = vec![PromptMessage::new_text(
            Role::User,
            format!(
                "Analyze the function at {addr} in depth. Start with \
                 `function_summary {{\"at\": \"{addr}\"}}` for its signature, callers, \
                 callees and strings, then \
                 `disassemble_function` and `decompile`. Use `function_variables` for locals \
                 and arguments, `xrefs_to` to see callers and `xrefs_from`/`function_graph` to \
                 understand its behavior. Explain what the function does, its inputs and \
                 outputs, and flag any suspicious or unsafe patterns.",
                addr = p.address
            ),
        )];
        result
    }

    /// Vulnerability hunting workflow.
    #[prompt(
        name = "find_vulnerabilities",
        description = "Hunt for common vulnerability patterns in the open binary"
    )]
    async fn prompt_find_vulnerabilities(&self) -> Vec<PromptMessage> {
        vec![PromptMessage::new_text(
            Role::User,
            "Look for common vulnerability patterns in the open binary. Use `imports` to find \
             risky calls (e.g. strcpy, gets, sprintf, system, memcpy, malloc/free) and \
             `xrefs_to` each to locate call sites. Inspect those sites with \
             `disassemble_function` and `decompile`, and review `function_variables` for \
             stack buffers. Report any potential buffer overflows, format-string bugs, \
             command injection, integer overflows, or use-after-free, with the address and \
             reasoning for each.",
        )]
    }
}

// ---------------------------------------------------------------------------
// Server handler: capabilities, resources, prompts wiring
// ---------------------------------------------------------------------------

#[tool_handler(router = self.tool_router)]
#[prompt_handler]
impl ServerHandler for RizinServer {
    fn get_info(&self) -> InitializeResult {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_prompts()
            .build();
        let mut server_info = Implementation::new("rizin-mcp", env!("CARGO_PKG_VERSION"));
        server_info.title = Some("Rizin MCP".to_string());
        server_info.description = Some("Reverse engineering with the Rizin framework".to_string());
        server_info.website_url = Some("https://rizin.re".to_string());
        InitializeResult::new(capabilities)
            .with_protocol_version(ProtocolVersion::LATEST)
            .with_server_info(server_info)
            .with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let supports_cache_hints = context
            .protocol_version()
            .is_some_and(|version| version >= ProtocolVersion::V_2026_07_28);
        Ok(ListToolsResult {
            result_type: Some(ResultType::COMPLETE),
            tools: (*self.listed_tools).clone(),
            meta: None,
            next_cursor: None,
            ttl_ms: supports_cache_hints.then_some(0),
            cache_scope: supports_cache_hints.then_some(CacheScope::Public),
        })
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.listed_tools
            .iter()
            .find(|t| t.name.as_ref() == name)
            .cloned()
    }

    async fn call_tool(
        &self,
        mut request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let keep_in_args = EXPLICIT_SESSION_TOOLS.contains(&request.name.as_ref());
        let session_id = if let Some(args) = request.arguments.as_mut() {
            match args.get("session_id") {
                None | Some(Value::Null) => {
                    if !keep_in_args {
                        args.remove("session_id");
                    }
                    None
                }
                Some(Value::String(s)) => {
                    let parsed = (!s.trim().is_empty()).then(|| s.trim().to_string());
                    if !keep_in_args {
                        args.remove("session_id");
                    }
                    parsed
                }
                Some(_) => {
                    return Err(RizinError::InvalidArgument {
                        arg: "session_id".into(),
                        reason: "must be a string".into(),
                    }
                    .to_error_data());
                }
            }
        } else {
            None
        };

        let session_id = match session_id {
            Some(sid) => Some(sid),
            None if !keep_in_args => self.manager.active_session_id().await,
            None => None,
        };

        let mut per_call_timeout_secs: Option<u64> = None;
        let mut per_call_max_output: Option<usize> = None;
        if let Some(args) = request.arguments.as_mut() {
            if let Some(v) = args.remove("timeout_secs")
                && !v.is_null()
            {
                let secs = v.as_u64().filter(|&n| n >= 1).ok_or_else(|| {
                    RizinError::InvalidArgument {
                        arg: "timeout_secs".into(),
                        reason: "must be a positive integer".into(),
                    }
                    .to_error_data()
                })?;
                let cap = self.manager.config().command_timeout.as_secs().max(1);
                per_call_timeout_secs = Some(secs.min(cap));
            }
            if let Some(v) = args.remove("max_output_bytes")
                && !v.is_null()
            {
                let bytes = v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|&n| n >= 256)
                    .ok_or_else(|| {
                        RizinError::InvalidArgument {
                            arg: "max_output_bytes".into(),
                            reason: "must be an integer >= 256".into(),
                        }
                        .to_error_data()
                    })?;
                per_call_max_output = Some(bytes);
            }
        }

        let parent_ct = context.ct.clone();
        let call_ct = parent_ct.child_token();
        let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let timer_handle = per_call_timeout_secs.map(|secs| {
            let ct = call_ct.clone();
            let flag = timed_out.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
                ct.cancel();
            })
        });
        let tool_name = request.name.to_string();
        let res = self
            .manager
            .scope_request_with_limits(session_id, Some(call_ct), per_call_max_output, async move {
                let tcc = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
                self.tool_router.call(tcc).await
            })
            .await;
        if let Some(h) = timer_handle {
            h.abort();
        }
        if timed_out.load(std::sync::atomic::Ordering::Relaxed)
            && !parent_ct.is_cancelled()
            && let Err(ref e) = res
            && e.code == crate::error::REQUEST_CANCELLED
        {
            return Err(RizinError::CommandTimeout {
                cmd: tool_name,
                secs: per_call_timeout_secs.unwrap_or(1),
            }
            .to_error_data());
        }
        res
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        let mut resources: Vec<Resource> = RESOURCES
            .iter()
            .map(|(uri, name, _)| Resource::new(*uri, *name))
            .collect();
        for (uri, name, _) in DOCS_RESOURCES {
            resources.push(Resource::new(*uri, *name));
        }
        resources.push(Resource::new(
            "rizin://docs/rizin-analysis",
            "Local Rizin 0.10 rizin-analysis SKILL.md reference",
        ));
        Ok(ListResourcesResult::with_all_items(resources))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, ErrorData> {
        let template = ResourceTemplate::new(
            "rizin://disasm/{address}",
            "disassemble the function at {address}",
        );
        Ok(ListResourceTemplatesResult::with_all_items(vec![template]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        let uri = request.uri.as_str();
        let (base_uri, session_id) = split_resource_uri(uri)?;
        if let Some((_, _, doc)) = DOCS_RESOURCES.iter().find(|(u, _, _)| *u == base_uri) {
            let (body, _) =
                truncate_text((*doc).to_string(), self.manager.config().max_output_bytes);
            return Ok(ReadResourceResult::new(vec![ResourceContents::text(body, uri)]).into());
        }
        if base_uri == "rizin://docs/rizin-analysis" {
            let cfg = self.manager.config();
            let doc =
                crate::docs::load_local_rizin_skill(cfg.rizin_skill.as_deref(), &cfg.rizin_binary);
            let (body, _) = truncate_text(doc, cfg.max_output_bytes);
            return Ok(ReadResourceResult::new(vec![ResourceContents::text(body, uri)]).into());
        }
        let cancel = Some(context.ct.clone());
        let value = self
            .manager
            .scope_request(session_id, cancel, async {
                if let Some((_, _, cmd)) = RESOURCES.iter().find(|(u, _, _)| *u == base_uri) {
                    self.manager.cmdj(cmd).await.mcp()
                } else if let Some(loc) = base_uri.strip_prefix("rizin://disasm/") {
                    let loc = validate_location(loc).mcp()?;
                    self.manager.cmdj(&format!("pdfj @ {loc}")).await.mcp()
                } else {
                    Err(ErrorData::resource_not_found(
                        "unknown resource uri",
                        Some(json!({ "uri": uri })),
                    ))
                }
            })
            .await?;
        let body = self.format_resource(base_uri, value)?;
        Ok(ReadResourceResult::new(vec![ResourceContents::text(body, uri)]).into())
    }
}

/// Split an optional `?session_id=<id>` query parameter from a resource URI.
///
/// Rejects fragments, unknown query parameters, duplicate `session_id`, and
/// empty `session_id=` values so typos do not silently target the wrong
/// session.
fn split_resource_uri(uri: &str) -> Result<(&str, Option<String>), ErrorData> {
    if uri.contains('#') {
        return Err(RizinError::InvalidArgument {
            arg: uri.to_string(),
            reason: "resource URI must not contain a '#' fragment".into(),
        }
        .to_error_data());
    }
    let Some((base, query)) = uri.split_once('?') else {
        return Ok((uri, None));
    };
    if query.is_empty() {
        return Err(RizinError::InvalidArgument {
            arg: uri.to_string(),
            reason: "empty query string; expected ?session_id=<id>".into(),
        }
        .to_error_data());
    }
    let mut sid: Option<String> = None;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(RizinError::InvalidArgument {
                arg: pair.to_string(),
                reason: "invalid query parameter; only session_id=<id> is supported".into(),
            }
            .to_error_data());
        };
        if k != "session_id" {
            return Err(RizinError::InvalidArgument {
                arg: k.to_string(),
                reason: "unsupported resource query parameter; only 'session_id' is supported"
                    .into(),
            }
            .to_error_data());
        }
        let v = v.trim();
        if v.is_empty() {
            return Err(RizinError::InvalidArgument {
                arg: "session_id".into(),
                reason: "session_id query parameter must not be empty".into(),
            }
            .to_error_data());
        }
        if sid.replace(v.to_string()).is_some() {
            return Err(RizinError::InvalidArgument {
                arg: "session_id".into(),
                reason: "duplicate session_id query parameter".into(),
            }
            .to_error_data());
        }
    }
    Ok((base, sid))
}

// ---------------------------------------------------------------------------
// Result helpers
// ---------------------------------------------------------------------------

/// Inspect a parsed `pdgj` JSON payload for `rz-ghidra` structured error
/// responses (`guardrail: true`, `interrupted: true`, or non-empty `errors: [...]`),
/// returning a structured [`ErrorData`] so `decompile_one` propagates it directly
/// instead of cascading through `pdgo` and `pdg`.
fn classify_pdgj_error(cmd: &str, val: &Value) -> Option<ErrorData> {
    let errors: Vec<String> = val
        .get("errors")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let guardrail_flag = val
        .get("guardrail")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let interrupted_flag = val
        .get("interrupted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let guardrail = guardrail_flag || errors.iter().any(|e| e.contains("ghidra.max_bbs"));
    let interrupted = interrupted_flag
        || errors
            .iter()
            .any(|e| e.contains("Decompilation interrupted"));

    if !guardrail && !interrupted && errors.is_empty() {
        return None;
    }

    let detail = if errors.is_empty() {
        if guardrail {
            "rz-ghidra guardrail triggered".to_string()
        } else {
            "rz-ghidra decompilation interrupted".to_string()
        }
    } else {
        errors.join("\n")
    };
    let data = Some(json!({
        "command": cmd,
        "decompiler": "ghidra",
        "guardrail": guardrail,
        "interrupted": interrupted,
        "errors": errors,
    }));

    if guardrail {
        Some(ErrorData::invalid_params(detail, data))
    } else if interrupted {
        Some(ErrorData::new(
            crate::error::REQUEST_CANCELLED,
            detail,
            data,
        ))
    } else {
        Some(ErrorData::new(crate::error::COMMAND_FAILED, detail, data))
    }
}

/// Inspect stderr/diagnostic messages from an empty-output decompiler command
/// (`pdgj`, `pdgo`, `pdg`, `pdd`) so `rz-ghidra` guardrail/interrupt/error
/// diagnostics are surfaced directly rather than silently cascading.
fn classify_decompiler_messages(
    cmd: &str,
    engine: &str,
    status: CmdStatus,
    messages: &[String],
) -> Option<ErrorData> {
    let guardrail = messages.iter().any(|m| m.contains("ghidra.max_bbs"));
    let interrupted = messages
        .iter()
        .any(|m| m.contains("Decompilation interrupted"));
    let has_error = messages
        .iter()
        .any(|m| m.starts_with("ERROR") || m.contains("Ghidra Decompiler Error"));

    if !guardrail && !interrupted && !has_error {
        return None;
    }
    let detail = messages.join("\n");
    let data = Some(json!({
        "command": cmd,
        "decompiler": engine,
        "status": status,
        "guardrail": guardrail,
        "interrupted": interrupted,
        "detail": detail,
    }));
    if guardrail {
        Some(ErrorData::invalid_params(detail, data))
    } else if interrupted {
        Some(ErrorData::new(
            crate::error::REQUEST_CANCELLED,
            detail,
            data,
        ))
    } else {
        Some(
            RizinError::CommandFailed {
                cmd: cmd.to_string(),
                status,
                detail,
            }
            .to_error_data(),
        )
    }
}

/// Render a successful `pdgj` JSON payload into `[L:n][0xaddr]| ...` text and
/// deduplicated `rz-ghidra` warnings, preferring `pdgj` v1's precomputed
/// `lines` array when present and falling back to v0 `code` + `annotations`.
fn render_pdgj_prefixed(val: &Value) -> Option<(String, Vec<String>)> {
    if let Some(lines) = val.get("lines").and_then(Value::as_array)
        && !lines.is_empty()
        && lines
            .iter()
            .all(|l| l.is_object() && l.get("text").and_then(Value::as_str).is_some())
    {
        let warnings = if let Some(code) = val.get("code").and_then(Value::as_str) {
            strip_rz_ghidra_warnings(code).1
        } else {
            let joined = lines
                .iter()
                .filter_map(|l| l.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n");
            strip_rz_ghidra_warnings(&joined).1
        };
        let (full_rendered, _, _, _) = format_decompile_v1_lines(lines, None, None, true);
        if !full_rendered.trim().is_empty() {
            return Some((full_rendered, warnings));
        }
    }

    let code = val.get("code").and_then(Value::as_str)?;
    if code.trim().is_empty() {
        return None;
    }
    let anns = val
        .get("annotations")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let (_, warnings) = strip_rz_ghidra_warnings(code);
    let (full_rendered, _, _, _) = format_decompile_annotated(code, anns, None, None, true);
    Some((full_rendered, warnings))
}

/// Find the string entry in `table` (`(vaddr, size, entry)`) whose half-open
/// range `[start, start + size)` contains `addr`, without overflowing `u64`.
fn find_string_in_table<'a>(
    table: &'a [(u64, u64, &'a Value)],
    addr: u64,
) -> Option<(u64, &'a Value)> {
    table
        .iter()
        .find(|(start, size, _)| (*start..start.saturating_add(*size)).contains(&addr))
        .map(|(start, _, entry)| (*start, *entry))
}

/// Make `value` a valid `structuredContent`, which MCP requires to be a JSON
/// object: arrays become `{"items": [...]}`, other non-objects
/// `{"result": ...}`.
fn as_structured(value: Value) -> Value {
    match value {
        Value::Object(_) => value,
        Value::Array(_) => json!({ "items": value }),
        other => json!({ "result": other }),
    }
}

/// Build a tool result carrying a JSON object both as compact text (for
/// clients that show text; MCP recommends the serialized structured content)
/// and as structured content (for clients that parse it).
fn structured_result(value: Value) -> CallToolResult {
    let text = serde_json::to_string(&value).unwrap_or_default();
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = Some(value);
    result
}

/// Build a server with default configuration (handy for tests/embedding).
impl Default for RizinServer {
    fn default() -> Self {
        Self::new(ServerConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_info_advertises_capabilities() {
        let server = RizinServer::default();
        let info = server.get_info();
        assert_eq!(info.server_info.name, "rizin-mcp");
        assert!(info.capabilities.tools.is_some());
        assert!(info.capabilities.resources.is_some());
        assert!(info.capabilities.prompts.is_some());
        assert!(info.instructions.is_some());
        assert_eq!(info.protocol_version, ProtocolVersion::LATEST);
    }

    #[test]
    fn tool_router_exposes_expected_tools() {
        let router = RizinServer::tool_router();
        let names: Vec<String> = router
            .list_all()
            .iter()
            .map(|t| t.name.to_string())
            .collect();
        for expected in [
            "open_file",
            "close_file",
            "list_sessions",
            "session_info",
            "reference",
            "analyze",
            "seek",
            "command",
            "command_json",
            "binary_info",
            "list_functions",
            "disassemble",
            "disassemble_function",
            "decompile",
            "decompilers",
            "flirt_list",
            "flirt_apply",
            "flirt_apply_sigdb",
            "flirt_dump",
            "flirt_create",
            "silhouette",
            "silhouette_test",
            "hexdump",
            "read_bytes",
            "xrefs_to",
            "xrefs_from",
            "list_strings",
            "imports",
            "exports",
            "symbols",
            "search_string",
            "search_bytes",
            "search_value",
            "search_rop",
            "search_magic",
            "search_crypto",
            "hash",
            "hash_algorithms",
            "headers",
            "header_fields",
            "signature_info",
            "version_info",
            "resources",
            "function_signature",
            "function_signature_bytes",
            "il_function",
            "emulate_il",
            "compare_bytes",
            "compare_file",
            "debug_start",
            "debug_stop",
            "debug_continue",
            "debug_step",
            "debug_registers",
            "debug_breakpoint",
            "debug_breakpoint_remove",
            "debug_breakpoints",
            "debug_backtrace",
            "debug_maps",
            "debug_status",
            "write_hex",
            "write_string",
            "write_assembly",
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "missing tool: {expected}"
            );
        }
        assert!(
            names.len() >= 70,
            "expected many tools, got {}",
            names.len()
        );
        assert!(router.has_route("open_file"));
    }

    #[test]
    fn prompt_router_exposes_prompts() {
        let router = RizinServer::prompt_router();
        let names: Vec<String> = router
            .list_all()
            .iter()
            .map(|p| p.name.to_string())
            .collect();
        for expected in ["triage_binary", "analyze_function", "find_vulnerabilities"] {
            assert!(
                names.iter().any(|n| n == expected),
                "missing prompt: {expected}"
            );
        }
    }

    #[test]
    fn json_result_sets_text_and_structured() {
        let r = RizinServer::default().json_result(json!({"a": 1, "b": [2, 3]}));
        assert_eq!(r.structured_content, Some(json!({"a": 1, "b": [2, 3]})));
        assert_eq!(r.content.len(), 1);
        assert!(r.is_error.is_none() || r.is_error == Some(false));
    }

    #[test]
    fn oversized_results_are_bounded() {
        let server = RizinServer::new(ServerConfig {
            max_output_bytes: 64,
            ..Default::default()
        });
        let big = json!({ "blob": "x".repeat(100) });
        assert_eq!(server.json_result(big).is_error, Some(true));
        let list = server.json_result(json!(["a".repeat(30), "b".repeat(30), "c"]));
        let sc = list.structured_content.unwrap();
        assert_eq!(sc["returned"], 1);
        assert_eq!(sc["truncated"], true);
        let text = server.text_result("line\n".repeat(50));
        let text = text.content[0].as_text().unwrap().text.clone();
        assert!(text.contains("[output truncated"), "{text}");
    }

    #[test]
    fn structured_content_is_always_an_object() {
        // The TypeScript and Python MCP SDKs reject a call result whose
        // structuredContent is not an object.
        let listing = RizinServer::default()
            .json_result(json!([1, 2]))
            .structured_content
            .unwrap();
        assert_eq!(listing["items"], json!([1, 2]));
        assert_eq!(listing["total"], 2);
        assert_eq!(
            RizinServer::default()
                .json_result(Value::Null)
                .structured_content,
            Some(json!({"result": null}))
        );
        assert_eq!(
            RizinServer::default()
                .json_result(json!("x"))
                .structured_content,
            Some(json!({"result": "x"}))
        );
        let r = RizinServer::default().json_result(json!([]));
        let text = r.content[0].as_text().expect("text").text.clone();
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            r.structured_content.unwrap()
        );
    }

    fn listed(config: ServerConfig) -> Vec<String> {
        RizinServer::new(config)
            .tool_router
            .list_all()
            .iter()
            .map(|t| t.name.to_string())
            .collect()
    }

    #[test]
    fn disabled_capabilities_hide_their_tools() {
        let all = listed(ServerConfig {
            allow_raw: true,
            allow_write: true,
            allow_debug: true,
            allow_python: true,
            ..Default::default()
        });
        let locked = listed(ServerConfig {
            allow_raw: false,
            allow_write: false,
            allow_debug: false,
            allow_python: false,
            ..Default::default()
        });
        for name in RAW_TOOLS
            .iter()
            .chain(WRITE_TOOLS)
            .chain(ANNOTATION_TOOLS)
            .chain(DEBUG_TOOLS)
            .chain(PYTHON_TOOLS)
        {
            assert!(all.iter().any(|n| n == name), "{name} missing");
            assert!(!locked.iter().any(|n| n == name), "{name} offered");
        }
        assert_eq!(
            all.len() - locked.len(),
            RAW_TOOLS.len()
                + WRITE_TOOLS.len()
                + ANNOTATION_TOOLS.len()
                + DEBUG_TOOLS.len()
                + PYTHON_TOOLS.len()
        );
        // The defaults offer raw commands, but not writing, debugging, or Python.
        let default = listed(ServerConfig::default());
        assert!(default.iter().any(|n| n == "command"));
        assert!(
            !default
                .iter()
                .any(|n| n == "write_hex" || n == "debug_start" || n == "execute_python")
        );
    }

    #[test]
    fn every_tool_carries_safety_hints() {
        for t in RizinServer::tool_router().list_all() {
            let name = t.name.as_ref();
            let a = t
                .annotations
                .as_ref()
                .unwrap_or_else(|| panic!("{name} has no annotations"));
            let read_only = a
                .read_only_hint
                .unwrap_or_else(|| panic!("{name}: readOnlyHint"));
            assert!(a.open_world_hint.is_some(), "{name}: openWorldHint");
            if !read_only {
                assert!(a.destructive_hint.is_some(), "{name}: destructiveHint");
                assert!(a.idempotent_hint.is_some(), "{name}: idempotentHint");
            }
            // Whatever is gated changes something, except debugger queries.
            let gated = RAW_TOOLS.contains(&name)
                || WRITE_TOOLS.contains(&name)
                || ANNOTATION_TOOLS.contains(&name)
                || PYTHON_TOOLS.contains(&name);
            assert!(!(gated && read_only), "{name} is gated but read-only");
            if RAW_TOOLS.contains(&name)
                || DEBUG_TOOLS.contains(&name)
                || PYTHON_TOOLS.contains(&name)
            {
                assert_eq!(a.open_world_hint, Some(true), "{name}: open world");
            }
            if WRITE_TOOLS.contains(&name)
                || RAW_TOOLS.contains(&name)
                || PYTHON_TOOLS.contains(&name)
            {
                assert_eq!(a.destructive_hint, Some(true), "{name}: destructive");
            }
        }
    }

    #[test]
    fn gated_tool_lists_cover_every_gated_tool() {
        // A new write_*/debug_* tool must be added to its list.
        for t in RizinServer::tool_router().list_all() {
            let name = t.name.as_ref();
            if name.starts_with("debug_") {
                assert!(DEBUG_TOOLS.contains(&name), "{name} not in DEBUG_TOOLS");
            }
            if name.starts_with("write_") {
                assert!(WRITE_TOOLS.contains(&name), "{name} not in WRITE_TOOLS");
            }
        }
    }

    #[tokio::test]
    async fn raw_disabled_blocks_command_tool() {
        let server = RizinServer::new(ServerConfig {
            allow_raw: false,
            ..Default::default()
        });
        let res = server.ensure_raw();
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn write_guard_requires_allow_write() {
        let server = RizinServer::new(ServerConfig {
            allow_write: false,
            ..Default::default()
        });
        assert!(server.ensure_write().await.is_err());
    }

    #[tokio::test]
    async fn debug_guard_requires_allow_debug() {
        let server = RizinServer::new(ServerConfig {
            allow_debug: false,
            ..Default::default()
        });
        assert!(server.ensure_debug().await.is_err());
    }

    #[test]
    fn find_string_in_table_handles_u64_max_without_overflow() {
        let s1 = json!({"string": "edge"});
        let s2 = json!({"string": "near_max"});
        let table = vec![(u64::MAX, 16, &s1), (u64::MAX - 4, 16, &s2)];
        // Half-open [u64::MAX, u64::MAX) is empty; must not panic.
        assert!(find_string_in_table(&table, u64::MAX).is_none());
        // [u64::MAX - 4, u64::MAX) contains u64::MAX - 2 without overflow.
        let hit = find_string_in_table(&table, u64::MAX - 2).expect("near_max hit");
        assert_eq!(hit.0, u64::MAX - 4);
        assert_eq!(hit.1["string"], "near_max");
    }

    #[test]
    fn format_resource_enforces_max_output_bytes() {
        let server = RizinServer::new(ServerConfig {
            max_output_bytes: 256,
            ..Default::default()
        });

        // Large array resource is paginated to stay within the budget.
        let many: Vec<Value> = (0..50)
            .map(|i| json!({"string": format!("benign_string_{i:04}")}))
            .collect();
        let body = server
            .format_resource("rizin://strings", Value::Array(many))
            .expect("array resource should paginate");
        assert!(body.len() <= 256 + 160, "body len {}", body.len());
        let parsed: Value = serde_json::from_str(&body).expect("valid json");
        assert_eq!(parsed["truncated"], true);
        assert_eq!(parsed["total"], 50);

        // rizin://disasm/ paginates its `ops` array.
        let ops: Vec<Value> = (0..40)
            .map(|i| json!({"offset": i, "opcode": "nop"}))
            .collect();
        let disasm = server
            .format_resource("rizin://disasm/0x0", json!({"name": "f", "ops": ops}))
            .expect("disasm resource should paginate ops");
        let parsed: Value = serde_json::from_str(&disasm).expect("valid json");
        assert_eq!(parsed["ops_page"]["truncated"], true);

        // Oversized non-array object is refused.
        let err = server
            .format_resource("rizin://info", json!({"blob": "a".repeat(512)}))
            .expect_err("oversized object should fail");
        assert!(err.message.contains("output limit"), "{}", err.message);

        // Small object fits cleanly.
        let small = server
            .format_resource("rizin://info", json!({"arch": "x86"}))
            .expect("small object");
        assert_eq!(
            serde_json::from_str::<Value>(&small).unwrap(),
            json!({"arch": "x86"})
        );
    }

    #[test]
    fn listed_tools_advertise_optional_session_id() {
        let server = RizinServer::default();
        let read_bytes = server.get_tool("read_bytes").expect("read_bytes tool");
        assert!(
            read_bytes.input_schema["properties"]
                .get("session_id")
                .is_some(),
            "session-scoped tools should advertise session_id"
        );
        let list_sessions = server
            .get_tool("list_sessions")
            .expect("list_sessions tool");
        assert!(
            list_sessions
                .input_schema
                .get("properties")
                .and_then(|p| p.get("session_id"))
                .is_none(),
            "list_sessions should not inject session_id"
        );
    }

    #[test]
    fn split_resource_uri_parses_session_id() {
        assert_eq!(
            split_resource_uri("rizin://info").unwrap(),
            ("rizin://info", None)
        );
        assert_eq!(
            split_resource_uri("rizin://strings?session_id=s2").unwrap(),
            ("rizin://strings", Some("s2".into()))
        );
        assert_eq!(
            split_resource_uri("rizin://disasm/main?session_id=s7").unwrap(),
            ("rizin://disasm/main", Some("s7".into()))
        );
        for bad in [
            "rizin://info?",
            "rizin://info?session=s2",
            "rizin://info?session_id=",
            "rizin://info?session_id=s1&session_id=s2",
            "rizin://info?session_id=s1#frag",
            "rizin://info#frag",
        ] {
            assert!(split_resource_uri(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn tool_profile_core_and_disabled_tools_shrink_catalog() {
        let full = RizinServer::new(ServerConfig {
            allow_raw: true,
            allow_write: true,
            allow_python: true,
            ..Default::default()
        });
        let core = RizinServer::new(ServerConfig {
            allow_raw: true,
            allow_write: true,
            allow_python: true,
            tool_profile: ToolProfile::Core,
            ..Default::default()
        });
        let full_bytes = serde_json::to_string(&*full.listed_tools).unwrap().len();
        let core_bytes = serde_json::to_string(&*core.listed_tools).unwrap().len();
        assert!(core.listed_tools.len() <= CORE_TOOLS.len());
        assert!(
            core_bytes * 2 < full_bytes,
            "expected core schema ({core_bytes} B) to be <50% of full ({full_bytes} B)"
        );
        assert!(core.get_tool("open_file").is_some());
        assert!(core.get_tool("execute_python").is_some());
        assert!(core.get_tool("search_rop").is_none());

        // Capability gates still apply under core profile.
        let core_ro = RizinServer::new(ServerConfig {
            allow_raw: false,
            allow_write: false,
            allow_python: false,
            tool_profile: ToolProfile::Core,
            disabled_tools: vec!["hexdump".into()],
            ..Default::default()
        });
        assert!(core_ro.get_tool("annotate_batch").is_none());
        assert!(core_ro.get_tool("execute_python").is_none());
        assert!(core_ro.get_tool("command").is_none());
        assert!(core_ro.get_tool("hexdump").is_none());
        assert!(core_ro.get_tool("open_file").is_some());
    }

    #[test]
    fn classify_pdgj_error_handles_guardrail_interrupt_and_errors() {
        // v1 guardrail response
        let g = classify_pdgj_error(
            "pdgj @ 0x1000",
            &json!({
                "schema_version": 1,
                "guardrail": true,
                "interrupted": false,
                "errors": ["Ghidra Decompiler Error: Function exceeds ghidra.max_bbs limit (900 > 400)"]
            }),
        )
        .expect("guardrail must return error");
        assert_eq!(g.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(g.data.as_ref().unwrap()["guardrail"], true);

        // v0 guardrail response (no schema_version/guardrail bool, only errors[])
        let g0 = classify_pdgj_error(
            "pdgj @ 0x1000",
            &json!({
                "errors": ["Ghidra Decompiler Error: Function exceeds ghidra.max_bbs limit (900 > 400)"]
            }),
        )
        .expect("v0 guardrail must return error");
        assert_eq!(g0.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(g0.data.as_ref().unwrap()["guardrail"], true);

        // v1 interrupted response
        let intr = classify_pdgj_error(
            "pdgj @ 0x1000",
            &json!({
                "schema_version": 1,
                "guardrail": false,
                "interrupted": true,
                "errors": ["Ghidra Decompiler Error: Decompilation interrupted"]
            }),
        )
        .expect("interrupted must return error");
        assert_eq!(intr.code, crate::error::REQUEST_CANCELLED);
        assert_eq!(intr.data.as_ref().unwrap()["interrupted"], true);

        // Generic errors array
        let generic = classify_pdgj_error(
            "pdgj @ 0x1000",
            &json!({
                "errors": ["Ghidra Decompiler Error: No function at this offset"]
            }),
        )
        .expect("errors[] must return error");
        assert_eq!(generic.code, crate::error::COMMAND_FAILED);

        // Successful v1 & v0 payloads return None
        assert!(
            classify_pdgj_error(
                "pdgj @ 0x1000",
                &json!({
                    "schema_version": 1,
                    "code": "int main(void) { return 0; }\n",
                    "lines": [{ "line": 1, "offset": 0x1000u64, "text": "int main(void) { return 0; }" }],
                    "annotations": []
                })
            )
            .is_none()
        );
    }

    #[test]
    fn render_pdgj_prefixed_uses_v1_lines_and_falls_back_to_v0() {
        let v1 = json!({
            "schema_version": 1,
            "code": "// WARNING: [rz-ghidra] demo warn\nint f(void) {\n    return 1;\n}\n",
            "lines": [
                { "line": 1, "offset": Value::Null, "text": "// WARNING: [rz-ghidra] demo warn" },
                { "line": 2, "offset": 0x401000u64, "text": "int f(void) {" },
                { "line": 3, "offset": 0x401004u64, "text": "    return 1;" },
                { "line": 4, "offset": Value::Null, "text": "}" }
            ],
            "annotations": []
        });
        let (rendered, warns) = render_pdgj_prefixed(&v1).expect("v1 render");
        assert_eq!(warns, vec!["demo warn".to_string()]);
        assert!(
            rendered.contains("[L:2][0x401000]| int f(void) {\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("[L:3][0x401004]|     return 1;\n"),
            "{rendered}"
        );
        assert!(rendered.contains("[L:4]| }\n"), "{rendered}");

        let v0 = json!({
            "code": "int g(void) {\n    return 2;\n}\n",
            "annotations": [{ "type": "offset", "start": 18u64, "end": 27u64, "offset": 0x402000u64 }]
        });
        let (rendered0, warns0) = render_pdgj_prefixed(&v0).expect("v0 render");
        assert!(warns0.is_empty());
        assert!(
            rendered0.contains("[L:2][0x402000]|     return 2;\n"),
            "{rendered0}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn decompile_one_does_not_cascade_on_pdgj_guardrail_or_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "rizin-mcp-mock-decompile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("cmds.log");
        let script = dir.join("fake_rizin.sh");
        // Pipe mock that records every command to `cmds.log`, answers `afij` with a
        // small function, and answers `pdgj` with a guardrail JSON response.
        // If `decompile_one` erroneously cascaded to `pdgo` or `pdg`, `cmds.log`
        // would contain them.
        let body = format!(
            r#"#!/bin/sh
printf '\0'
while IFS= read -r cmd; do
  if [ "$cmd" = "_sj" ]; then
    printf '{{"status":"OK"}}\0'
    continue
  fi
  printf '%s\n' "$cmd" >> "{log}"
  case "$cmd" in
    ij)
      printf '{{"core":{{"file":"mock"}},"bin":{{"bits":64}}}}\0'
      ;;
    afij*)
      printf '[{{"offset":4096,"name":"big_fn","size":100,"realsz":100,"nbbs":10,"edges":12}}]\0'
      ;;
    pdgj*)
      printf '{{"schema_version":1,"guardrail":true,"interrupted":false,"errors":["Ghidra Decompiler Error: Function exceeds ghidra.max_bbs limit (900 > 400)"]}}\0'
      ;;
    *)
      printf '\0'
      ;;
  esac
done
"#,
            log = log_file.display()
        );
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let server = RizinServer::new(ServerConfig {
            transport: crate::config::Transport::Pipe,
            rizin_binary: script.to_string_lossy().into_owned(),
            startup_timeout: std::time::Duration::from_secs(5),
            command_timeout: std::time::Duration::from_secs(5),
            ..Default::default()
        });
        server
            .manager()
            .open("malloc://64", AnalysisLevel::None, false)
            .await
            .expect("open mock session");

        let err = server
            .decompile_one(DecompileRequest {
                suffix: " @ 0x1000",
                which: "auto",
                start_line: None,
                end_line: None,
                include_prefix: true,
                include_callees: false,
                force_decompile: false,
            })
            .await
            .expect_err("guardrail must fail");
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(err.data.as_ref().unwrap()["guardrail"], true);

        let recorded = std::fs::read_to_string(&log_file).unwrap();
        let afij_count = recorded.lines().filter(|l| l.starts_with("afij")).count();
        assert_eq!(
            afij_count, 1,
            "afij must be deduplicated to 1 call, log:\n{recorded}"
        );
        assert!(
            recorded.lines().any(|l| l.starts_with("pdgj")),
            "expected pdgj in log:\n{recorded}"
        );
        assert!(
            !recorded
                .lines()
                .any(|l| l.starts_with("pdgo") || l.starts_with("pdg ") || l == "pdg"),
            "must NOT cascade to pdgo/pdg after guardrail error, log:\n{recorded}"
        );

        let _ = server.manager().close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn decompile_one_does_not_cascade_on_pdgj_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "rizin-mcp-mock-timeout-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("cmds.log");
        let script = dir.join("fake_rizin_timeout.sh");
        let body = format!(
            r#"#!/bin/sh
printf '\0'
while IFS= read -r cmd; do
  if [ "$cmd" = "_sj" ]; then
    printf '{{"status":"OK"}}\0'
    continue
  fi
  printf '%s\n' "$cmd" >> "{log}"
  case "$cmd" in
    ij)
      printf '{{"core":{{"file":"mock"}},"bin":{{"bits":64}}}}\0'
      ;;
    afij*)
      printf '[{{"offset":4096,"name":"slow_fn","size":100,"realsz":100,"nbbs":10,"edges":12}}]\0'
      ;;
    pdgj*)
      sleep 10
      printf '\0'
      ;;
    *)
      printf '\0'
      ;;
  esac
done
"#,
            log = log_file.display()
        );
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let server = RizinServer::new(ServerConfig {
            transport: crate::config::Transport::Pipe,
            rizin_binary: script.to_string_lossy().into_owned(),
            startup_timeout: std::time::Duration::from_secs(5),
            command_timeout: std::time::Duration::from_secs(1),
            ..Default::default()
        });
        server
            .manager()
            .open("malloc://64", AnalysisLevel::None, false)
            .await
            .expect("open mock session");

        let err = server
            .decompile_one(DecompileRequest {
                suffix: " @ 0x1000",
                which: "auto",
                start_line: None,
                end_line: None,
                include_prefix: true,
                include_callees: false,
                force_decompile: false,
            })
            .await
            .expect_err("timeout must fail");
        assert!(
            err.message.contains("timed out"),
            "expected timeout error, got: {}",
            err.message
        );

        let recorded = std::fs::read_to_string(&log_file).unwrap();
        assert!(
            !recorded
                .lines()
                .any(|l| l.starts_with("pdgo") || l.starts_with("pdg ") || l == "pdg"),
            "must NOT cascade to pdgo/pdg after timeout, log:\n{recorded}"
        );

        let _ = server.manager().close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, feature = "sqlite"))]
    #[tokio::test]
    async fn rpc_wire_optimizations_projection_streaming_batch_and_mapped_io() {
        use std::os::unix::fs::PermissionsExt;

        if std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "rizin-mcp-mock-rpc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("rpc.jsonl");
        let script = dir.join("fake_rizin_rpc.py");
        let body = format!(
            r#"#!/usr/bin/env python3
import base64, json, sys

LOG = {log:?}

def send(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(f"Content-Length: {{len(raw)}}\r\n\r\n".encode("ascii") + raw)
    sys.stdout.buffer.flush()

def recv():
    headers = b""
    while b"\r\n\r\n" not in headers:
        ch = sys.stdin.buffer.read(1)
        if not ch:
            return None
        headers += ch
    length = 0
    for line in headers.decode("ascii").splitlines():
        if line.lower().startswith("content-length:"):
            length = int(line.split(":", 1)[1].strip())
    return json.loads(sys.stdin.buffer.read(length).decode("utf-8"))

while True:
    req = recv()
    if req is None:
        break
    with open(LOG, "a") as lf:
        lf.write(json.dumps(req) + "\n")
    rid = req.get("id")
    m = req.get("method")
    p = req.get("params") or {{}}
    if m == "ping":
        send({{"jsonrpc":"2.0","id":rid,"result":{{"pong":True,"version":"0.10.0-mock","capabilities":["batch","io.read","io.write","timeout","diagnostics","suggestions","cmdj.paginate","stream"]}}}})
    elif m == "quit":
        break
    elif m == "batch":
        cmds = p.get("cmds", [])
        results = []
        for c in cmds:
            if c.startswith("fd @ 0x"):
                addr = c.split("@ ", 1)[1]
                results.append({{"status":0,"status_str":"OK","output":f"sym.fn_{{addr}}\n"}})
            else:
                results.append({{"status":0,"status_str":"OK","output":""}})
        send({{"jsonrpc":"2.0","id":rid,"result":{{"results":results,"executed":len(results),"stopped_on_error":False}}}})
    elif m == "io.read":
        addr = p["addr"]
        sz = p["size"]
        mapped = addr < 0x10000
        data = (b"\x41" * sz) if mapped else (b"\xff" * sz)
        send({{"jsonrpc":"2.0","id":rid,"result":{{"addr":addr,"size":sz,"mapped":mapped,"data_b64":base64.b64encode(data).decode("ascii")}}}})
    elif m == "cmdj":
        cmd = p.get("cmd", "")
        if cmd == "ij":
            send({{"jsonrpc":"2.0","id":rid,"result":{{"status":0,"status_str":"OK","json_valid":True,"data":{{"core":{{"file":"mock"}},"bin":{{"bits":64}}}}}}}})
        elif cmd == "aflj":
            full = [
                {{"offset":0x1000,"name":"user_main","size":64,"realsz":64,"nbbs":2,"edges":1,"cc":1,"ninstrs":10,"nargs":0,"nlocals":0,"signature":"void user_main(void)","calltype":"amd64","is-lib":False,"callrefs":[{{"to":0x2000}}]}},
                {{"offset":0x2000,"name":"flirt_memcpy","size":32,"realsz":32,"nbbs":1,"edges":0,"cc":1,"ninstrs":5,"nargs":3,"nlocals":0,"signature":"void *flirt_memcpy()","calltype":"amd64","is-lib":True,"callrefs":[]}},
                {{"offset":0x3000,"name":"user_helper","size":48,"realsz":48,"nbbs":2,"edges":2,"cc":2,"ninstrs":8,"nargs":1,"nlocals":1,"signature":"int user_helper(int)","calltype":"amd64","is_lib":False,"callrefs":[]}},
            ]
            off = p.get("offset", 0)
            lim = p.get("limit", 0)
            fields = p.get("fields")
            sliced = full[off : off + lim] if lim else full[off:]
            if fields:
                sliced = [{{k: v for k, v in item.items() if k in fields}} for item in sliced]
            if p.get("stream"):
                if sliced:
                    send({{"jsonrpc":"2.0","method":"rizin.chunk","params":{{"request_id":rid,"seq":0,"offset":off,"count":len(sliced),"data":sliced}}}})
                send({{"jsonrpc":"2.0","id":rid,"result":{{"status":0,"status_str":"OK","streamed":True,"chunks":1 if sliced else 0,"truncated":(off + len(sliced)) < len(full),"page":{{"offset":off,"total":len(full),"returned":len(sliced),"has_more":(off + len(sliced)) < len(full),"next_offset":off + len(sliced)}},"json_valid":True,"data":[]}}}})
            else:
                send({{"jsonrpc":"2.0","id":rid,"result":{{"status":0,"status_str":"OK","truncated":(off + len(sliced)) < len(full),"page":{{"offset":off,"total":len(full),"returned":len(sliced),"has_more":(off + len(sliced)) < len(full),"next_offset":off + len(sliced)}},"json_valid":True,"data":sliced}}}})
        elif cmd.startswith("afxj"):
            send({{"jsonrpc":"2.0","id":rid,"result":{{"status":0,"status_str":"OK","json_valid":True,"data":[{{"type":"CALL","to":0x2000}},{{"type":"CALL","to":0x3000}}]}}}})
        else:
            send({{"jsonrpc":"2.0","id":rid,"result":{{"status":0,"status_str":"OK","json_valid":True,"data":[]}}}})
    else:
        send({{"jsonrpc":"2.0","id":rid,"result":{{"status":0,"status_str":"OK","output":""}}}})
"#,
            log = log_file.to_string_lossy()
        );
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let server = RizinServer::new(ServerConfig {
            transport: crate::config::Transport::Rpc,
            rizin_binary: script.to_string_lossy().into_owned(),
            startup_timeout: std::time::Duration::from_secs(5),
            command_timeout: std::time::Duration::from_secs(5),
            ..Default::default()
        });
        server
            .manager()
            .open("malloc://64", AnalysisLevel::None, false)
            .await
            .expect("open mock rpc session");

        // 1. sql_query syncs `functions` using RPC `fields` projection + `stream: true` and populates `is_lib`.
        let sql = server
            .manager()
            .sql_query(
                &["SELECT name, is_lib FROM functions ORDER BY addr".into()],
                50,
                false,
                true,
            )
            .await
            .expect("sql_query over mock rpc");
        assert_eq!(sql["row_count"], 3);
        assert_eq!(sql["rows"][0], json!(["user_main", 0]));
        assert_eq!(sql["rows"][1], json!(["flirt_memcpy", 1]));
        assert_eq!(sql["rows"][2], json!(["user_helper", 0]));

        // 2. list_functions uses server-side offset/limit pagination while preserving exact envelope.
        let page = server
            .list_functions(Parameters(PageParams {
                offset: Some(1),
                limit: Some(1),
            }))
            .await
            .expect("list_functions");
        let sc = page.structured_content.unwrap();
        assert_eq!(sc["total"], 3);
        assert_eq!(sc["offset"], 1);
        assert_eq!(sc["returned"], 1);
        assert_eq!(sc["truncated"], true);
        assert_eq!(sc["next_offset"], 2);
        assert_eq!(sc["items"][0]["name"], "flirt_memcpy");
        assert!(
            sc["items"][0].get("callrefs").is_some(),
            "list_functions must preserve all aflj fields"
        );

        // 3. collect_callees batches `fd @ 0x...` lookups in one RPC `batch` call.
        let callees = server.collect_callees(" @ 0x1000").await;
        assert_eq!(callees.len(), 2);
        assert_eq!(callees[0]["name"], "sym.fn_0x2000");
        assert_eq!(callees[1]["name"], "sym.fn_0x3000");

        // 4. read_bytes surfaces `mapped` from native RPC `io.read`.
        let rb_mapped = server
            .read_bytes(Parameters(ReadBytesParams {
                at: Some("0x100".into()),
                count: Some(2),
                encoding: Some("hex".into()),
            }))
            .await
            .expect("read_bytes mapped")
            .structured_content
            .unwrap();
        assert_eq!(rb_mapped["data"], "4141");
        assert_eq!(rb_mapped["mapped"], true);

        let rb_unmapped = server
            .read_bytes(Parameters(ReadBytesParams {
                at: Some("0x20000".into()),
                count: Some(2),
                encoding: Some("hex".into()),
            }))
            .await
            .expect("read_bytes unmapped")
            .structured_content
            .unwrap();
        assert_eq!(rb_unmapped["data"], "ffff");
        assert_eq!(rb_unmapped["mapped"], false);

        // Verify wire requests recorded in rpc.jsonl.
        let wire: Vec<Value> = std::fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let aflj_reqs: Vec<&Value> = wire
            .iter()
            .filter(|r| r["method"] == "cmdj" && r["params"]["cmd"] == "aflj")
            .collect();
        assert_eq!(
            aflj_reqs.len(),
            2,
            "expected 2 aflj calls (sqlite + list_functions)"
        );
        // 1st aflj (SqliteMirror): projected fields (no callrefs!) + stream=true.
        assert_eq!(aflj_reqs[0]["params"]["stream"], true);
        let proj = aflj_reqs[0]["params"]["fields"]
            .as_array()
            .expect("fields projection");
        assert!(proj.iter().any(|f| f == "is-lib"));
        assert!(!proj.iter().any(|f| f == "callrefs"));
        // 2nd aflj (list_functions): offset=1, limit=1, stream=true, no field stripping.
        assert_eq!(aflj_reqs[1]["params"]["offset"], 1);
        assert_eq!(aflj_reqs[1]["params"]["limit"], 1);
        assert_eq!(aflj_reqs[1]["params"]["stream"], true);
        assert!(aflj_reqs[1]["params"].get("fields").is_none());
        // Batch call for fd lookups in collect_callees.
        assert!(
            wire.iter().any(|r| {
                r["method"] == "batch"
                    && r["params"]["cmds"]
                        .as_array()
                        .is_some_and(|c| c == &[json!("fd @ 0x2000"), json!("fd @ 0x3000")])
            }),
            "expected single batch RPC call for collect_callees fd lookups"
        );

        let _ = server.manager().close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

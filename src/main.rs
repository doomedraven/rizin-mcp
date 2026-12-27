// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! `rizin-mcp` binary: a Model Context Protocol server (over stdio or
//! Streamable HTTP) exposing the Rizin reverse-engineering framework.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use rmcp::{ServiceExt, transport::stdio};

use rizin_mcp::config::{OutputFormat, ServerConfig, ToolProfile, Transport};
use rizin_mcp::server::RizinServer;
use rizin_mcp::session::AnalysisLevel;

/// Command-line options.
#[derive(Debug, Parser)]
#[command(
    name = "rizin-mcp",
    version,
    about = "MCP server exposing the Rizin reverse-engineering framework over stdio"
)]
struct Cli {
    /// Optional binary/file (or Rizin URI) to open at startup.
    file: Option<String>,

    /// Backend to use: `api` (in-process, fast), `pipe` (`rizin -q0`), or `rpc`
    /// (`rizin --rpc` JSON-RPC 2.0). Defaults to `api` when compiled in,
    /// otherwise `pipe`.
    #[arg(long, value_enum)]
    transport: Option<TransportArg>,

    /// Path or name of the `rizin` executable (`pipe` and `rpc` backends only).
    #[arg(long, default_value = "rizin")]
    rizin: String,

    /// Pass `--no-shell` to `rizin --rpc` to disable shell escapes (`!`, `!!`,
    /// `|`, `>`, `#!`) and debugging at the Rizin engine level (`rpc` backend).
    #[arg(long)]
    no_shell: bool,

    /// Analysis level applied to the startup file.
    #[arg(long, value_enum, default_value_t = AnalysisArg::Basic)]
    analysis: AnalysisArg,

    /// Allow opening files in write mode and using the write tools.
    #[arg(long)]
    allow_write: bool,

    /// Disable the raw `command` / `command_json` passthrough tools.
    #[arg(long)]
    no_raw: bool,

    /// Guard raw `command`/`command_json`/`command_batch` against hang-prone
    /// patterns (`aaa`/`aaaa`, `pdg`/`pdd` `@@` or `;` chains, `*j~` JSON
    /// line-greps, and oversized-CFG `pdg` calls).
    #[arg(long)]
    guard_raw: bool,

    /// Evict the least-recently-used session when `--max-sessions` is full on
    /// `--transport pipe` instead of returning an error.
    #[arg(long)]
    evict_lru: bool,

    /// Redact suspected LLM prompt-injection bait in text/string/decompiler/SQL
    /// tool outputs while preserving raw hex dumps and memory reads.
    #[arg(long)]
    sanitize_prompt_bait: bool,

    /// Enable the debugger tools. WARNING: debugging executes the target binary.
    #[arg(long)]
    allow_debug: bool,

    /// Enable the lease-scoped `execute_python` Python 3 REPL tool.
    #[arg(long)]
    allow_python: bool,

    /// Path or name of the Python 3 interpreter used by `execute_python`.
    #[arg(long, default_value = "python3")]
    python: String,

    /// Optional local path to Rizin's `skills/rizin-analysis/SKILL.md` served
    /// via `rizin://docs/rizin-analysis` (also checks `RIZIN_MCP_SKILL_PATH`).
    #[arg(long, value_name = "FILE")]
    rizin_skill: Option<PathBuf>,

    /// Per-command timeout in seconds (a hung command kills the session).
    #[arg(long, default_value_t = 120)]
    command_timeout: u64,

    /// Startup/analysis timeout in seconds.
    #[arg(long, default_value_t = 60)]
    startup_timeout: u64,

    /// Maximum size of one tool result in bytes: listings are cut to what
    /// fits, text is truncated, and a larger object is refused.
    #[arg(long, default_value_t = 128 << 10)]
    max_output_bytes: usize,

    /// Number of items a listing returns when the client gives no `limit`.
    #[arg(long, default_value_t = 100)]
    default_limit: usize,

    /// Extra FLIRT signature database directory (e.g. a clone of
    /// rizinorg/sigdb), for when Rizin was installed without its sigdb.
    #[arg(long, value_name = "DIR")]
    sigdb: Option<String>,

    /// Restrict filesystem paths (`open_file`, `compare_file`, `flirt_*`,
    /// `save_project`) to inside this directory. May be repeated.
    #[arg(long = "allowed-root", value_name = "DIR")]
    allowed_roots: Vec<PathBuf>,

    /// Maximum number of concurrent live Rizin sessions (pipe backend; the
    /// in-process api backend always allows at most one live core).
    #[arg(long, default_value_t = 8)]
    max_sessions: usize,

    /// Optional Rizin startup script (`rizinrc`) sourced after agentic defaults
    /// (also checks `RIZIN_MCP_RIZINRC`). By default the pipe backend runs with
    /// `-N` so host `~/.rizinrc` cannot inject colors or formatting that break
    /// MCP output.
    #[arg(long, value_name = "FILE")]
    rizinrc: Option<PathBuf>,

    /// Default output format for `disassemble`, `disassemble_function`, and
    /// `hexdump`: `json` (default) or `text` (compact agentic formatting).
    #[arg(long, value_enum, default_value_t = OutputFormatArg::Json)]
    default_format: OutputFormatArg,

    /// Tool catalog profile: `full` (default, all enabled tools) or `core`
    /// (compact 16-tool agentic set reducing `tools/list` schema size).
    #[arg(long, value_enum, default_value_t = ToolProfileArg::Full)]
    tool_profile: ToolProfileArg,

    /// Hide and refuse a specific tool name (repeatable).
    #[arg(long = "disable-tool", value_name = "NAME")]
    disabled_tools: Vec<String>,

    /// MCP client transport: `stdio` (default) or `http` (Streamable HTTP with
    /// SSE streaming; requires the `http` Cargo feature).
    #[arg(long, value_enum, default_value_t = McpTransportArg::Stdio)]
    mcp_transport: McpTransportArg,

    /// Bind IP address for `--mcp-transport http` (default 127.0.0.1).
    /// Non-loopback binds require `--auth-token` / `RIZIN_MCP_AUTH_TOKEN`.
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// TCP port for `--mcp-transport http` (default 8080).
    #[arg(long, default_value_t = 8080)]
    port: u16,

    /// HTTP endpoint path for `--mcp-transport http` (default `/mcp`).
    #[arg(long, default_value = "/mcp")]
    endpoint: String,

    /// Bearer authentication token for `--mcp-transport http` (falls back to
    /// env `RIZIN_MCP_AUTH_TOKEN`). Required when binding non-loopback addresses.
    #[arg(long)]
    auth_token: Option<String>,

    /// Allowed `Host` header value for `--mcp-transport http` (repeatable).
    #[arg(long = "allow-host", value_name = "HOST")]
    allowed_hosts: Vec<String>,

    /// Allowed browser `Origin` header value for `--mcp-transport http`
    /// (repeatable; when omitted, requests with an `Origin` header are rejected).
    #[arg(long = "allow-origin", value_name = "ORIGIN")]
    allowed_origins: Vec<String>,

    /// SSE keep-alive interval in seconds for `--mcp-transport http` (`0`
    /// disables keep-alive pings).
    #[arg(long, default_value_t = 15)]
    sse_keep_alive: u64,

    /// Disable sticky `Mcp-Session-Id` tracking for `--mcp-transport http` so
    /// requests succeed across daemon/container restarts without HTTP 404.
    #[arg(long)]
    stateless_http: bool,
}

/// Clap-facing selector for MCP client transport.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum McpTransportArg {
    Stdio,
    Http,
}

/// Clap-facing mirror of [`AnalysisLevel`].
#[derive(Debug, Clone, Copy, ValueEnum)]
enum AnalysisArg {
    None,
    Basic,
    Full,
    Experimental,
}

impl From<AnalysisArg> for AnalysisLevel {
    fn from(a: AnalysisArg) -> Self {
        match a {
            AnalysisArg::None => AnalysisLevel::None,
            AnalysisArg::Basic => AnalysisLevel::Basic,
            AnalysisArg::Full => AnalysisLevel::Full,
            AnalysisArg::Experimental => AnalysisLevel::Experimental,
        }
    }
}

/// Clap-facing mirror of [`OutputFormat`].
#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormatArg {
    Json,
    Text,
}

impl From<OutputFormatArg> for OutputFormat {
    fn from(f: OutputFormatArg) -> Self {
        match f {
            OutputFormatArg::Json => OutputFormat::Json,
            OutputFormatArg::Text => OutputFormat::Text,
        }
    }
}

/// Clap-facing mirror of [`ToolProfile`].
#[derive(Debug, Clone, Copy, ValueEnum)]
enum ToolProfileArg {
    Full,
    Core,
}

impl From<ToolProfileArg> for ToolProfile {
    fn from(p: ToolProfileArg) -> Self {
        match p {
            ToolProfileArg::Full => ToolProfile::Full,
            ToolProfileArg::Core => ToolProfile::Core,
        }
    }
}

/// Clap-facing mirror of [`Transport`].
#[derive(Debug, Clone, Copy, ValueEnum)]
enum TransportArg {
    /// In-process via Rizin's C library (requires the `api` feature).
    Api,
    /// Out-of-process via a spawned `rizin -q0` process.
    Pipe,
    /// Out-of-process via a spawned `rizin --rpc` JSON-RPC 2.0 server.
    Rpc,
}

impl From<TransportArg> for Transport {
    fn from(t: TransportArg) -> Self {
        match t {
            TransportArg::Api => Transport::Api,
            TransportArg::Pipe => Transport::Pipe,
            TransportArg::Rpc => Transport::Rpc,
        }
    }
}

fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt};
    let filter =
        EnvFilter::try_from_env("RIZIN_MCP_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    // Logs MUST go to stderr; stdout is the MCP protocol channel.
    let _ = fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    init_tracing();

    let mut allowed_roots = Vec::with_capacity(cli.allowed_roots.len());
    for root in &cli.allowed_roots {
        let canon = std::fs::canonicalize(root)
            .map_err(|e| anyhow::anyhow!("invalid --allowed-root {}: {e}", root.display()))?;
        if !canon.is_dir() {
            anyhow::bail!("--allowed-root {} is not a directory", root.display());
        }
        allowed_roots.push(canon);
    }

    let rizinrc_input = cli.rizinrc.clone().or_else(|| {
        std::env::var_os("RIZIN_MCP_RIZINRC")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let rizinrc = match &rizinrc_input {
        Some(path) => {
            let canon = std::fs::canonicalize(path)
                .map_err(|e| anyhow::anyhow!("invalid --rizinrc {}: {e}", path.display()))?;
            if !canon.is_file() {
                anyhow::bail!("--rizinrc {} is not a regular file", path.display());
            }
            Some(canon)
        }
        None => None,
    };

    let config = ServerConfig {
        transport: cli.transport.map(Into::into).unwrap_or_default(),
        rizin_binary: cli.rizin.clone(),
        allow_write: cli.allow_write,
        allow_raw: !cli.no_raw,
        allow_debug: cli.allow_debug,
        allow_python: cli.allow_python,
        python_binary: cli.python.clone(),
        rizin_skill: cli.rizin_skill.clone(),
        startup_timeout: Duration::from_secs(cli.startup_timeout),
        command_timeout: Duration::from_secs(cli.command_timeout),
        max_output_bytes: cli.max_output_bytes,
        default_limit: cli.default_limit.max(1),
        sigdb_path: cli.sigdb.clone(),
        allowed_roots,
        max_sessions: cli.max_sessions.max(1),
        rizinrc,
        default_format: cli.default_format.into(),
        tool_profile: cli.tool_profile.into(),
        disabled_tools: cli.disabled_tools.clone(),
        guard_raw: cli.guard_raw,
        evict_lru: cli.evict_lru,
        no_shell: cli.no_shell,
        sanitize_prompt_bait: cli.sanitize_prompt_bait,
        ..Default::default()
    };

    let transport_mode = config.transport;
    let server = RizinServer::new(config);

    if let Some(file) = cli.file.as_deref() {
        match server
            .manager()
            .open(file, cli.analysis.into(), cli.allow_write)
            .await
        {
            Ok(info) => tracing::info!(file = %info.file, "opened startup file"),
            Err(e) => {
                tracing::warn!(error = %e, "failed to open startup file; continuing without it")
            }
        }
    }

    match cli.mcp_transport {
        McpTransportArg::Stdio => {
            tracing::info!("starting rizin-mcp on stdio in {0:?} mode", transport_mode);
            let service = server.serve(stdio()).await?;
            service.waiting().await?;
        }
        McpTransportArg::Http => {
            #[cfg(feature = "http")]
            {
                let host: IpAddr = if cli.host.eq_ignore_ascii_case("localhost") {
                    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                } else {
                    cli.host.parse().map_err(|e| {
                        anyhow::anyhow!(
                            "invalid --host '{}': {e} (expected IP address or 'localhost')",
                            cli.host
                        )
                    })?
                };
                let auth_token = cli
                    .auth_token
                    .clone()
                    .or_else(|| std::env::var("RIZIN_MCP_AUTH_TOKEN").ok());
                let http_cfg = rizin_mcp::http::HttpConfig {
                    host,
                    port: cli.port,
                    endpoint: cli.endpoint.clone(),
                    auth_token,
                    allowed_hosts: cli.allowed_hosts.clone(),
                    allowed_origins: cli.allowed_origins.clone(),
                    sse_keep_alive: (cli.sse_keep_alive > 0)
                        .then(|| Duration::from_secs(cli.sse_keep_alive)),
                    stateless: cli.stateless_http,
                };
                rizin_mcp::http::serve_http(server, http_cfg).await?;
            }
            #[cfg(not(feature = "http"))]
            {
                let _ = (
                    &cli.host,
                    cli.port,
                    &cli.endpoint,
                    &cli.auth_token,
                    &cli.allowed_hosts,
                    &cli.allowed_origins,
                    cli.sse_keep_alive,
                    cli.stateless_http,
                    transport_mode,
                );
                let _ = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
                anyhow::bail!(
                    "this build has no Streamable HTTP transport (compiled without the `http` feature); rebuild with `--features http`"
                );
            }
        }
    }
    Ok(())
}

// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! `rizin-mcp` binary: a Model Context Protocol server (over stdio) exposing
//! the Rizin reverse-engineering framework.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use rmcp::{ServiceExt, transport::stdio};

use rizin_mcp::config::{ServerConfig, Transport};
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

    /// Backend to use: `api` (in-process, fast) or `pipe` (spawns `rizin`).
    /// Defaults to `api` when compiled in, otherwise `pipe`.
    #[arg(long, value_enum)]
    transport: Option<TransportArg>,

    /// Path or name of the `rizin` executable (pipe backend only).
    #[arg(long, default_value = "rizin")]
    rizin: String,

    /// Analysis level applied to the startup file.
    #[arg(long, value_enum, default_value_t = AnalysisArg::Basic)]
    analysis: AnalysisArg,

    /// Allow opening files in write mode and using the write tools.
    #[arg(long)]
    allow_write: bool,

    /// Disable the raw `command` / `command_json` passthrough tools.
    #[arg(long)]
    no_raw: bool,

    /// Enable the debugger tools. WARNING: debugging executes the target binary.
    #[arg(long)]
    allow_debug: bool,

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

/// Clap-facing mirror of [`Transport`].
#[derive(Debug, Clone, Copy, ValueEnum)]
enum TransportArg {
    /// In-process via Rizin's C library (requires the `api` feature).
    Api,
    /// Out-of-process via a spawned `rizin` process.
    Pipe,
}

impl From<TransportArg> for Transport {
    fn from(t: TransportArg) -> Self {
        match t {
            TransportArg::Api => Transport::Api,
            TransportArg::Pipe => Transport::Pipe,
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

    let config = ServerConfig {
        transport: cli.transport.map(Into::into).unwrap_or_default(),
        rizin_binary: cli.rizin.clone(),
        allow_write: cli.allow_write,
        allow_raw: !cli.no_raw,
        allow_debug: cli.allow_debug,
        startup_timeout: Duration::from_secs(cli.startup_timeout),
        command_timeout: Duration::from_secs(cli.command_timeout),
        max_output_bytes: cli.max_output_bytes,
        default_limit: cli.default_limit.max(1),
        sigdb_path: cli.sigdb.clone(),
        allowed_roots,
        max_sessions: cli.max_sessions.max(1),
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

    tracing::info!("starting rizin-mcp on stdio in {0:?} mode", transport_mode);
    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Streamable HTTP (with SSE streaming) MCP transport and Bearer authentication.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::server::RizinServer;

/// Configuration for the Streamable HTTP transport.
#[derive(Clone, Debug)]
pub struct HttpConfig {
    /// IP address to bind (default `127.0.0.1`).
    pub host: IpAddr,
    /// TCP port to bind (default `8080`).
    pub port: u16,
    /// HTTP endpoint path serving MCP Streamable HTTP (default `"/mcp"`).
    pub endpoint: String,
    /// Optional Bearer authentication token. Required when `host` is not
    /// loopback.
    pub auth_token: Option<String>,
    /// Optional allowed `Host` header values (overrides loopback defaults when
    /// non-empty).
    pub allowed_hosts: Vec<String>,
    /// Optional allowed browser `Origin` values. When empty, every request
    /// carrying an `Origin` header is rejected while non-browser clients
    /// without an `Origin` header are accepted.
    pub allowed_origins: Vec<String>,
    /// Interval for SSE keep-alive ping frames (`None` disables keep-alive).
    pub sse_keep_alive: Option<Duration>,
    /// Serve Streamable HTTP statelessly without requiring sticky
    /// `Mcp-Session-Id` tracking (`false` by default for backwards
    /// compatibility). Recommended behind container restarts or load balancers.
    pub stateless: bool,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            host: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 8080,
            endpoint: "/mcp".to_string(),
            auth_token: None,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            sse_keep_alive: Some(Duration::from_secs(15)),
            stateless: false,
        }
    }
}

/// Fail-closed check: refuse to bind a non-loopback address without an
/// authentication token.
///
/// # Errors
/// Returns an error string describing the refusal when `host` is not loopback
/// and `auth_token` is absent or empty.
pub fn validate_bind_security(host: IpAddr, auth_token: Option<&str>) -> Result<(), String> {
    let has_token = auth_token.is_some_and(|t| !t.is_empty());
    if !host.is_loopback() && !has_token {
        return Err(format!(
            "refusing to bind Streamable HTTP server on non-loopback address {host} \
             without --auth-token or RIZIN_MCP_AUTH_TOKEN"
        ));
    }
    Ok(())
}

/// Normalize an endpoint path to start with `/` and avoid trailing slashes
/// (except `"/"`).
pub fn normalize_endpoint(endpoint: &str) -> String {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/mcp".to_string();
    }
    let with_leading = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    with_leading.trim_end_matches('/').to_string()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Constant-time, length-independent comparison of Bearer tokens via SHA-256.
pub fn token_matches(expected: &str, presented: &str) -> bool {
    let expected_digest = Sha256::digest(expected.as_bytes());
    let presented_digest = Sha256::digest(presented.as_bytes());
    constant_time_eq(&expected_digest, &presented_digest)
}

#[derive(Clone)]
struct AuthState {
    expected_token: Option<Arc<String>>,
}

async fn bearer_auth(State(state): State<AuthState>, req: Request, next: Next) -> Response {
    let Some(expected) = state.expected_token.as_deref() else {
        return next.run(req).await;
    };
    let presented = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        });
    if presented.is_some_and(|tok| token_matches(expected, tok)) {
        return next.run(req).await;
    }
    let mut resp = (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    resp.headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

/// Build the [`axum::Router`] serving `server` over Streamable HTTP with SSE
/// streaming, Host/Origin validation, and optional Bearer auth.
pub fn build_router(server: RizinServer, cfg: &HttpConfig, shutdown: CancellationToken) -> Router {
    let mut http_cfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(!cfg.stateless)
        .with_sse_keep_alive(cfg.sse_keep_alive)
        .with_cancellation_token(shutdown);

    if !cfg.allowed_hosts.is_empty() {
        http_cfg = http_cfg.with_allowed_hosts(cfg.allowed_hosts.clone());
    } else if !cfg.host.is_loopback() {
        let mut hosts = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        hosts.push(cfg.host.to_string());
        http_cfg = http_cfg.with_allowed_hosts(hosts);
    }

    if !cfg.allowed_origins.is_empty() {
        http_cfg = http_cfg.with_allowed_origins(cfg.allowed_origins.clone());
    } else {
        http_cfg = http_cfg.enforce_origin_validation();
    }

    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        http_cfg,
    );

    let endpoint = normalize_endpoint(&cfg.endpoint);
    let auth_state = AuthState {
        expected_token: cfg
            .auth_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(|t| Arc::new(t.to_string())),
    };

    Router::new()
        .nest_service(&endpoint, service)
        .layer(middleware::from_fn_with_state(auth_state, bearer_auth))
}

/// Bind and serve `server` on `cfg.host:cfg.port` until Ctrl-C / `SIGTERM`.
///
/// # Errors
/// Returns an error if security validation fails, the TCP socket cannot bind,
/// or the HTTP server encounters a fatal I/O error.
pub async fn serve_http(server: RizinServer, cfg: HttpConfig) -> anyhow::Result<()> {
    validate_bind_security(cfg.host, cfg.auth_token.as_deref())
        .map_err(|msg| anyhow::anyhow!(msg))?;
    let addr = SocketAddr::new(cfg.host, cfg.port);
    let listener = TcpListener::bind(addr).await?;
    let shutdown = CancellationToken::new();
    let signal_ct = shutdown.clone();
    tokio::spawn(async move {
        let _ = shutdown_signal().await;
        signal_ct.cancel();
    });
    tracing::info!(
        addr = %listener.local_addr()?,
        endpoint = %normalize_endpoint(&cfg.endpoint),
        auth = cfg.auth_token.as_deref().is_some_and(|t| !t.is_empty()),
        stateless = cfg.stateless,
        "starting rizin-mcp Streamable HTTP server"
    );
    serve_http_on_listener(server, listener, cfg, shutdown).await
}

/// Serve `server` over an already-bound [`TcpListener`] until `shutdown` is
/// cancelled. Useful for tests binding ephemeral ports (`127.0.0.1:0`).
///
/// # Errors
/// Returns an error if security validation fails or the HTTP server fails.
pub async fn serve_http_on_listener(
    server: RizinServer,
    listener: TcpListener,
    cfg: HttpConfig,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    validate_bind_security(cfg.host, cfg.auth_token.as_deref())
        .map_err(|msg| anyhow::anyhow!(msg))?;
    let router = build_router(server, &cfg, shutdown.clone());
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown.cancelled().await;
        })
        .await?;
    Ok(())
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn bind_security_requires_token_for_non_loopback() {
        assert!(validate_bind_security(IpAddr::V4(Ipv4Addr::LOCALHOST), None).is_ok());
        assert!(validate_bind_security(IpAddr::V6(Ipv6Addr::LOCALHOST), None).is_ok());
        assert!(validate_bind_security(IpAddr::V4(Ipv4Addr::UNSPECIFIED), None).is_err());
        assert!(validate_bind_security(IpAddr::V4(Ipv4Addr::UNSPECIFIED), Some("")).is_err());
        assert!(
            validate_bind_security(IpAddr::V4(Ipv4Addr::UNSPECIFIED), Some("secret-token")).is_ok()
        );
    }

    #[test]
    fn token_matches_is_exact_and_handles_varying_lengths() {
        assert!(token_matches("abc123", "abc123"));
        assert!(!token_matches("abc123", "abc124"));
        assert!(!token_matches("abc123", "abc12"));
        assert!(!token_matches("abc123", ""));
        assert!(!token_matches("abc123", "abc1234"));
    }

    #[test]
    fn normalize_endpoint_formats_cleanly() {
        assert_eq!(normalize_endpoint("/mcp"), "/mcp");
        assert_eq!(normalize_endpoint("mcp/"), "/mcp");
        assert_eq!(normalize_endpoint("/rizin/mcp/"), "/rizin/mcp");
        assert_eq!(normalize_endpoint(""), "/mcp");
        assert_eq!(normalize_endpoint("/"), "/mcp");
    }
}

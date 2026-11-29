// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! End-to-end tests for the Streamable HTTP transport (SSE streaming, Bearer
//! auth, DNS-rebinding Host/Origin validation, and multi-session tool calls).
#![cfg(feature = "http")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use rizin_mcp::RizinServer;
use rizin_mcp::config::{ServerConfig, Transport};
use rizin_mcp::http::{HttpConfig, serve_http_on_listener};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Parse the JSON payload from either an `application/json` body or an SSE
    /// `text/event-stream` (`data: ...`) body.
    fn json_payload(&self) -> Value {
        if let Some(ct) = self.header("content-type")
            && ct.contains("text/event-stream")
        {
            for line in self.body.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let trimmed = data.trim();
                    if !trimmed.is_empty() {
                        return serde_json::from_str(trimmed)
                            .unwrap_or_else(|e| panic!("invalid SSE JSON {trimmed:?}: {e}"));
                    }
                }
            }
            panic!("no data frame in SSE body: {:?}", self.body);
        }
        serde_json::from_str(self.body.trim())
            .unwrap_or_else(|e| panic!("invalid JSON body {:?}: {e}", self.body))
    }
}

/// Decode HTTP/1.1 chunked transfer encoding if present.
fn decode_chunked(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let Some((len_line, after_len)) = rest.split_once("\r\n") else {
            break;
        };
        let len_hex = len_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(len_hex, 16) else {
            break;
        };
        if len == 0 {
            break;
        }
        if after_len.len() < len {
            out.push_str(after_len);
            break;
        }
        out.push_str(&after_len[..len]);
        rest = after_len[len..].strip_prefix("\r\n").unwrap_or("");
    }
    out
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let has_host = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{}\r\n", addr.port()));
    }
    req.push_str("Connection: close\r\n");
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.expect("write");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw);
    let (head, raw_body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {text:?}"));
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let body = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_string()
    };
    RawHttpResponse {
        status,
        headers,
        body,
    }
}

fn rizin_binary() -> String {
    std::env::var("RIZIN_MCP_TEST_BINARY").unwrap_or_else(|_| "rizin".to_string())
}

fn pipe_available() -> bool {
    std::process::Command::new(rizin_binary())
        .arg("-v")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[tokio::test]
async fn streamable_http_auth_origin_sse_and_tools() {
    let transport = if pipe_available() {
        Transport::Pipe
    } else {
        #[cfg(feature = "api")]
        {
            Transport::Api
        }
        #[cfg(not(feature = "api"))]
        {
            eprintln!("skipping HTTP test: no runnable rizin");
            return;
        }
    };

    let server = RizinServer::new(ServerConfig {
        transport,
        rizin_binary: rizin_binary(),
        allow_raw: false,
        ..Default::default()
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let shutdown = CancellationToken::new();
    let token = "test-bearer-token-0123456789";

    let cfg = HttpConfig {
        host: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: addr.port(),
        endpoint: "/mcp".to_string(),
        auth_token: Some(token.to_string()),
        allowed_hosts: Vec::new(),
        allowed_origins: Vec::new(),
        sse_keep_alive: None,
        stateless: false,
    };

    let task = tokio::spawn(serve_http_on_listener(
        server,
        listener,
        cfg,
        shutdown.clone(),
    ));

    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "http-test", "version": "0" }
        }
    })
    .to_string();
    let auth_header = format!("Bearer {token}");

    // 1. Missing or wrong Bearer token returns 401 with WWW-Authenticate: Bearer.
    let unauth = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &init_body,
    )
    .await;
    assert_eq!(unauth.status, 401, "missing token must fail");
    assert_eq!(unauth.header("www-authenticate"), Some("Bearer"));

    let wrong = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", "Bearer wrong-token"),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &init_body,
    )
    .await;
    assert_eq!(wrong.status, 401, "wrong token must fail");

    // 2. Cross-origin browser request and DNS-rebinding Host header are rejected.
    let bad_origin = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Origin", "https://evil.example"),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &init_body,
    )
    .await;
    assert_eq!(bad_origin.status, 403, "disallowed Origin must be rejected");

    let bad_host = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", "evil.example"),
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &init_body,
    )
    .await;
    assert!(
        bad_host.status == 403 || bad_host.status == 421,
        "disallowed Host must be rejected, got {}",
        bad_host.status
    );

    // 3. Authenticated initialize establishes a Streamable HTTP SSE session.
    let init = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &init_body,
    )
    .await;
    assert_eq!(init.status, 200, "initialize failed: {}", init.body);
    assert!(
        init.header("content-type")
            .is_some_and(|ct| ct.contains("text/event-stream")),
        "expected SSE stream response, got {:?}",
        init.header("content-type")
    );
    let mcp_sid = init
        .header("mcp-session-id")
        .expect("mcp-session-id header")
        .to_string();
    let init_json = init.json_payload();
    assert_eq!(init_json["result"]["serverInfo"]["name"], "rizin-mcp");

    // 4. Send notifications/initialized, open malloc://64, read bytes, close.
    let notif = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", &mcp_sid),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
    )
    .await;
    assert_eq!(
        notif.status, 202,
        "initialized notification: {}",
        notif.body
    );

    let open_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", &mcp_sid),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "open_file",
                "arguments": { "path": "malloc://64", "analysis": "none" }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(open_resp.status, 200, "open_file: {}", open_resp.body);
    let open_json = open_resp.json_payload();
    let rz_sid = open_json["result"]["structuredContent"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();
    let lease_id = open_json["result"]["structuredContent"]["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();

    let read_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", &mcp_sid),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_bytes",
                "arguments": { "at": "0x0", "count": 4, "session_id": rz_sid }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(read_resp.status, 200, "read_bytes: {}", read_resp.body);
    let read_json = read_resp.json_payload();
    assert_eq!(read_json["result"]["structuredContent"]["data"], "00000000");

    let close_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", &mcp_sid),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "close_file",
                "arguments": { "session_id": rz_sid, "lease_id": lease_id }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(close_resp.status, 200, "close_file: {}", close_resp.body);
    assert_eq!(
        close_resp.json_payload()["result"]["structuredContent"]["closed"],
        true
    );

    // 5. Terminate HTTP session cleanly via DELETE /mcp.
    let del = send_http(
        addr,
        "DELETE",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", &mcp_sid),
        ],
        "",
    )
    .await;
    assert!(
        matches!(del.status, 200 | 202 | 204),
        "DELETE /mcp returned {}",
        del.status
    );

    shutdown.cancel();
    task.await.expect("join").expect("clean server shutdown");
}

#[tokio::test]
async fn stateless_http_works_without_session_id_across_restarts() {
    let transport = if pipe_available() {
        Transport::Pipe
    } else {
        #[cfg(feature = "api")]
        {
            Transport::Api
        }
        #[cfg(not(feature = "api"))]
        {
            eprintln!("skipping stateless HTTP test: no runnable rizin");
            return;
        }
    };

    let token = "stateless-test-token";
    let auth_header = format!("Bearer {token}");

    for round in 0..2 {
        let server = RizinServer::new(ServerConfig {
            transport,
            rizin_binary: rizin_binary(),
            allow_raw: false,
            ..Default::default()
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let shutdown = CancellationToken::new();
        let cfg = HttpConfig {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: addr.port(),
            endpoint: "/mcp".to_string(),
            auth_token: Some(token.to_string()),
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            sse_keep_alive: None,
            stateless: true,
        };
        let task = tokio::spawn(serve_http_on_listener(
            server,
            listener,
            cfg,
            shutdown.clone(),
        ));

        // Direct tools/list POST without Mcp-Session-Id (even on a brand-new server
        // instance simulating a container/daemon recycle) succeeds with HTTP 200.
        let list_resp = send_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Authorization", &auth_header),
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            &json!({
                "jsonrpc": "2.0",
                "id": round + 1,
                "method": "tools/list",
                "params": {}
            })
            .to_string(),
        )
        .await;
        assert_eq!(
            list_resp.status, 200,
            "stateless tools/list round {round}: {}",
            list_resp.body
        );
        assert!(
            list_resp.header("mcp-session-id").is_none(),
            "stateless server must not emit Mcp-Session-Id"
        );
        let payload = list_resp.json_payload();
        assert!(
            payload["result"]["tools"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "expected tools list in round {round}: {payload}"
        );

        shutdown.cancel();
        task.await.expect("join").expect("clean shutdown");
    }
}

// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Integration tests specifically exercising `Transport::Rpc` (`rizin --rpc`):
//! ping capability negotiation, `--no-shell` hardening, native binary
//! `io.read`/`io.write`, `batch`, structured command suggestions, and
//! cooperative `SIGINT` / `cmd.timeout` cancellation without killing the
//! session.

use std::time::Duration;

use rizin_mcp::RizinError;
use rizin_mcp::config::{ServerConfig, Transport};
use rizin_mcp::rpc::RizinRpc;
use rizin_mcp::session::{AnalysisLevel, OpenOptions, SessionManager};
use rizin_mcp::status::CmdStatus;

fn rizin_binary() -> String {
    std::env::var("RIZIN_MCP_TEST_BINARY").unwrap_or_else(|_| "rizin".to_string())
}

fn rpc_available() -> bool {
    std::process::Command::new(rizin_binary())
        .arg("-h")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--rpc"))
}

fn no_shell_available() -> bool {
    std::process::Command::new(rizin_binary())
        .arg("-h")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--no-shell"))
}

#[tokio::test]
async fn rpc_capabilities_batch_and_binary_io() {
    if !rpc_available() {
        eprintln!("skipping rpc_capabilities_batch_and_binary_io: rizin lacks --rpc");
        return;
    }

    let rpc = RizinRpc::spawn(
        &rizin_binary(),
        Some("malloc://65536"),
        &["-w".into()],
        false,
        Duration::from_secs(15),
        Duration::from_secs(30),
    )
    .await
    .expect("spawn rizin --rpc");

    let caps = rpc.capabilities();
    assert!(!caps.version.is_empty());
    assert!(caps.batch, "expected batch capability: {caps:?}");
    assert!(caps.io_read, "expected io.read capability: {caps:?}");
    assert!(caps.io_write, "expected io.write capability: {caps:?}");

    // Native binary io.write + io.read round-trip with NUL / 0xFF / newlines.
    let mut payload = vec![0x00, 0xFF, b'\n', b'\r', 0x00, 0x41, 0x42, 0x00];
    payload.extend((0..4096u32).map(|i| (i & 0xFF) as u8));
    rpc.io_write(0x100, &payload).await.expect("io.write");
    let got = rpc.io_read(0x100, payload.len()).await.expect("io.read");
    assert_eq!(got, payload, "NUL-safe binary round-trip mismatch");

    // Native batch with stop_on_error.
    let cmds = vec![
        "echo alpha".into(),
        "zzz_nonexistent_rpc_test".into(),
        "echo should_not_run".into(),
    ];
    let results = rpc.exec_batch(&cmds, true).await.expect("batch");
    assert_eq!(results.len(), 2, "stop_on_error must stop at cmd #2");
    assert_eq!(results[0].status, CmdStatus::Ok);
    assert!(results[0].output.contains("alpha"));
    assert_eq!(results[1].status, CmdStatus::NonExistingCmd);

    // Native cmdj avoids double parsing and validates strict JSON.
    let j = rpc.cmdj_cancellable("omlj", None).await.expect("cmdj omlj");
    assert_eq!(j.cmd_output.status, CmdStatus::Ok);
    assert!(j.data.as_ref().is_some_and(|v| v.is_array()), "{j:?}");

    assert!(rpc.is_alive());
}

#[tokio::test]
async fn rpc_no_shell_and_suggestions() {
    if !rpc_available() || !no_shell_available() {
        eprintln!("skipping rpc_no_shell_and_suggestions: rizin lacks --rpc or --no-shell");
        return;
    }

    let mgr = SessionManager::new(ServerConfig {
        transport: Transport::Rpc,
        rizin_binary: rizin_binary(),
        allow_write: true,
        no_shell: true,
        ..Default::default()
    });
    mgr.open("malloc://256", AnalysisLevel::None, true)
        .await
        .expect("open hardened rpc session");

    // Shell escape blocked by Rizin C engine.
    let err = mgr.cmd("!echo pwned").await.unwrap_err();
    assert!(
        matches!(
            err,
            RizinError::CommandFailed {
                status: CmdStatus::Error,
                ..
            }
        ),
        "expected CommandFailed(ERROR) for ! under --no-shell, got {err:?}"
    );

    // Structured suggestion from #7132 surfaced directly in error detail.
    let err = mgr.cmd("agfj_typo_test").await.unwrap_err();
    match err {
        RizinError::CommandFailed {
            status: CmdStatus::NonExistingCmd,
            ref detail,
            ..
        } => {
            assert!(
                detail.contains("`agf`"),
                "expected structured suggestion for `agf` in detail: {detail}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Native io.write / io.read through SessionManager stays live & works.
    assert!(
        mgr.try_io_write(None, 0x10, &[0x00, 0xde, 0xad, 0x00])
            .await
            .expect("try_io_write")
    );
    let read_back = mgr
        .try_io_read(None, 0x10, 4)
        .await
        .expect("try_io_read")
        .expect("rpc io_read active");
    assert_eq!(read_back, vec![0x00, 0xde, 0xad, 0x00]);
}

#[tokio::test]
async fn rpc_concurrent_sessions_and_lru_eviction() {
    if !rpc_available() {
        eprintln!("skipping rpc_concurrent_sessions_and_lru_eviction: rizin lacks --rpc");
        return;
    }

    let mgr = SessionManager::new(ServerConfig {
        transport: Transport::Rpc,
        rizin_binary: rizin_binary(),
        max_sessions: 2,
        evict_lru: true,
        ..Default::default()
    });
    let s1 = mgr
        .open_with_options(
            "malloc://64",
            OpenOptions {
                analysis: Some(AnalysisLevel::None),
                new_session: true,
                ..Default::default()
            },
        )
        .await
        .expect("s1");
    let s2 = mgr
        .open_with_options(
            "malloc://128",
            OpenOptions {
                analysis: Some(AnalysisLevel::None),
                new_session: true,
                ..Default::default()
            },
        )
        .await
        .expect("s2");
    assert_ne!(s1.session_id, s2.session_id);
    assert_eq!(mgr.list_sessions().await.len(), 2);

    // Opening a 3rd session evicts LRU cleanly.
    let s3 = mgr
        .open_with_options(
            "malloc://256",
            OpenOptions {
                analysis: Some(AnalysisLevel::None),
                new_session: true,
                ..Default::default()
            },
        )
        .await
        .expect("s3");
    assert!(s3.evicted_session_id.is_some());
    assert_eq!(mgr.list_sessions().await.len(), 2);
}

#[tokio::test]
async fn rpc_cooperative_timeout_preserves_session() {
    if !rpc_available() {
        eprintln!("skipping rpc_cooperative_timeout_preserves_session: rizin lacks --rpc");
        return;
    }

    let rpc = RizinRpc::spawn(
        &rizin_binary(),
        Some("null://0x400000000"),
        &["-n".into(), "-e".into(), "search.max_threads=1".into()],
        false,
        Duration::from_secs(15),
        Duration::from_secs(1),
    )
    .await
    .expect("spawn rizin --rpc");

    if !rpc.capabilities().timeout {
        eprintln!("skipping: rizin --rpc does not advertise timeout capability");
        return;
    }

    let err = rpc.exec("/x 1122334455667788").await.unwrap_err();
    assert!(
        matches!(err, RizinError::CommandTimeout { .. }),
        "expected CommandTimeout, got {err:?}"
    );
    // Cooperative cmd.timeout keeps the subprocess alive and framing intact.
    assert!(rpc.is_alive(), "session must survive cooperative timeout");
    let ok = rpc.exec("echo recovered").await.expect("post-timeout exec");
    assert_eq!(ok.status, CmdStatus::Ok);
    assert!(ok.output.contains("recovered"), "{ok:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn rpc_sigint_cancellation_preserves_session() {
    use tokio_util::sync::CancellationToken;

    if !rpc_available() {
        eprintln!("skipping rpc_sigint_cancellation_preserves_session: rizin lacks --rpc");
        return;
    }

    let rpc = RizinRpc::spawn(
        &rizin_binary(),
        Some("null://0x400000000"),
        &["-n".into(), "-e".into(), "search.max_threads=1".into()],
        false,
        Duration::from_secs(15),
        Duration::from_secs(30),
    )
    .await
    .expect("spawn rizin --rpc");

    let ct = CancellationToken::new();
    let trigger = ct.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        trigger.cancel();
    });

    let err = rpc
        .exec_cancellable("/x 1122334455667788", Some(&ct))
        .await
        .unwrap_err();
    assert!(
        matches!(err, RizinError::Cancelled { .. }),
        "expected Cancelled, got {err:?}"
    );
    assert!(rpc.is_alive(), "session must survive cooperative SIGINT");
    let ok = rpc
        .exec("echo alive_after_sigint")
        .await
        .expect("post-SIGINT exec");
    assert_eq!(ok.status, CmdStatus::Ok);
    assert!(ok.output.contains("alive_after_sigint"), "{ok:?}");
}

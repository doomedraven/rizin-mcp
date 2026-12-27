// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! MCP-level tests: a real rmcp client talks to [`RizinServer`] over an
//! in-memory duplex stream and calls its tools, on every available backend,
//! the way an MCP client would.

use rizin_mcp::RizinServer;
use rizin_mcp::config::{ServerConfig, Transport};
use rmcp::model::{
    CallToolRequestParams, CallToolResult, ReadResourceRequestParams, ResourceContents,
};
use rmcp::service::{RoleClient, RunningService, ServiceError};
use rmcp::{ErrorData, ServiceExt};
use serde_json::{Value, json};

fn transports() -> Vec<Transport> {
    let mut t = Vec::new();
    #[cfg(feature = "api")]
    t.push(Transport::Api);
    if pipe_available() {
        t.push(Transport::Pipe);
        if rpc_available() {
            t.push(Transport::Rpc);
        }
    } else {
        eprintln!("skipping pipe/rpc backends: no runnable rizin");
    }
    t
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

fn rpc_available() -> bool {
    std::process::Command::new(rizin_binary())
        .arg("-h")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--rpc"))
}

/// A real ELF to analyze.
fn target() -> String {
    if let Ok(p) = std::env::var("RIZIN_MCP_TEST_TARGET")
        && !p.is_empty()
    {
        return p;
    }
    // GNU `ls` first: from Ubuntu 25.10 on, `ls` is the multicall binary of
    // uutils, a Rust program of 11.8 MB whose `main` only dispatches, and the
    // GNU one, from the required package gnu-coreutils, is `gnuls`.
    for p in ["/usr/bin/gnuls", "/bin/ls", "/usr/bin/ls", "/bin/cat"] {
        if std::path::Path::new(p).exists() {
            return p.to_string();
        }
    }
    std::env::current_exe()
        .expect("current exe")
        .to_string_lossy()
        .into_owned()
}

/// Held by an in-process server for its whole life: Rizin before 0.10 keeps
/// its console in globals, so two in-process cores must never overlap, as
/// tests running in parallel would make them.
static API_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A connected client; the server runs on a background task.
struct Session {
    client: RunningService<RoleClient, ()>,
    transport: Transport,
}

impl Session {
    async fn start(transport: Transport, tweak: impl FnOnce(&mut ServerConfig)) -> Self {
        let mut config = ServerConfig {
            transport,
            rizin_binary: rizin_binary(),
            ..Default::default()
        };
        tweak(&mut config);
        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        let server = RizinServer::new(config);
        let guard = match transport {
            Transport::Api => Some(API_LOCK.lock().await),
            Transport::Pipe | Transport::Rpc => None,
        };
        tokio::spawn(async move {
            // Released only after the server, and its core, are gone.
            let _guard = guard;
            if let Ok(running) = server.serve(server_io).await {
                let _ = running.waiting().await;
            }
        });
        let client = ().serve(client_io).await.expect("client handshake");
        Self { client, transport }
    }

    async fn call(&self, name: &str, args: Value) -> Result<CallToolResult, ErrorData> {
        let mut params = CallToolRequestParams::new(name.to_string());
        if let Value::Object(map) = args {
            params = params.with_arguments(map);
        }
        match self.client.call_tool(params).await {
            Ok(r) => Ok(r),
            Err(ServiceError::McpError(e)) => Err(e),
            Err(e) => panic!(
                "{:?}: transport failure calling {name}: {e}",
                self.transport
            ),
        }
    }

    /// Call a tool that must succeed and return its structured content.
    async fn ok(&self, name: &str, args: Value) -> Value {
        let r = self
            .call(name, args)
            .await
            .unwrap_or_else(|e| panic!("{:?}: {name} failed: {e:?}", self.transport));
        assert_ne!(
            r.is_error,
            Some(true),
            "{:?}: {name}: {r:?}",
            self.transport
        );
        let sc = r.structured_content.unwrap_or(Value::Null);
        assert!(
            sc.is_object() || sc.is_null(),
            "{:?}: {name}: structuredContent must be an object: {sc}",
            self.transport
        );
        sc
    }

    /// Call a listing tool that must succeed and return its items.
    async fn items(&self, name: &str, args: Value) -> Vec<Value> {
        let sc = self.ok(name, args).await;
        sc["items"]
            .as_array()
            .unwrap_or_else(|| panic!("{:?}: {name}: no items in {sc}", self.transport))
            .clone()
    }

    /// The name, start and end of the first 64 KiB of the largest executable
    /// section.
    async fn code_window(&self) -> (String, u64, u64) {
        let sections = self.items("sections", json!({ "limit": 1000 })).await;
        let text = sections
            .iter()
            .filter(|s| s["perm"].as_str().is_some_and(|p| p.contains('x')))
            .max_by_key(|s| s["vsize"].as_u64())
            .unwrap_or_else(|| panic!("{:?}: no executable section", self.transport));
        let start = text["vaddr"].as_u64().expect("vaddr");
        let size = text["vsize"].as_u64().expect("vsize").min(0x10000);
        let name = text["name"].as_str().expect("name").to_string();
        (name, start, start + size)
    }

    /// The gadgets `search_rop` finds with `args` in the [`Self::code_window`].
    /// The time of a search grows with the bytes searched: on a target as
    /// large as the multicall `ls` of uutils, the whole file would take
    /// minutes, beyond the command timeout.
    async fn rop(&self, mut args: Value) -> Vec<Value> {
        let (_, from, to) = self.code_window().await;
        args["from"] = json!(format!("0x{from:x}"));
        args["to"] = json!(format!("0x{to:x}"));
        self.items("search_rop", args).await
    }
}

/// The gadget addresses of a `search_rop` result.
fn gadget_starts(gadgets: &[Value]) -> Vec<u64> {
    gadgets
        .iter()
        .map(|g| g["opcodes"][0]["offset"].as_u64().expect("offset"))
        .collect()
}

#[tokio::test]
async fn search_rop_matches_instruction_chains() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok("open_file", json!({ "path": target(), "analysis": "none" }))
            .await;

        // The chain is matched in order, so every hit has `pop` then `ret`;
        // spaces around `;` do not matter.
        let spaced = s.rop(json!({ "query": "pop rbp; ret" })).await;
        let tight = s.rop(json!({ "query": "pop rbp;ret" })).await;
        assert_eq!(spaced, tight, "{t:?}");
        assert!(!gadget_starts(&spaced).is_empty(), "{t:?}: no gadgets");
        for g in &spaced {
            let ops: Vec<&str> = g["opcodes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| o["opcode"].as_str().unwrap())
                .collect();
            let pop = ops.iter().position(|o| o.contains("pop rbp"));
            let ret = ops.iter().rposition(|o| o.contains("ret"));
            assert!(
                matches!((pop, ret), (Some(p), Some(r)) if p < r),
                "{t:?}: {ops:?}"
            );
        }

        // A chain is narrower than its first instruction alone.
        let first = s.rop(json!({ "query": "pop rbp" })).await;
        assert!(
            gadget_starts(&first).len() >= gadget_starts(&spaced).len(),
            "{t:?}"
        );

        // Exact gadgets are exactly `pop rbp; ret`, a subset of the chain hits.
        let exact = s
            .rop(json!({ "query": "pop rbp; ret", "exact": true }))
            .await;
        let starts = gadget_starts(&spaced);
        assert!(
            gadget_starts(&exact).iter().all(|a| starts.contains(a)),
            "{t:?}"
        );
        for g in &exact {
            let ops = g["opcodes"].as_array().unwrap();
            assert_eq!(ops.len(), 2, "{t:?}: {g}");
            assert_eq!(ops[0]["opcode"], "pop rbp");
            assert_eq!(ops[1]["opcode"], "ret");
        }

        // Shell metacharacters stay inside the quoted filter: no gadget
        // contains this text, and no `px` output leaks in.
        let quoted = s
            .rop(json!({ "query": "ret\"; px 4 $(px 4) `px 4`" }))
            .await;
        assert!(quoted.is_empty(), "{t:?}");
        let err = s
            .call("search_rop", json!({ "query": "pop rdi\nret" }))
            .await
            .expect_err("a newline must be rejected");
        assert_eq!(err.code.0, -32602, "{t:?}");
    }
}

#[tokio::test]
async fn search_rop_stays_in_range() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok("open_file", json!({ "path": target(), "analysis": "none" }))
            .await;
        let (name, from, to) = s.code_window().await;

        // Every instruction of every gadget lies in [from, to).
        let hex = s
            .ok(
                "search_rop",
                json!({
                    "query": "ret",
                    "from": format!("0x{from:x}"),
                    "to": format!("0x{to:x}"),
                    "limit": 100_000,
                }),
            )
            .await;
        let gadgets = hex["items"].as_array().expect("items");
        assert!(!gadgets.is_empty(), "{t:?}: no gadgets");
        for g in gadgets {
            for op in g["opcodes"].as_array().expect("opcodes") {
                let at = op["offset"].as_u64().expect("offset");
                assert!(
                    (from..to).contains(&at),
                    "{t:?}: {g} outside [{from:#x}, {to:#x})"
                );
            }
        }

        // Flags and expressions are resolved to the same bounds.
        let flags = s
            .ok(
                "search_rop",
                json!({
                    "query": "ret",
                    "from": format!("section.{name}"),
                    "to": format!("section.{name}+0x{:x}", to - from),
                }),
            )
            .await;
        assert_eq!(flags["total"], hex["total"], "{t:?}");

        // A bound Rizin cannot resolve, or one that leaves nothing to search,
        // is refused rather than widened to the whole address space. Rizin
        // 0.10 fails the lookup of an unknown flag itself (-32001).
        for (args, why) in [
            (
                json!({ "query": "ret", "from": "nosuchflag" }),
                "nosuchflag",
            ),
            (
                json!({ "query": "ret", "from": format!("0x{to:x}"), "to": format!("0x{from:x}") }),
                "must be above",
            ),
            (json!({ "query": "ret", "to": "0x0" }), "must be above"),
        ] {
            let err = s
                .call("search_rop", args.clone())
                .await
                .expect_err("bad range");
            assert!(
                matches!(err.code.0, -32001 | -32602),
                "{t:?} {args}: {err:?}"
            );
            assert!(err.message.contains(why), "{t:?} {args}: {}", err.message);
        }
    }
}

#[tokio::test]
async fn search_rop_does_not_depend_on_earlier_searches() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok("open_file", json!({ "path": target(), "analysis": "none" }))
            .await;
        let (_, from, to) = s.code_window().await;
        let mid = from + (to - from) / 2;
        let search = |from: u64| {
            let s = &s;
            async move {
                s.ok(
                    "search_rop",
                    json!({ "query": "ret", "from": format!("0x{from:x}"), "to": format!("0x{to:x}") }),
                )
                .await
            }
        };

        // The same page in the same order, also after a wider search, and so
        // paging stays consistent between calls.
        let first = search(mid).await;
        let again = search(mid).await;
        assert_eq!(again, first, "{t:?}: a repeated search differs");
        search(from).await;
        let after_wider = search(mid).await;
        assert_eq!(after_wider, first, "{t:?}: a wider search changed it");
    }
}

#[tokio::test]
async fn writes_are_verified() {
    for t in transports() {
        let s = Session::start(t, |c| c.allow_write = true).await;
        s.ok(
            "open_file",
            json!({ "path": "malloc://256", "analysis": "none", "write": true }),
        )
        .await;
        let read = |at: &str, n: u64| {
            let at = at.to_string();
            let s = &s;
            async move {
                s.ok("read_bytes", json!({ "at": at, "count": n })).await["data"]
                    .as_str()
                    .unwrap()
                    .to_string()
            }
        };

        // Multi-token instructions are assembled whole.
        let w = s
            .ok(
                "write_assembly",
                json!({ "address": "0x20", "assembly": "mov eax, 1" }),
            )
            .await;
        assert_eq!(w["bytes"], "b801000000", "{t:?}");
        assert_eq!(read("0x20", 5).await, "b801000000", "{t:?}");

        // Several instructions, and a branch encoded for its address.
        let w = s
            .ok(
                "write_assembly",
                json!({ "address": "0x30", "assembly": "mov ecx, 3; ret\njmp 0x30" }),
            )
            .await;
        assert_eq!(w["bytes"], "b903000000c3ebf8", "{t:?}");
        assert_eq!(read("0x30", 8).await, "b903000000c3ebf8", "{t:?}");

        // Unassemblable input fails with Rizin's reason and writes nothing.
        let err = s
            .call(
                "write_assembly",
                json!({ "address": "0x50", "assembly": "bogus insn" }),
            )
            .await
            .expect_err("bogus assembly");
        assert_eq!(err.code.0, -32001, "{t:?}");
        assert!(
            err.message.to_ascii_lowercase().contains("cannot assemble"),
            "{t:?}: {}",
            err.message
        );
        assert_eq!(read("0x50", 4).await, "00000000", "{t:?}");

        // `wx` says OK when it cannot write (before Rizin 0.10); the tools do
        // not, and fail the same way when `wx` fails.
        for (tool, args) in [
            ("write_hex", json!({ "address": "0xdeadbeef", "hex": "90" })),
            (
                "write_string",
                json!({ "address": "0xdeadbeef", "text": "A" }),
            ),
            (
                "write_assembly",
                json!({ "address": "0xdeadbeef", "assembly": "nop" }),
            ),
        ] {
            let err = s.call(tool, args).await.expect_err(tool);
            assert_eq!(err.code.0, -32001, "{t:?} {tool}: {err:?}");
            assert!(
                err.message.starts_with("could not write") && err.message.contains("0xdeadbeef"),
                "{t:?} {tool}: {}",
                err.message
            );
            let data = err.data.unwrap_or_default();
            assert_eq!(data["at"], "0xdeadbeef", "{t:?} {tool}: {data}");
        }
        let w = s
            .ok(
                "write_hex",
                json!({ "address": "0x60", "hex": "dead beef" }),
            )
            .await;
        assert_eq!(w["wrote"], 4);
        assert_eq!(read("0x60", 4).await, "deadbeef", "{t:?}");
    }
}

/// The text of every content item of a result.
fn text_of(r: &CallToolResult) -> String {
    r.content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.as_str()))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn raw_commands_return_what_rizin_says() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok("open_file", json!({ "path": target(), "analysis": "none" }))
            .await;
        let run = |cmd: &str| {
            let s = &s;
            let cmd = cmd.to_string();
            async move {
                s.call("command", json!({ "command": cmd }))
                    .await
                    .expect("command")
            }
        };

        // A failure carries Rizin's error and the usage it prints, also
        // through a pipe to Rizin before 0.10, which reports no status.
        let r = run("axt foo bar baz").await;
        assert_eq!(r.is_error, Some(true), "{t:?}: {r:?}");
        let text = text_of(&r);
        assert!(text.contains("Wrong number of arguments"), "{t:?}: {text}");
        assert!(text.contains("Usage: axt"), "{t:?}: {text}");
        let r = run("s nosuchflag").await;
        assert_eq!(r.is_error, Some(true), "{t:?}: {r:?}");
        assert!(text_of(&r).contains("nosuchflag"), "{t:?}: {r:?}");

        // So does `e` refusing a value, which fails since Rizin 0.10 and
        // reports OK before.
        let text = text_of(&run("e asm.bits=7").await);
        assert!(text.contains("cannot set '7'"), "{t:?}: {text}");
        // A command that succeeds returns what it says, too.
        let r = run("ihj").await;
        assert_eq!(r.is_error, Some(false), "{t:?}: {r:?}");
        // The messages come as their own item, so the output stays JSON.
        let output = &r.content[0].as_text().expect("text").text;
        assert!(
            serde_json::from_str::<Value>(output).is_ok(),
            "{t:?}: {output}"
        );
        assert!(text_of(&r).contains("deprecated"), "{t:?}: {r:?}");
    }
}

#[tokio::test]
async fn empty_session_and_open_failures() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        // `-` opens a session without a file on both backends.
        let info = s
            .ok("open_file", json!({ "path": "-", "analysis": "none" }))
            .await;
        assert_eq!(info["file"], "-", "{t:?}");
        let r = s
            .call("command", json!({ "command": "echo ready" }))
            .await
            .expect("command");
        assert_eq!(r.is_error, Some(false), "{t:?}");

        // A target Rizin cannot open fails the same way on both backends,
        // with Rizin's reason.
        for target in ["nosuchscheme://x", "file:///nonexistent", "malloc://0"] {
            let err = s
                .call("open_file", json!({ "path": target, "analysis": "none" }))
                .await
                .expect_err(target);
            assert_eq!(err.code.0, -32602, "{t:?}: {err:?}");
            assert!(
                err.message
                    .starts_with(&format!("rizin cannot open '{target}'")),
                "{t:?}: {}",
                err.message
            );
            assert!(
                err.message.contains("Cannot open"),
                "{t:?}: {}",
                err.message
            );
        }
        let err = s
            .call("open_file", json!({ "path": "/", "analysis": "none" }))
            .await
            .expect_err("a directory");
        assert!(err.message.contains("directory"), "{t:?}: {}", err.message);
    }
}

#[tokio::test]
async fn an_unsigned_binary_has_no_signature() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok("open_file", json!({ "path": target(), "analysis": "none" }))
            .await;
        // Null, whether `iCj` fails (Rizin 0.9) or prints a null signature.
        let r = s.ok("signature_info", json!({})).await;
        assert_eq!(r, json!({ "result": null }), "{t:?}");
    }
}

#[tokio::test]
async fn every_listing_returns_an_object() {
    // The argument-free read-only tools, plus a few taking a location.
    let calls = [
        ("binary_info", json!({})),
        ("entrypoints", json!({})),
        ("sections", json!({})),
        ("segments", json!({})),
        ("relocations", json!({})),
        ("imports", json!({})),
        ("exports", json!({})),
        ("symbols", json!({})),
        ("libraries", json!({})),
        ("classes", json!({})),
        ("list_strings", json!({ "all": false })),
        ("list_flags", json!({})),
        ("flag_spaces", json!({})),
        ("list_functions", json!({})),
        ("function_info", json!({ "at": "entry0" })),
        ("disassemble", json!({ "at": "entry0", "count": 4 })),
        ("hexdump", json!({ "at": "entry0", "count": 16 })),
        ("instruction_analysis", json!({ "at": "entry0" })),
        ("xrefs_to", json!({ "address": "entry0" })),
        ("xrefs_from", json!({ "address": "entry0" })),
        ("headers", json!({})),
        ("header_fields", json!({})),
        ("signature_info", json!({})),
        ("version_info", json!({})),
        ("resources", json!({})),
        ("hash_algorithms", json!({})),
        ("decompilers", json!({})),
        ("search_bytes", json!({ "hex": "7f454c46" })),
        ("search_value", json!({ "value": "0x464c457f", "size": 4 })),
    ];
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;
        for (name, args) in &calls {
            // `ok` asserts that the structured content is an object.
            s.ok(name, args.clone()).await;
        }
    }
}

/// Size of a result as a client receives it (its text content).
fn text_len(r: &CallToolResult) -> usize {
    r.content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.len()))
        .sum()
}

#[tokio::test]
async fn listings_are_paged_and_bounded() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;

        // A default page holds at most 100 items and says what is left.
        let first = s.ok("list_strings", json!({})).await;
        let total = first["total"].as_u64().unwrap();
        assert!(first["returned"].as_u64().unwrap() <= 100, "{t:?}");
        if total > 100 {
            assert_eq!(first["truncated"], true, "{t:?}");
            assert_eq!(first["next_offset"], 100, "{t:?}");
        }

        // Following next_offset visits every item once.
        let mut seen = 0;
        let mut offset = 0;
        loop {
            let page = s
                .ok("list_strings", json!({ "offset": offset, "limit": 250 }))
                .await;
            assert_eq!(page["offset"], offset, "{t:?}");
            seen += page["returned"].as_u64().unwrap();
            match page.get("next_offset").and_then(Value::as_u64) {
                Some(next) => offset = next,
                None => break,
            }
        }
        assert_eq!(seen, total, "{t:?}");

        // A gadget listing stays bounded: 64 KiB of the code of `/bin/ls`
        // has over 1000 gadgets, about 330 KB of JSON.
        let (_, from, to) = s.code_window().await;
        let r = s
            .call(
                "search_rop",
                json!({ "query": "ret", "from": format!("0x{from:x}"), "to": format!("0x{to:x}") }),
            )
            .await
            .expect("search_rop");
        assert!(text_len(&r) <= 128 << 10, "{t:?}: {} bytes", text_len(&r));

        // A function's instructions are paged too.
        let f = s
            .ok("disassemble_function", json!({ "at": "main", "limit": 5 }))
            .await;
        assert_eq!(f["ops"].as_array().map(Vec::len), Some(5), "{t:?}");
        assert_eq!(f["ops_page"]["returned"], 5, "{t:?}");
        assert!(f["ops_page"]["total"].as_u64().unwrap() > 5, "{t:?}");
    }
}

#[tokio::test]
async fn output_ceiling_applies_to_every_result() {
    for t in transports() {
        let s = Session::start(t, |c| c.max_output_bytes = 4096).await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;

        // A listing is cut to what fits, even below the requested limit.
        let r = s
            .call("list_functions", json!({ "limit": 1000 }))
            .await
            .expect("list_functions");
        assert!(text_len(&r) <= 4096 + 256, "{t:?}: {}", text_len(&r));
        let sc = r.structured_content.unwrap();
        assert_eq!(sc["truncated"], true, "{t:?}");

        // Raw text is truncated with a notice.
        let r = s
            .call("command", json!({ "command": "pd 2000 @ entry0" }))
            .await
            .expect("command");
        let text = r.content[0].as_text().unwrap().text.clone();
        assert!(text.len() <= 4096 + 256, "{t:?}: {}", text.len());
        assert!(text.contains("[output truncated"), "{t:?}");

        // An object over the ceiling is refused with a hint, not cut.
        let r = s
            .call("function_graph", json!({ "at": "main" }))
            .await
            .expect("function_graph");
        assert_eq!(r.is_error, Some(true), "{t:?}");
        let text = r.content[0].as_text().unwrap().text.clone();
        assert!(text.contains("output limit"), "{t:?}: {text}");
    }
}

#[tokio::test]
async fn disabled_tools_are_not_offered() {
    #[cfg(feature = "api")]
    let transport = Transport::Api;
    #[cfg(not(feature = "api"))]
    let transport = Transport::Pipe;
    let s = Session::start(transport, |c| {
        c.allow_raw = false;
        c.allow_write = false;
        c.allow_debug = false;
    })
    .await;
    let names: Vec<String> = s
        .client
        .list_all_tools()
        .await
        .expect("tools/list")
        .into_iter()
        .map(|t| t.name.to_string())
        .collect();
    for hidden in [
        "command",
        "command_json",
        "write_hex",
        "flirt_create",
        "debug_start",
    ] {
        assert!(!names.iter().any(|n| n == hidden), "{hidden} is offered");
    }
    assert!(names.iter().any(|n| n == "list_functions"));
    // Calling one anyway is refused.
    let err = s
        .call("command", json!({ "command": "echo hi" }))
        .await
        .expect_err("command must not run");
    assert_eq!(err.code.0, -32602, "{err:?}");
    assert!(err.message.contains("not found"), "{err:?}");
}

#[tokio::test]
async fn errors_say_what_went_wrong() {
    let pat = std::env::temp_dir().join(format!("rizin-mcp-test-{}.pat", std::process::id()));
    let pat = pat.to_string_lossy().into_owned();
    for t in transports() {
        let s = Session::start(t, |c| c.allow_write = true).await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;

        // An unmapped address fails with a reason, not just "no output"
        // (which a pipe to Rizin before 0.10 still says, but with Rizin's
        // reason attached). Rizin 0.10 lists 0xff bytes there instead, with
        // no message, so the server says why.
        let err = s
            .call("disassemble", json!({ "at": "0xdeadbeef" }))
            .await
            .expect_err("unmapped");
        assert!(matches!(err.code.0, -32001 | -32602), "{t:?}: {err:?}");
        assert!(
            (err.message.contains("Failed to read")
                || err.message.contains("nothing readable is mapped"))
                && err.message.contains("0xdeadbeef"),
            "{t:?}: {}",
            err.message
        );

        // `plf` fails where there is no function, silently in older Rizin;
        // the tool says so either way.
        let err = s
            .call("il_function", json!({ "at": "0x0" }))
            .await
            .expect_err("no function");
        assert!(
            err.message.contains("no function"),
            "{t:?}: {}",
            err.message
        );

        // A missing signature file is not "Found 0 FLIRT signatures".
        let err = s
            .call("flirt_apply", json!({ "path": "/nonexistent.sig" }))
            .await
            .expect_err("missing file");
        assert!(
            err.message.contains("file not found"),
            "{t:?}: {}",
            err.message
        );

        // Signatures made from this binary match it again.
        s.ok("flirt_create", json!({ "path": pat })).await;
        let applied = s.ok("flirt_apply", json!({ "path": pat })).await;
        assert!(
            applied["matched_functions"].as_u64().unwrap() > 0,
            "{t:?}: {applied}"
        );

        // A sigdb filter may contain `@` and other shell characters. No
        // signature file matches this one, which Rizin 0.10 reports naming
        // the whole filter, unless the sigdb is empty.
        match s
            .call("flirt_apply_sigdb", json!({ "filter": "x86@64;px" }))
            .await
        {
            Ok(r) => {
                let r = r.structured_content.expect("structured content");
                assert_eq!(r["matched_functions"], 0, "{t:?}: {r}");
                assert_eq!(r["signature_files"], json!([]), "{t:?}: {r}");
            }
            Err(err) => assert!(err.message.contains("'x86@64;px'"), "{t:?}: {err:?}"),
        }

        // A missing engine is skipped; one that fails is reported, not
        // retried with the next engine under a misleading "install" hint.
        let decs = s.ok("decompilers", json!({})).await;
        let expected_engine = if decs["ghidra"] == true {
            "ghidra"
        } else if decs["jsdec"] == true {
            "jsdec"
        } else {
            "pseudo"
        };
        let d = s
            .call("decompile", json!({ "at": "main" }))
            .await
            .expect("decompile");
        let meta = d.structured_content.unwrap();
        assert_eq!(meta["decompiler"], expected_engine, "{t:?}: {meta}");
        let err = s
            .call("decompile", json!({ "at": "0x0", "decompiler": "pseudo" }))
            .await
            .expect_err("no function");
        assert_eq!(err.code.0, -32001, "{t:?}: {err:?}");
        assert!(err.message.contains("function"), "{t:?}: {}", err.message);
    }
    let _ = std::fs::remove_file(&pat);
}

#[tokio::test]
async fn pseudo_decompile_is_the_same_on_both_backends() {
    let backends = transports();
    if backends.len() < 2 {
        eprintln!("skipping: needs both backends");
        return;
    }
    let mut texts: Vec<Vec<String>> = Vec::new();
    for t in &backends {
        let s = Session::start(*t, |_| {}).await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;
        // `main`, `entry0`, and a few more of the larger functions.
        let funcs = s.items("list_functions", json!({ "limit": 1000 })).await;
        let mut sized: Vec<(u64, u64)> = funcs
            .iter()
            .filter_map(|f| Some((f["size"].as_u64()?, f["offset"].as_u64()?)))
            .collect();
        sized.sort_unstable_by(|a, b| b.cmp(a));
        let mut at: Vec<String> = vec!["main".into(), "entry0".into()];
        at.extend(sized.iter().take(3).map(|(_, o)| format!("0x{o:x}")));
        let mut out = Vec::new();
        for a in &at {
            let started = std::time::Instant::now();
            let r = s
                .call("decompile", json!({ "at": a, "decompiler": "pseudo" }))
                .await
                .unwrap_or_else(|e| panic!("{t:?} {a}: {e:?}"));
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "{t:?} {a}: took {:?}",
                started.elapsed()
            );
            out.push(r.content[0].as_text().unwrap().text.clone());
        }
        texts.push(out);
    }
    for (i, (a, b)) in texts[0].iter().zip(&texts[1]).enumerate() {
        assert!(!a.trim().is_empty());
        assert_eq!(a, b, "function #{i} differs between backends");
    }
}

#[tokio::test]
async fn listing_one_flag_space_leaves_the_others_visible() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok("open_file", json!({ "path": target(), "analysis": "none" }))
            .await;
        let all = s.ok("list_flags", json!({})).await["total"]
            .as_u64()
            .unwrap();
        let strings = s.ok("list_flags", json!({ "space": "strings" })).await["total"]
            .as_u64()
            .unwrap();
        assert!(strings > 0 && strings < all, "{t:?}: {strings} of {all}");
        // Before the fix, every later listing was stuck in `strings`.
        let again = s.ok("list_flags", json!({})).await["total"]
            .as_u64()
            .unwrap();
        assert_eq!(again, all, "{t:?}");

        // An unknown space is empty and is not created.
        let none = s.ok("list_flags", json!({ "space": "nosuchspace" })).await;
        assert_eq!(none["total"], 0, "{t:?}");
        let spaces = s.items("flag_spaces", json!({})).await;
        assert!(
            !spaces.iter().any(|sp| sp["name"] == "nosuchspace"),
            "{t:?}: {spaces:?}"
        );
    }
}

#[tokio::test]
async fn annotations_change_the_analysis() {
    for t in transports() {
        let s = Session::start(t, |c| c.allow_write = true).await;
        // Annotating needs no write-mode file.
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;

        let r = s
            .ok(
                "rename_function",
                json!({ "at": "main", "name": "parse_args" }),
            )
            .await;
        assert_eq!(r["previous_name"], "main", "{t:?}: {r}");
        assert_eq!(r["name"], "parse_args", "{t:?}: {r}");
        let info = s
            .items("function_info", json!({ "at": "parse_args" }))
            .await;
        assert_eq!(info[0]["name"], "parse_args", "{t:?}");

        let r = s
            .ok(
                "rename_variable",
                json!({ "at": "parse_args", "old_name": "argc", "new_name": "nargs" }),
            )
            .await;
        assert_eq!(r["new_name"], "nargs", "{t:?}");
        let vars = s
            .ok("function_variables", json!({ "at": "parse_args" }))
            .await;
        assert!(vars.to_string().contains("\"nargs\""), "{t:?}: {vars}");
        let err = s
            .call(
                "rename_variable",
                json!({ "at": "parse_args", "old_name": "nosuchvar", "new_name": "x" }),
            )
            .await
            .expect_err("unknown variable");
        // Before Rizin 0.10, `afvn` reports success here, only logging the
        // error.
        assert!(err.message.contains("nosuchvar"), "{t:?}: {}", err.message);

        // Comments keep shell metacharacters verbatim.
        let text = "checks argv; see @0x10 | \"quoted\" $(x)";
        let r = s
            .ok(
                "set_comment",
                json!({ "address": "parse_args", "text": text }),
            )
            .await;
        assert_eq!(r["comment"], text, "{t:?}");
        let r = s
            .ok(
                "set_comment",
                json!({ "address": "parse_args", "text": "more", "append": true }),
            )
            .await;
        assert_eq!(r["comment"], format!("{text} more"), "{t:?}");
        let r = s
            .ok(
                "set_comment",
                json!({ "address": "parse_args", "text": "fresh" }),
            )
            .await;
        assert_eq!(r["comment"], "fresh", "{t:?}");
        s.ok("remove_comment", json!({ "address": "parse_args" }))
            .await;

        // A flag becomes a usable location, and is gone once removed.
        let r = s
            .ok(
                "set_flag",
                json!({ "name": "mcp.marker", "address": "parse_args", "size": 16 }),
            )
            .await;
        assert_eq!(
            r["at"],
            s.ok("seek", json!({ "address": "parse_args" })).await["offset"]
        );
        s.ok("read_bytes", json!({ "at": "mcp.marker", "count": 4 }))
            .await;
        s.ok("remove_flag", json!({ "name": "mcp.marker" })).await;
        assert!(
            s.call("remove_flag", json!({ "name": "mcp.marker" }))
                .await
                .is_err(),
            "{t:?}: removing an unknown flag must fail"
        );

        let sig = s
            .ok(
                "set_function_signature",
                json!({ "at": "parse_args", "signature": "int parse_args(int nargs, char **args)" }),
            )
            .await;
        assert_eq!(sig["ret"], "int", "{t:?}: {sig}");
        assert_eq!(sig["args"][1]["name"], "args", "{t:?}: {sig}");
    }
}

#[tokio::test]
async fn work_can_be_exported_and_saved() {
    let tmp = std::env::temp_dir();
    let id = std::process::id();
    for t in transports() {
        let script = tmp.join(format!("rizin-mcp-{id}-{t:?}.rz"));
        let project = tmp.join(format!("rizin-mcp-{id}-{t:?}.rzdb"));
        let s = Session::start(t, |c| c.allow_write = true).await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;
        s.ok(
            "rename_function",
            json!({ "at": "main", "name": "entry_logic" }),
        )
        .await;
        s.ok(
            "set_comment",
            json!({ "address": "entry_logic", "text": "parses; argv @ start" }),
        )
        .await;
        s.ok(
            "set_flag",
            json!({ "name": "mcp.mark", "address": "entry0" }),
        )
        .await;
        let saved = s
            .ok("save_project", json!({ "path": project.to_string_lossy() }))
            .await;
        assert!(saved["bytes"].as_u64().unwrap() > 0, "{t:?}");

        // The journal survives closing the file.
        s.ok("close_file", json!({})).await;
        let export = s.ok("export_annotations", json!({})).await;
        assert_eq!(export["commands"], 4, "{t:?}: {export}"); // afn, CC-, CC, f+
        std::fs::write(&script, export["script"].as_str().unwrap()).unwrap();

        // Replaying the script on a fresh analysis restores the work.
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;
        assert_eq!(s.ok("export_annotations", json!({})).await["commands"], 0);
        let r = s
            .call(
                "command",
                json!({ "command": format!(". {}", script.to_string_lossy()) }),
            )
            .await
            .expect("replay");
        assert_ne!(r.is_error, Some(true), "{t:?}: {r:?}");
        let info = s
            .items("function_info", json!({ "at": "entry_logic" }))
            .await;
        assert_eq!(info[0]["name"], "entry_logic", "{t:?}");
        let c = s
            .call("command", json!({ "command": "CC. @ entry_logic" }))
            .await
            .expect("CC.");
        assert_eq!(
            c.content[0].as_text().unwrap().text.trim(),
            "parses; argv @ start",
            "{t:?}"
        );
        s.ok("seek", json!({ "address": "mcp.mark" })).await;

        // The project reopens in rizin with the renamed function.
        if pipe_available() {
            let out = std::process::Command::new(rizin_binary())
                .args(["-q", "-p"])
                .arg(&project)
                .args(["-c", "afl~entry_logic"])
                .output()
                .expect("rizin -p");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("entry_logic"), "{t:?}: {stdout:?}");
        }
        let _ = std::fs::remove_file(&script);
        let _ = std::fs::remove_file(&project);
    }
}

#[tokio::test]
async fn function_summary_aggregates_in_one_call() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;
        let started = std::time::Instant::now();
        let r = s
            .ok("function_summary", json!({ "at": "main", "max_items": 5 }))
            .await;
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "{t:?}: {:?}",
            started.elapsed()
        );
        assert_eq!(r["name"], "main", "{t:?}: {r}");
        assert!(r["signature"].as_str().unwrap().contains("main"), "{t:?}");
        assert!(r["blocks"].as_u64().unwrap() > 1, "{t:?}");
        for list in ["callers", "callees", "strings"] {
            let items = r[list]["items"].as_array().unwrap();
            assert!(items.len() <= 5, "{t:?}: {list}");
            assert!(
                r[list]["total"].as_u64().unwrap() >= items.len() as u64,
                "{t:?}: {list}"
            );
        }
        assert!(
            r["callees"]["total"].as_u64().unwrap() > 5,
            "{t:?}: main calls many functions"
        );
        assert!(
            !r["callees"]["items"][0]["name"]
                .as_str()
                .unwrap()
                .is_empty(),
            "{t:?}"
        );
        // The strings come from the string table, not from re-guessing the
        // encoding at the reference (which turned ASCII into UTF-16 garbage).
        let strings: Vec<&str> = r["strings"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["string"].as_str().unwrap())
            .collect();
        assert!(strings.iter().any(|s| !s.is_empty()), "{t:?}: {strings:?}");
        assert!(strings.iter().all(|s| s.is_ascii()), "{t:?}: {strings:?}");
        let decs = s.ok("decompilers", json!({})).await;
        let expected_engine = if decs["ghidra"] == true {
            "ghidra"
        } else if decs["jsdec"] == true {
            "jsdec"
        } else {
            "pseudo"
        };
        let snippet = &r["decompiled"];
        assert_eq!(snippet["engine"], expected_engine, "{t:?}: {snippet}");
        assert!(snippet["text"].as_str().unwrap().lines().count() <= 30);
        assert!(snippet["total_lines"].as_u64().unwrap() > 30, "{t:?}");

        let err = s
            .call("function_summary", json!({ "at": "0x0" }))
            .await
            .expect_err("no function");
        assert!(
            err.message.contains("no function"),
            "{t:?}: {}",
            err.message
        );
    }
}

#[tokio::test]
async fn samples_can_be_sent_as_data() {
    use base64::Engine as _;
    let elf = std::fs::read(target()).expect("read target");
    let b64 = base64::engine::general_purpose::STANDARD.encode(&elf);
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        let info = s
            .ok(
                "open_data",
                json!({ "data": b64, "name": "sample.elf", "analysis": "none" }),
            )
            .await;
        let path = info["file"].as_str().unwrap().to_string();
        assert!(path.ends_with("-sample.elf"), "{t:?}: {path}");
        assert!(std::path::Path::new(&path).exists(), "{t:?}");
        let bin = s.ok("binary_info", json!({})).await;
        assert_eq!(bin["core"]["size"], elf.len(), "{t:?}");
        // The copy goes away with the session.
        s.ok("close_file", json!({})).await;
        assert!(!std::path::Path::new(&path).exists(), "{t:?}: {path} left");

        // Hex works too: `nop; nop; ret` on a raw blob.
        let blob = s
            .ok(
                "open_data",
                json!({ "data": "9090c3", "encoding": "hex", "analysis": "none" }),
            )
            .await;
        assert_eq!(blob["info"]["core"]["size"], 3, "{t:?}: {blob}");
        let err = s
            .call("open_data", json!({ "data": "not base64!" }))
            .await
            .expect_err("bad base64");
        assert_eq!(err.code.0, -32602, "{t:?}");

        // 0xff bytes that are there do not decode, but are listed: only
        // unmapped memory is refused.
        s.ok(
            "open_data",
            json!({ "data": "ffffffff", "encoding": "hex", "analysis": "none" }),
        )
        .await;
        let ops = s
            .items("disassemble", json!({ "at": "0x0", "count": 2 }))
            .await;
        assert_eq!(ops[0]["opcode"], "invalid", "{t:?}: {ops:?}");
        assert_eq!(ops[0]["bytes"], "ff", "{t:?}: {ops:?}");
    }
}

#[tokio::test]
async fn optional_components_explain_themselves() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;
        // Without a sigdb, the listing and the apply tool say how to get one,
        // though `Fa` fails there since Rizin 0.10.
        let list = s.ok("flirt_list", json!({})).await;
        if list["total"] == 0 {
            assert!(
                list["hint"].as_str().unwrap().contains("install_sigdb"),
                "{t:?}: {list}"
            );
            for args in [json!({}), json!({ "filter": "zlib" })] {
                let r = s.ok("flirt_apply_sigdb", args).await;
                assert_eq!(r["matched_functions"], 0, "{t:?}: {r}");
                assert_eq!(r["signature_files"], json!([]), "{t:?}: {r}");
                assert!(
                    r["hint"].as_str().unwrap().contains("install_sigdb"),
                    "{t:?}: {r}"
                );
            }
        }
        let d = s.ok("decompilers", json!({})).await;
        assert_eq!(d["pseudo"], true);
        if d["ghidra"] == false || d["jsdec"] == false {
            assert!(d["hint"].as_str().unwrap().contains("rz-pm"), "{t:?}: {d}");
            assert!(!d["plugin_dir"].as_str().unwrap().is_empty(), "{t:?}");
        }
    }

    // A sigdb given with --sigdb is used (RIZIN_MCP_TEST_SIGDB: a clone of
    // rizinorg/sigdb).
    let Ok(sigdb) = std::env::var("RIZIN_MCP_TEST_SIGDB") else {
        eprintln!("skipping the --sigdb part: RIZIN_MCP_TEST_SIGDB is not set");
        return;
    };
    for t in transports() {
        let s = Session::start(t, |c| c.sigdb_path = Some(sigdb.clone())).await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;
        let list = s
            .call("flirt_list", json!({ "limit": 5 }))
            .await
            .expect("flirt_list");
        match list.structured_content {
            Some(sc) => {
                assert!(sc["total"].as_u64().unwrap() > 0, "{t:?}: {sc}");
                assert!(sc.get("hint").is_none());
            }
            // Before Rizin 0.10: the `Fl` table.
            None => {
                let text = &list.content[0].as_text().unwrap().text;
                assert!(text.contains("fedora-zlib"), "{t:?}: {text}");
            }
        }
        let applied = s
            .ok(
                "flirt_apply_sigdb",
                json!({ "filter": "elf/x86/64/fedora-zlib" }),
            )
            .await;
        assert_eq!(
            applied["signature_files"][0], "elf/x86/64/fedora-zlib.sig",
            "{t:?}: {applied}"
        );
        // No file matches this filter: since Rizin 0.10 an error naming it,
        // before only nothing applied. Either way, no hint.
        match s
            .call("flirt_apply_sigdb", json!({ "filter": "x86@64;px" }))
            .await
        {
            Err(err) => assert!(
                err.message
                    .contains("No signature file found in the sigdb for 'x86@64;px'"),
                "{t:?}: {err:?}"
            ),
            Ok(r) => {
                let r = r.structured_content.expect("structured content");
                assert_eq!(r["matched_functions"], 0, "{t:?}: {r}");
                assert_eq!(r["signature_files"], json!([]), "{t:?}: {r}");
                assert!(r.get("hint").is_none(), "{t:?}: {r}");
            }
        }
    }
}

#[tokio::test]
async fn security_hardening_and_resource_bounds() {
    let base = std::env::temp_dir().join(format!("rizin-mcp-sec-test-{}", std::process::id()));
    let allowed = base.join("allowed");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&allowed).unwrap();

    // Benign synthetic binary with 120 ASCII strings (~4.5 KiB).
    let mut strings_blob = Vec::new();
    for i in 0..120 {
        strings_blob.extend_from_slice(
            format!("BENIGN_SAMPLE_STRING_ITEM_{i:04}_PADDING_DATA\0").as_bytes(),
        );
    }
    let sample = allowed.join("sample_strings.bin");
    std::fs::write(&sample, &strings_blob).unwrap();

    let space_file = allowed.join("benign file with spaces.bin");
    let mut space_blob = strings_blob.clone();
    space_blob[0] = b'X';
    std::fs::write(&space_file, &space_blob).unwrap();

    let injected_rzdb = base.join("injected.rzdb");

    for t in transports() {
        let s = Session::start(t, |c| {
            c.allow_raw = false;
            c.allow_write = false;
            c.allow_debug = false;
            c.max_output_bytes = 512;
        })
        .await;

        s.ok(
            "open_file",
            json!({ "path": sample.to_string_lossy(), "analysis": "none" }),
        )
        .await;

        // 1a. Quoted path prevents Rizin `$(...)` command substitution in `Fd`.
        let payload = format!("$(Ps {})", injected_rzdb.display());
        assert!(
            s.call("flirt_dump", json!({ "path": payload }))
                .await
                .is_err(),
            "{t:?}: nonexistent literal path must fail"
        );
        assert!(
            !injected_rzdb.exists(),
            "{t:?}: $(Ps ...) must not execute via flirt_dump"
        );

        // 1b. Valid filesystem paths with spaces work in `compare_file`.
        let cmp = s
            .ok(
                "compare_file",
                json!({ "path": space_file.to_string_lossy(), "at": "0x0" }),
            )
            .await;
        assert!(
            !cmp["diff_bytes"].as_array().expect("diff_bytes").is_empty(),
            "{t:?}: {cmp}"
        );

        // 2. `read_resource` honors `max_output_bytes`.
        let rr = s
            .client
            .read_resource(ReadResourceRequestParams::new("rizin://strings"))
            .await
            .expect("read_resource");
        let text = match &rr.contents[0] {
            rmcp::model::ResourceContents::TextResourceContents { text, .. } => text.as_str(),
            other => panic!("{t:?}: expected text resource, got {other:?}"),
        };
        assert!(
            text.len() <= 512 + 256,
            "{t:?}: rizin://strings exceeded budget: {} bytes",
            text.len()
        );
        let parsed: Value = serde_json::from_str(text).expect("valid json");
        assert_eq!(parsed["truncated"], true, "{t:?}: {parsed}");

        // 3. Debug and network URIs are blocked under --no-raw / without --allow-debug.
        for blocked_uri in [
            "dbg:///usr/bin/true",
            "self://",
            "http://127.0.0.1:1/benign",
        ] {
            let err = s
                .call(
                    "open_file",
                    json!({ "path": blocked_uri, "analysis": "none" }),
                )
                .await
                .expect_err(blocked_uri);
            assert_eq!(err.code.0, -32602, "{t:?} {blocked_uri}: {err:?}");
            assert!(
                err.message.contains("operation not permitted"),
                "{t:?} {blocked_uri}: {}",
                err.message
            );
        }
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn allowed_root_containment_and_concurrent_open() {
    let base =
        std::env::temp_dir().join(format!("rizin-mcp-root-conc-test-{}", std::process::id()));
    let allowed = base.join("allowed");
    let outside = base.join("outside");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let sample = allowed.join("sample.bin");
    std::fs::write(&sample, b"BENIGN_ALLOWED_SAMPLE\0").unwrap();
    let outside_file = outside.join("outside_benign.bin");
    std::fs::write(&outside_file, b"BENIGN_OUTSIDE_FILE\0").unwrap();

    for t in transports() {
        // `--allowed-root` confines open_file, file://, compare_file, flirt_*, save_project.
        let confined = Session::start(t, |c| {
            c.allow_raw = false;
            c.allow_write = true;
            c.allowed_roots = vec![allowed.clone()];
        })
        .await;
        confined
            .ok(
                "open_file",
                json!({ "path": sample.to_string_lossy(), "analysis": "none" }),
            )
            .await;

        // Saving a project inside --allowed-root (with spaces in name) succeeds;
        // saving or creating FLIRT outside --allowed-root is rejected.
        let inside_proj = allowed.join("my project.rzdb");
        let saved = confined
            .ok(
                "save_project",
                json!({ "path": inside_proj.to_string_lossy() }),
            )
            .await;
        assert!(saved["bytes"].as_u64().unwrap() > 0, "{t:?}: {saved}");
        assert!(inside_proj.exists(), "{t:?}");

        // Non-`.rzdb` project paths are rejected even inside --allowed-root.
        for bad_proj in [
            allowed.join("not_a_project.txt"),
            allowed.join(".rzdb"),
            allowed.join("dir.rzdb/"),
        ] {
            let err = confined
                .call(
                    "save_project",
                    json!({ "path": bad_proj.to_string_lossy() }),
                )
                .await
                .expect_err("non-.rzdb save_project");
            assert_eq!(err.code.0, -32602, "{t:?} {bad_proj:?}: {err:?}");
            assert!(
                err.message.contains(".rzdb"),
                "{t:?} {bad_proj:?}: {}",
                err.message
            );
        }

        for (tool, args) in [
            (
                "open_file",
                json!({ "path": outside_file.to_string_lossy(), "analysis": "none" }),
            ),
            (
                "open_file",
                json!({ "path": format!("file://{}", outside_file.display()), "analysis": "none" }),
            ),
            (
                "compare_file",
                json!({ "path": outside_file.to_string_lossy(), "at": "0x0" }),
            ),
            (
                "flirt_dump",
                json!({ "path": outside_file.to_string_lossy() }),
            ),
            (
                "flirt_apply",
                json!({ "path": outside.join("*.pat").to_string_lossy() }),
            ),
            (
                "flirt_create",
                json!({ "path": outside.join("out.pat").to_string_lossy() }),
            ),
            (
                "save_project",
                json!({ "path": outside.join("out.rzdb").to_string_lossy() }),
            ),
        ] {
            let err = confined.call(tool, args).await.expect_err(tool);
            assert_eq!(err.code.0, -32602, "{t:?} {tool}: {err:?}");
            assert!(
                err.message.contains("operation not permitted"),
                "{t:?} {tool}: {}",
                err.message
            );
        }

        // Concurrent open_file calls serialize cleanly on both Api and Pipe.
        let (r1, r2, r3) = tokio::join!(
            confined.ok(
                "open_file",
                json!({ "path": "malloc://16", "analysis": "none" })
            ),
            confined.ok(
                "open_file",
                json!({ "path": "malloc://32", "analysis": "none" })
            ),
            confined.ok(
                "open_file",
                json!({ "path": "malloc://64", "analysis": "none" })
            ),
        );
        for r in [r1, r2, r3] {
            assert!(
                r["file"].as_str().unwrap().starts_with("malloc://"),
                "{t:?}: {r}"
            );
        }
        let info = confined.ok("session_info", json!({})).await;
        assert_eq!(info["session"]["open"], true, "{t:?}: {info}");
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn multi_session_pool_and_routing() {
    let base = std::env::temp_dir().join(format!("rizin-mcp-pool-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let bin_a = base.join("bin_a.bin");
    let bin_b = base.join("bin_b.bin");
    std::fs::write(&bin_a, b"\x55\x48\x89\xe5\x90\x5d\xc3\x00AAAAAAAA").unwrap();
    std::fs::write(&bin_b, b"\x55\x48\x89\xe5\x90\x5d\xc3\x00BBBBBBBB").unwrap();

    for t in transports() {
        let s = Session::start(t, |c| {
            c.allow_write = true;
            c.max_sessions = 2;
        })
        .await;

        let o1 = s
            .ok(
                "open_file",
                json!({
                    "path": bin_a.to_string_lossy(),
                    "analysis": "none"
                }),
            )
            .await;
        let sid_a = o1["session_id"].as_str().unwrap().to_string();

        s.ok(
            "set_flag",
            json!({ "name": "mcp.multi_marker", "address": "0x0", "session_id": sid_a }),
        )
        .await;

        // Guarded tools, export_annotations, and analyze(none) reject unknown session_id.
        for (tool, args) in [
            (
                "set_flag",
                json!({ "name": "mcp.bad", "address": "0x0", "session_id": "s999" }),
            ),
            ("export_annotations", json!({ "session_id": "s999" })),
            ("analyze", json!({ "level": "none", "session_id": "s999" })),
        ] {
            let err = s.call(tool, args).await.expect_err(tool);
            assert!(
                err.message.contains("unknown session_id"),
                "{t:?} {tool}: {}",
                err.message
            );
        }

        // Opening a second concurrent session works on Pipe and is rejected on Api.
        let second = s
            .call(
                "open_file",
                json!({
                    "path": bin_b.to_string_lossy(),
                    "analysis": "none",
                    "new_session": true
                }),
            )
            .await;

        match t {
            Transport::Api => {
                let err = second.expect_err("api backend must reject 2nd concurrent core");
                assert_eq!(err.code.0, -32602, "{err:?}");
                assert!(err.message.contains("--transport pipe"), "{}", err.message);
            }
            Transport::Pipe | Transport::Rpc => {
                let o_b = second
                    .expect("pipe opens 2nd session")
                    .structured_content
                    .unwrap();
                let sid_b = o_b["session_id"].as_str().unwrap().to_string();
                assert_ne!(sid_b, sid_a);

                let listed = s.ok("list_sessions", json!({})).await;
                assert_eq!(listed["total"], 2, "{listed}");
                assert_eq!(listed["max_sessions"], 2, "{listed}");

                // Targeting each session_id returns that session's distinct bytes + resources.
                let (bytes_a, bytes_b) = tokio::join!(
                    s.ok(
                        "read_bytes",
                        json!({ "at": "0x8", "count": 4, "session_id": sid_a })
                    ),
                    s.ok(
                        "read_bytes",
                        json!({ "at": "0x8", "count": 4, "session_id": sid_b })
                    ),
                );
                assert_eq!(bytes_a["data"], "41414141");
                assert_eq!(bytes_b["data"], "42424242");

                // Zero-argument tool accepts session_id cleanly.
                let bi_b = s.ok("binary_info", json!({ "session_id": sid_b })).await;
                assert!(
                    bi_b["core"]["file"]
                        .as_str()
                        .unwrap()
                        .ends_with("bin_b.bin"),
                    "{bi_b}"
                );

                // Resource URI `?session_id=...` targets the chosen session.
                let rr = s
                    .client
                    .read_resource(ReadResourceRequestParams::new(format!(
                        "rizin://info?session_id={sid_b}"
                    )))
                    .await
                    .expect("resource with session_id");
                let text = match &rr.contents[0] {
                    rmcp::model::ResourceContents::TextResourceContents { text, .. } => text,
                    other => panic!("expected text resource, got {other:?}"),
                };
                assert!(text.contains("bin_b.bin"), "{text}");

                // Per-session export_annotations stays isolated across concurrent sessions.
                let ann_a = s
                    .ok("export_annotations", json!({ "session_id": sid_a }))
                    .await;
                let ann_b = s
                    .ok("export_annotations", json!({ "session_id": sid_b }))
                    .await;
                assert!(
                    ann_a["script"]
                        .as_str()
                        .unwrap()
                        .contains("mcp.multi_marker"),
                    "{ann_a}"
                );
                assert_eq!(ann_b["commands"], 0, "{ann_b}");

                // max_sessions == 2 blocks a 3rd concurrent session.
                let err = s
                    .call(
                        "open_file",
                        json!({ "path": "malloc://16", "analysis": "none", "new_session": true }),
                    )
                    .await
                    .expect_err("max_sessions limit");
                assert!(
                    err.message.contains("maximum concurrent sessions"),
                    "{}",
                    err.message
                );

                let cb = s.ok("close_file", json!({ "session_id": sid_b })).await;
                assert_eq!(cb["closed"], true, "{cb}");
            }
        }

        let ca = s.ok("close_file", json!({ "session_id": sid_a })).await;
        assert_eq!(ca["closed"], true, "{t:?}: {ca}");
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn project_reopen_and_binding() {
    let base = std::env::temp_dir().join(format!("rizin-mcp-proj-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let bin_a = base.join("bin_a.bin");
    let proj_a = base.join("bin a.rzdb");
    std::fs::write(&bin_a, b"\x55\x48\x89\xe5\x90\x5d\xc3\x00AAAAAAAA").unwrap();

    for t in transports() {
        let _ = std::fs::remove_file(&proj_a);
        let s = Session::start(t, |c| {
            c.allow_write = true;
        })
        .await;

        // close_file(save=true) without a bound project is rejected.
        s.ok(
            "open_file",
            json!({ "path": bin_a.to_string_lossy(), "analysis": "none" }),
        )
        .await;
        let err = s
            .call("close_file", json!({ "save": true }))
            .await
            .expect_err("close save=true without bound project");
        assert_eq!(err.code.0, -32602, "{t:?}: {err:?}");

        // Open with a bound project path, annotate, save omitting `path`, and close with save=true.
        let o1 = s
            .ok(
                "open_file",
                json!({
                    "path": bin_a.to_string_lossy(),
                    "project": proj_a.to_string_lossy(),
                    "analysis": "none"
                }),
            )
            .await;
        let sid_a = o1["session_id"].as_str().unwrap().to_string();

        s.ok(
            "set_flag",
            json!({ "name": "mcp.proj_marker", "address": "0x0", "session_id": sid_a }),
        )
        .await;
        let saved = s.ok("save_project", json!({ "session_id": sid_a })).await;
        assert!(saved["bytes"].as_u64().unwrap() > 0, "{t:?}: {saved}");
        assert!(proj_a.exists(), "{t:?}");

        let c = s
            .ok("close_file", json!({ "session_id": sid_a, "save": true }))
            .await;
        assert_eq!(c["closed"], true, "{t:?}: {c}");
        assert_eq!(c["saved_project"], proj_a.to_string_lossy().as_ref());

        // Reopen via `path: "-"` + `project` and confirm the saved flag persisted
        // and the session reports the project's underlying file.
        let reopened = s
            .ok(
                "open_file",
                json!({
                    "path": "-",
                    "project": proj_a.to_string_lossy()
                }),
            )
            .await;
        assert!(
            reopened["file"].as_str().unwrap().ends_with("bin_a.bin"),
            "{t:?}: {reopened}"
        );
        let seek = s.ok("seek", json!({ "address": "mcp.proj_marker" })).await;
        assert_eq!(seek["offset"], "0x0", "{t:?}: {seek}");

        // Non-`.rzdb` `project` path is rejected by `open_file`.
        let err = s
            .call(
                "open_file",
                json!({
                    "path": bin_a.to_string_lossy(),
                    "project": base.join("not_a_project.txt").to_string_lossy()
                }),
            )
            .await
            .expect_err("non-.rzdb open_file project");
        assert_eq!(err.code.0, -32602, "{t:?}: {err:?}");
        assert!(err.message.contains(".rzdb"), "{t:?}: {}", err.message);
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn session_leases_and_reuse() {
    let base = std::env::temp_dir().join(format!("rizin-mcp-lease-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let bin_a = base.join("bin_a.bin");
    let bin_b = base.join("bin_b.bin");
    let proj_a = base.join("bin_a.rzdb");
    let proj_a2 = base.join("bin_a_v2.rzdb");
    std::fs::write(&bin_a, b"\x55\x48\x89\xe5\x90\x5d\xc3\x00AAAAAAAA").unwrap();
    std::fs::write(&bin_b, b"\x55\x48\x89\xe5\x90\x5d\xc3\x00BBBBBBBB").unwrap();

    for t in transports() {
        let _ = std::fs::remove_file(&proj_a);
        let _ = std::fs::remove_file(&proj_a2);
        let s = Session::start(t, |c| {
            c.allow_write = true;
            c.max_sessions = 2;
        })
        .await;

        let o1 = s
            .ok(
                "open_file",
                json!({
                    "path": bin_a.to_string_lossy(),
                    "project": proj_a.to_string_lossy(),
                    "analysis": "none",
                    "client_id": "agent-1"
                }),
            )
            .await;
        let sid_a = o1["session_id"].as_str().unwrap().to_string();
        let lease_1 = o1["lease_id"].as_str().unwrap().to_string();
        assert_eq!(o1["lease_count"], 1, "{t:?}: {o1}");
        assert_eq!(o1["reused"], false, "{t:?}: {o1}");

        // Acquire a second refcounted lease via reuse=true.
        let o2 = s
            .ok(
                "open_file",
                json!({
                    "path": bin_a.to_string_lossy(),
                    "project": proj_a.to_string_lossy(),
                    "analysis": "none",
                    "reuse": true,
                    "client_id": "agent-2"
                }),
            )
            .await;
        let lease_2 = o2["lease_id"].as_str().unwrap().to_string();
        assert_eq!(o2["session_id"], sid_a, "{t:?}: {o2}");
        assert_eq!(o2["reused"], true, "{t:?}: {o2}");
        assert_eq!(o2["lease_count"], 2, "{t:?}: {o2}");
        assert_ne!(lease_1, lease_2);

        // Closing without lease_id when 2 leases exist is rejected unless force=true.
        let err = s
            .call("close_file", json!({ "session_id": sid_a }))
            .await
            .expect_err("multi-lease close without lease_id");
        assert_eq!(err.code.0, -32602, "{t:?}: {err:?}");

        // Replacing a multi-lease active session via default open_file is rejected.
        let err = s
            .call(
                "open_file",
                json!({ "path": bin_b.to_string_lossy(), "analysis": "none" }),
            )
            .await
            .expect_err("replacing multi-lease active session");
        assert_eq!(err.code.0, -32602, "{t:?}: {err:?}");
        assert!(
            err.message.contains("active leases"),
            "{t:?}: {}",
            err.message
        );

        // Unknown lease_id is rejected before tearing down the session.
        let err = s
            .call(
                "close_file",
                json!({ "session_id": sid_a, "lease_id": "l999999" }),
            )
            .await
            .expect_err("unknown lease_id");
        assert_eq!(err.code.0, -32602, "{t:?}: {err:?}");

        // Releasing lease_1 keeps the session warm with remaining_leases == 1.
        let c1 = s
            .ok(
                "close_file",
                json!({ "session_id": sid_a, "lease_id": lease_1 }),
            )
            .await;
        assert_eq!(c1["closed"], false, "{t:?}: {c1}");
        assert_eq!(c1["remaining_leases"], 1, "{t:?}: {c1}");

        // Binding a new project via save_project updates the reuse key.
        s.ok(
            "save_project",
            json!({ "session_id": sid_a, "path": proj_a2.to_string_lossy() }),
        )
        .await;
        let reused_after_save = s
            .ok(
                "open_file",
                json!({
                    "path": bin_a.to_string_lossy(),
                    "project": proj_a2.to_string_lossy(),
                    "reuse": true
                }),
            )
            .await;
        assert_eq!(
            reused_after_save["reused"], true,
            "{t:?}: {reused_after_save}"
        );
        assert_eq!(
            reused_after_save["session_id"], sid_a,
            "{t:?}: {reused_after_save}"
        );
        assert_eq!(
            reused_after_save["lease_count"], 2,
            "{t:?}: {reused_after_save}"
        );

        // force=true tears down even when multiple leases remain.
        let cf = s
            .ok("close_file", json!({ "session_id": sid_a, "force": true }))
            .await;
        assert_eq!(cf["closed"], true, "{t:?}: {cf}");
        assert_eq!(cf["remaining_leases"], 0, "{t:?}: {cf}");
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn reference_tool_searches_live_command_tree() {
    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok("open_file", json!({ "path": "-", "analysis": "none" }))
            .await;

        // Check whether this Rizin supports `?+j` (0.10+).
        match s
            .call("reference", json!({ "query": "pdf", "limit": 10 }))
            .await
        {
            Ok(r) => {
                let sc = r.structured_content.expect("structured");
                let items = sc["items"].as_array().expect("items");
                assert!(!items.is_empty(), "{t:?}: {sc}");
                assert_eq!(items[0]["cmd"], "pdf", "{t:?}: {items:?}");

                // Second call hits the per-session cache cleanly.
                let flirt = s
                    .items("reference", json!({ "query": "flirt", "limit": 20 }))
                    .await;
                assert!(
                    flirt
                        .iter()
                        .any(|e| { e["cmd"].as_str().is_some_and(|c| c.starts_with('F')) }),
                    "{t:?}: {flirt:?}"
                );

                // Empty query is rejected.
                let err = s
                    .call("reference", json!({ "query": "   " }))
                    .await
                    .expect_err("empty query");
                assert_eq!(err.code.0, -32602, "{t:?}: {err:?}");
            }
            Err(err) => {
                // Rizin < 0.10 lacks `?+j` and reports a clear capability hint.
                assert!(
                    err.message.contains("0.10"),
                    "{t:?}: unexpected error: {}",
                    err.message
                );
            }
        }
    }
}

#[tokio::test]
async fn agentic_config_and_rizinrc_survive_project_reload() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rizin-mcp-rc-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let rc_path = dir.join("custom.rizinrc");
    let proj_path = dir.join("proj.rzdb");
    let bin_path = dir.join("sample.bin");
    std::fs::write(&rc_path, "e asm.cmt.col=55\n").expect("write rizinrc");
    std::fs::write(&bin_path, [0x90u8; 32]).expect("write sample");

    for t in transports() {
        let rc_clone = rc_path.clone();
        let s = Session::start(t, move |c| {
            c.allow_write = true;
            c.rizinrc = Some(rc_clone);
        })
        .await;
        s.ok(
            "open_file",
            json!({ "path": bin_path.to_string_lossy(), "analysis": "none" }),
        )
        .await;

        let check_eval = |k: &'static str, expected: &'static str| {
            let s = &s;
            async move {
                let r = s
                    .call("command", json!({ "command": format!("e {k}") }))
                    .await
                    .expect("eval");
                let got = r.content[0].as_text().unwrap().text.trim().to_string();
                assert_eq!(got, expected, "{t:?}: e {k}");
            }
        };
        check_eval("scr.color", "0").await;
        check_eval("asm.lines", "false").await;
        check_eval("asm.bytes", "false").await;
        check_eval("hex.compact", "true").await;
        check_eval("bin.relocs", "true").await;
        check_eval("asm.cmt.col", "55").await;

        // Mutate a display setting, save `.rzdb`, reopen via `project`, and
        // confirm `apply_agent_config` + `--rizinrc` are restored after `Po`.
        s.call(
            "command",
            json!({ "command": "e asm.lines=true; e asm.cmt.col=20" }),
        )
        .await
        .expect("mutate");
        s.ok(
            "save_project",
            json!({ "path": proj_path.to_string_lossy() }),
        )
        .await;
        s.ok(
            "open_file",
            json!({
                "path": bin_path.to_string_lossy(),
                "project": proj_path.to_string_lossy(),
                "analysis": "none",
            }),
        )
        .await;
        check_eval("asm.lines", "false").await;
        check_eval("asm.cmt.col", "55").await;
        let _ = std::fs::remove_file(&proj_path);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn compact_text_format_and_decompile_pagination() {
    use rizin_mcp::config::OutputFormat;
    for t in transports() {
        let s = Session::start(t, |c| {
            c.default_format = OutputFormat::Text;
        })
        .await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;

        // Default text format on `disassemble`, `disassemble_function`, `hexdump`.
        let dis = s
            .call("disassemble", json!({ "at": "entry0", "count": 4 }))
            .await
            .expect("disassemble text");
        let dis_text = dis.content[0].as_text().unwrap().text.as_str();
        assert!(dis_text.contains("0x"), "{t:?}: {dis_text}");
        assert_eq!(
            dis.structured_content.as_ref().unwrap()["format"],
            "text",
            "{t:?}"
        );

        // Pick a real analyzed function dynamically (stripped Debian/gLinux
        // glibc 2.34+ binaries without endbr64 do not always get a `main` flag).
        let funcs = s.items("list_functions", json!({ "limit": 200 })).await;
        let func_at = funcs
            .iter()
            .filter(|f| f["size"].as_u64().unwrap_or(0) >= 32)
            .max_by_key(|f| f["size"].as_u64().unwrap_or(0))
            .and_then(|f| f["offset"].as_u64())
            .map(|o| format!("0x{o:x}"))
            .unwrap_or_else(|| "entry0".to_string());

        let fdis = s
            .call(
                "disassemble_function",
                json!({ "at": func_at, "limit": 5, "format": "text" }),
            )
            .await
            .expect("disassemble_function text");
        let fdis_text = fdis.content[0].as_text().unwrap().text.as_str();
        assert!(fdis_text.contains("0x"), "{t:?}: {fdis_text}");
        assert_eq!(
            fdis.structured_content.as_ref().unwrap()["ops_page"]["returned"],
            5,
            "{t:?}"
        );

        // Explicit `format: "json"` overrides server `--default-format text`.
        let fjson = s
            .ok(
                "disassemble_function",
                json!({ "at": func_at, "limit": 3, "format": "json" }),
            )
            .await;
        assert_eq!(fjson["ops"].as_array().map(Vec::len), Some(3), "{t:?}");

        // Mid-function address slicing (`start_addr`..=`end_addr`).
        let first_op = fjson["ops"][0]["offset"].as_u64().expect("offset0");
        let second_op = fjson["ops"][1]["offset"].as_u64().expect("offset1");
        let sliced = s
            .ok(
                "disassemble_function",
                json!({
                    "at": func_at,
                    "start_addr": format!("0x{first_op:x}"),
                    "end_addr": format!("0x{second_op:x}"),
                    "format": "json",
                }),
            )
            .await;
        assert_eq!(sliced["ops"].as_array().map(Vec::len), Some(2), "{t:?}");

        // Canonical text hexdump (mapped) and rejection of fully unmapped ranges.
        let hd = s
            .call("hexdump", json!({ "at": "entry0", "count": 32 }))
            .await
            .expect("hexdump text");
        let hd_text = hd.content[0].as_text().unwrap().text.as_str();
        assert!(
            hd_text.contains('|') && hd_text.contains("0x"),
            "{t:?}: {hd_text}"
        );
        assert_eq!(
            hd.structured_content.as_ref().unwrap()["unmapped_bytes"],
            0,
            "{t:?}"
        );
        let unmapped_err = s
            .call(
                "hexdump",
                json!({ "at": "0xdeadbeef", "count": 16, "format": "text" }),
            )
            .await
            .expect_err("unmapped hexdump");
        assert!(
            unmapped_err.message.contains("nothing readable is mapped"),
            "{t:?}: {}",
            unmapped_err.message
        );

        // Paginated & prefixed decompile preserves absolute line numbers.
        let dec = s
            .call(
                "decompile",
                json!({
                    "at": func_at,
                    "decompiler": "pseudo",
                    "start_line": 2,
                    "end_line": 4,
                    "include_line_prefix": true,
                }),
            )
            .await
            .expect("decompile paged");
        let dec_text = dec.content[0].as_text().unwrap().text.as_str();
        assert!(dec_text.contains("[L:2]| "), "{t:?}: {dec_text}");
        let meta = dec.structured_content.unwrap();
        assert_eq!(meta["start_line"], 2, "{t:?}: {meta}");
        assert!(meta["total_lines"].as_u64().unwrap() >= 2, "{t:?}: {meta}");
    }
}

#[tokio::test]
async fn shellcode_triage_and_batch_tools() {
    let base = std::env::temp_dir().join(format!("rizin-mcp-pr6-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let proj = base.join("batch.rzdb");
    let script_ok = base.join("notes.rz");
    let script_bad_ext = base.join("notes.sh");
    std::fs::write(&script_ok, "f+ mcp.from_script 4 @ 0x0\n!id\n").unwrap();
    std::fs::write(&script_bad_ext, "f+ mcp.nope 4 @ 0x0\n").unwrap();

    for t in transports() {
        // 1. Raw shellcode open with arch/bits/base_addr on both Api and Pipe.
        let s = Session::start(t, |c| {
            c.allow_write = true;
            c.allow_raw = true;
        })
        .await;
        let sc = s
            .ok(
                "open_data",
                json!({
                    "data": "5589e5905dc3",
                    "encoding": "hex",
                    "name": "shellcode.bin",
                    "arch": "x86",
                    "bits": 32,
                    "base_addr": "0x10000000"
                }),
            )
            .await;
        assert_eq!(sc["analysis"], "none", "{t:?}: {sc}");
        let ops = s
            .items("disassemble", json!({ "at": "0x10000000", "count": 4 }))
            .await;
        assert!(!ops.is_empty(), "{t:?}: {ops:?}");
        assert_eq!(
            ops[0]["offset"].as_u64(),
            Some(0x1000_0000),
            "{t:?}: {ops:?}"
        );
        assert_eq!(ops[0]["opcode"], "push ebp", "{t:?}: {ops:?}");

        // 2. command_batch executes sequentially and returns structured + text results.
        let cb = s
            .ok(
                "command_batch",
                json!({ "commands": ["echo one", "echo two"], "format": "text" }),
            )
            .await;
        assert_eq!(cb["succeeded"], 2, "{t:?}: {cb}");
        assert_eq!(cb["failed"], 0, "{t:?}: {cb}");

        // 3. open_file with include_summary + bound .rzdb project, decompile_batch, annotate_batch.
        let opened = s
            .ok(
                "open_file",
                json!({
                    "path": target(),
                    "project": proj.to_string_lossy(),
                    "analysis": "basic",
                    "include_summary": true
                }),
            )
            .await;
        let summary = &opened["summary"];
        assert!(
            summary["counts"]["sections"].as_u64().unwrap() > 0,
            "{t:?}: {summary}"
        );
        assert!(
            !summary["top_functions"].as_array().unwrap().is_empty(),
            "{t:?}: {summary}"
        );

        let top_funcs = summary["top_functions"].as_array().unwrap();
        let batch_addrs: Vec<String> = top_funcs
            .iter()
            .take(2)
            .filter_map(|f| f["addr"].as_str().map(str::to_string))
            .collect();
        let db = s
            .ok(
                "decompile_batch",
                json!({
                    "addresses": batch_addrs,
                    "decompiler": "pseudo",
                    "max_lines_per_func": 20,
                    "format": "text"
                }),
            )
            .await;
        assert_eq!(db["decompiled_count"], batch_addrs.len(), "{t:?}: {db}");

        // Reject >8 addresses in decompile_batch.
        let too_many: Vec<&str> = vec!["0x0"; 9];
        assert!(
            s.call("decompile_batch", json!({ "addresses": too_many }))
                .await
                .is_err()
        );

        // annotate_batch applies comments + flags + saves bound .rzdb.
        let ann = s
            .ok(
                "annotate_batch",
                json!({
                    "comments": [{ "address": batch_addrs[0], "text": "batch; comment @ ok" }],
                    "flags": [{ "address": batch_addrs[0], "name": "mcp.batch_flag", "size": 8 }],
                    "save": true
                }),
            )
            .await;
        assert_eq!(ann["applied"], 2, "{t:?}: {ann}");
        assert_eq!(ann["saved"], true, "{t:?}: {ann}");
        assert!(ann["rzdb_size_bytes"].as_u64().unwrap() > 0, "{t:?}: {ann}");

        // Non-`.rz` script path is rejected.
        let bad_sc = s
            .call(
                "annotate_batch",
                json!({ "rz_script_path": script_bad_ext.to_string_lossy() }),
            )
            .await
            .expect_err("non-.rz script");
        assert_eq!(bad_sc.code.0, -32602, "{t:?}: {bad_sc:?}");
    }

    // 4. Under --no-raw, command_batch is refused and shell lines in rz_script_path are blocked.
    for t in transports() {
        let locked = Session::start(t, |c| {
            c.allow_raw = false;
            c.allow_write = true;
            c.allowed_roots = vec![base.clone()];
        })
        .await;
        assert!(
            locked
                .call("command_batch", json!({ "commands": ["echo hi"] }))
                .await
                .is_err()
        );
        locked
            .ok(
                "open_file",
                json!({ "path": "malloc://64", "analysis": "none" }),
            )
            .await;
        let ann = locked
            .ok(
                "annotate_batch",
                json!({ "rz_script_path": script_ok.to_string_lossy() }),
            )
            .await;
        assert_eq!(ann["applied"], 1, "{t:?}: {ann}");
        assert_eq!(ann["failed"], 1, "{t:?}: {ann}");
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn view_memory_and_search_memory_modes() {
    // Synthetic blob containing:
    //  - 0x00: x86-64 `push rbp; mov rbp, rsp; nop; pop rbp; ret`
    //  - 0x10: ASCII string "BENIGN_FIND_ME\0"
    //  - 0x20: UTF-16LE "WIDE_TAG\0"
    //  - 0x40: XOR-0x5A encoded "SECRET_XOR_STR"
    //  - 0x60: ChaCha20 sigma "expand 32-byte k"
    //  - 0x80: 4-byte LE immediate 0x1337c0de
    let mut blob = vec![0u8; 0x100];
    blob[0x00..0x07].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x90, 0x5d, 0xc3]);
    blob[0x10..0x1f].copy_from_slice(b"BENIGN_FIND_ME\0");
    let wide: Vec<u8> = "WIDE_TAG\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    blob[0x20..0x20 + wide.len()].copy_from_slice(&wide);
    for (i, b) in b"SECRET_XOR_STR".iter().enumerate() {
        blob[0x40 + i] = b ^ 0x5A;
    }
    blob[0x60..0x70].copy_from_slice(b"expand 32-byte k");
    blob[0x80..0x84].copy_from_slice(&0x1337_c0deu32.to_le_bytes());

    let hex_blob: String = blob.iter().map(|b| format!("{b:02x}")).collect();

    for t in transports() {
        let s = Session::start(t, |_| {}).await;
        s.ok(
            "open_data",
            json!({
                "data": hex_blob,
                "encoding": "hex",
                "name": "search_fixture.bin",
                "arch": "x86",
                "bits": 64,
                "base_addr": "0x100000"
            }),
        )
        .await;

        // view_memory: code, data, strings modes.
        let vm_code = s
            .ok(
                "view_memory",
                json!({ "at": "0x100000", "length": 4, "mode": "code" }),
            )
            .await;
        assert_eq!(vm_code["mode"], "code", "{t:?}: {vm_code}");
        assert!(
            vm_code["view"].as_str().unwrap().contains("push rbp"),
            "{t:?}: {vm_code}"
        );

        let vm_data = s
            .ok(
                "view_memory",
                json!({ "at": "0x100080", "length": 16, "mode": "data" }),
            )
            .await;
        assert_eq!(vm_data["mode"], "data", "{t:?}: {vm_data}");
        assert!(
            vm_data["view"].as_str().unwrap().contains("; words:"),
            "{t:?}: {vm_data}"
        );

        let vm_str = s
            .ok(
                "view_memory",
                json!({ "at": "0x100010", "length": 32, "mode": "strings" }),
            )
            .await;
        assert_eq!(vm_str["ascii"], "BENIGN_FIND_ME", "{t:?}: {vm_str}");

        let vm_wide = s
            .ok(
                "view_memory",
                json!({ "at": "0x100020", "length": 32, "mode": "strings" }),
            )
            .await;
        assert_eq!(vm_wide["utf16le"], "WIDE_TAG", "{t:?}: {vm_wide}");

        // search_memory: hex, value, string (ASCII + UTF-16LE), crypto, xor.
        let h_hex = s
            .ok(
                "search_memory",
                json!({ "query": "55 48 ?? e5", "mode": "hex" }),
            )
            .await;
        assert_eq!(h_hex["hits"][0]["addr"], "0x100000", "{t:?}: {h_hex}");

        let h_val = s
            .ok(
                "search_memory",
                json!({ "query": "0x1337c0de", "mode": "value", "width": 4 }),
            )
            .await;
        assert_eq!(h_val["hits"][0]["addr"], "0x100080", "{t:?}: {h_val}");

        let h_str = s
            .ok(
                "search_memory",
                json!({ "query": "benign_find_me", "mode": "string", "case_sensitive": false }),
            )
            .await;
        assert_eq!(h_str["hits"][0]["addr"], "0x100010", "{t:?}: {h_str}");

        let h_wide = s
            .ok(
                "search_memory",
                json!({ "query": "WIDE_TAG", "mode": "string", "case_sensitive": true, "encoding": "utf16le" }),
            )
            .await;
        assert_eq!(h_wide["hits"][0]["addr"], "0x100020", "{t:?}: {h_wide}");

        let h_crypto = s
            .ok(
                "search_memory",
                json!({ "mode": "crypto", "format": "text" }),
            )
            .await;
        assert!(
            h_crypto["hits"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h["match"] == "chacha20_sigma" && h["addr"] == "0x100060"),
            "{t:?}: {h_crypto}"
        );

        let h_xor = s
            .ok(
                "search_memory",
                json!({ "query": "SECRET_XOR_STR", "mode": "xor", "format": "text" }),
            )
            .await;
        assert_eq!(h_xor["hits"][0]["addr"], "0x100040", "{t:?}: {h_xor}");
        assert_eq!(h_xor["hits"][0]["xor_key"], "0x5a", "{t:?}: {h_xor}");
    }
}

#[tokio::test]
async fn sql_query_mirror_and_docs_resources() {
    for t in transports() {
        let s = Session::start(t, |c| {
            c.allow_write = true;
        })
        .await;

        // Static documentation resources are readable before any file is opened.
        let wf = s
            .client
            .read_resource(ReadResourceRequestParams::new("rizin://docs/workflow"))
            .await
            .expect("workflow doc");
        let wf_text = match &wf.contents[0] {
            ResourceContents::TextResourceContents { text, .. } => text.as_str(),
            _ => panic!("expected text resource"),
        };
        assert!(wf_text.contains("Rizin MCP Workflow Guide"), "{t:?}");

        let schema = s
            .client
            .read_resource(ReadResourceRequestParams::new("rizin://docs/sql-schema"))
            .await
            .expect("sql-schema doc");
        let schema_text = match &schema.contents[0] {
            ResourceContents::TextResourceContents { text, .. } => text.as_str(),
            _ => panic!("expected text resource"),
        };
        assert!(schema_text.contains("v_function_hotspots"), "{t:?}");

        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;

        // `reference` surfaces radare2-to-Rizin trap hints alongside live ?+j matches.
        if let Ok(r) = s.call("reference", json!({ "query": "afvn" })).await
            && r.is_error != Some(true)
        {
            let sc = r.structured_content.unwrap_or(Value::Null);
            assert!(
                sc.get("hints")
                    .and_then(Value::as_array)
                    .is_some_and(|h| !h.is_empty()),
                "{t:?}: expected afvn trap hint: {sc}"
            );
        }

        #[cfg(feature = "sqlite")]
        {
            // Query pre-built view + sections + hex literal comparison.
            let hot = s
                .ok(
                    "sql_query",
                    json!({
                        "query": "SELECT addr, name, size, xrefs_in FROM v_function_hotspots WHERE size > 0 ORDER BY size DESC LIMIT 5"
                    }),
                )
                .await;
            assert!(hot["row_count"].as_u64().unwrap_or(0) >= 1, "{t:?}: {hot}");
            assert!(
                hot["rows"][0][0]
                    .as_str()
                    .is_some_and(|a| a.starts_with("0x")),
                "{t:?}: expected auto-hex addr: {hot}"
            );

            // Batched semicolon query + PRAGMA table_info + compact text format.
            let batch = s
                .ok(
                    "sql_query",
                    json!({
                        "query": "SELECT name, perm FROM sections LIMIT 3; PRAGMA table_info(functions)",
                        "format": "text"
                    }),
                )
                .await;
            assert_eq!(batch["batch"], true, "{t:?}: {batch}");
            assert_eq!(batch["count"], 2, "{t:?}: {batch}");
            assert!(
                batch["results"][0]["row_count"].as_u64().unwrap_or(0) >= 1,
                "{t:?}: {batch}"
            );

            // Write/DDL queries are rejected by the read-only authorizer/validator.
            let err = s
                .call("sql_query", json!({ "query": "DELETE FROM functions" }))
                .await;
            assert!(err.is_err(), "{t:?}: DELETE must be rejected");

            // Automatic mirror invalidation after an annotation mutation.
            let first_addr = hot["rows"][0][0].as_str().unwrap().to_string();
            s.ok(
                "set_comment",
                json!({ "address": first_addr, "text": "sql_invalidation_marker" }),
            )
            .await;
            let comments = s
                .ok(
                    "sql_query",
                    json!({
                        "query": format!("SELECT addr, text FROM comments WHERE addr = {first_addr}")
                    }),
                )
                .await;
            assert_eq!(
                comments["rows"][0][1], "sql_invalidation_marker",
                "{t:?}: expected fresh comment after mutation: {comments}"
            );
        }
    }
}

#[tokio::test]
async fn python_repl_and_skill_resource() {
    let has_python = std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    let skill_path =
        std::env::temp_dir().join(format!("rizin-mcp-test-skill-{}.md", std::process::id()));
    std::fs::write(&skill_path, "# Test Local Rizin Skill\nUse `afxj`.\n").unwrap();

    for t in transports() {
        // Default config hides and refuses execute_python.
        let locked = Session::start(t, |_| {}).await;
        let err = locked
            .call("execute_python", json!({ "code": "1 + 1" }))
            .await;
        assert!(
            err.is_err(),
            "{t:?}: execute_python must be disabled by default"
        );
        drop(locked);

        let s = Session::start(t, |c| {
            c.allow_python = true;
            c.allow_write = true;
            c.rizin_skill = Some(skill_path.clone());
        })
        .await;

        // Local skill resource works without opening a file and makes zero network calls.
        let doc = s
            .client
            .read_resource(ReadResourceRequestParams::new(
                "rizin://docs/rizin-analysis",
            ))
            .await
            .expect("rizin-analysis doc");
        let doc_text = match &doc.contents[0] {
            ResourceContents::TextResourceContents { text, .. } => text.as_str(),
            _ => panic!("expected text resource"),
        };
        assert!(doc_text.contains("# Test Local Rizin Skill"), "{t:?}");

        if !has_python {
            continue;
        }

        // Open a sample with two refcounted leases so we verify per-lease namespace isolation.
        let opened_a = s
            .ok(
                "open_file",
                json!({ "path": target(), "analysis": "basic", "client_id": "worker_a" }),
            )
            .await;
        let lease_a = opened_a["lease_id"].as_str().unwrap().to_string();
        let opened_b = s
            .ok(
                "open_file",
                json!({ "path": target(), "analysis": "basic", "reuse": true, "client_id": "worker_b" }),
            )
            .await;
        let lease_b = opened_b["lease_id"].as_str().unwrap().to_string();

        // Call 1 on lease A: set persistent variable + call rz.read_bytes & rz.cmd.
        let r1 = s
            .ok(
                "execute_python",
                json!({
                    "lease_id": lease_a,
                    "code": "magic = rz.read_bytes('entry0', 4)\npos = rz.cmd('s').strip()\nprint('len', len(magic))\nlen(magic) == 4 and pos.startswith('0x')"
                }),
            )
            .await;
        assert_eq!(r1["ok"], true, "{t:?}: {r1}");
        assert_eq!(r1["stdout"], "len 4\n", "{t:?}: {r1}");
        assert_eq!(r1["result"], "True", "{t:?}: {r1}");

        // Call 2 on lease A sees `magic`; lease B does NOT see `magic`.
        let r2 = s
            .ok(
                "execute_python",
                json!({ "lease_id": lease_a, "code": "len(magic)" }),
            )
            .await;
        assert_eq!(r2["ok"], true, "{t:?}: {r2}");
        assert_eq!(r2["result"], "4", "{t:?}: {r2}");

        let r_b = s
            .ok(
                "execute_python",
                json!({ "lease_id": lease_b, "code": "'magic' in globals()" }),
            )
            .await;
        assert_eq!(r_b["ok"], true, "{t:?}: {r_b}");
        assert_eq!(r_b["result"], "False", "{t:?}: {r_b}");

        #[cfg(feature = "sqlite")]
        {
            let r_sql = s
                .ok(
                    "execute_python",
                    json!({
                        "lease_id": lease_a,
                        "code": "rz.sql('SELECT COUNT(*) AS n FROM sections')['rows'][0][0] >= 1"
                    }),
                )
                .await;
            assert_eq!(r_sql["ok"], true, "{t:?}: {r_sql}");
            assert_eq!(r_sql["result"], "True", "{t:?}: {r_sql}");
        }

        // Runaway stdout loop aborts cleanly.
        let r_oom = s
            .ok(
                "execute_python",
                json!({
                    "lease_id": lease_a,
                    "max_output_chars": 256,
                    "code": "for i in range(1000): print('X' * 32)"
                }),
            )
            .await;
        assert_eq!(r_oom["ok"], false, "{t:?}: {r_oom}");
        assert_eq!(r_oom["output_limit_exceeded"], true, "{t:?}: {r_oom}");

        // Release lease A cleanly.
        let rel = s.ok("close_file", json!({ "lease_id": lease_a })).await;
        assert_eq!(rel["closed"], false, "{t:?}: {rel}");
        assert_eq!(rel["remaining_leases"], 1, "{t:?}: {rel}");
    }

    let _ = std::fs::remove_file(&skill_path);
}

#[tokio::test]
async fn tool_profiles_journal_and_repl_parity() {
    use rizin_mcp::config::ToolProfile;

    let has_python = std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    let journal =
        std::env::temp_dir().join(format!("rizin-mcp-journal-test-{}.rz", std::process::id()));

    for t in transports() {
        let _ = std::fs::remove_file(&journal);

        // 1. Core profile + --disable-tool shrink tools/list dramatically.
        let core = Session::start(t, |c| {
            c.allow_write = true;
            c.allow_python = true;
            c.tool_profile = ToolProfile::Core;
            c.disabled_tools = vec!["hexdump".into()];
        })
        .await;
        let listed = core.client.list_all_tools().await.expect("list_all_tools");
        let names: Vec<&str> = listed.iter().map(|tool| tool.name.as_ref()).collect();
        assert!(
            names.len() <= 15,
            "{t:?}: expected <= 15 core tools, got {names:?}"
        );
        assert!(names.contains(&"open_file"), "{t:?}: {names:?}");
        assert!(names.contains(&"view_memory"), "{t:?}: {names:?}");
        assert!(
            !names.contains(&"hexdump"),
            "{t:?}: disabled tool still listed"
        );
        assert!(
            !names.contains(&"search_rop"),
            "{t:?}: non-core tool listed"
        );

        // 2. Disk-backed append-only `.rz` journal persists & replays across sessions.
        let opened = core
            .ok(
                "open_file",
                json!({
                    "path": target(),
                    "analysis": "basic",
                    "journal_path": journal.to_string_lossy()
                }),
            )
            .await;
        assert_eq!(
            opened["journal_path"].as_str(),
            Some(journal.to_string_lossy().as_ref()),
            "{t:?}: {opened}"
        );
        core.ok(
            "annotate_batch",
            json!({
                "comments": [{ "address": "entry0", "text": "journal_replay_marker" }],
                "flags": [{ "address": "entry0", "name": "journal.flag", "size": 1 }]
            }),
        )
        .await;
        let on_disk = std::fs::read_to_string(&journal).expect("journal file written");
        assert!(
            on_disk.contains("CCu base64:") && on_disk.contains("f+ journal.flag"),
            "{t:?}: journal contents: {on_disk}"
        );

        // 3. Per-call max_output_bytes truncates a single call without affecting the next.
        let tiny = core
            .call(
                "disassemble_function",
                json!({ "at": "entry0", "format": "text", "max_output_bytes": 256 }),
            )
            .await
            .expect("tiny disasm");
        let tiny_txt = tiny.content[0].as_text().unwrap().text.clone();
        assert!(
            tiny_txt.len() <= 400,
            "{t:?}: expected per-call truncation, got {} bytes",
            tiny_txt.len()
        );

        // 4. execute_python rz.decompile_batch & rz.view_memory parity + per-call timeout_secs.
        if has_python {
            let py = core
                .ok(
                    "execute_python",
                    json!({
                        "code": "vm = rz.view_memory('entry0', 16, mode='code')\ndb = rz.decompile_batch(['entry0'], max_lines_per_func=15)\n(vm.get('mode') == 'code', len(db.get('results', [])) == 1)"
                    }),
                )
                .await;
            assert_eq!(py["ok"], true, "{t:?}: {py}");
            assert_eq!(py["result"], "(True, True)", "{t:?}: {py}");

            let timed = core
                .call(
                    "execute_python",
                    json!({
                        "timeout_secs": 1,
                        "code": "import time; time.sleep(5)"
                    }),
                )
                .await;
            assert!(
                timed.is_err(),
                "{t:?}: expected per-call timeout_secs error"
            );
        }

        core.ok("close_file", json!({ "force": true })).await;
        drop(core);

        // Reopen fresh session with the same journal_path -> annotations replayed automatically.
        let reopened = Session::start(t, |c| {
            c.allow_write = true;
        })
        .await;
        reopened
            .ok(
                "open_file",
                json!({
                    "path": target(),
                    "analysis": "basic",
                    "journal_path": journal.to_string_lossy()
                }),
            )
            .await;
        let cmt = reopened
            .call("command", json!({ "command": "CC. @ entry0" }))
            .await
            .expect("CC.");
        let cmt_txt = cmt.content[0].as_text().unwrap().text.clone();
        assert!(
            cmt_txt.contains("journal_replay_marker"),
            "{t:?}: expected replayed comment, got {cmt_txt:?}"
        );
        let flag_addr = reopened
            .call("command", json!({ "command": "s journal.flag; s" }))
            .await
            .expect("flag seek");
        assert!(
            flag_addr.content[0]
                .as_text()
                .unwrap()
                .text
                .trim()
                .starts_with("0x"),
            "{t:?}: expected replayed flag"
        );
        let _ = std::fs::remove_file(&journal);
    }
}

#[tokio::test]
async fn rizinrc_resilience_raw_po_reapply_and_force_decompile() {
    let rc_path = std::env::temp_dir().join(format!(
        "rizin-mcp-agentic-rc-test-{}.rizinrc",
        std::process::id()
    ));
    std::fs::write(
        &rc_path,
        concat!(
            "# Simulated agentic.rizinrc with future/patched keys\n",
            "e nonexistent.future.key=1\n",
            "e analysis.depth=11\n",
            "e analysis.timeout=42\n",
            "e prj.compress=true\n",
            "e scr.color=0\n",
        ),
    )
    .expect("write rc");

    for t in transports() {
        let proj = std::env::temp_dir().join(format!(
            "rizin-mcp-raw-po-test-{}-{t:?}.rzdb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&proj);

        let s = Session::start(t, |c| {
            c.allow_write = true;
            c.rizinrc = Some(rc_path.clone());
        })
        .await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;

        // Valid keys after an unknown key in `--rizinrc` must still be applied.
        let depth = s
            .call("command", json!({ "command": "e analysis.depth" }))
            .await
            .expect("depth");
        assert_eq!(
            depth.content[0].as_text().unwrap().text.trim(),
            "11",
            "{t:?}"
        );
        let prj_c = s
            .call("command", json!({ "command": "e prj.compress" }))
            .await
            .expect("prj.compress");
        assert_eq!(
            prj_c.content[0].as_text().unwrap().text.trim(),
            "true",
            "{t:?}"
        );

        // Perturb eval settings, save project, then reload via raw `command("Po ...")`.
        // Server must automatically re-apply AGENT_CONFIG_COMMANDS and --rizinrc.
        s.call(
            "command",
            json!({ "command": format!("e asm.bytes=true; e analysis.depth=99; Ps {}", proj.display()) }),
        )
        .await
        .expect("save perturbed project");
        s.call(
            "command",
            json!({ "command": format!("Po {}", proj.display()) }),
        )
        .await
        .expect("raw Po reload");

        let bytes_after = s
            .call("command", json!({ "command": "e asm.bytes" }))
            .await
            .expect("asm.bytes after raw Po");
        assert_eq!(
            bytes_after.content[0].as_text().unwrap().text.trim(),
            "false",
            "{t:?}: AGENT_CONFIG_COMMANDS must be re-applied after raw Po"
        );
        let depth_after = s
            .call("command", json!({ "command": "e analysis.depth" }))
            .await
            .expect("analysis.depth after raw Po");
        assert_eq!(
            depth_after.content[0].as_text().unwrap().text.trim(),
            "11",
            "{t:?}: --rizinrc must be re-applied after raw Po"
        );

        // `decompile` accepts `force_decompile` cleanly on normal functions.
        let dec = s
            .call(
                "decompile",
                json!({ "at": "entry0", "decompiler": "pseudo", "force_decompile": true }),
            )
            .await
            .expect("decompile with force_decompile=true");
        assert!(
            !dec.content[0].as_text().unwrap().text.trim().is_empty(),
            "{t:?}: expected decompile output"
        );

        let _ = std::fs::remove_file(&proj);
    }

    let _ = std::fs::remove_file(&rc_path);
}

#[tokio::test]
async fn decompile_auto_af_raw_guards_journaling_and_lru_eviction() {
    for t in transports() {
        let journal = std::env::temp_dir().join(format!(
            "rizin-mcp-raw-journal-test-{}-{t:?}.rz",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&journal);

        let s = Session::start(t, |c| {
            c.allow_write = true;
            c.guard_raw = true;
        })
        .await;

        // 1. Open with analysis="none" so entry0 has no defined function yet,
        // then call `decompile` — auto-`af` must define the function and succeed.
        s.ok(
            "open_file",
            json!({
                "path": target(),
                "analysis": "none",
                "journal_path": journal.to_string_lossy()
            }),
        )
        .await;
        // Set a larger session analysis.timeout before triggering auto-af and
        // verify it is restored afterward.
        s.ok("command", json!({ "command": "e analysis.timeout=60" }))
            .await;
        let dec = s
            .call(
                "decompile",
                json!({ "at": "entry0", "decompiler": "pseudo" }),
            )
            .await
            .expect("decompile with auto-af");
        assert!(dec.is_error != Some(true), "{t:?}: {dec:?}");
        assert!(
            !dec.content[0].as_text().unwrap().text.trim().is_empty(),
            "{t:?}: expected non-empty decompile output after auto-af"
        );
        if let Some(sc) = dec.structured_content.as_ref() {
            assert_eq!(sc["auto_analyzed"], true, "{t:?}: {sc}");
        }
        let restored_timeout = s
            .call("command", json!({ "command": "e analysis.timeout" }))
            .await
            .expect("read restored analysis.timeout");
        assert!(
            restored_timeout.is_error != Some(true),
            "{t:?}: {restored_timeout:?}"
        );
        assert_eq!(
            restored_timeout.content[0].as_text().unwrap().text.trim(),
            "60",
            "{t:?}: auto-af must restore prior analysis.timeout"
        );

        // 2. --guard-raw refuses hang-prone raw patterns across command,
        // command_json, and command_batch.
        for bad in [
            "aaa",
            "pdg @@ fcn.*",
            "pdg @ entry0; pdg @ entry0",
            "af @ entry0; pdg @ entry0",
            "aflj~entry0",
        ] {
            let err = s.call("command", json!({ "command": bad })).await;
            assert!(
                err.is_err(),
                "{t:?}: --guard-raw must reject raw command `{bad}`"
            );
        }
        let err_json = s
            .call("command_json", json!({ "command": "aflj~entry0" }))
            .await;
        assert!(err_json.is_err(), "{t:?}: --guard-raw must reject aflj~");

        // 3. Raw failure attaches actionable Rizin 0.10 trap hint.
        let bad_cmd = s
            .call("command", json!({ "command": "agj @ entry0" }))
            .await
            .expect("command returns CallToolResult::error");
        assert_eq!(bad_cmd.is_error, Some(true), "{t:?}: {bad_cmd:?}");
        let err_text = bad_cmd
            .content
            .iter()
            .filter_map(|c| c.as_text().map(|t| t.text.as_str()))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            err_text.contains("agf j"),
            "{t:?}: expected agf j trap hint in `{err_text}`"
        );

        // 4. Raw mutating commands (`command` + `command_batch`) append to
        // journal_path while read-only queries (`afl`, `s`) do not.
        let ok_raw = s
            .call(
                "command",
                json!({ "command": "afn pr12_raw_entry @ entry0" }),
            )
            .await
            .expect("raw afn");
        assert!(ok_raw.is_error != Some(true), "{t:?}: {ok_raw:?}");
        let batch = s
            .ok(
                "command_batch",
                json!({
                    "commands": [
                        "s entry0",
                        "CCu pr12_batch_note @ entry0",
                        "aaa"
                    ]
                }),
            )
            .await;
        assert_eq!(batch["succeeded"], 2, "{t:?}: {batch}");
        assert_eq!(batch["failed"], 1, "{t:?}: {batch}");

        let journal_txt = std::fs::read_to_string(&journal).expect("journal written");
        assert!(
            journal_txt.contains("afn pr12_raw_entry @ entry0"),
            "{t:?}: {journal_txt}"
        );
        assert!(
            journal_txt.contains("CCu pr12_batch_note @ entry0"),
            "{t:?}: {journal_txt}"
        );
        assert!(
            !journal_txt.contains("s entry0"),
            "{t:?}: read-only seek must not be journaled: {journal_txt}"
        );
        assert!(
            !journal_txt.contains("aaa"),
            "{t:?}: rejected command must not be journaled: {journal_txt}"
        );

        // Reopen with the same journal_path — raw mutations replay cleanly.
        s.ok(
            "open_file",
            json!({
                "path": target(),
                "analysis": "basic",
                "journal_path": journal.to_string_lossy()
            }),
        )
        .await;
        let info = s.ok("function_info", json!({ "at": "entry0" })).await;
        assert_eq!(
            info["items"][0]["name"], "pr12_raw_entry",
            "{t:?}: raw rename must replay from .rz journal: {info}"
        );

        let _ = std::fs::remove_file(&journal);
    }

    // 5. --evict-lru evicts the least-recently-used session on Pipe backend.
    if transports().contains(&Transport::Pipe) {
        let s = Session::start(Transport::Pipe, |c| {
            c.max_sessions = 2;
            c.evict_lru = true;
        })
        .await;

        let s1 = s
            .ok("open_file", json!({ "path": target(), "analysis": "none" }))
            .await;
        let id1 = s1["session_id"].as_str().unwrap().to_string();

        let s2 = s
            .ok(
                "open_file",
                json!({ "path": "-", "analysis": "none", "new_session": true }),
            )
            .await;
        let id2 = s2["session_id"].as_str().unwrap().to_string();

        // Touch s1 so s2 becomes the least-recently-used session.
        s.ok("binary_info", json!({ "session_id": id1 })).await;

        let s3 = s
            .ok(
                "open_file",
                json!({ "path": "-", "analysis": "none", "new_session": true }),
            )
            .await;
        let id3 = s3["session_id"].as_str().unwrap().to_string();
        assert_eq!(
            s3["evicted_session_id"], id2,
            "expected LRU session {id2} to be evicted: {s3}"
        );

        let listed = s.ok("list_sessions", json!({})).await;
        let ids: Vec<&str> = listed["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x["session_id"].as_str())
            .collect();
        assert_eq!(ids.len(), 2, "{listed}");
        assert!(ids.contains(&id1.as_str()), "{listed}");
        assert!(ids.contains(&id3.as_str()), "{listed}");
        assert!(!ids.contains(&id2.as_str()), "{listed}");
    }
}

#[tokio::test]
async fn decompile_pagination_cache_reuses_and_invalidates_on_mutation() {
    for t in transports() {
        let s = Session::start(t, |c| {
            c.allow_write = true;
        })
        .await;
        s.ok(
            "open_file",
            json!({ "path": target(), "analysis": "basic" }),
        )
        .await;

        // First slice populates the per-session LRU cache (`cached` absent/false).
        let page1 = s
            .call(
                "decompile",
                json!({
                    "at": "entry0",
                    "decompiler": "pseudo",
                    "start_line": 1,
                    "end_line": 3,
                    "include_line_prefix": true,
                    "include_callees": false
                }),
            )
            .await
            .expect("decompile page 1");
        assert!(page1.is_error != Some(true), "{t:?}: {page1:?}");
        let sc1 = page1.structured_content.as_ref().expect("page1 meta");
        assert!(
            sc1.get("cached").and_then(Value::as_bool) != Some(true),
            "{t:?}: first call must not be cached: {sc1}"
        );
        let total = sc1["total_lines"].as_u64().unwrap_or(0);
        assert!(total >= 1, "{t:?}: expected >= 1 line: {sc1}");

        // Second slice at the same function (case-insensitive target) hits the cache.
        let page2 = s
            .call(
                "decompile",
                json!({
                    "at": "ENTRY0",
                    "decompiler": "pseudo",
                    "start_line": 2,
                    "end_line": 5,
                    "include_line_prefix": true,
                    "include_callees": false
                }),
            )
            .await
            .expect("decompile page 2");
        assert!(page2.is_error != Some(true), "{t:?}: {page2:?}");
        let sc2 = page2.structured_content.as_ref().expect("page2 meta");
        assert_eq!(
            sc2["cached"], true,
            "{t:?}: second slice must hit cache: {sc2}"
        );
        assert_eq!(sc2["total_lines"], sc1["total_lines"], "{t:?}: {sc2}");

        // Mutating the session (`rename_function` -> `record()`) invalidates the cache.
        s.ok(
            "rename_function",
            json!({ "at": "entry0", "name": "cached_entry_renamed" }),
        )
        .await;
        let page3 = s
            .call(
                "decompile",
                json!({
                    "at": "entry0",
                    "decompiler": "pseudo",
                    "start_line": 1,
                    "end_line": 3,
                    "include_line_prefix": true,
                    "include_callees": false
                }),
            )
            .await
            .expect("decompile after mutation");
        assert!(page3.is_error != Some(true), "{t:?}: {page3:?}");
        let sc3 = page3.structured_content.as_ref().expect("page3 meta");
        assert!(
            sc3.get("cached").and_then(Value::as_bool) != Some(true),
            "{t:?}: cache must invalidate after mutation: {sc3}"
        );
    }
}

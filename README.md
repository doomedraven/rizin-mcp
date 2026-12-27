# rizin-mcp

A [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server, written
in pure Rust, that exposes the [Rizin](https://rizin.re) reverse-engineering
framework to MCP-capable clients (Claude Desktop, IDE assistants, etc.).

It runs Rizin **in-process** through its C library by default — or, optionally,
by driving a `rizin` subprocess over the pipe interface — and surfaces 86
focused tools (binary info & headers, disassembly, decompilation via rz-ghidra
or jsdec, cross-references, strings, hashing, search, byte diffing, function
signatures & FLIRT, RzIL emulation, function summaries, and, when enabled,
annotation, patching, and debugging), 9 resources, and 3 guided prompts. By
default 63 tools are offered; see *Security*.

Built on the official [Rust MCP SDK](https://github.com/modelcontextprotocol/rust-sdk)
(`rmcp` 3), which speaks the MCP revisions from 2024-11-05 to 2026-07-28: clients
that begin with `initialize` and clients that begin with `server/discover`
(2026-07-28, e.g. FastMCP) both connect. Tested end-to-end against Rizin `dev` (0.10.0) and v0.9.1; exact
command status needs Rizin 0.10 (see *Errors*). Changes are listed in
[`CHANGELOG.md`](CHANGELOG.md).

## Backends

The server can talk to Rizin three ways, selected with `--transport`:

| | `api` (default) | `pipe` | `rpc` |
|---|---|---|---|
| How | Links Rizin's C libraries (`librz_core` …) and runs commands against an in-process `RzCore` | Spawns `rizin -q0` and talks over stdin/stdout | Spawns `rizin --rpc` and talks LSP-framed JSON-RPC 2.0 over an isolated stdout fd |
| Speed | Fast — no process spawn, no IPC | 2 RTTs per command (`_sj` status poll) | 1 RTT per command (status, diagnostics, suggestions, `cmdj`, `batch`, binary `io.read`/`io.write`) |
| Build needs | Rizin **dev libraries** (via `pkg-config`) | nothing Rizin at build time | nothing Rizin at build time |
| Run needs | nothing external | a `rizin` **binary** | a `rizin` **binary** with `--rpc` |
| Cancel / timeout | No hard-cancel (global lock) | `SIGINT` then `SIGKILL` (kills session on timeout) | Cooperative `cmd.timeout` / `SIGINT` keeps session alive; `SIGKILL` fallback |
| Concurrent sessions | Single active session | Yes (`--max-sessions`, `--evict-lru`) | Yes (`--max-sessions`, `--evict-lru`) |

Both run the exact same Rizin commands and return identical JSON. Plain-text
disassembly through the raw `command` tool can differ in one respect: Rizin
omits the jump arrows (`asm.lines`) from output captured in process. On this
machine, opening `/bin/ls` and issuing commands measured roughly:

```
                          api        pipe    api advantage
open + close (avg)    10.8 ms     60.7 ms        ~5.6x
command   (avg)       24.7 µs     79.3 µs        ~3.2x
```

(Reproduce with `cargo run --release --example bench`.) With Rizin 0.10 the
`pipe` backend makes a second round trip per command to read its status
(`_sj`), about 50 µs more.

Use `pipe` if you cannot link Rizin, or if you enable the raw `command` tool /
debugger and want a hard timeout that can kill a wedged command. After a
timeout the session is closed either way (`session_info` then reports
`open: false` and why it `ended`), but in process the timed-out call keeps
running and holds Rizin's global lock until it returns: until then, opening a
new `api` session fails at the startup timeout, and a call that never returns
blocks the `api` backend for the life of the server. The `pipe` backend kills
`rizin`, so a new session opens at once.

## Features

All tools return structured JSON (via Rizin's `j`-suffixed commands) in addition
to a text rendering, so clients can parse results directly. MCP requires
`structuredContent` to be an object, so a listing comes as
`{"items": [...]}` and a bare value as `{"result": ...}`.

Results are bounded so a large binary cannot flood the client's context:

- Listings (functions, strings, symbols, imports, flags, xrefs, searches,
  diffs, …) take `offset` and `limit` (default 100 items) and return
  `items`, `total`, `offset`, `returned`, and `truncated`; when more remain,
  pass `next_offset` as the next `offset`. `disassemble_function` pages the
  function's instructions the same way (`ops_page`).
- No result exceeds `--max-output-bytes` (128 KiB by default): a page holds
  fewer items when they are large, text such as raw `command` output is cut
  with a notice, and an object that is still too large (e.g. the graph of a
  huge function) is refused with a hint to narrow the request.

Rizin itself has no pagination yet (rizinorg/rizin#6543, D1), so it still
produces the full listing, which the server then slices.

**Session**
- `open_file` — open a binary/file or Rizin URI (`malloc://`, `hex://`, …) and run
  analysis; `-` opens a session with no file; pass `project` to load/bind a
  `.rzdb` project, `arch`/`bits`/`base_addr` for raw shellcode or rebased blobs,
  `include_summary: true` for a compact triage card, `new_session: true` for
  concurrent sessions (`pipe` backend), or `reuse: true` to attach a refcounted
  lease; returns `session_id` and `lease_id`
- `open_data` — open a file sent as base64 (or hex) data, e.g. a sample attached
  in the chat (supports `arch`/`bits`/`base_addr` and `include_summary`); it lives
  in a private temporary file deleted with the session
- `list_sessions` — list all open sessions, bound projects, and lease counts
- `close_file` — close a session or release a single `lease_id` (optionally
  with `save: true` to persist its bound `.rzdb` project, or `force: true`)
- `session_info`, `analyze` (none/basic/full/experimental), `seek`
- `reference` — search Rizin's live command reference tree (`?+j`, Rizin 0.10+,
  cached per session) with radare2-to-Rizin syntax trap hints
- `sql_query` — read-only SQL (`SELECT`, `WITH ...`, schema `PRAGMA`) against a
  per-session SQLite WAL mirror (`functions`, `strings`, `imports`, `exports`,
  `sections`, `flags`, `xrefs`, `comments`, `entries`, `local_types` + views
  `v_function_hotspots`, `v_string_xrefs`, `v_import_xrefs`, `v_callgraph`);
  supports `0x...` hex literals, unsigned 64-bit comparisons, batched queries,
  and auto-hex formatting (enabled via the default `sqlite` Cargo feature)
- Every session-scoped tool accepts an optional `session_id` parameter (and
  resource URIs accept `?session_id=<id>`); omitting it targets the active
  session. On the `pipe` backend, MCP request cancellation sends `SIGINT` first
  so Rizin 0.10 can abort a slow command without tearing down the session
  (escalating to `SIGKILL` after a short grace window if unresponsive).
- `command`, `command_json`, `command_batch` — raw Rizin passthrough (see *Security* below)
- `execute_python` — persistent lease-scoped Python 3 REPL with pre-populated
  `rz` helpers (`cmd`, `cmdj`, `sql`, `read_bytes`, `mapped_segments`,
  `decompile`, `disassemble`, `hexdump`, `search_memory`, `annotate_batch`,
  `save`, and optional `emulate_snippet` via Unicorn), bounded stdout/stderr,
  and per-lease global isolation (disabled by default; enable with
  `--allow-python`)

**Binary information**
- `binary_info`, `entrypoints`, `sections`, `segments`, `relocations`
- `imports`, `exports`, `symbols`, `libraries`, `classes`
- `list_strings`, `list_flags`, `flag_spaces`
- `headers` (structured `iH`), `header_fields` (`ih`), `signature_info`
  (code-signing/entitlements), `version_info`, `resources`

**Analysis & functions**
- `list_functions`, `function_info`, `function_variables`, `analyze_function`
- `function_summary` — one call for a function's name, size, signature,
  callers, callees, referenced strings, and the start of its decompilation
- `xrefs_to`, `xrefs_from`, `function_graph`

**Disassembly & decompilation**
- `disassemble`, `disassemble_function`
- `decompile`, `decompile_batch` — pseudo-C via rz-ghidra (`pdg`) or jsdec
  (`pdd`) when installed, else built-in pseudo-disassembly; supports line
  pagination, `[L:n][0xaddr]| ` prefixes, callee summaries (`afxj`), and
  batching up to 8 functions per call. `decompilers` reports which engines are
  available.
- `hexdump`, `view_memory` (WYSIWYG auto/code/data/strings/struct inspector
  with map permissions and incoming xrefs), `read_bytes` (hex or base64),
  `instruction_analysis`

**Function signatures & FLIRT**
- `function_signature` (C prototype), `function_signature_bytes` (signature
  bytes + mask)
- `flirt_list` (signatures in the sigdb), `flirt_apply_sigdb` (apply from the
  sigdb), `flirt_apply` (apply a `.sig`/`.pat` file), `flirt_dump` (inspect a
  signature file), `flirt_create` (write a signature file — needs
  `--allow-write`)
- `silhouette`, `silhouette_test` — fetch & apply symbols from a Rizin
  Silhouette server (needs the rz-silhouette plugin and configuration)

**Hashing**
- `hash` (md5/sha256/crc32/entropy/… over a region), `hash_algorithms`

**RzIL** (Rizin's intermediate language)
- `il_function` (lift a function to RzIL), `emulate_il` (step the RzIL VM and
  report register/PC/memory changes)

**Searching**
- `search_string`, `search_bytes`, `search_value` (1/2/4/8-byte integers),
  `search_rop` (ROP gadgets), `search_magic`, `search_crypto`, `search_memory`
  (unified hex/value/string/crypto/single-byte XOR search with UTF-16LE and
  containing-function/section enrichment)

**Diffing**
- `compare_bytes` (against a hex pattern), `compare_file` (against another file)

**Debugging** (disabled by default — see *Security*)
- `debug_start`/`debug_stop`, `debug_continue`, `debug_step`,
  `debug_registers`, `debug_breakpoint`/`debug_breakpoint_remove`,
  `debug_breakpoints`, `debug_backtrace`, `debug_maps`, `debug_status`

**Annotating** (needs `--allow-write`; changes the analysis, not the file)
- `rename_function`, `rename_variable`, `set_comment` / `remove_comment`,
  `set_flag` / `remove_flag`, `set_function_signature`, `annotate_batch` —
  record what was understood so later disassembly and decompilation show it
  (`annotate_batch` applies multiple edits or a `.rz` script and can flush the
  bound `.rzdb` project in one call). Each single-edit tool returns the state
  Rizin stored, and fails when Rizin only logs an error.

**Keeping the work**
- `export_annotations` — the renames, comments, flags, signatures and byte
  writes made through the tools since the file was opened, as a Rizin script
  (also after `close_file`); replay it with `. <script>` on the same binary.
- `save_project` — save the session as a Rizin project (`.rzdb`, reopened with
  `rizin -p`); writes a file, so it needs `--allow-write`. Bytes written to a
  file opened with `write: true` go to the file directly.

**Writing** (disabled by default — see *Security*)
- `write_hex`, `write_string`, `write_assembly` (instructions separated by `;`
  or newlines, assembled for the destination address). Every write is read
  back, since before Rizin 0.10, `wx` reports success even when it could not
  write.

**Resources:** `rizin://info`, `rizin://functions`, `rizin://strings`,
`rizin://sections`, `rizin://imports`, `rizin://exports`, `rizin://symbols`,
`rizin://entrypoints`, `rizin://headers`, `rizin://docs/workflow`,
`rizin://docs/sql-schema`, `rizin://docs/rizin-analysis`, plus the template
`rizin://disasm/{address}`.

**Prompts:** `triage_binary`, `analyze_function`, `find_vulnerabilities`.

### Notes on a few tools

- **Decompilation.** Rizin has no bundled C decompiler. `decompile` uses
  whichever decompiler plugin is installed — rz-ghidra (`pdg`) or jsdec (`pdd`) —
  and otherwise falls back to built-in pseudo-disassembly: an `asm.pseudo`
  rendering of the function's basic blocks (`pdr`), without jump arrows, via
  temporary evals so no global state changes. That text is identical on both
  backends. `decompiler` can force `ghidra`, `jsdec`, or `pseudo`; `decompilers`
  reports what is available. See *External plugins* below.
- **FLIRT.** The `flirt_*` tools wrap Rizin's built-in `F` command family:
  `flirt_list`/`flirt_apply_sigdb` work against the signature database (sigdb)
  shipped with Rizin, while `flirt_apply`/`flirt_dump`/`flirt_create` work with
  individual `.sig`/`.pat` files. The two apply tools return how many functions
  the signatures named; a missing file is an error, even though `Fs` itself
  reports success for it before Rizin 0.10. Since Rizin 0.10,
  `flirt_apply_sigdb` also fails, with Rizin's reason, where no function is
  analyzed or no signature file is found for the binary or the filter; with
  an empty sigdb it still returns no match and the `hint`.
  (`function_signature_bytes` is unrelated to FLIRT — it just returns a
  function's masked byte pattern.)
- **Silhouette.** `silhouette`/`silhouette_test` drive the
  [rz-silhouette](https://github.com/rizinorg/rz-silhouette) plugin's `sil`
  command, which fetches symbols/hints from a Rizin Silhouette server. It needs
  the plugin installed and `silhouette.{enable,host,port,psk}` configured (set
  them via the `command` tool or a `.rizinrc`).
- **`search_rop`** takes `;`-separated instructions (`pop rdi; ret`) and
  returns the gadgets containing them in order, each as a substring of an
  instruction, possibly with other instructions in between — the semantics of
  Rizin's `/R` filter. `exact: true` keeps only the gadgets made of exactly
  those instructions. `from`/`to` restrict the search to an address range;
  without them it covers the whole address space, and its time grows with the
  bytes searched: about three minutes for the 7.4 MB of code of the uutils
  0.0.24 multicall binary (on Ubuntu 26.04, `ls` is such a binary), beyond the
  default command timeout of 120 s.
- **`search_magic`** needs Rizin's magic database from its data dir. With a
  normally-installed `rizin` (pipe backend, or the `api` backend when the data
  dir is found) it works; on a bare embedded core it returns an empty list.
- **`signature_info`/`version_info`/`resources`** return `null`/`[]` for formats
  that don't carry that data (e.g. a plain ELF is unsigned), rather than erroring.

## Errors

Every tool checks the status Rizin reports for its commands, so a command
that failed is never mistaken for one that succeeded with no output:

- A failure reported by Rizin becomes a JSON-RPC error with code `-32001`
  (`rizin command failed`), whose message carries Rizin's own diagnostics
  (e.g. `Cannot assemble 'mov'`) and whose `data` holds `command`, `status`
  (`ERROR`, `WRONG_ARGS`, `INVALID`, `NONEXISTINGCMD`) and `detail`.
- The raw `command` tool returns a tool result with `isError: true` instead,
  keeping whatever the line printed before it failed. It returns Rizin's
  messages also when the command succeeded (e.g. the warnings of `ihj`, or
  `cannot set '7'` of `e asm.bits=7`, which is OK before Rizin 0.10), as a text
  item after the output.
- Invalid tool arguments stay `-32602` (`invalid params`).

The diagnostics come from Rizin's log in-process, and from the `rizin`
process's stderr with the `pipe` backend (on Unix). Exact statuses need
Rizin 0.10 (`rz_core_cmd_str_status()` and the `_s` command): with older
Rizin the `api` backend only knows that a command failed (`FAILED`), and the
`pipe` backend cannot tell (`UNKNOWN`), so it judges commands by their output
as before; the raw `command` tool takes a line that printed nothing but an
`ERROR` message as failed.

## External plugins

Rizin loads core plugins from its plugin directories automatically, so once a
plugin is installed both backends pick it up — the `api` backend (it links the
same `librz`) and the `pipe` backend (the spawned `rizin`) alike. These optional
plugins light up the tools above:

- [rz-ghidra](https://github.com/rizinorg/rz-ghidra/) — Ghidra-based decompiler
  (`pdg`), the highest-quality engine for `decompile`.
- [jsdec](https://github.com/rizinorg/jsdec/) — JavaScript-based pseudo-C
  decompiler (`pdd`).
- [rz-silhouette](https://github.com/rizinorg/rz-silhouette) — client for a
  Rizin Silhouette symbol server (`sil`), powering the `silhouette` tools.

Install them with Rizin's package manager (`rz-pm install rz-ghidra jsdec
rz-silhouette`) or from source; nothing in this server needs rebuilding. Run
`decompilers` to confirm which decompiler engines are visible.

What each optional component enables, and how to get it:

| Component | Tools | Default source install | How to get it |
|---|---|---|---|
| rz-ghidra | `decompile` (`ghidra`) | not installed | `rz-pm install rz-ghidra` |
| jsdec | `decompile` (`jsdec`) | not installed | `rz-pm install jsdec` |
| rz-silhouette | `silhouette*` | not installed | `rz-pm install rz-silhouette`, then `silhouette.*` settings |
| sigdb | `flirt_list`, `flirt_apply_sigdb` | **empty** (`install_sigdb=false`) | build Rizin with `-Dinstall_sigdb=true`, or clone [rizinorg/sigdb](https://github.com/rizinorg/sigdb) and pass `--sigdb <dir>` |
| magic database | `search_magic` | installed | part of Rizin's data dir |

`decompilers` and `flirt_list` say which of these are missing and how to add
them (`hint`), instead of just returning nothing.

## Requirements

- Rust 1.88+ (2024 edition) to build, and a C compiler for the `api`
  backend (a few lines of C route Rizin's log messages to the server).
- **For the default `api` backend:** Rizin's development libraries discoverable
  via `pkg-config` (i.e. `pkg-config --exists rz_core` succeeds). Install Rizin
  with your package manager's `-dev`/`-devel` package, `meson install` from
  source, or point `PKG_CONFIG_PATH` at a Rizin build's `lib/pkgconfig`.
- **For the `pipe` backend:** a `rizin` executable (0.10 recommended, 0.9
  works) on your `PATH`, or pass `--rizin /path/to/rizin`. The `api` backend
  needs no binary.
- Decompilation via `decompile` is best with the
  [rz-ghidra](https://github.com/rizinorg/rz-ghidra/) (`pdg`) or
  [jsdec](https://github.com/rizinorg/jsdec/) (`pdd`) plugin installed; without
  either, `decompile` falls back to built-in pseudo-disassembly. See *External
  plugins*.

## Build

Default build (in-process `api` backend; locates Rizin via `pkg-config`):

```sh
cargo build --release
# binary at target/release/rizin-mcp
```

If Rizin lives somewhere non-standard, or you want to **static-link** it (e.g.
against a portable build that ships `librz_*.a`):

```sh
export PKG_CONFIG_PATH=/path/to/rizin/lib/pkgconfig
export RIZIN_STATIC=1            # link the static archives instead of .so
cargo build --release
```

On Debian/Ubuntu-style hosts Meson installs into a multiarch library
directory even for a custom prefix, so the `.pc` files of a
`meson setup --prefix=$HOME/.local/rizin` install live in
`$HOME/.local/rizin/lib/x86_64-linux-gnu/pkgconfig`. The build script trusts
only a library directory that really contains `librz_core`, and fails with the
directories it tried otherwise.

A dynamically linked build records Rizin's library directory as an rpath
(`RUNPATH`), so the binary starts without `LD_LIBRARY_PATH` — which an MCP
client launching a bare `"command"` cannot set. No rpath is added for the
loader's default directories (`/usr/lib`, `/usr/lib/<triplet>`, …); set
`RIZIN_RPATH=0` to never add one, e.g. for distribution packages, and make
the libraries findable through `ldconfig` or `LD_LIBRARY_PATH` instead.

To build **without** the C library at all (pipe-only; needs no Rizin to
compile, only a `rizin` binary at run time):

```sh
cargo build --release --no-default-features
```

## Usage

The server speaks JSON-RPC over **stdio**; an MCP client launches it as a
subprocess. You can also run it directly for a smoke test:

```sh
# Optionally open a file at startup:
rizin-mcp /bin/ls --analysis basic
```

### Claude Desktop

Add to your `claude_desktop_config.json` (the default `api` backend needs no
`rizin` binary):

```json
{
  "mcpServers": {
    "rizin": {
      "command": "/absolute/path/to/target/release/rizin-mcp"
    }
  }
}
```

To use the pipe backend instead, set `"args": ["--transport", "pipe", "--rizin", "/usr/bin/rizin"]`.
Then ask the assistant to open a binary and explore it. To allow patching, add
`"--allow-write"` to `args` (and open files with `write: true`).

### CLI options

```
rizin-mcp [FILE] [OPTIONS]

  FILE                        Optional binary/file (or Rizin URI) to open at startup
  --transport <BACKEND>       api | pipe | rpc (default: api when compiled in, else pipe)
  --rizin <PATH>              Path/name of the rizin executable (pipe/rpc backends)
  --no-shell                  Pass `--no-shell` to `rizin --rpc` and verify `ping.shell_enabled == false`
  --analysis <LEVEL>          none | basic | full | experimental (default: basic)
  --allow-write               Permit write mode and the write_* tools
  --allow-debug               Permit the debug_* tools (executes the target!)
  --allow-python              Permit the lease-scoped `execute_python` Python 3 REPL
  --python <PATH>             Python 3 executable for `execute_python` (default: python3)
  --rizin-skill <FILE>        Local path to Rizin's `skills/rizin-analysis/SKILL.md` for `rizin://docs/rizin-analysis`
  --no-raw                    Disable the raw `command` / `command_json` / `command_batch` tools
  --guard-raw                 Guard raw commands against `aaa`/`aaaa`, `pdg`/`pdd` `@@`/`;` chains, `*j~` line-greps, and oversized-CFG `pdg`
  --evict-lru                 Evict least-recently-used session when `--max-sessions` is full (`pipe` backend)
  --command-timeout <SECS>    Per-command timeout (default: 120)
  --startup-timeout <SECS>    Startup/analysis timeout (default: 60)
  --max-output-bytes <BYTES>  Maximum size of one tool result or resource (default: 131072)
  --default-limit <N>         Items per listing page without a `limit` (default: 100)
  --default-format <FMT>      Default format for disasm/hexdump/search/sql: json | text (default: json)
  --tool-profile <PROFILE>    full (default, all enabled tools) | core (compact 16-tool agentic set)
  --disable-tool <NAME>       Hide and refuse a specific tool name (repeatable)
  --sigdb <DIR>               Extra FLIRT signature database (e.g. a clone of rizinorg/sigdb)
  --allowed-root <DIR>        Restrict filesystem paths to inside DIR (repeatable)
  --max-sessions <N>          Maximum concurrent live sessions (pipe backend, default: 8)
  --mcp-transport <MODE>      stdio (default) | http (Streamable HTTP with SSE streaming)
  --host <ADDR>               Bind address for http transport (default: 127.0.0.1)
  --port <PORT>               TCP port for http transport (default: 8080)
  --endpoint <PATH>           Endpoint path for http transport (default: /mcp)
  --auth-token <TOKEN>        Bearer token for http transport (or RIZIN_MCP_AUTH_TOKEN; required off-loopback)
  --allow-host <HOST>         Allowed Host header value for http transport (repeatable)
  --allow-origin <ORIGIN>     Allowed Origin header value for http transport (repeatable)
  --sse-keep-alive <SECS>     SSE keep-alive ping interval in seconds (0 disables, default: 15)
```

For remote/container deployments, combine `--mcp-transport http` with
`--transport pipe` (supporting concurrent isolated sessions) and `--auth-token`:

```sh
RIZIN_MCP_AUTH_TOKEN=secret rizin-mcp --mcp-transport http --transport pipe --host 0.0.0.0 --port 8080 --no-raw
```

Logging goes to **stderr** (stdout is the protocol channel). Control verbosity
with `RIZIN_MCP_LOG`, e.g. `RIZIN_MCP_LOG=debug`.

## Security

This server can run a powerful binary-analysis engine on attacker-supplied input.
Two capabilities are gated:

- **Raw commands** (`command`, `command_json`) expose the *entire* Rizin command
  surface — including the debugger and shell escapes (`!`) — which is effectively
  arbitrary code execution. They are **on by default** (to maximize usefulness);
  disable them with `--no-raw` for untrusted contexts.
- **Writing** (`write_hex`, `write_string`, `write_assembly`, and opening with
  `write: true`) can modify the in-memory buffer and, for files opened writable,
  the file on disk. This is **off by default**; enable with `--allow-write`.
- **Debugging** (`debug_*`) **runs the target binary** under a debugger, which is
  by definition arbitrary code execution. It is **off by default**; enable with
  `--allow-debug`, and only on binaries you trust or in a sandbox. Prefer
  `--transport pipe` for debugging: the debuggee then runs under the isolated
  `rizin` subprocess (whose stdout can't corrupt the protocol stream, and which
  can be force-killed if it hangs), whereas the in-process `api` backend shares
  the server's file descriptors and cannot hard-cancel a wedged debuggee.
- **Python REPL** (`execute_python`) runs Python 3 code in a persistent
  lease-scoped child interpreter, which is arbitrary code execution on the host
  (or container). It is **off by default**; enable with `--allow-python` only in
  trusted or sandboxed environments.

Every tool carries MCP safety hints (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`), so clients can tell the queries from the
tools that change the session, the file, or the world (raw commands, the
debugger, and the Python REPL are open-world).

A tool whose capability is disabled is left out of `tools/list` altogether
(and refused if called anyway), so clients do not offer or try it: the raw
tools with `--no-raw`, the write and annotation tools (including
`flirt_create`, which writes a file) without `--allow-write`, the
`debug_*` tools without `--allow-debug`, and `execute_python` without
`--allow-python`.

Addresses and flag names passed to tools are validated against a strict
character set, filesystem path arguments are double-quoted so Rizin shell
metacharacters (including `$(...)`) cannot break out of commands, and every
command is checked for the NUL byte (and, for the pipe backend, the newline)
that would corrupt command framing.

URI schemes passed to `open_file` are gated by capability: debugger and
process/FD/SHM inspection URIs (`dbg://`, `self://`, `procpid://`, `ptrace://`,
`gdb://`, etc.) require `--allow-debug`, and network/unknown URIs (`http://`,
`tcp://`, etc.) are blocked under `--no-raw` or `--allowed-root`. Pass
`--allowed-root <DIR>` (repeatable) to confine filesystem paths across
`open_file` (including `file://` and archive URIs), `compare_file`, `flirt_*`,
and `save_project`. Project paths (`save_project` and `open_file` `project`)
also require a `.rzdb` file extension.

Run the server with the least privilege necessary, and prefer analyzing untrusted
samples in a sandbox or container.

## Development

```sh
# Default (api) build — needs Rizin dev libs on PKG_CONFIG_PATH:
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test                       # unit + property tests, and integration tests
                                 # (the api backend is exercised in-process)

# Integration tests also cover the pipe backend when a rizin binary is given:
RIZIN_MCP_TEST_BINARY=/path/to/rizin cargo test --test integration
# The --sigdb tests need a clone of https://github.com/rizinorg/sigdb:
RIZIN_MCP_TEST_SIGDB=/path/to/sigdb cargo test --test tools

# Pipe-only build (no Rizin libraries required to compile):
cargo clippy --no-default-features --all-targets -- -D warnings
cargo test --no-default-features

# Compare backend latency:
RIZIN_MCP_BENCH_RIZIN=/path/to/rizin cargo run --release --example bench
```

CI (`.github/workflows/ci.yml`) builds Rizin `dev` and the latest release
into a user prefix — the multiarch layout of the documented install path —
and builds, lints, starts (without `LD_LIBRARY_PATH`), and tests the server
against each; it also runs nightly to catch drift on Rizin's `dev` branch.

`tests/contract.rs` pins what the tools rely on from Rizin: every command
they run must exist (its `?` help is checked), and the JSON fields they read
must be present with the expected types. Rizin publishes no JSON schemas yet
(rizinorg/rizin#6543, B2), so a renamed command or field shows up as a
(nightly) CI failure instead of an empty or wrong result in a session. A test
also checks that every command found in the tools' code is in that list.

The end-to-end tests run against **both** backends: the in-process `api` backend
(always available when compiled in) and the `pipe` backend (skipped if a `rizin`
process can't be launched).

The codebase is split into small modules: `backend` (transport dispatch),
`rzcore`/`ffi` (the in-process C backend), `pipe` (async Rizin pipe + framing),
`session` (lifecycle), `params` (tool schemas), `server` (tools/resources/prompts),
`util` (validation/hex), `config`, and `error`. Pure helpers and the pipe framing
are covered by property tests; the end-to-end tests cover both backends.

## License

GNU Lesser General Public License v3.0 or later (LGPL-3.0-or-later). See
[`LICENSE`](LICENSE) (and [`COPYING`](COPYING) for the GPLv3 text it builds on).

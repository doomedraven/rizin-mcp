// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! On-demand MCP documentation resources and radare2-to-Rizin syntax trap hints.

/// Workflow guide exposed via `rizin://docs/workflow`.
pub const WORKFLOW_DOC: &str = r#"# Rizin MCP Workflow Guide

## 1. Multi-Session Lifecycle & Leases
- `open_file(path, project?, arch?, bits?, base_addr?, include_summary?, new_session?, reuse?, client_id?)`:
  Opens a binary, Rizin URI, or raw shellcode blob (`arch="x86"`, `bits=32|64`, `base_addr="0x10000000"`).
  Returns `session_id`, `lease_id`, binary `info`, and optional `summary` triage card.
- `list_sessions()`: Lists all active sessions, bound `.rzdb` projects, and lease counts.
- `save_project(path?, session_id?)`: Persists annotations and analysis to a `.rzdb` project (`Ps`).
- `close_file(session_id?, lease_id?, save?, force?)`: Releases one lease (keeping the session warm while other leases remain) or closes the session.

## 2. Recommended Analysis Flow
1. **Triage**: Open with `include_summary=true` and query structure via `sql_query` (views: `v_function_hotspots`, `v_string_xrefs`, `v_import_xrefs`, `v_callgraph`).
2. **Inspect**: Use `decompile` / `decompile_batch` (`start_line`/`end_line`, `include_line_prefix=true`, `include_callees=true`), `disassemble_function` (`format="text"`, `start_addr`/`end_addr`), `hexdump` (`format="text"` with `omlj` unmapped `??` markers), `view_memory` (`auto|code|data|strings|struct`), and `search_memory` (`hex|value|string|crypto|xor` with UTF-16LE and containing-function enrichment).
3. **Annotate**: Apply bulk renames, comments, variable renames, signatures, collision-safe `f+` flags, or a `.rz` script in one call via `annotate_batch(..., save=true)`.
4. **Syntax lookup**: Call `reference(query)` to search Rizin 0.10's live `?+j` command tree and radare2-to-Rizin migration hints.

## 3. Rizin 0.10 Syntax Rules
- Always use `@ <addr>` for temporary seeks rather than trailing positional addresses.
- Variable rename argument order is `afvn <new_name> <old_name> @ <addr>`.
- Collision-safe flag creation is `f+ <name> <size> @ <addr>` (`f` fails if a flag already exists at that address).
- Whole-function xrefs use `afxj @ <func>` (`axfj` inspects a single instruction).
- CFG JSON uses `agf j @ <addr>`; relocation patching is `e bin.relocs=true` (not `bin.relocs.apply`).
- Never line-grep (`~`) single-line JSON (`aflj~...`); use `sql_query` or structured tools.
"#;

/// Read-only SQLite WAL mirror DDL and example queries exposed via `rizin://docs/sql-schema`.
pub const SQL_SCHEMA_DOC: &str = r#"# Rizin MCP Read-Only SQLite Mirror Schema (`sql_query`)

`sql_query` runs read-only `SELECT` and schema `PRAGMA table_info`/`table_list` queries against a per-session SQLite WAL mirror populated lazily per referenced table and invalidated automatically after mutations (pass `refresh=true` to force a rebuild).

Capabilities:
- Supports `0x...` hex literals and unsigned 64-bit comparisons (`<`, `<=`, `>`, `>=`, `BETWEEN`) including high/kernel addresses `>= 0x8000000000000000`.
- Auto-formats address columns as `0x...` (`format_hex=true`, default).
- Supports batched queries (`queries: [...]` or `;`-separated `SELECT` statements).
- Enforces read-only access via `SQLITE_OPEN_READ_ONLY`, a C-level SQLite authorizer blocking writes/DDL/`ATTACH`/mutating `PRAGMA`, row limits (`max_rows`, default 200, max 2000), and progress-handler timeout/cancellation.

## Pre-Built Views
- `v_function_hotspots`: `(addr, addr_hex, name, size, realsz, nbbs, edges, cc, ninstrs, xrefs_in, xrefs_out)`
- `v_string_xrefs`: `(string_addr, string_addr_hex, string_type, section, string_value, xref_addr, xref_addr_hex, xref_type, func_addr, func_addr_hex, func_name)`
- `v_import_xrefs`: `(libname, import_name, import_addr, import_addr_hex, xref_addr, xref_addr_hex, xref_type, func_addr, func_addr_hex, func_name)`
- `v_callgraph`: `(caller_addr, caller_addr_hex, caller_name, callsite_addr, callsite_addr_hex, callee_addr, callee_addr_hex, callee_name)`

## Base Tables
- `functions(addr, name, size, realsz, nbbs, edges, cc, ninstrs, nargs, nlocals, signature, calltype)`
- `strings(vaddr, paddr, length, size, section, type, value)`
- `imports(ordinal, name, libname, bind, type, plt)`
- `exports(vaddr, paddr, name, type, size)`
- `sections(name, vaddr, paddr, size, vsize, perm, entropy)`
- `flags(name, offset, size)`
- `xrefs(from_addr, to_addr, type, opcode, from_function_ea)`
- `comments(addr, text)`
- `entries(vaddr, paddr, baddr, laddr, hvaddr, haddr, type)`
- `local_types(name, kind, size, definition)`

## Example Queries
```sql
SELECT addr, name, size, nbbs, xrefs_in, xrefs_out
FROM v_function_hotspots
WHERE size > 64 AND addr >= 0x401000
ORDER BY xrefs_in DESC, size DESC
LIMIT 15;

SELECT func_addr_hex, func_name, string_value
FROM v_string_xrefs
WHERE string_value LIKE '%http%' OR string_value LIKE '%Crypt%'
LIMIT 50;
```
"#;

/// Common radare2-to-Rizin syntax traps surfaced alongside `reference` queries.
const TRAP_HINTS: &[(&str, &str)] = &[
    (
        "afvn",
        "Rizin `afvn` argument order is `afvn <new_name> <old_name> @ <addr>` (new name first).",
    ),
    (
        "axfj",
        "`axfj` returns xrefs for a single instruction; use `afxj @ <func>` for whole-function xrefs.",
    ),
    (
        "afxj",
        "`afxj @ <func>` lists all cross-references inside a function (prefer over single-instruction `axfj`).",
    ),
    (
        "agj",
        "Rizin CFG JSON is `agf j @ <addr>` (with a space before `j`), not radare2 `agj`.",
    ),
    (
        "agf",
        "Rizin CFG JSON is `agf j @ <addr>` (space-separated `j`).",
    ),
    (
        "/cj",
        "Rizin cryptographic constant search is `/cmj` (not radare2 `/cj`).",
    ),
    (
        "bin.relocs.apply",
        "In Rizin, relocation patching is `e bin.relocs=true` (not radare2 `bin.relocs.apply`).",
    ),
    (
        "f ",
        "Use `f+ <name> <size> @ <addr>` to add a flag without colliding with an existing flag at that address.",
    ),
    (
        "CCu",
        "Use `CCu base64:<b64> @ <addr>` to set comments containing semicolons, quotes, or `@` verbatim.",
    ),
    (
        "psw",
        "Use `psw @ <addr>` / `pswj @ <addr>` to read UTF-16LE wide strings.",
    ),
];

/// Return relevant radare2-to-Rizin trap hints matching `query`, if any.
pub fn lookup_trap_hints(query: &str) -> Vec<&'static str> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut hints = Vec::new();
    for &(key, hint) in TRAP_HINTS {
        let kl = key.trim().to_ascii_lowercase();
        if q == kl || q.contains(&kl) || kl.contains(&q) {
            hints.push(hint);
        }
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trap_hints_match_common_r2_differences() {
        assert!(!lookup_trap_hints("afvn").is_empty());
        assert!(!lookup_trap_hints("agj").is_empty());
        assert!(!lookup_trap_hints("bin.relocs.apply").is_empty());
        assert!(lookup_trap_hints("zzz_nonexistent_cmd_xyz").is_empty());
    }
}

// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! On-demand MCP documentation resources and radare2-to-Rizin syntax trap hints.

/// Workflow guide exposed via `rizin://docs/workflow`.
pub const WORKFLOW_DOC: &str = r#"# Rizin MCP Workflow Guide

## 1. Multi-Session Lifecycle & Leases
- `open_file(path, project?, journal_path?, arch?, bits?, base_addr?, include_summary?, new_session?, reuse?, client_id?)`:
  Opens a binary, Rizin URI, or raw shellcode blob (`arch="x86"`, `bits=32|64`, `base_addr="0x10000000"`).
  Pass `journal_path` (`.rz`, requires `--allow-write`) to auto-append mutations and replay them on reopen.
  Returns `session_id`, `lease_id`, binary `info`, and optional `summary` triage card.
- `list_sessions()`: Lists all active sessions, bound `.rzdb` projects, `.rz` journals, and lease counts.
- `save_project(path?, session_id?)`: Persists annotations and analysis to a `.rzdb` project (`Ps`).
- `close_file(session_id?, lease_id?, save?, force?)`: Releases one lease (keeping the session warm while other leases remain) or closes the session.
- Optional per-call overrides accepted by any tool: `session_id`, `timeout_secs` (`1..=--command-timeout`), and `max_output_bytes` (`256..=--max-output-bytes`).

## 2. Recommended Analysis Flow
1. **Triage**: Open with `include_summary=true` and query structure via `sql_query` (views: `v_function_hotspots`, `v_reachable_functions`, `v_string_xrefs`, `v_import_xrefs`, `v_callgraph`).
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
- `v_function_hotspots`: `(addr, addr_hex, name, size, realsz, nbbs, edges, cc, ninstrs, xrefs_in, xrefs_out, is_lib)`
- `v_string_xrefs`: `(string_addr, string_addr_hex, string_type, section, string_value, xref_addr, xref_addr_hex, xref_type, func_addr, func_addr_hex, func_name)`
- `v_import_xrefs`: `(libname, import_name, import_addr, import_addr_hex, xref_addr, xref_addr_hex, xref_type, func_addr, func_addr_hex, func_name)`
- `v_callgraph`: `(caller_addr, caller_addr_hex, caller_name, callsite_addr, callsite_addr_hex, callee_addr, callee_addr_hex, callee_name)`
- `v_reachable_functions`: `(addr, addr_hex, name, size, cc, ninstrs, min_depth, root_kind, is_lib)` — functions reachable from `entries`, `exports`, or standard entry symbols (`entry0`/`main`/`DllMain`) across `v_callgraph` (depth <= 32, cycle-safe)

## Base Tables
- `functions(addr, name, size, realsz, nbbs, edges, cc, ninstrs, nargs, nlocals, signature, calltype, is_lib)`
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
    (
        "psz",
        "In Rizin 0.10, `psz`/`pszj` is replaced by `ps`/`psj @ <addr>`.",
    ),
    (
        "e asm.var.sub",
        "Legacy radare2 `asm.var.sub` is renamed to `asm.sub.var` in Rizin 0.10 (use `e asm.sub.var=true`).",
    ),
    (
        "el",
        "Bare `e` / `e~` does not list config variables in Rizin 0.10; use `el` or `el~<filter>`.",
    ),
    (
        "acl",
        "Bare `ac` / `acj` does not list classes in Rizin (`ac <name>` adds a class); use `acl` / `aclj`.",
    ),
    (
        "flj",
        "Legacy JSON list commands `fj`/`CCj`/`afvj`/`axj`/`dbj` are `flj`/`CClj`/`afvlj`/`axlj`/`dblj` in Rizin 0.10.",
    ),
    (
        "CCa",
        "Legacy `CCa <addr> <text>` is replaced by `CCu \"<text>\" @ <addr>` (or `CCu base64:<b64> @ <addr>`).",
    ),
    (
        "axff",
        "Legacy `axff`/`axffj` is replaced by `afx`/`afxj @ <func>` in Rizin 0.10.",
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

/// Match a failing raw Rizin command against common radare2-to-Rizin 0.10
/// syntax traps and return a single actionable hint, if applicable.
pub fn lookup_trap_hint_for_command(cmd: &str) -> Option<&'static str> {
    for raw_seg in crate::util::split_rz_semicolons(cmd) {
        let s = raw_seg.trim();
        if s.is_empty() {
            continue;
        }
        let head = s
            .split(|c: char| c.is_whitespace() || matches!(c, '@' | '~' | '|' | '"' | '\''))
            .next()
            .unwrap_or("");
        if head == "e" {
            let after_e = s[1..].trim_start();
            if after_e.is_empty() || after_e.starts_with('~') {
                return Some(
                    "Bare `e` / `e~` does not list config variables in Rizin 0.10; use `el` or `el~<filter>`.",
                );
            }
            if after_e.starts_with("asm.var.sub") {
                return Some(
                    "Legacy radare2 `asm.var.sub` is renamed to `asm.sub.var` in Rizin 0.10 (use `e asm.sub.var=true`).",
                );
            }
            if after_e.starts_with("bin.relocs.apply") {
                return Some(
                    "In Rizin, relocation patching is `e bin.relocs=true` (not radare2 `bin.relocs.apply`).",
                );
            }
        }
        if matches!(head, "ac" | "acj") {
            let rest = s[head.len()..].trim_start();
            if rest.is_empty() || rest.starts_with('~') || rest.starts_with('@') {
                return Some(
                    "Bare `ac` / `acj` does not list classes in Rizin (`ac <name>` adds a class); use `acl` / `aclj`.",
                );
            }
        }
        match head {
            "agj" | "agfj" | "agfJ" => {
                return Some(
                    "Rizin CFG JSON is `agf j @ <addr>` (with a space before `j`), not `agj`/`agfj`.",
                );
            }
            "axff" | "axffj" => {
                return Some(
                    "Legacy `axff`/`axffj` is replaced by `afx`/`afxj @ <func>` in Rizin 0.10.",
                );
            }
            "psz" | "pszj" => {
                return Some("In Rizin 0.10, `psz`/`pszj` is replaced by `ps`/`psj @ <addr>`.");
            }
            "fj" | "CCj" | "afvj" | "axj" | "dbj" => {
                return Some(
                    "Legacy JSON list commands `fj`/`CCj`/`afvj`/`axj`/`dbj` are `flj`/`CClj`/`afvlj`/`axlj`/`dblj` in Rizin 0.10.",
                );
            }
            "CCa" => {
                return Some(
                    "Legacy `CCa <addr> <text>` is replaced by `CCu \"<text>\" @ <addr>` (or `CCu base64:<b64> @ <addr>`).",
                );
            }
            "afvn" => {
                return Some(
                    "Rizin `afvn` argument order is `afvn <new_name> <old_name> @ <addr>` (new name first).",
                );
            }
            "/cj" => {
                return Some("Rizin cryptographic constant search is `/cmj` (not radare2 `/cj`).");
            }
            _ => {}
        }
    }
    None
}

/// Maximum size of a local `rizin-analysis/SKILL.md` file read into memory.
const MAX_SKILL_BYTES: u64 = 256 * 1024;

/// Fallback notice served for `rizin://docs/rizin-analysis` when no local
/// `skills/rizin-analysis/SKILL.md` is installed.
const SKILL_NOT_FOUND_DOC: &str = r#"# Rizin Analysis Skill (`rizin://docs/rizin-analysis`)

No local `skills/rizin-analysis/SKILL.md` was found on disk (network fetches are disabled).

To expose the upstream Rizin 0.10 CLI/RzIL/table-query skill locally, start `rizin-mcp` with:

```sh
rizin-mcp --rizin-skill /path/to/rizin/skills/rizin-analysis/SKILL.md
```

Or set the `RIZIN_MCP_SKILL_PATH` environment variable.
"#;

/// Load Rizin's `skills/rizin-analysis/SKILL.md` from local disk only (never
/// performs outbound network requests).
///
/// Search order:
/// 1. `explicit` (`--rizin-skill`)
/// 2. `RIZIN_MCP_SKILL_PATH` environment variable
/// 3. `<rizin-prefix>/share[/doc]/rizin/skills/rizin-analysis/SKILL.md`
/// 4. `/usr/local/share/rizin/skills/rizin-analysis/SKILL.md` and `/usr/share/...`
/// 5. Ancestors of the current working directory (`skills/rizin-analysis/SKILL.md`)
pub fn load_local_rizin_skill(explicit: Option<&std::path::Path>, rizin_binary: &str) -> String {
    use std::path::{Path, PathBuf};

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = explicit {
        candidates.push(p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("RIZIN_MCP_SKILL_PATH") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Some(prefix) = Path::new(rizin_binary)
        .parent()
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
    {
        candidates.push(prefix.join("share/rizin/skills/rizin-analysis/SKILL.md"));
        candidates.push(prefix.join("share/doc/rizin/skills/rizin-analysis/SKILL.md"));
    }
    candidates.push(PathBuf::from(
        "/usr/local/share/rizin/skills/rizin-analysis/SKILL.md",
    ));
    candidates.push(PathBuf::from(
        "/usr/share/rizin/skills/rizin-analysis/SKILL.md",
    ));
    if let Ok(cwd) = std::env::current_dir() {
        let mut cur = Some(cwd.as_path());
        for _ in 0..4 {
            if let Some(dir) = cur {
                candidates.push(dir.join("skills/rizin-analysis/SKILL.md"));
                cur = dir.parent();
            } else {
                break;
            }
        }
    }

    for path in candidates {
        if let Ok(meta) = std::fs::metadata(&path)
            && meta.is_file()
            && meta.len() <= MAX_SKILL_BYTES
            && let Ok(text) = std::fs::read_to_string(&path)
        {
            return text;
        }
    }
    SKILL_NOT_FOUND_DOC.to_string()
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

        assert!(lookup_trap_hint_for_command("e").is_some());
        assert!(lookup_trap_hint_for_command("e~asm").is_some());
        assert!(lookup_trap_hint_for_command("e asm.var.sub=true").is_some());
        assert!(lookup_trap_hint_for_command("e bin.relocs.apply=true").is_some());
        assert!(lookup_trap_hint_for_command("ac~Foo").is_some());
        assert!(lookup_trap_hint_for_command("agj @ entry0").is_some());
        assert!(lookup_trap_hint_for_command("axffj @ main").is_some());
        assert!(lookup_trap_hint_for_command("psz @ 0x1000").is_some());
        assert!(lookup_trap_hint_for_command("fj").is_some());
        assert!(lookup_trap_hint_for_command("CCa 0x1000 hello").is_some());

        // Valid Rizin 0.10 commands must not trigger false-positive trap hints.
        assert!(lookup_trap_hint_for_command("el~asm").is_none());
        assert!(lookup_trap_hint_for_command("e asm.sub.var=true").is_none());
        assert!(lookup_trap_hint_for_command("ac MyClass").is_none());
        assert!(lookup_trap_hint_for_command("acl").is_none());
        assert!(lookup_trap_hint_for_command("ps @ 0x1000").is_none());
        assert!(lookup_trap_hint_for_command("flj").is_none());
    }

    #[test]
    fn load_local_rizin_skill_reads_explicit_file_and_falls_back_cleanly() {
        let tmp =
            std::env::temp_dir().join(format!("rizin-mcp-skill-test-{}.md", std::process::id()));
        std::fs::write(&tmp, "# Custom Local Skill\nbody\n").unwrap();
        let loaded = load_local_rizin_skill(Some(&tmp), "rizin");
        assert!(loaded.contains("# Custom Local Skill"));
        let _ = std::fs::remove_file(&tmp);

        let fallback = load_local_rizin_skill(
            Some(std::path::Path::new("/definitely/missing/SKILL.md")),
            "/nonexistent/bin/rizin",
        );
        assert!(
            fallback.contains("--rizin-skill") || fallback.contains("rizin-analysis"),
            "{fallback}"
        );
    }
}

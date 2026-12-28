// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Per-session read-only SQLite WAL mirror (`sql_query`).
//!
//! Materializes Rizin analysis tables (`functions`, `strings`, `imports`,
//! `exports`, `sections`, `flags`, `xrefs`, `comments`, `entries`,
//! `local_types`) lazily per referenced table into a private `0700` temporary
//! SQLite database. Queries run against a separate read-only connection with a
//! C-level SQLite authorizer, progress-handler timeout/cancellation, `0x...`
//! hex literal conversion, and unsigned 64-bit comparison rewriting so high
//! addresses (`>= 0x8000000000000000`) compare accurately despite SQLite's
//! signed 64-bit `INTEGER` storage.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::backend::Backend;
use crate::error::RizinError;
use crate::status::CmdStatus;
use crate::util::lookup_containing_function;

/// Field projections sent to `rizin --rpc` `cmdj` so `SqliteMirror::sync_tables`
/// avoids serializing heavy unused nested arrays (such as `callrefs`/`datarefs`/
/// `codexrefs`/`bpvars` on `aflj`).
const FUNCTIONS_FIELDS: &[&str] = &[
    "offset",
    "addr",
    "name",
    "size",
    "realsz",
    "nbbs",
    "edges",
    "cc",
    "ninstrs",
    "nargs",
    "nlocals",
    "signature",
    "calltype",
    "is-lib",
    "is_lib",
];
const STRINGS_FIELDS: &[&str] = &[
    "vaddr", "paddr", "length", "size", "section", "type", "string", "value",
];
const IMPORTS_FIELDS: &[&str] = &["ordinal", "name", "libname", "bind", "type", "plt"];
const EXPORTS_FIELDS: &[&str] = &["vaddr", "paddr", "name", "type", "size"];
const SECTIONS_FIELDS: &[&str] = &["name", "vaddr", "paddr", "size", "vsize", "perm", "entropy"];
const FLAGS_FIELDS: &[&str] = &["name", "offset", "size"];
const XREFS_FIELDS: &[&str] = &["from", "to", "type", "opcode"];
const COMMENTS_FIELDS: &[&str] = &["offset", "addr", "name", "text", "comment"];
const ENTRIES_FIELDS: &[&str] = &[
    "vaddr", "paddr", "baddr", "laddr", "hvaddr", "haddr", "type",
];

/// Default row cap per query statement.
pub const DEFAULT_MAX_ROWS: usize = 200;
/// Hard upper bound on rows returned per query statement.
pub const HARD_MAX_ROWS: usize = 2000;
/// Maximum number of batched SQL statements in a single call.
pub const MAX_BATCH_QUERIES: usize = 16;
/// Maximum wall-clock duration allowed for a single read-only SQL query.
const SQL_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// All base tables supported by the SQLite mirror.
pub const ALL_TABLES: &[&str] = &[
    "functions",
    "strings",
    "imports",
    "exports",
    "sections",
    "flags",
    "xrefs",
    "comments",
    "entries",
    "local_types",
];

/// Address columns automatically formatted as `0x...` when `format_hex=true`.
const HEX_ADDR_COLUMNS: &[&str] = &[
    "addr",
    "vaddr",
    "paddr",
    "offset",
    "from_addr",
    "to_addr",
    "from_function_ea",
    "plt",
    "baddr",
    "laddr",
    "hvaddr",
    "haddr",
    "string_addr",
    "xref_addr",
    "func_addr",
    "import_addr",
    "caller_addr",
    "callsite_addr",
    "callee_addr",
];

/// PRAGMA names permitted by the read-only authorizer.
const SAFE_PRAGMAS: &[&str] = &[
    "table_info",
    "table_list",
    "table_xinfo",
    "index_list",
    "index_info",
];

const SCHEMA_SQL: &str = r#"
CREATE TABLE functions (
  addr INTEGER PRIMARY KEY,
  name TEXT,
  size INTEGER,
  realsz INTEGER,
  nbbs INTEGER,
  edges INTEGER,
  cc INTEGER,
  ninstrs INTEGER,
  nargs INTEGER,
  nlocals INTEGER,
  signature TEXT,
  calltype TEXT,
  is_lib INTEGER DEFAULT 0
);
CREATE TABLE strings (
  vaddr INTEGER PRIMARY KEY,
  paddr INTEGER,
  length INTEGER,
  size INTEGER,
  section TEXT,
  type TEXT,
  value TEXT
);
CREATE TABLE imports (
  ordinal INTEGER,
  name TEXT,
  libname TEXT,
  bind TEXT,
  type TEXT,
  plt INTEGER
);
CREATE TABLE exports (
  vaddr INTEGER,
  paddr INTEGER,
  name TEXT,
  type TEXT,
  size INTEGER
);
CREATE TABLE sections (
  name TEXT,
  vaddr INTEGER,
  paddr INTEGER,
  size INTEGER,
  vsize INTEGER,
  perm TEXT,
  entropy REAL
);
CREATE TABLE flags (
  name TEXT,
  offset INTEGER,
  size INTEGER
);
CREATE TABLE xrefs (
  from_addr INTEGER,
  to_addr INTEGER,
  type TEXT,
  opcode TEXT,
  from_function_ea INTEGER
);
CREATE TABLE comments (
  addr INTEGER PRIMARY KEY,
  text TEXT
);
CREATE TABLE entries (
  vaddr INTEGER PRIMARY KEY,
  paddr INTEGER,
  baddr INTEGER,
  laddr INTEGER,
  hvaddr INTEGER,
  haddr INTEGER,
  type TEXT
);
CREATE TABLE local_types (
  name TEXT PRIMARY KEY,
  kind TEXT,
  size INTEGER,
  definition TEXT
);

CREATE INDEX idx_functions_name ON functions(name);
CREATE INDEX idx_functions_range ON functions(addr, size);
CREATE INDEX idx_strings_value ON strings(value);
CREATE INDEX idx_imports_name ON imports(name);
CREATE INDEX idx_imports_plt ON imports(plt);
CREATE INDEX idx_flags_offset ON flags(offset);
CREATE INDEX idx_xrefs_from ON xrefs(from_addr);
CREATE INDEX idx_xrefs_to ON xrefs(to_addr);
CREATE INDEX idx_xrefs_from_func ON xrefs(from_function_ea);
CREATE INDEX idx_entries_type ON entries(type);
CREATE INDEX idx_local_types_kind ON local_types(kind);

CREATE VIEW v_function_hotspots AS
SELECT
  f.addr,
  printf('0x%x', f.addr) AS addr_hex,
  f.name,
  f.size,
  f.realsz,
  f.nbbs,
  f.edges,
  f.cc,
  f.ninstrs,
  (SELECT COUNT(*) FROM xrefs x WHERE x.to_addr = f.addr) AS xrefs_in,
  (SELECT COUNT(*) FROM xrefs x WHERE x.from_function_ea = f.addr) AS xrefs_out,
  f.is_lib
FROM functions f;

CREATE VIEW v_string_xrefs AS
SELECT
  s.vaddr AS string_addr,
  printf('0x%x', s.vaddr) AS string_addr_hex,
  s.type AS string_type,
  s.section,
  s.value AS string_value,
  x.from_addr AS xref_addr,
  CASE WHEN x.from_addr IS NOT NULL THEN printf('0x%x', x.from_addr) END AS xref_addr_hex,
  x.type AS xref_type,
  f.addr AS func_addr,
  CASE WHEN f.addr IS NOT NULL THEN printf('0x%x', f.addr) END AS func_addr_hex,
  f.name AS func_name
FROM strings s
LEFT JOIN xrefs x ON x.to_addr = s.vaddr
LEFT JOIN functions f ON f.addr = x.from_function_ea;

CREATE VIEW v_import_xrefs AS
SELECT
  i.libname,
  i.name AS import_name,
  i.plt AS import_addr,
  printf('0x%x', i.plt) AS import_addr_hex,
  x.from_addr AS xref_addr,
  CASE WHEN x.from_addr IS NOT NULL THEN printf('0x%x', x.from_addr) END AS xref_addr_hex,
  x.type AS xref_type,
  f.addr AS func_addr,
  CASE WHEN f.addr IS NOT NULL THEN printf('0x%x', f.addr) END AS func_addr_hex,
  f.name AS func_name
FROM imports i
LEFT JOIN xrefs x ON x.to_addr = i.plt AND i.plt != 0
LEFT JOIN functions f ON f.addr = x.from_function_ea;

CREATE VIEW v_callgraph AS
SELECT
  caller.addr AS caller_addr,
  printf('0x%x', caller.addr) AS caller_addr_hex,
  caller.name AS caller_name,
  x.from_addr AS callsite_addr,
  printf('0x%x', x.from_addr) AS callsite_addr_hex,
  x.to_addr AS callee_addr,
  printf('0x%x', x.to_addr) AS callee_addr_hex,
  COALESCE(
    callee.name,
    (SELECT imp.name FROM imports imp WHERE imp.plt = x.to_addr AND imp.plt != 0 LIMIT 1),
    (SELECT fl.name FROM flags fl WHERE fl.offset = x.to_addr LIMIT 1),
    ''
  ) AS callee_name
FROM xrefs x
JOIN functions caller ON caller.addr = x.from_function_ea
LEFT JOIN functions callee ON callee.addr = x.to_addr
WHERE UPPER(x.type) = 'CALL';

CREATE VIEW v_reachable_functions AS
WITH RECURSIVE roots(addr, root_kind) AS (
  SELECT e.vaddr, COALESCE(NULLIF(e.type, ''), 'entry') FROM entries e
  UNION
  SELECT ex.vaddr, 'export' FROM exports ex
  UNION
  SELECT f.addr, 'symbol' FROM functions f
  WHERE LOWER(f.name) IN ('entry0', 'main', 'sym.main', 'dllmain', 'sym.dllmain', 'winmain', 'wwinmain')
     OR LOWER(f.name) LIKE 'entry.%'
),
walk(addr, depth, root_kind, path) AS (
  SELECT f.addr, 0, r.root_kind, ',' || f.addr || ','
  FROM roots r
  JOIN functions f ON f.addr = r.addr
  UNION ALL
  SELECT cg.callee_addr, w.depth + 1, w.root_kind, w.path || cg.callee_addr || ','
  FROM walk w
  JOIN v_callgraph cg ON cg.caller_addr = w.addr
  JOIN functions cf ON cf.addr = cg.callee_addr
  WHERE w.depth < 32
    AND instr(w.path, ',' || cg.callee_addr || ',') = 0
)
SELECT
  f.addr,
  printf('0x%x', f.addr) AS addr_hex,
  f.name,
  f.size,
  f.cc,
  f.ninstrs,
  MIN(w.depth) AS min_depth,
  MIN(w.root_kind) AS root_kind,
  f.is_lib
FROM walk w
JOIN functions f ON f.addr = w.addr
GROUP BY f.addr, f.name, f.size, f.cc, f.ninstrs, f.is_lib;
"#;

/// Per-session SQLite WAL mirror backed by a private `0700` temp directory.
pub struct SqliteMirror {
    dir: PathBuf,
    path: PathBuf,
    rev: u64,
    loaded: BTreeSet<String>,
    func_intervals: Vec<(u64, u64, String)>,
}

impl SqliteMirror {
    /// Allocate a fresh private `0700` directory for this session's SQLite DB.
    ///
    /// # Errors
    /// Returns [`RizinError::Io`] if the temporary directory cannot be created.
    pub fn create(rev: u64) -> Result<Self, RizinError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("rizin-mcp-sql-{}-{n}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| RizinError::Io(format!("cannot create {}: {e}", dir.display())))?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| RizinError::Io(e.to_string()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir(&dir)
                .map_err(|e| RizinError::Io(format!("cannot create {}: {e}", dir.display())))?;
        }
        let path = dir.join("mirror.sqlite");
        Ok(Self {
            dir,
            path,
            rev,
            loaded: BTreeSet::new(),
            func_intervals: Vec::new(),
        })
    }

    /// Path to the on-disk SQLite database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Ensure every table in `needed` is populated for the current
    /// `mutation_rev`, resetting the DB if mutated or `force_refresh` is true.
    ///
    /// # Errors
    /// Propagates backend errors (timeouts, cancellation, I/O/framing failures,
    /// dead sessions) and returns [`RizinError::Io`] if SQLite initialization
    /// or writes fail. Tables are only marked loaded after the transaction
    /// commits successfully.
    pub async fn sync_tables(
        &mut self,
        backend: &Backend,
        mutation_rev: u64,
        force_refresh: bool,
        needed: &BTreeSet<String>,
        cancel: Option<&CancellationToken>,
    ) -> Result<(), RizinError> {
        let need_reset = force_refresh || self.rev != mutation_rev || !self.path.is_file();
        if need_reset {
            for suffix in ["", "-wal", "-shm"] {
                let p = PathBuf::from(format!("{}{suffix}", self.path.display()));
                let _ = std::fs::remove_file(p);
            }
            self.loaded.clear();
            self.func_intervals.clear();
            self.rev = mutation_rev;
            let conn = Connection::open(&self.path)
                .map_err(|e| RizinError::Io(format!("sqlite open failed: {e}")))?;
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF;")
                .map_err(|e| RizinError::Io(format!("sqlite pragma failed: {e}")))?;
            conn.execute_batch(SCHEMA_SQL)
                .map_err(|e| RizinError::Io(format!("sqlite schema init failed: {e}")))?;
        }

        let mut to_load: Vec<String> = needed
            .iter()
            .filter(|t| ALL_TABLES.contains(&t.as_str()) && !self.loaded.contains(*t))
            .cloned()
            .collect();
        // Ensure `functions` loads before `xrefs` so `from_function_ea` resolves.
        if to_load.iter().any(|t| t == "xrefs")
            && !self.loaded.contains("functions")
            && !to_load.iter().any(|t| t == "functions")
        {
            to_load.push("functions".into());
        }
        to_load.sort_by_key(|t| if t == "functions" { 0 } else { 1 });

        if to_load.is_empty() {
            return Ok(());
        }

        // Collect Rizin JSON payloads asynchronously before entering the
        // synchronous SQLite transaction. Any backend failure aborts before
        // touching SQLite or `self.loaded`.
        let mut fetched: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let mut local_types_rows: Vec<(String, String, i64, String)> = Vec::new();
        for tbl in &to_load {
            match tbl.as_str() {
                "functions" => {
                    fetched.insert(
                        tbl.clone(),
                        cmdj_array(backend, "aflj", Some(FUNCTIONS_FIELDS), cancel).await?,
                    );
                }
                "strings" => {
                    let mut arr = cmdj_array(backend, "izj", Some(STRINGS_FIELDS), cancel).await?;
                    if arr.is_empty() {
                        arr = cmdj_array(backend, "izzj", Some(STRINGS_FIELDS), cancel).await?;
                    }
                    fetched.insert(tbl.clone(), arr);
                }
                "imports" => {
                    fetched.insert(
                        tbl.clone(),
                        cmdj_array(backend, "iij", Some(IMPORTS_FIELDS), cancel).await?,
                    );
                }
                "exports" => {
                    fetched.insert(
                        tbl.clone(),
                        cmdj_array(backend, "iEj", Some(EXPORTS_FIELDS), cancel).await?,
                    );
                }
                "sections" => {
                    fetched.insert(
                        tbl.clone(),
                        cmdj_array(backend, "iSj", Some(SECTIONS_FIELDS), cancel).await?,
                    );
                }
                "flags" => {
                    fetched.insert(
                        tbl.clone(),
                        cmdj_array(backend, "flj", Some(FLAGS_FIELDS), cancel).await?,
                    );
                }
                "xrefs" => {
                    fetched.insert(
                        tbl.clone(),
                        cmdj_array(backend, "axlj", Some(XREFS_FIELDS), cancel).await?,
                    );
                }
                "comments" => {
                    fetched.insert(
                        tbl.clone(),
                        cmdj_array(backend, "CClj", Some(COMMENTS_FIELDS), cancel).await?,
                    );
                }
                "entries" => {
                    fetched.insert(
                        tbl.clone(),
                        cmdj_array(backend, "iej", Some(ENTRIES_FIELDS), cancel).await?,
                    );
                }
                "local_types" => {
                    local_types_rows = collect_local_types(backend, cancel).await?;
                }
                _ => {}
            }
        }

        let mut conn = Connection::open(&self.path)
            .map_err(|e| RizinError::Io(format!("sqlite open failed: {e}")))?;
        let tx = conn
            .transaction()
            .map_err(|e| RizinError::Io(format!("sqlite tx failed: {e}")))?;

        let mut new_func_intervals: Option<Vec<(u64, u64, String)>> = None;
        for tbl in &to_load {
            match tbl.as_str() {
                "functions" => {
                    let rows = fetched.get(tbl).map(Vec::as_slice).unwrap_or(&[]);
                    let mut stmt = tx
                        .prepare(
                            "INSERT OR REPLACE INTO functions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                        )
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    let mut intervals = Vec::with_capacity(rows.len());
                    for f in rows {
                        let addr = val_u64(f.get("offset").or_else(|| f.get("addr")));
                        let size = val_u64(f.get("size"));
                        let realsz = val_u64(f.get("realsz"));
                        let name = val_str(f.get("name"));
                        let eff = if realsz > 0 && size > 0x10000 {
                            realsz
                        } else {
                            size
                        };
                        if eff > 0 {
                            intervals.push((addr, addr.saturating_add(eff), name.to_string()));
                        }
                        stmt.execute(params![
                            addr as i64,
                            name,
                            size as i64,
                            realsz as i64,
                            val_i64(f.get("nbbs")),
                            val_i64(f.get("edges")),
                            val_i64(f.get("cc")),
                            val_i64(f.get("ninstrs")),
                            val_i64(f.get("nargs")),
                            val_i64(f.get("nlocals")),
                            val_str(f.get("signature")),
                            val_str(f.get("calltype")),
                            val_bool_i64(f.get("is-lib").or_else(|| f.get("is_lib"))),
                        ])
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                    intervals.sort_by_key(|(s, _, _)| *s);
                    new_func_intervals = Some(intervals);
                }
                "strings" => {
                    let rows = fetched.get(tbl).map(Vec::as_slice).unwrap_or(&[]);
                    let mut stmt = tx
                        .prepare(
                            "INSERT OR REPLACE INTO strings VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        )
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    for s in rows {
                        stmt.execute(params![
                            val_u64(s.get("vaddr")) as i64,
                            val_u64(s.get("paddr")) as i64,
                            val_i64(s.get("length")),
                            val_i64(s.get("size")),
                            val_str(s.get("section")),
                            val_str(s.get("type")),
                            val_str(s.get("string").or_else(|| s.get("value"))),
                        ])
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                }
                "imports" => {
                    let rows = fetched.get(tbl).map(Vec::as_slice).unwrap_or(&[]);
                    let mut stmt = tx
                        .prepare("INSERT INTO imports VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    for i in rows {
                        stmt.execute(params![
                            val_i64(i.get("ordinal")),
                            val_str(i.get("name")),
                            val_str(i.get("libname")),
                            val_str(i.get("bind")),
                            val_str(i.get("type")),
                            val_u64(i.get("plt")) as i64,
                        ])
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                }
                "exports" => {
                    let rows = fetched.get(tbl).map(Vec::as_slice).unwrap_or(&[]);
                    let mut stmt = tx
                        .prepare("INSERT INTO exports VALUES (?1, ?2, ?3, ?4, ?5)")
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    for e in rows {
                        stmt.execute(params![
                            val_u64(e.get("vaddr")) as i64,
                            val_u64(e.get("paddr")) as i64,
                            val_str(e.get("name")),
                            val_str(e.get("type")),
                            val_i64(e.get("size")),
                        ])
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                }
                "sections" => {
                    let rows = fetched.get(tbl).map(Vec::as_slice).unwrap_or(&[]);
                    let mut stmt = tx
                        .prepare("INSERT INTO sections VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    for sec in rows {
                        let entropy = sec.get("entropy").and_then(Value::as_f64).unwrap_or(0.0);
                        stmt.execute(params![
                            val_str(sec.get("name")),
                            val_u64(sec.get("vaddr")) as i64,
                            val_u64(sec.get("paddr")) as i64,
                            val_i64(sec.get("size")),
                            val_i64(sec.get("vsize")),
                            val_str(sec.get("perm")),
                            entropy,
                        ])
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                }
                "flags" => {
                    let rows = fetched.get(tbl).map(Vec::as_slice).unwrap_or(&[]);
                    let mut stmt = tx
                        .prepare("INSERT INTO flags VALUES (?1, ?2, ?3)")
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    for fl in rows {
                        stmt.execute(params![
                            val_str(fl.get("name")),
                            val_u64(fl.get("offset")) as i64,
                            val_i64(fl.get("size")),
                        ])
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                }
                "xrefs" => {
                    let rows = fetched.get(tbl).map(Vec::as_slice).unwrap_or(&[]);
                    let intervals = new_func_intervals
                        .as_deref()
                        .unwrap_or(&self.func_intervals);
                    let mut stmt = tx
                        .prepare("INSERT INTO xrefs VALUES (?1, ?2, ?3, ?4, ?5)")
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    for xr in rows {
                        let from = val_u64(xr.get("from"));
                        let to = val_u64(xr.get("to"));
                        let from_fn =
                            lookup_containing_function(from, intervals).map(|(ea, _)| ea as i64);
                        stmt.execute(params![
                            from as i64,
                            to as i64,
                            val_str(xr.get("type")),
                            val_str(xr.get("opcode")),
                            from_fn,
                        ])
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                }
                "comments" => {
                    let rows = fetched.get(tbl).map(Vec::as_slice).unwrap_or(&[]);
                    let mut stmt = tx
                        .prepare("INSERT OR REPLACE INTO comments VALUES (?1, ?2)")
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    for c in rows {
                        stmt.execute(params![
                            val_u64(c.get("offset").or_else(|| c.get("addr"))) as i64,
                            val_str(
                                c.get("name")
                                    .or_else(|| c.get("text"))
                                    .or_else(|| c.get("comment")),
                            ),
                        ])
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                }
                "entries" => {
                    let rows = fetched.get(tbl).map(Vec::as_slice).unwrap_or(&[]);
                    let mut stmt = tx
                        .prepare(
                            "INSERT OR REPLACE INTO entries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        )
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    for en in rows {
                        stmt.execute(params![
                            val_u64(en.get("vaddr")) as i64,
                            val_u64(en.get("paddr")) as i64,
                            val_u64(en.get("baddr")) as i64,
                            val_u64(en.get("laddr")) as i64,
                            val_u64(en.get("hvaddr")) as i64,
                            val_u64(en.get("haddr")) as i64,
                            val_str(en.get("type")),
                        ])
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                }
                "local_types" => {
                    let mut stmt = tx
                        .prepare("INSERT OR REPLACE INTO local_types VALUES (?1, ?2, ?3, ?4)")
                        .map_err(|e| RizinError::Io(e.to_string()))?;
                    for (name, kind, size, defn) in &local_types_rows {
                        stmt.execute(params![name, kind, size, defn])
                            .map_err(|e| RizinError::Io(e.to_string()))?;
                    }
                }
                _ => {}
            }
        }

        tx.commit()
            .map_err(|e| RizinError::Io(format!("sqlite commit failed: {e}")))?;
        if let Some(intervals) = new_func_intervals {
            self.func_intervals = intervals;
        }
        for tbl in to_load {
            self.loaded.insert(tbl);
        }
        Ok(())
    }
}

impl Drop for SqliteMirror {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn classify_cmdj_array_result(
    res: Result<Value, RizinError>,
    backend_alive: bool,
) -> Result<Vec<Value>, RizinError> {
    match res {
        Ok(Value::Array(arr)) => Ok(arr),
        // Some Rizin commands emit `null` or `{}` when a table is empty on raw targets.
        Ok(_) => Ok(Vec::new()),
        Err(RizinError::EmptyJson { .. })
        | Err(RizinError::CommandFailed {
            status: CmdStatus::Error | CmdStatus::Failed,
            ..
        }) => {
            if !backend_alive {
                Err(RizinError::SessionClosed)
            } else {
                Ok(Vec::new())
            }
        }
        // Propagate timeouts, cancellations, transport/frame-limit I/O errors,
        // dead sessions, truncated JSON, and unknown command failures.
        Err(e) => Err(e),
    }
}

async fn cmdj_array(
    backend: &Backend,
    cmd: &str,
    fields: Option<&[&str]>,
    cancel: Option<&CancellationToken>,
) -> Result<Vec<Value>, RizinError> {
    let res = backend.cmdj_projected_streamed(cmd, fields, cancel).await;
    classify_cmdj_array_result(res, backend.is_alive())
}

async fn collect_local_types(
    backend: &Backend,
    cancel: Option<&CancellationToken>,
) -> Result<Vec<(String, String, i64, String)>, RizinError> {
    let mut by_name: BTreeMap<String, (String, i64, String)> = BTreeMap::new();
    for item in cmdj_array(backend, "tj", None, cancel).await? {
        let name = val_str(item.get("type").or_else(|| item.get("name"))).trim();
        if name.is_empty() {
            continue;
        }
        let kind = val_str(item.get("kind"));
        let kind = if kind.is_empty() { "type" } else { kind };
        by_name.insert(
            name.to_string(),
            (kind.to_string(), val_i64(item.get("size")), String::new()),
        );
    }
    for (cmd, kind) in [
        ("tsj", "struct"),
        ("tej", "enum"),
        ("tuj", "union"),
        ("ttj", "typedef"),
    ] {
        for item in cmdj_array(backend, cmd, None, cancel).await? {
            let name = val_str(item.get("name")).trim();
            if name.is_empty() {
                continue;
            }
            let prev_size = by_name.get(name).map(|(_, sz, _)| *sz).unwrap_or(0);
            let defn = item
                .get("members")
                .or_else(|| item.get("values"))
                .or_else(|| item.get("type"))
                .unwrap_or(&item)
                .to_string();
            by_name.insert(name.to_string(), (kind.to_string(), prev_size, defn));
        }
    }
    Ok(by_name
        .into_iter()
        .map(|(n, (k, sz, d))| (n, k, sz, d))
        .collect())
}

fn val_bool_i64(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Bool(b)) => i64::from(*b),
        Some(Value::Number(n)) => i64::from(n.as_i64().unwrap_or(0) != 0),
        _ => 0,
    }
}

fn val_u64(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_i64().map(|i| i as u64))
            .unwrap_or(0),
        Some(Value::String(s)) => crate::util::parse_address_u64(s).unwrap_or(0),
        _ => 0,
    }
}

fn val_i64(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_u64().map(|u| u as i64))
            .unwrap_or(0),
        Some(Value::String(s)) => crate::util::parse_address_u64(s).unwrap_or(0) as i64,
        _ => 0,
    }
}

fn val_str(v: Option<&Value>) -> &str {
    v.and_then(Value::as_str).unwrap_or("")
}

// --- SQL tokenizer, validator, table extractor, and hex/u64 rewriter -------

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ws,
    Comment,
    Str,
    QIdent,
    Hex,
    Num,
    Ident,
    Op,
    Punct,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    text: String,
}

fn tokenize_sql(sql: &str) -> Vec<Token> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut out = Vec::new();
    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            let start = i;
            while i < n && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push(Token {
                kind: TokKind::Ws,
                text: sql[start..i].to_string(),
            });
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(Token {
                kind: TokKind::Comment,
                text: sql[start..i].to_string(),
            });
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            out.push(Token {
                kind: TokKind::Comment,
                text: sql[start..i].to_string(),
            });
            continue;
        }
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < n && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out.push(Token {
                kind: TokKind::Str,
                text: sql[start..i].to_string(),
            });
            continue;
        }
        if b == b'"' || b == b'`' {
            let q = b;
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == q {
                    i += 1;
                    if i < n && bytes[i] == q {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out.push(Token {
                kind: TokKind::QIdent,
                text: sql[start..i].to_string(),
            });
            continue;
        }
        if b == b'0'
            && i + 2 < n
            && matches!(bytes[i + 1], b'x' | b'X')
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let start = i;
            i += 2;
            while i < n && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            out.push(Token {
                kind: TokKind::Hex,
                text: sql[start..i].to_string(),
            });
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < n && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            out.push(Token {
                kind: TokKind::Num,
                text: sql[start..i].to_string(),
            });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(Token {
                kind: TokKind::Ident,
                text: sql[start..i].to_string(),
            });
            continue;
        }
        if i + 1 < n {
            let two = &sql[i..i + 2];
            if matches!(two, "<=" | ">=" | "!=" | "<>" | "||" | "<<" | ">>") {
                out.push(Token {
                    kind: TokKind::Op,
                    text: two.to_string(),
                });
                i += 2;
                continue;
            }
        }
        if matches!(
            b,
            b'=' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'~'
        ) {
            out.push(Token {
                kind: TokKind::Op,
                text: sql[i..i + 1].to_string(),
            });
            i += 1;
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        let len = ch.len_utf8();
        out.push(Token {
            kind: TokKind::Punct,
            text: sql[i..i + len].to_string(),
        });
        i += len;
    }
    out
}

/// Split `;`-separated SQL statements while honoring quotes and comments.
pub fn split_sql_statements(sql: &str) -> Vec<String> {
    let mut stmts = Vec::new();
    let mut cur = String::new();
    for tok in tokenize_sql(sql) {
        if tok.kind == TokKind::Punct && tok.text == ";" {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                stmts.push(trimmed.to_string());
            }
            cur.clear();
        } else {
            cur.push_str(&tok.text);
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        stmts.push(trimmed.to_string());
    }
    stmts
}

/// Validate that a single SQL statement is read-only (`SELECT`, `WITH ...`, or
/// a safe schema `PRAGMA`).
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] or [`RizinError::NotPermitted`] for
/// disallowed or write statements.
pub fn validate_readonly_statement(stmt: &str) -> Result<(), RizinError> {
    let sig: Vec<Token> = tokenize_sql(stmt)
        .into_iter()
        .filter(|t| !matches!(t.kind, TokKind::Ws | TokKind::Comment))
        .collect();
    let Some(first) = sig.first() else {
        return Err(RizinError::InvalidArgument {
            arg: stmt.to_string(),
            reason: "SQL statement is empty".into(),
        });
    };
    if first.kind != TokKind::Ident {
        return Err(RizinError::NotPermitted(
            "only SELECT, WITH, and read-only schema PRAGMA statements are permitted".into(),
        ));
    }
    let kw = first.text.to_ascii_uppercase();
    match kw.as_str() {
        "SELECT" | "WITH" => Ok(()),
        "PRAGMA" => {
            let name = sig
                .get(1)
                .map(|t| t.text.to_ascii_lowercase())
                .unwrap_or_default();
            if SAFE_PRAGMAS.contains(&name.as_str())
                && !sig.iter().any(|t| t.kind == TokKind::Op && t.text == "=")
            {
                Ok(())
            } else {
                Err(RizinError::NotPermitted(format!(
                    "PRAGMA '{name}' is not permitted in read-only sql_query"
                )))
            }
        }
        other => Err(RizinError::NotPermitted(format!(
            "SQL keyword '{other}' is not permitted; sql_query is strictly read-only"
        ))),
    }
}

/// Extract the set of base mirror tables needed by `statements`.
pub fn extract_referenced_tables(statements: &[String]) -> BTreeSet<String> {
    let mut idents = BTreeSet::new();
    for stmt in statements {
        for tok in tokenize_sql(stmt) {
            match tok.kind {
                TokKind::Ident => {
                    idents.insert(tok.text.to_ascii_lowercase());
                }
                TokKind::QIdent if tok.text.len() >= 2 => {
                    idents.insert(tok.text[1..tok.text.len() - 1].to_ascii_lowercase());
                }
                _ => {}
            }
        }
    }
    let mut needed = BTreeSet::new();
    for (view, deps) in [
        ("v_function_hotspots", &["functions", "xrefs"][..]),
        ("v_string_xrefs", &["strings", "xrefs", "functions"][..]),
        ("v_import_xrefs", &["imports", "xrefs", "functions"][..]),
        (
            "v_callgraph",
            &["xrefs", "functions", "imports", "flags"][..],
        ),
        (
            "v_reachable_functions",
            &[
                "functions",
                "entries",
                "exports",
                "xrefs",
                "imports",
                "flags",
            ][..],
        ),
    ] {
        if idents.contains(view) {
            for &d in deps {
                needed.insert(d.to_string());
            }
        }
    }
    for &tbl in ALL_TABLES {
        if idents.contains(tbl) {
            needed.insert(tbl.to_string());
        }
    }
    if needed.contains("xrefs") {
        needed.insert("functions".into());
    }
    needed
}

#[derive(Debug, Clone)]
struct SigItem {
    kind: TokKind,
    text: String,
    u64_val: Option<u64>,
    is_u64_lit: bool,
}

fn is_unary_predecessor(prev: Option<&SigItem>) -> bool {
    let Some(p) = prev else {
        return true;
    };
    if p.kind == TokKind::Op {
        return true;
    }
    if p.kind == TokKind::Punct && matches!(p.text.as_str(), "(" | ",") {
        return true;
    }
    if p.kind == TokKind::Ident {
        let up = p.text.to_ascii_uppercase();
        return matches!(
            up.as_str(),
            "WHERE"
                | "AND"
                | "OR"
                | "NOT"
                | "HAVING"
                | "ON"
                | "WHEN"
                | "THEN"
                | "ELSE"
                | "CASE"
                | "BETWEEN"
                | "IN"
                | "SELECT"
                | "LIMIT"
                | "OFFSET"
                | "BY"
                | "RETURN"
        );
    }
    false
}

fn strip_outer_parens(mut expr: &[SigItem]) -> &[SigItem] {
    while expr.len() >= 2
        && expr
            .first()
            .is_some_and(|t| t.kind == TokKind::Punct && t.text == "(")
        && expr
            .last()
            .is_some_and(|t| t.kind == TokKind::Punct && t.text == ")")
    {
        let mut depth = 0usize;
        let mut wraps_all = true;
        for (i, t) in expr.iter().enumerate() {
            if t.kind == TokKind::Punct && t.text == "(" {
                depth += 1;
            } else if t.kind == TokKind::Punct && t.text == ")" {
                depth -= 1;
                if depth == 0 && i + 1 < expr.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all && depth == 0 {
            expr = &expr[1..expr.len() - 1];
        } else {
            break;
        }
    }
    expr
}

fn extract_u64_const(expr: &[SigItem]) -> Option<u64> {
    let inner = strip_outer_parens(expr);
    if inner.len() == 1 {
        inner[0].u64_val
    } else {
        None
    }
}

fn is_addr_ident(it: &SigItem) -> bool {
    match it.kind {
        TokKind::Ident => {
            let lo = it.text.to_ascii_lowercase();
            HEX_ADDR_COLUMNS.contains(&lo.as_str())
        }
        TokKind::QIdent if it.text.len() >= 2 => {
            let lo = it.text[1..it.text.len() - 1].to_ascii_lowercase();
            HEX_ADDR_COLUMNS.contains(&lo.as_str())
        }
        _ => false,
    }
}

fn is_addr_expr(expr: &[SigItem]) -> bool {
    let inner = strip_outer_parens(expr);
    if let Some(last) = inner.last() {
        if last.is_u64_lit {
            return true;
        }
        if is_addr_ident(last) {
            return true;
        }
    }
    // Also recognize grouped/arithmetic expressions over address columns or
    // high-bit u64 literals (e.g. `(addr + 0x10)` or `COALESCE(f.addr, 0)`),
    // while ignoring arguments of non-value-preserving functions like `COUNT(addr)`.
    let mut i = 0;
    while i < inner.len() {
        let t = &inner[i];
        if t.is_u64_lit {
            return true;
        }
        let next_is_dot = inner
            .get(i + 1)
            .is_some_and(|n| n.kind == TokKind::Punct && n.text == ".");
        let next_is_lparen = inner
            .get(i + 1)
            .is_some_and(|n| n.kind == TokKind::Punct && n.text == "(");
        if next_is_lparen && matches!(t.kind, TokKind::Ident | TokKind::QIdent) {
            let up = t.text.to_ascii_uppercase();
            if !matches!(
                up.as_str(),
                "COALESCE" | "IFNULL" | "NULLIF" | "MIN" | "MAX"
            ) {
                let mut depth = 0usize;
                i += 1;
                while i < inner.len() {
                    if inner[i].kind == TokKind::Punct && inner[i].text == "(" {
                        depth += 1;
                    } else if inner[i].kind == TokKind::Punct && inner[i].text == ")" {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    i += 1;
                }
                continue;
            }
            i += 1;
            continue;
        }
        if !next_is_dot && !next_is_lparen && is_addr_ident(t) {
            return true;
        }
        i += 1;
    }
    false
}

fn join_sig_items(items: &[SigItem]) -> String {
    let mut out = String::new();
    for (idx, it) in items.iter().enumerate() {
        if idx > 0 {
            let prev = &items[idx - 1];
            let no_space = matches!(it.text.as_str(), "." | "," | ")" | ";")
                || matches!(prev.text.as_str(), "." | "(")
                || (it.text == "("
                    && matches!(prev.kind, TokKind::Ident | TokKind::QIdent)
                    && !matches!(
                        prev.text.to_ascii_uppercase().as_str(),
                        "WHERE"
                            | "AND"
                            | "OR"
                            | "NOT"
                            | "IN"
                            | "ON"
                            | "HAVING"
                            | "BETWEEN"
                            | "AS"
                            | "SELECT"
                            | "WHEN"
                            | "THEN"
                            | "ELSE"
                            | "CASE"
                            | "FROM"
                            | "JOIN"
                    ));
            if !no_space {
                out.push(' ');
            }
        }
        out.push_str(&it.text);
    }
    out
}

fn emit_u64_cmp(
    op: &str,
    lhs_sql: &str,
    lhs_const: Option<u64>,
    rhs_sql: &str,
    rhs_const: Option<u64>,
) -> String {
    if let (Some(l), Some(r)) = (lhs_const, rhs_const) {
        let ok = match op {
            "<" => l < r,
            "<=" => l <= r,
            ">" => l > r,
            _ => l >= r,
        };
        return if ok { "1".into() } else { "0".into() };
    }
    if let (Some(l), None) = (lhs_const, rhs_const) {
        let flip = match op {
            "<" => ">",
            "<=" => ">=",
            ">" => "<",
            _ => "<=",
        };
        return emit_u64_cmp(flip, rhs_sql, None, lhs_sql, Some(l));
    }
    if let Some(r) = rhs_const {
        let c = r as i64;
        if matches!(op, "<" | "<=") {
            let conn = if c < 0 { "OR" } else { "AND" };
            return format!("(({lhs_sql}) >= 0 {conn} ({lhs_sql}) {op} {c})");
        }
        let conn = if c < 0 { "AND" } else { "OR" };
        return format!("(({lhs_sql}) < 0 {conn} ({lhs_sql}) {op} {c})");
    }
    if matches!(op, "<" | "<=") {
        format!(
            "((({lhs_sql}) >= 0 AND ({rhs_sql}) < 0) OR ((({lhs_sql}) >= 0) = (({rhs_sql}) >= 0) AND ({lhs_sql}) {op} ({rhs_sql})))"
        )
    } else {
        format!(
            "((({lhs_sql}) < 0 AND ({rhs_sql}) >= 0) OR ((({lhs_sql}) >= 0) = (({rhs_sql}) >= 0) AND ({lhs_sql}) {op} ({rhs_sql})))"
        )
    }
}

fn is_cmp_boundary(it: &SigItem) -> bool {
    if it.kind == TokKind::Punct && matches!(it.text.as_str(), "(" | ")" | "," | ";") {
        return true;
    }
    if it.kind == TokKind::Op
        && matches!(
            it.text.as_str(),
            "=" | "!=" | "<>" | "<" | "<=" | ">" | ">="
        )
    {
        return true;
    }
    if it.kind == TokKind::Ident {
        let up = it.text.to_ascii_uppercase();
        return matches!(
            up.as_str(),
            "WHERE"
                | "AND"
                | "OR"
                | "NOT"
                | "ON"
                | "HAVING"
                | "WHEN"
                | "THEN"
                | "ELSE"
                | "END"
                | "ORDER"
                | "GROUP"
                | "LIMIT"
                | "OFFSET"
                | "UNION"
                | "EXCEPT"
                | "INTERSECT"
                | "BETWEEN"
                | "CASE"
                | "SELECT"
                | "FROM"
                | "JOIN"
                | "AS"
        );
    }
    false
}

fn find_lhs_start(out: &[SigItem]) -> usize {
    let mut pos = out.len();
    let mut depth: usize = 0;
    while pos > 0 {
        let it = &out[pos - 1];
        if it.kind == TokKind::Punct && it.text == ")" {
            depth += 1;
            pos -= 1;
            continue;
        }
        if it.kind == TokKind::Punct && it.text == "(" {
            if depth == 0 {
                break;
            }
            depth -= 1;
            pos -= 1;
            continue;
        }
        if depth == 0 && is_cmp_boundary(it) {
            break;
        }
        pos -= 1;
    }
    if depth != 0 {
        return out.len();
    }
    pos
}

fn find_rhs_end(items: &[SigItem], start: usize) -> usize {
    let mut pos = start;
    let mut depth: usize = 0;
    while pos < items.len() {
        let it = &items[pos];
        if it.kind == TokKind::Punct && it.text == "(" {
            depth += 1;
            pos += 1;
            continue;
        }
        if it.kind == TokKind::Punct && it.text == ")" {
            if depth == 0 {
                break;
            }
            depth -= 1;
            pos += 1;
            continue;
        }
        if depth == 0 && is_cmp_boundary(it) {
            break;
        }
        pos += 1;
    }
    if depth != 0 {
        return start;
    }
    pos
}

/// Normalize `0x...` hex literals to signed-64 SQLite integer literals and
/// rewrite `<`, `<=`, `>`, `>=`, and `BETWEEN` on address columns / high-bit
/// hex literals to unsigned 64-bit semantics.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] for integer literals overflowing
/// 64 bits.
pub fn rewrite_sql_hex_and_u64(stmt: &str) -> Result<String, RizinError> {
    let raw = tokenize_sql(stmt);
    let mut items: Vec<SigItem> = Vec::new();
    let n = raw.len();
    let mut i = 0;
    while i < n {
        let tok = &raw[i];
        if matches!(tok.kind, TokKind::Ws | TokKind::Comment) {
            i += 1;
            continue;
        }
        if tok.kind == TokKind::Op && tok.text == "-" && is_unary_predecessor(items.last()) {
            let mut j = i + 1;
            while j < n && matches!(raw[j].kind, TokKind::Ws | TokKind::Comment) {
                j += 1;
            }
            if j < n && raw[j].kind == TokKind::Hex {
                let v = u64::from_str_radix(&raw[j].text[2..], 16).map_err(|_| {
                    RizinError::InvalidArgument {
                        arg: raw[j].text.clone(),
                        reason: "hex literal exceeds 64-bit integer range".into(),
                    }
                })?;
                if v > (1u64 << 63) {
                    return Err(RizinError::InvalidArgument {
                        arg: format!("-{}", raw[j].text),
                        reason: "negative hex literal exceeds i64 range".into(),
                    });
                }
                let sv = v.wrapping_neg() as i64;
                items.push(SigItem {
                    kind: TokKind::Num,
                    text: sv.to_string(),
                    u64_val: None,
                    is_u64_lit: false,
                });
                i = j + 1;
                continue;
            }
            if j < n && raw[j].kind == TokKind::Num && !raw[j].text.contains('.') {
                let v: u64 = raw[j]
                    .text
                    .parse()
                    .map_err(|_| RizinError::InvalidArgument {
                        arg: raw[j].text.clone(),
                        reason: "integer literal exceeds 64-bit range".into(),
                    })?;
                if v > (1u64 << 63) {
                    return Err(RizinError::InvalidArgument {
                        arg: format!("-{}", raw[j].text),
                        reason: "negative integer literal exceeds i64 range".into(),
                    });
                }
                let sv = v.wrapping_neg() as i64;
                items.push(SigItem {
                    kind: TokKind::Num,
                    text: sv.to_string(),
                    u64_val: None,
                    is_u64_lit: false,
                });
                i = j + 1;
                continue;
            }
        }
        if tok.kind == TokKind::Hex {
            let v = u64::from_str_radix(&tok.text[2..], 16).map_err(|_| {
                RizinError::InvalidArgument {
                    arg: tok.text.clone(),
                    reason: "hex literal exceeds 64-bit unsigned integer range".into(),
                }
            })?;
            let sv = v as i64;
            let high = v > i64::MAX as u64;
            items.push(SigItem {
                kind: TokKind::Num,
                text: sv.to_string(),
                u64_val: Some(v),
                is_u64_lit: high,
            });
            i += 1;
            continue;
        }
        if tok.kind == TokKind::Num
            && !tok.text.contains('.')
            && let Ok(v) = tok.text.parse::<u64>()
        {
            let sv = v as i64;
            let high = v > i64::MAX as u64;
            items.push(SigItem {
                kind: TokKind::Num,
                text: if high {
                    sv.to_string()
                } else {
                    tok.text.clone()
                },
                u64_val: Some(v),
                is_u64_lit: high,
            });
            i += 1;
            continue;
        }
        items.push(SigItem {
            kind: tok.kind.clone(),
            text: tok.text.clone(),
            u64_val: None,
            is_u64_lit: false,
        });
        i += 1;
    }

    // Rewrite `<`, `<=`, `>`, `>=` and `BETWEEN` over address expressions
    // (including parenthesized expressions) or high-bit u64 literals into
    // unsigned 64-bit SQLite expressions.
    let mut out: Vec<SigItem> = Vec::with_capacity(items.len());
    let mut idx = 0;
    while idx < items.len() {
        let cur = &items[idx];
        let is_ord =
            cur.kind == TokKind::Op && matches!(cur.text.as_str(), "<" | "<=" | ">" | ">=");
        let is_between = cur.kind == TokKind::Ident && cur.text.eq_ignore_ascii_case("BETWEEN");

        if is_ord && !out.is_empty() {
            let lhs_start = find_lhs_start(&out);
            let rhs_end = find_rhs_end(&items, idx + 1);
            let lhs = &out[lhs_start..];
            let rhs = &items[idx + 1..rhs_end];
            if !lhs.is_empty() && !rhs.is_empty() && (is_addr_expr(lhs) || is_addr_expr(rhs)) {
                let lhs_sql = join_sig_items(lhs);
                let rhs_sql = join_sig_items(rhs);
                let lhs_c = extract_u64_const(lhs);
                let rhs_c = extract_u64_const(rhs);
                let rewritten = emit_u64_cmp(&cur.text, &lhs_sql, lhs_c, &rhs_sql, rhs_c);
                out.truncate(lhs_start);
                out.push(SigItem {
                    kind: TokKind::Ident,
                    text: rewritten,
                    u64_val: None,
                    is_u64_lit: false,
                });
                idx = rhs_end;
                continue;
            }
        } else if is_between && !out.is_empty() {
            let lhs_start = find_lhs_start(&out);
            let lo_end = find_rhs_end(&items, idx + 1);
            if lo_end < items.len()
                && items[lo_end].kind == TokKind::Ident
                && items[lo_end].text.eq_ignore_ascii_case("AND")
            {
                let hi_end = find_rhs_end(&items, lo_end + 1);
                let lhs = &out[lhs_start..];
                let lo = &items[idx + 1..lo_end];
                let hi = &items[lo_end + 1..hi_end];
                if !lhs.is_empty()
                    && !lo.is_empty()
                    && !hi.is_empty()
                    && (is_addr_expr(lhs) || is_addr_expr(lo) || is_addr_expr(hi))
                {
                    let lhs_sql = join_sig_items(lhs);
                    let lo_sql = join_sig_items(lo);
                    let hi_sql = join_sig_items(hi);
                    let lhs_c = extract_u64_const(lhs);
                    let lo_c = extract_u64_const(lo);
                    let hi_c = extract_u64_const(hi);
                    let ge = emit_u64_cmp(">=", &lhs_sql, lhs_c, &lo_sql, lo_c);
                    let le = emit_u64_cmp("<=", &lhs_sql, lhs_c, &hi_sql, hi_c);
                    out.truncate(lhs_start);
                    out.push(SigItem {
                        kind: TokKind::Ident,
                        text: format!("({ge} AND {le})"),
                        u64_val: None,
                        is_u64_lit: false,
                    });
                    idx = hi_end;
                    continue;
                }
            }
        }

        out.push(cur.clone());
        idx += 1;
    }

    Ok(join_sig_items(&out))
}

fn readonly_authorizer(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Pragma {
            pragma_name,
            pragma_value: _,
        } if SAFE_PRAGMAS.contains(&pragma_name.to_ascii_lowercase().as_str()) => {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }
}

/// Execute one or more validated read-only SQL statements against `db_path`.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`], [`RizinError::NotPermitted`],
/// [`RizinError::Cancelled`], or [`RizinError::Io`].
pub fn run_readonly_queries(
    db_path: &Path,
    statements: &[String],
    max_rows: usize,
    format_hex: bool,
    cancel: Option<CancellationToken>,
) -> Result<Value, RizinError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| RizinError::Io(format!("sqlite read-only open failed: {e}")))?;

    conn.authorizer(Some(readonly_authorizer));
    let deadline = Instant::now() + SQL_QUERY_TIMEOUT;
    let cancel_clone = cancel.clone();
    conn.progress_handler(
        10_000,
        Some(move || {
            Instant::now() >= deadline
                || cancel_clone
                    .as_ref()
                    .is_some_and(CancellationToken::is_cancelled)
        }),
    );

    let mut per_stmt = Vec::with_capacity(statements.len());
    for raw_stmt in statements {
        validate_readonly_statement(raw_stmt)?;
        let rewritten = rewrite_sql_hex_and_u64(raw_stmt)?;
        let mut prepared = conn.prepare(&rewritten).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("not authorized") {
                RizinError::NotPermitted(format!(
                    "SQL query blocked by read-only authorizer: {msg}"
                ))
            } else {
                RizinError::InvalidArgument {
                    arg: raw_stmt.clone(),
                    reason: msg,
                }
            }
        })?;

        let columns: Vec<String> = prepared
            .column_names()
            .into_iter()
            .map(str::to_string)
            .collect();
        let hex_mask: Vec<bool> = columns
            .iter()
            .map(|c| format_hex && HEX_ADDR_COLUMNS.contains(&c.to_ascii_lowercase().as_str()))
            .collect();

        let mut rows_out: Vec<Vec<Value>> = Vec::new();
        let mut truncated = false;
        let mut rows = prepared.query([]).map_err(|e| {
            if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                RizinError::Cancelled {
                    cmd: raw_stmt.clone(),
                }
            } else {
                RizinError::InvalidArgument {
                    arg: raw_stmt.clone(),
                    reason: e.to_string(),
                }
            }
        })?;

        loop {
            match rows.next() {
                Ok(Some(row)) => {
                    if rows_out.len() >= max_rows {
                        truncated = true;
                        break;
                    }
                    let mut vals = Vec::with_capacity(columns.len());
                    for (ci, is_hex) in hex_mask.iter().enumerate() {
                        let cell = match row.get_ref(ci) {
                            Ok(ValueRef::Null) => Value::Null,
                            Ok(ValueRef::Integer(i)) => {
                                if *is_hex {
                                    json!(format!("0x{:x}", i as u64))
                                } else {
                                    json!(i)
                                }
                            }
                            Ok(ValueRef::Real(f)) => json!(f),
                            Ok(ValueRef::Text(t)) => {
                                json!(String::from_utf8_lossy(t).into_owned())
                            }
                            Ok(ValueRef::Blob(b)) => json!(crate::util::to_hex(b)),
                            Err(_) => Value::Null,
                        };
                        vals.push(cell);
                    }
                    rows_out.push(vals);
                }
                Ok(None) => break,
                Err(e) => {
                    if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                        return Err(RizinError::Cancelled {
                            cmd: raw_stmt.clone(),
                        });
                    }
                    return Err(RizinError::InvalidArgument {
                        arg: raw_stmt.clone(),
                        reason: e.to_string(),
                    });
                }
            }
        }

        per_stmt.push(json!({
            "query": raw_stmt,
            "columns": columns,
            "rows": rows_out,
            "row_count": rows_out.len(),
            "truncated": truncated,
        }));
    }

    if per_stmt.len() == 1 {
        let mut single = per_stmt.remove(0);
        if let Some(obj) = single.as_object_mut() {
            obj.remove("query");
        }
        Ok(single)
    } else {
        Ok(json!({
            "batch": true,
            "count": per_stmt.len(),
            "results": per_stmt,
        }))
    }
}

/// Render a `sql_query` JSON payload as compact pipe-delimited text.
pub fn format_sql_text(resp: &Value) -> String {
    let render_one = |item: &Value, prefix: &str| -> Vec<String> {
        let cols: Vec<&str> = item
            .get("columns")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let rows = item
            .get("rows")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let trunc = item
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut lines = Vec::with_capacity(rows.len() + 2);
        lines.push(format!("{prefix} ({} rows, truncated={trunc})", rows.len()));
        if !cols.is_empty() {
            lines.push(cols.join(" | "));
        }
        for row in rows {
            if let Some(cells) = row.as_array() {
                let rendered: Vec<String> = cells
                    .iter()
                    .map(|c| match c {
                        Value::Null => String::new(),
                        Value::String(s) => s.replace('\r', " ").replace('\n', "\\n"),
                        other => other.to_string(),
                    })
                    .collect();
                lines.push(rendered.join(" | "));
            }
        }
        lines
    };

    if resp.get("batch").and_then(Value::as_bool).unwrap_or(false)
        && let Some(results) = resp.get("results").and_then(Value::as_array)
    {
        let total = results.len();
        let mut all = Vec::new();
        for (i, item) in results.iter().enumerate() {
            let q = item.get("query").and_then(Value::as_str).unwrap_or("query");
            all.extend(render_one(item, &format!("# [{}/{}] {q}", i + 1, total)));
        }
        return all.join("\n");
    }

    render_one(resp, "# sql_query").join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_hex_and_unsigned_64bit_kernel_comparisons() {
        let mirror = SqliteMirror::create(0).unwrap();
        let conn = Connection::open(mirror.path()).unwrap();
        conn.execute_batch(SCHEMA_SQL).unwrap();
        conn.execute(
            "INSERT INTO functions VALUES (?1, 'user_fn', 64, 64, 2, 1, 1, 10, 0, 0, '', '', 0)",
            params![0x0040_1000u64 as i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO functions VALUES (?1, 'kernel_fn', 128, 128, 4, 3, 2, 20, 0, 0, '', '', 1)",
            params![0xffff_8000_0000_1000u64 as i64],
        )
        .unwrap();
        drop(conn);

        // Unsigned 64-bit ordering: kernel_fn > 0x401000 MUST match despite i64 sign bit.
        let res = run_readonly_queries(
            mirror.path(),
            &["SELECT addr, name FROM functions WHERE addr > 0x401000 ORDER BY name".into()],
            50,
            true,
            None,
        )
        .unwrap();
        assert_eq!(res["row_count"], 1);
        assert_eq!(res["rows"][0][0], "0xffff800000001000");
        assert_eq!(res["rows"][0][1], "kernel_fn");

        // Parenthesized high-bit comparison MUST rewrite cleanly too.
        let res_paren = run_readonly_queries(
            mirror.path(),
            &["SELECT name FROM functions WHERE (addr) > 0x8000000000000000".into()],
            50,
            true,
            None,
        )
        .unwrap();
        assert_eq!(res_paren["row_count"], 1);
        assert_eq!(res_paren["rows"][0][0], "kernel_fn");

        // `is_lib` column filters FLIRT library functions cleanly in base table & views.
        let non_lib = run_readonly_queries(
            mirror.path(),
            &["SELECT name, is_lib FROM v_function_hotspots WHERE is_lib = 0".into()],
            50,
            true,
            None,
        )
        .unwrap();
        assert_eq!(non_lib["row_count"], 1);
        assert_eq!(non_lib["rows"][0][0], "user_fn");
        assert_eq!(non_lib["rows"][0][1], 0);

        // Small hex literals on signed columns MUST stay signed (never treat -5 > 0x10 as true).
        let signed_cmp = run_readonly_queries(
            mirror.path(),
            &[
                "WITH t(delta) AS (VALUES (-5), (0), (16), (32)) SELECT delta FROM t WHERE delta > 0x10 ORDER BY delta"
                    .into(),
            ],
            50,
            true,
            None,
        )
        .unwrap();
        assert_eq!(signed_cmp["row_count"], 1);
        assert_eq!(signed_cmp["rows"][0][0], 32);

        let signed_between = run_readonly_queries(
            mirror.path(),
            &[
                "WITH t(delta) AS (VALUES (-32), (-5), (16), (32)) SELECT delta FROM t WHERE (delta) BETWEEN -0x10 AND 0x10 ORDER BY delta"
                    .into(),
            ],
            50,
            true,
            None,
        )
        .unwrap();
        assert_eq!(signed_between["row_count"], 2);
        assert_eq!(signed_between["rows"][0][0], -5);
        assert_eq!(signed_between["rows"][1][0], 16);

        // BETWEEN with high kernel range (including parenthesized bounds).
        let res2 = run_readonly_queries(
            mirror.path(),
            &[
                "SELECT name FROM functions WHERE (addr) BETWEEN (0xffff800000000000) AND (0xffff800000002000)"
                    .into(),
            ],
            50,
            true,
            None,
        )
        .unwrap();
        assert_eq!(res2["rows"][0][0], "kernel_fn");

        // Pre-built view + safe PRAGMA + batched `;` queries work.
        let stmts = split_sql_statements(
            "SELECT addr_hex, name FROM v_function_hotspots ORDER BY size DESC; PRAGMA table_info(functions)",
        );
        let batch = run_readonly_queries(mirror.path(), &stmts, 50, true, None).unwrap();
        assert_eq!(batch["batch"], true);
        assert_eq!(batch["count"], 2);
        assert_eq!(batch["results"][0]["rows"][0][1], "kernel_fn");
        assert!(batch["results"][1]["row_count"].as_u64().unwrap() >= 10);

        // Authorizer & validator reject writes, DDL, ATTACH, and mutating PRAGMAs.
        for bad in [
            "DELETE FROM functions",
            "INSERT INTO functions(addr, name) VALUES (1, 'x')",
            "DROP TABLE functions",
            "ATTACH DATABASE '/tmp/x.db' AS x",
            "PRAGMA journal_mode=DELETE",
        ] {
            assert!(
                run_readonly_queries(mirror.path(), &[bad.into()], 50, true, None).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn extract_referenced_tables_expands_views() {
        let refs = extract_referenced_tables(&["SELECT * FROM v_string_xrefs".into()]);
        assert!(refs.contains("strings"));
        assert!(refs.contains("xrefs"));
        assert!(refs.contains("functions"));
        assert!(!refs.contains("imports"));

        let r2 = extract_referenced_tables(&["SELECT * FROM v_reachable_functions".into()]);
        for tbl in [
            "functions",
            "entries",
            "exports",
            "xrefs",
            "imports",
            "flags",
        ] {
            assert!(r2.contains(tbl), "missing dependency {tbl}");
        }
    }

    #[test]
    fn v_reachable_functions_walks_callgraph_and_excludes_dead_code() {
        let mirror = SqliteMirror::create(0).unwrap();
        let conn = Connection::open(mirror.path()).unwrap();
        conn.execute_batch(SCHEMA_SQL).unwrap();
        // Entry -> helper -> worker (with a cycle back to helper); dead_decoy unreachable.
        conn.execute(
            "INSERT INTO entries(vaddr, paddr, baddr, laddr, hvaddr, haddr, type) VALUES (?1, 0, 0, 0, 0, 0, 'program')",
            params![0x1000_i64],
        )
        .unwrap();
        for (addr, name) in [
            (0x1000_i64, "entry0"),
            (0x1100_i64, "helper"),
            (0x1200_i64, "worker"),
            (0x9000_i64, "dead_decoy"),
        ] {
            conn.execute(
                "INSERT INTO functions(addr, name, size, realsz, nbbs, edges, cc, ninstrs, nargs, nlocals, signature, calltype) VALUES (?1, ?2, 64, 64, 1, 0, 1, 10, 0, 0, '', '')",
                params![addr, name],
            )
            .unwrap();
        }
        for (from_ea, from_addr, to_addr) in [
            (0x1000_i64, 0x1010_i64, 0x1100_i64),
            (0x1100_i64, 0x1110_i64, 0x1200_i64),
            (0x1200_i64, 0x1210_i64, 0x1100_i64),
        ] {
            conn.execute(
                "INSERT INTO xrefs(from_addr, to_addr, type, opcode, from_function_ea) VALUES (?1, ?2, 'CALL', 'call', ?3)",
                params![from_addr, to_addr, from_ea],
            )
            .unwrap();
        }
        drop(conn);

        let res = run_readonly_queries(
            mirror.path(),
            &["SELECT addr_hex, name, min_depth FROM v_reachable_functions ORDER BY min_depth, addr".into()],
            50,
            true,
            None,
        )
        .unwrap();
        assert_eq!(res["row_count"], 3);
        assert_eq!(res["rows"][0][1], "entry0");
        assert_eq!(res["rows"][0][2], 0);
        assert_eq!(res["rows"][1][1], "helper");
        assert_eq!(res["rows"][1][2], 1);
        assert_eq!(res["rows"][2][1], "worker");
        assert_eq!(res["rows"][2][2], 2);
    }

    #[test]
    fn classify_cmdj_array_result_propagates_backend_errors() {
        // Legitimate empty/absent metadata succeeds only while backend is alive.
        assert!(
            classify_cmdj_array_result(
                Err(RizinError::EmptyJson {
                    cmd: "CClj".into(),
                    detail: String::new(),
                }),
                true,
            )
            .unwrap()
            .is_empty()
        );
        assert!(matches!(
            classify_cmdj_array_result(
                Err(RizinError::EmptyJson {
                    cmd: "CClj".into(),
                    detail: String::new(),
                }),
                false,
            ),
            Err(RizinError::SessionClosed)
        ));

        // Timeouts, cancellations, I/O/frame-limit, dead sessions, and JSON errors MUST propagate.
        assert!(matches!(
            classify_cmdj_array_result(
                Err(RizinError::CommandTimeout {
                    cmd: "aflj".into(),
                    secs: 30,
                }),
                true,
            ),
            Err(RizinError::CommandTimeout { .. })
        ));
        assert!(matches!(
            classify_cmdj_array_result(Err(RizinError::Cancelled { cmd: "aflj".into() }), true,),
            Err(RizinError::Cancelled { .. })
        ));
        assert!(matches!(
            classify_cmdj_array_result(
                Err(RizinError::Io("Content-Length out of bounds".into())),
                true,
            ),
            Err(RizinError::Io(_))
        ));
        assert!(matches!(
            classify_cmdj_array_result(Err(RizinError::SessionClosed), false),
            Err(RizinError::SessionClosed)
        ));
        assert!(matches!(
            classify_cmdj_array_result(Err(RizinError::WorkerGone), false),
            Err(RizinError::WorkerGone)
        ));
    }

    #[test]
    fn rewrite_sql_small_hex_not_rewritten_and_parens_supported() {
        let small = rewrite_sql_hex_and_u64("SELECT * FROM t WHERE delta > 0x10").unwrap();
        assert_eq!(small, "SELECT * FROM t WHERE delta > 16");

        let paren_small = rewrite_sql_hex_and_u64("SELECT * FROM t WHERE (delta) > 0x10").unwrap();
        assert_eq!(paren_small, "SELECT * FROM t WHERE (delta) > 16");

        let paren_high =
            rewrite_sql_hex_and_u64("SELECT * FROM functions WHERE (addr) > 0x8000000000000000")
                .unwrap();
        assert!(
            paren_high.contains("< 0 AND") && paren_high.contains("-9223372036854775808"),
            "{paren_high}"
        );

        let count_small =
            rewrite_sql_hex_and_u64("SELECT COUNT(addr) FROM functions HAVING COUNT(addr) > 0x10")
                .unwrap();
        assert_eq!(
            count_small,
            "SELECT COUNT(addr) FROM functions HAVING COUNT(addr) > 16"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sync_tables_propagates_eof_and_leaves_table_unloaded() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "rizin-mcp-mock-eof-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake_rizin.sh");
        // Emits startup NUL, answers `_sj` probe with valid JSON + NUL, then exits
        // (simulating backend crash/EOF on `aflj`).
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '\\0'\nread -r _cmd\nprintf '{\"status\":\"OK\"}\\0'\nread -r _cmd\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let pipe = crate::pipe::RizinPipe::spawn(
            script.to_str().unwrap(),
            None,
            &[],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .expect("spawn mock pipe");
        let backend = Backend::Pipe(pipe);
        let mut mirror = SqliteMirror::create(0).unwrap();
        let needed: BTreeSet<String> = ["functions".to_string()].into_iter().collect();

        let err = mirror
            .sync_tables(&backend, 0, false, &needed, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RizinError::Io(_) | RizinError::SessionClosed),
            "expected backend I/O error, got {err:?}"
        );
        assert!(
            !mirror.loaded.contains("functions"),
            "failed table must NOT be marked loaded"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-or-later
//! Small, pure helpers for validating arguments and encoding bytes.
//!
//! These functions are deliberately free of I/O so they can be unit- and
//! property-tested in isolation.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_json::Value;

use crate::error::RizinError;

/// Characters permitted inside an address/flag expression passed to a Rizin
/// `@` seek modifier. This intentionally excludes whitespace and shell-like
/// metacharacters so that a location can be concatenated into a command line
/// without changing its parse.
fn is_location_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '$' | '+' | '-')
}

/// Validate a location (address or flag/symbol name) and return it trimmed.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] if the location is empty, too long,
/// or contains characters outside `[A-Za-z0-9_.:$+-]`.
pub fn validate_location(at: &str) -> Result<String, RizinError> {
    let trimmed = at.trim();
    if trimmed.is_empty() {
        return Err(RizinError::InvalidArgument {
            arg: at.to_string(),
            reason: "location is empty".into(),
        });
    }
    if trimmed.len() > 256 {
        return Err(RizinError::InvalidArgument {
            arg: at.to_string(),
            reason: "location is too long (max 256 chars)".into(),
        });
    }
    if !trimmed.chars().all(is_location_char) {
        return Err(RizinError::InvalidArgument {
            arg: at.to_string(),
            reason: "only [A-Za-z0-9_.:$+-] are allowed in addresses/flags".into(),
        });
    }
    Ok(trimmed.to_string())
}

/// Validate a flag name: `[A-Za-z0-9_.:]`, which Rizin keeps unchanged.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] for an empty or long name, or one
/// with other characters.
pub fn validate_flag_name(name: &str) -> Result<String, RizinError> {
    if name.is_empty() || name.len() > 255 {
        return Err(RizinError::InvalidArgument {
            arg: name.to_string(),
            reason: "flag name is empty or too long (max 255 chars)".into(),
        });
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':'))
    {
        return Err(RizinError::InvalidArgument {
            arg: name.to_string(),
            reason: "only [A-Za-z0-9_.:] are allowed in flag names".into(),
        });
    }
    Ok(name.to_string())
}

/// Build a ` @ <location>` suffix for an optional location, or an empty string
/// when no location is given.
///
/// # Errors
/// Propagates [`validate_location`] failures.
pub fn at_suffix(at: &Option<String>) -> Result<String, RizinError> {
    match at {
        None => Ok(String::new()),
        Some(a) => Ok(format!(" @ {}", validate_location(a)?)),
    }
}

/// Validate a hash/checksum algorithm name (e.g. `md5`, `sha256`, `crc32`).
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] if it is empty or contains anything
/// outside `[A-Za-z0-9_-]`.
pub fn validate_algo(algo: &str) -> Result<String, RizinError> {
    let trimmed = algo.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(RizinError::InvalidArgument {
            arg: algo.to_string(),
            reason: "algorithm name is empty or too long".into(),
        });
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(RizinError::InvalidArgument {
            arg: algo.to_string(),
            reason: "only [A-Za-z0-9_-] are allowed in an algorithm name".into(),
        });
    }
    Ok(trimmed.to_string())
}

/// Validate an integer literal in decimal or `0x` hexadecimal form.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] if it is not a plain decimal or
/// `0x`-prefixed hexadecimal number.
pub fn validate_number(value: &str) -> Result<String, RizinError> {
    let trimmed = value.trim();
    let valid = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit())
    } else {
        !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit())
    };
    if !valid {
        return Err(RizinError::InvalidArgument {
            arg: value.to_string(),
            reason: "value must be decimal or 0x-hexadecimal".into(),
        });
    }
    Ok(trimmed.to_string())
}

/// Validate a filesystem path used as an unquoted command argument.
///
/// Spaces are allowed, but control characters and Rizin command/shell
/// metacharacters (`; | > < ! `` ` `` @ $ ~ " '`) are rejected so the path
/// cannot break out of its command or trigger `$(...)` command substitution.
/// Prefer [`quote_arg`] when passing paths to Rizin commands so spaces and
/// shell metacharacters are handled verbatim.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] for an empty path or one containing a
/// disallowed character.
pub fn validate_path(path: &str) -> Result<String, RizinError> {
    if path.is_empty() || path.len() > 4096 {
        return Err(RizinError::InvalidArgument {
            arg: path.to_string(),
            reason: "path is empty or too long".into(),
        });
    }
    if path.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '|' | '>' | '<' | '!' | '`' | '@' | '$' | '~' | '"' | '\''
            )
    }) {
        return Err(RizinError::InvalidArgument {
            arg: path.to_string(),
            reason: "path contains a control or command metacharacter".into(),
        });
    }
    Ok(path.to_string())
}

/// Verify that `path` lies within at least one directory in `allowed_roots`.
///
/// When `allowed_roots` is empty, any path is permitted. Otherwise every root
/// is canonicalized, and `path` is resolved symlink-safely (canonicalizing the
/// deepest existing ancestor when the leaf does not yet exist, e.g. for write
/// targets or FLIRT globs, while rejecting `..` traversal in non-existent
/// suffixes and dangling symlinks).
///
/// # Errors
/// Returns [`RizinError::NotPermitted`] if `path` escapes `allowed_roots` or
/// cannot be safely resolved against them.
pub fn validate_contained_path(path: &str, allowed_roots: &[PathBuf]) -> Result<(), RizinError> {
    if allowed_roots.is_empty() {
        return Ok(());
    }
    let mut roots = Vec::with_capacity(allowed_roots.len());
    for root in allowed_roots {
        let canon = std::fs::canonicalize(root).map_err(|e| {
            RizinError::NotPermitted(format!(
                "configured --allowed-root '{}' is unavailable: {e}",
                root.display()
            ))
        })?;
        if !canon.is_dir() {
            return Err(RizinError::NotPermitted(format!(
                "configured --allowed-root '{}' is not a directory",
                root.display()
            )));
        }
        roots.push(canon);
    }

    let raw = Path::new(path);
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| RizinError::Io(e.to_string()))?
            .join(raw)
    };

    let mut parts: Vec<Component<'_>> = abs.components().collect();
    let mut tail: Vec<OsString> = Vec::new();
    let resolved = loop {
        if parts.is_empty() {
            return Err(RizinError::NotPermitted(format!(
                "path '{path}' is outside --allowed-root"
            )));
        }
        let candidate: PathBuf = parts.iter().collect();
        if std::fs::symlink_metadata(&candidate).is_ok() {
            let mut base = std::fs::canonicalize(&candidate).map_err(|e| {
                RizinError::NotPermitted(format!("cannot resolve path '{path}': {e}"))
            })?;
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            break base;
        }
        match parts.pop() {
            Some(Component::Normal(seg)) => tail.push(seg.to_os_string()),
            Some(Component::CurDir) => {}
            Some(Component::ParentDir) => {
                return Err(RizinError::NotPermitted(format!(
                    "path '{path}' cannot traverse '..' through non-existent directories under --allowed-root"
                )));
            }
            _ => {
                return Err(RizinError::NotPermitted(format!(
                    "path '{path}' is outside --allowed-root"
                )));
            }
        }
    };

    if roots.iter().any(|root| resolved.starts_with(root)) {
        Ok(())
    } else {
        Err(RizinError::NotPermitted(format!(
            "path '{path}' is outside --allowed-root"
        )))
    }
}

/// Normalize a filesystem path for reuse-key matching so non-existent targets
/// (e.g. a `.rzdb` path before its first `save_project`) resolve to the same
/// key once created on disk.
pub fn resolve_path_for_key(path: &str) -> String {
    let raw = Path::new(path);
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(raw)
    } else {
        return path.to_string();
    };
    let mut parts: Vec<Component<'_>> = abs.components().collect();
    let mut tail: Vec<OsString> = Vec::new();
    while !parts.is_empty() {
        let candidate: PathBuf = parts.iter().collect();
        if std::fs::symlink_metadata(&candidate).is_ok()
            && let Ok(mut base) = std::fs::canonicalize(&candidate)
        {
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return base.to_string_lossy().into_owned();
        }
        match parts.pop() {
            Some(Component::Normal(seg)) => tail.push(seg.to_os_string()),
            Some(Component::CurDir) => {}
            _ => return path.to_string(),
        }
    }
    path.to_string()
}

/// Require a Rizin project path to end with the `.rzdb` extension.
///
/// Prevents project save/load operations (`Ps`/`Po`) from targeting arbitrary
/// non-project files even when `--allow-write` is enabled.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] if `path` ends with a directory
/// separator or does not have a `.rzdb` filename extension.
pub fn validate_project_extension(path: &str) -> Result<(), RizinError> {
    let valid = !path.ends_with('/')
        && !path.ends_with('\\')
        && Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("rzdb"));
    if !valid {
        return Err(RizinError::InvalidArgument {
            arg: path.to_string(),
            reason: "project path must end with '.rzdb'".into(),
        });
    }
    Ok(())
}

/// Require a Rizin script path to end with the `.rz` extension.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] if `path` ends with a directory
/// separator or does not have a `.rz` filename extension.
pub fn validate_script_extension(path: &str) -> Result<(), RizinError> {
    let valid = !path.ends_with('/')
        && !path.ends_with('\\')
        && Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("rz"));
    if !valid {
        return Err(RizinError::InvalidArgument {
            arg: path.to_string(),
            reason: "Rizin script path must end with '.rz'".into(),
        });
    }
    Ok(())
}

/// Validate a Rizin architecture name (e.g. `x86`, `arm`, `mips`, `riscv`).
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] for empty, overly long, or invalid
/// architecture names.
pub fn validate_arch(arch: &str) -> Result<String, RizinError> {
    let trimmed = arch.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(RizinError::InvalidArgument {
            arg: arch.to_string(),
            reason: "arch must contain 1..=32 ASCII alphanumeric, '_', '.', or '-' characters"
                .into(),
        });
    }
    Ok(trimmed.to_string())
}

/// Validate a Rizin bitness (`8`, `16`, `32`, or `64`).
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] for unsupported bit widths.
pub fn validate_bits(bits: u32) -> Result<u32, RizinError> {
    if matches!(bits, 8 | 16 | 32 | 64) {
        Ok(bits)
    } else {
        Err(RizinError::InvalidArgument {
            arg: bits.to_string(),
            reason: "bits must be one of 8, 16, 32, or 64".into(),
        })
    }
}

/// Strip repetitive `// WARNING: [rz-ghidra]` header lines from decompiled code,
/// returning `(cleaned_code, deduplicated_warnings)`.
pub fn strip_rz_ghidra_warnings(code: &str) -> (String, Vec<String>) {
    let mut clean = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in code.lines() {
        let trimmed = line.trim_start();
        if let Some(after_slashes) = trimmed.strip_prefix("//") {
            let body = after_slashes.trim_start();
            if let Some(after_warn) = body.strip_prefix("WARNING:") {
                let after_warn = after_warn.trim_start();
                if let Some(msg) = after_warn.strip_prefix("[rz-ghidra]") {
                    let msg = msg.trim();
                    let entry = if msg.is_empty() {
                        trimmed.to_string()
                    } else {
                        msg.to_string()
                    };
                    if seen.insert(entry.clone()) {
                        warnings.push(entry);
                    }
                    continue;
                }
            }
        }
        clean.push(line);
    }
    (clean.join("\n"), warnings)
}

/// Import-name substrings highlighted in compact triage summaries.
const SUSPICIOUS_IMPORT_TOKENS: &[&str] = &[
    "virtualalloc",
    "virtualprotect",
    "writeprocessmemory",
    "createremotethread",
    "loadlibrary",
    "getprocaddress",
    "ntunmapviewofsection",
    "setthreadcontext",
    "resumethread",
    "winexec",
    "shellexecute",
    "createprocess",
    "urldownload",
    "internetopen",
    "internetconnect",
    "httpsendrequest",
    "wsasocket",
    "connect",
    "crypt",
    "bcrypt",
    "regsetvalue",
    "regcreatekey",
    "createservice",
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "ptrace",
    "mprotect",
    "dlopen",
    "dlsym",
    "execve",
    "fork",
    "socket",
];

/// Build a compact binary triage card (`counts`, `sections`, `suspicious_imports`,
/// `top_functions`) from raw Rizin JSON listings.
pub fn build_triage_summary_from_json(
    funcs: &[Value],
    strings: &[Value],
    imports: &[Value],
    exports: &[Value],
    sections: &[Value],
) -> Value {
    let sec_cards: Vec<Value> = sections
        .iter()
        .take(16)
        .map(|s| {
            let vaddr = s
                .get("vaddr")
                .and_then(Value::as_u64)
                .map(|a| format!("0x{a:x}"))
                .unwrap_or_else(|| "0x0".into());
            serde_json::json!({
                "name": s.get("name").and_then(Value::as_str).unwrap_or(""),
                "vaddr": vaddr,
                "size": s.get("size").and_then(Value::as_u64).unwrap_or(0),
                "vsize": s.get("vsize").and_then(Value::as_u64).unwrap_or(0),
                "perm": s.get("perm").and_then(Value::as_str).unwrap_or(""),
                "entropy": s.get("entropy").and_then(Value::as_f64).unwrap_or(0.0),
            })
        })
        .collect();

    let mut suspicious_imports = Vec::new();
    let mut seen_imps = std::collections::BTreeSet::new();
    for imp in imports.iter().take(1000) {
        let name = imp.get("name").and_then(Value::as_str).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if SUSPICIOUS_IMPORT_TOKENS
            .iter()
            .any(|tok| lower.contains(tok))
        {
            let lib = imp.get("libname").and_then(Value::as_str).unwrap_or("");
            let label = if lib.is_empty() {
                name.to_string()
            } else {
                format!("{lib}!{name}")
            };
            if seen_imps.insert(label.clone()) {
                suspicious_imports.push(Value::String(label));
                if suspicious_imports.len() >= 30 {
                    break;
                }
            }
        }
    }

    let mut ranked: Vec<(u64, &Value)> = funcs
        .iter()
        .map(|f| (f.get("size").and_then(Value::as_u64).unwrap_or(0), f))
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0));
    let top_functions: Vec<Value> = ranked
        .into_iter()
        .take(15)
        .map(|(size, f)| {
            let addr = f
                .get("offset")
                .and_then(Value::as_u64)
                .map(|a| format!("0x{a:x}"))
                .unwrap_or_else(|| "0x0".into());
            serde_json::json!({
                "addr": addr,
                "name": f.get("name").and_then(Value::as_str).unwrap_or(""),
                "size": size,
                "nbbs": f.get("nbbs").and_then(Value::as_u64).unwrap_or(0),
            })
        })
        .collect();

    let mut summary = serde_json::json!({
        "counts": {
            "functions": funcs.len(),
            "strings": strings.len(),
            "imports": imports.len(),
            "exports": exports.len(),
            "sections": sections.len(),
        },
        "sections": sec_cards,
        "suspicious_imports": suspicious_imports,
        "top_functions": top_functions,
    });
    if let Some(warnings) = crate::anti_llm::collect_anti_llm_warnings(sections, strings) {
        summary["anti_llm_warnings"] = warnings;
    }
    summary
}

/// Validate a C type/struct name for Rizin's `tp <type> @ <addr>`.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] for empty, overly long, or
/// disallowed characters.
pub fn validate_type_name(name: &str) -> Result<String, RizinError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '*' | '[' | ']' | ' '))
    {
        return Err(RizinError::InvalidArgument {
            arg: name.to_string(),
            reason: "struct_type must be a valid C type identifier".into(),
        });
    }
    Ok(trimmed.to_string())
}

/// Well-known cryptographic constants scanned alongside `/cmj` by
/// `search_memory(mode="crypto")`.
pub const CRYPTO_CONSTANT_PATTERNS: &[(&str, &str)] = &[
    ("chacha20_sigma", "657870616e642033322d62797465206b"),
    ("chacha20_tau", "657870616e642031362d62797465206b"),
    ("aes_sbox", "637c777bf26b6fc53001672bfed7ab76"),
    ("aes_inv_sbox", "52096ad53036a538bf40a39e81f3d7fb"),
    ("crc32_poly_le", "2083b8ed"),
    ("md5_sha1_iv", "0123456789abcdef"),
    ("sha256_k0_k1", "982f8a4291443771"),
];

/// Binary-search sorted `(start, end_excl, name)` function intervals to find
/// the function containing `addr`.
pub fn lookup_containing_function(addr: u64, funcs: &[(u64, u64, String)]) -> Option<(u64, &str)> {
    if funcs.is_empty() {
        return None;
    }
    let mut idx = funcs.partition_point(|(start, _, _)| *start <= addr);
    while idx > 0 {
        idx -= 1;
        let (start, end, ref name) = funcs[idx];
        if addr >= start && addr < end {
            return Some((start, name.as_str()));
        }
        if addr.saturating_sub(start) > 0x0100_0000 {
            break;
        }
    }
    None
}

/// Brute-force single-byte XOR keys `0x01..=0xff` across mapped memory segments
/// looking for `needle` (ASCII/UTF-8 or UTF-16LE bytes).
pub fn scan_xor_single_byte(
    segments: &[(u64, String, Vec<u8>)],
    needle: &[u8],
    utf16le: bool,
    max_hits: usize,
) -> (Vec<Value>, bool) {
    let mut hits = Vec::new();
    let mut truncated = false;
    if needle.is_empty() || max_hits == 0 {
        return (hits, false);
    }

    'outer: for key in 1u8..=255u8 {
        let xored: Vec<u8> = needle.iter().map(|&b| b ^ key).collect();
        let nlen = xored.len();
        for (seg_base, seg_name, seg_bytes) in segments {
            if seg_bytes.len() < nlen {
                continue;
            }
            let mut pos = 0usize;
            while pos + nlen <= seg_bytes.len() {
                if let Some(rel) = seg_bytes[pos..]
                    .windows(nlen)
                    .position(|w| w == xored.as_slice())
                {
                    let idx = pos + rel;
                    if hits.len() >= max_hits {
                        truncated = true;
                        break 'outer;
                    }
                    let win_lo = idx.saturating_sub(8);
                    let win_hi = (idx + nlen + 32).min(seg_bytes.len());
                    let dec: Vec<u8> = seg_bytes[win_lo..win_hi].iter().map(|&b| b ^ key).collect();
                    let raw_preview = if utf16le {
                        let units: Vec<u16> = dec
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        String::from_utf16_lossy(&units)
                    } else {
                        dec.iter().map(|&b| b as char).collect()
                    };
                    let preview: String = raw_preview
                        .chars()
                        .map(|ch| if (' '..='~').contains(&ch) { ch } else { '.' })
                        .collect();
                    hits.push(serde_json::json!({
                        "offset": seg_base.saturating_add(idx as u64),
                        "len": nlen,
                        "xor_key": format!("0x{key:02x}"),
                        "section": seg_name,
                        "match": preview,
                    }));
                    pos = idx + 1;
                } else {
                    break;
                }
            }
        }
    }
    (hits, truncated)
}

/// Format enriched `search_memory` hits as compact multi-line text.
pub fn format_search_memory_text(
    mode: &str,
    query: &str,
    hits: &[Value],
    truncated: bool,
) -> String {
    let mut lines = Vec::with_capacity(hits.len() + 1);
    let q_part = if query.is_empty() {
        String::new()
    } else {
        format!(" query={query:?}")
    };
    lines.push(format!(
        "# search_memory mode={mode}{q_part} ({} hits, truncated={truncated})",
        hits.len()
    ));
    for h in hits {
        let addr = h
            .get("addr")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                h.get("offset")
                    .and_then(Value::as_u64)
                    .map(|o| format!("0x{o:x}"))
            })
            .unwrap_or_else(|| "0x0".into());
        let mut parts = vec![addr];
        if let Some(k) = h.get("xor_key").and_then(Value::as_str) {
            parts.push(format!("key={k}"));
        }
        if let Some(f) = h.get("func_name").and_then(Value::as_str)
            && !f.is_empty()
        {
            parts.push(format!("in={f}"));
        }
        if let Some(sec) = h.get("section").and_then(Value::as_str)
            && !sec.is_empty()
        {
            parts.push(format!("sec={sec}"));
        }
        if let Some(m) = h.get("match").and_then(Value::as_str)
            && !m.is_empty()
        {
            parts.push(m.to_string());
        }
        lines.push(parts.join(" | "));
    }
    lines.join("\n")
}

/// Collapse runs of whitespace into single spaces and trim.
fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Quote `arg` as one double-quoted Rizin shell argument.
///
/// Inside double quotes Rizin still expands `$(...)` and backticks and treats
/// `\` and `"` specially; all four are backslash-escaped, so any other text,
/// including `;`, `@`, `|`, `>` and `~`, reaches the command verbatim.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] for control characters, which the
/// shell drops or treats as line ends.
pub fn quote_arg(arg: &str) -> Result<String, RizinError> {
    if arg.chars().any(char::is_control) {
        return Err(RizinError::InvalidArgument {
            arg: arg.to_string(),
            reason: "control characters are not allowed".into(),
        });
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    for c in arg.chars() {
        if matches!(c, '\\' | '"' | '$' | '`') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    Ok(quoted)
}

/// Split a ROP gadget query into its `;`-separated instructions, trimmed and
/// with whitespace collapsed; empty fields (e.g. a trailing `;`) are dropped.
///
/// Rizin's `/R` filter matches the fields in order against the gadget's
/// instructions, but neither trims them (so `pop rdi; ret` looks for " ret")
/// nor survives an unquoted `;`, which its shell splits into a second command.
/// Callers re-join the fields without spaces and pass them through
/// [`quote_arg`].
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] for a query with no instruction or
/// with a control character.
pub fn parse_rop_query(query: &str) -> Result<Vec<String>, RizinError> {
    if query.chars().any(char::is_control) {
        return Err(RizinError::InvalidArgument {
            arg: query.to_string(),
            reason: "query contains a control character".into(),
        });
    }
    let fields: Vec<String> = query
        .split(';')
        .map(collapse_whitespace)
        .filter(|f| !f.is_empty())
        .collect();
    if fields.is_empty() {
        return Err(RizinError::InvalidArgument {
            arg: query.to_string(),
            reason: "query must contain at least one instruction".into(),
        });
    }
    Ok(fields)
}

/// Split assembly text into instructions at `;` and newlines, with
/// whitespace collapsed; empty instructions are dropped.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] when there is no instruction.
pub fn parse_instructions(text: &str) -> Result<Vec<String>, RizinError> {
    let insns: Vec<String> = text
        .split([';', '\n'])
        .map(collapse_whitespace)
        .filter(|i| !i.is_empty())
        .collect();
    if insns.is_empty() {
        return Err(RizinError::InvalidArgument {
            arg: text.to_string(),
            reason: "no instruction to assemble".into(),
        });
    }
    Ok(insns)
}

/// Whether a `/Rj` gadget consists of exactly `fields`, in order: one
/// instruction per field, each equal to it up to case and whitespace.
pub fn gadget_matches_exactly(gadget: &serde_json::Value, fields: &[String]) -> bool {
    let Some(ops) = gadget.get("opcodes").and_then(|o| o.as_array()) else {
        return false;
    };
    ops.len() == fields.len()
        && ops.iter().zip(fields).all(|(op, field)| {
            op.get("opcode")
                .and_then(|o| o.as_str())
                .is_some_and(|o| collapse_whitespace(o).eq_ignore_ascii_case(field))
        })
}

/// Parse a flexible hex byte string into raw bytes.
///
/// Accepts optional surrounding whitespace, interior whitespace between bytes,
/// and an optional `0x`/`0X` prefix. The number of hex digits must be even.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] for empty input, an odd digit count,
/// or any non-hex digit.
pub fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, RizinError> {
    let mut cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(rest) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        cleaned = rest.to_string();
    }
    if cleaned.is_empty() {
        return Err(RizinError::InvalidArgument {
            arg: s.to_string(),
            reason: "no hex digits found".into(),
        });
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err(RizinError::InvalidArgument {
            arg: s.to_string(),
            reason: "odd number of hex digits".into(),
        });
    }
    let bytes = cleaned.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i]).ok_or_else(|| RizinError::InvalidArgument {
            arg: s.to_string(),
            reason: "invalid hex digit".into(),
        })?;
        let lo = hex_val(bytes[i + 1]).ok_or_else(|| RizinError::InvalidArgument {
            arg: s.to_string(),
            reason: "invalid hex digit".into(),
        })?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encode bytes as a lowercase, unspaced hex string.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Clamp a requested count into `[1, max]`, applying `default` when absent.
pub fn clamp_count(requested: Option<u64>, default: u64, max: u64) -> u64 {
    requested.unwrap_or(default).clamp(1, max)
}

/// Truncate a string to at most `max` characters, appending an ellipsis when
/// it was shortened. Used to keep error messages bounded.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

/// Flatten the JSON command tree emitted by Rizin 0.10's `?+j` into a compact
/// list of command entries. Handles both `{"version": 1, "root": {...}}` and
/// bare node/array shapes.
pub fn flatten_command_tree(tree: &serde_json::Value) -> Vec<serde_json::Value> {
    fn visit(node: &serde_json::Value, out: &mut Vec<serde_json::Value>) {
        if let Some(arr) = node.as_array() {
            for item in arr {
                visit(item, out);
            }
            return;
        }
        let Some(obj) = node.as_object() else {
            return;
        };
        if let Some(cmd) = obj.get("cmd").and_then(serde_json::Value::as_str)
            && !cmd.is_empty()
        {
            let mut entry = serde_json::Map::new();
            entry.insert("cmd".into(), serde_json::json!(cmd));
            for key in ["type", "summary", "args_str", "description"] {
                if let Some(val) = obj.get(key).and_then(serde_json::Value::as_str)
                    && !val.is_empty()
                {
                    entry.insert(key.into(), serde_json::json!(val));
                }
            }
            if let Some(modes) = obj.get("modes").and_then(serde_json::Value::as_array)
                && !modes.is_empty()
            {
                entry.insert("modes".into(), serde_json::Value::Array(modes.clone()));
            }
            if let Some(exec) = obj.get("executable").and_then(serde_json::Value::as_bool) {
                entry.insert("executable".into(), serde_json::json!(exec));
            }
            out.push(serde_json::Value::Object(entry));
        }
        if let Some(children) = obj.get("children").and_then(serde_json::Value::as_array) {
            for child in children {
                visit(child, out);
            }
        }
    }

    let mut out = Vec::new();
    let root = tree.get("root").unwrap_or(tree);
    visit(root, &mut out);
    out
}

/// Search flattened `?+j` command entries by case-insensitive prefix/substring,
/// ranking exact `cmd` matches first, then `cmd` prefixes, `cmd` substrings,
/// and summary/description/args matches.
///
/// # Errors
/// Returns [`RizinError::InvalidArgument`] if `query` is empty or whitespace.
pub fn search_command_tree(
    entries: &[serde_json::Value],
    query: &str,
) -> Result<Vec<serde_json::Value>, RizinError> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Err(RizinError::InvalidArgument {
            arg: query.to_string(),
            reason: "query must not be empty".into(),
        });
    }
    let mut scored: Vec<(u8, usize, &str, &serde_json::Value)> = Vec::new();
    for entry in entries {
        let cmd = entry
            .get("cmd")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let cmd_lower = cmd.to_ascii_lowercase();
        let rank = if cmd_lower == q {
            Some(0)
        } else if cmd_lower.starts_with(&q) {
            Some(1)
        } else if cmd_lower.contains(&q) {
            Some(2)
        } else {
            let text_hit = ["summary", "args_str", "description"].iter().any(|k| {
                entry
                    .get(*k)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
            });
            text_hit.then_some(3)
        };
        if let Some(r) = rank {
            scored.push((r, cmd.len(), cmd, entry));
        }
    }
    scored.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)));
    Ok(scored.into_iter().map(|(_, _, _, v)| v.clone()).collect())
}

/// Parse a `0x`-prefixed hexadecimal or decimal unsigned 64-bit address.
pub fn parse_address_u64(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Extract half-open `[from, to)` mapped address intervals from Rizin's `omlj`.
pub fn extract_io_map_ranges(omlj: &serde_json::Value) -> Vec<(u64, u64)> {
    let Some(arr) = omlj.as_array() else {
        return Vec::new();
    };
    let mut ranges = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(from) = entry.get("from").and_then(serde_json::Value::as_u64) else {
            continue;
        };
        let Some(to) = entry.get("to").and_then(serde_json::Value::as_u64) else {
            continue;
        };
        if to > from {
            ranges.push((from, to));
        }
    }
    ranges
}

/// Format a slice of `pdj`/`pdfj` instruction objects as compact multi-line
/// text (`0x<addr>  <disasm>[ ; <comment>]`) with inline labels and xrefs.
pub fn format_disasm_ops_text(ops: &[serde_json::Value]) -> String {
    let mut out = String::new();
    for op in ops {
        if let Some(flags) = op.get("flags").and_then(serde_json::Value::as_array) {
            let mut seen: Vec<&str> = Vec::new();
            for flag in flags.iter().filter_map(serde_json::Value::as_str) {
                let name = flag.trim();
                if !name.is_empty() && !seen.contains(&name) {
                    seen.push(name);
                    let _ = writeln!(out, "{name}:");
                }
            }
        }
        if let Some(xrefs) = op.get("xrefs").and_then(serde_json::Value::as_array)
            && !xrefs.is_empty()
        {
            let mut parts = Vec::new();
            for xref in xrefs.iter().take(6) {
                let kind = xref
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("REF");
                if let Some(addr) = xref.get("addr").and_then(serde_json::Value::as_u64) {
                    parts.push(format!("{kind}@0x{addr:x}"));
                }
            }
            if !parts.is_empty() {
                if xrefs.len() > 6 {
                    parts.push(format!("+{} more", xrefs.len() - 6));
                }
                let _ = writeln!(out, "; xrefs: {}", parts.join(", "));
            }
        }

        let offset = op
            .get("offset")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let insn = op
            .get("disasm")
            .and_then(serde_json::Value::as_str)
            .or_else(|| op.get("opcode").and_then(serde_json::Value::as_str))
            .unwrap_or("invalid");
        let comment = op
            .get("comment")
            .and_then(serde_json::Value::as_str)
            .and_then(|b64| BASE64.decode(b64).ok())
            .and_then(|raw| String::from_utf8(raw).ok())
            .map(|s| s.replace(['\r', '\n'], " ").trim().to_string())
            .filter(|s| !s.is_empty());

        if let Some(cmt) = comment {
            let _ = writeln!(out, "0x{offset:x}  {insn} ; {cmt}");
        } else {
            let _ = writeln!(out, "0x{offset:x}  {insn}");
        }
    }
    out
}

/// Render `bytes` starting at `base_addr` as canonical 16-byte hex + ASCII
/// rows, marking bytes outside `maps` (when `maps` is non-empty) as `??` / `?`.
/// Returns `(formatted_text, unmapped_byte_count)`.
pub fn format_hexdump_text(base_addr: u64, bytes: &[u8], maps: &[(u64, u64)]) -> (String, usize) {
    let is_mapped = |addr: u64| -> bool {
        maps.is_empty() || maps.iter().any(|&(from, to)| addr >= from && addr < to)
    };
    let mut out = String::new();
    let mut unmapped = 0usize;
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let row_addr = base_addr.saturating_add((row_idx * 16) as u64);
        let _ = write!(out, "0x{row_addr:08x}  ");
        let mut ascii = String::with_capacity(16);
        for col in 0..16 {
            if col == 8 {
                out.push(' ');
            }
            if let Some(&b) = chunk.get(col) {
                let addr = row_addr.saturating_add(col as u64);
                if is_mapped(addr) {
                    let _ = write!(out, "{b:02x} ");
                    if (0x20..=0x7e).contains(&b) {
                        ascii.push(b as char);
                    } else {
                        ascii.push('.');
                    }
                } else {
                    unmapped += 1;
                    out.push_str("?? ");
                    ascii.push('?');
                }
            } else {
                out.push_str("   ");
            }
        }
        let _ = writeln!(out, " |{ascii}|");
    }
    (out, unmapped)
}

/// Resolve 1-based inclusive `[start_line, end_line]` bounds against `total`
/// lines, returning `(0-based start, 0-based exclusive end)`.
fn resolve_line_window(
    total: usize,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> (usize, usize) {
    if total == 0 {
        return (0, 0);
    }
    let start_1 = start_line.unwrap_or(1).max(1);
    let end_1 = end_line.unwrap_or(total).min(total);
    if start_1 > total || end_1 < start_1 {
        return (0, 0);
    }
    (start_1 - 1, end_1)
}

/// Format precomputed `pdgj` v1 `lines` entries (`[{"line": n, "offset": addr|null, "text": "..."}]`),
/// optionally slicing 1-based inclusive `[start_line, end_line]` and prefixing
/// lines with `[L:<n>][0x<addr>]| ` or `[L:<n>]| ` without rescanning `code`
/// bytes and `annotations`.
///
/// Returns `(rendered_text, total_lines, returned_start_line, returned_end_line)`.
pub fn format_decompile_v1_lines(
    lines: &[serde_json::Value],
    start_line: Option<usize>,
    end_line: Option<usize>,
    include_prefix: bool,
) -> (String, usize, usize, usize) {
    let total = lines.len();
    let (s_idx, e_idx) = resolve_line_window(total, start_line, end_line);
    if s_idx >= e_idx {
        return (String::new(), total, 0, 0);
    }

    let mut out = String::new();
    for (idx, entry) in lines.iter().enumerate().take(e_idx).skip(s_idx) {
        let line_no = entry
            .get("line")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n > 0)
            .unwrap_or(idx + 1);
        let text = entry
            .get("text")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if include_prefix {
            if let Some(addr) = entry.get("offset").and_then(serde_json::Value::as_u64) {
                let _ = writeln!(out, "[L:{line_no}][0x{addr:x}]| {text}");
            } else {
                let _ = writeln!(out, "[L:{line_no}]| {text}");
            }
        } else {
            let _ = writeln!(out, "{text}");
        }
    }
    (out, total, s_idx + 1, e_idx)
}

/// Format annotated `pdgj` code (`{"code": ..., "annotations": [...]}`),
/// optionally slicing 1-based inclusive `[start_line, end_line]` and prefixing
/// lines with `[L:<n>][0x<addr>]| ` (preserving absolute line numbers).
///
/// Returns `(rendered_text, total_lines, returned_start_line, returned_end_line)`.
pub fn format_decompile_annotated(
    code: &str,
    annotations: &[serde_json::Value],
    start_line: Option<usize>,
    end_line: Option<usize>,
    include_prefix: bool,
) -> (String, usize, usize, usize) {
    let lines: Vec<&str> = code.lines().collect();
    let total = lines.len();
    let (s_idx, e_idx) = resolve_line_window(total, start_line, end_line);
    if s_idx >= e_idx {
        return (String::new(), total, 0, 0);
    }

    let mut line_offsets: BTreeMap<usize, u64> = BTreeMap::new();
    if include_prefix && !annotations.is_empty() {
        let mut line_starts: Vec<usize> = vec![0];
        for (byte_idx, b) in code.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(byte_idx + 1);
            }
        }
        for ann in annotations {
            if ann.get("type").and_then(serde_json::Value::as_str) != Some("offset") {
                continue;
            }
            let Some(start_byte) = ann
                .get("start")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
            else {
                continue;
            };
            let Some(addr) = ann.get("offset").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let idx = line_starts
                .partition_point(|&ls| ls <= start_byte)
                .saturating_sub(1);
            if idx < total {
                line_offsets
                    .entry(idx)
                    .and_modify(|cur| *cur = (*cur).min(addr))
                    .or_insert(addr);
            }
        }
    }

    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate().take(e_idx).skip(s_idx) {
        let line_no = idx + 1;
        if include_prefix {
            if let Some(addr) = line_offsets.get(&idx) {
                let _ = writeln!(out, "[L:{line_no}][0x{addr:x}]| {line}");
            } else {
                let _ = writeln!(out, "[L:{line_no}]| {line}");
            }
        } else {
            let _ = writeln!(out, "{line}");
        }
    }
    (out, total, s_idx + 1, e_idx)
}

/// Format plain or `pdgo`-prefixed decompiler text, optionally slicing 1-based
/// inclusive `[start_line, end_line]` and adding `[L:<n>][0x<addr>]| ` or
/// `[L:<n>]| ` prefixes while preserving absolute line numbers.
///
/// Returns `(rendered_text, total_lines, returned_start_line, returned_end_line)`.
pub fn format_decompile_lines(
    text: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    include_prefix: bool,
) -> (String, usize, usize, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let (s_idx, e_idx) = resolve_line_window(total, start_line, end_line);
    if s_idx >= e_idx {
        return (String::new(), total, 0, 0);
    }

    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate().take(e_idx).skip(s_idx) {
        let line_no = idx + 1;
        if include_prefix {
            // Recognize `pdgo` columns (`    0x00401000    |code` or `                  |code`).
            if let Some(pipe_pos) = line.find('|')
                && pipe_pos <= 32
            {
                let lhs = line[..pipe_pos].trim();
                let rhs = &line[pipe_pos + 1..];
                if let Some(addr) = parse_address_u64(lhs).filter(|_| lhs.starts_with("0x")) {
                    let _ = writeln!(out, "[L:{line_no}][0x{addr:x}]| {rhs}");
                    continue;
                }
                if lhs.is_empty() && pipe_pos >= 8 {
                    let _ = writeln!(out, "[L:{line_no}]| {rhs}");
                    continue;
                }
            }
            let _ = writeln!(out, "[L:{line_no}]| {line}");
        } else {
            let _ = writeln!(out, "{line}");
        }
    }
    (out, total, s_idx + 1, e_idx)
}

/// Filter a single `.rz` script or journal line for replay.
///
/// Returns `Ok(Some(trimmed))` if the line should be executed, `Ok(None)` if it
/// is blank, a comment, or a skipped lifecycle command (`Ps`/`Po`/`q`/`quit`),
/// or `Err` if `--no-raw` disallows the command or it contains shell
/// metacharacters.
pub fn filter_script_line(line: &str, allow_raw: bool) -> Result<Option<&str>, RizinError> {
    let s = line.trim();
    if s.is_empty() || s.starts_with('#') {
        return Ok(None);
    }
    let head = s.split_whitespace().next().unwrap_or("");
    if matches!(head, "Ps" | "Po" | "q" | "q!" | "quit") {
        return Ok(None);
    }
    if !allow_raw {
        let allowed_head = matches!(
            head,
            "afn"
                | "afvn"
                | "afs"
                | "CC"
                | "CCu"
                | "CC-"
                | "f"
                | "f+"
                | "f-"
                | "fs"
                | "s"
                | "af"
                | "td"
                | "tl"
                | "wx"
        );
        let has_meta = s.contains('!')
            || s.contains("$(")
            || s.contains('`')
            || s.contains(';')
            || s.contains('|')
            || s.contains('>')
            || s.contains('<');
        if !allowed_head || has_meta {
            return Err(RizinError::NotPermitted(format!(
                "script line blocked under --no-raw: {s}"
            )));
        }
    }
    Ok(Some(s))
}

/// Maximum effective function byte size (`realsz`, or `size` when `realsz == 0`)
/// permitted for automatic `rz-ghidra` (`pdg`) decompilation without
/// `force_decompile: true`.
pub const MAX_DECOMPILE_FUNC_SIZE: u64 = 25_000;
/// Maximum CFG basic-block count permitted for automatic `rz-ghidra`
/// decompilation without `force_decompile: true`.
pub const MAX_DECOMPILE_FUNC_NBBS: u64 = 400;
/// Maximum CFG edge count permitted for automatic `rz-ghidra` decompilation
/// without `force_decompile: true`.
pub const MAX_DECOMPILE_FUNC_EDGES: u64 = 600;
/// Chunked/tail-jump functions with a large bounding span but a small CFG
/// (`nbbs <= 30`, `edges <= 45`) are still fast to decompile.
pub const LOW_CFG_DECOMPILE_MAX_NBBS: u64 = 30;
/// Companion edge threshold for [`LOW_CFG_DECOMPILE_MAX_NBBS`].
pub const LOW_CFG_DECOMPILE_MAX_EDGES: u64 = 45;

/// Evaluate function CFG metrics from `afij` against the oversized-function
/// `rz-ghidra` hang guard.
///
/// Returns `Some(reason)` when automatic decompilation should be refused unless
/// `force_decompile: true` is passed, or `None` when the function is within
/// safe bounds.
pub fn check_decompile_cfg_guard(
    addr_label: &str,
    size: u64,
    realsz: u64,
    nbbs: u64,
    edges: u64,
) -> Option<String> {
    let eff_size = if realsz > 0 { realsz } else { size };
    let low_cfg =
        nbbs > 0 && nbbs <= LOW_CFG_DECOMPILE_MAX_NBBS && edges <= LOW_CFG_DECOMPILE_MAX_EDGES;
    if (eff_size > MAX_DECOMPILE_FUNC_SIZE && !low_cfg)
        || nbbs > MAX_DECOMPILE_FUNC_NBBS
        || edges > MAX_DECOMPILE_FUNC_EDGES
    {
        return Some(format!(
            "refused decompile on oversized/obfuscated function {addr_label} \
             (size={size}, realsz={eff_size}, nbbs={nbbs}, edges={edges}; limits \
             realsz<={MAX_DECOMPILE_FUNC_SIZE}, nbbs<={MAX_DECOMPILE_FUNC_NBBS}, \
             edges<={MAX_DECOMPILE_FUNC_EDGES}) to prevent a long rz-ghidra stall; \
             use disassemble_function, decompiler=\"pseudo\", or pass force_decompile=true"
        ));
    }
    None
}

/// Split a Rizin command string on `;` outside single- and double-quoted literals.
pub fn split_rz_semicolons(cmd: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut start = 0usize;

    for (idx, ch) in cmd.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch == ';' && !in_single && !in_double {
            parts.push(&cmd[start..idx]);
            start = idx + 1;
        }
    }
    parts.push(&cmd[start..]);
    parts
}

/// Return `true` if a raw Rizin command line contains a `Po <project>` load
/// subcommand (respecting single/double quotes across `;`-chained segments).
pub fn contains_project_load(cmd: &str) -> bool {
    split_rz_semicolons(cmd).into_iter().any(|seg| {
        let s = seg.trim_start();
        s.strip_prefix("Po")
            .is_some_and(|rest| rest.starts_with(char::is_whitespace))
    })
}

/// Return the unquoted argument prefix of `seg` following `head_len` up to the
/// first unquoted `@` (trimmed).
fn cmd_arg_before_at(seg: &str, head_len: usize) -> &str {
    let rest = &seg[head_len..];
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch == '@' && !in_single && !in_double {
            return rest[..idx].trim();
        }
    }
    rest.trim()
}

/// Return `true` if a segment contains an unquoted `@@` foreach iterator.
fn has_unquoted_foreach(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if b == b'@' && !in_single && !in_double && i + 1 < bytes.len() && bytes[i + 1] == b'@' {
            return true;
        }
        i += 1;
    }
    false
}

/// Return `true` if a raw Rizin command (or any `;`-chained subcommand) mutates
/// analysis, annotations, flags, types, or bytes and should be recorded in an
/// active `.rz` journal.
///
/// Project load/save (`Po`/`Ps`), help (`?`), and read-only listing/JSON
/// queries are excluded so journal replay remains idempotent.
pub fn is_mutating_raw_command(cmd: &str) -> bool {
    const ZERO_ARG_MUTATORS: &[&str] = &[
        "aa", "aaa", "aaaa", "aac", "aaf", "aar", "aal", "aalr", "af", "af-", "afr", "CC-",
    ];
    const ARG_MUTATORS: &[&str] = &[
        "ab", "ac", "af+", "afn", "afs", "afvd", "afvn", "afvs", "afvt", "ax", "ax-", "CC", "CC+",
        "CCa", "CCu", "CL", "f", "f+", "f-", "fn", "fr", "fs", "t", "t-", "td", "tk", "tl", "to",
        "w", "wa", "wai", "wao", "wf", "wo", "ws", "wv", "wx", "wz",
    ];

    for raw_seg in split_rz_semicolons(cmd) {
        let s = raw_seg.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let head = s
            .split(|c: char| c.is_whitespace() || matches!(c, '@' | '"' | '\''))
            .next()
            .unwrap_or("");
        if head.is_empty() || head.ends_with('?') {
            continue;
        }
        if ZERO_ARG_MUTATORS.contains(&head) {
            let arg = cmd_arg_before_at(s, head.len());
            if arg.starts_with('?') {
                continue;
            }
            return true;
        }
        if (head.starts_with("f-") || head.starts_with("t-")) && !head.ends_with('?') {
            return true;
        }
        if ARG_MUTATORS.contains(&head) {
            let arg = cmd_arg_before_at(s, head.len());
            if arg.is_empty() || arg.starts_with('?') || arg.starts_with('~') {
                continue;
            }
            if head == "t" && !arg.contains('=') {
                continue;
            }
            return true;
        }
    }
    false
}

fn is_decompiler_head(head: &str) -> bool {
    (head.starts_with("pdg") || head.starts_with("pdd"))
        && head.bytes().all(|b| b.is_ascii_alphabetic() || b == b'*')
}

fn is_analysis_define_head(head: &str) -> bool {
    (head.starts_with("aa") && head.len() >= 2 && head.bytes().all(|b| b.is_ascii_alphabetic()))
        || matches!(head, "af" | "af+" | "afr")
}

/// Enforce opt-in `--guard-raw` policy against timeout- and noise-prone raw
/// command patterns. Returns `Some(reason)` when the command is refused.
pub fn validate_raw_command_guard(cmd: &str) -> Option<String> {
    const SINGLE_LINE_JSON_CMDS: &[&str] = &[
        "aflj", "izj", "izzj", "iij", "isj", "iSj", "iEj", "iej", "axtj", "axfj", "afxj", "flj",
        "CClj", "afvlj", "pdfj", "pdrj", "pdj", "omlj",
    ];

    let mut decompiler_count = 0usize;
    let mut has_analysis_define = false;

    for raw_seg in split_rz_semicolons(cmd) {
        let s = raw_seg.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let head = s
            .split(|c: char| c.is_whitespace() || matches!(c, '@' | '~' | '|' | '"' | '\''))
            .next()
            .unwrap_or("");
        if head.is_empty() || head.ends_with('?') {
            continue;
        }

        // 1. Bare `aaa` / `aaaa` full auto-analysis stalls large binaries.
        if head.len() >= 3 && head.bytes().all(|b| b == b'a') {
            return Some(
                "raw `aaa`/`aaaa` is blocked under --guard-raw to prevent long timeouts; \
                 use the `analyze` tool (level=\"basic\") or targeted `af @ <addr>`"
                    .into(),
            );
        }

        // 2. Line-grepping (`~`) single-line JSON `*j` output.
        if SINGLE_LINE_JSON_CMDS.contains(&head) && s[head.len()..].contains('~') {
            return Some(format!(
                "line-grepping single-line JSON (`{head}~...`) is blocked under --guard-raw; \
                 use `sql_query` or structured paginated tools instead"
            ));
        }

        // 3. Decompiler commands (`pdg*`, `pdd*`).
        if is_decompiler_head(head) {
            if has_unquoted_foreach(s) {
                return Some(
                    "decompiler `@@` foreach iterators (`pdg`/`pdd @@ ...`) are blocked under \
                     --guard-raw; use `decompile` or `decompile_batch` on targeted addresses"
                        .into(),
                );
            }
            decompiler_count += 1;
        } else if is_analysis_define_head(head) {
            has_analysis_define = true;
        }
    }

    if decompiler_count > 1 {
        return Some(
            "chaining multiple decompiler commands via `;` is blocked under --guard-raw; \
             use `decompile` or `decompile_batch` instead"
                .into(),
        );
    }
    if decompiler_count >= 1 && has_analysis_define {
        return Some(
            "chaining function analysis (`af`/`aa*`) with decompilation (`pdg`/`pdd`) via `;` \
             is blocked under --guard-raw; use `decompile` or `decompile_batch` (which \
             auto-runs `af` and enforces CFG complexity guards)"
                .into(),
        );
    }
    None
}

/// If `cmd` contains a single `pdg*` invocation, return its target location
/// (`Some("")` for current seek, or `Some("<target>")` for `@ <target>` /
/// preceding `s <addr>`). Returns `None` if `cmd` does not invoke `pdg*`.
pub fn extract_single_pdg_target(cmd: &str) -> Option<String> {
    let mut last_seek = String::new();
    let mut found: Option<String> = None;

    for raw_seg in split_rz_semicolons(cmd) {
        let s = raw_seg.trim();
        if s.is_empty() {
            continue;
        }
        let head = s
            .split(|c: char| c.is_whitespace() || matches!(c, '@' | '~' | '|' | '"' | '\''))
            .next()
            .unwrap_or("");
        if head == "s" {
            let arg = s[1..].trim();
            if let Some(tok) = arg.split(|c: char| c.is_whitespace() || c == '~').next()
                && !tok.is_empty()
            {
                last_seek = tok.to_string();
            }
            continue;
        }
        if head.starts_with("pdg")
            && !head.ends_with('?')
            && head.bytes().all(|b| b.is_ascii_alphabetic() || b == b'*')
        {
            if found.is_some() {
                return None;
            }
            let target = extract_at_target(s).unwrap_or_else(|| last_seek.clone());
            found = Some(target);
        }
    }
    found
}

fn extract_at_target(seg: &str) -> Option<String> {
    let bytes = seg.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if b == b'@' && !in_single && !in_double {
            if i + 1 < bytes.len() && matches!(bytes[i + 1], b'@' | b'!' | b'e') {
                i += 2;
                continue;
            }
            let rest = seg[i + 1..].trim_start();
            let tok = rest
                .split(|c: char| c.is_whitespace() || matches!(c, '~' | '|' | ';'))
                .next()
                .unwrap_or("");
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn decompile_cfg_guard_thresholds() {
        assert!(check_decompile_cfg_guard("0x401000", 1200, 1200, 20, 30).is_none());
        // Huge bounding span with small CFG (tail-jump / chunked function) is allowed.
        assert!(check_decompile_cfg_guard("0x401000", 90_000, 30_000, 12, 18).is_none());
        // Oversized realsz with non-trivial CFG is refused.
        let err = check_decompile_cfg_guard("0x401000", 40_000, 30_000, 80, 110).unwrap();
        assert!(err.contains("force_decompile=true"), "{err}");
        // Excessive basic blocks or edges are refused even when realsz is small.
        assert!(check_decompile_cfg_guard("0x401000", 5_000, 5_000, 401, 500).is_some());
        assert!(check_decompile_cfg_guard("0x401000", 5_000, 5_000, 200, 601).is_some());
    }

    #[test]
    fn contains_project_load_detects_po_segments() {
        assert!(contains_project_load("Po /tmp/sample.rzdb"));
        assert!(contains_project_load("s entry0; Po \"/tmp/a b.rzdb\"; afl"));
        assert!(!contains_project_load("Po?"));
        assert!(!contains_project_load("Poo /tmp/sample.rzdb"));
        assert!(!contains_project_load("Ps /tmp/sample.rzdb"));
        assert!(!contains_project_load("CCu \"note; Po fake\" @ 0x1000"));
    }

    #[test]
    fn mutating_raw_command_and_guard_rules() {
        // Mutating raw commands recorded to `.rz` journals.
        assert!(is_mutating_raw_command("afn decrypt_cfg @ 0x401000"));
        assert!(is_mutating_raw_command("CCu base64:aGVsbG8= @ 0x401000"));
        assert!(is_mutating_raw_command("f+ mw.key 16 @ 0x402000"));
        assert!(is_mutating_raw_command("af @ 0x401000"));
        assert!(is_mutating_raw_command("wx 9090 @ 0x401000"));
        assert!(is_mutating_raw_command("t foo=int"));
        assert!(is_mutating_raw_command("s 0x401000; afn my_fn"));

        // Read-only / query / project commands must not be journaled.
        assert!(!is_mutating_raw_command("aflj"));
        assert!(!is_mutating_raw_command("pdf @ 0x401000"));
        assert!(!is_mutating_raw_command("CC @ 0x401000"));
        assert!(!is_mutating_raw_command("f?"));
        assert!(!is_mutating_raw_command("af?"));
        assert!(!is_mutating_raw_command("t"));
        assert!(!is_mutating_raw_command("Po /tmp/p.rzdb"));
        assert!(!is_mutating_raw_command("Ps /tmp/p.rzdb"));
        assert!(!is_mutating_raw_command("# afn commented_out @ 0x1000"));

        // --guard-raw refusals.
        assert!(validate_raw_command_guard("aaa").is_some());
        assert!(validate_raw_command_guard("s entry0; aaaa").is_some());
        assert!(validate_raw_command_guard("pdg @@ fcn.*").is_some());
        assert!(validate_raw_command_guard("pdg @ 0x1000; pdg @ 0x2000").is_some());
        assert!(validate_raw_command_guard("af @ 0x1000; pdg @ 0x1000").is_some());
        assert!(validate_raw_command_guard("aflj~main").is_some());
        assert!(validate_raw_command_guard("izj~http").is_some());

        // Valid raw commands pass --guard-raw.
        assert!(validate_raw_command_guard("aa").is_none());
        assert!(validate_raw_command_guard("af @ 0x401000").is_none());
        assert!(validate_raw_command_guard("pdg @ 0x401000").is_none());
        assert!(validate_raw_command_guard("afl~main").is_none());
        assert!(validate_raw_command_guard("CCu \"aaa; pdg @@ x\" @ 0x1000").is_none());

        // Single pdg target extraction.
        assert_eq!(
            extract_single_pdg_target("pdg @ 0x401000").as_deref(),
            Some("0x401000")
        );
        assert_eq!(
            extract_single_pdg_target("s sym.main; pdgj").as_deref(),
            Some("sym.main")
        );
        assert_eq!(extract_single_pdg_target("pdg").as_deref(), Some(""));
        assert_eq!(extract_single_pdg_target("aflj"), None);
        assert_eq!(extract_single_pdg_target("pdg @ a; pdg @ b"), None);
    }

    #[test]
    fn validate_location_accepts_addresses_and_flags() {
        for ok in [
            "0x401000",
            "main",
            "sym.imp.printf",
            "entry0",
            "rip+0x10",
            "0xdead-1",
        ] {
            assert!(validate_location(ok).is_ok(), "should accept {ok}");
        }
    }

    #[test]
    fn validate_location_rejects_injection() {
        for bad in [
            "",
            "  ",
            "0x10; px",
            "a|b",
            "sym main",
            "x\npd",
            "back`tick",
        ] {
            assert!(validate_location(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn flag_names() {
        assert!(validate_flag_name("crypto.key_schedule").is_ok());
        assert!(validate_flag_name("a:b_1").is_ok());
        for bad in ["", "a b", "a;f-*", "a@b", "x$"] {
            assert!(validate_flag_name(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn at_suffix_formats_or_empties() {
        assert_eq!(at_suffix(&None).unwrap(), "");
        assert_eq!(at_suffix(&Some("0x10".into())).unwrap(), " @ 0x10");
        assert!(at_suffix(&Some("bad addr".into())).is_err());
    }

    #[test]
    fn parse_hex_variants() {
        assert_eq!(parse_hex_bytes("90 90").unwrap(), vec![0x90, 0x90]);
        assert_eq!(parse_hex_bytes("9090").unwrap(), vec![0x90, 0x90]);
        assert_eq!(
            parse_hex_bytes("0xdeadbeef").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(parse_hex_bytes("  de ad  ").unwrap(), vec![0xde, 0xad]);
        assert!(parse_hex_bytes("").is_err());
        assert!(parse_hex_bytes("abc").is_err()); // odd
        assert!(parse_hex_bytes("zz").is_err()); // non-hex
    }

    #[test]
    fn clamp_count_bounds() {
        assert_eq!(clamp_count(None, 10, 100), 10);
        assert_eq!(clamp_count(Some(0), 10, 100), 1);
        assert_eq!(clamp_count(Some(5000), 10, 100), 100);
        assert_eq!(clamp_count(Some(50), 10, 100), 50);
    }

    #[test]
    fn compact_disasm_and_hexdump_formatters() {
        let ops = vec![
            serde_json::json!({
                "offset": 0x401000u64,
                "disasm": "push rbp",
                "flags": ["sym.main", "sym.main"],
                "xrefs": [{"type": "CALL", "addr": 0x400f00u64}],
                "comment": BASE64.encode("entry"),
            }),
            serde_json::json!({
                "offset": 0x401001u64,
                "opcode": "ret",
            }),
        ];
        let text = format_disasm_ops_text(&ops);
        assert!(text.contains("sym.main:\n"), "{text}");
        assert_eq!(text.matches("sym.main:").count(), 1);
        assert!(text.contains("; xrefs: CALL@0x400f00\n"), "{text}");
        assert!(text.contains("0x401000  push rbp ; entry\n"), "{text}");
        assert!(text.contains("0x401001  ret\n"), "{text}");

        // Hexdump with unmapped hole at [0x1002, 0x1004).
        let maps = vec![(0x1000u64, 0x1002u64)];
        let (hd, unmapped) = format_hexdump_text(0x1000, &[0x41, 0x00, 0xff, 0xff], &maps);
        assert_eq!(unmapped, 2);
        assert!(hd.contains("0x00001000  41 00 ?? ??"), "{hd}");
        assert!(hd.contains("|A.??|"), "{hd}");
    }

    #[test]
    fn annotated_and_plain_decompile_pagination() {
        let code = "int main(void) {\n    return 42;\n}\n";
        let anns = vec![serde_json::json!({
            "type": "offset",
            "start": 21u64,
            "end": 31u64,
            "offset": 0x401010u64,
        })];
        let (rendered, total, s, e) =
            format_decompile_annotated(code, &anns, Some(2), Some(3), true);
        assert_eq!((total, s, e), (3, 2, 3));
        assert!(
            rendered.contains("[L:2][0x401010]|     return 42;\n"),
            "{rendered}"
        );
        assert!(rendered.contains("[L:3]| }\n"), "{rendered}");

        let pdgo = "    0x00401000    |int main(void) {\n                  |    return 42;\n";
        let (rendered2, total2, s2, e2) = format_decompile_lines(pdgo, Some(1), Some(2), true);
        assert_eq!((total2, s2, e2), (2, 1, 2));
        assert!(
            rendered2.contains("[L:1][0x401000]| int main(void) {\n"),
            "{rendered2}"
        );
        assert!(rendered2.contains("[L:2]|     return 42;\n"), "{rendered2}");

        let v1_lines = vec![
            serde_json::json!({ "line": 1, "offset": 0x401000u64, "text": "int main(void) {" }),
            serde_json::json!({ "line": 2, "offset": 0x401010u64, "text": "    return 42;" }),
            serde_json::json!({ "line": 3, "offset": serde_json::Value::Null, "text": "}" }),
        ];
        let (v1_out, v1_total, v1_s, v1_e) =
            format_decompile_v1_lines(&v1_lines, Some(2), Some(3), true);
        assert_eq!((v1_total, v1_s, v1_e), (3, 2, 3));
        assert_eq!(v1_out, "[L:2][0x401010]|     return 42;\n[L:3]| }\n");
    }

    proptest! {
        // Hex encode/decode round-trips for arbitrary byte vectors.
        #[test]
        fn hex_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let hex = to_hex(&bytes);
            prop_assert_eq!(hex.len(), bytes.len() * 2);
            if bytes.is_empty() {
                // An empty hex string is rejected by design.
                prop_assert!(parse_hex_bytes(&hex).is_err());
            } else {
                prop_assert_eq!(parse_hex_bytes(&hex).unwrap(), bytes);
            }
        }

        // Interior whitespace never changes the decoded bytes.
        #[test]
        fn hex_ignores_spaces(bytes in proptest::collection::vec(any::<u8>(), 1..64)) {
            let spaced = bytes.iter().map(|b| format!("{b:02x} ")).collect::<String>();
            prop_assert_eq!(parse_hex_bytes(&spaced).unwrap(), bytes);
        }

        // clamp_count always lands in range.
        #[test]
        fn clamp_in_range(req in any::<u64>(), default in 1u64..1000, max in 1u64..1000) {
            let c = clamp_count(Some(req), default, max.max(1));
            prop_assert!(c >= 1);
            prop_assert!(c <= max.max(1));
        }

        // A valid query never yields a field that is empty, padded, or holds
        // the `;` that separates fields.
        #[test]
        fn rop_fields_are_trimmed(q in "[ -~]{0,64}") {
            if let Ok(fields) = parse_rop_query(&q) {
                prop_assert!(!fields.is_empty());
                for f in &fields {
                    prop_assert!(!f.is_empty());
                    prop_assert_eq!(f.trim(), f.as_str());
                    prop_assert!(!f.contains(';'));
                    prop_assert!(!f.contains("  "));
                }
            }
        }

        // A quoted argument is one double-quoted token: every special inside
        // it is escaped, and removing the escapes gives the input back.
        #[test]
        fn quote_arg_round_trips(arg in "\\PC{0,64}") {
            let q = quote_arg(&arg).unwrap();
            prop_assert!(q.len() >= 2 && q.starts_with('"') && q.ends_with('"'));
            let inner = &q[1..q.len() - 1];
            let mut out = String::new();
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        let next = chars.next();
                        prop_assert!(matches!(next, Some('\\' | '"' | '$' | '`')));
                        out.extend(next);
                    }
                    '"' | '$' | '`' => prop_assert!(false, "unescaped {:?} in {}", c, q),
                    c => out.push(c),
                }
            }
            prop_assert_eq!(out, arg);
        }

        // Any string built only from legal location chars validates and is
        // returned unchanged; appending a metacharacter makes it invalid.
        #[test]
        fn location_charset(s in "[A-Za-z0-9_.:$+-]{1,64}") {
            prop_assert_eq!(validate_location(&s).unwrap(), s.clone());
            let injected = format!("{s};px");
            prop_assert!(validate_location(&injected).is_err());
        }
    }

    #[test]
    fn validate_algo_accepts_names_rejects_meta() {
        assert_eq!(validate_algo("sha256").unwrap(), "sha256");
        assert_eq!(validate_algo(" crc32 ").unwrap(), "crc32");
        assert!(validate_algo("md5; px").is_err());
        assert!(validate_algo("").is_err());
    }

    #[test]
    fn validate_number_accepts_dec_and_hex() {
        assert_eq!(validate_number("1234").unwrap(), "1234");
        assert_eq!(validate_number("0xDEAD").unwrap(), "0xDEAD");
        assert!(validate_number("12; px").is_err());
        assert!(validate_number("0x").is_err());
        assert!(validate_number("nope").is_err());
    }

    #[test]
    fn rop_query_is_trimmed_and_split() {
        assert_eq!(
            parse_rop_query("pop rdi; ret").unwrap(),
            vec!["pop rdi", "ret"]
        );
        assert_eq!(
            parse_rop_query("  pop   rdi ;ret;  ").unwrap(),
            vec!["pop rdi", "ret"]
        );
        assert_eq!(parse_rop_query("ret").unwrap(), vec!["ret"]);
        for bad in ["", " ; ", "pop\nrdi", "pop\trdi"] {
            assert!(parse_rop_query(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn quote_arg_escapes_shell_specials() {
        assert_eq!(quote_arg("pop rdi;ret").unwrap(), "\"pop rdi;ret\"");
        assert_eq!(
            quote_arg(r#"a"b\c$(d)`e`"#).unwrap(),
            r#""a\"b\\c\$(d)\`e\`""#
        );
        assert_eq!(quote_arg("").unwrap(), "\"\"");
        assert!(quote_arg("a\nb").is_err());
        assert!(quote_arg("a\tb").is_err());
    }

    #[test]
    fn instructions_split_at_semicolons_and_newlines() {
        assert_eq!(
            parse_instructions("mov eax, 1").unwrap(),
            vec!["mov eax, 1"]
        );
        assert_eq!(
            parse_instructions(" mov  ecx,\t3 ;ret\n nop ;").unwrap(),
            vec!["mov ecx, 3", "ret", "nop"]
        );
        assert!(parse_instructions(" ;\n ").is_err());
    }

    #[test]
    fn exact_gadget_match() {
        let g = serde_json::json!({"opcodes": [
            {"opcode": "pop rdi"}, {"opcode": "pop  rbp"}, {"opcode": "ret"}
        ]});
        let f = |q: &str| parse_rop_query(q).unwrap();
        assert!(gadget_matches_exactly(&g, &f("pop rdi; POP RBP; ret")));
        assert!(!gadget_matches_exactly(&g, &f("pop rdi; ret")));
        assert!(!gadget_matches_exactly(&g, &f("pop rdi; pop rbp")));
        assert!(!gadget_matches_exactly(&serde_json::json!({}), &f("ret")));
    }

    #[test]
    fn validate_path_allows_spaces_rejects_meta() {
        assert_eq!(
            validate_path("/tmp/my file.bin").unwrap(),
            "/tmp/my file.bin"
        );
        assert!(validate_path("/tmp/x; !sh").is_err());
        assert!(validate_path("/tmp/a`b`").is_err());
        assert!(validate_path("/tmp/a@b").is_err());
        assert!(validate_path("$(Ps /tmp/out.rzdb)").is_err());
        assert!(validate_path("/tmp/a~grep").is_err());
        assert!(validate_path("/tmp/\"quoted\"").is_err());
        assert!(validate_path("").is_err());
    }

    #[test]
    fn validate_contained_path_enforces_roots() {
        let base = std::env::temp_dir().join(format!("rizin-mcp-root-test-{}", std::process::id()));
        let allowed = base.join("allowed");
        let sibling = base.join("allowed_sibling");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();

        let inside = allowed.join("sample.bin");
        let outside = sibling.join("other.bin");
        std::fs::write(&inside, b"ok").unwrap();
        std::fs::write(&outside, b"no").unwrap();

        let roots = vec![allowed.clone()];

        // Existing file, future write target, and glob inside allowed root pass.
        assert!(validate_contained_path(&inside.to_string_lossy(), &roots).is_ok());
        assert!(
            validate_contained_path(&allowed.join("new.rzdb").to_string_lossy(), &roots).is_ok()
        );
        assert!(validate_contained_path(&allowed.join("*.pat").to_string_lossy(), &roots).is_ok());

        // Sibling prefix and `..` escapes are rejected.
        assert!(matches!(
            validate_contained_path(&outside.to_string_lossy(), &roots),
            Err(RizinError::NotPermitted(_))
        ));
        assert!(matches!(
            validate_contained_path(
                &allowed
                    .join("../allowed_sibling/other.bin")
                    .to_string_lossy(),
                &roots
            ),
            Err(RizinError::NotPermitted(_))
        ));
        assert!(matches!(
            validate_contained_path(
                &allowed
                    .join("nonexistent/../../allowed_sibling/x")
                    .to_string_lossy(),
                &roots
            ),
            Err(RizinError::NotPermitted(_))
        ));

        // Symlinks pointing outside allowed root (live or dangling) are rejected.
        #[cfg(unix)]
        {
            let link_out = allowed.join("escape_link");
            let _ = std::fs::remove_file(&link_out);
            std::os::unix::fs::symlink(&outside, &link_out).unwrap();
            assert!(matches!(
                validate_contained_path(&link_out.to_string_lossy(), &roots),
                Err(RizinError::NotPermitted(_))
            ));

            let link_dangling = allowed.join("dangling_link");
            let _ = std::fs::remove_file(&link_dangling);
            std::os::unix::fs::symlink(sibling.join("missing.bin"), &link_dangling).unwrap();
            assert!(matches!(
                validate_contained_path(&link_dangling.to_string_lossy(), &roots),
                Err(RizinError::NotPermitted(_))
            ));
        }

        // Empty allowed_roots leaves paths unrestricted.
        assert!(validate_contained_path(&outside.to_string_lossy(), &[]).is_ok());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_path_for_key_matches_before_and_after_creation() {
        let base = std::env::temp_dir().join(format!("rizin-mcp-key-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let proj = base.join("pending.rzdb");
        let before = resolve_path_for_key(&proj.to_string_lossy());
        std::fs::write(&proj, b"type=rizin rz-db project\n").unwrap();
        let after = resolve_path_for_key(&proj.to_string_lossy());
        assert_eq!(before, after);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_project_extension_requires_rzdb() {
        assert!(validate_project_extension("/tmp/sample.rzdb").is_ok());
        assert!(validate_project_extension("/tmp/my project.RZDB").is_ok());
        assert!(validate_project_extension("analysis.rzdb").is_ok());

        for bad in [
            "",
            ".rzdb",
            "/tmp/.rzdb",
            "/tmp/.bashrc",
            "/tmp/sample.txt",
            "/tmp/sample.rzdb.bak",
            "/tmp/sample.rzdb/",
            r"C:\tmp\sample.rzdb\",
        ] {
            assert!(
                matches!(
                    validate_project_extension(bad),
                    Err(RizinError::InvalidArgument { .. })
                ),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn command_tree_flatten_and_search_ranks_matches() {
        let tree = serde_json::json!({
            "version": 1,
            "root": {
                "cmd": "",
                "type": "group",
                "children": [
                    {
                        "cmd": "p",
                        "type": "group",
                        "summary": "Print commands",
                        "children": [
                            {
                                "cmd": "pdf",
                                "type": "argv",
                                "summary": "Print disassembly of function",
                                "args_str": "",
                                "modes": ["standard", "json"],
                                "executable": true,
                                "children": []
                            },
                            {
                                "cmd": "pd",
                                "type": "argv",
                                "summary": "Print N disassembled instructions",
                                "args_str": "[<len>]",
                                "executable": true,
                                "children": []
                            }
                        ]
                    },
                    {
                        "cmd": "Fs",
                        "type": "argv",
                        "summary": "Apply FLIRT signature file",
                        "executable": true,
                        "children": []
                    }
                ]
            }
        });
        let flat = flatten_command_tree(&tree);
        assert_eq!(flat.len(), 4);

        let pdf = search_command_tree(&flat, "pd").unwrap();
        assert_eq!(pdf[0]["cmd"], "pd");
        assert_eq!(pdf[1]["cmd"], "pdf");

        let flirt = search_command_tree(&flat, "flirt").unwrap();
        assert_eq!(flirt.len(), 1);
        assert_eq!(flirt[0]["cmd"], "Fs");

        assert!(search_command_tree(&flat, "   ").is_err());
    }

    #[test]
    fn validate_arch_bits_script_and_ghidra_warning_stripper() {
        assert_eq!(validate_arch("x86").unwrap(), "x86");
        assert_eq!(validate_arch("arm.v8").unwrap(), "arm.v8");
        assert!(validate_arch("").is_err());
        assert!(validate_arch("x86;id").is_err());

        for b in [8, 16, 32, 64] {
            assert_eq!(validate_bits(b).unwrap(), b);
        }
        assert!(validate_bits(12).is_err());
        assert!(validate_bits(0).is_err());

        assert!(validate_script_extension("/tmp/notes.rz").is_ok());
        assert!(validate_script_extension("/tmp/notes.RZ").is_ok());
        assert!(validate_script_extension("/tmp/.rz").is_err());
        assert!(validate_script_extension("/tmp/notes.sh").is_err());
        assert!(validate_script_extension("/tmp/dir.rz/").is_err());

        let raw = "// WARNING: [rz-ghidra] Could not recover jumptable\n// WARNING: [rz-ghidra] Could not recover jumptable\nint main(void) {\n    return 0;\n}";
        let (clean, warns) = strip_rz_ghidra_warnings(raw);
        assert_eq!(clean, "int main(void) {\n    return 0;\n}");
        assert_eq!(warns, vec!["Could not recover jumptable".to_string()]);
    }

    #[test]
    fn triage_summary_ranks_functions_and_highlights_imports() {
        let funcs = vec![
            serde_json::json!({"offset": 0x1000u64, "name": "small", "size": 16, "nbbs": 1}),
            serde_json::json!({"offset": 0x2000u64, "name": "big", "size": 512, "nbbs": 12}),
        ];
        let strings = vec![serde_json::json!({"string": "hello"})];
        let imports = vec![
            serde_json::json!({"libname": "kernel32.dll", "name": "VirtualAlloc"}),
            serde_json::json!({"libname": "libc", "name": "printf"}),
        ];
        let exports = vec![];
        let sections = vec![
            serde_json::json!({"name": ".text", "vaddr": 0x1000u64, "size": 4096, "vsize": 4096, "perm": "r-x", "entropy": 6.1}),
        ];
        let card = build_triage_summary_from_json(&funcs, &strings, &imports, &exports, &sections);
        assert_eq!(card["counts"]["functions"], 2);
        assert_eq!(card["top_functions"][0]["name"], "big");
        assert_eq!(card["top_functions"][0]["addr"], "0x2000");
        assert_eq!(
            card["suspicious_imports"],
            serde_json::json!(["kernel32.dll!VirtualAlloc"])
        );
    }

    #[test]
    fn xor_scan_and_containing_function_lookup() {
        assert_eq!(validate_type_name("struct foo_t").unwrap(), "struct foo_t");
        assert!(validate_type_name("foo; !sh").is_err());

        let key = 0x5Au8;
        let plain = b"xxHELLO_WORLDyy";
        let enc: Vec<u8> = plain.iter().map(|&b| b ^ key).collect();
        let segs = vec![(0x401000u64, ".rdata".to_string(), enc)];
        let (hits, trunc) = scan_xor_single_byte(&segs, b"HELLO_WORLD", false, 10);
        assert!(!trunc);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["offset"], 0x401002);
        assert_eq!(hits[0]["xor_key"], "0x5a");
        assert!(hits[0]["match"].as_str().unwrap().contains("HELLO_WORLD"));

        let funcs = vec![
            (0x1000, 0x1050, "fn_a".into()),
            (0x2000, 0x2200, "fn_b".into()),
        ];
        assert_eq!(
            lookup_containing_function(0x1020, &funcs),
            Some((0x1000, "fn_a"))
        );
        assert_eq!(lookup_containing_function(0x1050, &funcs), None);
        assert_eq!(
            lookup_containing_function(0x21ff, &funcs),
            Some((0x2000, "fn_b"))
        );
    }
}

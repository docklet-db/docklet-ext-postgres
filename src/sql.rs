//! PostgreSQL SQL lexical classification, identifier quoting, and DDL formatting helpers.

use docklet_driver_api::IndexColumn;

pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Returns `true` when `sql` is a PL/SQL-style procedural block (e.g. PolarDB-O / openGauss /
/// KingbaseES Oracle-compatibility blocks like `BEGIN ... END;`, `DECLARE ... END;`, or
/// `CREATE [OR REPLACE] PACKAGE|PROCEDURE|FUNCTION|TRIGGER|TYPE ... END;`) where stripping the
/// trailing `;` would cause a syntax error on the server.
pub fn is_plsql_block(sql: &str) -> bool {
    let (tokens, _) = scan_pg_tokens(sql);
    let words: Vec<&str> = tokens
        .iter()
        .filter_map(|t| match t {
            PgToken::Word(w) => Some(w.as_str()),
            PgToken::Sep => None,
        })
        .collect();
    if words.is_empty() {
        return false;
    }
    match words[0] {
        "DECLARE" => true,
        "BEGIN" => transaction_control(sql).is_none() && words.len() > 1,
        "CREATE" => {
            let mut i = 1;
            if words.get(i) == Some(&"OR") && words.get(i + 1) == Some(&"REPLACE") {
                i += 2;
            }
            while matches!(
                words.get(i).copied(),
                Some("EDITIONABLE" | "NONEDITIONABLE" | "FORCE" | "DEFINER")
            ) {
                i += 1;
            }
            let is_unit = matches!(
                words.get(i).copied(),
                Some("PACKAGE" | "PROCEDURE" | "FUNCTION" | "TRIGGER" | "TYPE")
            );
            if !is_unit {
                return false;
            }
            // Match `... END` or `... END <unit_name>` (Oracle/PolarDB-O PL/SQL syntax).
            matches!(words.last().copied(), Some("END"))
                || (words.len() >= 2 && words[words.len() - 2] == "END")
        }
        _ => false,
    }
}

pub fn strip_terminator(sql: &str) -> &str {
    let trimmed = sql.strip_prefix('\u{FEFF}').unwrap_or(sql).trim();
    if is_plsql_block(trimmed) {
        return trimmed;
    }
    trimmed.trim_end_matches(';').trim()
}

fn first_version_token(s: &str) -> Option<&str> {
    s.split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ')' | ';'))
        .find(|tok| !tok.is_empty() && tok.chars().any(|c| c.is_ascii_digit()))
}

fn extract_product_after(banner: &str, needle: &str) -> Option<String> {
    let lower = banner.to_ascii_lowercase();
    let idx = lower.find(&needle.to_ascii_lowercase())?;
    let rest = banner[idx + needle.len()..].trim_start_matches(|c: char| c == ' ' || c == '-' || c == ':');
    let ver = first_version_token(rest)?;
    Some(ver.to_owned())
}

/// Formats a concise, informative server version label from PG `ParameterStatus`, `SELECT version()`,
/// and compatibility settings (`polar_comp_oracle_mode`, `polar_version`, `sql_compatibility`, `database_mode`).
pub fn format_pg_server_version(
    param_version: Option<&str>,
    banner: Option<&str>,
    compat_settings: &[(String, String)],
) -> Option<String> {
    let setting = |key: &str| -> Option<&str> {
        compat_settings
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
    };

    let banner = banner.map(str::trim).filter(|s| !s.is_empty());
    let param = param_version.map(str::trim).filter(|s| !s.is_empty());

    let pg_ver = banner
        .and_then(|b| extract_product_after(b, "PostgreSQL"))
        .or_else(|| param.map(str::to_owned));

    let oracle_mode = setting("polar_comp_oracle_mode")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1"))
        || setting("ora_compatible")
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1"))
        || setting("database_mode").is_some_and(|v| v.eq_ignore_ascii_case("oracle"));

    let sql_compat = setting("sql_compatibility").filter(|v| !v.eq_ignore_ascii_case("PG"));
    let db_mode = setting("database_mode").filter(|v| !v.eq_ignore_ascii_case("pg"));

    let compat_tag = if oracle_mode {
        Some("Oracle 兼容".to_owned())
    } else if let Some(m) = db_mode {
        Some(format!("兼容模式: {m}"))
    } else if let Some(c) = sql_compat {
        if c.eq_ignore_ascii_case("A") {
            Some("Oracle 兼容 (A)".to_owned())
        } else {
            Some(format!("兼容模式: {c}"))
        }
    } else {
        None
    };

    if let Some(b) = banner {
        let lower = b.to_ascii_lowercase();

        // 1. PolarDB-PG / PolarDB-O
        if lower.contains("polardb") || setting("polar_version").is_some() || setting("polar_comp_oracle_mode").is_some() {
            let polar_ver = setting("polar_version")
                .map(str::to_owned)
                .or_else(|| extract_product_after(b, "PolarDB"));
            let is_o = oracle_mode || lower.contains("polardb-o") || lower.contains("oracle");
            let name = if is_o { "PolarDB-O" } else { "PolarDB-PG" };
            let mut out = match polar_ver {
                Some(v) => format!("{name} {v}"),
                None => name.to_owned(),
            };
            let mut meta = Vec::new();
            if is_o {
                meta.push("Oracle 兼容".to_owned());
            }
            if let Some(pv) = pg_ver.as_deref() {
                meta.push(format!("PG {pv}"));
            }
            if !meta.is_empty() {
                out.push_str(&format!(" ({})", meta.join(" · ")));
            }
            return Some(out);
        }

        // 2. CockroachDB
        if lower.contains("cockroachdb") {
            let head = b.split(" (").next().unwrap_or(b).trim();
            return Some(head.to_owned());
        }

        // 3. openGauss / GaussDB / MogDB / Vastbase
        for prod in ["openGauss", "GaussDB", "MogDB", "Vastbase"] {
            if lower.contains(&prod.to_ascii_lowercase()) {
                let ver = extract_product_after(b, prod);
                let mut out = match ver {
                    Some(v) => format!("{prod} {v}"),
                    None => prod.to_owned(),
                };
                if let Some(tag) = compat_tag {
                    out.push_str(&format!(" ({tag})"));
                }
                return Some(out);
            }
        }

        // 4. KingbaseES
        if lower.contains("kingbasees") {
            let ver = extract_product_after(b, "KingbaseES");
            let mut out = match ver {
                Some(v) => format!("KingbaseES {v}"),
                None => "KingbaseES".to_owned(),
            };
            if let Some(tag) = compat_tag {
                out.push_str(&format!(" ({tag})"));
            }
            return Some(out);
        }

        // 5. Greenplum / YugabyteDB
        if lower.contains("greenplum") {
            let ver = extract_product_after(b, "Greenplum Database")
                .or_else(|| extract_product_after(b, "Greenplum"));
            let mut out = match ver {
                Some(v) => format!("Greenplum {v}"),
                None => "Greenplum".to_owned(),
            };
            if let Some(pv) = pg_ver.as_deref() {
                out.push_str(&format!(" (PG {pv})"));
            }
            return Some(out);
        }
        if lower.contains("yugabyte") || lower.contains("-yb-") {
            let ver = extract_product_after(b, "YB-")
                .or_else(|| extract_product_after(b, "YugabyteDB"));
            let mut out = match ver {
                Some(v) => format!("YugabyteDB {v}"),
                None => "YugabyteDB".to_owned(),
            };
            if let Some(pv) = pg_ver.as_deref() {
                out.push_str(&format!(" (PG {pv})"));
            }
            return Some(out);
        }

        // 6. Standard PostgreSQL banner
        if lower.starts_with("postgresql ") {
            let mut out = match pg_ver {
                Some(v) => format!("PostgreSQL {v}"),
                None => b.split(" on ").next().unwrap_or(b).trim().to_owned(),
            };
            if let Some(tag) = compat_tag {
                out.push_str(&format!(" ({tag})"));
            }
            return Some(out);
        }

        // 7. Unknown PG-protocol derivative: keep concise first clause of banner.
        let head = b
            .split(" on ")
            .next()
            .unwrap_or(b)
            .split(", compiled")
            .next()
            .unwrap_or(b)
            .trim();
        if !head.is_empty() {
            let mut out: String = head.chars().take(96).collect();
            if let Some(tag) = compat_tag {
                out.push_str(&format!(" ({tag})"));
            }
            return Some(out);
        }
    }

    param.map(|v| {
        let mut out = format!("PostgreSQL {v}");
        if let Some(tag) = compat_tag {
            out.push_str(&format!(" ({tag})"));
        }
        out
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PgToken {
    Word(String),
    Sep,
}

/// Checks whether a valid PostgreSQL dollar-quote delimiter starts at `s.as_bytes()[i]` (`b'$'`).
/// Per PostgreSQL's lexer (`scan.l`):
/// - Must NOT immediately follow an identifier / digit character (`[A-Za-z0-9_$]` or non-ASCII).
/// - Tag must be empty (`$$`) or start with `[A-Za-z_]` followed by `[A-Za-z0-9_]*` and a closing `$`.
fn match_dollar_quote_tag(s: &str, i: usize) -> Option<&str> {
    let b = s.as_bytes();
    if i >= b.len() || b[i] != b'$' {
        return None;
    }
    if i > 0 {
        let prev = b[i - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'$' || prev >= 0x80 {
            return None;
        }
    }
    let next = i + 1;
    if next >= b.len() {
        return None;
    }
    if b[next] == b'$' {
        return Some(&s[i..=next]);
    }
    if !(b[next].is_ascii_alphabetic() || b[next] == b'_') {
        return None;
    }
    let mut j = next + 1;
    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
        j += 1;
    }
    if j < b.len() && b[j] == b'$' {
        Some(&s[i..=j])
    } else {
        None
    }
}

pub(crate) fn scan_pg_tokens(sql: &str) -> (Vec<PgToken>, bool) {
    let s = sql.strip_prefix('\u{FEFF}').unwrap_or(sql);
    let (b, len) = (s.as_bytes(), s.len());
    let (mut i, mut tokens, mut saw_semi, mut multi) = (0, Vec::new(), false, false);
    while i < len {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'-' && i + 1 < len && b[i + 1] == b'-' {
            while i < len && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && i + 1 < len && b[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if b[i] == b'/' && i + 1 < len && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && i + 1 < len && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if (c == b'e' || c == b'E') && i + 1 < len && b[i + 1] == b'\'' {
            if saw_semi {
                multi = true;
            }
            tokens.push(PgToken::Sep);
            i += 2;
            while i < len {
                if b[i] == b'\\' && i + 1 < len {
                    i += 2;
                } else if b[i] == b'\'' {
                    if i + 1 < len && b[i + 1] == b'\'' {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if matches!(c, b'\'' | b'"') {
            if saw_semi {
                multi = true;
            }
            tokens.push(PgToken::Sep);
            i += 1;
            while i < len {
                if b[i] == c {
                    if i + 1 < len && b[i + 1] == c {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == b'$' {
            if saw_semi {
                multi = true;
            }
            tokens.push(PgToken::Sep);
            if let Some(tag) = match_dollar_quote_tag(s, i) {
                let body_start = i + tag.len();
                i = s[body_start..]
                    .find(tag)
                    .map_or(len, |rel| body_start + rel + tag.len());
            } else {
                i += 1;
            }
        } else if c == b';' {
            saw_semi = true;
            i += 1;
        } else if c.is_ascii_alphabetic() || c == b'_' {
            if saw_semi {
                multi = true;
            }
            let start = i;
            i += 1;
            while i < len && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            tokens.push(PgToken::Word(s[start..i].to_ascii_uppercase()));
        } else {
            if saw_semi {
                multi = true;
            }
            tokens.push(PgToken::Sep);
            i += 1;
        }
    }
    (tokens, multi)
}

/// Returns `true` when SQL contains only whitespace, comments, BOM, or stray semicolons.
pub fn is_empty_sql(sql: &str) -> bool {
    scan_pg_tokens(sql).0.is_empty()
}

fn is_word(tok: &PgToken, expected: &str) -> bool {
    matches!(tok, PgToken::Word(w) if w == expected)
}

fn has_mod_keyword(tokens: &[PgToken]) -> bool {
    tokens.iter().any(|t| {
        matches!(
            t,
            PgToken::Word(w) if matches!(
                w.as_str(),
                "INSERT"
                    | "UPDATE"
                    | "DELETE"
                    | "MERGE"
                    | "CREATE"
                    | "ALTER"
                    | "DROP"
                    | "TRUNCATE"
                    | "GRANT"
                    | "REVOKE"
                    | "CALL"
                    | "COPY"
                    | "DO"
                    | "LOCK"
                    | "SET"
                    | "VACUUM"
                    | "INTO"
            )
        )
    })
}

/// Detects PostgreSQL row-level locking clauses (`FOR UPDATE`, `FOR SHARE`,
/// `FOR KEY SHARE`, `FOR NO KEY UPDATE`) while respecting non-word separators.
fn has_locking_clause(tokens: &[PgToken]) -> bool {
    for i in 0..tokens.len() {
        if !is_word(&tokens[i], "FOR") {
            continue;
        }
        let rest = &tokens[i + 1..];
        if rest.first().is_some_and(|t| is_word(t, "UPDATE") || is_word(t, "SHARE")) {
            return true;
        }
        if rest.len() >= 2 && is_word(&rest[0], "KEY") && is_word(&rest[1], "SHARE") {
            return true;
        }
        if rest.len() >= 3
            && is_word(&rest[0], "NO")
            && is_word(&rest[1], "KEY")
            && is_word(&rest[2], "UPDATE")
        {
            return true;
        }
    }
    false
}

pub fn is_read_sql(sql: &str) -> bool {
    let (tokens, multi) = scan_pg_tokens(sql);
    if multi || tokens.is_empty() {
        return false;
    }
    let PgToken::Word(first) = &tokens[0] else {
        return false;
    };
    let tail = &tokens[1..];
    match first.as_str() {
        "SHOW" | "VALUES" => true,
        "TABLE" => !has_mod_keyword(tail) && !has_locking_clause(tail),
        "SELECT" => !tail.iter().any(|t| is_word(t, "INTO")) && !has_locking_clause(tail),
        "WITH" => !has_mod_keyword(tail) && !has_locking_clause(tail),
        "EXPLAIN" => {
            !tail.iter().any(|t| is_word(t, "ANALYZE") || is_word(t, "ANALYSE"))
                && !has_mod_keyword(tail)
        }
        _ => false,
    }
}

/// Returns `true` for single DML/query statements that support PostgreSQL's extended query
/// protocol (`query_typed_raw`) to preserve exact column type OIDs and stream rows lazily.
pub(crate) fn uses_extended_query(sql: &str) -> bool {
    let (tokens, multi) = scan_pg_tokens(sql);
    if multi {
        return false;
    }
    matches!(
        tokens.first(),
        Some(PgToken::Word(w)) if matches!(
            w.as_str(),
            "SELECT" | "WITH" | "VALUES" | "TABLE" | "INSERT" | "UPDATE" | "DELETE" | "MERGE"
        )
    )
}

fn is_tx_mode_word(w: &str) -> bool {
    matches!(
        w,
        "ISOLATION"
            | "LEVEL"
            | "SERIALIZABLE"
            | "REPEATABLE"
            | "READ"
            | "COMMITTED"
            | "UNCOMMITTED"
            | "WRITE"
            | "ONLY"
            | "NOT"
            | "DEFERRABLE"
    )
}

/// Recognizes single-statement PostgreSQL transaction control commands:
/// - `"begin"`: `BEGIN ...`, `START TRANSACTION ...`
/// - `"commit"`: `COMMIT [WORK|TRANSACTION] [AND NO CHAIN]`, `END [WORK|TRANSACTION] [AND NO CHAIN]`
/// - `"commit_chain"`: `COMMIT [WORK|TRANSACTION] AND CHAIN`, `END [WORK|TRANSACTION] AND CHAIN`
/// - `"rollback"`: `ROLLBACK [WORK|TRANSACTION] [AND NO CHAIN]`, `ABORT [WORK|TRANSACTION] [AND NO CHAIN]`
/// - `"rollback_chain"`: `ROLLBACK [WORK|TRANSACTION] AND CHAIN`, `ABORT [WORK|TRANSACTION] AND CHAIN`
pub fn transaction_control(sql: &str) -> Option<&'static str> {
    let (tokens, multi) = scan_pg_tokens(sql);
    if multi || tokens.is_empty() {
        return None;
    }
    if !matches!(tokens[0], PgToken::Word(_)) {
        return None;
    }
    let has_sep = tokens.iter().any(|t| matches!(t, PgToken::Sep));
    let words: Vec<&str> = tokens
        .iter()
        .filter_map(|t| match t {
            PgToken::Word(w) => Some(w.as_str()),
            PgToken::Sep => None,
        })
        .collect();

    match words.as_slice() {
        ["BEGIN"] => Some("begin"),
        ["BEGIN", rest @ ..] => {
            let modes = match rest.first().copied() {
                Some("WORK" | "TRANSACTION") => &rest[1..],
                _ => rest,
            };
            if modes.iter().all(|w| is_tx_mode_word(w)) {
                Some("begin")
            } else {
                None
            }
        }
        ["START", "TRANSACTION", rest @ ..] => {
            if rest.iter().all(|w| is_tx_mode_word(w)) {
                Some("begin")
            } else {
                None
            }
        }
        [w, rest @ ..] if !has_sep && matches!(*w, "COMMIT" | "END" | "ROLLBACK" | "ABORT") => {
            let tail = match rest.first().copied() {
                Some("WORK" | "TRANSACTION") => &rest[1..],
                _ => rest,
            };
            let is_commit = matches!(*w, "COMMIT" | "END");
            match tail {
                [] | ["AND", "NO", "CHAIN"] => {
                    Some(if is_commit { "commit" } else { "rollback" })
                }
                ["AND", "CHAIN"] => {
                    Some(if is_commit { "commit_chain" } else { "rollback_chain" })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn strip_check_condition(def: &str) -> String {
    let trimmed = def.trim();
    let body = if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("CHECK") {
        let rest = &trimmed[5..];
        if rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '(') {
            rest.trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let b = body.as_bytes();
    if b.len() >= 2 && b[0] == b'(' && b[b.len() - 1] == b')' {
        let mut depth = 0i32;
        let mut i = 0usize;
        let mut wraps_entire = true;
        while i < b.len() {
            let c = b[i];
            if (c == b'e' || c == b'E') && i + 1 < b.len() && b[i + 1] == b'\'' {
                i += 2;
                while i < b.len() {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 2;
                    } else if b[i] == b'\'' {
                        if i + 1 < b.len() && b[i + 1] == b'\'' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            if matches!(c, b'\'' | b'"') {
                i += 1;
                while i < b.len() {
                    if b[i] == c {
                        if i + 1 < b.len() && b[i + 1] == c {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            if c == b'$'
                && let Some(tag) = match_dollar_quote_tag(body, i)
            {
                let start = i + tag.len();
                i = body[start..]
                    .find(tag)
                    .map_or(b.len(), |rel| start + rel + tag.len());
                continue;
            }
            if c == b'(' {
                depth += 1;
            } else if c == b')' {
                depth -= 1;
                if depth == 0 && i + 1 < b.len() {
                    wraps_entire = false;
                    break;
                }
                if depth < 0 {
                    wraps_entire = false;
                    break;
                }
            }
            i += 1;
        }
        if wraps_entire && depth == 0 {
            return body[1..body.len() - 1].to_owned();
        }
    }
    body.to_owned()
}

pub fn decode_pg_trigger_type(tgtype: i16) -> (String, String) {
    let timing = if (tgtype & 64) != 0 {
        "INSTEAD OF"
    } else if (tgtype & 2) != 0 {
        "BEFORE"
    } else {
        "AFTER"
    }
    .into();
    let event = [(4, "INSERT"), (16, "UPDATE"), (8, "DELETE"), (32, "TRUNCATE")]
        .into_iter()
        .filter(|(bit, _)| (tgtype & bit) != 0)
        .map(|(_, n)| n)
        .collect::<Vec<_>>()
        .join(" OR ");
    (timing, event)
}

pub fn parse_pg_index_col(def: &str) -> IndexColumn {
    let mut s = def.trim();
    for suffix in [" NULLS FIRST", " NULLS LAST"] {
        if s.to_ascii_uppercase().ends_with(suffix) {
            s = s[..s.len() - suffix.len()].trim_end();
            break;
        }
    }
    let upper = s.to_ascii_uppercase();
    let descending = upper.ends_with(" DESC");
    if descending {
        s = s[..s.len() - 5].trim_end();
    } else if upper.ends_with(" ASC") {
        s = s[..s.len() - 4].trim_end();
    }
    let (name, expression) = if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        (s[1..s.len() - 1].replace("\"\"", "\""), false)
    } else {
        (s.to_owned(), s.contains('(') || s.contains(' '))
    };
    IndexColumn { name, descending, expression }
}

/// Formats `ColumnInfo.default_value` for table structure display, handling PG identity and
/// generated columns cleanly.
pub fn format_pg_column_default(
    identity: &str,
    generated: &str,
    expr: Option<&str>,
) -> Option<String> {
    if generated == "s" {
        return expr.map(|e| format!("GENERATED ALWAYS AS ({e}) STORED"));
    }
    match identity {
        "a" => Some("GENERATED ALWAYS AS IDENTITY".into()),
        "d" => Some("GENERATED BY DEFAULT AS IDENTITY".into()),
        _ => expr.map(str::to_owned),
    }
}

/// Formats a column definition line for `CREATE TABLE` DDL export.
pub fn format_pg_column_ddl(
    name: &str,
    data_type: &str,
    nullable: bool,
    identity: &str,
    generated: &str,
    expr: Option<&str>,
) -> String {
    let mut line = format!("  {} {data_type}", quote_ident(name));
    if generated == "s" {
        if let Some(e) = expr {
            line.push_str(&format!(" GENERATED ALWAYS AS ({e}) STORED"));
        }
    } else if identity == "a" {
        line.push_str(" GENERATED ALWAYS AS IDENTITY");
    } else if identity == "d" {
        line.push_str(" GENERATED BY DEFAULT AS IDENTITY");
    } else if let Some(d) = expr {
        line.push_str(&format!(" DEFAULT {d}"));
    }
    if !nullable {
        line.push_str(" NOT NULL");
    }
    line
}

/// Formats a PostgreSQL `CREATE SEQUENCE` statement from `pg_sequences` catalog fields.
#[allow(clippy::too_many_arguments)]
pub fn format_pg_sequence_ddl(
    qname: &str,
    data_type: Option<&str>,
    start: i64,
    min: i64,
    max: i64,
    increment: i64,
    cycle: bool,
    cache: i64,
) -> String {
    let mut lines = vec![format!("CREATE SEQUENCE {qname}")];
    if let Some(dt) = data_type.map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!("  AS {dt}"));
    }
    lines.push(format!("  START WITH {start}"));
    lines.push(format!("  INCREMENT BY {increment}"));
    lines.push(format!("  MINVALUE {min}"));
    lines.push(format!("  MAXVALUE {max}"));
    lines.push(format!("  CACHE {cache}"));
    lines.push(if cycle { "  CYCLE;".into() } else { "  NO CYCLE;".into() });
    lines.join("\n")
}

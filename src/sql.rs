//! PostgreSQL SQL lexical classification, identifier quoting, and DDL formatting helpers.

use docklet_driver_api::IndexColumn;

pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub(crate) fn strip_terminator(sql: &str) -> &str {
    sql.strip_prefix('\u{FEFF}').unwrap_or(sql).trim().trim_end_matches(';').trim()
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

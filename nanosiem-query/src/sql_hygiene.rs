// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared SQL-literal hygiene helpers (NAN-1616).
//!
//! Consolidates the escaping/formatting logic that was previously copy-pasted
//! across the query SQL generator, search service, prevalence, lookup, and
//! field-stats paths. Centralising it keeps the ClickHouse string-literal
//! escaping rules in one auditable place — these functions are
//! security-relevant (SQL-injection surface), so divergent copies are a
//! liability.
//!
//! The single string-literal escaper is [`escape_sql_string`]: it escapes
//! backslashes *and* doubles single quotes. Backslash is itself an escape
//! character inside a ClickHouse string literal, so any value embedded in a
//! `'…'` literal MUST have its backslashes escaped — otherwise a value such as
//! a Windows path (`C:\Users`) or a `\'` sequence corrupts/breaks the literal
//! (a correctness bug and an injection-adjacent surface).
//!
//! NAN-1620 removed the historical quote-only escaper (`escape_sql_quotes`):
//! there is no legitimate reason to skip backslash escaping for a value going
//! into a CH string literal. Every former caller (prevalence hashes/IPs/domains,
//! search free-text, query ids, field-stats table names) now routes through
//! [`escape_sql_string`]. For constrained tokens (hashes, IPs) a backslash can
//! never legitimately appear, so escaping it is a harmless no-op; for free-text
//! search values it is the actual fix.
//!
//! LIKE/ILIKE *pattern* escaping (the `%`/`_` wildcard semantics) is a
//! separate concern handled by [`escape_like_pattern`] and is unchanged.
//!
//! # Identifiers are not values (NAN-1992 / NAN-2158)
//!
//! Everything above is about VALUES — text that lands inside a `'…'` literal.
//! A column or table NAME lands *outside* any literal, so value escaping does
//! nothing for it: `escape_sql_string("source_type) = 'audit' --")` is a no-op,
//! and the result still closes the surrounding expression and comments out
//! whatever follows — including a security predicate appended to the same line.
//! This module offered only value escaping, which is exactly why the identifier
//! class kept recurring. Use [`is_safe_sql_identifier`] to reject, or
//! [`quote_identifier`] to quote, ANY identifier that is not a compile-time
//! constant. [`alias_expr`], [`qualified_column`] and [`string_literal`] build
//! the common fragments from those primitives. [`escape_sql_identifier`]
//! (backtick form) remains for callers that already emit backticks.

use std::collections::HashMap;

use chrono::{DateTime, Utc};

/// Escape a string for a ClickHouse string literal: backslashes first, then
/// single quotes (`\` → `\\`, then `'` → `''`).
///
/// The backslash pass MUST run before the quote pass, otherwise `\'` would
/// become `''''` instead of `\\''`.
pub fn escape_sql_string(s: impl AsRef<str>) -> String {
    s.as_ref().replace('\\', "\\\\").replace('\'', "''")
}

/// Maximum length accepted for a SQL identifier by [`is_safe_sql_identifier`].
///
/// ClickHouse itself is far more permissive; this is a sanity bound so a
/// pathological stored value cannot balloon generated SQL.
const MAX_IDENTIFIER_LEN: usize = 128;

/// Is `s` usable as a BARE (unquoted) ClickHouse column/table identifier in
/// generated SQL? (NAN-1992 / NAN-2158)
///
/// Deliberately strict: ASCII alphanumerics, `_`, and the `.` that OCSF nested
/// columns need (`metadata.product.name`). No quotes, no backticks, no
/// parentheses, no whitespace, no `-`, and therefore no `--`/`/*` comment
/// introducer — so an interpolated value can neither terminate the surrounding
/// expression nor comment out what follows it.
///
/// This is an ALLOWLIST, not an escaper: prefer rejecting a bad identifier at
/// the write boundary and again at the sink. [`escape_sql_identifier`] exists
/// for the cases where a legitimately exotic name must be preserved.
///
/// Callers must apply this to anything that is not a compile-time constant —
/// including values read back out of PostgreSQL, which are attacker-influenced
/// whenever a user can write the row (the NAN-2158 second-order case).
pub fn is_safe_sql_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_IDENTIFIER_LEN
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// Quote `s` as a ClickHouse identifier, escaping the quoting character.
///
/// ClickHouse quotes identifiers with backticks; a literal backtick inside is
/// escaped with a backslash, and a literal backslash is doubled. Backslash is
/// processed FIRST for the same reason as [`escape_sql_string`] — otherwise an
/// escaped backtick would be re-escaped into a broken sequence.
///
/// Prefer [`is_safe_sql_identifier`] + a bare identifier where the surrounding
/// SQL already expects one. Reach for this only where an identifier must be
/// preserved verbatim, and note that backtick-quoting CHANGES SEMANTICS for
/// dotted names: bare `a.b.c` is a compound/nested reference, whereas
/// `` `a.b.c` `` is a single column literally named `a.b.c`. Those are different
/// columns in ClickHouse, so do not swap one form for the other in existing SQL
/// without checking which the schema actually has.
pub fn escape_sql_identifier(s: impl AsRef<str>) -> String {
    format!(
        "`{}`",
        s.as_ref().replace('\\', "\\\\").replace('`', "\\`")
    )
}

// ---------------------------------------------------------------------------
// Identifier quoting and SQL-fragment builders (security review 2026-11-08)
//
// These are THE helpers for putting user- or database-derived text into
// generated ClickHouse SQL. Every name goes through `quote_identifier`, every
// value through `string_literal` / `escape_sql_string`. Never build an alias,
// a column reference or a DDL object name with a bare `format!("{}", name)`;
// the `sql_interpolation_lint` test rejects the common shapes of that.
// ---------------------------------------------------------------------------

/// Quote a ClickHouse identifier (column, alias, table) for generated SQL.
///
/// - A plain bareword (`^[A-Za-z_][A-Za-z0-9_]*$`) that is not a reserved word
///   is returned unchanged. This keeps the generated SQL byte-identical for the
///   overwhelming majority of names.
/// - Everything else (reserved words, dotted, spaced, or anything containing
///   a comma, parenthesis, quote, backslash or comment introducer) is wrapped in
///   double quotes. Backslashes are doubled FIRST, then `"` is doubled.
///   ClickHouse honours C-style backslash escapes inside `"…"` identifiers
///   (`"a\", 2 AS b"` parses as one identifier), so quote-doubling alone is
///   not enough.
///
/// The result always occupies exactly one identifier token, whatever the input.
///
/// Dotted names: `quote_identifier("a.b")` yields `"a.b"`, a single column
/// literally named `a.b`. That is NOT the same as the bare compound reference
/// `a.b` (an OCSF nested column or a `table.column` qualifier). Use
/// [`qualified_column`] when the dots are structural.
pub fn quote_identifier(name: &str) -> String {
    if is_bareword_identifier(name) && !is_reserved_identifier(name) {
        name.to_string()
    } else {
        quote_identifier_always(name)
    }
}

/// Always double-quote `name` (backslash then quote escaped), even when it is a
/// bareword. Use this only where existing SQL already quotes every name, so the
/// output shape is preserved. Otherwise prefer [`quote_identifier`].
pub fn quote_identifier_always(name: &str) -> String {
    format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\"\""))
}

/// True when `name` is a plain SQL bareword: a leading ASCII letter or
/// underscore followed only by ASCII letters, digits or underscores. Such a name
/// needs no quoting and cannot carry a SQL breakout.
pub fn is_bareword_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// True for the ClickHouse keywords that must be quoted even though they are
/// barewords (case-insensitive). [`quote_identifier`] quotes them; the column
/// they name is unchanged (`AS "user"` and `AS user` both name `user`).
pub fn is_reserved_identifier(word: &str) -> bool {
    matches!(
        word.to_uppercase().as_str(),
        "USER"
            | "ORDER"
            | "GROUP"
            | "SELECT"
            | "FROM"
            | "WHERE"
            | "AND"
            | "OR"
            | "NOT"
            | "NULL"
            | "TRUE"
            | "FALSE"
            | "AS"
            | "BY"
            | "ASC"
            | "DESC"
            | "LIMIT"
            | "OFFSET"
            | "DATABASE"
            | "TABLE"
            | "INDEX"
            | "KEY"
            | "PRIMARY"
            | "ENGINE"
            | "PARTITION"
    )
}

/// Render `<expr> AS <alias>` with the alias quoted by [`quote_identifier`].
///
/// `expr` must already be valid SQL produced by the generator; only `alias`
/// is treated as untrusted.
pub fn alias_expr(expr: &str, alias: &str) -> String {
    format!("{expr} AS {}", quote_identifier(alias))
}

/// Render a column reference qualified by a table/CTE alias: `<qualifier>.<name>`.
///
/// - A name that passes [`is_safe_sql_identifier`] (ASCII alphanumerics, `_`
///   and structural `.` for OCSF nested columns) is emitted bare, exactly as
///   before: `l.src_ip`, `l.src_endpoint.ip`.
/// - Anything else is quoted with [`quote_identifier`]: `l."p95 latency"`.
///   Such names (quoted eval/rename aliases) used to produce broken or
///   injectable SQL; now they reference the quoted column.
///
/// `qualifier` must be a compile-time constant (for example `"l"`).
pub fn qualified_column(qualifier: &str, name: &str) -> String {
    format!("{qualifier}.{}", column_reference(name))
}

/// Render an unqualified column reference.
///
/// Same rule as [`qualified_column`]: a name that passes
/// [`is_safe_sql_identifier`] (including structural dots) is emitted bare,
/// exactly as before; anything else is quoted with [`quote_identifier`].
/// Use this where existing SQL emits a field name bare and OCSF dotted names
/// must keep working.
pub fn column_reference(name: &str) -> String {
    if is_safe_sql_identifier(name) {
        name.to_string()
    } else {
        quote_identifier(name)
    }
}

/// Render `s` as a complete single-quoted ClickHouse string literal, escaped
/// with [`escape_sql_string`].
pub fn string_literal(s: &str) -> String {
    format!("'{}'", escape_sql_string(s))
}

/// Escape a raw string for use in a ClickHouse `LIKE`/`ILIKE` pattern.
///
/// Escapes the LIKE wildcards (`%` and `_`) and backslashes, then doubles
/// single quotes for the surrounding string literal. Takes a RAW (un-escaped)
/// string. (The query SQL generator has a separate second-layer LIKE escaper
/// in `clickhouse_sql_gen::helpers` that operates on already-SQL-escaped input
/// — they are intentionally different and not merged; see NAN-1157.)
#[doc(hidden)]
pub fn escape_like_pattern(s: impl AsRef<str>) -> String {
    s.as_ref()
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
        .replace('\'', "''")
}

/// Format a UTC instant as a ClickHouse `timestamp BETWEEN`/comparison bound
/// with microsecond precision (`%Y-%m-%d %H:%M:%S%.6f`).
#[doc(hidden)]
pub fn format_ch_bound_micros(dt: &DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d %H:%M:%S%.6f").to_string()
}

/// NAN-4280: the event-time bound of a search window, half-open
/// `[start, end)`: `column >= 'start' AND column < 'end'`.
///
/// The inclusive `BETWEEN` it replaces counted an event exactly on a shared
/// boundary in BOTH adjacent windows (consecutive scheduled-detection windows,
/// a histogram next to its search, saved-search slices). One plain
/// conjunction inside the single WHERE keeps partition, min-max and
/// move-to-PREWHERE pruning exactly as before.
#[doc(hidden)]
pub fn half_open_time_bound(column: &str, start_literal: &str, end_literal: &str) -> String {
    format!("{column} >= '{start_literal}' AND {column} < '{end_literal}'")
}

/// Format a UTC instant as a ClickHouse bound with second precision
/// (`%Y-%m-%d %H:%M:%S`).
#[doc(hidden)]
pub fn format_ch_bound(dt: &DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Expand Grafana-style time macros in a raw SQL panel query against a dashboard
/// window (DSH60 / NAN-1719). This is the safe, opt-in alternative to rewriting
/// arbitrary user SQL: the author places a macro where a predicate/literal
/// belongs, so it works in any clause (WHERE/HAVING/JOIN) and with aggregate or
/// projection panels alike — unlike wrapping the query in an outer
/// `WHERE timestamp …`, which breaks the moment the inner SELECT projects no
/// `timestamp` column.
///
/// Recognised macros (case-sensitive, `$__` prefix per Grafana convention):
/// - `$__timeFilter(col)` → `(col BETWEEN '<start>' AND '<end>')`
/// - `$__timeFilter`      → `(timestamp BETWEEN '<start>' AND '<end>')` (bare form
///   defaults to the canonical `timestamp` column)
/// - `$__timeFrom`        → `'<start>'`
/// - `$__timeTo`          → `'<end>'`
///
/// Substitution is QUOTE-AWARE: a macro inside a `'…'`, `"…"`, or `` `…` `` literal
/// is left untouched, so a query that legitimately searches for the literal text
/// `$__timeFrom` is never corrupted. SQL containing none of these tokens is
/// returned byte-for-byte unchanged. An unrecognised `$__time…` sequence is left
/// as-is (it is invalid SQL and fails loudly rather than silently mis-filtering).
///
/// The injected timestamp literals come from the dashboard window, never from
/// user input, so there is no injection surface here.
pub fn expand_sql_time_macros(sql: &str, start: &DateTime<Utc>, end: &DateTime<Utc>) -> String {
    let start_lit = format_ch_bound_micros(start);
    let end_lit = format_ch_bound_micros(end);
    expand_sql_time_macros_with_bounds(sql, &start_lit, &end_lit)
}

/// Expand Grafana-style time macros (`$__timeFilter`, `$__timeFrom`, `$__timeTo`)
/// using canonical RFC3339 millisecond UTC bounds (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
///
/// Required for `nano/spool` DuckDB views (`ocsf_events`), where `timestamp` is
/// stored as an RFC3339 millisecond `VARCHAR` string (with `'T'` and `'Z'`).
/// Space-separated ClickHouse literals (`'YYYY-MM-DD HH:MM:SS.ffffff'`) fail
/// lexicographical `BETWEEN` comparisons on same-day windows because `'T' > ' '`.
pub fn expand_sql_time_macros_rfc3339(
    sql: &str,
    start: &DateTime<Utc>,
    end: &DateTime<Utc>,
) -> String {
    let start_lit = start.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let end_lit = end.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    expand_sql_time_macros_with_bounds(sql, &start_lit, &end_lit)
}

fn expand_sql_time_macros_with_bounds(sql: &str, start_lit: &str, end_lit: &str) -> String {
    // Fast path: no macro token present -> return the input unchanged.
    if !sql.contains("$__time") {
        return sql.to_string();
    }

    let mut out = String::with_capacity(sql.len() + 64);
    let mut chars = sql.char_indices().peekable();
    let mut quote: Option<char> = None;
    let closing = if sql.contains("$__timeFilter(") {
        matching_parens(sql)
    } else {
        HashMap::new()
    };

    while let Some((i, c)) = chars.next() {
        // Inside a string / quoted-identifier literal: copy verbatim, never
        // substitute, and track the closing delimiter (handling `\x` backslash
        // escapes and doubled-quote `''`/`""` escapes).
        if let Some(q) = quote {
            out.push(c);
            if c == '\\' {
                if let Some((_, n)) = chars.next() {
                    out.push(n);
                }
            } else if c == q {
                if chars.peek().map(|&(_, n)| n) == Some(q) {
                    let (_, n) = chars.next().unwrap();
                    out.push(n);
                } else {
                    quote = None;
                }
            }
            continue;
        }

        if c == '\'' || c == '"' || c == '`' {
            quote = Some(c);
            out.push(c);
            continue;
        }

        if c == '$' {
            if let Some((consumed, replacement)) = match_time_macro(sql, i, &closing, start_lit, end_lit)
            {
                out.push_str(&replacement);
                let target = i + consumed;
                while let Some(&(j, _)) = chars.peek() {
                    if j < target {
                        chars.next();
                    } else {
                        break;
                    }
                }
                continue;
            }
        }

        out.push(c);
    }
    out
}

/// The byte offset of the `)` closing each `(` outside string and
/// quoted-identifier literals. Read in one pass: scanning ahead from every
/// macro made a run of unclosed `$__timeFilter(` quadratic (NAN-6307).
fn matching_parens(sql: &str) -> HashMap<usize, usize> {
    let mut closing = HashMap::new();
    let mut open = Vec::new();
    let mut quote: Option<char> = None;
    let mut chars = sql.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' {
                chars.next();
            } else if c == q {
                if chars.peek().map(|&(_, n)| n) == Some(q) {
                    chars.next();
                } else {
                    quote = None;
                }
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            '(' => open.push(i),
            ')' => {
                if let Some(start) = open.pop() {
                    closing.insert(start, i);
                }
            }
            _ => {}
        }
    }
    closing
}

/// Match a single `$__time*` macro at byte `at` of `sql` (a `$`). `closing` is
/// [`matching_parens`] of `sql`. Returns `(bytes_consumed, replacement)`, or
/// `None` when it is not a recognised macro.
fn match_time_macro(
    sql: &str,
    at: usize,
    closing: &HashMap<usize, usize>,
    start_lit: &str,
    end_lit: &str,
) -> Option<(usize, String)> {
    let rest = &sql[at..];
    const FILTER: &str = "$__timeFilter";
    const FROM: &str = "$__timeFrom";
    const TO: &str = "$__timeTo";

    if let Some(after) = rest.strip_prefix(FILTER) {
        if let Some(arg) = after.strip_prefix('(') {
            // The matching paren, so a function-call column arg (e.g.
            // `toDateTime(ts)`) is captured whole and a paren inside a quoted
            // literal in the arg (`JSONExtractString(ext, 'a)b')`) is not
            // taken for the macro's own.
            let open = at + FILTER.len();
            let close = closing.get(&open)? - (open + 1);
            let col = arg[..close].trim();
            let col = if col.is_empty() { "timestamp" } else { col };
            // consumed = "$__timeFilter" + "(" + arg + ")"
            let consumed = FILTER.len() + 1 + close + 1;
            return Some((
                consumed,
                format!("({} BETWEEN '{}' AND '{}')", col, start_lit, end_lit),
            ));
        }
        if !starts_with_ident_char(after) {
            return Some((
                FILTER.len(),
                format!("(timestamp BETWEEN '{}' AND '{}')", start_lit, end_lit),
            ));
        }
        return None;
    }

    if let Some(after) = rest.strip_prefix(FROM) {
        if !starts_with_ident_char(after) {
            return Some((FROM.len(), format!("'{}'", start_lit)));
        }
        return None;
    }

    if let Some(after) = rest.strip_prefix(TO) {
        if !starts_with_ident_char(after) {
            return Some((TO.len(), format!("'{}'", end_lit)));
        }
        return None;
    }

    None
}

/// True when the next char would extend an identifier, so a longer token like
/// `$__timeFromX` is NOT treated as the `$__timeFrom` macro.
fn starts_with_ident_char(s: &str) -> bool {
    s.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Rewrite legacy ClickHouse log table references (`logs`, `ocsf_logs`,
/// `logs_distributed`, `ocsf_logs_distributed`, optionally qualified with
/// `nanosiem.` or `default.`) to the canonical `nano/spool` DuckDB view
/// `ocsf_events` in `FROM` / `JOIN` positions.
///
/// Quote-, comment-, function-, and CTE-aware:
/// - Never rewrites inside `'...'`, `"..."` string literals, `--` line comments,
///   or `/* ... */` block comments.
/// - Never rewrites `FROM` inside `EXTRACT(... FROM ...)`, `SUBSTRING(... FROM ...)`,
///   or `TRIM(... FROM ...)`.
/// - Never rewrites table functions (`logs(...)`) or CTE names declared in a
///   leading `WITH` clause (`WITH logs AS (...) SELECT * FROM logs`).
/// - Leaves every other table/schema reference untouched so downstream allowlist
///   validation (`validate_agentlane_sql`) still rejects unknown or forbidden tables.
pub fn rewrite_legacy_ocsf_table_refs(sql: &str) -> String {
    #[derive(Debug, Clone)]
    enum Tok {
        Word {
            start: usize,
            end: usize,
            text: String,
        },
        QuotedIdent {
            start: usize,
            end: usize,
            text: String,
        },
        Dot,
        LParen,
        RParen,
        Comma,
        Other,
    }

    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens: Vec<Tok> = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment `-- ...`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        // Single-quoted string literal
        if b == b'\'' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            tokens.push(Tok::Other);
            continue;
        }
        // Double-quoted or backtick-quoted identifier
        if b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            let mut inner = String::new();
            while i < len {
                if bytes[i] == b'\\' && quote == b'`' && i + 1 < len {
                    inner.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == quote {
                    if i + 1 < len && bytes[i + 1] == quote {
                        inner.push(quote as char);
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    inner.push(bytes[i] as char);
                    i += 1;
                }
            }
            tokens.push(Tok::QuotedIdent {
                start,
                end: i,
                text: inner,
            });
            continue;
        }
        if b == b'(' {
            tokens.push(Tok::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            tokens.push(Tok::RParen);
            i += 1;
            continue;
        }
        if b == b',' {
            tokens.push(Tok::Comma);
            i += 1;
            continue;
        }
        if b == b'.' {
            tokens.push(Tok::Dot);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Tok::Word {
                start,
                end: i,
                text: sql[start..i].to_string(),
            });
            continue;
        }
        tokens.push(Tok::Other);
        i += 1;
    }

    // Collect CTE names declared in a leading `WITH [RECURSIVE] cte AS (...)`
    let mut cte_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if matches!(tokens.first(), Some(Tok::Word { text, .. }) if text.eq_ignore_ascii_case("WITH"))
    {
        let mut idx = 1usize;
        if matches!(tokens.get(idx), Some(Tok::Word { text, .. }) if text.eq_ignore_ascii_case("RECURSIVE"))
        {
            idx += 1;
        }
        while idx < tokens.len() {
            let name = match tokens.get(idx) {
                Some(Tok::Word { text, .. }) | Some(Tok::QuotedIdent { text, .. }) => {
                    text.to_ascii_lowercase()
                }
                _ => break,
            };
            idx += 1;
            if matches!(tokens.get(idx), Some(Tok::LParen)) {
                let mut d = 0usize;
                while idx < tokens.len() {
                    match tokens[idx] {
                        Tok::LParen => d += 1,
                        Tok::RParen => {
                            d = d.saturating_sub(1);
                            if d == 0 {
                                idx += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    idx += 1;
                }
            }
            if !matches!(tokens.get(idx), Some(Tok::Word { text, .. }) if text.eq_ignore_ascii_case("AS"))
            {
                break;
            }
            idx += 1;
            if matches!(tokens.get(idx), Some(Tok::Word { text, .. }) if text.eq_ignore_ascii_case("NOT"))
            {
                idx += 1;
            }
            if matches!(tokens.get(idx), Some(Tok::Word { text, .. }) if text.eq_ignore_ascii_case("MATERIALIZED"))
            {
                idx += 1;
            }
            if !matches!(tokens.get(idx), Some(Tok::LParen)) {
                break;
            }
            cte_names.insert(name);
            let mut d = 0usize;
            while idx < tokens.len() {
                match tokens[idx] {
                    Tok::LParen => d += 1,
                    Tok::RParen => {
                        d = d.saturating_sub(1);
                        if d == 0 {
                            idx += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                idx += 1;
            }
            if matches!(tokens.get(idx), Some(Tok::Comma)) {
                idx += 1;
                continue;
            }
            break;
        }
    }

    fn is_legacy_table_name(lower: &str) -> bool {
        matches!(
            lower,
            "logs" | "ocsf_logs" | "logs_distributed" | "ocsf_logs_distributed"
        )
    }

    fn is_legacy_schema_name(lower: &str) -> bool {
        matches!(lower, "nanosiem" | "default")
    }

    fn is_from_terminator(upper: &str) -> bool {
        matches!(
            upper,
            "WHERE"
                | "GROUP"
                | "HAVING"
                | "ORDER"
                | "LIMIT"
                | "OFFSET"
                | "UNION"
                | "INTERSECT"
                | "EXCEPT"
                | "WINDOW"
                | "QUALIFY"
                | "FETCH"
                | "FOR"
        )
    }

    let mut replacements: Vec<(usize, usize)> = Vec::new();
    let check_target = |target_idx: usize, replacements: &mut Vec<(usize, usize)>| {
        let (start1, end1, text1) = match tokens.get(target_idx) {
            Some(Tok::Word { start, end, text }) | Some(Tok::QuotedIdent { start, end, text }) => {
                (*start, *end, text.as_str())
            }
            _ => return,
        };
        let lower1 = text1.to_ascii_lowercase();
        if matches!(tokens.get(target_idx + 1), Some(Tok::LParen)) {
            return;
        }
        // Qualified: `nanosiem.ocsf_logs` / `default.logs`
        if matches!(tokens.get(target_idx + 1), Some(Tok::Dot)) {
            if !is_legacy_schema_name(&lower1) {
                return;
            }
            let (_, end2, text2) = match tokens.get(target_idx + 2) {
                Some(Tok::Word { start, end, text })
                | Some(Tok::QuotedIdent { start, end, text }) => (*start, *end, text.as_str()),
                _ => return,
            };
            if matches!(tokens.get(target_idx + 3), Some(Tok::LParen) | Some(Tok::Dot)) {
                return;
            }
            if is_legacy_table_name(&text2.to_ascii_lowercase()) {
                replacements.push((start1, end2));
            }
            return;
        }
        // Unqualified: `logs` / `ocsf_logs` (unless shadowed by a CTE)
        if !cte_names.contains(&lower1) && is_legacy_table_name(&lower1) {
            replacements.push((start1, end1));
        }
    };

    let mut paren_stack: Vec<bool> = Vec::new();
    let mut from_depth_stack: Vec<usize> = Vec::new();
    for idx in 0..tokens.len() {
        let cur_depth = paren_stack.len();
        match &tokens[idx] {
            Tok::LParen => {
                let is_extract_like = idx > 0
                    && matches!(
                        &tokens[idx - 1],
                        Tok::Word { text, .. }
                            if text.eq_ignore_ascii_case("EXTRACT")
                                || text.eq_ignore_ascii_case("SUBSTRING")
                                || text.eq_ignore_ascii_case("TRIM")
                    );
                paren_stack.push(is_extract_like);
            }
            Tok::RParen => {
                while from_depth_stack.last().is_some_and(|&d| d >= cur_depth) {
                    from_depth_stack.pop();
                }
                paren_stack.pop();
            }
            Tok::Comma => {
                if from_depth_stack.last() == Some(&cur_depth) {
                    check_target(idx + 1, &mut replacements);
                }
            }
            Tok::Word { text, .. } => {
                let upper = text.to_ascii_uppercase();
                if from_depth_stack.last() == Some(&cur_depth)
                    && is_from_terminator(&upper)
                    && !matches!(tokens.get(idx + 1), Some(Tok::Comma))
                    && (idx == 0
                        || !matches!(
                            tokens[idx - 1],
                            Tok::Dot | Tok::Other | Tok::LParen | Tok::Comma
                        ))
                {
                    from_depth_stack.pop();
                }
                if upper == "FROM" {
                    if paren_stack.last().copied().unwrap_or(false) {
                        continue;
                    }
                    check_target(idx + 1, &mut replacements);
                    if from_depth_stack.last() != Some(&cur_depth) {
                        from_depth_stack.push(cur_depth);
                    }
                } else if upper == "JOIN" {
                    check_target(idx + 1, &mut replacements);
                }
            }
            _ => {}
        }
    }

    if replacements.is_empty() {
        return sql.to_string();
    }

    let mut out = String::with_capacity(sql.len() + replacements.len() * 8);
    let mut cursor = 0usize;
    for (start, end) in replacements {
        if start < cursor {
            continue;
        }
        out.push_str(&sql[cursor..start]);
        out.push_str("ocsf_events");
        cursor = end;
    }
    out.push_str(&sql[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_string_escapes_backslash_then_quote() {
        assert_eq!(escape_sql_string("it's"), "it''s");
        assert_eq!(escape_sql_string(r"a\b"), r"a\\b");
        // backslash escaped before quote: `\'` -> `\\''`
        assert_eq!(escape_sql_string("\\'"), "\\\\''");
    }

    #[test]
    fn sql_string_escapes_backslash_only_inputs() {
        // No backslash / no quote: identical to the old quote-only behaviour,
        // so existing SQL-asserting tests are unaffected.
        assert_eq!(escape_sql_string("plain"), "plain");
        // Windows path: each backslash is doubled (NAN-1620 fix).
        assert_eq!(escape_sql_string(r"C:\Users\admin"), r"C:\\Users\\admin");
        // Mixed backslash + single quote in one value.
        assert_eq!(escape_sql_string(r"O'Brien\path"), r"O''Brien\\path");
    }

    // ---- NAN-2158: identifier hygiene ------------------------------------

    #[test]
    fn safe_identifier_accepts_real_column_names() {
        for ok in [
            "source_type",
            "host",
            "metadata.product.name",
            "src_endpoint.ip",
            "ext",
            "a1_B2",
        ] {
            assert!(is_safe_sql_identifier(ok), "should accept {ok}");
        }
    }

    #[test]
    fn safe_identifier_rejects_every_expression_breakout() {
        for bad in [
            // The NAN-2158 payload: closes `lower(` and comments out the rest
            // of the line, including any appended security predicate.
            "source_type) = 'audit' --",
            "source_type)/*",
            "source_type; DROP TABLE logs",
            "source_type OR 1=1",
            "`source_type`",
            "'source_type'",
            "source type",
            "source\ttype",
            "source\ntype",
            "source-type",
            "",
        ] {
            assert!(!is_safe_sql_identifier(bad), "should reject {bad:?}");
        }
        // Length bound.
        assert!(!is_safe_sql_identifier(&"a".repeat(MAX_IDENTIFIER_LEN + 1)));
        assert!(is_safe_sql_identifier(&"a".repeat(MAX_IDENTIFIER_LEN)));
    }

    #[test]
    fn identifier_escaping_neutralizes_the_backtick_breakout() {
        assert_eq!(escape_sql_identifier("source_type"), "`source_type`");
        // A backtick in the input must not close the quoting early — that is
        // the identifier-side equivalent of an unescaped `'` in a literal.
        assert_eq!(
            escape_sql_identifier("a`) = 'audit' --"),
            "`a\\`) = 'audit' --`"
        );
        // Backslash is doubled, and processed BEFORE the backtick pass.
        assert_eq!(escape_sql_identifier(r"a\b"), r"`a\\b`");
        assert_eq!(escape_sql_identifier("a\\`b"), "`a\\\\\\`b`");
    }

    #[test]
    fn value_escaping_does_nothing_for_the_identifier_payload() {
        // The regression that motivated splitting the two: the value escaper
        // leaves the identifier payload completely intact, which is why it was
        // never a defense here.
        let payload = "source_type) = 'x' --";
        assert!(escape_sql_string(payload).contains("--"));
        assert!(escape_sql_string(payload).contains(')'));
    }

    #[test]
    fn like_pattern_escapes_wildcards_and_quotes() {
        assert_eq!(escape_like_pattern("100%_x"), "100\\%\\_x");
        assert_eq!(escape_like_pattern(r"a\b"), r"a\\b");
        assert_eq!(escape_like_pattern("o'k"), "o''k");
    }

    #[test]
    fn ch_bounds_format() {
        let dt = DateTime::parse_from_rfc3339("2026-06-30T12:34:56.123456Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(format_ch_bound_micros(&dt), "2026-06-30 12:34:56.123456");
        assert_eq!(format_ch_bound(&dt), "2026-06-30 12:34:56");
    }

    fn win() -> (DateTime<Utc>, DateTime<Utc>) {
        let s = DateTime::parse_from_rfc3339("2026-07-06T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let e = DateTime::parse_from_rfc3339("2026-07-06T01:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        (s, e)
    }

    #[test]
    fn time_macros_macro_free_sql_is_unchanged() {
        let (s, e) = win();
        // No token at all: byte-for-byte identical (and no `$__time` anywhere).
        let sql = "SELECT src_ip, count(*) FROM logs WHERE dest_port = 443 GROUP BY src_ip";
        assert_eq!(expand_sql_time_macros(sql, &s, &e), sql);
    }

    #[test]
    fn time_macros_filter_with_column_and_bare_and_from_to() {
        let (s, e) = win();
        let lo = "2026-07-06 00:00:00.000000";
        let hi = "2026-07-06 01:00:00.000000";

        assert_eq!(
            expand_sql_time_macros("SELECT 1 FROM logs WHERE $__timeFilter(timestamp)", &s, &e),
            format!("SELECT 1 FROM logs WHERE (timestamp BETWEEN '{lo}' AND '{hi}')")
        );
        // Bare form defaults to the canonical `timestamp` column.
        assert_eq!(
            expand_sql_time_macros("SELECT 1 FROM logs WHERE $__timeFilter", &s, &e),
            format!("SELECT 1 FROM logs WHERE (timestamp BETWEEN '{lo}' AND '{hi}')")
        );
        assert_eq!(
            expand_sql_time_macros("SELECT $__timeFrom, $__timeTo", &s, &e),
            format!("SELECT '{lo}', '{hi}'")
        );
        // Works in the exact aggregate case the outer-wrapper approach breaks.
        assert_eq!(
            expand_sql_time_macros(
                "SELECT src_ip, count(*) FROM logs WHERE $__timeFilter(timestamp) GROUP BY src_ip",
                &s,
                &e
            ),
            format!("SELECT src_ip, count(*) FROM logs WHERE (timestamp BETWEEN '{lo}' AND '{hi}') GROUP BY src_ip")
        );
    }

    #[test]
    fn time_macros_column_arg_allows_function_calls() {
        let (s, e) = win();
        let lo = "2026-07-06 00:00:00.000000";
        let hi = "2026-07-06 01:00:00.000000";
        // Balanced-paren scan keeps a function-call column arg whole.
        assert_eq!(
            expand_sql_time_macros("WHERE $__timeFilter(toDateTime(timestamp))", &s, &e),
            format!("WHERE (toDateTime(timestamp) BETWEEN '{lo}' AND '{hi}')")
        );
        // A ')' inside a string literal in the arg must NOT close the macro early.
        assert_eq!(
            expand_sql_time_macros("WHERE $__timeFilter(f(x, ')'))", &s, &e),
            format!("WHERE (f(x, ')') BETWEEN '{lo}' AND '{hi}')")
        );
    }

    #[test]
    fn time_macros_are_not_substituted_inside_string_literals() {
        let (s, e) = win();
        // A query hunting for the LITERAL text `$__timeFrom` must be preserved.
        let sql = "SELECT * FROM logs WHERE message = '$__timeFrom'";
        assert_eq!(expand_sql_time_macros(sql, &s, &e), sql);
        // Doubled-quote escape inside the literal must not end the string early.
        let sql2 = "SELECT * FROM logs WHERE message = 'it''s $__timeTo here'";
        assert_eq!(expand_sql_time_macros(sql2, &s, &e), sql2);
    }

    #[test]
    fn time_macros_respect_identifier_boundary() {
        let (s, e) = win();
        // `$__timeFromm` is a longer token, not the `$__timeFrom` macro.
        let sql = "SELECT $__timeFromm FROM logs";
        assert_eq!(expand_sql_time_macros(sql, &s, &e), sql);
    }

    #[test]
    fn time_macros_rfc3339_matches_ocsf_events_varchar_timestamps() {
        let (s, e) = win();
        let expanded = expand_sql_time_macros_rfc3339(
            "SELECT count(*) FROM ocsf_events WHERE $__timeFilter(timestamp)",
            &s,
            &e,
        );
        assert_eq!(
            expanded,
            "SELECT count(*) FROM ocsf_events WHERE (timestamp BETWEEN '2026-07-06T00:00:00.000Z' AND '2026-07-06T01:00:00.000Z')"
        );
        // Same-day RFC3339 millisecond timestamp must compare lexicographically inside bounds.
        let event_ts = "2026-07-06T00:30:00.123Z";
        assert!(event_ts >= "2026-07-06T00:00:00.000Z" && event_ts <= "2026-07-06T01:00:00.000Z");
    }

    #[test]
    fn rewrite_legacy_ocsf_table_refs_maps_logs_and_preserves_ctes_and_literals() {
        assert_eq!(
            rewrite_legacy_ocsf_table_refs("SELECT count(*) FROM ocsf_logs WHERE class_uid = 3002"),
            "SELECT count(*) FROM ocsf_events WHERE class_uid = 3002"
        );
        assert_eq!(
            rewrite_legacy_ocsf_table_refs("SELECT * FROM nanosiem.ocsf_logs l JOIN default.logs r ON l.id = r.id"),
            "SELECT * FROM ocsf_events l JOIN ocsf_events r ON l.id = r.id"
        );
        assert_eq!(
            rewrite_legacy_ocsf_table_refs("SELECT EXTRACT(HOUR FROM timestamp) FROM logs WHERE message = 'FROM logs'"),
            "SELECT EXTRACT(HOUR FROM timestamp) FROM ocsf_events WHERE message = 'FROM logs'"
        );
        // CTE named `logs` must NOT be rewritten.
        assert_eq!(
            rewrite_legacy_ocsf_table_refs("WITH logs AS (SELECT 1 FROM ocsf_logs) SELECT * FROM logs"),
            "WITH logs AS (SELECT 1 FROM ocsf_events) SELECT * FROM logs"
        );
        // Disallowed/unknown tables stay untouched so downstream allowlist validation rejects them.
        let forbidden = "SELECT * FROM system.tables";
        assert_eq!(rewrite_legacy_ocsf_table_refs(forbidden), forbidden);
    }
}

#[cfg(test)]
#[path = "sql_hygiene_identifier_tests.rs"]
mod identifier_tests;

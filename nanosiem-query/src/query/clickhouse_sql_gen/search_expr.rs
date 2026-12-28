// SPDX-License-Identifier: AGPL-3.0-or-later

//! Search expression → WHERE clause generation
//!
//! Converts `SearchExpr` AST nodes into ClickHouse WHERE clause SQL,
//! handling UDM fields, JSON metadata fields, wildcards, regex, and
//! case-insensitive matching.

use super::eval_functions::{eval_expression_to_sql, typed_eval_expression_to_sql};
use super::helpers::*;
use super::{ClickHouseSqlGenerator, SUBSEARCH_RESULT_LIMIT};
use crate::query::ast::*;
use crate::query::sql_gen::SqlGenError;

/// Observable LOGICAL UDM field names compared RAW (`<col> = '<lowered>'`) for
/// the `ioc` term (NAN-1580). These resolve (per the active schema profile) to a
/// physical column that is ingest-lowercased, so the whole-value bloom on the raw
/// column prunes (CLAUDE.md QO rule #2). Under UDM the logical name IS the column
/// (`src_ip`/`dest_ip` are in `LOWERCASE_NORMALIZED_FIELDS`; `dvc_ip` is downcased
/// on the same lane). Under OCSF they resolve to the promoted, ingest-lowercased
/// OCSF columns (`src_endpoint.ip`, `dst_endpoint.ip`, …) via the profile's
/// `udm_column_sql`. The raw-vs-lower decision is attached to the LOGICAL
/// observable: IPs/host/mac are lowercase-normalized on both schemas.
pub(crate) const IOC_OBSERVABLE_RAW_COLUMNS: &[&str] = &["src_ip", "dest_ip", "dvc_ip"];

/// Observable LOGICAL UDM field names compared via `lower(<col>) = '<lowered>'`
/// for the `ioc` term (NAN-1580). Mixed-case stored history (vendor hashes,
/// urls/domains, DNS query + DNS answers, device host/mac, email parties, cve,
/// rule/signature ids, user ids). Under UDM each is served by a migration-132/145
/// `idx_*_lower` expression bloom or migration-119 text index. Under OCSF they
/// resolve to the promoted OCSF columns (`file.hashes.sha256`, the `*_unified`
/// class-split columns, …) via the profile; observables OCSF has no column for
/// resolve to `None` and are SKIPPED (no dead column → no CH error).
pub(crate) const IOC_OBSERVABLE_LOWER_COLUMNS: &[&str] = &[
    "file_hash",
    "process_hash",
    "url",
    "url_domain",
    "query",
    "user_id",
    "sender",
    "recipient",
    "sender_domain",
    "recipient_domain",
    "cve",
    "rule_id",
    "signature_id",
    "dvc",
    "dvc_mac",
    "dns_answers",
];

/// A single resolved observable: the stable LOGICAL UDM field name (kept for UI
/// attribution — see `RetroListRow.field` / summary `matched_fields` — so the
/// analyst sees a consistent label regardless of profile), the active-profile
/// physical column SQL it resolves to (already escaped/quoted — OCSF columns are
/// dotted), and whether it compares RAW vs `lower()`.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct ResolvedObservable {
    /// Stable logical UDM observable name (e.g. `src_ip`) — the UI label.
    pub logical: &'static str,
    /// Profile-resolved, properly-escaped physical column SQL (e.g.
    /// `` `src_endpoint.ip` `` under OCSF, `src_ip` under UDM).
    pub col_sql: String,
    /// `true` → compare RAW (`<col> = 'v'`); `false` → `lower(<col>) = 'v'`.
    pub raw: bool,
}

/// Resolve the LOGICAL observable lists to the active profile's physical columns
/// (NAN-1580 OCSF-awareness). Each logical UDM observable name is mapped to its
/// physical column via [`crate::schema::SchemaProfile::udm_column_sql`] — the SAME
/// resolver the query generator's `field_to_sql_expr` uses — so UDM tenants emit
/// the UDM columns (the resolution is the identity) and OCSF tenants emit the
/// promoted OCSF columns (`src_endpoint.ip`, `file.hashes.sha256`, the `*_unified`
/// class-split columns). Observables the active profile has NO column for resolve
/// to `None` and are SKIPPED — so an OCSF sweep never emits a non-existent column
/// (which would 500 in ClickHouse) and simply doesn't scan that observable. The
/// raw-vs-lower compare mode stays attached to the LOGICAL observable (IPs/host/mac
/// → raw on both schemas; hashes/urls/text → lower).
#[doc(hidden)]
pub fn resolve_ioc_observables(
    profile: &dyn crate::schema::SchemaProfile,
) -> Vec<ResolvedObservable> {
    let mut out = Vec::new();
    for (raw, names) in [
        (true, IOC_OBSERVABLE_RAW_COLUMNS),
        (false, IOC_OBSERVABLE_LOWER_COLUMNS),
    ] {
        for &logical in names {
            if let Some(col_sql) = profile.udm_column_sql(logical) {
                out.push(ResolvedObservable {
                    logical,
                    col_sql,
                    raw,
                });
            }
        }
    }
    out
}

/// Does `field = "<literal>"` expand to `exact OR FQDN-prefix`?
///
/// A dotless literal on a host-entity field is deliberately NOT an exact match:
/// `device.hostname="ws-fin-011"` also matches `ws-fin-011.corp.local`, because
/// sources disagree about whether they emit the short name or the FQDN.
///
/// NAN-2361: single source of truth for the expansion rule, shared by the `=`
/// and `IN` arms so the two operators cannot answer different questions.
/// The field is CANONICALIZED first: `entity_type` is not alias-aware, so
/// asking it about an alias (`dest_hostname`) returns `None` while its
/// canonical form (`dest_host`) returns `Host`. Without this, an alias and the
/// column it resolves to compile to different predicates — the alias silently
/// staying exact-match while the canonical name expands.
pub(crate) fn hostname_equality_expands(
    profile: &dyn crate::schema::SchemaProfile,
    field: &str,
    literal: &str,
) -> bool {
    if literal.is_empty() || literal.contains('.') {
        return false;
    }
    let canonical = profile.canonicalize(field);
    profile.entity_type(canonical.as_ref()) == Some(crate::schema::EntityType::Host)
}

/// Classify an indicator value into a coarse type (ip/hash/url/cve/user/domain).
/// Shared by the retro rollup and the general `ioc=` SQL gen (NAN-1589/1590).
#[doc(hidden)]
pub fn classify_indicator(value: &str) -> &'static str {
    let v = value.trim();
    if v.parse::<std::net::IpAddr>().is_ok() {
        return "ip";
    }
    let hexlen = v.len();
    if (hexlen == 32 || hexlen == 40 || hexlen == 64) && v.chars().all(|c| c.is_ascii_hexdigit()) {
        return "hash";
    }
    if v.starts_with("http://") || v.starts_with("https://") {
        return "url";
    }
    if v.to_lowercase().starts_with("cve-") {
        return "cve";
    }
    if v.contains('@') {
        return "user";
    }
    if v.contains('.') && !v.contains(' ') {
        return "domain";
    }
    "other"
}

/// LOGICAL UDM observable columns worth scanning for an indicator of the given
/// coarse type (from [`classify_indicator`]).
///
/// The IOC match OR-expands the indicator across the observable set. Scanning
/// columns that can't hold the indicator's type is pure waste: for an IP the
/// `lower(file_hash)`/`lower(url)`/… legs never match AND don't index-prune for
/// an IP value, so they force column scans (measured 8.1s vs 2.0s IP-only over
/// 24h on a 1.7B-row tenant — NAN-1589). Restricting to the type's columns turns
/// each leg back into a bloom-pruned read. An empty slice means "type unknown —
/// keep the full observable set" (the caller's safe fallback).
pub(crate) fn observable_logicals_for_type(indicator_type: &str) -> &'static [&'static str] {
    match indicator_type {
        "ip" => &["src_ip", "dest_ip", "dvc_ip"],
        "hash" => &["file_hash", "process_hash"],
        // a domain can surface as a URL host, an email party domain, or a DNS query
        "domain" => &["url_domain", "sender_domain", "recipient_domain", "query"],
        "url" => &["url"],
        "cve" => &["cve"],
        "user" => &["user_id", "sender", "recipient"],
        _ => &[],
    }
}

/// Restrict the resolved observable set to the columns relevant to the
/// indicators' types (union across all indicators). Falls back to the FULL set
/// when any indicator is of unknown type, when nothing is known, or when the
/// filter would leave zero columns — the match must never scan an empty
/// predicate (a false "0 hits"). For a single IP this collapses ~17 observable
/// legs to 3 (NAN-1589/1590).
#[doc(hidden)]
pub fn scope_observables(
    all: &[ResolvedObservable],
    indicators: &[String],
) -> Vec<ResolvedObservable> {
    let mut wanted: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for ind in indicators {
        let logicals = observable_logicals_for_type(classify_indicator(ind));
        if logicals.is_empty() {
            return all.to_vec();
        }
        wanted.extend(logicals.iter().copied());
    }
    if wanted.is_empty() {
        return all.to_vec();
    }
    let scoped: Vec<ResolvedObservable> = all
        .iter()
        .filter(|o| wanted.contains(o.logical))
        .cloned()
        .collect();
    if scoped.is_empty() {
        all.to_vec()
    } else {
        scoped
    }
}

/// Build the `SELECT lower(key_value) FROM custom_enrichment_results …`
/// subquery that resolves a feed-sourced IOC indicator set (NAN-1580).
///
/// Two selector forms:
/// - `feed("name")` (NAN-4902 lane G): EXACT, case-insensitive feed name —
///   any custom enrichment, marketplace feed or code-free IOC list whose
///   `enrichment_name` equals `name`. Feed name is part of the storage key, so
///   it is applied as a row prefilter.
/// - `threatfox|misp|otx|feodo|abuse("arg")`: the provider/campaign matcher —
///   feed name contains the provider or `arg`, or the indicator carries the
///   tag `arg`. IOC lists are excluded (namespace `ioc_list/…`): a list is
///   selected by name with `feed("name")`, never unioned into a provider.
///
/// Every storage key `(namespace, enrichment_name, key_type, key_value)` is
/// collapsed to its LATEST committed row FIRST (`argMax(…, (version,
/// fetched_at))` over expires_at / tags / is_ioc), and the selector and
/// liveness are applied to that row. Filtering a mutable field (tags) before
/// the collapse let a superseded tagged row keep matching after the latest
/// version dropped the tag or expired the key — indefinitely across shards,
/// where ReplacingMergeTree merges never meet. Only the active publication of
/// an IOC list is visible (migration 182), applied before the collapse.
#[doc(hidden)]
pub fn ioc_feed_indicator_subquery(feed: &IocFeed, is_clustered: bool) -> String {
    let names = crate::table_names::TableNames::new(is_clustered);
    let table = names.read("custom_enrichment_results");
    let visible = crate::ioc_sql::committed_rows_predicate(
        &names.read(crate::ioc_sql::IOC_LIST_COMMITS_TABLE),
    );
    let name = escape_string(&feed.name.to_lowercase());
    let arg = escape_string(&feed.arg.to_lowercase());
    let arg_raw = escape_string(&feed.arg);
    let (prefilter, selector) = if feed.is_exact_feed() {
        (format!(" AND lower(enrichment_name) = '{arg}'"), String::new())
    } else {
        (
            format!(" AND {}", crate::ioc_sql::not_ioc_list_row()),
            format!(
                " AND (lower(enrichment_name) LIKE '%{name}%' \
                 OR lower(enrichment_name) LIKE '%{arg}%' OR has(live_tags, '{arg_raw}'))"
            ),
        )
    };
    format!(
        "SELECT lower(key_value) FROM ( \
             SELECT key_value, enrichment_name, \
                    argMax(expires_at, (version, fetched_at)) AS live_expires_at, \
                    argMax(tags, (version, fetched_at)) AS live_tags, \
                    argMax(is_ioc, (version, fetched_at)) AS live_is_ioc \
             FROM {table} \
             WHERE {visible}{prefilter} \
             GROUP BY namespace, enrichment_name, key_type, key_value \
         ) WHERE live_is_ioc = 1 AND live_expires_at > now(){selector}"
    )
}

/// NAN-5894: the name a parser built before NAN-5894 gave a clashing flat key.
///
/// When one event holds a key with a dot in it and the same path nested
/// (`{"a.b": 1, "a": {"b": 2}}`), both read as `a.b` in ClickHouse, so one copy
/// is renamed. The one name nano uses now is the flat key with its dots escaped
/// (`unmapped.a~1b`), on every ingest path. Parsers built before NAN-5894 named
/// that copy with a number instead (`unmapped.a.b_2`), and those rows are never
/// rewritten. So a search filter on an escaped `unmapped.*` name also matches
/// the older `<decoded name>_2` spelling.
///
/// The older parsers suffixed whichever copy came second in key order. That
/// is the flat copy, except when the two spellings differ only in case
/// (`{"Foo.Bar": 1, "foo": {"bar": 2}}` stored `foo.bar = 1, foo.bar_2 = 2`);
/// there the alias also reads the nested value. So does a real vendor key
/// that is literally named `a.b_2`. For a positive filter that widens the
/// match; for a negative one (`!=`, `NOT IN`, `NOT ...`) it can exclude such a
/// row, since a negative filter must exclude a row when either spelling holds
/// the value (or it would keep every legacy row it should drop).
///
/// Only the first suffix is aliased: a third spelling of one path in one
/// event (`_3`) is rare enough to leave to the documented legacy note. A name
/// holding `~0` (a `~` in the vendor key) is not aliased: an older parser
/// stored that `~` unescaped, which is not a field name nPL can address. The
/// reverse (`unmapped.a.b_2` also matching `a~1b`) is not done: names ending
/// in `_2` are common real vendor fields (`address_2`), and every such search
/// would read one more JSON path for nothing.
pub(crate) fn legacy_clash_suffix_name(field: &str) -> Option<String> {
    let tail = field.strip_prefix("unmapped.")?;
    if !tail.contains("~1") || tail.contains("~0") {
        return None;
    }
    let decoded = tail.replace("~1", ".");
    // A leading, trailing or doubled dot (`~1b`, `a~1`, `a~1~1b`, `a.~1b`)
    // decodes to an empty path segment: no older parser stored such a name,
    // and an empty segment is a ClickHouse syntax error (`unmapped.""."b_2"`).
    if decoded.split('.').any(str::is_empty) {
        return None;
    }
    Some(format!("unmapped.{decoded}_2"))
}

/// A negative comparator excludes a row when EITHER spelling holds the value,
/// so the legacy alias joins with AND; a positive one with OR. A `NOT` around
/// a positive filter gives the same result through the OR.
fn comparator_is_negative(op: &Comparator) -> bool {
    matches!(
        op,
        Comparator::Ne
            | Comparator::NotRegex
            | Comparator::NotLike
            | Comparator::NotContains
            | Comparator::NotStartsWith
            | Comparator::NotEndsWith
    )
}

/// `a OR b` for a positive filter, `a AND b` for a negative one, NULL-safe.
///
/// A row holds at most one of the two spellings, so one leg reads an absent
/// path. A numeric leg (`accurateCastOrNull(...)`, `toFloat64OrNull(...)`) is
/// NULL there, and SQL's three-valued logic would turn `TRUE AND NULL` (a
/// negative filter) and `NOT (FALSE OR NULL)` (a `NOT` around a positive one)
/// into NULL, dropping every row. So an absent leg counts as "no match" for a
/// positive filter and as "not equal" for a negative one; only when BOTH legs
/// are NULL is the result NULL, exactly what the single-name filter gave on a
/// row without the field. String legs are never NULL, so for them this is the
/// plain `a OR b` / `a AND b`.
fn join_legacy_alias(primary: String, legacy: String, negative: bool) -> String {
    let (absent, join) = if negative { ("1", "AND") } else { ("0", "OR") };
    format!(
        "multiIf(isNull({primary}) AND isNull({legacy}), NULL, ifNull({primary}, {absent}) {join} ifNull({legacy}, {absent}))"
    )
}

/// Build optimized SQL for a regex match against a field expression.
///
/// Applies optimizations in priority order:
/// 1. Simple literal (no metacharacters) → hasToken() (already handled by extract_simple_regex_token)
/// 2. Anchored prefix `^literal.*` → startsWith(lower(field), 'literal')
/// 3. Anchored suffix `.*literal$` → endsWith(lower(field), '.exe')
/// 4. Pure literal alternation `(a|b|c)` → hasToken OR chain
/// 5. Bloom guard: longest literal → hasToken(field, 'token') AND match(field, pattern)
/// 6. Fallback: plain match(field, pattern)
///
/// `field_expr`: the SQL expression for the field (e.g., `"command_line"`, `toString(ext.foo)`)
/// `skip_tostring`: true when `field_expr` is a plain String column, so every
///   arm reads the raw column and the case-insensitive substring guard uses
///   `lower(field_expr)` — which matches the `lower(<col>)` text skip index
///   (NAN-1247). false reads `toString(field_expr)` in EVERY arm (`match`,
///   `startsWith`, `endsWith` and the guards) for ext/JSON/numeric fields:
///   NULL-safety for an absent JSON key, and coercion for a numeric column —
///   `match()` / `lower()` on an Int/UInt column is a ClickHouse type error
///   (Code 43) that failed the whole search as a 500 (NAN-5416). Computed by
///   the caller via `search_lowered`/`is_plain_string_search_column`.
/// `negated`: true for NotRegex (inverts the result)
fn build_optimized_regex_sql(
    field_expr: &str,
    pattern: &str,
    skip_tostring: bool,
    negated: bool,
) -> String {
    let subject = regex_subject(field_expr, skip_tostring);
    let field_expr = subject.as_str();
    let escaped = escape_regex_pattern(pattern);
    let ci_pattern = if escaped.starts_with("(?i)") {
        format!("'{}'", escaped)
    } else {
        format!("'(?i){}'", escaped)
    };

    // Try optimizations on the raw pattern (before escaping for SQL)
    if let Some(opt) = analyze_regex_for_optimization(pattern) {
        match opt {
            RegexOptimization::Prefix(prefix) => {
                let escaped_prefix = escape_string(&prefix);
                if negated {
                    // NAN-1640: no guard under negation — mirrors the BloomGuard
                    // arm below (NOT startsWith ≢ guard AND NOT startsWith; a
                    // guard ANDed under negation changes semantics).
                    return format!(
                        "NOT startsWith(lower({}), '{}')",
                        field_expr, escaped_prefix
                    );
                }
                let base = format!("startsWith(lower({}), '{}')", field_expr, escaped_prefix);
                // NAN-1640: no skip index serves startsWith — text-index analysis
                // yields `tokens: []` and the whole column is read (Saturn:
                // 19.97GiB read_bytes on a selective 24h hunt). AND an implied,
                // index-servable guard in front: startsWith(x, lit) ⇒
                // x iLike '%tok%' for any token of lit, so results are identical
                // while the `lower(col)` text index prunes granules
                // (19.97GiB → 25.71MiB read_bytes, 795x). Only when the target is
                // a plain String column (`skip_tostring` — the exact `lower(col)`
                // index expression; ext/JSON/CTE targets have no index to serve
                // the guard) and the literal yields a token passing the NAN-1416
                // bar (the token is pure ASCII-alnum → no LIKE escaping needed).
                if skip_tostring {
                    if let Some(token) = anchored_guard_token(&prefix) {
                        return format!("lower({}) LIKE '%{}%' AND {}", field_expr, token, base);
                    }
                }
                return base;
            }
            RegexOptimization::Suffix(suffix) => {
                let escaped_suffix = escape_string(&suffix);
                if negated {
                    // NAN-1640: no guard under negation (see the Prefix arm).
                    return format!("NOT endsWith(lower({}), '{}')", field_expr, escaped_suffix);
                }
                let base = format!("endsWith(lower({}), '{}')", field_expr, escaped_suffix);
                // NAN-1640: same implied text-index guard as the Prefix arm —
                // endsWith(x, lit) ⇒ x iLike '%tok%' for any token of lit.
                if skip_tostring {
                    if let Some(token) = anchored_guard_token(&suffix) {
                        return format!("lower({}) LIKE '%{}%' AND {}", field_expr, token, base);
                    }
                }
                return base;
            }
            RegexOptimization::LiteralAlternation(literals) => {
                // NAN-1026 Phase 2: each literal lowered to iLike instead of hasToken*.
                // iLike with splitByNonAlpha gives substring-correct matching and
                // CH 26.4's LIKE-via-dictionary-scan keeps it index-accelerated.
                let conditions: Vec<String> = literals
                    .iter()
                    .map(|lit| {
                        let escaped_lit = escape_string(&ch_lower(lit));
                        let pattern = escape_like_pattern(&escaped_lit);
                        let lhs = format!("lower({})", field_expr);
                        ci_like(&lhs, &format!("%{pattern}%"), false)
                    })
                    .collect();
                let joined = conditions.join(" OR ");
                return if negated {
                    format!("NOT ({})", joined)
                } else if conditions.len() > 1 {
                    format!("({})", joined)
                } else {
                    joined
                };
            }
            RegexOptimization::BloomGuard(token) => {
                // NAN-1026 Phase 2: the guard becomes iLike (substring-correct, index-
                // accelerated via splitByNonAlpha) instead of hasToken*. Granules where
                // the longest literal substring isn't present get pruned, then match()
                // verifies the full regex on survivors.
                let escaped_token = escape_string(&ch_lower(&token));
                let pattern = escape_like_pattern(&escaped_token);
                let lhs = format!("lower({})", field_expr);
                let guard = ci_like(&lhs, &format!("%{pattern}%"), false);
                // For negated: NOT (guard AND match) → can't short-circuit, just negate match.
                if negated {
                    return format!("match({}, {}) = 0", field_expr, ci_pattern);
                }
                return format!("{} AND match({}, {})", guard, field_expr, ci_pattern);
            }
        }
    }

    // No optimization possible — plain regex
    if negated {
        format!("match({}, {}) = 0", field_expr, ci_pattern)
    } else {
        format!("match({}, {})", field_expr, ci_pattern)
    }
}

/// NAN-5416: the subject a regex / pattern arm reads. A plain String column is
/// read raw, so the `lower(<col>)` text index keeps matching by expression;
/// anything else (numeric or UUID column, ext / OCSF JSON tail, CTE column) is
/// read through `toString()`, which coerces a number to its decimal text and
/// maps an absent JSON key to `''` rather than NULL. A subject that is already
/// a bare `toString(...)` call is not wrapped twice.
pub(crate) fn regex_subject(field_expr: &str, plain_string: bool) -> String {
    if plain_string || is_tostring_call(field_expr) {
        field_expr.to_string()
    } else {
        format!("toString({field_expr})")
    }
}

/// Whether `expr` is exactly one `toString( ... )` call (its opening paren
/// closes at the last character), so wrapping it again would be a no-op.
fn is_tostring_call(expr: &str) -> bool {
    let Some(inner) = expr.strip_prefix("toString(") else { return false };
    let mut depth = 1usize;
    let mut in_str: Option<char> = None;
    let mut chars = inner.char_indices();
    while let Some((i, c)) = chars.next() {
        if let Some(q) = in_str {
            if c == '\\' {
                chars.next();
            } else if c == q {
                in_str = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => in_str = Some(c),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return i == inner.len() - 1;
                }
            }
            _ => {}
        }
    }
    false
}

/// NAN-4943: an nPL regex predicate over a string-valued SQL expression that
/// has no `lower(col)` index of its own (a `| where` CTE column, a function
/// result, a prevalence-join column). Classified by [`regex_plan`] — a
/// literal regex is the nPL lowercase match, anything else stays RE2 — which
/// is exactly what the post-stage evaluator applies.
#[doc(hidden)]
pub fn regex_predicate_sql(subject: &str, pattern: &str, negated: bool) -> Result<String, SqlGenError> {
    validate_regex_pattern(pattern).map_err(SqlGenError::InvalidQuery)?;
    if let Some(token) = extract_simple_regex_token(pattern) {
        let like = escape_like_pattern(&escape_string(&token));
        return Ok(ci_like(subject, &format!("%{like}%"), negated));
    }
    Ok(build_optimized_regex_sql(subject, pattern, false, negated))
}

/// Function-result predicates use the same literal/regex operators before and after post-processing.
fn function_filter_sql(function: &str, op: &Comparator, value: &Value) -> Result<String, SqlGenError> {
    if let Value::Regex(pattern) = value {
        return regex_predicate_sql(function, pattern, matches!(op, Comparator::Ne | Comparator::NotRegex));
    }
    if let Value::String(text) = value {
        if matches!(op, Comparator::Eq | Comparator::Ne) {
            return Ok(format!("lower({function}) {} '{}'", comparator_to_sql(op), escape_string(&ch_lower(text))));
        }
        if matches!(op, Comparator::Contains | Comparator::NotContains | Comparator::StartsWith | Comparator::NotStartsWith | Comparator::EndsWith | Comparator::NotEndsWith) {
            let escaped = escape_like_pattern(&escape_string(&ch_lower(&text)));
            let pattern = match op {
                Comparator::StartsWith | Comparator::NotStartsWith => format!("{escaped}%"),
                Comparator::EndsWith | Comparator::NotEndsWith => format!("%{escaped}"),
                _ => format!("%{escaped}%"),
            };
            let negate = matches!(op, Comparator::NotContains | Comparator::NotStartsWith | Comparator::NotEndsWith);
            return Ok(ci_like(&format!("lower({function})"), &pattern, negate));
        }
        if matches!(op, Comparator::Like | Comparator::NotLike) {
            // Explicit LIKE: the user's `%`/`_` are intentional wildcards.
            return Ok(ci_like(&format!("lower({function})"), &escape_string(&ch_lower(text)), matches!(op, Comparator::NotLike)));
        }
    }
    Ok(format!("{function} {} {}", comparator_to_sql(op), value_to_sql(value)))
}

/// Validate a CIDR literal without normalizing it. ClickHouse otherwise raises
/// a runtime error for malformed prefixes, turning a bad hunt into a 500.
fn validate_cidr_literal(cidr: &str) -> Result<(), SqlGenError> {
    let mut parts = cidr.split('/');
    let address = parts.next().unwrap_or_default();
    let prefix = parts.next().unwrap_or_default();
    if address.is_empty() || prefix.is_empty() || parts.next().is_some() {
        return Err(SqlGenError::InvalidQuery(format!(
            "invalid CIDR literal '{cidr}'"
        )));
    }

    let address = address
        .parse::<std::net::IpAddr>()
        .map_err(|_| SqlGenError::InvalidQuery(format!("invalid CIDR address in '{cidr}'")))?;
    if !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SqlGenError::InvalidQuery(format!(
            "invalid CIDR prefix in '{cidr}'"
        )));
    }
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| SqlGenError::InvalidQuery(format!("invalid CIDR prefix in '{cidr}'")))?;
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(SqlGenError::InvalidQuery(format!(
            "CIDR prefix /{prefix} is out of range for {address}"
        )));
    }

    Ok(())
}

/// Whether any IN-list value is written as a CIDR (`a.b.c.d/n`, `x::/n`).
fn list_has_cidr(values: &[Value]) -> bool {
    values.iter().any(|value| matches!(value, Value::String(text) if text.contains('/')))
}

/// NAN-4285: split an IN-list into exact values and validated CIDR literals.
/// `None` when the list holds no CIDR.
fn split_cidr_list(values: &[Value]) -> Result<Option<(Vec<Value>, Vec<String>)>, SqlGenError> {
    let mut exact = Vec::new();
    let mut cidrs = Vec::new();
    for value in values {
        match value {
            Value::String(text) if text.contains('/') => {
                validate_cidr_literal(text)?;
                cidrs.push(text.clone());
            }
            other => exact.push(other.clone()),
        }
    }
    Ok((!cidrs.is_empty()).then_some((exact, cidrs)))
}

/// NAN-4285: membership of `ip` in any of `cidrs`: false (never NULL, never
/// an error) for a missing or non-IP value. `isIPAddressInRange` throws
/// CANNOT_PARSE_TEXT on a non-IP string, which failed the whole search when
/// one event carried a hostname in an IP field. An IPv4 address tested
/// against an IPv6 network (or the reverse) is simply not a member.
fn cidr_membership_sql(ip: &str, cidrs: &[String]) -> String {
    let legs = cidrs
        .iter()
        .map(|cidr| format!("isIPAddressInRange(toString({ip}), '{}')", escape_string(cidr)))
        .collect::<Vec<_>>()
        .join(" OR ");
    format!("ifNull((isIPv4String(toString({ip})) OR isIPv6String(toString({ip}))) AND ({legs}), 0)")
}

impl ClickHouseSqlGenerator {
    /// NAN-4285: `ip IN (10.0.0.0/8, 8.8.8.8)` on an IP field. A CIDR in the
    /// list is network membership, as it is for `ip=10.0.0.0/8`; it used to
    /// reach the string IN-list (`ip IN ('10.0.0.0/8')`) and matched nothing,
    /// so `NOT IN` matched everything ("external destinations only" silently
    /// included internal traffic). `None` means the list holds no CIDR (or the
    /// field is not an IP field) and the plain IN-list applies.
    ///
    /// Exact addresses keep the bloom-prunable IN-list built by `exact`; the
    /// CIDRs share one guarded `isIPAddressInRange` OR chain. `NOT IN`
    /// matches events that carry the field with a value outside every entry,
    /// the same presence rule as `ip!=10.0.0.0/8`.
    fn cidr_in_list_predicate(
        &self,
        field: &str,
        field_expr: &str,
        values: &[Value],
        negated: bool,
        exact: impl FnOnce(&[Value]) -> Result<String, SqlGenError>,
    ) -> Result<Option<String>, SqlGenError> {
        if !self.field_is_ip(field) {
            return Ok(None);
        }
        let Some((addresses, cidrs)) = split_cidr_list(values)? else {
            return Ok(None);
        };
        let mut legs = Vec::new();
        if !addresses.is_empty() {
            legs.push(exact(&addresses)?);
        }
        legs.push(cidr_membership_sql(field_expr, &cidrs));
        let matched = if legs.len() == 1 {
            legs.remove(0)
        } else {
            format!("({})", legs.join(" OR "))
        };
        Ok(Some(if negated {
            format!("(length(toString({field_expr})) > 0 AND NOT ifNull({matched}, 0))")
        } else {
            matched
        }))
    }

    /// Whether `field` is an IP-valued security entity under the active schema.
    ///
    /// OCSF's UDM-compatible aliases (for example `src_ip`) resolve to a
    /// differently named promoted column (`src_endpoint.ip`), so checking only
    /// the token's direct metadata misses them. Inspect the resolved physical
    /// column as well as the logical token.
    fn field_is_ip(&self, field: &str) -> bool {
        use crate::schema::{EntityType, FieldResolution, FieldType};

        let is_ip = |name: &str| {
            self.profile.entity_type(name) == Some(EntityType::Ip)
                || self.profile.field_type(name) == Some(FieldType::IpAddress)
        };

        if is_ip(field) {
            return true;
        }

        match self.profile.resolve(field) {
            FieldResolution::ExplicitColumn(column) | FieldResolution::Alias(column) => {
                is_ip(&column)
            }
            _ => false,
        }
    }

    /// Lower Splunk-style IP-field CIDR equality to ClickHouse network
    /// membership. `None` means this comparison is not CIDR syntax.
    ///
    /// `field!=cidr` deliberately retains the non-empty guard outside the
    /// negation. Splunk's `!=` only matches events where the field exists,
    /// whereas outer `NOT field=cidr` negates the entire guarded equality and
    /// therefore also matches missing/empty fields.
    fn generate_cidr_equality_filter(
        &self,
        field: &str,
        op: &Comparator,
        value: &Value,
    ) -> Result<Option<String>, SqlGenError> {
        if !matches!(op, Comparator::Eq | Comparator::Ne) || !self.field_is_ip(field) {
            return Ok(None);
        }

        let Value::String(cidr) = value else {
            return Ok(None);
        };
        if !cidr.contains('/') {
            return Ok(None);
        }

        // NAN-4285: the same guarded membership as an IN-list CIDR, so a
        // non-IP value in an IP field (a hostname) is a non-member instead
        // of a CANNOT_PARSE_TEXT error that fails the whole search.
        let field_expr = self.filter_field_expr(field, "String");
        self.cidr_in_list_predicate(
            field,
            &field_expr,
            std::slice::from_ref(value),
            *op == Comparator::Ne,
            |_| Ok("0".to_string()),
        )
    }

    /// Whether `field` is numeric under the active profile OR is a numeric column
    /// of the active OTLP dataset (`duration_ns`, `value`, …) (NAN-1534). For the
    /// default logs dataset the dataset set is empty, so this is exactly
    /// `self.profile.is_numeric_field(field)` — byte-identical.
    fn field_is_numeric(&self, field: &str) -> bool {
        self.profile.is_numeric_field(field)
            || self.is_dataset_numeric_column(super::normalize_field_name(field))
    }

    /// True when `field` resolves to a plain String column — a UDM/OCSF promoted
    /// `ExplicitColumn` that is neither numeric nor UUID. For these, full-text
    /// substring search must use `lower(<col>)`, NOT `lower(toString(<col>))`:
    /// ClickHouse matches a text skip index by EXPRESSION, and the `toString`
    /// wrapper orphans the `lower(<col>)` index → full scan (NAN-1247). For a real
    /// String column `toString(col)` is a semantic no-op, so dropping it changes
    /// only the SQL form (and turns the index back on), never the result.
    ///
    /// NAN-5416: judged on the RESOLVED column as well as the nPL token. Under
    /// OCSF a UDM-era name resolves to a differently named column, and
    /// `is_numeric_field("src_port")` is false even though it resolves to the
    /// Int32 `src_endpoint.port`; reading that as a String column emitted
    /// `lower(<int col>)` / `match(<int col>)` (CH Code 43). UDM resolves a
    /// column to itself, so it is byte-identical there.
    /// Whether `field` is a schema boolean column (OCSF `Bool` such as `is_mfa`, unpromoted
    /// OCSF `boolean_t` attributes like `device.is_managed`, or UDM `UInt8` such as `mfa_used` /
    /// `ioc_matched`).
    fn field_is_boolean(&self, field: &str) -> bool {
        if self.profile.field_type(field) == Some(crate::schema::FieldType::Boolean) {
            return true;
        }
        if let crate::schema::FieldResolution::ExplicitColumn(col) = self.profile.resolve(field) {
            if self.profile.field_type(&col) == Some(crate::schema::FieldType::Boolean) {
                return true;
            }
        }
        is_boolean_field(field)
    }

    /// Whether `field` resolves to a physical promoted `ExplicitColumn` boolean (`Bool` / `UInt8`)
    /// that accepts numeric `= 1` / `= 0` / `IN (1, 0)` comparisons in ClickHouse.
    ///
    /// Unpromoted OCSF `boolean_t` attributes (`device.is_managed`, `file.is_encrypted`, etc.)
    /// resolve to `FieldResolution::JsonPath` and extract as `String` (`'true'`/`'false'`), so
    /// comparing them to `1`/`0` throws ClickHouse Code 386 (`NO_COMMON_TYPE`).
    fn field_is_explicit_boolean(&self, field: &str) -> bool {
        match self.profile.resolve(field) {
            crate::schema::FieldResolution::ExplicitColumn(col) => {
                self.profile.field_type(field) == Some(crate::schema::FieldType::Boolean)
                    || self.profile.field_type(&col) == Some(crate::schema::FieldType::Boolean)
                    || is_boolean_field(field)
                    || is_boolean_field(&col)
            }
            _ => false,
        }
    }

    fn is_unmapped_json_path(&self, field: &str) -> bool {
        matches!(
            self.profile.resolve(field),
            crate::schema::FieldResolution::JsonPath { ref col, .. } if col == "unmapped"
        )
    }

    fn is_plain_string_search_column(&self, field: &str) -> bool {
        match self.profile.resolve(field) {
            crate::schema::FieldResolution::ExplicitColumn(col) => {
                !self.profile.is_numeric_field(field)
                    && !self.profile.is_uuid_field(field)
                    && !self.profile.is_numeric_field(&col)
                    && !self.profile.is_uuid_field(&col)
                    && self.profile.field_type(field) != Some(crate::schema::FieldType::Boolean)
                    && self.profile.field_type(&col) != Some(crate::schema::FieldType::Boolean)
            }
            _ => false,
        }
    }

    /// True when a field on the spill/JSON path resolves to a plain non-null
    /// String column after all: the class-split unified column (NAN-1333) or a
    /// promoted `ExplicitColumn` whose schema type is String — under OCSF a
    /// UDM-named alias (`user`, `file_hash`, …) resolves to a DIFFERENT column
    /// name, so the type check must consult the RESOLVED column, not the nPL
    /// token (`is_numeric_field("src_port")` is false under OCSF even though it
    /// resolves to the numeric `src_endpoint.port`). For these targets the
    /// NAN-1161 `toString()` JSON-null guard is a pure pessimization: the
    /// column is non-Nullable (MATERIALIZED `''`), `toString` is a semantic
    /// no-op, and ClickHouse matches a skip index by EXPRESSION — the wrapper
    /// orphans every `lower(col)` text/bloom index → full scan (NAN-1381,
    /// root cause of NAN-1247). Always false under UDM on this path (unknown
    /// fields resolve to `Unknown` → ext-JSON access keeps the guard).
    fn resolves_to_plain_string_column(&self, field: &str) -> bool {
        if self.profile.class_split_column(field).is_some() {
            return true;
        }
        match self.profile.resolve(field) {
            crate::schema::FieldResolution::ExplicitColumn(col) => {
                self.profile.field_type(&col) == Some(crate::schema::FieldType::String)
            }
            _ => false,
        }
    }

    /// NAN-4943: the lowered literal of a case-insensitive EQUALITY on `field`.
    /// Always uses ASCII-only [`ch_lower`] matching ClickHouse's `lower()`, including on
    /// `lowered_at_ingest` columns so `=` and `lower(col) !=` agree on non-ASCII characters.
    fn eq_literal(&self, _field: &str, s: &str) -> String {
        ch_lower(s)
    }

    /// Lowercased, index-matchable expression for case-insensitive substring /
    /// full-text search on `field` (whose access SQL is `field_expr`). Plain
    /// String columns → `lower(field_expr)` (matches the `lower(col)` text index);
    /// ext/JSON/numeric/uuid → `lower(toString(field_expr))` (NULL-safety /
    /// coercion). `message` flows through the String-column branch, so it stays
    /// byte-identical (`lower(message)`).
    fn search_lowered(&self, field: &str, field_expr: &str) -> String {
        if self.is_plain_string_search_column(field) {
            format!("lower({})", field_expr)
        } else {
            format!("lower(toString({}))", field_expr)
        }
    }

    /// Whether `field`'s *resolved physical column* is lowercase-normalized at
    /// ingest, so an Eq string compare (Eq ONLY — see the NAN-1643 comments at
    /// the call sites; Ne keeps the `lower()` form) can skip the `lower()`
    /// wrapper and the raw-column bloom/set indexes engage. Judged on the resolved column, not
    /// the raw nPL token: under OCSF a UDM alias like `src_ip` resolves to the
    /// ingest-lowercased promoted column `src_endpoint.ip`, which a raw-token
    /// lookup misses. Pre-NAN-1412 the explicit-PREWHERE duplicate carried the
    /// raw-form equality (resolved inside `extract_prewhere_conditions`) and
    /// rescued the index; with the single WHERE this arm is the only emission,
    /// so the resolution must happen here (EXPLAIN-verified on local CH:
    /// `idx_src_endpoint_ip` 553→88 granules). Class-split concepts (OCSF
    /// host/user/process/url) compare on the `_unified` column — `resolve()`
    /// returns only the primary source column, so they are deliberately
    /// excluded and keep the `lower(...)` form their text index serves
    /// (NAN-1333). UDM resolution is the identity and its lowercased set
    /// carries both alias and target spellings → byte-identical there.
    fn is_resolved_lowercased_at_ingest(&self, field: &str) -> bool {
        if self.profile.class_split_value_sql(field).is_some() {
            return false;
        }
        match self.profile.resolve(field) {
            crate::schema::FieldResolution::ExplicitColumn(col)
            | crate::schema::FieldResolution::Alias(col) => {
                self.profile.is_lowercased_at_ingest(&col)
            }
            _ => self.profile.is_lowercased_at_ingest(field),
        }
    }

    /// The LHS of a case-insensitive string compare against a physical column,
    /// in the form the skip indexes match by EXPRESSION: the bare column when
    /// it is lowercase-normalized at ingest (raw bloom/set indexes + PK
    /// analysis engage), `lower(col)` otherwise (the migration-119 text
    /// indexes are built on `lower(col)`). Shared by every filter arm so the
    /// form selection can't drift per-arm again (NAN-1634).
    fn string_filter_lhs(&self, field: &str, column_expr: &str) -> String {
        if self.is_resolved_lowercased_at_ingest(field) {
            column_expr.to_string()
        } else {
            format!("lower({})", column_expr)
        }
    }

    /// Whether `field` names a plain physical String column under identity
    /// resolution — the bare name IS the base-table column, with no value-pick
    /// (class-split), Map subscript, spill/JSON access, numeric/UUID/Timestamp
    /// typing, or upstream shadowing in the way. Only such a column may take
    /// the index-form compare (`col`/`lower(col)`) instead of a normalizing
    /// `toString(...)` wrap. OCSF UDM-aliases resolve to a *different* column
    /// name → excluded → emission there is byte-identical (NAN-1634).
    fn is_plain_string_physical_column(&self, field: &str) -> bool {
        if self.resolves_to_map_key(field)
            || self.profile.class_split_value_sql(field).is_some()
            || self.is_upstream_computed_field(field)
            || self.profile.is_uuid_field(field)
            || self.field_is_numeric(field)
        {
            return false;
        }
        matches!(
            self.profile.field_type(field),
            Some(crate::schema::FieldType::String | crate::schema::FieldType::IpAddress)
        ) && matches!(
            self.profile.resolve(field),
            crate::schema::FieldResolution::ExplicitColumn(col) if col == field
        )
    }

    /// [`is_plain_string_physical_column`] narrowed to a `| where` stage scope:
    /// additionally rejects aggregation references (`avg(bytes_out)`, NAN-1339
    /// `{func}_{field}` aliases) and any pipeline-computed name (eval/rex/stats
    /// output — NAN-1341/1557), whose values are NOT the ingest-normalized
    /// column values. Those keep the scope-relative `lower(toString(...))`
    /// wrap; a surviving base column takes the index form the predicate
    /// pushdown carries into the stage_0 read (NAN-1634: the wrap matched
    /// neither the raw blooms nor the `lower(col)` text indexes — measured
    /// 31.8x read_rows on `* | where src_ip="…"` at production scale).
    ///
    /// [`is_plain_string_physical_column`]: Self::is_plain_string_physical_column
    fn where_scope_physical_string_column(&self, field: &str) -> bool {
        !field.contains('(')
            && self.agg_reference_alias(field).is_none()
            && !self.is_computed_field(field)
            && self.is_plain_string_physical_column(field)
    }

    /// NAN-4276: whether a `| where` operand is a String-valued schema column,
    /// so a numeric literal compared with it must be typed as text (the
    /// search-term path already quotes it via `value_to_sql_for_field`).
    ///
    /// Schema names qualify by their column type. A name a prior stage
    /// computed qualifies only when that stage proved it String
    /// (`upstream_string_fields`: a by-field passing a String column
    /// through, an eval of a String expression). Aggregation outputs,
    /// `{func}_{field}` references and every other computed name keep the
    /// bare compare (`| stats count | where count > 10`). Numeric, boolean,
    /// time and UUID columns, arrays and Map attributes (handled by their own
    /// arms) are never text.
    pub(super) fn where_scope_text_operand(&self, field: &str) -> bool {
        use crate::schema::FieldType;
        if field.contains('(') || self.agg_reference_alias(field).is_some() {
            return false;
        }
        // A name an earlier stage computed carries that stage's values: String
        // only when the stage proved it (a by-field passing a String column
        // through, an eval of a String expression).
        if self.is_upstream_computed_field(field) {
            return self.is_upstream_string_field(field);
        }
        if self.resolves_to_map_key(field)
            || self.field_is_numeric(field)
            || self.profile.is_uuid_field(field)
            || self.profile.is_array_field(field)
            || super::is_array_column(field)
        {
            return false;
        }
        self.profile.class_split_value_sql(field).is_some()
            || matches!(
                self.profile.field_type(field),
                Some(FieldType::String | FieldType::IpAddress)
            )
    }

    /// NAN-5894: the legacy `_2` spelling of an escaped `unmapped.*` filter
    /// field (see [`legacy_clash_suffix_name`]), only when the field really
    /// reads the OCSF `unmapped` JSON column of the event.
    fn legacy_clash_alias(&self, field: &str) -> Option<String> {
        let legacy = legacy_clash_suffix_name(field)?;
        let reads_unmapped = |f: &str| {
            matches!(
                self.profile.resolve(f),
                crate::schema::FieldResolution::JsonPath { ref col, .. } if col == "unmapped"
            )
        };
        (reads_unmapped(field) && reads_unmapped(&legacy)).then_some(legacy)
    }

    /// Same as [`Self::legacy_clash_alias`] for a piped `where`: only while the
    /// stage still carries the raw event (after `stats` / `table` the legacy
    /// name is no stage column).
    fn where_legacy_clash_alias(&self, field: &str) -> Option<String> {
        if self.is_computed_field(field)
            || self.is_upstream_computed_field(field)
            || self.is_upstream_projected()
        {
            return None;
        }
        self.legacy_clash_alias(field)
    }

    /// Generate SQL for a search expression (WHERE clause content)
    pub fn generate_search_expr(&self, expr: &SearchExpr) -> Result<String, SqlGenError> {
        // NAN-4917: guarded recursion point — And/Or/Not/Group recurse here.
        crate::query::complexity::ensure_sufficient_stack(|| self.generate_search_expr_unguarded(expr))
    }

    fn generate_search_expr_unguarded(&self, expr: &SearchExpr) -> Result<String, SqlGenError> {
        match expr {
            SearchExpr::Keyword(kw) => {
                // Handle wildcard * as match-all
                if kw == "*" {
                    return Ok("1".to_string());
                }

                // Bare keyword → token search via hasAllTokens (posting-list lookup
                // on the splitByNonAlpha text index). NAN-1515: the prior
                // `lower(message) iLike '%kw%'` substring form extracts no index
                // tokens and degrades to a dictionary scan — 35–206s at Saturn
                // scale vs 0.16–0.5s here. Bare keywords are now token-AND searches
                // (Splunk parity); substring intent (CONTAINS / regex / `*kw*`)
                // keeps its iLike form in its own arm. See
                // `bare_keyword_predicate`. NAN-1555: the indexed text column is
                // profile-driven (`message` for logs, `span_name` for spans).
                // NAN-1828: OR-folded across every body column (OCSF adds
                // `raw_data`; single-column profiles are byte-identical).
                Ok(super::keyword_terms::keyword_predicate(
                    kw,
                    &self.profile.keyword_search_columns(),
                ))
            }
            SearchExpr::FieldFilter { field, op, value } => {
                let primary = self.generate_field_filter(field, op, value)?;
                match self.legacy_clash_alias(field) {
                    Some(legacy) => Ok(join_legacy_alias(
                        primary,
                        self.generate_field_filter(&legacy, op, value)?,
                        comparator_is_negative(op),
                    )),
                    None => Ok(primary),
                }
            }
            SearchExpr::FunctionFilter {
                function,
                op,
                value,
            } => {
                let func_sql = eval_expression_to_sql(self, function)?;
                function_filter_sql(&func_sql, op, value)
            }
            SearchExpr::BooleanFunction(function) => {
                // Standalone boolean function predicate: isnull(user), like(field, pattern), etc.
                eval_expression_to_sql(self, function)
            }
            SearchExpr::EvalPredicate(expression) => {
                typed_eval_expression_to_sql(self, expression)
            }
            SearchExpr::FieldFunctionFilter {
                field,
                op,
                function,
            } => {
                // NAN-1634: the LHS previously resolved unconditionally via
                // `generate_json_extract(field, "String")` — a metadata-JSON
                // probe that is empty for every explicit column (`metadata`
                // never carries copies of promoted fields), so
                // `user=lower(dest_user)` degenerated to `'' = rhs` and
                // matched WRONG rows. Dispatch like `FieldFilter`: known /
                // class-split / Map-tail fields resolve to their physical
                // access; unknown fields keep the metadata-JSON fallback.
                let field_cow = self.canonicalize_field(field);
        let field = field_cow.as_ref();
                let func_sql = eval_expression_to_sql(self, function)?;
                let sql_op = comparator_to_sql(op);
                let is_resolvable = self.profile.is_known_field(field)
                    || self.profile.class_split_value_sql(field).is_some()
                    || self.resolves_to_map_key(field);
                if is_resolvable {
                    let field_expr = self.filter_field_expr(field, "String");
                    if self.field_is_numeric(field) {
                        // Never lower() a numeric column (CH Code 43); the
                        // function side stays as-is (numeric expression).
                        return Ok(format!("{} {} {}", field_expr, sql_op, func_sql));
                    }
                    if self.profile.is_uuid_field(field) {
                        // toString(UUID) is lowercase-canonical; keep the old
                        // code's lower() on the function side so an
                        // uppercase-producing RHS still matches.
                        return Ok(format!(
                            "toString({}) {} lower({})",
                            field_expr, sql_op, func_sql
                        ));
                    }
                    return match op {
                        // Raw LHS for Eq ONLY (see the where-pipe arm): a raw
                        // Ne flips invariant-violating rows from excluded to
                        // included for zero index gain.
                        Comparator::Eq => Ok(format!(
                            "{} = lower({})",
                            self.string_filter_lhs(field, &field_expr),
                            func_sql
                        )),
                        Comparator::Ne => Ok(format!(
                            "lower({}) != lower({})",
                            field_expr, func_sql
                        )),
                        _ => Ok(format!("{} {} {}", field_expr, sql_op, func_sql)),
                    };
                }
                let field_sql = self.generate_json_extract(field, "String");
                // Case-insensitive comparison for Eq/Ne
                match op {
                    Comparator::Eq | Comparator::Ne => Ok(format!(
                        "lower({}) {} lower({})",
                        field_sql, sql_op, func_sql
                    )),
                    _ => Ok(format!("{} {} {}", field_sql, sql_op, func_sql)),
                }
            }
            SearchExpr::InList {
                field,
                values,
                negated,
            } => {
                let primary = self.generate_in_list_filter(field, values, *negated)?;
                match self.legacy_clash_alias(field) {
                    Some(legacy) => Ok(join_legacy_alias(
                        primary,
                        self.generate_in_list_filter(&legacy, values, *negated)?,
                        *negated,
                    )),
                    None => Ok(primary),
                }
            }
            // NAN-4289: one flat `(a AND b AND …)` / `(a OR b OR …)` per chain.
            // Each binary node used to add a parenthesis level, so 250-1000
            // pasted `NOT f=v` terms exceeded ClickHouse's max parse depth
            // (Code 306) and the whole search failed.
            SearchExpr::And(..) => {
                let legs = chain_legs(expr, true)
                    .into_iter()
                    .map(|leg| self.generate_search_expr(leg))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(format!("({})", legs.join(" AND ")))
            }
            SearchExpr::Or(..) => {
                let legs = chain_legs(expr, false)
                    .into_iter()
                    .map(|leg| self.generate_search_expr(leg))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(format!("({})", legs.join(" OR ")))
            }
            SearchExpr::Not(inner) => {
                let inner_sql = self.generate_search_expr(inner)?;
                Ok(format!("NOT ({})", inner_sql))
            }
            SearchExpr::Group(inner) => {
                let inner_sql = self.generate_search_expr(inner)?;
                Ok(format!("({})", inner_sql))
            }
            SearchExpr::LiteralComparison { left, op, right } => {
                // Literal string comparison - e.g., "$user"="*"
                // These evaluate to a constant true/false at runtime
                // Use case-insensitive comparison for Eq/Ne with strings
                let op_sql = comparator_to_sql(op);
                match (op, right) {
                    (Comparator::Eq | Comparator::Ne, Value::String(s)) => Ok(format!(
                        "lower('{}') {} '{}'",
                        escape_string(left),
                        op_sql,
                        escape_string(&ch_lower(s))
                    )),
                    _ => {
                        let left_sql = format!("'{}'", escape_string(left));
                        let right_sql = value_to_sql(right);
                        Ok(format!("{} {} {}", left_sql, op_sql, right_sql))
                    }
                }
            }
            SearchExpr::InSubsearch {
                field,
                subsearch,
                negated,
                subsearch_dataset,
            } => self.generate_in_subsearch_filter(
                field,
                subsearch,
                *negated,
                *subsearch_dataset,
            ),
            // NAN-1580: observable-anywhere IOC term. Expands literal indicator
            // values across the full UDM observable column set (per-column index-
            // prunable equality), and for feed-sourced terms resolves the
            // indicator set from `custom_enrichment_results` via an IN-subquery.
            SearchExpr::IocMatch { values, feed, lookup } => {
                self.generate_ioc_match_filter(values, feed.as_ref(), lookup.as_ref())
            }
        }
    }

    /// SQL for the `ioc` observable-anywhere term (NAN-1580).
    ///
    /// Builds an OR of per-observable-column IN-lists — ONE predicate per
    /// observable carrying all values (`col IN ('v1','v2',…)`), not value×column
    /// equalities. A lookup-sourced term can carry tens of thousands of values;
    /// the per-value expansion blew up to ~800k OR clauses. IN on an indexed
    /// column prunes via the bloom/skip index exactly like equality (NAN-1412 /
    /// migration-132 lower-blooms + migration-119 text indexes), so ClickHouse can
    /// still skip granules per leg while the clause count collapses to one per
    /// observable (NAN-1580 P1-f):
    ///
    /// * Ingest-lowercased columns (`src_ip`, `dest_ip`, `dvc_ip`) compare RAW
    ///   (`col IN ('<lowered>',…)`) so their whole-value bloom on the raw column
    ///   prunes (CLAUDE.md QO rule #2).
    /// * Mixed-case-history columns (hashes, url/domain, dns query, email, cve,
    ///   rule/signature ids, user_id) compare via `lower(col) IN ('<lowered>',…)`,
    ///   served by the migration-132 `idx_*_lower` expression blooms.
    ///
    /// For a feed-sourced term (`ioc in threatfox("apt29")`) the values list is
    /// empty and `feed` is set: each observable column is matched via an
    /// `IN (<feed indicator subquery>)` against `custom_enrichment_results`,
    /// filtered to live IOC rows whose feed name / tags match the arg. The
    /// service layer (`build_retro_view`) ALSO resolves the concrete indicator
    /// list for the summary/list rollups; this SQL keeps the standalone term
    /// (`ioc in feed(...)` with no `| retro`) self-contained.
    fn generate_ioc_match_filter(
        &self,
        values: &[Value],
        feed: Option<&IocFeed>,
        lookup: Option<&IocLookup>,
    ) -> Result<String, SqlGenError> {
        // Feed-sourced with no concrete values: match each observable column
        // against the feed's resolved indicator set.
        if values.is_empty() {
            return match (feed, lookup) {
                (Some(f), _) => Ok(self.ioc_feed_match_filter(f)),
                // A lookup source reaching SQL generation unresolved means the
                // service layer's pre-resolution (`resolve_ioc_lookup_sources`)
                // was skipped — and an EMPTY lookup also resolves to no values.
                // Either way it matches nothing rather than scanning everything.
                (None, Some(_)) => Ok("0".to_string()),
                // No values AND no feed/lookup — a malformed/empty term.
                (None, None) => Ok("0".to_string()),
            };
        }

        // NAN-1580 (OCSF-aware): resolve the LOGICAL observable names to the
        // active profile's physical columns. UDM → src_ip…; OCSF →
        // `src_endpoint.ip`/`file.hashes.sha256`/`*_unified`; observables with no
        // column under the profile are skipped (no dead column → no CH 500).
        let observables = resolve_ioc_observables(self.profile.as_ref());

        // NAN-1590: type-scope to the columns the indicator types can actually
        // live in (ip → the 3 IP cols, etc). The full OR across ~17 columns
        // includes non-prunable `lower(text)` legs that force scans — ~4x slower
        // and, under the 10s ext-fields cap, a 500. Mixed/unknown types fall back
        // to the full set (never an empty predicate). Same lever as the retro
        // rollup; here it also speeds every normal `ioc=` search.
        let value_strs: Vec<String> = values
            .iter()
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect();
        let observables = scope_observables(&observables, &value_strs);

        // Build a single IN-list of all (lowercased, escaped) values and emit ONE
        // predicate per observable column (`col IN (…)` / `lower(col) IN (…)`)
        // rather than values×columns equalities. A lookup-sourced term can carry
        // tens of thousands of values; the per-value-per-column expansion blew up
        // to ~800k OR clauses. IN on an indexed column prunes via the bloom/skip
        // index exactly like equality, so this keeps pruning while collapsing the
        // clause count to one-per-observable.
        let in_list = values
            .iter()
            .map(|value| {
                let lowered = match value {
                    Value::String(s) => s.to_lowercase(),
                    other => other.to_string().to_lowercase(),
                };
                format!("'{}'", escape_string(&lowered))
            })
            .collect::<Vec<_>>()
            .join(", ");

        let mut clauses = Vec::new();
        for obs in &observables {
            if obs.raw {
                clauses.push(format!("{} IN ({})", obs.col_sql, in_list));
            } else {
                clauses.push(format!("lower({}) IN ({})", obs.col_sql, in_list));
            }
        }

        // No resolvable observable (degenerate profile) — never matches.
        if clauses.is_empty() {
            return Ok("0".to_string());
        }
        Ok(format!("({})", clauses.join(" OR ")))
    }

    /// Subquery-backed observable match for a feed-sourced IOC term (NAN-1580).
    /// Each observable column is compared against the indicator set pulled from
    /// `custom_enrichment_results` for the named feed (live IOC rows only).
    /// OCSF-aware: columns resolve per the active profile (NAN-1580).
    fn ioc_feed_match_filter(&self, feed: &IocFeed) -> String {
        // `self.is_clustered` (set from `DualPool::TableNames::is_clustered()` via
        // `with_cluster_routing`) routes the subquery source to the wrapper on
        // clusters; single-node emits the local table name unchanged.
        let subquery = ioc_feed_indicator_subquery(feed, self.is_clustered);
        let observables = resolve_ioc_observables(self.profile.as_ref());
        let mut clauses = Vec::new();
        for obs in &observables {
            if obs.raw {
                clauses.push(format!("{} IN ({})", obs.col_sql, subquery));
            } else {
                clauses.push(format!("lower({}) IN ({})", obs.col_sql, subquery));
            }
        }
        if clauses.is_empty() {
            return "0".to_string();
        }
        format!("({})", clauses.join(" OR "))
    }

    /// NAN-4903: `IN` / `NOT IN` on a multi-valued field is element
    /// membership — `arrayExists(x -> x IN (…), arr)`, negated as a whole for
    /// `NOT IN` (no element matches). A scalar `lower(arr) IN (…)` is a
    /// ClickHouse type error. Case-preserving arrays compare lowered elements
    /// (the bloom-indexed `arrayMap(x -> lower(x), col)` form); numeric arrays
    /// compare numbers.
    /// NAN-4943: the canonical array-field predicate over an explicit array
    /// SQL expression, for emitters outside this module (the prevalence
    /// pushdown). `None` when `field` is not an array field.
    #[doc(hidden)]
    pub fn array_field_predicate_sql(
        &self,
        field: &str,
        col_sql: &str,
        op: &Comparator,
        value: &Value,
    ) -> Result<Option<String>, SqlGenError> {
        if !(super::is_array_column(field) || self.profile.is_array_field(field)) {
            return Ok(None);
        }
        self.generate_array_field_filter_on(field, Some(col_sql), op, value).map(Some)
    }

    /// NAN-4943: [`Self::generate_array_in_list_filter`] for emitters outside
    /// this module. `None` when `field` is not an array field.
    #[doc(hidden)]
    pub fn array_in_list_sql(
        &self,
        field: &str,
        col_sql: &str,
        values: &[Value],
        negated: bool,
    ) -> Result<Option<String>, SqlGenError> {
        if !(super::is_array_column(field) || self.profile.is_array_field(field)) {
            return Ok(None);
        }
        self.generate_array_in_list_filter(field, Some(col_sql), values, negated).map(Some)
    }

    pub(super) fn generate_array_in_list_filter(
        &self,
        field: &str,
        stage_col: Option<&str>,
        values: &[Value],
        negated: bool,
    ) -> Result<String, SqlGenError> {
        let numeric = self.profile.is_numeric_field(field);
        let raw = stage_col.map(str::to_string).unwrap_or_else(|| {
            self.filter_field_expr(field, if numeric { "Float" } else { "String" })
        });
        let (arr, items): (String, Vec<String>) = if numeric {
            let mut items = Vec::with_capacity(values.len());
            for v in values {
                let n = match v {
                    Value::Number(n) => Some(*n),
                    Value::String(s) => s.trim().parse::<f64>().ok(),
                    _ => None,
                };
                match n {
                    // Render the parsed number, never raw text.
                    Some(n) if n.is_finite() => items.push(n.to_string()),
                    _ => {
                        return Err(SqlGenError::InvalidQuery(format!(
                            "numeric array field '{field}' needs numeric IN values"
                        )))
                    }
                }
            }
            (raw, items)
        } else {
            let arr = if self.profile.is_lowercased_at_ingest(field) {
                raw
            } else {
                format!("arrayMap(x -> lower(x), {raw})")
            };
            let mut items = Vec::with_capacity(values.len());
            for v in values {
                let text = match v {
                    Value::String(s) if self.profile.is_lowercased_at_ingest(field) => s.to_lowercase(),
                    Value::String(s) => ch_lower(s),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    Value::Ip(ip) => ip.to_string().to_lowercase(),
                    _ => {
                        return Err(SqlGenError::InvalidQuery(format!(
                            "unsupported IN value for array field '{field}'"
                        )))
                    }
                };
                items.push(format!("'{}'", escape_string(&text)));
            }
            (arr, items)
        };
        let exists = format!("arrayExists(x -> x IN ({}), {arr})", items.join(", "));
        Ok(if negated { format!("NOT {exists}") } else { exists })
    }

    /// Generate SQL for IN list filter (case-insensitive for strings)
    pub(super) fn generate_in_list_filter(
        &self,
        field: &str,
        values: &[Value],
        negated: bool,
    ) -> Result<String, SqlGenError> {
        // NAN-4903: OCSF multi-valued fields test elements, not the array.
        if self.profile.is_array_field(field) {
            return self.generate_array_in_list_filter(field, None, values, negated);
        }
        // NAN-5271 E: concept values (`action IN (blocked, Get)` under OCSF) OR
        // their concept predicate with the plain membership of the remaining
        // values; NOT IN negates the whole union. UDM → no concept → unchanged.
        let mut concept_preds: Vec<&'static str> = Vec::new();
        let mut rest: Vec<Value> = Vec::new();
        for v in values {
            if let Value::String(s) = v {
                if let Some(pred) = self.profile.concept_value_predicate(field, s) {
                    if !concept_preds.contains(&pred) {
                        concept_preds.push(pred);
                    }
                    continue;
                }
            }
            rest.push(v.clone());
        }
        if !concept_preds.is_empty() {
            let mut parts: Vec<String> = concept_preds.iter().map(|p| p.to_string()).collect();
            if !rest.is_empty() {
                parts.push(self.generate_in_list_filter(field, &rest, false)?);
            }
            let any = format!("({})", parts.join(" OR "));
            return Ok(if negated { format!("NOT {any}") } else { any });
        }
        if list_has_cidr(values) {
            let field_expr = self.filter_field_expr(field, "String");
            if let Some(sql) = self.cidr_in_list_predicate(field, &field_expr, values, negated, |exact| {
                self.generate_in_list_filter(field, exact, false)
            })? {
                return Ok(sql);
            }
        }

        let op = if negated { "NOT IN" } else { "IN" };

        // Check if all values are strings (for case-insensitive handling)
        let all_strings = values.iter().all(|v| matches!(v, Value::String(_)));

        // NAN-1321: OCSF class-split UDM aliases (`src_host`, `user`, …) are not
        // promoted columns, so `is_known_field` is false and they would fall to the
        // metadata-JSON branch below (`JSONExtractString(metadata, 'src_host')`) —
        // empty under OCSF. Route them through the column branch so the IN-list
        // matches the value-pick `if(...)` like the `=` filter does. UDM never
        // class-splits → gate unchanged → byte-identical.
        let is_class_split = self.profile.class_split_value_sql(field).is_some();
        // NAN-1382 (G6): a UDM verb-valued alias resolving to an enum-INT OCSF
        // column (`auth_result` → `status_id`) is neither a known field nor
        // class-split, so it fell to the metadata-JSON branch below
        // (`JSONExtractString(metadata, 'auth_result')` — silently empty under
        // OCSF). Route enum-mapped fields through the column branch and translate
        // the string verbs there. UDM has no enum-int columns → None → gate (and
        // everything below) byte-identical.
        let enum_mapping = self.profile.enum_int_mapping(field);
        // NAN-1555: an un-promoted span/metrics attribute (`http.method`) is not a
        // "known field" but resolves to the `Map` tail — route it through the
        // column branch (→ `filter_field_expr` → `attributes['http.method']`)
        // instead of the UDM `JSONExtractString(metadata, …)` spill branch below.
        // UDM/OCSF never yield `MapKey`, so the gate is byte-identical for them.
        if self.profile.is_known_field(field)
            || is_class_split
            || enum_mapping.is_some()
            || self.resolves_to_map_key(field)
        {
            // Determine the physical access expression via the active profile:
            // ExplicitColumn → escaped column, JsonPath → native `event` subcolumn
            // access (NAN-1426), Unknown → `ext.{field}` (UDM's spill). For OCSF a known field is always a
            // promoted ExplicitColumn, so this is byte-identical for UDM.
            // NAN-1321: class-split concepts resolve to the value-pick `if(...)` so
            // an IN-list filter matches the host/user/process wherever the class put
            // it (UDM unaffected → bare column).
            // NAN-4918: a numeric JSON attribute compares numerically and
            // nullable (absent / malformed never matches `IN` or `NOT IN`), and
            // its literals must be numbers.
            let numeric_json = self.field_is_numeric(field) && self.resolves_to_json_path(field);
            if numeric_json {
                if let Some(bad) = values.iter().find(|v| match v {
                    Value::Number(_) => false,
                    Value::String(s) => s.trim().parse::<f64>().map_or(true, |n| !n.is_finite()),
                    _ => true,
                }) {
                    return Err(SqlGenError::InvalidQuery(format!(
                        "numeric field '{field}' needs numeric IN values, got {bad:?}"
                    )));
                }
            }
            let field_expr = if numeric_json {
                self.filter_field_expr(field, "NullableFloat")
            } else {
                self.filter_field_expr(field, "String")
            };

            // NAN-1382 (G6): enum-int targets translate string verbs before the
            // generic string/numeric arms (which would emit `lower(<int col>)` — a
            // CH type error — or the never-matching `0` fallback).
            if let Some(mapping) = enum_mapping {
                return match mapping {
                    crate::schema::EnumIntMapping::Values(labels) => {
                        // Fixed table: every verb maps to its id (numeric strings
                        // pass through; unknown labels fail loudly).
                        let values_sql: Result<Vec<String>, SqlGenError> = values
                            .iter()
                            .map(|v| match v {
                                Value::String(s) => enum_values_literal_sql(field, labels, s),
                                _ => Ok(value_to_sql(v)),
                            })
                            .collect();
                        Ok(format!("{} {} ({})", field_expr, op, values_sql?.join(", ")))
                    }
                    crate::schema::EnumIntMapping::LabelColumn(sibling) => {
                        // Class-scoped enum: integer ids hit the int column, verbs
                        // hit the sibling label column. A mixed list ORs the two
                        // memberships (AND when negated — De Morgan).
                        let mut int_vals: Vec<String> = Vec::new();
                        let mut label_vals: Vec<String> = Vec::new();
                        for v in values {
                            match v {
                                // Parsed (not raw) so "+2"/"007" emit canonically.
                                Value::String(s) => match s.parse::<i64>() {
                                    Ok(id) => int_vals.push(id.to_string()),
                                    Err(_) => label_vals
                                        .push(format!("'{}'", escape_string(&s.to_lowercase()))),
                                },
                                _ => int_vals.push(value_to_sql(v)),
                            }
                        }
                        let mut parts: Vec<String> = Vec::new();
                        if !int_vals.is_empty() {
                            parts.push(format!("{} {} ({})", field_expr, op, int_vals.join(", ")));
                        }
                        if !label_vals.is_empty() {
                            parts.push(format!(
                                "lower({}) {} ({})",
                                escape_identifier(sibling),
                                op,
                                label_vals.join(", ")
                            ));
                        }
                        let joiner = if negated { " AND " } else { " OR " };
                        Ok(if parts.len() == 1 {
                            parts.remove(0)
                        } else {
                            format!("({})", parts.join(joiner))
                        })
                    }
                };
            }

            if self.profile.is_uuid_field(field) {
                // UUID fields: use toString() instead of lower()
                let values_sql: Vec<String> = values
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => format!("'{}'", escape_string(&s.to_lowercase())),
                        _ => value_to_sql_for_field(field, v, self.profile.as_ref()),
                    })
                    .collect();
                let values_list = values_sql.join(", ");
                Ok(format!("toString({}) {} ({})", field_expr, op, values_list))
            } else if self.field_is_numeric(field) {
                // Numeric fields: never apply lower() — convert string values to numbers
                let values_sql: Vec<String> = values
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => {
                            if s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok() {
                                s.to_string()
                            } else {
                                // Non-numeric string — use 0 as fallback (will never match)
                                "0".to_string()
                            }
                        }
                        _ => value_to_sql_for_field(field, v, self.profile.as_ref()),
                    })
                    .collect();
                let values_list = values_sql.join(", ");
                Ok(format!("{} {} ({})", field_expr, op, values_list))
            } else if self.field_is_explicit_boolean(field) {
                // P1-12 & 3.7: Promoted ExplicitColumn booleans (`Bool` on OCSF like `is_mfa`,
                // `UInt8` on UDM like `ioc_matched`/`mfa_used`) must NEVER be wrapped in
                // `lower(col)` (Code 43).
                let mut bool_lits: Vec<&'static str> = Vec::with_capacity(values.len());
                let mut all_bool_compatible = true;
                for v in values {
                    match v {
                        Value::Bool(true) => bool_lits.push("1"),
                        Value::Bool(false) => bool_lits.push("0"),
                        Value::Number(n) if *n == 1.0 => bool_lits.push("1"),
                        Value::Number(n) if *n == 0.0 => bool_lits.push("0"),
                        Value::String(s) if s.trim().eq_ignore_ascii_case("true") || s.trim() == "1" => {
                            bool_lits.push("1")
                        }
                        Value::String(s) if s.trim().eq_ignore_ascii_case("false") || s.trim() == "0" => {
                            bool_lits.push("0")
                        }
                        _ => {
                            all_bool_compatible = false;
                            break;
                        }
                    }
                }
                if all_bool_compatible {
                    Ok(format!("{} {} ({})", field_expr, op, bool_lits.join(", ")))
                } else {
                    let values_sql: Vec<String> = values
                        .iter()
                        .map(|v| match v {
                            Value::String(s) => format!("'{}'", escape_string(&ch_lower(s))),
                            Value::Bool(b) => format!("'{}'", if *b { "true" } else { "false" }),
                            _ => format!("'{}'", escape_string(&v.to_string().to_lowercase())),
                        })
                        .collect();
                    Ok(format!(
                        "lower(toString({})) {} ({})",
                        field_expr,
                        op,
                        values_sql.join(", ")
                    ))
                }
            } else if self.field_is_boolean(field) {
                // Unpromoted OCSF `boolean_t` JsonPath fields extract as `'true'`/`'false'` Strings.
                let values_sql: Vec<String> = values
                    .iter()
                    .map(|v| match v {
                        Value::Bool(true) => "'true'".to_string(),
                        Value::Bool(false) => "'false'".to_string(),
                        Value::Number(n) if *n == 1.0 => "'true'".to_string(),
                        Value::Number(n) if *n == 0.0 => "'false'".to_string(),
                        Value::String(s) if s.trim().eq_ignore_ascii_case("true") || s.trim() == "1" => {
                            "'true'".to_string()
                        }
                        Value::String(s) if s.trim().eq_ignore_ascii_case("false") || s.trim() == "0" => {
                            "'false'".to_string()
                        }
                        Value::String(s) => format!("'{}'", escape_string(&ch_lower(s))),
                        _ => format!("'{}'", escape_string(&v.to_string().to_lowercase())),
                    })
                    .collect();
                Ok(format!(
                    "lower(toString({})) {} ({})",
                    field_expr,
                    op,
                    values_sql.join(", ")
                ))
            } else if all_strings {
                // Case-insensitive membership. NAN-1634: mirror the Eq arm's
                // form selection — the literals are lowercased at emission, so
                // an ingest-lowercased column compares RAW and its bloom/set
                // index + PK analysis prune (unconditional `lower(field) IN`
                // measured 8.6x read_rows on a 7d two-IP hunt). Class-split
                // value-picks and mixed-case-history columns (dest_user,
                // hashes) resolve false and keep the `lower(...)` form.
                // Positive membership ONLY (same rule as the raw-Eq arms): a
                // raw NOT IN flips invariant-violating rows from excluded to
                // included, and no skip index prunes a negation anyway.
                let values_sql: Vec<String> = values
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => format!("'{}'", escape_string(&self.eq_literal(field, s))),
                        _ => value_to_sql_for_field(field, v, self.profile.as_ref()),
                    })
                    .collect();
                let values_list = values_sql.join(", ");
                let lhs = if !negated {
                    self.string_filter_lhs(field, &field_expr)
                } else {
                    format!("lower({})", field_expr)
                };
                let membership = format!("{} {} ({})", lhs, op, values_list);

                // NAN-2361: `IN` must mean the same thing `=` does.
                //
                // A dotless literal on a host-entity field expands to
                // `= v OR startsWith(col, 'v.')` in the Eq arm, so short names
                // match FQDNs. The IN arm had no such expansion, which made
                // `host = "ws-fin-011"` and `host IN ("ws-fin-011")` two
                // different questions. The asset dossier builds its predicate
                // as `IN (...)`, so it kept splitting one host into two assets
                // long after the `=` path was fixed.
                //
                // Only the dotless literals get a prefix leg; FQDNs are already
                // exact. Negation is De Morgan's: NOT IN AND none-of-the-prefixes.
                let prefix_legs: Vec<String> = values
                    .iter()
                    .filter_map(|value| match value {
                        Value::String(text)
                            if hostname_equality_expands(
                                self.profile.as_ref(),
                                field,
                                text,
                            ) =>
                        {
                            Some(format!(
                                "{}startsWith(lower({}), '{}.')",
                                if negated { "NOT " } else { "" },
                                field_expr,
                                escape_string(&self.eq_literal(field, text))
                            ))
                        }
                        _ => None,
                    })
                    .collect();
                if prefix_legs.is_empty() {
                    return Ok(membership);
                }
                let joiner = if negated { " AND " } else { " OR " };
                Ok(format!(
                    "({}{}{})",
                    membership,
                    joiner,
                    prefix_legs.join(joiner)
                ))
            } else {
                let any_bool_or_str = values
                    .iter()
                    .any(|v| matches!(v, Value::Bool(_) | Value::String(_)));
                if any_bool_or_str && is_text_column(field, self.profile.as_ref()) {
                    let values_sql: Vec<String> = values
                        .iter()
                        .map(|v| match v {
                            Value::String(s) => {
                                format!("'{}'", escape_string(&self.eq_literal(field, s)))
                            }
                            Value::Bool(b) => format!("'{}'", if *b { "true" } else { "false" }),
                            Value::Number(n) => {
                                if n.fract() == 0.0 {
                                    format!("'{}'", *n as i64)
                                } else {
                                    format!("'{}'", n)
                                }
                            }
                            _ => value_to_sql_for_field(field, v, self.profile.as_ref()),
                        })
                        .collect();
                    let lhs = if !negated {
                        self.string_filter_lhs(field, &field_expr)
                    } else {
                        format!("lower({})", field_expr)
                    };
                    Ok(format!("{} {} ({})", lhs, op, values_sql.join(", ")))
                } else {
                    let values_sql: Vec<String> = values
                        .iter()
                        .map(|v| value_to_sql_for_field(field, v, self.profile.as_ref()))
                        .collect();
                    let values_list = values_sql.join(", ");
                    Ok(format!("{} {} ({})", field_expr, op, values_list))
                }
            }
        } else {
            // For metadata / OCSF JSON-tail fields, extract as String.
            let json_extract = self.generate_json_extract(field, "String");
            let is_unmapped = self.is_unmapped_json_path(field);
            let elem_str = json_extract_scalar_string_sql("x", "");

            if all_strings {
                // Case-insensitive
                let values_sql: Vec<String> = values
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => format!("'{}'", escape_string(&ch_lower(s))),
                        _ => value_to_sql(v),
                    })
                    .collect();
                let values_list = values_sql.join(", ");
                let scalar_pred = format!("lower({}) {} ({})", json_extract, op, values_list);
                if is_unmapped {
                    let raw_str = format!("toString({json_extract})");
                    let elem_pred = format!("lower({elem_str}) IN ({values_list})");
                    Ok(wrap_unmapped_json_array_predicate(
                        &raw_str,
                        scalar_pred,
                        &elem_pred,
                        negated,
                    ))
                } else {
                    Ok(scalar_pred)
                }
            } else if is_unmapped || values.iter().any(|v| matches!(v, Value::Bool(_) | Value::String(_))) {
                // Stringify mixed / bool / numeric IN-list literals against a String-extracted
                // JSON expression to prevent ClickHouse `NO_COMMON_TYPE` errors, and support
                // primitive JSON-array unwrapping for `unmapped.*`.
                let values_sql: Vec<String> = values
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => format!("'{}'", escape_string(&ch_lower(s))),
                        Value::Bool(b) => format!("'{}'", if *b { "true" } else { "false" }),
                        Value::Number(n) => {
                            if n.fract() == 0.0 {
                                format!("'{}'", *n as i64)
                            } else {
                                format!("'{}'", n)
                            }
                        }
                        _ => format!("'{}'", escape_string(&v.to_string().to_lowercase())),
                    })
                    .collect();
                let values_list = values_sql.join(", ");
                let scalar_pred =
                    format!("lower(toString({})) {} ({})", json_extract, op, values_list);
                if is_unmapped {
                    let raw_str = format!("toString({json_extract})");
                    let elem_pred = format!("lower({elem_str}) IN ({values_list})");
                    Ok(wrap_unmapped_json_array_predicate(
                        &raw_str,
                        scalar_pred,
                        &elem_pred,
                        negated,
                    ))
                } else {
                    Ok(scalar_pred)
                }
            } else {
                let values_sql: Vec<String> = values.iter().map(value_to_sql).collect();
                let values_list = values_sql.join(", ");
                Ok(format!("{} {} ({})", json_extract, op, values_list))
            }
        }
    }

    /// Generate SQL for a field filter
    /// NAN-5271 E: `field = value` / `field != value` where the active profile
    /// maps the VALUE to a concept predicate on another column
    /// ([`SchemaProfile::concept_value_predicate`]). `None` for every other
    /// comparator / value shape and for profiles without concept translation.
    fn concept_value_filter(&self, field: &str, op: &Comparator, value: &Value) -> Option<String> {
        let Value::String(s) = value else { return None };
        let pred = self.profile.concept_value_predicate(field, s)?;
        match op {
            Comparator::Eq => Some(pred.to_string()),
            Comparator::Ne => Some(format!("NOT {pred}")),
            _ => None,
        }
    }

    pub(super) fn generate_field_filter(
        &self,
        field: &str,
        op: &Comparator,
        value: &Value,
    ) -> Result<String, SqlGenError> {
        // SECURITY: Validate field name format to prevent injection of function calls
        // (e.g., "version()" or "currentDatabase()") through field name positions.
        crate::query::validation::validate_field_name_format(field)
            .map_err(|e| SqlGenError::InvalidQuery(e.message))?;

        // Validate regex patterns before generating SQL
        if let Value::Regex(pattern) = value {
            validate_regex_pattern(pattern).map_err(|e| SqlGenError::InvalidQuery(e))?;
        }

        // Normalize field name (apply aliases like sourcetype -> source_type).
        // NAN-1555: profile-aware so spans keep `service_name` (not the UDM
        // `cloud_service` alias); logs byte-identical via the free alias map.
        let field_cow = self.canonicalize_field(field);
        let field = field_cow.as_ref();

        // NAN-5271 E: a UDM value that names a concept OCSF stores on another
        // column (`action=blocked` → `disposition_id`) translates to the
        // concept predicate. UDM → None → byte-identical.
        if let Some(sql) = self.concept_value_filter(field, op, value) {
            return Ok(sql);
        }

        // Splunk treats equality against CIDR notation as network membership
        // for IP fields. This must run before the known/JSON routing split so
        // OCSF UDM aliases receive the same behavior as native promoted fields.
        if let Some(sql) = self.generate_cidr_equality_filter(field, op, value)? {
            return Ok(sql);
        }

        // NAN-5271 E: a UDM alias onto a promoted Array column (OCSF `category`
        // → `http_request.url.categories`) is not a "known field" by NAME, so it
        // fell to the JSON arm and compiled `lower(<Array(String)>) = 'v'` — a
        // CH Code 43 that failed the whole search. Give it the same membership
        // semantics as the native column.
        if !self.profile.is_known_field(field)
            && self.profile.is_array_field(field)
            && matches!(
                self.profile.resolve(field),
                crate::schema::FieldResolution::ExplicitColumn(_)
                    | crate::schema::FieldResolution::JsonPath { .. }
            )
        {
            return self.generate_array_field_filter(field, op, value);
        }

        // Check if it's a UDM field (direct column) or metadata field (JSON)
        if self.profile.is_known_field(field) {
            self.generate_udm_field_filter(field, op, value)
        } else {
            self.generate_json_field_filter(field, op, value)
        }
    }

    /// Generate SQL for a filter on an `Array(String)` column (`tags`, `*_tags`).
    ///
    /// Equality is element membership (`has`), which is index/short-circuit
    /// friendly; wildcards / contains / like / starts/ends / regex fall back to
    /// `arrayExists` over a per-element predicate. Values are lowercased to match
    /// the lowercase-canonical tag convention. Numeric comparators don't apply.
    fn generate_array_field_filter(
        &self,
        field: &str,
        op: &Comparator,
        value: &Value,
    ) -> Result<String, SqlGenError> {
        self.generate_array_field_filter_on(field, None, op, value)
    }

    /// [`Self::generate_array_field_filter`] over an explicit array expression
    /// (`Some(col)`): a stage column that already holds the array — e.g. a JSON
    /// array path projected by `| table` — instead of re-deriving it.
    fn generate_array_field_filter_on(
        &self,
        field: &str,
        stage_col: Option<&str>,
        op: &Comparator,
        value: &Value,
    ) -> Result<String, SqlGenError> {
        let raw_col = stage_col
            .map(str::to_string)
            .unwrap_or_else(|| self.filter_field_expr(field, "String"));
        // NAN-4903: profile-declared arrays (OCSF promoted `Array(..)` columns and
        // JSON paths that cross an OCSF array) are case-preserving unless the
        // manifest lowers them at ingest. Membership then runs on the lowered
        // array — the exact `arrayMap(x -> lower(x), col)` expression the DDL
        // generator indexes with a bloom filter, so `has()` still prunes. UDM's
        // tag columns keep the bare form (lowercase-canonical by convention).
        let profile_array = self.profile.is_array_field(field);
        if profile_array && self.profile.is_numeric_field(field) {
            // A JSON path across an OCSF array must extract numerically
            // (`Array(Float64)`); a promoted `Array(UInt..)` column ignores the
            // hint and stays the bare column.
            let num_col = stage_col
                .map(str::to_string)
                .unwrap_or_else(|| self.filter_field_expr(field, "Float"));
            return self.generate_numeric_array_filter(field, &num_col, op, value);
        }
        let col = if profile_array && !self.profile.is_lowercased_at_ingest(field) {
            format!("arrayMap(x -> lower(x), {})", raw_col)
        } else {
            raw_col
        };

        // (per-element predicate over `x`, negate). Exact-equality short-circuits
        // to has() before this, since it's cheaper than arrayExists.
        let (elem, negate): (String, bool) = match (op, value) {
            // NAN-2361: `field=*` is an EXISTENCE test, not "match all rows".
            // It used to compile to the literal `1`, so `file.hashes.value=*`
            // became `WHERE 1` and returned every row in the window — measured
            // at 395 of 400 sampled rows carrying no hash at all. On an array
            // column, presence is a non-empty array.
            (Comparator::Eq, Value::String(s)) if s == "*" => {
                return Ok(format!("notEmpty({col})"))
            }
            (Comparator::Ne, Value::String(s)) if s == "*" => {
                return Ok(format!("empty({col})"))
            }
            (Comparator::Eq | Comparator::Ne, Value::String(s)) => {
                let negate = *op == Comparator::Ne;
                if s.contains('*') || s.contains('?') {
                    let pattern = wildcard_to_like_pattern(&ch_lower(&s));
                    (ci_like("lower(x)", &pattern, false), negate)
                } else {
                    let lit = escape_string(&if self.profile.is_lowercased_at_ingest(field) { s.to_lowercase() } else { ch_lower(s) });
                    let has = format!("has({}, '{}')", col, lit);
                    return Ok(if negate { format!("NOT {}", has) } else { has });
                }
            }
            (Comparator::Contains | Comparator::NotContains, Value::String(s)) => {
                let pattern = escape_like_pattern(&escape_string(&ch_lower(&s)));
                (
                    ci_like("lower(x)", &format!("%{pattern}%"), false),
                    *op == Comparator::NotContains,
                )
            }
            // NAN-4933: a `Like` value is already a LIKE pattern (the piped
            // `search f=adm*` lowering wrote `adm%`); running it through
            // `wildcard_to_like_pattern` again escaped the `%` into a literal
            // and matched nothing. SQL-escape only, as the scalar arm does.
            (Comparator::Like | Comparator::NotLike, Value::String(s)) => (
                ci_like("lower(x)", &escape_string(&ch_lower(s)), false),
                *op == Comparator::NotLike,
            ),
            (Comparator::StartsWith | Comparator::NotStartsWith, Value::String(s)) => (
                ci_like("lower(x)", &format!("{}%", escape_like_pattern(&escape_string(&ch_lower(s)))), false),
                *op == Comparator::NotStartsWith,
            ),
            (Comparator::EndsWith | Comparator::NotEndsWith, Value::String(s)) => (
                ci_like("lower(x)", &format!("%{}", escape_like_pattern(&escape_string(&ch_lower(s)))), false),
                *op == Comparator::NotEndsWith,
            ),
            // NAN-4943: the canonical regex classification per element. It
            // was a case-SENSITIVE `match(x, p)` against the lowered element,
            // so `/^KERB/` never matched an OCSF array element at all.
            (Comparator::Regex | Comparator::NotRegex, Value::Regex(p)) => (
                regex_predicate_sql("x", p, false)?,
                *op == Comparator::NotRegex,
            ),
            _ => {
                return Err(SqlGenError::InvalidQuery(format!(
                    "operator {:?} is not supported on array field '{}'",
                    op, field
                )))
            }
        };

        let exists = format!("arrayExists(x -> {}, {})", elem, col);
        Ok(if negate {
            format!("NOT {}", exists)
        } else {
            exists
        })
    }

    /// NAN-4903: comparisons on a numeric multi-valued field
    /// (`observables.type_id`) — element-wise, any element matching.
    fn generate_numeric_array_filter(
        &self,
        field: &str,
        col: &str,
        op: &Comparator,
        value: &Value,
    ) -> Result<String, SqlGenError> {
        let parsed = match value {
            Value::Number(n) => Some(*n),
            Value::String(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        };
        let num = match (parsed, value) {
            // Render the parsed number, never the raw text, so only a finite
            // numeric literal can reach the SQL.
            (Some(n), _) if n.is_finite() => n.to_string(),
            // NAN-2361: `field=*` is an existence test, never match-all.
            (_, Value::String(s)) if s == "*" && matches!(op, Comparator::Eq | Comparator::Ne) => {
                return Ok(if *op == Comparator::Ne {
                    format!("empty({col})")
                } else {
                    format!("notEmpty({col})")
                })
            }
            _ => {
                return Err(SqlGenError::InvalidQuery(format!(
                    "numeric array field '{}' needs a numeric value",
                    field
                )))
            }
        };
        let (cmp, negate) = match op {
            Comparator::Eq => ("=", false),
            Comparator::Ne => ("=", true),
            Comparator::Gt => (">", false),
            Comparator::Gte => (">=", false),
            Comparator::Lt => ("<", false),
            Comparator::Lte => ("<=", false),
            _ => {
                return Err(SqlGenError::InvalidQuery(format!(
                    "operator {:?} is not supported on numeric array field '{}'",
                    op, field
                )))
            }
        };
        let exists = format!("arrayExists(x -> x {} {}, {})", cmp, num, col);
        Ok(if negate { format!("NOT {}", exists) } else { exists })
    }

    /// Generate SQL for UDM field filter (direct column or ext JSON access)
    ///
    /// In the hybrid schema:
    /// - Explicit columns are accessed directly (e.g., `src_ip = '1.2.3.4'`)
    /// - Other UDM fields are accessed via the ext JSON column (e.g., `ext.ssl_hash = 'abc'`)
    fn generate_udm_field_filter(
        &self,
        field: &str,
        op: &Comparator,
        value: &Value,
    ) -> Result<String, SqlGenError> {
        // NAN-1464: Array(String) columns (`tags`, `*_tags`) use membership
        // semantics — a scalar `col = 'v'` is a ClickHouse type error that
        // silently matches nothing.
        if super::is_array_column(field) || self.profile.is_array_field(field) {
            return self.generate_array_field_filter(field, op, value);
        }

        // Profile-aware physical access: ExplicitColumn → escaped column (direct,
        // possibly dotted/promoted), JsonPath → native `event` subcolumn access
        // (OCSF tail, NAN-1426), Unknown →
        // `ext.{field}` (UDM's existing ext-JSON dot-notation, byte-identical).
        // NAN-1321: a class-split concept resolves to the value-pick `if(...)`.
        let field_expr = self.filter_field_expr(field, "String");

        // Check if the value contains wildcards (* or ?) and we're using Eq/Ne
        if let Value::String(s) = value {
            if (s.contains('*') || s.contains('?')) && matches!(op, Comparator::Eq | Comparator::Ne)
            {
                // NAN-2361: `field=*` is an EXISTENCE test, not "match all".
                // It used to compile to the literal `1`/`0`, which ignored the
                // field entirely and silently returned rows where it is absent.
                // A scalar exists when it is non-NULL and non-empty.
                if s == "*" {
                    let presence = format!("({field_expr} IS NOT NULL AND toString({field_expr}) != '')");
                    return Ok(if *op == Comparator::Eq {
                        presence
                    } else {
                        format!("NOT {presence}")
                    });
                }
                let pattern = wildcard_to_like_pattern(&ch_lower(&s));
                // NAN-1381: lowered, index-matchable form — bare `col iLike` cannot
                // use the `lower(col)` text indexes (CH matches a skip index by
                // EXPRESSION), and `lower()` never changes what iLike (already
                // case-insensitive) matches. Mirrors the Contains arm below.
                return Ok(ci_like(
                    &self.search_lowered(field, &field_expr),
                    &pattern,
                    *op != Comparator::Eq,
                ));
            }
        }

        // NAN-4918: a numeric attribute read from OCSF JSON (`vendor_risk_score`,
        // `event.risk_score`, an unpromoted integer attribute) compares through
        // the numeric extractor, as `| where` stages already do; the String
        // extractor compared `'87' > 50` as text. The predicate form is nullable:
        // an absent or malformed value is NULL and never matches (`<`, `!=`
        // included), rather than a fabricated 0. Only the comparison operators
        // switch: regex / CONTAINS / LIKE keep the String form (`match()` on a
        // Float64 is a ClickHouse type error), and existence (`=*`) and
        // wildcards returned above on it. Promoted columns ignore the hint.
        let numeric_compare = matches!(
            op,
            Comparator::Eq | Comparator::Ne | Comparator::Gt | Comparator::Gte | Comparator::Lt | Comparator::Lte
        );
        let field_expr = if numeric_compare && self.field_is_numeric(field) && self.resolves_to_json_path(field) {
            self.filter_field_expr(field, "NullableFloat")
        } else {
            field_expr
        };

        let value_sql = match value {
            Value::Regex(pattern) => format!("'{}'", escape_regex_pattern(pattern)),
            _ => value_to_sql_for_field(field, value, self.profile.as_ref()),
        };

        match op {
            Comparator::Regex => {
                // NAN-1026 Phase 2 / NAN-4943: simple regex literals lower to the
                // nPL lowercase substring match (`ci_like`, index-accelerated)
                // instead of hasToken*.
                if let Value::Regex(pattern) = value {
                    if let Some(token) = extract_simple_regex_token(pattern) {
                        // ClickHouse `lower()` semantics — see `ch_lower`.
                        let token = ch_lower(&token);
                        let escaped = escape_string(&token);
                        let like = escape_like_pattern(&escaped);
                        let lhs = self.search_lowered(field, &field_expr);
                        let full = ci_like(&lhs, &format!("%{like}%"), false);
                        // NAN-1416: a multi-token literal (`/failed login/`,
                        // `/10.0.0.52/`) can't be served by the text index —
                        // AND a longest-token guard after it (full-needle
                        // first; see the Keyword arm for the ordering
                        // rationale). Only when the lhs is the bare
                        // `lower(col)` index expression; ext/JSON targets have
                        // no index to serve the guard.
                        if self.is_plain_string_search_column(field) {
                            if let Some(guard) = longest_guard_token(&token) {
                                return Ok(format!(
                                    "{} AND {}",
                                    full,
                                    ci_like(&lhs, &format!("%{guard}%"), false)
                                ));
                            }
                        }
                        return Ok(full);
                    }
                    // Complex regex — try bloom-guard pre-filtering and pattern rewrites
                    return Ok(build_optimized_regex_sql(
                        &field_expr,
                        pattern,
                        self.is_plain_string_search_column(field),
                        false,
                    ));
                }
                Ok(format!(
                    "match({}, {})",
                    regex_subject(&field_expr, self.is_plain_string_search_column(field)),
                    value_sql
                ))
            }
            Comparator::NotRegex => {
                // NAN-1026 Phase 2: NOT iLike instead of NOT hasToken — substring-correct.
                if let Value::Regex(pattern) = value {
                    if let Some(token) = extract_simple_regex_token(pattern) {
                        let escaped = escape_string(&ch_lower(&token));
                        let like = escape_like_pattern(&escaped);
                        return Ok(ci_like(
                            &self.search_lowered(field, &field_expr),
                            &format!("%{like}%"),
                            true,
                        ));
                    }
                    // Complex regex — try pattern rewrites (bloom guard not useful for negation)
                    return Ok(build_optimized_regex_sql(
                        &field_expr,
                        pattern,
                        self.is_plain_string_search_column(field),
                        true,
                    ));
                }
                // Use match() = 0 instead of NOT match() — ClickHouse optimizer
                // mishandles NOT match() when PREWHERE contains OR conditions.
                Ok(format!(
                    "match({}, {}) = 0",
                    regex_subject(&field_expr, self.is_plain_string_search_column(field)),
                    value_sql
                ))
            }
            Comparator::Like | Comparator::NotLike => {
                // Case-insensitive. NAN-1381: lowered form so the `lower(col)` text
                // indexes apply. A literal pattern keeps the user's own `%`/`_`
                // wildcards and goes through `ci_like` (`lower(col) LIKE`); an
                // expression value keeps iLike (its case is known only at run time).
                let negate = *op == Comparator::NotLike;
                let lhs = self.search_lowered(field, &field_expr);
                Ok(match value {
                    Value::String(s) => ci_like(&lhs, &escape_string(&ch_lower(&s)), negate),
                    _ => format!("{} {}iLike {}", lhs, if negate { "NOT " } else { "" }, value_sql),
                })
            }
            Comparator::Contains => {
                // NAN-1026 Phase 2: every CONTAINS lowers to substring iLike
                // (case-insensitive, substring-correct). splitByNonAlpha indexes
                // + CH 26.4 LIKE-via-dictionary-scan provide granule pruning so
                // perf is comparable to the old hasToken* path on indexed columns,
                // and the behavior is correct for fragment matches that hasToken
                // silently dropped (`message CONTAINS "anom"` matches "anomalous";
                // `src_host CONTAINS "dc"` matches "srv-dc01"; etc.).
                if let Value::String(s) = value {
                    let lowered = ch_lower(s);
                    let escaped = escape_like_pattern(&escape_string(&lowered));
                    let lhs = self.search_lowered(field, &field_expr);
                    let full = ci_like(&lhs, &format!("%{escaped}%"), false);
                    // NAN-1416: multi-token needles bypass the text index —
                    // AND a longest-token guard after the full-needle iLike
                    // (full ∧ guard ≡ full; see the Keyword arm for the
                    // ordering rationale). Only when the lhs is the bare
                    // `lower(col)` index expression; ext/JSON targets have no
                    // index to serve the guard. Negated CONTAINS gets no guard
                    // (NOT full ≢ NOT full ∧ guard).
                    if self.is_plain_string_search_column(field) {
                        if let Some(token) = longest_guard_token(&lowered) {
                            return Ok(format!(
                                "{} AND {}",
                                full,
                                ci_like(&lhs, &format!("%{token}%"), false)
                            ));
                        }
                    }
                    Ok(full)
                } else {
                    Ok(format!(
                        "{} iLike concat('%', {}, '%')",
                        field_expr, value_sql
                    ))
                }
            }
            Comparator::NotContains => {
                // NAN-1026 Phase 2: negated CONTAINS → NOT iLike, never NOT hasToken*.
                // The hasToken path used to leak DCs through `src_host NOT CONTAINS "dc"`
                // filters when host tokens were `dc01`, not `dc`.
                if let Value::String(s) = value {
                    let escaped = escape_like_pattern(&escape_string(&ch_lower(&s)));
                    Ok(ci_like(
                        &self.search_lowered(field, &field_expr),
                        &format!("%{escaped}%"),
                        true,
                    ))
                } else {
                    Ok(format!(
                        "{} NOT iLike concat('%', {}, '%')",
                        field_expr, value_sql
                    ))
                }
            }
            Comparator::StartsWith => {
                // NAN-1160: escape_like_pattern so a literal `_`/`%` in the value is
                // matched literally, not as a LIKE wildcard (mirrors Contains:480).
                let lhs = self.search_lowered(field, &field_expr);
                // NAN-1381: lowered, index-matchable form (see Like/Contains arms).
                Ok(match value {
                    Value::String(s) => {
                        let body = format!("{}%", escape_like_pattern(&escape_string(&ch_lower(&s))));
                        ci_like(&lhs, &body, false)
                    }
                    // A column/expression value: its runtime case and charset are
                    // unknown, so keep the case-insensitive operator.
                    _ => format!("{} iLike concat(lower({}), '%')", lhs, value_sql),
                })
            }
            Comparator::NotStartsWith => {
                // NAN-1160: escape_like_pattern so a literal `_`/`%` in the value is
                // matched literally, not as a LIKE wildcard (mirrors Contains:480).
                let lhs = self.search_lowered(field, &field_expr);
                // NAN-1381: lowered, index-matchable form (see Like/Contains arms).
                Ok(match value {
                    Value::String(s) => {
                        let body = format!("{}%", escape_like_pattern(&escape_string(&ch_lower(&s))));
                        ci_like(&lhs, &body, true)
                    }
                    // A column/expression value: its runtime case and charset are
                    // unknown, so keep the case-insensitive operator.
                    _ => format!("{} NOT iLike concat(lower({}), '%')", lhs, value_sql),
                })
            }
            Comparator::EndsWith => {
                // NAN-1160: escape_like_pattern so a literal `_`/`%` in the value is
                // matched literally, not as a LIKE wildcard (mirrors Contains:480).
                let lhs = self.search_lowered(field, &field_expr);
                // NAN-1381: lowered, index-matchable form (see Like/Contains arms).
                Ok(match value {
                    Value::String(s) => {
                        let body = format!("%{}", escape_like_pattern(&escape_string(&ch_lower(&s))));
                        ci_like(&lhs, &body, false)
                    }
                    // A column/expression value: its runtime case and charset are
                    // unknown, so keep the case-insensitive operator.
                    _ => format!("{} iLike concat('%', lower({}))", lhs, value_sql),
                })
            }
            Comparator::NotEndsWith => {
                // NAN-1160: escape_like_pattern so a literal `_`/`%` in the value is
                // matched literally, not as a LIKE wildcard (mirrors Contains:480).
                let lhs = self.search_lowered(field, &field_expr);
                // NAN-1381: lowered, index-matchable form (see Like/Contains arms).
                Ok(match value {
                    Value::String(s) => {
                        let body = format!("%{}", escape_like_pattern(&escape_string(&ch_lower(&s))));
                        ci_like(&lhs, &body, true)
                    }
                    // A column/expression value: its runtime case and charset are
                    // unknown, so keep the case-insensitive operator.
                    _ => format!("{} NOT iLike concat('%', lower({}))", lhs, value_sql),
                })
            }
            Comparator::Eq | Comparator::Ne => {
                let sql_op = comparator_to_sql(op);

                // For numeric UDM fields, never apply lower() - compare as numbers
                // (NAN-1534: also the active dataset's numeric columns, e.g. duration_ns).
                if self.field_is_numeric(field) {
                    match value {
                        Value::String(s) => {
                            // Convert string to number for comparison (handles drilldown from UI)
                            // Use toInt64OrZero for safe conversion of potentially non-numeric strings
                            if s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok() {
                                if *op == Comparator::Ne && self.resolves_to_json_path(field) {
                                    Ok(format!("coalesce(({} {} {}), 1)", field_expr, sql_op, s))
                                } else {
                                    Ok(format!("{} {} {}", field_expr, sql_op, s))
                                }
                            } else if let Some(mapping) = self.profile.enum_int_mapping(field) {
                                // NAN-1382 (G6): a verb on a NATIVE enum-int column
                                // (`status_id="failure"`, `severity_id="high"`) translates
                                // via the manifest enum metadata instead of the dead
                                // `toString(<int>) = 'verb'` fallback (which matches 0
                                // rows). Fixed table → indexed int compare (loud error on
                                // an unknown label); class-scoped (activity_id) → sibling
                                // label String column. UDM has no enum-int columns → None
                                // → byte-identical.
                                match mapping {
                                    crate::schema::EnumIntMapping::Values(labels) => {
                                        Ok(format!(
                                            "{} {} {}",
                                            field_expr,
                                            sql_op,
                                            enum_values_literal_sql(field, labels, s)?
                                        ))
                                    }
                                    crate::schema::EnumIntMapping::LabelColumn(sibling) => {
                                        Ok(format!(
                                            "lower({}) {} '{}'",
                                            escape_identifier(sibling),
                                            sql_op,
                                            escape_string(&s.to_lowercase())
                                        ))
                                    }
                                }
                            } else {
                                // Non-numeric string on numeric field - use toString for comparison
                                Ok(format!(
                                    "toString({}) {} '{}'",
                                    field_expr,
                                    sql_op,
                                    escape_string(s)
                                ))
                            }
                        }
                        _ => {
                            if *op == Comparator::Ne && self.resolves_to_json_path(field) {
                                Ok(format!(
                                    "coalesce(({} {} {}), 1)",
                                    field_expr, sql_op, value_sql
                                ))
                            } else {
                                Ok(format!("{} {} {}", field_expr, sql_op, value_sql))
                            }
                        }
                    }
                } else if self.field_is_explicit_boolean(field) {
                    // P1-12 & 3.7: Promoted ExplicitColumn booleans (OCSF `Bool` like `is_mfa`,
                    // UDM `UInt8` like `mfa_used`/`ioc_matched`) must NEVER be wrapped in
                    // `lower(col)` (Code 43). Match `true`/`"true"`/`1` and `false`/`"false"`/`0`.
                    match value {
                        Value::Bool(b) => {
                            Ok(format!("{} {} {}", field_expr, sql_op, if *b { 1 } else { 0 }))
                        }
                        Value::String(s) => {
                            let trimmed = s.trim();
                            if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
                                Ok(format!("{} {} 1", field_expr, sql_op))
                            } else if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
                                Ok(format!("{} {} 0", field_expr, sql_op))
                            } else {
                                Ok(format!(
                                    "lower(toString({})) {} '{}'",
                                    field_expr,
                                    sql_op,
                                    escape_string(&ch_lower(s))
                                ))
                            }
                        }
                        _ => Ok(format!("{} {} {}", field_expr, sql_op, value_sql)),
                    }
                } else if self.field_is_boolean(field) {
                    // Unpromoted OCSF `boolean_t` JsonPath fields extract as `'true'`/`'false'` Strings.
                    match value {
                        Value::Bool(b) => Ok(format!(
                            "lower(toString({})) {} '{}'",
                            field_expr,
                            sql_op,
                            if *b { "true" } else { "false" }
                        )),
                        Value::Number(n) if *n == 1.0 => {
                            Ok(format!("lower(toString({})) {} 'true'", field_expr, sql_op))
                        }
                        Value::Number(n) if *n == 0.0 => {
                            Ok(format!("lower(toString({})) {} 'false'", field_expr, sql_op))
                        }
                        Value::String(s) => {
                            let trimmed = s.trim();
                            let lit = if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
                                "true".to_string()
                            } else if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
                                "false".to_string()
                            } else {
                                escape_string(&ch_lower(s))
                            };
                            Ok(format!("lower(toString({})) {} '{}'", field_expr, sql_op, lit))
                        }
                        _ => Ok(format!(
                            "lower(toString({})) {} '{}'",
                            field_expr,
                            sql_op,
                            escape_string(&value.to_string().to_lowercase())
                        )),
                    }
                } else if self.profile.is_uuid_field(field) {
                    // UUID fields: compare via toString() — lower() doesn't work on UUID type
                    match value {
                        Value::String(s) => Ok(format!(
                            "toString({}) {} '{}'",
                            field_expr,
                            sql_op,
                            escape_string(&s.to_lowercase())
                        )),
                        _ => Ok(format!("{} {} {}", field_expr, sql_op, value_sql)),
                    }
                } else {
                    // Case-insensitive string comparison for text fields
                    match value {
                        Value::String(s) => {
                            let escaped_lower = escape_string(&self.eq_literal(field, s));

                            // Hostname expansion: for host-entity fields without dots,
                            // match both exact and FQDN variants (e.g., "workstation"
                            // matches "workstation.corp.local"). Driven by the active
                            // profile's entity classification so OCSF promoted host
                            // columns (e.g. `src_endpoint.hostname`) expand too — for
                            // UDM these are exactly the host-entity columns.
                            // Single source of truth, shared with the IN arm
                            // (see the helper).
                            let expands =
                                hostname_equality_expands(self.profile.as_ref(), field, s);
                            if expands && *op == Comparator::Eq {
                                // Expand: exact match OR starts with "value."
                                Ok(format!(
                                    "(lower({}) = '{}' OR startsWith(lower({}), '{}.'))",
                                    field_expr, escaped_lower, field_expr, escaped_lower
                                ))
                            } else if expands && *op == Comparator::Ne {
                                // Negated: NOT exact AND NOT starts with "value."
                                Ok(format!(
                                    "(lower({}) != '{}' AND NOT startsWith(lower({}), '{}.'))",
                                    field_expr, escaped_lower, field_expr, escaped_lower
                                ))
                            } else if *op == Comparator::Eq
                                && self.is_resolved_lowercased_at_ingest(field)
                            {
                                // For fields normalized to lowercase at ingest, skip lower() wrapper
                                // This allows efficient index usage (set indexes, bloom filters).
                                // Judged on the profile-RESOLVED column so OCSF UDM-aliases
                                // (src_ip → src_endpoint.ip) keep their bloom pruning now that
                                // the raw-form PREWHERE duplicate is gone (NAN-1412).
                                // Eq ONLY: for Eq the raw form is row-identical to the
                                // lower() form while the ingest-lowercase invariant holds;
                                // for Ne it is not (an uppercase row flips from excluded to
                                // included), and a bloom can never prune a negation anyway —
                                // Ne falls through to the lower() form (NAN-1643).
                                Ok(format!("{} {} '{}'", field_expr, sql_op, escaped_lower))
                            } else {
                                Ok(format!(
                                    "lower({}) {} '{}'",
                                    field_expr, sql_op, escaped_lower
                                ))
                            }
                        }
                        Value::Bool(b) => {
                            let bool_str = if *b { "true" } else { "false" };
                            if *op == Comparator::Eq
                                && self.is_resolved_lowercased_at_ingest(field)
                            {
                                Ok(format!("{} {} '{}'", field_expr, sql_op, bool_str))
                            } else {
                                Ok(format!("lower({}) {} '{}'", field_expr, sql_op, bool_str))
                            }
                        }
                        _ => Ok(format!("{} {} {}", field_expr, sql_op, value_sql)),
                    }
                }
            }
            _ => {
                // Numeric comparisons (Gt, Lt, Gte, Lte) - no case handling needed
                let sql_op = comparator_to_sql(op);
                // NAN-4276: `value_to_sql_for_field` quotes a number for a
                // String column, which made `status>1000` a lexicographic
                // compare ('500' > '1000'). Compare the column's numeric value
                // instead; non-numeric text gives NULL (excluded).
                if matches!(value, Value::Number(_))
                    && !self.field_is_numeric(field)
                    && is_text_column(field, self.profile.as_ref())
                    && matches!(
                        self.profile.field_type(field),
                        Some(crate::schema::FieldType::String | crate::schema::FieldType::IpAddress)
                    )
                {
                    return Ok(format!(
                        "toFloat64OrNull(toString({})) {} {}",
                        field_expr,
                        sql_op,
                        value_to_sql(value)
                    ));
                }
                Ok(format!("{} {} {}", field_expr, sql_op, value_sql))
            }
        }
    }

    /// Generate SQL for extended/metadata field filter
    ///
    /// By default, searches the `ext` JSON column where parser-defined queryable fields live.
    /// Use `metadata_field` or `metadata.field` prefix to search the metadata column instead.
    fn generate_json_field_filter(
        &self,
        field: &str,
        op: &Comparator,
        value: &Value,
    ) -> Result<String, SqlGenError> {
        // Check for explicit metadata column targeting via prefix.
        // 3.5: Under OCSF, `metadata.*` is an OCSF schema object (`metadata.log_provider`,
        // `metadata.product.name`, `metadata.uid`, ...) — NEVER strip `"metadata."` before
        // calling `self.profile.resolve`.
        let is_ocsf = self.profile.id() == crate::schema::SchemaId::Ocsf;
        let (use_metadata, field_path) = if !is_ocsf {
            if let Some(stripped) = field.strip_prefix("metadata_") {
                (true, stripped.to_string())
            } else if let Some(stripped) = field.strip_prefix("metadata.") {
                (true, stripped.to_string())
            } else {
                (false, field.to_string())
            }
        } else if let Some(stripped) = field.strip_prefix("metadata_") {
            (true, stripped.to_string())
        } else {
            (false, field.to_string())
        };

        // Generate field expression: ext.field or JSONExtract for metadata.
        // NAN-1383: the suffix interpolates into `JSONExtract{suffix}` and the
        // typed extractor for Float64 is `JSONExtractFloat` (there is NO
        // `JSONExtractFloat64` in ClickHouse — emitting it 400s with
        // UNKNOWN_FUNCTION on every numeric comparison routed through JSON
        // extraction: metadata.* under both profiles, unmapped `event` tail
        // fields under OCSF).
        // P1-12: For `Value::Bool(_)`, extract as `"String"` so `lower(toString(x)) = 'true'`
        // matches BOTH JSON booleans (`true`) and JSON strings (`"true"`/`"TRUE"`) symmetrically
        // across ClickHouse, post-processing, and nano-spool.
        let json_type = match value {
            // NAN-4918: an OCSF JSON attribute (`event.risk_score`) compares
            // nullable so an absent / malformed value never matches; the
            // metadata JSONExtract and UDM `ext` forms keep `Float`.
            Value::Number(_) if !use_metadata && self.resolves_to_json_path(&field_path) => "NullableFloat",
            Value::Number(_) => "Float",
            Value::Bool(_) => "String",
            _ => "String",
        };
        let field_expr = if use_metadata {
            // Use JSONExtract for metadata column access
            self.generate_json_extract(&field_path, json_type)
        } else {
            // Profile-aware spill access. For UDM the profile returns Unknown →
            // `ext.{field}` (byte-identical to the prior native-dot-notation). For
            // OCSF an unpromoted tail field resolves to JsonPath → native `event`
            // subcolumn access (NAN-1426). NAN-1321: OCSF UDM-semantic
            // aliases (`src_host`, `user`, …) are not promoted columns so they reach
            // THIS path; `filter_field_expr` resolves the class-split ones to the
            // value-pick `if(...)` so `src_host="ws-01"` matches device.hostname too.
            self.filter_field_expr(&field_path, json_type)
        };
        let is_unmapped_json = !use_metadata && self.is_unmapped_json_path(&field_path);
        let elem_str = json_extract_scalar_string_sql("x", "");

        // String/pattern comparisons compare against toString(field) so a missing ext key
        // (JSON null) becomes '' rather than NULL. Otherwise a negated match (`NOT iLike`,
        // `!=`, or an outer `NOT (... iLike ...)`) evaluates `NOT NULL` = NULL and silently
        // drops every row where the key is absent — e.g. `NOT integrity_level CONTAINS "x"`
        // returned only the rows that HAVE the field. The post-pipe `| where` path already
        // does this. Numeric comparisons keep the raw field (toString would break them), and
        // build_optimized_regex_sql is passed the raw field_expr (it wraps internally). NAN-1161.
        let field_str = format!("toString({})", field_expr);

        // NAN-1381: when the field resolves to a plain non-null String column
        // (class-split unified, or a promoted String column reached via a UDM
        // alias) the toString guard is a pure pessimization: ClickHouse matches
        // a skip index by EXPRESSION, so `toString(col)` orphans every
        // `lower(col)` text/bloom index (600/600 granules read vs 55/600 via
        // idx_user_unified_words on a `user CONTAINS` probe, local CH) while
        // being a semantic no-op on a non-Nullable String column — the NAN-1161
        // missing-key concern cannot apply, the column always exists. The
        // case-insensitive pattern arms (iLike / wildcard / simple-regex /
        // prefix / suffix) therefore use `lower(col)` — the exact index
        // expression — for these targets. Case-SENSITIVE arms (full `match()`)
        // and ext/JSON/metadata targets keep `field_str` untouched.
        let plain_string_target =
            !use_metadata && self.resolves_to_plain_string_column(&field_path);
        let pattern_expr = if plain_string_target {
            format!("lower({})", field_expr)
        } else {
            field_str.clone()
        };

        // Check if the value contains wildcards (* or ?) and we're using Eq/Ne
        if let Value::String(s) = value {
            if (s.contains('*') || s.contains('?')) && matches!(op, Comparator::Eq | Comparator::Ne)
            {
                // NAN-2361: `field=*` is an EXISTENCE test, not "match all".
                // It used to compile to the literal `1`/`0`, which ignored the
                // field entirely and silently returned rows where it is absent.
                // A scalar exists when it is non-NULL and non-empty.
                if s == "*" {
                    let native_field = if use_metadata {
                        format!("metadata.{field_path}")
                    } else {
                        field_path.clone()
                    };
                    let native_presence = match self.profile.resolve(&native_field) {
                        crate::schema::FieldResolution::JsonPath { col, path } => {
                            Some(json_tail_access_sql(&col, &path, "Presence"))
                        }
                        _ => None,
                    };
                    let presence = if let Some(native) = native_presence {
                        native
                    } else if use_metadata {
                        let path = field_path
                            .split('.')
                            .map(|part| format!("'{}'", escape_string(part)))
                            .collect::<Vec<_>>()
                            .join(", ");
                        let kind = format!("JSONType(metadata, {path})");
                        // A typed string extractor loses present numbers/booleans.
                        // Missing/null and empty strings/arrays are absent; zero
                        // and false are values. Inspect the type before testing
                        // emptiness so each branch keeps its native semantics.
                        format!(
                            "multiIf({kind} = 'Null', 0, {kind} = 'String', notEmpty(JSONExtractString(metadata, {path})), {kind} = 'Array', JSONLength(metadata, {path}) > 0, 1)"
                        )
                    } else {
                        format!("({field_expr} IS NOT NULL AND toJSONString({field_expr}) NOT IN ('\"\"', '[]'))")
                    };
                    return Ok(if *op == Comparator::Eq {
                        presence
                    } else {
                        format!("NOT {presence}")
                    });
                }
                let pattern = wildcard_to_like_pattern(&ch_lower(&s));
                let negate = *op != Comparator::Eq;
                let scalar_pred = ci_like(&pattern_expr, &pattern, negate);
                if is_unmapped_json {
                    let elem_pred = ci_like(&elem_str, &pattern, false);
                    return Ok(wrap_unmapped_json_array_predicate(
                        &field_str,
                        scalar_pred,
                        &elem_pred,
                        negate,
                    ));
                }
                return Ok(scalar_pred);
            }
        }

        // NAN-1161: string/pattern arms compare `pattern_expr` (= toString(field_expr), or
        // lower(col) for plain String columns — see the bindings above) so a missing ext key
        // reads as '' not NULL. build_optimized_regex_sql gets the raw field_expr (it wraps
        // internally); the numeric arm stays raw.
        match op {
            Comparator::Regex => {
                // For simple patterns (no regex metacharacters), use substring iLike.
                if let Value::Regex(pattern) = value {
                    let scalar_pred = if let Some(token) = extract_simple_regex_token(pattern) {
                        // NAN-1160: substring iLike, not hasTokenCaseInsensitive. hasToken
                        // matches whole tokens only (`dc` never matches `dc01`) and ext is
                        // native JSON with no token index (idx_ext_text dropped, migration 118),
                        // so hasToken under-matched AND bought no acceleration.
                        let like = escape_like_pattern(&escape_string(&ch_lower(&token)));
                        ci_like(&pattern_expr, &format!("%{like}%"), false)
                    } else {
                        // Complex regex — try bloom filter pre-filtering and pattern rewrites
                        build_optimized_regex_sql(
                            &field_expr,
                            pattern,
                            plain_string_target,
                            false,
                        )
                    };
                    if is_unmapped_json {
                        let elem_pred = regex_predicate_sql(&elem_str, pattern, false)?;
                        return Ok(wrap_unmapped_json_array_predicate(
                            &field_str,
                            scalar_pred,
                            &elem_pred,
                            false,
                        ));
                    }
                    return Ok(scalar_pred);
                }
                Ok(format!("match({}, {})", field_str, value_to_sql(value)))
            }
            Comparator::NotRegex => {
                // For simple patterns, use substring NOT iLike (see Regex above, NAN-1160).
                if let Value::Regex(pattern) = value {
                    let scalar_pred = if let Some(token) = extract_simple_regex_token(pattern) {
                        let like = escape_like_pattern(&escape_string(&ch_lower(&token)));
                        ci_like(&pattern_expr, &format!("%{like}%"), true)
                    } else {
                        // Complex regex — try pattern rewrites
                        build_optimized_regex_sql(
                            &field_expr,
                            pattern,
                            plain_string_target,
                            true,
                        )
                    };
                    if is_unmapped_json {
                        let elem_pred = regex_predicate_sql(&elem_str, pattern, false)?;
                        return Ok(wrap_unmapped_json_array_predicate(
                            &field_str,
                            scalar_pred,
                            &elem_pred,
                            true,
                        ));
                    }
                    return Ok(scalar_pred);
                }
                Ok(format!(
                    "match({}, {}) = 0",
                    field_str,
                    value_to_sql(value)
                ))
            }
            Comparator::Like | Comparator::NotLike => {
                let negate = *op == Comparator::NotLike;
                match value {
                    // Literal: `ci_like` wraps a non-lowered `pattern_expr`
                    // (`toString(ext.x)`) in lower() itself.
                    Value::String(s) => {
                        let escaped = escape_string(&ch_lower(&s));
                        let scalar_pred = ci_like(&pattern_expr, &escaped, negate);
                        if is_unmapped_json {
                            let elem_pred = ci_like(&elem_str, &escaped, false);
                            Ok(wrap_unmapped_json_array_predicate(
                                &field_str,
                                scalar_pred,
                                &elem_pred,
                                negate,
                            ))
                        } else {
                            Ok(scalar_pred)
                        }
                    }
                    _ => Ok(format!(
                        "{} {}iLike {}",
                        pattern_expr,
                        if negate { "NOT " } else { "" },
                        value_to_sql(value)
                    )),
                }
            }
            Comparator::Contains => {
                if let Value::String(s) = value {
                    // NAN-1160: always substring iLike, never hasTokenCaseInsensitive. hasToken
                    // matched whole tokens only (`medi` never matches `Medium`) and ext is native
                    // JSON with no token index (idx_ext_text dropped, migration 118) — wrong AND
                    // no faster. Mirrors the UDM Contains path.
                    let escaped = escape_like_pattern(&escape_string(&ch_lower(&s)));
                    let pat = format!("%{escaped}%");
                    let scalar_pred = ci_like(&pattern_expr, &pat, false);
                    if is_unmapped_json {
                        let elem_pred = ci_like(&elem_str, &pat, false);
                        Ok(wrap_unmapped_json_array_predicate(
                            &field_str,
                            scalar_pred,
                            &elem_pred,
                            false,
                        ))
                    } else {
                        Ok(scalar_pred)
                    }
                } else {
                    Ok(format!(
                        "{} iLike concat('%', {}, '%')",
                        pattern_expr,
                        value_to_sql(value)
                    ))
                }
            }
            Comparator::NotContains => {
                if let Value::String(s) = value {
                    // NAN-1160: NOT iLike, never NOT hasTokenCaseInsensitive — the token form
                    // leaked sub-token matches through the exclusion (e.g. `NOT CONTAINS "medi"`
                    // failed to exclude `Medium`).
                    let escaped = escape_like_pattern(&escape_string(&ch_lower(&s)));
                    let pat = format!("%{escaped}%");
                    let scalar_pred = ci_like(&pattern_expr, &pat, true);
                    if is_unmapped_json {
                        let elem_pred = ci_like(&elem_str, &pat, false);
                        Ok(wrap_unmapped_json_array_predicate(
                            &field_str,
                            scalar_pred,
                            &elem_pred,
                            true,
                        ))
                    } else {
                        Ok(scalar_pred)
                    }
                } else {
                    Ok(format!(
                        "{} NOT iLike concat('%', {}, '%')",
                        pattern_expr,
                        value_to_sql(value)
                    ))
                }
            }
            Comparator::StartsWith => {
                // NAN-1160: escape_like_pattern so a literal `_`/`%` in the value is
                // matched literally, not as a LIKE wildcard (mirrors Contains:480).
                match value {
                    Value::String(s) => {
                        let body = format!("{}%", escape_like_pattern(&escape_string(&ch_lower(&s))));
                        let scalar_pred = ci_like(&pattern_expr, &body, false);
                        if is_unmapped_json {
                            let elem_pred = ci_like(&elem_str, &body, false);
                            Ok(wrap_unmapped_json_array_predicate(
                                &field_str,
                                scalar_pred,
                                &elem_pred,
                                false,
                            ))
                        } else {
                            Ok(scalar_pred)
                        }
                    }
                    _ => Ok(format!("{} iLike concat(lower({}), '%')", pattern_expr, value_to_sql(value))),
                }
            }
            Comparator::NotStartsWith => {
                // NAN-1160: escape_like_pattern so a literal `_`/`%` in the value is
                // matched literally, not as a LIKE wildcard (mirrors Contains:480).
                match value {
                    Value::String(s) => {
                        let body = format!("{}%", escape_like_pattern(&escape_string(&ch_lower(&s))));
                        let scalar_pred = ci_like(&pattern_expr, &body, true);
                        if is_unmapped_json {
                            let elem_pred = ci_like(&elem_str, &body, false);
                            Ok(wrap_unmapped_json_array_predicate(
                                &field_str,
                                scalar_pred,
                                &elem_pred,
                                true,
                            ))
                        } else {
                            Ok(scalar_pred)
                        }
                    }
                    _ => Ok(format!("{} NOT iLike concat(lower({}), '%')", pattern_expr, value_to_sql(value))),
                }
            }
            Comparator::EndsWith => {
                // NAN-1160: escape_like_pattern so a literal `_`/`%` in the value is
                // matched literally, not as a LIKE wildcard (mirrors Contains:480).
                match value {
                    Value::String(s) => {
                        let body = format!("%{}", escape_like_pattern(&escape_string(&ch_lower(&s))));
                        let scalar_pred = ci_like(&pattern_expr, &body, false);
                        if is_unmapped_json {
                            let elem_pred = ci_like(&elem_str, &body, false);
                            Ok(wrap_unmapped_json_array_predicate(
                                &field_str,
                                scalar_pred,
                                &elem_pred,
                                false,
                            ))
                        } else {
                            Ok(scalar_pred)
                        }
                    }
                    _ => Ok(format!("{} iLike concat('%', lower({}))", pattern_expr, value_to_sql(value))),
                }
            }
            Comparator::NotEndsWith => {
                // NAN-1160: escape_like_pattern so a literal `_`/`%` in the value is
                // matched literally, not as a LIKE wildcard (mirrors Contains:480).
                match value {
                    Value::String(s) => {
                        let body = format!("%{}", escape_like_pattern(&escape_string(&ch_lower(&s))));
                        let scalar_pred = ci_like(&pattern_expr, &body, true);
                        if is_unmapped_json {
                            let elem_pred = ci_like(&elem_str, &body, false);
                            Ok(wrap_unmapped_json_array_predicate(
                                &field_str,
                                scalar_pred,
                                &elem_pred,
                                true,
                            ))
                        } else {
                            Ok(scalar_pred)
                        }
                    }
                    _ => Ok(format!("{} NOT iLike concat('%', lower({}))", pattern_expr, value_to_sql(value))),
                }
            }
            Comparator::Eq | Comparator::Ne => {
                // Case-insensitive string comparison. NAN-1161: lower(toString(field)) so a
                // missing key compares as '' — `field != "x"` keeps absent-key rows (NULL != x
                // would drop them).
                let sql_op = comparator_to_sql(op);
                // NAN-1382 (G6): a UDM verb-valued alias whose resolved OCSF column is
                // an enum-encoded INT (`auth_result` → `status_id` UInt32) cannot be
                // string-compared — `lower(toString(status_id)) = 'failure'` matches 0
                // rows against 127k `status_id = 2` rows. Translate the verb via the
                // manifest enum metadata: a fixed label table compares the indexed int
                // (`status_id = 2`); a class-scoped enum (activity_id, whose int
                // meaning depends on class_uid) compares the sibling label String
                // column instead (`lower(activity) = 'logon'`). Numeric strings pass
                // through as the id; an unknown label on a fixed table fails LOUDLY.
                // UDM returns no mapping (verbs are String columns) → byte-identical.
                if !use_metadata {
                    if let (Value::String(s), Some(mapping)) =
                        (value, self.profile.enum_int_mapping(&field_path))
                    {
                        return match mapping {
                            crate::schema::EnumIntMapping::Values(labels) => Ok(format!(
                                "{} {} {}",
                                field_expr,
                                sql_op,
                                enum_values_literal_sql(&field_path, labels, s)?
                            )),
                            crate::schema::EnumIntMapping::LabelColumn(sibling) => {
                                if let Ok(id) = s.parse::<i64>() {
                                    // The integer id targets the int column directly
                                    // (parsed, so "+2"/"007" emit canonically).
                                    Ok(format!("{} {} {}", field_expr, sql_op, id))
                                } else {
                                    Ok(format!(
                                        "lower({}) {} '{}'",
                                        escape_identifier(sibling),
                                        sql_op,
                                        escape_string(&s.to_lowercase())
                                    ))
                                }
                            }
                        };
                    }
                }
                match value {
                    // NAN-1333: a class-split concept resolves to its INDEXED unified
                    // column (`<field>_unified`), a plain non-null String/LowCardinality
                    // column. The `toString` wrapper that NAN-1161 adds for ext/JSON-null
                    // safety ORPHANS the `lower(<col>)` text index here (CH matches a skip
                    // index by EXPRESSION) → full scan. Drop it for class-split fields so
                    // `lower(<col>_unified) = v` matches the words index and prunes
                    // (640/640 → 294/640 on local CH). toString on a real String column is
                    // a semantic no-op, and the column is NOT NULL (MATERIALIZED ''), so the
                    // NAN-1161 absent-key concern does not apply. UDM never class-splits →
                    // this branch is OCSF-only → UDM byte-identical.
                    // NAN-1381 broadened the guard from class-split-only to every plain
                    // non-null String target (a UDM alias resolving to a promoted String
                    // column gets the same index-preserving form).
                    // NAN-1412: when the resolved column is lowercase-normalized at
                    // ingest (src_endpoint.ip & co.), drop the lower() wrapper entirely —
                    // those columns carry RAW-expression bloom indexes, which
                    // `lower(col) =` orphans. Pre-NAN-1412 the explicit-PREWHERE
                    // duplicate carried the raw form (resolved inside
                    // `extract_prewhere_conditions`) and rescued the pruning; with the
                    // single WHERE this is the only emission (EXPLAIN-verified:
                    // idx_src_endpoint_ip 553→88 granules). Class-split concepts are
                    // excluded by the helper and keep the lower() form their
                    // `lower(<col>_unified)` text index serves.
                    // Eq ONLY: for Eq the raw form is row-identical to the old
                    // PREWHERE(raw) ∧ WHERE(lower) conjunction even against
                    // invariant-violating data; for Ne it is not (an uppercase row
                    // flips from excluded to included), and a bloom can never prune
                    // a negation anyway — keep Ne on the lower() form.
                    Value::String(s)
                        if plain_string_target
                            && *op == Comparator::Eq
                            && self.is_resolved_lowercased_at_ingest(&field_path) =>
                    {
                        Ok(format!(
                            "{} {} '{}'",
                            field_expr,
                            sql_op,
                            escape_string(&self.eq_literal(&field_path, s))
                        ))
                    }
                    Value::String(s) if plain_string_target => Ok(format!(
                        "lower({}) {} '{}'",
                        field_expr,
                        sql_op,
                        escape_string(&self.eq_literal(&field_path, s))
                    )),
                    Value::String(s)
                        if !use_metadata && self.field_is_explicit_boolean(&field_path) =>
                    {
                        let trimmed = s.trim();
                        if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
                            Ok(format!("{} {} 1", field_expr, sql_op))
                        } else if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
                            Ok(format!("{} {} 0", field_expr, sql_op))
                        } else {
                            Ok(format!(
                                "lower(toString({})) {} '{}'",
                                field_expr,
                                sql_op,
                                escape_string(&ch_lower(s))
                            ))
                        }
                    }
                    Value::String(s) => {
                        let lit = escape_string(&ch_lower(s));
                        let scalar_pred = format!("lower({}) {} '{}'", field_str, sql_op, lit);
                        if is_unmapped_json {
                            let elem_pred = format!("lower({elem_str}) = '{lit}'");
                            Ok(wrap_unmapped_json_array_predicate(
                                &field_str,
                                scalar_pred,
                                &elem_pred,
                                *op == Comparator::Ne,
                            ))
                        } else {
                            Ok(scalar_pred)
                        }
                    }
                    Value::Bool(b) => {
                        if !use_metadata && self.field_is_explicit_boolean(&field_path) {
                            Ok(format!("{} {} {}", field_expr, sql_op, if *b { 1 } else { 0 }))
                        } else {
                            let lit = if *b { "true" } else { "false" };
                            let scalar_pred = format!("lower({}) {} '{}'", field_str, sql_op, lit);
                            if is_unmapped_json {
                                let elem_pred = format!("lower({elem_str}) = '{lit}'");
                                Ok(wrap_unmapped_json_array_predicate(
                                    &field_str,
                                    scalar_pred,
                                    &elem_pred,
                                    *op == Comparator::Ne,
                                ))
                            } else {
                                Ok(scalar_pred)
                            }
                        }
                    }
                    Value::Number(_) if is_unmapped_json => {
                        let val_sql = value_to_sql(value);
                        let scalar_pred = format!("({} {} {})", field_expr, sql_op, val_sql);
                        let raw_str = format!("toString({})", self.filter_field_expr(&field_path, "String"));
                        let elem_pred =
                            format!("accurateCastOrNull({elem_str}, 'Float64') = {val_sql}");
                        if *op == Comparator::Ne {
                            Ok(format!(
                                "if(startsWith({raw_str}, '[') AND JSONType({raw_str}) = 'Array', NOT arrayExists(x -> {elem_pred}, JSONExtractArrayRaw({raw_str})), coalesce({scalar_pred}, 1))"
                            ))
                        } else {
                            Ok(wrap_unmapped_json_array_predicate(
                                &raw_str,
                                format!("coalesce({scalar_pred}, 0)"),
                                &elem_pred,
                                false,
                            ))
                        }
                    }
                    Value::Number(_) if *op == Comparator::Ne && json_type == "NullableFloat" => {
                        Ok(format!(
                            "coalesce(({} {} {}), 1)",
                            field_expr,
                            sql_op,
                            value_to_sql(value)
                        ))
                    }
                    _ => Ok(format!("{} {} {}", field_expr, sql_op, value_to_sql(value))),
                }
            }
            _ => {
                // Numeric comparisons
                let sql_op = comparator_to_sql(op);
                // O44 (NAN-1721): a span/metrics attribute Map value is a String
                // (`attributes['x']`), so a numeric range against it (`x > 5`) is
                // otherwise String-vs-number → CH "no common type". Coerce the Map
                // access to Float64 (and a non-numeric literal likewise → NULL, so
                // the row is excluded) so the comparison is numeric. MapKey targets
                // are spans/metrics-only; UDM `ext`/`metadata` and OCSF `event`
                // numeric compares already emit a typed `JSONExtract*`/subcolumn
                // extractor, so those stay byte-identical.
                if self.resolves_to_map_key(&field_path) {
                    let rhs = match value {
                        Value::String(s) if s.parse::<f64>().is_err() => {
                            format!("toFloat64OrNull({})", value_to_sql(value))
                        }
                        Value::String(s) => s.clone(),
                        _ => value_to_sql(value),
                    };
                    return Ok(format!(
                        "toFloat64OrNull({}) {} {}",
                        field_expr, sql_op, rhs
                    ));
                }
                let scalar_pred = format!("({} {} {})", field_expr, sql_op, value_to_sql(value));
                if is_unmapped_json && matches!(value, Value::Number(_)) {
                    let val_sql = value_to_sql(value);
                    let raw_str =
                        format!("toString({})", self.filter_field_expr(&field_path, "String"));
                    let elem_pred =
                        format!("accurateCastOrNull({elem_str}, 'Float64') {sql_op} {val_sql}");
                    return Ok(wrap_unmapped_json_array_predicate(
                        &raw_str,
                        format!("coalesce({scalar_pred}, 0)"),
                        &elem_pred,
                        false,
                    ));
                }
                Ok(format!("{} {} {}", field_expr, sql_op, value_to_sql(value)))
            }
        }
    }

    /// Generate ClickHouse JSONExtract expression for metadata field access
    ///
    /// Handles:
    /// - Simple fields: metadata_field -> JSONExtractString(metadata, 'field')
    /// - Nested fields: a.b.c -> JSONExtractString(metadata, 'a', 'b', 'c')
    /// - Type-specific extraction: JSONExtractString, JSONExtractInt, JSONExtractFloat, JSONExtractBool
    ///
    /// OCSF Phase 2: when the active profile resolves `field` to a
    /// [`FieldResolution::JsonPath`] (a nested path in an arbitrary JSON column,
    /// e.g. OCSF's `event` column), emit native subcolumn access against that
    /// column via [`json_tail_access_sql`] (NAN-1426 — the previous N-level
    /// `JSONExtract<T>(col, 'p1', …)` re-serialized the entire `event` object
    /// per row; parity carve-outs documented on the helper). For UDM the
    /// profile only ever returns `ExplicitColumn` or `Unknown` — neither hits the
    /// JsonPath branch — so the legacy `metadata`-prefixed behavior below is
    /// preserved byte-for-byte.
    pub fn generate_json_extract(&self, field: &str, json_type: &str) -> String {
        // OCSF nested-path resolution (additive; never exercised by UDM).
        if let crate::schema::FieldResolution::JsonPath { col, path } = self.profile.resolve(field) {
            // NAN-4934: past stage_0, read the alias it already computed.
            if let Some(alias) = self.stage_tail_alias(field, json_type) {
                return alias;
            }
            return json_tail_access_sql(&col, &path, json_type);
        }

        // Handle metadata_ prefix: metadata_endpoint -> JSONExtract(metadata, 'endpoint')
        let field_path = if let Some(stripped) = field.strip_prefix("metadata_") {
            stripped.to_string()
        } else {
            field.to_string()
        };

        // Handle dot notation for nested paths
        let parts: Vec<&str> = field_path.split('.').collect();
        let path_args: Vec<String> = parts
            .iter()
            .map(|p| format!("'{}'", escape_string(p)))
            .collect();
        let joined_args = path_args.join(", ");

        // 3.4: For UDM `metadata.*` string extraction, inspect `JSONType` so JSON booleans and
        // numbers preserve `'true'`/`'42'` instead of returning `''` from raw `JSONExtractString`.
        if json_type == "String" {
            json_extract_scalar_string_sql("metadata", &joined_args)
        } else {
            format!("JSONExtract{}(metadata, {})", json_type, joined_args)
        }
    }

    /// Generate ClickHouse time bucket expression
    ///
    /// Maps span durations to ClickHouse time functions:
    /// - < 60s: toStartOfSecond or toStartOfInterval
    /// - 60s: toStartOfMinute
    /// - 300s (5m): toStartOfFiveMinutes
    /// - 600s (10m): toStartOfTenMinutes
    /// - 900s (15m): toStartOfFifteenMinutes
    /// - 3600s (1h): toStartOfHour
    /// - 86400s (1d): toStartOfDay
    /// - 604800s (1w): toStartOfWeek
    /// - 2592000s (30d): toStartOfMonth
    pub fn generate_time_bucket(&self, span: &std::time::Duration) -> String {
        let secs = span.as_secs();
        // NAN-1555: bucket on the active dataset's time column (`start_time` for
        // spans). Logs/metrics keep `timestamp` → byte-identical.
        let tc = self.time_column();

        match secs {
            s if s < 60 => {
                // Use toStartOfInterval for sub-minute intervals
                format!("toStartOfInterval({tc}, INTERVAL {} SECOND)", s)
            }
            60 => format!("toStartOfMinute({tc})"),
            300 => format!("toStartOfFiveMinutes({tc})"),
            600 => format!("toStartOfTenMinutes({tc})"),
            900 => format!("toStartOfFifteenMinutes({tc})"),
            3600 => format!("toStartOfHour({tc})"),
            86400 => format!("toStartOfDay({tc})"),
            604800 => format!("toStartOfWeek({tc})"),
            s if s >= 2592000 => format!("toStartOfMonth({tc})"),
            _ => {
                // For non-standard intervals, use toStartOfInterval
                if secs % 3600 == 0 {
                    format!("toStartOfInterval({tc}, INTERVAL {} HOUR)", secs / 3600)
                } else if secs % 60 == 0 {
                    format!("toStartOfInterval({tc}, INTERVAL {} MINUTE)", secs / 60)
                } else {
                    format!("toStartOfInterval({tc}, INTERVAL {} SECOND)", secs)
                }
            }
        }
    }

    /// Generate SQL for a WHERE condition in piped commands (after stats, etc.)
    /// This treats all fields as direct column references, not JSON metadata
    pub(super) fn generate_where_condition(
        &self,
        expr: &SearchExpr,
    ) -> Result<String, SqlGenError> {
        // NAN-5894: an escaped `unmapped.*` filter also matches the legacy
        // `_2` spelling while the stage still carries the raw event.
        match expr {
            SearchExpr::FieldFilter { field, op, value } => {
                if let Some(legacy) = self.where_legacy_clash_alias(field) {
                    let primary = self.generate_where_condition_inner(expr)?;
                    let legacy = self.generate_where_condition_inner(&SearchExpr::FieldFilter {
                        field: legacy,
                        op: op.clone(),
                        value: value.clone(),
                    })?;
                    return Ok(join_legacy_alias(primary, legacy, comparator_is_negative(op)));
                }
            }
            SearchExpr::InList { field, values, negated } => {
                if let Some(legacy) = self.where_legacy_clash_alias(field) {
                    let primary = self.generate_where_condition_inner(expr)?;
                    let legacy = self.generate_where_condition_inner(&SearchExpr::InList {
                        field: legacy,
                        values: values.clone(),
                        negated: *negated,
                    })?;
                    return Ok(join_legacy_alias(primary, legacy, *negated));
                }
            }
            _ => {}
        }
        self.generate_where_condition_inner(expr)
    }

    fn generate_where_condition_inner(
        &self,
        expr: &SearchExpr,
    ) -> Result<String, SqlGenError> {
        match expr {
            SearchExpr::Keyword(kw) => {
                if kw == "*" {
                    return Ok("1".to_string());
                }
                // In piped commands (search, where), bare keywords are message text
                // searches. Mirror the top-level Keyword arm exactly via the shared
                // helper: hasAllTokens drives the splitByNonAlpha text index by a
                // posting-list lookup (NAN-1515), replacing the prior substring iLike
                // (NAN-1153 had already moved this off position(), which full-scanned
                // the message column). The predicate pushes down through the stage CTEs
                // to the table read where idx_message_words serves it. After
                // stats/timechart where message no longer exists, ClickHouse returns a
                // clear "column not found" error — correct, since bare keyword searches
                // don't make sense after aggregation. NAN-1555: the indexed text
                // column is profile-driven (`span_name` for spans).
                // NAN-1828: OR-folded across every body column (OCSF adds
                // `raw_data`; single-column profiles are byte-identical).
                Ok(super::keyword_terms::keyword_predicate(
                    kw,
                    &self.profile.keyword_search_columns(),
                ))
            }
            SearchExpr::FieldFilter { field, op, value } => {
                let raw_field = field.as_str();
                // Normalize field name (apply aliases like command_line -> process).
                // NAN-1555: profile-aware (spans keep `service_name`); logs identical.
                let field_cow = self.canonicalize_field(field);
        let field = field_cow.as_ref();
                // NAN-5271 E: concept translation (see `generate_field_filter`),
                // only while the stage still carries the raw event columns.
                if !self.is_computed_field(field)
                    && !self.is_upstream_computed_field(field)
                    && !self.is_upstream_projected()
                {
                    if let Some(sql) = self.concept_value_filter(field, op, value) {
                        return Ok(sql);
                    }
                }
                // Check if field is an aggregation expression like "avg(bytes_out)"
                // If so, extract the function name to use as the column reference
                let column_ref = if field.contains('(') && field.contains(')') {
                    // Only allow known aggregation function names as column refs
                    if let Some(func_end) = field.find('(') {
                        let func_name = &field[..func_end];
                        match func_name.to_lowercase().as_str() {
                            "count" | "sum" | "avg" | "min" | "max" | "dc" | "values" | "first"
                            | "last" | "stdev" | "stdevp" | "var" | "varp" | "median" | "perc"
                            | "list" | "earliest" | "latest" | "rate" | "per_second"
                            | "per_minute" | "per_hour" => escape_identifier(func_name),
                            _ => {
                                return Err(SqlGenError::InvalidQuery(format!(
                                    "Invalid field name '{}': contains parentheses. Field names may only contain letters, digits, underscores, and dots.",
                                    field
                                )));
                            }
                        }
                    } else {
                        escape_identifier(field)
                    }
                } else {
                    // SECURITY: Validate field name format for regular fields
                    crate::query::validation::validate_field_name_format(field)
                        .map_err(|e| SqlGenError::InvalidQuery(e.message))?;
                    // {func}_{field} reference to an UN-aliased prior aggregation
                    // (NAN-1339): the output column is the bare func name.
                    if let Some(target) = self.agg_reference_alias(field) {
                        escape_identifier(&target)
                    } else if self.resolves_to_map_key(field) && !self.is_computed_field(field) {
                        // NAN-1555: a spans/metrics attribute tag in a `| where`
                        // re-derives the `attributes['key']` Map subscript (the
                        // `attributes`/`resource_attributes` columns pass through the
                        // `SELECT *` that `Command::Where` forces), instead of a bare
                        // column reference that does not exist → CH Code 47. UDM/OCSF
                        // never yield MapKey, so the logs `where` path is unchanged.
                        // NAN-1557: but a pipeline-computed name (a stats output like
                        // `count` in `… | stats count by x | where count > N`) is a
                        // real in-scope column of the upstream stage, NOT an
                        // attribute — `is_computed_field` excludes it so it stays a
                        // bare reference (the stats stage carries no `attributes`).
                        self.field_access_expr(field, "String")
                    } else if !self.is_computed_field(field)
                        && !self.is_upstream_computed_field(field)
                        && self.needs_resolved_stage_access(field)
                    {
                        // NAN-4903: an alias (`metadata.log_source` → `source_type`)
                        // or an OCSF attribute read from `event` JSON has no
                        // same-named column in the stage CTE — a bare reference
                        // was CH Code 47. Pipeline-computed names stay bare.
                        // Numeric attributes use the numeric extractor so
                        // `actual_permissions > 0` compares numbers.
                        self.filter_field_expr(
                            field,
                            if self.is_numeric_field(field) { "NullableFloat" } else { "String" },
                        )
                    } else {
                        escape_identifier(field)
                    }
                };

                // NAN-4903: an OCSF multi-valued field (promoted `Array(..)` or a
                // JSON path across an OCSF array) keeps membership semantics in a
                // `| where` too — `lower(toString(arr)) = 'v'` compared the
                // array's text form and silently matched nothing.
                // NAN-4283: the UDM ClickHouse-table array columns (`tags`,
                // `*_tags`) take the same membership path; `lower("tags")` was
                // an ILLEGAL_TYPE_OF_ARGUMENT error that failed the search.
                if !self.is_computed_field(field)
                    && !self.is_upstream_computed_field(field)
                    && (self.profile.is_array_field(field) || super::is_array_column(field))
                {
                    // After a projection the stage holds the array under the
                    // field's name (`| table module.file.signatures.state`), so
                    // filter that column with the same membership semantics.
                    let stage_col = self.is_upstream_projected().then(|| escape_identifier(field));
                    return self.generate_array_field_filter_on(field, stage_col.as_deref(), op, value);
                }
                // NAN-5350: a column an upstream `table`/`rename` projected an
                // array into under a name the schema no longer resolves (the
                // requested name NAN-5306 registers, or a new name) keeps the
                // membership semantics of the field it was read from.
                if let Some((name, array)) = self.upstream_array_operand(raw_field, field) {
                    return self.generate_array_field_filter_on(
                        &array.source,
                        Some(&escape_identifier(name)),
                        op,
                        value,
                    );
                }

                // NAN-2361: `field=*` is an EXISTENCE test here too. The
                // pipeline path had the inverse of the search-term bug: rather
                // than collapsing to `1` (match all) it fell through to a plain
                // equality and emitted `lower("user") = '*'`, matching only rows
                // whose value is the literal asterisk — i.e. nothing. Both arms
                // now agree that `=*` means present and `!=*` means absent.
                if let Value::String(s) = value {
                    if s == "*" && matches!(op, Comparator::Eq | Comparator::Ne) {
                        if super::is_array_column(field) && !self.is_computed_field(field) {
                            return Ok(if *op == Comparator::Eq {
                                format!("notEmpty({column_ref})")
                            } else {
                                format!("empty({column_ref})")
                            });
                        }
                        let presence = if self.is_computed_field(field) {
                            // A computed field may be an array (values/list/mv*),
                            // even when it shadows a scalar or array schema name.
                            format!("({column_ref} IS NOT NULL AND toJSONString({column_ref}) NOT IN ('\"\"', '[]'))")
                        } else {
                            format!("({column_ref} IS NOT NULL AND toString({column_ref}) != '')")
                        };
                        return Ok(if *op == Comparator::Eq {
                            presence
                        } else {
                            format!("NOT {presence}")
                        });
                    }
                }

                // NAN-4285: `| where ip=10.0.0.0/8` on an IP field is network
                // membership, as the search term is (a string compare with the
                // CIDR text matched nothing). `!=` keeps the presence rule of
                // the search-term `!=`.
                if matches!(op, Comparator::Eq | Comparator::Ne)
                    && list_has_cidr(std::slice::from_ref(value))
                    && !self.is_upstream_computed_field(field)
                {
                    if let Some(sql) = self.cidr_in_list_predicate(
                        field,
                        &column_ref,
                        std::slice::from_ref(value),
                        *op == Comparator::Ne,
                        |_| Ok("0".to_string()),
                    )? {
                        return Ok(sql);
                    }
                }

                // NAN-5895: a numeric literal against an untyped JSON path
                // compares the path's numeric value, as the search term does
                // (`unmapped.x>5`: `accurateCastOrNull(unmapped."x", 'Float64') > 5`;
                // a value that is no number gives NULL and the row is
                // excluded). While the stage still reads the event's path,
                // emit exactly the search-term predicate; a stage column that
                // passes the path's text through (`table`, `rename`, an eval
                // copy, a `stats … by` field; see `json_text`) is cast. A name
                // a stage computed keeps the bare compare below.
                if let Value::Number(_) = value {
                    if matches!(
                        op,
                        Comparator::Eq | Comparator::Ne | Comparator::Gt | Comparator::Lt | Comparator::Gte | Comparator::Lte
                    ) {
                        if self.reads_event_json_path(raw_field) {
                            return self.generate_field_filter(raw_field, op, value);
                        }
                        if self.is_upstream_json_text(raw_field) {
                            let cmp = format!(
                                "accurateCastOrNull(toString({}), 'Float64') {} {}",
                                escape_identifier(raw_field),
                                comparator_to_sql(op),
                                value_to_sql(value)
                            );
                            return Ok(if *op == Comparator::Ne {
                                format!("coalesce(({cmp}), 1)")
                            } else {
                                cmp
                            });
                        }
                    }
                }

                // NAN-4276: a numeric literal against a String column.
                // Equality compares it as the text it was written as (exactly
                // the search-term form `status=7`); a range compares the
                // column's numeric value, since a lexicographic `'500' > '4000'`
                // is never what `> 4000` means. Non-numeric values give NULL
                // and the row is excluded. Both used to be a ClickHouse
                // "no supertype for String, UInt8" error.
                if let Value::Number(_) = value {
                    if self.where_scope_text_operand(field) {
                        match op {
                            Comparator::Eq | Comparator::Ne => {
                                return self.generate_where_condition_inner(&SearchExpr::FieldFilter {
                                    field: field.to_string(),
                                    op: op.clone(),
                                    value: Value::String(value_to_sql(value)),
                                });
                            }
                            Comparator::Gt | Comparator::Lt | Comparator::Gte | Comparator::Lte => {
                                return Ok(format!(
                                    "toFloat64OrNull(toString({})) {} {}",
                                    column_ref,
                                    comparator_to_sql(op),
                                    value_to_sql(value)
                                ));
                            }
                            _ => {}
                        }
                    }
                }

                // NAN-5348: a label on a fixed-table enum-int column
                // (`protocol="tcp"`, `status_id="failure"`) compares the int, as
                // the search-term path does — `lower(toString(<int>)) = 'tcp'`
                // matched nothing. Unknown labels fail loudly; numeric strings
                // and pipeline-computed names keep the generic path below.
                if let (Comparator::Eq | Comparator::Ne, Value::String(s)) = (op, value) {
                    if s.parse::<f64>().is_err()
                        && !self.is_computed_field(field)
                        && !self.is_upstream_computed_field(field)
                    {
                        if let Some(crate::schema::EnumIntMapping::Values(labels)) =
                            self.profile.enum_int_mapping(field)
                        {
                            return Ok(format!(
                                "{} {} {}",
                                column_ref,
                                comparator_to_sql(op),
                                enum_values_literal_sql(field, labels, s)?
                            ));
                        }
                    }
                }

                // Always treat as direct column reference
                let value_sql = match value {
                    Value::Regex(pattern) => format!("'{}'", escape_regex_pattern(pattern)),
                    _ => value_to_sql(value),
                };
                let is_unmapped_where =
                    self.reads_event_json_path(raw_field) && self.is_unmapped_json_path(raw_field);
                let raw_where_str = format!("toString({})", column_ref);
                let elem_where_str = json_extract_scalar_string_sql("x", "");

                match op {
                    Comparator::Regex | Comparator::NotRegex => {
                        let negate = *op == Comparator::NotRegex;
                        let scalar_pred = if let Value::Regex(pattern) = value {
                            regex_predicate_sql(&raw_where_str, pattern, negate)?
                        } else if negate {
                            format!("match({}, {}) = 0", raw_where_str, value_sql)
                        } else {
                            format!("match({}, {})", raw_where_str, value_sql)
                        };
                        if is_unmapped_where {
                            let elem_pos = if let Value::Regex(pattern) = value {
                                regex_predicate_sql(&elem_where_str, pattern, false)?
                            } else {
                                format!("match({}, {})", elem_where_str, value_sql)
                            };
                            return Ok(wrap_unmapped_json_array_predicate(
                                &raw_where_str,
                                scalar_pred,
                                &elem_pos,
                                negate,
                            ));
                        }
                        Ok(scalar_pred)
                    }
                    Comparator::Like | Comparator::NotLike => {
                        let negate = *op == Comparator::NotLike;
                        let scalar_pred = match value {
                            Value::String(s) => ci_like(
                                &raw_where_str,
                                &escape_string(&ch_lower(s)),
                                negate,
                            ),
                            _ => format!(
                                "{} {}iLike {}",
                                raw_where_str,
                                if negate { "NOT " } else { "" },
                                value_sql
                            ),
                        };
                        if is_unmapped_where {
                            let elem_pos = match value {
                                Value::String(s) => ci_like(
                                    &elem_where_str,
                                    &escape_string(&ch_lower(s)),
                                    false,
                                ),
                                _ => format!("{} iLike {}", elem_where_str, value_sql),
                            };
                            return Ok(wrap_unmapped_json_array_predicate(
                                &raw_where_str,
                                scalar_pred,
                                &elem_pos,
                                negate,
                            ));
                        }
                        Ok(scalar_pred)
                    }
                    Comparator::Contains | Comparator::NotContains => {
                        let negate = *op == Comparator::NotContains;
                        let scalar_pred = if let Value::String(s) = value {
                            let escaped = escape_like_pattern(&escape_string(&ch_lower(s)));
                            ci_like(&raw_where_str, &format!("%{escaped}%"), negate)
                        } else {
                            format!(
                                "{} {}iLike concat('%', {}, '%')",
                                raw_where_str,
                                if negate { "NOT " } else { "" },
                                value_sql
                            )
                        };
                        if is_unmapped_where {
                            let elem_pos = if let Value::String(s) = value {
                                let escaped = escape_like_pattern(&escape_string(&ch_lower(s)));
                                ci_like(&elem_where_str, &format!("%{escaped}%"), false)
                            } else {
                                format!("{} iLike concat('%', {}, '%')", elem_where_str, value_sql)
                            };
                            return Ok(wrap_unmapped_json_array_predicate(
                                &raw_where_str,
                                scalar_pred,
                                &elem_pos,
                                negate,
                            ));
                        }
                        Ok(scalar_pred)
                    }
                    Comparator::StartsWith | Comparator::NotStartsWith => {
                        let negate = *op == Comparator::NotStartsWith;
                        let scalar_pred = match value {
                            Value::String(s) => ci_like(
                                &raw_where_str,
                                &format!("{}%", escape_like_pattern(&escape_string(&ch_lower(s)))),
                                negate,
                            ),
                            _ => format!(
                                "{} {}iLike concat(lower({}), '%')",
                                raw_where_str,
                                if negate { "NOT " } else { "" },
                                value_sql
                            ),
                        };
                        if is_unmapped_where {
                            let elem_pos = match value {
                                Value::String(s) => ci_like(
                                    &elem_where_str,
                                    &format!("{}%", escape_like_pattern(&escape_string(&ch_lower(s)))),
                                    false,
                                ),
                                _ => format!(
                                    "{} iLike concat(lower({}), '%')",
                                    elem_where_str, value_sql
                                ),
                            };
                            return Ok(wrap_unmapped_json_array_predicate(
                                &raw_where_str,
                                scalar_pred,
                                &elem_pos,
                                negate,
                            ));
                        }
                        Ok(scalar_pred)
                    }
                    Comparator::EndsWith | Comparator::NotEndsWith => {
                        let negate = *op == Comparator::NotEndsWith;
                        let scalar_pred = match value {
                            Value::String(s) => ci_like(
                                &raw_where_str,
                                &format!("%{}", escape_like_pattern(&escape_string(&ch_lower(s)))),
                                negate,
                            ),
                            _ => format!(
                                "{} {}iLike concat('%', lower({}))",
                                raw_where_str,
                                if negate { "NOT " } else { "" },
                                value_sql
                            ),
                        };
                        if is_unmapped_where {
                            let elem_pos = match value {
                                Value::String(s) => ci_like(
                                    &elem_where_str,
                                    &format!("%{}", escape_like_pattern(&escape_string(&ch_lower(s)))),
                                    false,
                                ),
                                _ => format!(
                                    "{} iLike concat('%', lower({}))",
                                    elem_where_str, value_sql
                                ),
                            };
                            return Ok(wrap_unmapped_json_array_predicate(
                                &raw_where_str,
                                scalar_pred,
                                &elem_pos,
                                negate,
                            ));
                        }
                        Ok(scalar_pred)
                    }
                    Comparator::Eq | Comparator::Ne => {
                        // Case-insensitive string comparison
                        let sql_op = comparator_to_sql(op);
                        let is_schema_bool = !self.is_computed_field(field)
                            && !self.is_upstream_computed_field(field)
                            && self.field_is_explicit_boolean(field);
                        match value {
                            Value::String(s) => {
                                // Boolean coercion: "true"/"false" → 1/0 for ExplicitColumn schema booleans
                                // (OCSF `Bool` like `is_mfa`, UDM `UInt8` like `ioc_matched`).
                                let lower = self.eq_literal(field, s);
                                if is_schema_bool {
                                    let trimmed = lower.trim();
                                    if trimmed == "true" || trimmed == "1" {
                                        return Ok(format!("{} {} 1", column_ref, sql_op));
                                    }
                                    if trimmed == "false" || trimmed == "0" {
                                        return Ok(format!("{} {} 0", column_ref, sql_op));
                                    }
                                    return Ok(format!(
                                        "lower(toString({})) {} '{}'",
                                        column_ref,
                                        sql_op,
                                        escape_string(&lower)
                                    ));
                                }
                                let escaped_lower = escape_string(&lower);
                                if !self.is_computed_field(field)
                                    && !self.is_upstream_computed_field(field)
                                    && hostname_equality_expands(self.profile.as_ref(), field, s)
                                {
                                    let lhs_lower = if self.where_scope_physical_string_column(field)
                                    {
                                        format!("lower({})", column_ref)
                                    } else {
                                        format!("lower(toString({}))", column_ref)
                                    };
                                    return Ok(if *op == Comparator::Eq {
                                        format!(
                                            "({lhs_lower} = '{escaped_lower}' OR startsWith({lhs_lower}, '{escaped_lower}.'))"
                                        )
                                    } else {
                                        format!(
                                            "({lhs_lower} != '{escaped_lower}' AND NOT startsWith({lhs_lower}, '{escaped_lower}.'))"
                                        )
                                    });
                                }
                                // NAN-1634: a base-scan String column still
                                // carrying ingest values takes the index-form
                                // LHS — the predicate pushes down into the
                                // stage_0 read, where `lower(toString(col))`
                                // matched neither the raw blooms nor the
                                // `lower(col)` text indexes (31.8x read_rows
                                // on `* | where src_ip="…"` at Saturn scale).
                                // Computed/agg/Map names keep the
                                // scope-relative normalizing wrap. Eq ONLY —
                                // same rule as the OCSF alias path below: a
                                // raw Ne flips invariant-violating rows from
                                // excluded to included, and no skip index
                                // prunes a negation anyway.
                                if *op == Comparator::Eq
                                    && self.where_scope_physical_string_column(field)
                                {
                                    return Ok(format!(
                                        "{} {} '{}'",
                                        self.string_filter_lhs(field, &column_ref),
                                        sql_op,
                                        escaped_lower
                                    ));
                                }
                                let scalar_pred = format!(
                                    "lower(toString({})) {} '{}'",
                                    column_ref,
                                    sql_op,
                                    escaped_lower
                                );
                                if is_unmapped_where {
                                    let elem_pred = format!(
                                        "lower({elem_where_str}) = '{escaped_lower}'"
                                    );
                                    return Ok(wrap_unmapped_json_array_predicate(
                                        &raw_where_str,
                                        scalar_pred,
                                        &elem_pred,
                                        *op == Comparator::Ne,
                                    ));
                                }
                                Ok(scalar_pred)
                            }
                            Value::Bool(b) => {
                                if is_schema_bool {
                                    Ok(format!(
                                        "{} {} {}",
                                        column_ref,
                                        sql_op,
                                        if *b { 1 } else { 0 }
                                    ))
                                } else {
                                    let bool_str = if *b { "true" } else { "false" };
                                    let scalar_pred = format!(
                                        "lower(toString({})) {} '{}'",
                                        column_ref, sql_op, bool_str
                                    );
                                    if self.reads_event_json_path(raw_field)
                                        && self.is_unmapped_json_path(raw_field)
                                    {
                                        let raw_str = format!("toString({column_ref})");
                                        let elem_str = json_extract_scalar_string_sql("x", "");
                                        let elem_pred =
                                            format!("lower({elem_str}) = '{bool_str}'");
                                        return Ok(wrap_unmapped_json_array_predicate(
                                            &raw_str,
                                            scalar_pred,
                                            &elem_pred,
                                            *op == Comparator::Ne,
                                        ));
                                    }
                                    Ok(scalar_pred)
                                }
                            }
                            _ => Ok(format!("{} {} {}", column_ref, sql_op, value_sql)),
                        }
                    }
                    _ => {
                        // Numeric comparisons
                        let sql_op = comparator_to_sql(op);
                        // O44 (NAN-1721): when `column_ref` is a spans/metrics
                        // attribute Map access (the same guard that produced it
                        // above), a numeric range against its String value is
                        // otherwise String-vs-number → CH "no common type". Coerce
                        // both sides to Float64 (a non-numeric literal → NULL, so
                        // the row is excluded). Non-map targets (columns, computed/
                        // agg names) are untouched → byte-identical for logs.
                        if self.resolves_to_map_key(field) && !self.is_computed_field(field) {
                            let rhs = match value {
                                Value::String(s) if s.parse::<f64>().is_err() => {
                                    format!("toFloat64OrNull({})", value_sql)
                                }
                                Value::String(s) => s.clone(),
                                _ => value_sql.clone(),
                            };
                            return Ok(format!(
                                "toFloat64OrNull({}) {} {}",
                                column_ref, sql_op, rhs
                            ));
                        }
                        Ok(format!("{} {} {}", column_ref, sql_op, value_sql))
                    }
                }
            }
            SearchExpr::InList {
                field,
                values,
                negated,
            } => {
                // NAN-5271 E: concept values (`action IN (blocked)` under OCSF)
                // take the same translation as the search-term IN-list, while
                // the stage still carries the raw event columns.
                if !self.is_computed_field(field)
                    && !self.is_upstream_computed_field(field)
                    && !self.is_upstream_projected()
                    && values.iter().any(|v| {
                        matches!(v, Value::String(s) if self.profile.concept_value_predicate(field, s).is_some())
                    })
                {
                    return self.generate_in_list_filter(field, values, *negated);
                }
                // Check if field is an aggregation expression
                let column_ref = if field.contains('(') && field.contains(')') {
                    if let Some(func_end) = field.find('(') {
                        let func_name = &field[..func_end];
                        escape_identifier(func_name)
                    } else {
                        escape_identifier(field)
                    }
                } else if !self.is_computed_field(field)
                    && !self.is_upstream_computed_field(field)
                    && self.profile.is_array_field(field)
                {
                    // NAN-4903: element membership for multi-valued fields; after
                    // a projection the stage column already holds the array.
                    let stage_col = self.is_upstream_projected().then(|| escape_identifier(field));
                    return self.generate_array_in_list_filter(field, stage_col.as_deref(), values, *negated);
                } else if let Some((name, array)) = self.upstream_array_operand(field, field) {
                    // NAN-5350: see the FieldFilter arm.
                    return self.generate_array_in_list_filter(
                        &array.source,
                        Some(&escape_identifier(name)),
                        values,
                        *negated,
                    );
                } else if !self.is_computed_field(field)
                    && !self.is_upstream_computed_field(field)
                    && self.needs_resolved_stage_access(field)
                {
                    // NAN-4903: same as the FieldFilter arm — an alias or an
                    // `event` JSON attribute (`actual_permissions IN (…)` on
                    // Process Activity) has no same-named stage column. Numeric
                    // literals compare against the numeric extractor.
                    let numeric_list = !values.iter().all(|v| matches!(v, Value::String(_)))
                        && self.is_numeric_field(field);
                    self.filter_field_expr(field, if numeric_list { "NullableFloat" } else { "String" })
                } else {
                    escape_identifier(field)
                };

                // NAN-4285: CIDR entries are network membership here too.
                if list_has_cidr(values) && !self.is_upstream_computed_field(field) {
                    if let Some(sql) = self.cidr_in_list_predicate(field, &column_ref, values, *negated, |exact| {
                        self.generate_where_condition_inner(&SearchExpr::InList {
                            field: field.clone(),
                            values: exact.to_vec(),
                            negated: false,
                        })
                    })? {
                        return Ok(sql);
                    }
                }

                let op = if *negated { "NOT IN" } else { "IN" };
                let is_schema_bool = !self.is_computed_field(field)
                    && !self.is_upstream_computed_field(field)
                    && self.field_is_explicit_boolean(field);
                if is_schema_bool {
                    let mut bool_lits: Vec<&'static str> = Vec::with_capacity(values.len());
                    let mut all_bool_compatible = true;
                    for v in values {
                        match v {
                            Value::Bool(true) => bool_lits.push("1"),
                            Value::Bool(false) => bool_lits.push("0"),
                            Value::Number(n) if *n == 1.0 => bool_lits.push("1"),
                            Value::Number(n) if *n == 0.0 => bool_lits.push("0"),
                            Value::String(s)
                                if s.trim().eq_ignore_ascii_case("true") || s.trim() == "1" =>
                            {
                                bool_lits.push("1")
                            }
                            Value::String(s)
                                if s.trim().eq_ignore_ascii_case("false") || s.trim() == "0" =>
                            {
                                bool_lits.push("0")
                            }
                            _ => {
                                all_bool_compatible = false;
                                break;
                            }
                        }
                    }
                    if all_bool_compatible {
                        return Ok(format!("{} {} ({})", column_ref, op, bool_lits.join(", ")));
                    }
                    let values_sql: Vec<String> = values
                        .iter()
                        .map(|v| match v {
                            Value::String(s) => format!("'{}'", escape_string(&ch_lower(s))),
                            Value::Bool(b) => format!("'{}'", if *b { "true" } else { "false" }),
                            _ => format!("'{}'", escape_string(&v.to_string().to_lowercase())),
                        })
                        .collect();
                    return Ok(format!(
                        "lower(toString({})) {} ({})",
                        column_ref,
                        op,
                        values_sql.join(", ")
                    ));
                }
                if !self.is_computed_field(field)
                    && !self.is_upstream_computed_field(field)
                    && self.field_is_boolean(field)
                {
                    let values_sql: Vec<String> = values
                        .iter()
                        .map(|v| match v {
                            Value::Bool(true) => "'true'".to_string(),
                            Value::Bool(false) => "'false'".to_string(),
                            Value::Number(n) if *n == 1.0 => "'true'".to_string(),
                            Value::Number(n) if *n == 0.0 => "'false'".to_string(),
                            Value::String(s)
                                if s.trim().eq_ignore_ascii_case("true") || s.trim() == "1" =>
                            {
                                "'true'".to_string()
                            }
                            Value::String(s)
                                if s.trim().eq_ignore_ascii_case("false") || s.trim() == "0" =>
                            {
                                "'false'".to_string()
                            }
                            Value::String(s) => format!("'{}'", escape_string(&ch_lower(s))),
                            _ => format!("'{}'", escape_string(&v.to_string().to_lowercase())),
                        })
                        .collect();
                    return Ok(format!(
                        "lower(toString({})) {} ({})",
                        column_ref,
                        op,
                        values_sql.join(", ")
                    ));
                }
                // Case-insensitive for string values
                let all_strings = values.iter().all(|v| matches!(v, Value::String(_)));
                if all_strings {
                    let values_sql: Vec<String> = values
                        .iter()
                        .map(|v| match v {
                            Value::String(s) => format!("'{}'", escape_string(&self.eq_literal(field, s))),
                            _ => value_to_sql(v),
                        })
                        .collect();
                    let values_list = values_sql.join(", ");
                    // NAN-1634: same index-form selection as the Eq arm —
                    // a base-scan ingest-lowercased column compares RAW so
                    // its bloom/set index prunes; anything computed keeps the
                    // scope-relative `lower(...)`. Positive membership ONLY:
                    // a raw NOT IN flips invariant-violating rows from
                    // excluded to included, and no index prunes a negation.
                    let lhs = if !*negated && self.where_scope_physical_string_column(field) {
                        self.string_filter_lhs(field, &column_ref)
                    } else {
                        format!("lower({})", column_ref)
                    };
                    let mut scalar_pred = format!("{} {} ({})", lhs, op, values_list);
                    if !self.is_computed_field(field) && !self.is_upstream_computed_field(field) {
                        let host_prefixes: Vec<String> = values
                            .iter()
                            .filter_map(|v| match v {
                                Value::String(s)
                                    if hostname_equality_expands(self.profile.as_ref(), field, s) =>
                                {
                                    Some(format!(
                                        "startsWith(lower({}), '{}.')",
                                        column_ref,
                                        escape_string(&self.eq_literal(field, s))
                                    ))
                                }
                                _ => None,
                            })
                            .collect();
                        if !host_prefixes.is_empty() {
                            if *negated {
                                let not_prefixes: Vec<String> = host_prefixes
                                    .into_iter()
                                    .map(|p| format!("NOT {p}"))
                                    .collect();
                                scalar_pred =
                                    format!("({scalar_pred} AND {})", not_prefixes.join(" AND "));
                            } else {
                                scalar_pred =
                                    format!("({scalar_pred} OR {})", host_prefixes.join(" OR "));
                            }
                        }
                    }
                    if self.reads_event_json_path(field) && self.is_unmapped_json_path(field) {
                        let raw_str = format!("toString({column_ref})");
                        let elem_str = json_extract_scalar_string_sql("x", "");
                        let elem_pred = format!("lower({elem_str}) IN ({values_list})");
                        return Ok(wrap_unmapped_json_array_predicate(
                            &raw_str,
                            scalar_pred,
                            &elem_pred,
                            *negated,
                        ));
                    }
                    Ok(scalar_pred)
                } else if self.reads_event_json_path(field)
                    && self.is_unmapped_json_path(field)
                    && values
                        .iter()
                        .any(|v| matches!(v, Value::Bool(_) | Value::String(_) | Value::Number(_)))
                {
                    let values_sql: Vec<String> = values
                        .iter()
                        .map(|v| match v {
                            Value::String(s) => format!("'{}'", escape_string(&ch_lower(s))),
                            Value::Bool(b) => format!("'{}'", if *b { "true" } else { "false" }),
                            Value::Number(n) => {
                                if n.fract() == 0.0 {
                                    format!("'{}'", *n as i64)
                                } else {
                                    format!("'{}'", n)
                                }
                            }
                            _ => format!("'{}'", escape_string(&v.to_string().to_lowercase())),
                        })
                        .collect();
                    let values_list = values_sql.join(", ");
                    let raw_str = format!("toString({column_ref})");
                    let scalar_pred = format!("lower({raw_str}) {op} ({values_list})");
                    let elem_str = json_extract_scalar_string_sql("x", "");
                    let elem_pred = format!("lower({elem_str}) IN ({values_list})");
                    Ok(wrap_unmapped_json_array_predicate(
                        &raw_str,
                        scalar_pred,
                        &elem_pred,
                        *negated,
                    ))
                } else {
                    let values_sql: Vec<String> = values.iter().map(value_to_sql).collect();
                    let values_list = values_sql.join(", ");
                    Ok(format!("{} {} ({})", column_ref, op, values_list))
                }
            }
            SearchExpr::FunctionFilter {
                function,
                op,
                value,
            } => {
                // Check if this is an aggregation function reference (e.g., avg(bytes_out) in WHERE after stats)
                // If so, use just the function name as the column reference
                let func_sql = if let EvalExpression::FunctionCall { name, args } = function {
                    // Check if it's an aggregation function
                    let agg_funcs = [
                        "count", "sum", "avg", "min", "max", "dc", "values", "list", "first",
                        "last", "earliest", "latest", "stdev", "var", "median", "perc95",
                    ];
                    if agg_funcs.contains(&name.to_lowercase().as_str()) && !args.is_empty() {
                        // This is an aggregation reference - use just the function name as column
                        escape_identifier(name)
                    } else {
                        // Regular function call
                        eval_expression_to_sql(self, function)?
                    }
                } else {
                    eval_expression_to_sql(self, function)?
                };

                function_filter_sql(&func_sql, op, value)
            }
            SearchExpr::BooleanFunction(function) => eval_expression_to_sql(self, function),
            SearchExpr::EvalPredicate(expression) => {
                typed_eval_expression_to_sql(self, expression)
            }
            SearchExpr::FieldFunctionFilter {
                field,
                op,
                function,
            } => {
                // Check if field is an aggregation expression
                let column_ref = if field.contains('(') && field.contains(')') {
                    if let Some(func_end) = field.find('(') {
                        let func_name = &field[..func_end];
                        escape_identifier(func_name)
                    } else {
                        escape_identifier(field)
                    }
                } else if !self.is_computed_field(field)
                    && !self.is_upstream_computed_field(field)
                    && self.needs_resolved_stage_access(field)
                {
                    let json_type = if matches!(
                        op,
                        Comparator::Gt | Comparator::Gte | Comparator::Lt | Comparator::Lte
                    ) && self.is_numeric_field(field)
                    {
                        "NullableFloat"
                    } else {
                        "String"
                    };
                    self.filter_field_expr(field, json_type)
                } else {
                    escape_identifier(field)
                };

                let func_sql = eval_expression_to_sql(self, function)?;
                let sql_op = comparator_to_sql(op);
                // Case-insensitive for Eq/Ne
                match op {
                    Comparator::Eq | Comparator::Ne => Ok(format!(
                        "lower(toString({})) {} lower(toString({}))",
                        column_ref, sql_op, func_sql
                    )),
                    _ => Ok(format!("{} {} {}", column_ref, sql_op, func_sql)),
                }
            }
            // NAN-4289: flat chains, as in the search expression.
            SearchExpr::And(..) => {
                let legs = chain_legs(expr, true)
                    .into_iter()
                    .map(|leg| self.generate_where_condition(leg))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(format!("({})", legs.join(" AND ")))
            }
            SearchExpr::Or(..) => {
                let legs = chain_legs(expr, false)
                    .into_iter()
                    .map(|leg| self.generate_where_condition(leg))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(format!("({})", legs.join(" OR ")))
            }
            SearchExpr::Not(inner) => {
                let inner_sql = self.generate_where_condition(inner)?;
                Ok(format!("NOT ({})", inner_sql))
            }
            SearchExpr::Group(inner) => {
                let inner_sql = self.generate_where_condition(inner)?;
                Ok(format!("({})", inner_sql))
            }
            SearchExpr::LiteralComparison { left, op, right } => {
                // Literal string comparison - case-insensitive for Eq/Ne
                let op_sql = comparator_to_sql(op);
                match (op, right) {
                    (Comparator::Eq | Comparator::Ne, Value::String(s)) => Ok(format!(
                        "lower('{}') {} '{}'",
                        escape_string(left),
                        op_sql,
                        escape_string(&ch_lower(s))
                    )),
                    _ => {
                        let left_sql = format!("'{}'", escape_string(left));
                        let right_sql = value_to_sql(right);
                        Ok(format!("{} {} {}", left_sql, op_sql, right_sql))
                    }
                }
            }
            SearchExpr::InSubsearch {
                field,
                subsearch,
                negated,
                subsearch_dataset,
            } => self.generate_in_subsearch_filter(
                field,
                subsearch,
                *negated,
                *subsearch_dataset,
            ),
            // NAN-1580: same observable-anywhere expansion as the top-level arm.
            SearchExpr::IocMatch { values, feed, lookup } => {
                self.generate_ioc_match_filter(values, feed.as_ref(), lookup.as_ref())
            }
        }
    }

    /// Generate SQL for `field IN [search ... | return field]` subsearch expressions.
    /// Produces a ClickHouse subquery in one of three forms: bare numeric when
    /// BOTH sides are numeric under their profiles; bare String when BOTH sides
    /// are plain physical String columns (NAN-1634 — the `toString()` wrap is an
    /// identity there and only orphans the outer bloom skip index); otherwise
    /// the normalizing `toString(field) IN (SELECT DISTINCT toString(return_field)
    /// FROM ... LIMIT 10000)` coercion form (NAN-1562).
    ///
    /// NAN-1562: when `subsearch_dataset` selects a dataset whose storage table
    /// differs from the outer query's, the subsearch FROM table, time column,
    /// return-field resolution, and the subsearch's own search expression resolve
    /// against that dataset via a SCOPED clone (`with_dataset`) — the outer field
    /// (`field`) keeps resolving against `self`. The clone is local, so the
    /// sub-dataset never leaks into the outer pipeline's field resolution.
    fn generate_in_subsearch_filter(
        &self,
        field: &str,
        subsearch: &Query,
        negated: bool,
        subsearch_dataset: Option<crate::query::clickhouse_sql_gen::otel::Dataset>,
    ) -> Result<String, SqlGenError> {
        let time_range_guard = self
            .generation_time_range
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let time_range = time_range_guard.as_ref().ok_or_else(|| {
            SqlGenError::UnsupportedOperation(
                "Subsearch IN requires a time range context".to_string(),
            )
        })?;

        // NAN-1562: scope the subsearch to its own dataset. Cross-dataset only
        // when the subsearch targets a DIFFERENT dataset than the outer query —
        // `dataset=logs` from a logs query stays byte-identical. The clone shares
        // the Arc<profile> until `with_dataset` swaps it; its own
        // `generation_time_range` starts empty, so seed it from the outer range
        // for any nested subsearch resolution.
        // O8 (NAN-1721): compare by DATASET IDENTITY, not `table_name` strings —
        // an OCSF/tenant-prefixed logs table (`ocsf_logs` != `"logs"`) is NOT a
        // different dataset; the string form falsely flagged it cross-dataset and
        // re-pointed the sub at the wrong (`"logs"`) table (see `with_dataset`,
        // which now restores the captured `base_table` on a `Dataset::Logs` swap).
        let cross_dataset = subsearch_dataset
            .map(|ds| ds != self.dataset)
            .unwrap_or(false);
        let sub_gen_owned: Option<ClickHouseSqlGenerator> = if cross_dataset {
            let g = self.clone().with_dataset(subsearch_dataset.unwrap());
            match g.generation_time_range.write() {
                Ok(mut guard) => *guard = Some(time_range.clone()),
                Err(poisoned) => *poisoned.into_inner() = Some(time_range.clone()),
            }
            Some(g)
        } else {
            None
        };
        // `sub_gen` resolves the subsearch side (table, time column, return field,
        // search expr); `self` resolves the outer field.
        let sub_gen: &ClickHouseSqlGenerator = sub_gen_owned.as_ref().unwrap_or(self);

        // Walk the subsearch Query to extract the search expression and return fields
        let stages = self.collect_stages(subsearch);

        // Find the search expression (first stage)
        let search_expr = stages.iter().find_map(|s| match s {
            super::QueryStage::Search(expr) => Some(*expr),
            _ => None,
        });

        // Find the return command to get the target field(s)
        let return_fields: Vec<&str> = stages
            .iter()
            .filter_map(|s| match s {
                super::QueryStage::Command(Command::Return { fields, .. }) => {
                    Some(fields.iter().map(|f| f.as_str()).collect::<Vec<_>>())
                }
                _ => None,
            })
            .flatten()
            .collect();

        // Determine which field to SELECT from the subsearch
        // Default to the outer field name if no return command specified
        let return_field = if return_fields.is_empty() {
            field
        } else {
            return_fields[0]
        };

        // NAN-1562 bound: a cross-dataset IN needs a usable key — the equality
        // bridge between the outer field and the subsearch return field. An empty
        // outer field has no column to compare against; reject with an actionable
        // error rather than emitting a nonsensical IN.
        if cross_dataset && field.trim().is_empty() {
            return Err(SqlGenError::UnsupportedOperation(
                "cross-dataset correlation requires a join key, e.g. \
                 `trace_id IN [dataset=logs … | return trace_id]`"
                    .to_string(),
            ));
        }

        // NAN-5620: a subsearch with stages (`stats`, `where`, `sort`, `head`,
        // `eval`, `dedup`, …) runs its WHOLE pipeline. Only a bare search
        // (`[search … | return f]`) keeps the single-scan form below.
        let plan = in_subsearch_plan(&stages)?;
        let cap = plan.cap;
        if !plan.body.is_empty() {
            return self.generate_in_subsearch_pipeline(field, subsearch, negated, sub_gen, return_field, &plan, time_range);
        }

        // Build a single WHERE with the time range and the subsearch's search
        // expression — `optimize_move_to_prewhere` does placement (NAN-1412).
        // The time column is the SUBSEARCH dataset's (NAN-1562 fixes the
        // pre-existing hardcoded `timestamp` that was wrong for spans
        // `start_time`); a `dataset=risk` subsearch neutralizes the bound
        // entirely (fixed trailing windows baked into its derived base source,
        // NAN-1798 P2).
        // NAN-4934: the subsearch side scans the base table, so it must not read
        // the outer pipeline's stage_0 aliases (an IN-subsearch in a later
        // `| where` runs while they are in scope). Restored before the outer
        // field below, which does read them.
        let outer_tail_aliases = sub_gen.swap_stage_tail_aliases(Default::default());
        let sub_side = (|| -> Result<(String, String), SqlGenError> {
            let mut where_clause =
                sub_gen.time_bound_predicate(sub_gen.time_column(), time_range);
            if let Some(expr) = search_expr {
                let where_sql = sub_gen.generate_search_expr(expr)?;
                where_clause = format!("{} AND ({})", where_clause, where_sql);
            }

            // Build the SELECT expression for the return field against the SUBSEARCH
            // dataset (profile-aware: direct column for promoted/UDM columns, native
            // `event` subcolumn access for an OCSF tail path (NAN-1426),
            // `ext.{field}` for a UDM Unknown — byte-identical for UDM).
            Ok((where_clause, sub_gen.field_access_expr(return_field, "String")))
        })();
        sub_gen.swap_stage_tail_aliases(outer_tail_aliases);
        let (where_clause, return_field_expr) = sub_side?;

        // Build the outer field expression against the OUTER dataset (`self`).
        let outer_field_expr = self.field_access_expr(field, "String");

        let op = if negated { "NOT IN" } else { "IN" };

        // Comparison form per side's type (NAN-1562). The outer field is typed
        // under `self`'s profile; the RETURN field is typed under the SUBSEARCH
        // dataset's profile (`sub_gen`) — they can differ across datasets. The
        // numeric, no-coercion form is only safe when BOTH sides are numeric.
        // Otherwise compare as strings: previously `lower(<numeric col>)` was
        // emitted whenever the OUTER side was a string, which threw Code 43
        // (`lower` wants String) for `user IN [dataset=spans … | return
        // duration_ns]` (UInt64 sub side). `toString()` normalizes either type
        // to a comparable String without presuming the column is already String
        // (which `lower()` does).
        let outer_numeric = self.profile.is_numeric_field(field);
        let return_numeric = sub_gen.profile.is_numeric_field(return_field);
        if outer_numeric && return_numeric {
            Ok(format!(
                "{} {} (SELECT DISTINCT {} FROM {} WHERE {} LIMIT {})",
                outer_field_expr,
                op,
                return_field_expr,
                sub_gen.table_name,
                where_clause,
                cap,
            ))
        } else if self.is_plain_string_physical_column(field)
            && sub_gen.is_plain_string_physical_column(return_field)
        {
            // NAN-1634: with BOTH sides plain physical String columns
            // (non-Nullable, DEFAULT '') the `toString()` wrap is a strict
            // identity that only orphans the outer column's
            // expression-matched bloom skip index (2.98x granules restored on
            // a 24h `src_ip IN [subsearch]`). The mixed-type sides the wrap
            // exists for (UUID / numeric-vs-string / Map / spill — the
            // NAN-1562 coercion cases) fail the gate and keep it.
            Ok(format!(
                "{} {} (SELECT DISTINCT {} FROM {} WHERE {} LIMIT {})",
                outer_field_expr,
                op,
                return_field_expr,
                sub_gen.table_name,
                where_clause,
                cap,
            ))
        } else {
            Ok(format!(
                "toString({}) {} (SELECT DISTINCT toString({}) FROM {} WHERE {} LIMIT {})",
                outer_field_expr,
                op,
                return_field_expr,
                sub_gen.table_name,
                where_clause,
                cap,
            ))
        }
    }
}

/// The column a full-pipeline IN subsearch exposes its return value as
/// (NAN-5620). The return field is evaluated by the subsearch's own last
/// stage, so a stats output, an eval alias or a raw column all resolve the way
/// the pipeline names them.
const IN_SUBSEARCH_VALUE: &str = "_nano_in_value";

/// How an `IN [ ]` subsearch runs (NAN-5620).
struct InSubsearchPlan<'a> {
    /// The stages to compile before its `return`; empty for a bare search
    /// (the single-scan form).
    body: Vec<&'a Command>,
    /// Most DISTINCT values the subquery returns: 10,000, or `return N`'s N
    /// when smaller (`return N` means N distinct values).
    cap: usize,
}

/// Read the subsearch's stages: `return` must be last and name one field,
/// and any stage that cannot run inside an IN subquery is refused, never
/// dropped.
fn in_subsearch_plan<'a>(stages: &[super::QueryStage<'a>]) -> Result<InSubsearchPlan<'a>, SqlGenError> {
    let refuse = |msg: String| Err(SqlGenError::UnsupportedOperation(msg));
    let commands: Vec<&Command> = stages
        .iter()
        .filter_map(|s| match s {
            super::QueryStage::Command(c) => Some(*c),
            super::QueryStage::Search(_) => None,
        })
        .collect();
    let mut cap = SUBSEARCH_RESULT_LIMIT;
    let body = match commands.split_last() {
        Some((Command::Return { count, fields }, body)) => {
            if fields.len() > 1 {
                return refuse(format!(
                    "`return {}`: an IN [ ] subsearch matches one field; return one",
                    fields.join(", ")
                ));
            }
            // `return f` parses as count 1 and has always meant "every
            // value"; an explicit `return N f` (N > 1) keeps N distinct values.
            if *count > 1 {
                cap = (*count).min(SUBSEARCH_RESULT_LIMIT);
            }
            body
        }
        _ => commands.as_slice(),
    };
    for c in body {
        if matches!(c, Command::Return { .. }) {
            return refuse("`return` must be the last stage of an IN [ ] subsearch".to_string());
        }
        let supported = matches!(
            c,
            Command::Stats { .. }
                | Command::Where { .. }
                | Command::Eval { .. }
                | Command::Sort { .. }
                | Command::Head { .. }
                | Command::Dedup { .. }
                | Command::Fields { .. }
                | Command::Table { .. }
                | Command::Rename { .. }
        );
        if !supported {
            return refuse(format!(
                "`{}` cannot run inside an IN [ ] subsearch (supported: stats, where, eval, sort, head, dedup, \
                 fields, table, rename)",
                command_label(c)
            ));
        }
    }
    Ok(InSubsearchPlan { body: body.to_vec(), cap })
}

/// The nPL name of a command, for an error message.
fn command_label(c: &Command) -> String {
    let dbg = format!("{c:?}");
    dbg.split(|ch: char| !ch.is_alphanumeric()).next().unwrap_or("this command").to_lowercase()
}

/// `stats values(f) [by …]` as the subsearch's last stage, returning `f` or
/// the aggregate's output name: the values it collects are the distinct
/// non-empty `f` of the rows before it, whatever the grouping. `Some(f)`.
fn returned_values_field<'q>(last: &'q Command, return_field: &str) -> Option<&'q str> {
    let Command::Stats { aggregations, .. } = last else { return None };
    let [agg] = aggregations.as_slice() else { return None };
    if agg.func != AggFunc::Values || agg.condition.is_some() || agg.field_expr.is_some() {
        return None;
    }
    let f = agg.field.as_deref()?;
    (return_field == f || return_field == agg.output_alias()).then_some(f)
}

impl ClickHouseSqlGenerator {
    /// `field IN [search … | <stages> | return f]` (NAN-5620): the subsearch
    /// is compiled by the production generator as a complete query (same
    /// dataset, same time range, same source-scope gate, which the scope
    /// injection already placed in the subsearch's search) and the IN reads
    /// its output: `field IN (SELECT DISTINCT v FROM (<pipeline>) LIMIT cap)`.
    /// The cap counts DISTINCT values, outside the pipeline, exactly as the
    /// single-scan form does; a `head` inside the pipeline is the pipeline's
    /// own row limit.
    #[allow(clippy::too_many_arguments)]
    fn generate_in_subsearch_pipeline(
        &self,
        field: &str,
        subsearch: &Query,
        negated: bool,
        sub_gen: &ClickHouseSqlGenerator,
        return_field: &str,
        plan: &InSubsearchPlan<'_>,
        time_range: &crate::query::sql_gen::TimeRange,
    ) -> Result<String, SqlGenError> {
        // The pipeline without its trailing `return`.
        let mut body = match subsearch {
            Query::Piped { source, command: Command::Return { .. } } => source.as_ref().clone(),
            other => other.clone(),
        };
        let mut return_field = return_field.to_string();
        // `stats values(f)` (one comma-joined string) returns its values:
        // the distinct non-empty `f` of the rows feeding it.
        let mut non_empty = false;
        let values_of = match &body {
            Query::Piped { source, command } => {
                returned_values_field(command, &return_field).map(|f| (f.to_string(), source.as_ref().clone()))
            }
            Query::Search(_) => None,
        };
        if let Some((f, source)) = values_of {
            return_field = f;
            body = source;
            non_empty = true;
        }
        // A pipeline that projects (stats, table, fields) must still output
        // the returned field; otherwise ClickHouse fails on an unknown column
        // deep in the query. Say which field and what the pipeline outputs.
        let stages = self.collect_stages(&body);
        // A projecting pipeline (stats, table, fields) outputs named columns:
        // read the returned one by name. (An eval after it would widen the
        // base scan and lose a UDM ext group-by key's stage_0 alias.)
        let projected = match sub_gen.pipeline_output_shape(&stages) {
            super::OutputShape::Columns(cols) => {
                let want = normalize_field_name(&return_field);
                match cols.iter().find(|c| *c == want || **c == return_field) {
                    Some(c) => Some(escape_identifier(c)),
                    None => {
                        return Err(SqlGenError::UnsupportedOperation(format!(
                            "the IN [ ] subsearch returns `{return_field}`, but its pipeline outputs only {}",
                            cols.iter().map(|c| format!("`{c}`")).collect::<Vec<_>>().join(", ")
                        )))
                    }
                }
            }
            _ => None,
        };
        // Otherwise one eval names the returned value (a raw column, an OCSF
        // tail path or an ext field all resolve the way the pipeline reads
        // them). Either way the rows keep the pipeline's own order: an eval
        // passes rows through in the order of the stage before it, so
        // `sort … | head N` keeps the top N, and the generation is not
        // `unordered`, so a bare `head N` keeps the newest N as it does at the
        // top level.
        let (query, value) = match projected {
            Some(column) => (body, column),
            None => (
                Query::Piped {
                    source: Box::new(body),
                    command: Command::Eval {
                        assignments: vec![EvalAssignment {
                            field: IN_SUBSEARCH_VALUE.to_string(),
                            expression: EvalExpression::Field(return_field.clone()),
                        }],
                    },
                },
                escape_identifier(IN_SUBSEARCH_VALUE),
            ),
        };
        let options = super::QueryOptions { limit: None, omit_settings: true, ..Default::default() };
        // A fresh clone: its own generation state, the same dataset,
        // profile, table routing and source-scope deny set, and its own
        // `sub<n>_` CTE prefix (NAN-5628): the pipeline's `WITH` sits inside
        // the outer `stage_0`, so reusing `stage_*` shadowed the outer CTEs.
        let inner_sql = sub_gen.nested_pipeline_generator().generate_with_options(&query, time_range, &options)?;
        let outer_field_expr = self.field_access_expr(field, "String");
        let op = if negated { "NOT IN" } else { "IN" };
        let outer_numeric = self.profile.is_numeric_field(field);
        let return_numeric = sub_gen.profile.is_numeric_field(&return_field);
        let inner = inner_sql.trim().replace('\n', "\n    ");
        let filter = if non_empty { format!(" WHERE toString({value}) != ''") } else { String::new() };
        let cap = plan.cap;
        // The bare forms mirror the single-scan path (NAN-1562 / NAN-1634):
        // no toString() where both sides already compare as-is, so the outer
        // column's skip index still applies.
        let both_plain_strings =
            self.is_plain_string_physical_column(field) && sub_gen.is_plain_string_physical_column(&return_field);
        if (outer_numeric && return_numeric) || both_plain_strings {
            Ok(format!(
                "{outer_field_expr} {op} (SELECT DISTINCT {value} FROM (\n    {inner}\n){filter} LIMIT {cap})"
            ))
        } else {
            Ok(format!(
                "toString({outer_field_expr}) {op} (SELECT DISTINCT toString({value}) FROM (\n    {inner}\n){filter} LIMIT {cap})"
            ))
        }
    }
}

/// NAN-4289: the legs of the maximal AND (`and = true`) or OR chain rooted at
/// `expr`, in source order. A parenthesized group of the same operator is
/// part of the chain (`a AND (b AND c)` is `a AND b AND c`); anything else is
/// one leg.
fn chain_legs(expr: &SearchExpr, and: bool) -> Vec<&SearchExpr> {
    let mut legs = Vec::new();
    let mut pending = vec![expr];
    while let Some(next) = pending.pop() {
        match next {
            SearchExpr::And(left, right) if and => {
                pending.push(right);
                pending.push(left);
            }
            SearchExpr::Or(left, right) if !and => {
                pending.push(right);
                pending.push(left);
            }
            SearchExpr::Group(inner)
                if matches!((and, &**inner), (true, SearchExpr::And(..)) | (false, SearchExpr::Or(..))) =>
            {
                pending.push(inner);
            }
            leg => legs.push(leg),
        }
    }
    legs
}

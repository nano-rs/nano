// SPDX-License-Identifier: AGPL-3.0-or-later

//! Field name validation against the UDM schema
//!
//! Validates field references in queries, suggests corrections for typos,
//! and allows ext JSON fields that don't closely match UDM fields.

use crate::query::ast::{Command, Query, RexMode, RiskScoreExpr, SearchExpr};
use crate::udm::fields::UdmField;
use std::collections::HashSet;
use std::str::FromStr;

use super::derived_fields::collect_command_output_fields;

/// Error type for field validation
#[derive(Debug, Clone)]
pub struct FieldValidationError {
    pub field_name: String,
    pub message: String,
    pub suggestions: Vec<String>,
}

impl std::fmt::Display for FieldValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)?;
        if !self.suggestions.is_empty() {
            write!(f, "\n\nDid you mean one of these?\n")?;
            for suggestion in &self.suggestions {
                write!(f, "  - {}\n", suggestion)?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for FieldValidationError {}

/// Validate that a field name is a valid UDM field
///
/// Returns Ok(UdmField) if the field is valid, or Err with suggestions if invalid.
///
/// # Examples
///
/// ```
/// use nanosiem_query::query::validation::validate_field_name;
///
/// // Valid field
/// assert!(validate_field_name("src_ip").is_ok());
///
/// // Invalid field with suggestions
/// let err = validate_field_name("source_ip").unwrap_err();
/// assert!(err.suggestions.contains(&"src_ip".to_string()));
/// ```
/// Check that a field name has a safe syntactic format (no parentheses, SQL operators, etc.)
///
/// Ordinary field names must match `^[a-zA-Z_]([a-zA-Z0-9_.]|~[01])*$`.
/// Under `unmapped.*` / `ext.*` (whose segments are always emitted as quoted
/// JSON path segments in ClickHouse SQL), safe vendor-key characters
/// (`-`, `/`, `:`, `@`, `$`, ASCII space `' '`, and leading digits after the
/// prefix) are also permitted, while control characters, NULs, invalid `~`
/// escapes, and SQL-injection metacharacters remain blocked.
pub fn validate_field_name_format(field_name: &str) -> Result<(), FieldValidationError> {
    if field_name.is_empty() {
        return Err(FieldValidationError {
            field_name: field_name.to_string(),
            message: "Field name cannot be empty".to_string(),
            suggestions: vec![],
        });
    }

    // First character must be a letter or underscore
    let first = field_name.chars().next().unwrap();
    if !first.is_ascii_alphabetic() && first != '_' {
        return Err(FieldValidationError {
            field_name: field_name.to_string(),
            message: format!(
                "Invalid field name '{}': must start with a letter or underscore",
                field_name
            ),
            suggestions: vec![],
        });
    }

    // Vendor JSON paths (`unmapped.*` / `ext.*`) carry native producer keys such
    // as HTTP headers (`x-forwarded-for`), Kubernetes labels (`app.kubernetes.io/name`),
    // AWS condition keys (`aws:SourceIp`), Logstash fields (`@timestamp`),
    // Mongo/JSON-LD keys (`$id`), Windows labels with spaces, or numeric segments.
    // Codegen quotes every JSON path segment, so these safe vendor characters
    // never reach SQL bare; control chars, NULs, quotes, parens, semicolons, and
    // SQL operators remain strictly forbidden.
    if let Some(tail) = field_name
        .strip_prefix("unmapped.")
        .or_else(|| field_name.strip_prefix("ext."))
    {
        let mut chars = tail.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '~' && matches!(chars.peek(), Some('0' | '1')) {
                chars.next();
                continue;
            }
            if !ch.is_ascii_alphanumeric()
                && !matches!(ch, '_' | '.' | '-' | '/' | ':' | '@' | '$' | ' ')
            {
                return Err(FieldValidationError {
                    field_name: field_name.to_string(),
                    message: format!(
                        "Invalid field name '{}': contains illegal character '{}'. Vendor field paths may only contain letters, digits, underscores, dots, '-', '/', ':', '@', '$', and spaces.",
                        field_name, ch
                    ),
                    suggestions: vec![],
                });
            }
        }
        return Ok(());
    }

    // Remaining characters must be alphanumeric, underscore, or dot (for nested
    // fields). NAN-5849: `~` only as the RFC 6901 escape `~0` / `~1` of a key
    // whose dots the ingest lane escaped (`unmapped.a~1b`); codegen quotes
    // every JSON path segment, so it never reaches SQL bare.
    let mut chars = field_name.chars().skip(1).peekable();
    while let Some(ch) = chars.next() {
        if ch == '~' && matches!(chars.peek(), Some('0' | '1')) {
            chars.next();
            continue;
        }
        if !ch.is_ascii_alphanumeric() && ch != '_' && ch != '.' {
            return Err(FieldValidationError {
                field_name: field_name.to_string(),
                message: format!(
                    "Invalid field name '{}': contains illegal character '{}'. Field names may only contain letters, digits, underscores, and dots.",
                    field_name, ch
                ),
                suggestions: vec![],
            });
        }
    }

    Ok(())
}

/// Validate the syntactic format of a wildcard field pattern (`src_*`, `*_ip`).
///
/// `table` / `fields` accept glob-style patterns that codegen expands against
/// schema columns and pipeline-computed fields (`expand_wildcard`, #2064), so
/// they are not literal field references and must bypass [`is_valid_field`]
/// (NAN-1380). They still get a format gate: the same alphabet as field names
/// plus `*`, so SQL metacharacters can't ride in on a "pattern".
fn validate_wildcard_pattern_format(pattern: &str) -> Result<(), FieldValidationError> {
    for ch in pattern.chars() {
        if !ch.is_ascii_alphanumeric() && ch != '_' && ch != '.' && ch != '*' {
            return Err(FieldValidationError {
                field_name: pattern.to_string(),
                message: format!(
                    "Invalid field pattern '{}': contains illegal character '{}'. Field patterns may only contain letters, digits, underscores, dots, and '*' wildcards.",
                    pattern, ch
                ),
                suggestions: vec![],
            });
        }
    }
    Ok(())
}

pub fn validate_field_name(field_name: &str) -> Result<UdmField, FieldValidationError> {
    // Reject syntactically invalid field names (e.g. "version()", "1+1")
    validate_field_name_format(field_name)?;

    // Check direct UDM field match first
    if let Ok(field) = UdmField::from_str(field_name) {
        return Ok(field);
    }

    // Check known aliases (fields accepted in queries that map to UDM columns)
    if let Some(canonical) = resolve_field_alias(field_name) {
        if let Ok(field) = UdmField::from_str(canonical) {
            return Ok(field);
        }
    }

    // Field not found - generate suggestions
    let suggestions = suggest_similar_fields(field_name, 5);
    Err(FieldValidationError {
        field_name: field_name.to_string(),
        message: format!("Unknown field '{}' in query", field_name),
        suggestions,
    })
}

/// Resolve a field alias to its canonical UDM field name.
///
/// These aliases are accepted in queries and transparently mapped to the
/// underlying UDM column during SQL generation (see `field_utils.rs` and
/// `clickhouse_sql_gen.rs`). The validator must accept them too.
fn resolve_field_alias(field_name: &str) -> Option<&'static str> {
    match field_name {
        "process" => Some("command_line"),
        "parent_process" => Some("parent_command_line"),
        _ => None,
    }
}

/// Suggest similar field names for a typo or unknown field
///
/// Uses Levenshtein distance to find the closest matching field names.
/// Returns up to `max_suggestions` field names sorted by similarity.
///
/// # Examples
///
/// ```ignore
/// use nanosiem_query::query::validation::suggest_similar_fields;
///
/// let suggestions = suggest_similar_fields("source_ip", 3);
/// assert!(!suggestions.is_empty());
/// ```
pub fn suggest_similar_fields(field_name: &str, max_suggestions: usize) -> Vec<String> {
    let all_fields = UdmField::all();
    suggest_similar_fields_in(
        field_name,
        all_fields.iter().map(|field| field.column_name()),
        max_suggestions,
    )
}

/// [`suggest_similar_fields`] over an explicit candidate set (NAN-5275).
///
/// The detection editor suggests from the field universe of the schema the
/// query actually runs against: OCSF promoted columns on an OCSF tenant, the
/// risk grain's columns for `dataset=risk`. The UDM list was wrong for both.
/// Ties keep candidate order, so pass the most useful fields first.
pub fn suggest_similar_fields_in<'a>(
    field_name: &str,
    candidates: impl IntoIterator<Item = &'a str>,
    max_suggestions: usize,
) -> Vec<String> {
    // Suggest only reasonably close names
    // (distance <= 3 or within 50% of the field name length).
    let max_distance = std::cmp::max(3, field_name.chars().count() / 2);
    let needle = field_name.to_ascii_lowercase();
    let mut seen = HashSet::new();
    let mut scored_fields: Vec<(String, usize)> = candidates
        .into_iter()
        .filter(|field| seen.insert(*field))
        .filter_map(|field_str| {
            levenshtein_within(&needle, &field_str.to_ascii_lowercase(), max_distance)
                .map(|distance| (field_str.to_string(), distance))
        })
        .collect();

    // Sort by distance (lower is better); stable, so ties keep candidate order.
    scored_fields.sort_by_key(|(_, distance)| *distance);

    scored_fields
        .into_iter()
        .take(max_suggestions)
        .map(|(field, _)| field)
        .collect()
}

/// Longest name compared for typos. No schema field comes near it, and the
/// name is caller-supplied text of any length (NAN-6307).
const MAX_TYPO_CHECK_CHARS: usize = 256;

/// The Levenshtein distance between two strings (the fewest single-character
/// insertions, deletions or substitutions that turn one into the other) when
/// it is at most `max`, else `None`.
///
/// Stops as soon as the distance must exceed `max`, so a name far longer than
/// any candidate costs nothing. Counts characters, not bytes (Carbon-12 P2-11).
pub(crate) fn levenshtein_within(s1: &str, s2: &str, max: usize) -> Option<usize> {
    let count = |s: &str| s.chars().take(MAX_TYPO_CHECK_CHARS + 1).count();
    let (len1, len2) = (count(s1), count(s2));
    if len1 > MAX_TYPO_CHECK_CHARS || len2 > MAX_TYPO_CHECK_CHARS || len1.abs_diff(len2) > max {
        return None;
    }
    let c2s: Vec<char> = s2.chars().collect();
    // `row[j]` is the distance between the first `i` chars of s1 and the
    // first `j` chars of s2.
    let mut row: Vec<usize> = (0..=len2).collect();
    for (i, c1) in s1.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        let mut best = row[0];
        for (j, c2) in c2s.iter().enumerate() {
            let substitution = diagonal + usize::from(c1 != *c2);
            diagonal = row[j + 1];
            row[j + 1] = substitution.min(diagonal + 1).min(row[j] + 1);
            best = best.min(row[j + 1]);
        }
        // No later row can hold a smaller value than this one's minimum.
        if best > max {
            return None;
        }
    }
    (row[len2] <= max).then_some(row[len2])
}

#[cfg(test)]
fn levenshtein_distance(s1: &str, s2: &str) -> usize {
    levenshtein_within(s1, s2, usize::MAX).expect("short test names")
}

/// True when `shorter` equals `longer` with a single `'_'` removed
/// (e.g. `rawdata` vs `raw_data`, `ismfa` vs `is_mfa`).
fn is_single_underscore_deletion(shorter: &str, longer: &str) -> bool {
    if shorter.len() + 1 != longer.len() {
        return false;
    }
    let a = shorter.as_bytes();
    let b = longer.as_bytes();
    let mut i = 0;
    while i < a.len() && a[i] == b[i] {
        i += 1;
    }
    b[i] == b'_' && a[i..] == b[i + 1..]
}

/// Exempt single-segment vendor naming variants (`rawdata`, `class_id`,
/// `category_id`, `ismfa`, `activityid`, …) from the OCSF typo gate when they
/// only collide with an OCSF-specific single-segment snake_case column via
/// underscore removal or `_uid` → `_id` naming. Dotted OCSF paths (`user.uid`)
/// and UDM aliases (`src_ip`, `user_id`, `resource_id`) are NOT exempted so
/// genuine typos and `ocsf.rs` click-to-filter guards remain enforced.
fn is_exempt_ocsf_column_variant(field_name: &str, candidate: &str) -> bool {
    if field_name.contains('.') || candidate.contains('.') {
        return false;
    }
    let is_ocsf_internal_snake = candidate == "raw_data"
        || candidate == "is_mfa"
        || candidate.ends_with("_uid")
        || candidate.ends_with("_id")
        || candidate.ends_with("_name");
    if !is_ocsf_internal_snake {
        return false;
    }
    if is_single_underscore_deletion(field_name, candidate) {
        return true;
    }
    if let Some(stem) = candidate.strip_suffix("_uid") {
        if field_name.strip_suffix("_id") == Some(stem) {
            return true;
        }
    }
    false
}

/// Optimal string alignment (Damerau-Levenshtein) distance: counts single-char
/// insertion, deletion, substitution, OR adjacent transposition (`usre` ↔ `user`,
/// `user.nmae` ↔ `user.name`) as edit distance 1.
fn damerau_levenshtein_distance(s1: &str, s2: &str) -> usize {
    let a: Vec<char> = s1.chars().collect();
    let b: Vec<char> = s2.chars().collect();
    let n = a.len();
    let m = b.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate().take(n + 1) {
        row[0] = i;
    }
    for j in 0..=m {
        d[0][j] = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = best;
        }
    }
    d[n][m]
}

/// Validate all field references in a query
///
/// Walks through the query AST and validates all field names against UDM fields,
/// derived fields from pipeline stages, and potential ext JSON fields.
///
/// Fields that closely match a UDM field are flagged as likely typos. Fields with
/// no close UDM match are allowed through as potential ext JSON fields.
///
/// # Examples
///
/// ```
/// use nanosiem_query::query::{parse_query, validation::validate_query_fields};
///
/// // Typo "source_ip" is close to "src_ip" — caught as error
/// let query = parse_query("source_ip=192.168.1.1").unwrap();
/// let errors = validate_query_fields(&query);
/// assert_eq!(errors.len(), 1);
/// assert_eq!(errors[0].field_name, "source_ip");
/// ```
pub fn validate_query_fields(query: &Query) -> Vec<FieldValidationError> {
    validate_query_fields_with_profile(query, None)
}

/// Profile-aware variant of [`validate_query_fields`] (NAN-1380).
///
/// The typo gate in [`is_valid_field`] measures edit distance against the UDM
/// field universe only, so a real column of the *active* schema that happens to
/// sit near a UDM name (`.`→`_` costs one edit: OCSF `user.name` vs UDM
/// `user_name`) would be rejected as a typo. Passing the active
/// [`SchemaProfile`](crate::schema::SchemaProfile) lets the validator accept any
/// name the schema itself knows (promoted OCSF columns, UDM explicit columns)
/// before the distance heuristic runs. `None` preserves the profile-blind
/// behavior for callers without a schema context.
pub fn validate_query_fields_with_profile(
    query: &Query,
    profile: Option<&dyn crate::schema::SchemaProfile>,
) -> Vec<FieldValidationError> {
    let mut errors = Vec::new();
    let mut derived = HashSet::new();
    validate_query_fields_recursive(query, &mut errors, &mut derived, profile);
    errors
}

/// The output column a `sort` key of the form `func(field)` refers to — the
/// bare function name, mirroring the Sort codegen arm. `None` for plain keys.
fn sort_aggregate_column(key: &str) -> Option<&str> {
    let open = key.find('(')?;
    let func = &key[..open];
    (key.ends_with(')')
        && !func.is_empty()
        && func.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some(func)
}

/// Check if a field is valid in pipeline context.
///
/// A field is valid if it's:
/// 1. A derived field from a prior pipeline stage (stats alias, eval, etc.)
/// 2. A known UDM field or alias
/// 3. An unknown field that doesn't closely resemble a UDM field (likely an ext JSON field)
///
/// Only rejects fields that have similar UDM matches (suggesting a typo) or that fail
/// the safe-format check. Fields with no close UDM match (but a valid format) are allowed
/// through as potential ext JSON fields — the SQL generator handles these via JSON extraction.
fn is_valid_field(
    field_name: &str,
    derived: &HashSet<String>,
    profile: Option<&dyn crate::schema::SchemaProfile>,
) -> Result<(), FieldValidationError> {
    if derived.contains(&field_name.to_lowercase()) {
        return Ok(());
    }
    // SECURITY (NAN-1354): enforce a safe syntactic format for EVERY non-derived
    // field reference, unconditionally. Previously the format check lived only
    // inside `validate_field_name` and was re-raised below solely when the name
    // was close to a UDM field — so a format-invalid name far from any UDM field
    // (e.g. a quoted `rename "v()" as x`) slipped through this gate. Codegen still
    // escapes such names, but this validator is the documented input-side guard
    // and must reject them outright. Derived fields (pipeline output aliases) are
    // exempt by the early return above: codegen owns their escaping (see the
    // output-name note in `validate_command_fields`).
    validate_field_name_format(field_name)?;
    reject_doubled_spill_namespace(field_name)?;
    // NAN-5348: after `| inputlookup` the rows are lookup-table rows: any
    // well-formed name may be one of its columns (`host`, `app`), so neither
    // the retired-name refusal nor the log-schema typo gate applies.
    if derived.contains(LOOKUP_ROWS_MARKER) {
        return Ok(());
    }
    if let Some(p) = profile {
        reject_retired_field(field_name, p)?;
        // `dataset="deviations"` (`SchemaId::Deviations`, class_uid = 2099) is a
        // strict closed schema materialized by `nano/spool` with no `unmapped`/
        // `ext` spill JSON: reject any non-derived field outside `DEVIATIONS_COLUMNS`
        // (and the inline `dataset` selector) so hallucinated/typo/banned fields
        // never silently pass validation.
        if p.id() == crate::schema::SchemaId::Deviations {
            if field_name.eq_ignore_ascii_case("dataset") || p.is_known_field(field_name) {
                return Ok(());
            }
            let suggestions = suggest_similar_fields_in(
                field_name,
                p.fields().iter().map(|f| f.name),
                5,
            );
            return Err(FieldValidationError {
                field_name: field_name.to_string(),
                message: format!(
                    "Unknown field '{}' in dataset=\"deviations\" query.",
                    field_name
                ),
                suggestions,
            });
        }
    }

    match validate_field_name(field_name) {
        Ok(_) => Ok(()),
        Err(err) => {
            // NAN-1380 (G5): before the UDM-distance typo gate, consult the
            // active schema profile. A name the active schema itself knows —
            // a promoted OCSF column (`user.name`, `file.path`, `process.pid`)
            // or a UDM explicit column — is a real column reference, never a
            // typo, even when it sits one edit away from a UDM field name
            // (`.`→`_` costs exactly 1). Without this, native OCSF names near
            // a UDM alias are 400-rejected under the OCSF profile.
            if let Some(p) = profile {
                if p.is_known_field(field_name) {
                    return Ok(());
                }
                if p.id() == crate::schema::SchemaId::Ocsf && p.is_queryable_field(field_name) {
                    return Ok(());
                }
                // O6 (NAN-1721): a name the active profile resolves to a `Map`
                // attribute key — the spans `attributes`/`resource_attributes`
                // tail or the metrics tags tail (`FieldResolution::MapKey`) — is
                // a real attribute reference, never a UDM typo. Un-promoted OTel
                // attributes are the flagship span/metric filter surface
                // (NAN-1555), but common dotted names sit within one edit of a
                // UDM column (`http.method` vs `http_method`, `user.name` vs
                // `user_name`) and the distance gate below 400-rejects them.
                // Accept MapKey-resolvable names before the typo gate. UDM/OCSF
                // never resolve to `MapKey` (their tail is a JSON column), so
                // this is inert under the logs profiles.
                if matches!(
                    p.resolve(field_name),
                    crate::schema::FieldResolution::MapKey { .. }
                ) {
                    return Ok(());
                }
            }
            // Ingest-time & `| resolve_identity` IP-reassignment provenance fields
            // (`identity_source`, `identity_confidence`, `reassignment_suspected`,
            // `identity_gap_secs`, `identity_candidates` + prefixed variants) are valid
            // both when stamped at ingest by `enrich.rs` and downstream of `| resolve_identity`.
            let lower = field_name.to_lowercase();
            if is_identity_provenance_field(&lower) {
                return Ok(());
            }
            // Under OCSF, bare non-colliding vendor keys (`gcp_resource_type`,
            // `task`, `cluster_name`, `jsonPayload.backendTargetProjectNumber`,
            // camelCase keys like `rawData`/`isMfa`/`classUid`/`activityId`, and
            // common vendor variants like `rawdata`/`class_id`) are first-class
            // fields backed by the `unmapped` spill. Do NOT false-reject them
            // against the 512 dead UDM-only columns or case-insensitive distance
            // checks; compare case-sensitively (OCSF columns & UDM aliases are
            // strictly lowercase snake_case, whereas vendor JSON keys are often
            // camelCase) with Damerau-Levenshtein <= 1 (length >= 4 so 2-char
            // `id` does not swallow `sid`/`uid`), exempting single-segment
            // underscore-removal and `_uid`→`_id` vendor variants of OCSF-only
            // columns (`raw_data`, `is_mfa`, `*_uid`, `*_id`, `*_name`), plus
            // the pinned `source_ip` typo.
            if let Some(p) = profile {
                if p.id() == crate::schema::SchemaId::Ocsf {
                    if lower == "source_ip" {
                        return Err(FieldValidationError {
                            field_name: field_name.to_string(),
                            message: format!(
                                "Unknown field '{}' in query. If this is a vendor field in unmapped, prefix it with 'unmapped.{}'.",
                                field_name, field_name
                            ),
                            suggestions: err.suggestions,
                        });
                    }
                    let ocsf_schema_candidates = || {
                        p.fields()
                            .iter()
                            .map(|f| f.name)
                            .chain(["source_type", "timestamp", "raw_data", "message"])
                    };
                    let ocsf_udm_alias_candidates = || {
                        UdmField::all()
                            .iter()
                            .map(|f| f.column_name())
                            .filter(|c| {
                                p.udm_column_sql(c).is_some()
                                    && !p.fields().iter().any(|f| f.name == *c)
                            })
                    };
                    let is_ocsf_typo = ocsf_schema_candidates()
                        .filter(|c| c.len() >= 4 && !is_exempt_ocsf_column_variant(field_name, c))
                        .any(|c| {
                            field_name.len().abs_diff(c.len()) <= 1
                                && damerau_levenshtein_distance(field_name, c) <= 1
                        })
                        || ocsf_udm_alias_candidates().filter(|c| c.len() >= 4).any(|c| {
                            field_name.len().abs_diff(c.len()) <= 1
                                && damerau_levenshtein_distance(field_name, c) <= 1
                        });
                    if is_ocsf_typo {
                        let suggestions = suggest_similar_fields_in(
                            field_name,
                            ocsf_schema_candidates().chain(ocsf_udm_alias_candidates()),
                            5,
                        );
                        return Err(FieldValidationError {
                            field_name: field_name.to_string(),
                            message: format!(
                                "Unknown field '{}' in query. If this is a vendor field in unmapped, prefix it with 'unmapped.{}'.",
                                field_name, field_name
                            ),
                            suggestions,
                        });
                    }
                    return Ok(());
                }
            }
            // Format already passed above, so `err` here is an "unknown field".
            // Compute minimum edit distance to any UDM field. Use a tight threshold
            // (≤ 33% of name length, min 2) to catch likely typos while allowing
            // legitimate ext fields. The suggestion list uses a looser threshold
            // (max(3, len/2)) which would false-flag long ext field names.
            let typo_threshold = std::cmp::max(2, field_name.chars().count() / 3);
            let is_typo = UdmField::all()
                .iter()
                .any(|f| levenshtein_within(&lower, f.column_name(), typo_threshold).is_some());
            if is_typo {
                Err(err)
            } else {
                Ok(())
            }
        }
    }
}

/// Marker in the derived-field set: the pipeline's rows come from
/// `| inputlookup` (a lookup table), not the log table, so a bare legacy name
/// is a lookup column, never a refused log field (NAN-5348). Not a valid field
/// name, so it can never collide with a real one.
const LOOKUP_ROWS_MARKER: &str = "\u{0}inputlookup-rows";

/// Whitelist of identity provenance & non-DHCP IP reassignment guard fields
/// stamped either at ingest time (`nano-spool/src/ingest/enrich.rs`) or by
/// `| resolve_identity` (both unprefixed and `src_`/`dest_`/`user_`/`host_` prefixed).
pub(crate) fn is_identity_provenance_field(lower: &str) -> bool {
    if matches!(
        lower,
        "identity_source"
            | "identity_confidence"
            | "reassignment_suspected"
            | "identity_gap_secs"
            | "identity_candidates"
    ) {
        return true;
    }
    for pfx in [
        "src_identity_",
        "dest_identity_",
        "user_identity_",
        "host_identity_",
    ] {
        if let Some(rest) = lower.strip_prefix(pfx) {
            if matches!(
                rest,
                "source" | "confidence" | "reassignment_suspected" | "gap_secs" | "candidates"
            ) {
                return true;
            }
        }
    }
    false
}

/// True when `is_valid_field` would reject `field_name` as a bare field in an
/// un-derived query stage under `profile` (invalid syntax, retired legacy name,
/// or within the UDM edit-distance typo gate). Used by `OcsfProfile::unmapped_query_field`
/// so click-to-filter never emits a bare vendor key that the validator would 400-reject.
pub(crate) fn bare_field_rejected_by_validator(
    field_name: &str,
    profile: &dyn crate::schema::SchemaProfile,
) -> bool {
    let empty_derived = HashSet::new();
    is_valid_field(field_name, &empty_derived, Some(profile)).is_err()
}

/// Refuse a bare legacy name the active schema has no single target for
/// (NAN-5348, the NAN-3893 direction): `host`, `src`, `app`, … under OCSF
/// would read the `unmapped` spill (or a whole OCSF object) and match nothing.
/// A 400 with the OCSF paths replaces that silent empty result.
fn reject_retired_field(
    field_name: &str,
    profile: &dyn crate::schema::SchemaProfile,
) -> Result<(), FieldValidationError> {
    let Some(paths) = profile.retired_field_suggestions(field_name) else {
        return Ok(());
    };
    Err(FieldValidationError {
        field_name: field_name.to_string(),
        message: format!(
            "Field '{field_name}' is not an OCSF field and would match nothing: no single \
             OCSF path carries it. Use the OCSF path for what you mean, or \
             'unmapped.{field_name}' for a producer's own key"
        ),
        suggestions: paths.iter().map(|p| (*p).to_string()).collect(),
    })
}

/// The JSON-spill namespaces a field may be written under (`ext.foo` under UDM;
/// `unmapped.foo` — or the UDM-muscle-memory `ext.foo` — under OCSF).
const SPILL_NAMESPACES: [&str; 2] = ["ext", "unmapped"];

/// Reject a field that repeats its spill namespace — `unmapped.unmapped.task`,
/// `ext.ext.code` (NAN-5265).
///
/// Profiles strip exactly ONE namespace prefix, so the doubled form resolves to
/// a nested key literally named `unmapped`/`ext` inside the spill. No producer
/// writes one; the spelling only ever comes from a client prefixing a name that
/// was already prefixed (the v2.0.10 fields panel did exactly this), and it
/// matched nothing without any error. A 400 with the single-prefix suggestion
/// replaces that silent zero. A genuinely nested `unmapped` object stays
/// reachable under OCSF through the `ext.` alias (`ext.unmapped.task`), which
/// this check does not touch.
fn reject_doubled_spill_namespace(field_name: &str) -> Result<(), FieldValidationError> {
    for ns in SPILL_NAMESPACES {
        let doubled = format!("{ns}.{ns}.");
        if let Some(rest) = field_name.strip_prefix(doubled.as_str()) {
            let single = format!("{ns}.{rest}");
            return Err(FieldValidationError {
                field_name: field_name.to_string(),
                message: format!(
                    "Field '{field_name}' repeats the '{ns}.' namespace and would match nothing; \
                     use '{single}'"
                ),
                suggestions: vec![single],
            });
        }
    }
    Ok(())
}

/// Recursively validate field names in a query, accumulating derived fields through the pipeline.
fn validate_query_fields_recursive(
    query: &Query,
    errors: &mut Vec<FieldValidationError>,
    derived: &mut HashSet<String>,
    profile: Option<&dyn crate::schema::SchemaProfile>,
) {
    match query {
        Query::Search(search_expr) => {
            validate_search_expr_fields(search_expr, errors, derived, profile);
        }
        Query::Piped { source, command } => {
            validate_query_fields_recursive(source, errors, derived, profile);
            validate_command_fields(command, errors, derived, profile);
            collect_command_output_fields(command, derived);
            if matches!(command, Command::InputLookup { .. }) {
                derived.insert(LOOKUP_ROWS_MARKER.to_string());
            }
        }
    }
}

/// Validate field names in a search expression
fn validate_search_expr_fields(
    expr: &SearchExpr,
    errors: &mut Vec<FieldValidationError>,
    derived: &HashSet<String>,
    profile: Option<&dyn crate::schema::SchemaProfile>,
) {
    match expr {
        SearchExpr::Keyword(_) => {
            // Keywords don't reference fields
        }
        SearchExpr::FieldFilter { field, .. } => {
            if let Err(err) = is_valid_field(field, derived, profile) {
                errors.push(err);
            }
        }
        SearchExpr::FunctionFilter { function, .. } => {
            // Validate fields referenced in function arguments
            validate_eval_expr_fields(function, errors, derived, profile);
        }
        SearchExpr::FieldFunctionFilter {
            field, function, ..
        } => {
            // Validate the field and fields referenced in function arguments
            if let Err(err) = is_valid_field(field, derived, profile) {
                errors.push(err);
            }
            validate_eval_expr_fields(function, errors, derived, profile);
        }
        SearchExpr::InList { field, .. } => {
            if let Err(err) = is_valid_field(field, derived, profile) {
                errors.push(err);
            }
        }
        SearchExpr::And(left, right) | SearchExpr::Or(left, right) => {
            validate_search_expr_fields(left, errors, derived, profile);
            validate_search_expr_fields(right, errors, derived, profile);
        }
        SearchExpr::Not(expr) | SearchExpr::Group(expr) => {
            validate_search_expr_fields(expr, errors, derived, profile);
        }
        SearchExpr::BooleanFunction(function) => {
            validate_eval_expr_fields(function, errors, derived, profile);
        }
        SearchExpr::EvalPredicate(expression) => {
            validate_eval_expr_fields(expression, errors, derived, profile);
        }
        SearchExpr::LiteralComparison { .. } => {
            // Literal comparisons don't reference fields
        }
        SearchExpr::IocMatch { .. } => {
            // NAN-1580: the `ioc` pseudo-field is an observable-anywhere term —
            // it doesn't reference a named column, so there is nothing to
            // validate (and `ioc` is intentionally permitted as a pseudo-field).
        }
        SearchExpr::InSubsearch { field, subsearch, .. } => {
            if let Err(err) = is_valid_field(field, derived, profile) {
                errors.push(err);
            }
            // Validate fields in the subsearch query
            let mut sub_derived = HashSet::new();
            validate_query_fields_recursive(subsearch, errors, &mut sub_derived, profile);
        }
    }
}

/// Validate field names in an eval expression
fn validate_eval_expr_fields(
    expr: &crate::query::EvalExpression,
    errors: &mut Vec<FieldValidationError>,
    derived: &HashSet<String>,
    profile: Option<&dyn crate::schema::SchemaProfile>,
) {
    use crate::query::EvalExpression;

    match expr {
        EvalExpression::Field(field) => {
            if let Err(err) = is_valid_field(field, derived, profile) {
                errors.push(err);
            }
        }
        EvalExpression::Literal(_) => {
            // Literals don't reference fields
        }
        EvalExpression::FunctionCall { args, .. } => {
            // `searchmatch("<terms>")`: validate the fields named inside the
            // string literal exactly like base-search terms.
            if let Some(search) = crate::query::searchmatch_search_expr(expr) {
                validate_search_expr_fields(&search, errors, derived, profile);
                return;
            }
            // Validate fields in function arguments
            for arg in args {
                validate_eval_expr_fields(arg, errors, derived, profile);
            }
        }
        EvalExpression::BinaryOp { left, right, .. } => {
            validate_eval_expr_fields(left, errors, derived, profile);
            validate_eval_expr_fields(right, errors, derived, profile);
        }
    }
}

/// Validate field names in a command
fn validate_command_fields(
    command: &Command,
    errors: &mut Vec<FieldValidationError>,
    derived: &mut HashSet<String>,
    profile: Option<&dyn crate::schema::SchemaProfile>,
) {
    match command {
        Command::Stats {
            aggregations,
            group_by,
        }
        | Command::Chart {
            aggregations,
            group_by,
        } => {
            // Validate aggregation fields
            for agg in aggregations {
                if let Some(field) = &agg.field {
                    if let Err(err) = is_valid_field(field, derived, profile) {
                        errors.push(err);
                    }
                }
            }
            // Validate group by fields
            if let Some(fields) = group_by {
                for field in fields {
                    if let Err(err) = is_valid_field(field, derived, profile) {
                        errors.push(err);
                    }
                }
            }
        }
        Command::StreamStats {
            aggregations,
            group_by,
            ..
        } => {
            // Validate aggregation fields
            for agg in aggregations {
                if let Some(field) = &agg.field {
                    if let Err(err) = is_valid_field(field, derived, profile) {
                        errors.push(err);
                    }
                }
            }
            // Validate group by fields
            if let Some(fields) = group_by {
                for field in fields {
                    if let Err(err) = is_valid_field(field, derived, profile) {
                        errors.push(err);
                    }
                }
            }
        }
        Command::Where { condition } => {
            validate_search_expr_fields(condition, errors, derived, profile);
        }
        Command::Sort { fields, .. } => {
            for sf in fields {
                // NAN-3319: `sort -sum(x)` names an un-aliased aggregate. The
                // parser accepts it and codegen orders by the aggregate's output
                // column (the bare function name, `sum`), so validate that
                // column — not the call text, whose `(` is an illegal character.
                let field = sort_aggregate_column(&sf.field).unwrap_or(&sf.field);
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
        }
        Command::Timechart {
            aggregations,
            split_by,
            ..
        } => {
            // Validate aggregation fields
            for agg in aggregations {
                if let Some(field) = &agg.field {
                    if let Err(err) = is_valid_field(field, derived, profile) {
                        errors.push(err);
                    }
                }
            }
            // Validate split by fields
            for field in split_by {
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
        }
        Command::Table { fields } => {
            for table_field in fields {
                // Wildcard patterns (`*`, `src_*`, `*_ip`) are not literal field
                // references — codegen expands them against schema columns and
                // pipeline-computed fields (#2064, `expand_wildcard`). Skip
                // field-name validation but keep a format gate so SQL
                // metacharacters can't ride in on a "pattern" (NAN-1380).
                if table_field.name.contains('*') {
                    if let Err(err) = validate_wildcard_pattern_format(&table_field.name) {
                        errors.push(err);
                    }
                    continue;
                }
                if let Err(err) = is_valid_field(&table_field.name, derived, profile) {
                    errors.push(err);
                }
            }
        }
        Command::Rename { mappings } => {
            for mapping in mappings {
                if let Err(err) = is_valid_field(&mapping.from, derived, profile) {
                    errors.push(err);
                }
                // Note: We don't validate the 'to' field since it's a new name being created
            }
        }
        Command::Lookup {
            event_field,
            key_field,
            output_fields,
            ..
        } => {
            // The EVENT side is a field reference; the key is a table column.
            let event_field = Command::lookup_event_field(event_field, key_field);
            if let Err(err) = is_valid_field(&event_field, derived, profile) {
                errors.push(err);
            }
            // OUTPUT names are columns of the lookup TABLE that the command
            // adds to the result — not event-field references — so the UDM
            // typo gate doesn't apply (NAN-1396: `OUTPUT confidence` sat 3
            // edits from `ai_confidence` and was rejected as a typo). Keep
            // the safe-format gate: the names are interpolated into the
            // lookup SQL (the lookup repository re-validates and quotes them,
            // this is the documented input-side guard).
            if let Some(fields) = output_fields {
                for field in fields {
                    if let Err(err) = validate_field_name_format(field) {
                        errors.push(err);
                    }
                }
            }
        }
        Command::Dedup { fields, .. } => {
            for field in fields {
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
        }
        Command::Bin { field, .. } => {
            if let Some(field_name) = field {
                if let Err(err) = is_valid_field(field_name, derived, profile) {
                    errors.push(err);
                }
            }
        }
        Command::Rex {
            field,
            pattern,
            mode,
        } => {
            if let Some(field_name) = field {
                if let Err(err) = is_valid_field(field_name, derived, profile) {
                    errors.push(err);
                }
            }
            // NAN-1992: a rex capture-group NAME becomes an output-column alias
            // in generated SQL (`extractGroups(...)[i] AS <name>`). Regex group
            // names are extracted as `[^>]+` — unconstrained — so `rex` was the
            // ONE identifier slot that never reached this format check, letting a
            // name like `a,version()` (with `/**/` for whitespace) thread through
            // `escape_identifier` into raw SQL. Validate the names like every
            // other alias; legitimate group names are always
            // `[A-Za-z_][A-Za-z0-9_]*`, so this rejects only injection attempts.
            // The sink itself (`escape_identifier`) is also hardened — this is the
            // consistent parse-time layer, matching lookup/dedup/bin/etc.
            if matches!(mode, RexMode::Extract) {
                for cap in regex::Regex::new(r"\(\?(?:P?<([^>]+)>)")
                    .unwrap()
                    .captures_iter(pattern)
                {
                    if let Some(name) = cap.get(1) {
                        if let Err(err) = validate_field_name_format(name.as_str()) {
                            errors.push(err);
                        }
                    }
                }
            }
        }
        Command::Fields { fields, .. } => {
            for field in fields {
                // Same wildcard-pattern skip as `table` above (NAN-1380):
                // `fields src_*` / `fields - src_*` / bare `fields *` are
                // expanded by codegen, not literal field references.
                if field.contains('*') {
                    if let Err(err) = validate_wildcard_pattern_format(field) {
                        errors.push(err);
                    }
                    continue;
                }
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
        }
        Command::Top {
            field, by_fields, ..
        }
        | Command::Rare {
            field, by_fields, ..
        } => {
            if let Err(err) = is_valid_field(field, derived, profile) {
                errors.push(err);
            }
            for by in by_fields {
                if let Err(err) = is_valid_field(by, derived, profile) {
                    errors.push(err);
                }
            }
        }
        Command::Transaction {
            fields,
            startswith,
            endswith,
            ..
        } => {
            for field in fields {
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
            if let Some(expr) = startswith {
                validate_search_expr_fields(expr, errors, derived, profile);
            }
            if let Some(expr) = endswith {
                validate_search_expr_fields(expr, errors, derived, profile);
            }
        }
        Command::Fillnull { fields, .. } => {
            if let Some(field_list) = fields {
                for field in field_list {
                    if let Err(err) = is_valid_field(field, derived, profile) {
                        errors.push(err);
                    }
                }
            }
        }
        Command::Mvexpand { field, .. } => {
            if let Err(err) = is_valid_field(field, derived, profile) {
                errors.push(err);
            }
        }
        Command::Spath { input, output, .. } => {
            if let Some(field_name) = input {
                if let Err(err) = is_valid_field(field_name, derived, profile) {
                    errors.push(err);
                }
            }
            if let Some(field_name) = output {
                // Output field is being created, so we don't validate it
                let _ = field_name;
            }
        }
        Command::Append { subsearch, .. } => {
            // Validate subsearch in its own context, then merge its output
            // fields into the parent pipeline (appended rows carry those fields)
            let mut sub_derived = HashSet::new();
            validate_query_fields_recursive(subsearch, errors, &mut sub_derived, profile);
            derived.extend(sub_derived);
        }
        Command::Join {
            fields, subsearch, ..
        } => {
            for field in fields {
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
            // Validate subsearch in its own context, then merge its output
            // fields into the parent pipeline (joined columns are available downstream)
            let mut sub_derived = HashSet::new();
            validate_query_fields_recursive(subsearch, errors, &mut sub_derived, profile);
            derived.extend(sub_derived);
        }
        Command::Return { fields, .. } => {
            for field in fields {
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
        }
        Command::Risk {
            score,
            entity_field,
            weight,
            ..
        } => {
            if let Some(field) = entity_field {
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
            // Validate literal score is within bounds (already validated at parse time, but double-check)
            if let RiskScoreExpr::Literal(s) = score {
                if *s < 0 || *s > 100 {
                    errors.push(FieldValidationError {
                        field_name: "score".to_string(),
                        message: format!("Risk score {} is out of bounds (must be 0-100)", s),
                        suggestions: vec![],
                    });
                }
            }
            // Validate weight is within bounds if provided
            if let Some(w) = weight {
                if !(*w >= 0.0 && *w <= 1.0) {
                    errors.push(FieldValidationError {
                        field_name: "weight".to_string(),
                        message: format!("Risk weight {} is out of bounds (must be 0.0-1.0)", w),
                        suggestions: vec![],
                    });
                }
            }
            // For dynamic expressions, validate field references
            if let RiskScoreExpr::Dynamic(expr) = score {
                validate_eval_expr_fields(expr, errors, derived, profile);
            }
        }
        Command::Prevalence { conditions, .. } => {
            // Prevalence conditions use special PrevalenceField enum, not regular field names
            // So we don't validate them here
            let _ = conditions;
        }
        Command::EventStats {
            aggregations,
            group_by,
        } => {
            // Validate aggregation fields
            for agg in aggregations {
                if let Some(field) = &agg.field {
                    if let Err(err) = is_valid_field(field, derived, profile) {
                        errors.push(err);
                    }
                }
            }
            // Validate group by fields
            if let Some(fields) = group_by {
                for field in fields {
                    if let Err(err) = is_valid_field(field, derived, profile) {
                        errors.push(err);
                    }
                }
            }
        }
        Command::Sequence {
            group_by,
            conditions,
            ..
        } => {
            if group_by.is_empty() {
                errors.push(FieldValidationError {
                    field_name: "sequence".to_string(),
                    message: "Sequence requires at least one group by field".to_string(),
                    suggestions: vec![],
                });
            }
            if conditions.len() < 2 {
                errors.push(FieldValidationError {
                    field_name: "sequence".to_string(),
                    message: "Sequence requires at least two conditions".to_string(),
                    suggestions: vec![],
                });
            }
            for field in group_by {
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
            for condition in conditions {
                validate_search_expr_fields(condition, errors, derived, profile);
            }
        }
        Command::Funnel {
            group_by, steps, ..
        } => {
            if group_by.is_empty() {
                errors.push(FieldValidationError {
                    field_name: "funnel".to_string(),
                    message: "Funnel requires at least one group by field".to_string(),
                    suggestions: vec![],
                });
            }
            if steps.len() < 2 {
                errors.push(FieldValidationError {
                    field_name: "funnel".to_string(),
                    message: "Funnel requires at least two steps".to_string(),
                    suggestions: vec![],
                });
            }
            for field in group_by {
                if let Err(err) = is_valid_field(field, derived, profile) {
                    errors.push(err);
                }
            }
            for (_, condition) in steps {
                validate_search_expr_fields(condition, errors, derived, profile);
            }
        }
        Command::Anomaly {
            field, by_fields, ..
        } => {
            // Carbon-12 P1-10: validate the inner field of aggregation expressions like
            // `sum(bytes_out)` instead of skipping validation whenever `field` contains `(`.
            if let Some(open) = field.find('(') {
                if let Some(close) = field.rfind(')') {
                    if close > open {
                        let inner = field[open + 1..close].trim();
                        if !inner.is_empty() && inner != "*" {
                            if let Err(err) = is_valid_field(inner, derived, profile) {
                                errors.push(err);
                            }
                        }
                    }
                }
            } else if let Err(err) = is_valid_field(field, derived, profile) {
                errors.push(err);
            }
            for by in by_fields {
                if let Err(err) = is_valid_field(by, derived, profile) {
                    errors.push(err);
                }
            }
        }
        Command::Eval { assignments } => {
            // Validate RHS expressions. Assignments are sequential: earlier
            // assignments in the same eval are available to later ones.
            //
            // NOTE (NAN-1354): the LHS target name (`assignment.field`) is an
            // OUTPUT alias, not an input reference, and is deliberately NOT
            // format-validated here. Output-name safety is owned by codegen
            // escaping — `clickhouse_sql_gen` wraps it in `escape_identifier`
            // (NAN-1352) just like rename's `to`, spath's `output`, and the
            // bin/rex/mvexpand aliases. Format-validating output names would
            // reject legitimate quoted aliases (`eval "p95 latency" = …`) that
            // codegen handles safely. Same rationale for the un-validated
            // `to`/`output` fields in the Rename and Spath arms above.
            let mut local_derived = derived.clone();
            for assignment in assignments {
                validate_eval_expr_fields(&assignment.expression, errors, &local_derived, profile);
                local_derived.insert(assignment.field.to_lowercase());
            }
        }
        // Commands that don't reference fields
        Command::Head { .. }
        | Command::Tail { .. }
        | Command::Format { .. }
        | Command::Sample { .. }
        | Command::Reverse
        | Command::InputLookup { .. }
        | Command::Tree { .. }
        | Command::ResolveIdentity { .. }
        | Command::Asset { .. }
        | Command::Cloud { .. }
        | Command::Lateral { .. }
        | Command::Ai { .. }
        | Command::Services
        | Command::Service { .. }
        | Command::Trace { .. }
        | Command::Metric { .. }
        // NAN-1580: retro references no UDM fields directly (its observable
        // expansion targets the base columns).
        | Command::Retro { .. }
        // NAN-1868: baseline's `dims=`/`entity=` args are validated in its own
        // executor against the profile, not here.
        | Command::Baseline { .. }
        | Command::Output { .. } => {
            // These commands don't reference UDM fields directly or are handled in post-processing
        }
    }
}

#[cfg(test)]
#[path = "field_validation_spill_namespace_tests.rs"]
mod spill_namespace_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::parse_query;

    #[test]
    fn test_validate_field_name_valid() {
        assert!(validate_field_name("src_ip").is_ok());
        assert!(validate_field_name("dest_port").is_ok());
        assert!(validate_field_name("user").is_ok());
        assert!(validate_field_name("process_name").is_ok());
    }

    #[test]
    fn test_validate_field_name_aliases() {
        // process is a backward-compat alias for command_line
        let field = validate_field_name("process").unwrap();
        assert_eq!(field, UdmField::CommandLine);

        // parent_process is a backward-compat alias for parent_command_line
        let field = validate_field_name("parent_process").unwrap();
        assert_eq!(field, UdmField::ParentCommandLine);
    }

    #[test]
    fn test_validate_field_name_invalid() {
        let err = validate_field_name("src_ipp").unwrap_err();
        assert_eq!(err.field_name, "src_ipp");
        assert!(!err.suggestions.is_empty());
        assert!(err.suggestions.contains(&"src_ip".to_string()));
    }

    #[test]
    fn test_suggest_similar_fields() {
        let suggestions = suggest_similar_fields("source_ip", 5);
        assert!(suggestions.contains(&"src_ip".to_string()));

        let suggestions = suggest_similar_fields("destination_port", 5);
        assert!(suggestions.contains(&"dest_port".to_string()));

        let suggestions = suggest_similar_fields("username", 5);
        assert!(
            suggestions.contains(&"user".to_string())
                || suggestions.contains(&"user_name".to_string())
        );
    }

    #[test]
    fn test_levenshtein_distance() {
        assert_eq!(levenshtein_distance("", ""), 0);
        assert_eq!(levenshtein_distance("abc", "abc"), 0);
        assert_eq!(levenshtein_distance("abc", "ab"), 1);
        assert_eq!(levenshtein_distance("abc", "abcd"), 1);
        assert_eq!(levenshtein_distance("abc", "adc"), 1);
        assert_eq!(levenshtein_distance("kitten", "sitting"), 3);
    }

    #[test]
    fn test_validate_query_fields_valid() {
        let query = parse_query("src_ip=192.168.1.1 AND dest_port=80").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 0);
    }

    #[test]
    fn test_validate_query_fields_typo_rejected() {
        // source_ip is close to src_ip — should be caught as a typo
        let query = parse_query("source_ip=192.168.1.1").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "source_ip");
        assert!(errors[0].suggestions.contains(&"src_ip".to_string()));
    }

    #[test]
    fn test_validate_query_fields_typo_in_stats() {
        // src_ipp is a typo for src_ip
        let query = parse_query("error | stats count() by src_ipp").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "src_ipp");
    }

    #[test]
    fn test_validate_query_fields_typo_in_where() {
        let query = parse_query("error | where src_ipp=test").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "src_ipp");
    }

    #[test]
    fn test_validate_query_fields_typo_in_sort() {
        let query = parse_query("error | sort src_ipp").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "src_ipp");
    }

    #[test]
    fn test_validate_query_fields_typo_in_table() {
        let query = parse_query("error | table src_ip, src_ipp").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "src_ipp");
    }

    // --- Derived fields from pipeline stages ---

    #[test]
    fn test_stats_derived_fields_accepted_in_where() {
        let query = parse_query(
            "* | stats dc(src_host) as host_count by process_hash | where host_count < 10",
        )
        .unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "where should accept derived field from stats: {:?}",
            errors
        );
    }

    #[test]
    fn test_stats_derived_fields_accepted_in_table() {
        let query = parse_query(
            "* | stats dc(user) as unique_users by src_ip | table src_ip, unique_users",
        )
        .unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "table should accept derived fields from stats: {:?}",
            errors
        );
    }

    #[test]
    fn test_stats_derived_fields_accepted_in_sort() {
        let query = parse_query("* | stats count() as cnt by src_ip | sort -cnt").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "sort should accept derived field from stats: {:?}",
            errors
        );
    }

    #[test]
    fn test_eval_derived_fields_accepted_downstream() {
        let query = parse_query("* | eval total=bytes_in+bytes_out | where total > 1000").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "where should accept derived field from eval: {:?}",
            errors
        );
    }

    #[test]
    fn test_multi_stage_derived_fields() {
        let query = parse_query("* | stats dc(user) as unique_users by src_ip | where unique_users > 5 | table src_ip, unique_users").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "multi-stage pipeline should accept derived fields: {:?}",
            errors
        );
    }

    #[test]
    fn test_default_stats_count_accepted() {
        let query = parse_query("* | stats count() by src_ip | where count > 100").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "where should accept default 'count' from stats: {:?}",
            errors
        );
    }

    #[test]
    fn test_typo_still_rejected_after_stats() {
        // stats creates host_count, but src_ipp is a typo (not derived)
        let query = parse_query(
            "* | stats dc(src_host) as host_count by process_hash | where src_ipp < 10",
        )
        .unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "src_ipp");
    }

    // --- Ext JSON fields (non-UDM, no close match) ---

    #[test]
    fn test_ext_field_accepted_in_search() {
        // threat_score is not a UDM field and not close to one — treat as ext field
        let query = parse_query("threat_score=high").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "ext fields should be accepted: {:?}",
            errors
        );
    }

    #[test]
    fn test_ext_field_accepted_in_where() {
        let query = parse_query("* | where vendor_severity > 5").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "ext fields in where should be accepted: {:?}",
            errors
        );
    }

    // --- Join/append subsearch fields propagated ---

    #[test]
    fn test_join_subsearch_fields_available_downstream() {
        let query = parse_query("* | join type=left src_ip [search * | stats dc(src_host) as unique_hosts by src_ip] | where unique_hosts > 5").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "join subsearch derived fields should be available downstream: {:?}",
            errors
        );
    }

    #[test]
    fn test_append_subsearch_fields_available_downstream() {
        let query = parse_query("* | append [search * | stats count() as alert_count by src_ip] | where alert_count > 0").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "append subsearch derived fields should be available downstream: {:?}",
            errors
        );
    }

    // --- Eval RHS validation ---

    #[test]
    fn test_eval_rhs_typo_caught() {
        // src_ipp is a typo in eval expression — should be caught
        let query = parse_query("* | eval total=src_ipp+dest_port").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "src_ipp");
    }

    #[test]
    fn test_eval_rhs_valid_udm_fields() {
        let query = parse_query("* | eval total=bytes_in+bytes_out").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "eval should accept valid UDM fields: {:?}",
            errors
        );
    }

    #[test]
    fn test_eval_sequential_assignments() {
        // Second assignment references field from first — should be valid
        let query =
            parse_query("* | eval total=bytes_in+bytes_out, ratio=total/bytes_out").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "eval should accept earlier assignment fields: {:?}",
            errors
        );
    }

    #[test]
    fn test_eval_rhs_accepts_derived_from_prior_stage() {
        let query =
            parse_query("* | stats sum(bytes_in) as total_in by src_ip | eval doubled=total_in*2")
                .unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "eval should accept derived fields from prior stages: {:?}",
            errors
        );
    }

    // --- NAN-1354: unconditional format enforcement on field references ---

    #[test]
    fn test_format_invalid_field_rejected_regardless_of_udm_distance() {
        // A quoted field name carrying SQL metacharacters reaches a validated
        // INPUT position (rename's `from`). It is far from any UDM field, so
        // pre-NAN-1354 the distance gate let it through. It must now be rejected
        // by the unconditional format check.
        for q in [
            r#"error | rename "v()" as x"#,
            r#"error | rename "a;DROP" as x"#,
            r#"error | rename "a, b" as x"#,
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields(&query);
            assert!(
                !errors.is_empty(),
                "format-invalid field must be rejected: {q}"
            );
        }
    }

    #[test]
    fn test_format_valid_non_udm_fields_still_pass() {
        // Ext-JSON fields and native OCSF dotted names typed directly are
        // format-valid and far from UDM — they must keep passing as ext fields.
        for q in [
            "threat_score=high",
            r#"src_endpoint.ip="1.2.3.4""#,
            "* | where vendor_severity > 5",
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields(&query);
            assert_eq!(errors.len(), 0, "format-valid ext/OCSF field must pass: {q}");
        }
    }

    // --- NAN-1380 G7: table/fields wildcard patterns are not field references ---

    #[test]
    fn test_table_and_fields_wildcard_patterns_pass() {
        for q in [
            "* | table src_*",
            "* | table *",
            "* | table src_*, dest_*",
            "* | fields src_*",
            "* | fields - src_*",
            "* | fields *",
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields(&query);
            assert_eq!(
                errors.len(),
                0,
                "wildcard pattern must pass validation: {q} -> {errors:?}"
            );
        }
    }

    #[test]
    fn test_table_wildcard_does_not_mask_typos() {
        // The wildcard skip applies per-field: a literal typo alongside a
        // wildcard pattern must still be caught.
        let query = parse_query("* | table src_*, src_ipp").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "src_ipp");
    }

    // --- NAN-1380 G8: resolve_identity bare identity_* aliases are derived fields ---

    #[test]
    fn test_resolve_identity_bare_aliases_accepted_downstream() {
        for f in [
            // 8 column-backed + 5 dict-only attribute aliases (IDENTITY_*_FIELDS)
            "identity_department",
            "identity_title",
            "identity_groups",
            "identity_account_status",
            "identity_employee_type",
            "identity_mfa_enabled",
            "identity_country",
            "identity_display_name",
            "identity_email",
            "identity_manager",
            "identity_manager_upn",
            "identity_company",
            "identity_office_location",
            // always-bare resolve_identity outputs
            "identity_confidence",
            "identity_observed_at",
            "identity_source",
            "identity_fqdn",
            "identity_ip",
            "reassignment_suspected",
            "identity_gap_secs",
            "identity_candidates",
            // prefixed provenance & reassignment outputs
            "src_identity_source",
            "src_identity_confidence",
            "src_identity_reassignment_suspected",
            "src_identity_gap_secs",
            "src_identity_candidates",
            "dest_identity_source",
            "dest_identity_confidence",
            "dest_identity_reassignment_suspected",
            "dest_identity_gap_secs",
            "dest_identity_candidates",
        ] {
            let q = format!(r#"* | resolve_identity | where {f}="x""#);
            let query = parse_query(&q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields(&query);
            assert_eq!(
                errors.len(),
                0,
                "bare identity alias must pass after resolve_identity: {q} -> {errors:?}"
            );
        }

        // Ingest-stamped identity provenance & reassignment fields also pass in base search predicates.
        for f in [
            "identity_source",
            "identity_confidence",
            "reassignment_suspected",
            "identity_gap_secs",
            "identity_candidates",
            "src_identity_confidence",
            "dest_identity_reassignment_suspected",
        ] {
            let q = format!(r#"{f}="ambiguous""#);
            let query = parse_query(&q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields(&query);
            assert_eq!(
                errors.len(),
                0,
                "ingest-stamped identity provenance field must pass validation: {q} -> {errors:?}"
            );
        }
    }

    #[test]
    fn test_identity_alias_without_resolve_identity_still_typo_gated() {
        // Without a resolve_identity stage the bare alias is NOT derived; it
        // stays subject to the typo gate (close to user_identity_department).
        let query = parse_query(r#"* | where identity_department="x""#).unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "identity_department");
    }

    // --- NAN-1380 G5: profile-aware validation of promoted schema columns ---

    #[test]
    fn test_promoted_ocsf_columns_pass_under_ocsf_profile() {
        let profile = crate::schema::OcsfProfile::new();
        for q in [
            r#"user.name="admin""#,
            r#"file.path="/etc/passwd""#,
            r#"file.name="evil.exe""#,
            "process.pid=4",
            r#"cloud.provider="AWS""#,
            r#"cloud.region="us-east-1""#,
            r#"api.operation="GetObject""#,
            // pipeline positions hit the same gate
            "* | stats count() by user.name",
            "* | table file.path, process.pid",
            "* | sort cloud.region",
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields_with_profile(&query, Some(&profile));
            assert_eq!(
                errors.len(),
                0,
                "promoted OCSF column must pass under the OCSF profile: {q} -> {errors:?}"
            );
        }
    }

    #[test]
    fn test_typos_still_rejected_under_both_profiles() {
        let ocsf = crate::schema::OcsfProfile::new();
        let udm = crate::schema::UdmProfile::new();
        for q in [
            r#"usre="x""#,
            r#"source_ip="1.2.3.4""#,
            "* | stats count() by src_ipp",
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            for profile in [
                &ocsf as &dyn crate::schema::SchemaProfile,
                &udm as &dyn crate::schema::SchemaProfile,
            ] {
                let errors = validate_query_fields_with_profile(&query, Some(profile));
                assert_eq!(
                    errors.len(),
                    1,
                    "genuine typo must still be rejected under {:?}: {q}",
                    profile.id()
                );
            }
        }
    }

    #[test]
    fn test_udm_profile_matches_profile_blind_behavior() {
        // UDM safety: passing Some(UdmProfile) must not change outcomes vs the
        // profile-blind path for representative queries (valid, typo, ext,
        // dotted-near-UDM, wildcards).
        let udm = crate::schema::UdmProfile::new();
        for q in [
            "src_ip=192.168.1.1 AND dest_port=80",
            r#"source_ip="1.2.3.4""#,
            "threat_score=high",
            r#"user.name="admin""#,
            "* | table src_*",
            "* | fields - src_*",
            "* | stats count() by src_ipp",
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let blind: Vec<String> = validate_query_fields(&query)
                .into_iter()
                .map(|e| e.field_name)
                .collect();
            let with_udm: Vec<String> = validate_query_fields_with_profile(&query, Some(&udm))
                .into_iter()
                .map(|e| e.field_name)
                .collect();
            assert_eq!(blind, with_udm, "UDM profile must not change outcomes: {q}");
        }
    }

    // --- NAN-1396 Bug A: unaliased {func}_{field} aggregate references ---

    #[test]
    fn test_unaliased_agg_func_field_reference_accepted() {
        // Codegen (NAN-1339) accepts `avg_bytes_in` as a reference to
        // un-aliased `avg(bytes_in)` for stats/chart/timechart/eventstats —
        // validation must too, under both profiles identically.
        let ocsf = crate::schema::OcsfProfile::new();
        let udm = crate::schema::UdmProfile::new();
        for q in [
            "* | stats avg(bytes_in) by dest_port | sort -avg_bytes_in",
            "* | chart avg(bytes_in) by dest_port | sort -avg_bytes_in",
            "* | chart avg(bytes_in) over dest_port | sort -avg_bytes_in",
            "* | timechart span=1h avg(bytes_in) | sort -avg_bytes_in",
            "* | eventstats avg(bytes_in) | where avg_bytes_in > 100",
            "* | stats sum(bytes_out) by src_ip | where sum_bytes_out > 0 | table src_ip, sum_bytes_out",
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields(&query);
            assert_eq!(
                errors.len(),
                0,
                "{{func}}_{{field}} reference must pass: {q} -> {errors:?}"
            );
            for profile in [
                &ocsf as &dyn crate::schema::SchemaProfile,
                &udm as &dyn crate::schema::SchemaProfile,
            ] {
                let errors = validate_query_fields_with_profile(&query, Some(profile));
                assert_eq!(
                    errors.len(),
                    0,
                    "{{func}}_{{field}} reference must pass under {:?}: {q} -> {errors:?}",
                    profile.id()
                );
            }
        }
    }

    #[test]
    fn test_streamstats_func_field_reference_still_rejected() {
        // The codegen remap doesn't cover streamstats, so the validator must
        // not accept the reference form there (it would only unmask a later
        // codegen failure).
        let query = parse_query("* | streamstats avg(bytes_in) | sort -avg_bytes_in").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1, "expected typo rejection: {errors:?}");
        assert_eq!(errors[0].field_name, "avg_bytes_in");
    }

    // --- NAN-1396 Bug B: lookup OUTPUT names are not event-field references ---

    #[test]
    fn test_lookup_output_fields_not_typo_gated() {
        // `confidence` sits 3 edits from `ai_confidence` (threshold for a
        // 10-char name is 3) and was rejected as a typo even though it's a
        // lookup-table column, not an event-field reference.
        let ocsf = crate::schema::OcsfProfile::new();
        let udm = crate::schema::UdmProfile::new();
        for q in [
            "* | lookup threats src_ip OUTPUT threat_type, confidence | where isnotnull(confidence)",
            "* | lookup threats src_ip OUTPUT confidence | where isnotnull(confidence)",
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields(&query);
            assert_eq!(
                errors.len(),
                0,
                "lookup OUTPUT names must not be typo-gated: {q} -> {errors:?}"
            );
            for profile in [
                &ocsf as &dyn crate::schema::SchemaProfile,
                &udm as &dyn crate::schema::SchemaProfile,
            ] {
                let errors = validate_query_fields_with_profile(&query, Some(profile));
                assert_eq!(
                    errors.len(),
                    0,
                    "lookup OUTPUT must pass under {:?}: {q} -> {errors:?}",
                    profile.id()
                );
            }
        }
    }

    #[test]
    fn test_lookup_output_fields_still_format_gated() {
        // The safe-format gate stays: OUTPUT names are interpolated into the
        // lookup SQL (the repository re-validates, this is the input-side guard).
        let query = parse_query(r#"* | lookup threats src_ip OUTPUT "a;DROP""#).unwrap();
        let errors = validate_query_fields(&query);
        assert!(
            !errors.is_empty(),
            "format-invalid lookup OUTPUT name must be rejected"
        );
    }

    #[test]
    fn test_rex_capture_name_injection_rejected() {
        // NAN-1992: a rex capture-group name that isn't a plain identifier
        // (comma/parens — a SQL-injection attempt) is rejected at validation,
        // aligning rex with every other identifier slot. `escape_identifier`
        // also neutralizes it at the sink; this is the parse-time defense layer.
        for q in [
            r#"* | rex field=message "(?<a,version()/**/v>\w+)""#,
            r#"* | rex field=message "(?P<a,(SELECT/**/1)/**/x>\w+)""#,
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            assert!(
                !validate_query_fields(&query).is_empty(),
                "injection rex capture name must be rejected: {q}"
            );
        }
        // Legit capture names (both PCRE forms) still validate cleanly.
        let query =
            parse_query(r#"* | rex field=message "(?<user>\w+)@(?P<domain>\w+\.\w+)""#).unwrap();
        assert_eq!(
            validate_query_fields(&query).len(),
            0,
            "legit rex capture names must not be rejected"
        );
    }

    #[test]
    fn test_lookup_key_field_still_typo_gated() {
        // The key field IS an event-field reference — the typo gate stays.
        let query = parse_query("* | lookup threats src_ipp OUTPUT threat_type").unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field_name, "src_ipp");
    }

    // --- NAN-1422: flat operational aliases pass under the OCSF profile ---

    #[test]
    fn test_flat_operational_aliases_pass_under_ocsf_profile() {
        // `sourcetype` sits one edit from `source_type` so the UDM-distance typo
        // gate rejects it unless the active profile claims it. OCSF now
        // canonicalizes the flat alias to its operational column (NAN-1422), so
        // the G5 profile gate must accept it — on the search term and in
        // pipeline positions.
        let ocsf = crate::schema::OcsfProfile::new();
        for q in [
            r#"sourcetype="windows_sysmon""#,
            r#"* | where sourcetype="windows_sysmon""#,
            "* | stats count() by sourcetype",
            "* | table sourcetype",
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields_with_profile(&query, Some(&ocsf));
            assert_eq!(
                errors.len(),
                0,
                "flat operational alias must pass under the OCSF profile: {q} -> {errors:?}"
            );
        }
    }

    #[test]
    fn test_gated_alias_without_ocsf_target_is_not_rewritten_under_ocsf() {
        // `hostname` normalizes to `host`, which is NOT a physical ocsf_logs
        // column — the canonicalize gate must refuse the rewrite, leaving the
        // alias exactly as unknown as it is without a profile (same verdict as
        // the profile-less validator). NAN-4903: the old example, `username`,
        // now lands on `user.name` through the manifest `udm_fields`, and no
        // alias with an unmapped target sits inside the typo gate any more, so
        // this pins parity rather than a rejection.
        // NAN-5348: `hostname` itself is now REFUSED under OCSF with the
        // OCSF host paths as suggestions (it read the `unmapped` spill and
        // silently matched nothing); without a profile it still passes.
        use crate::schema::SchemaProfile;
        let ocsf = crate::schema::OcsfProfile::new();
        assert!(!ocsf.is_known_field("hostname"));
        let query = parse_query(r#"hostname="admin""#).unwrap();
        let with_ocsf = validate_query_fields_with_profile(&query, Some(&ocsf));
        assert_eq!(with_ocsf.len(), 1, "{with_ocsf:?}");
        assert!(with_ocsf[0].suggestions.contains(&"device.hostname".to_string()));
        assert!(validate_query_fields_with_profile(&query, None).is_empty());
        let query = parse_query(r#"username="admin""#).unwrap();
        assert!(validate_query_fields_with_profile(&query, Some(&ocsf)).is_empty());
    }

    // --- NAN-1425: the explicit alias set passes under the UDM profile ---

    /// Every `normalize_field_name` alias whose target is a physical explicit
    /// column of `logs` — pinned alias-by-alias (NAN-1425). `source_ip` is
    /// deliberately absent: it is a pinned typo case and the NAN-1380 G5 gate
    /// takes precedence over the alias map (see
    /// `test_pinned_typo_alias_source_ip_still_rejected_under_udm`).
    const UDM_ACCEPTED_ALIASES: &[(&str, &str)] = &[
        ("_time", "timestamp"),
        ("sourcetype", "source_type"),
        ("dest_hostname", "dest_host"),
        ("src_hostname", "src_host"),
        ("username", "user"),
        ("destination_ip", "dest_ip"),
        ("src_address", "src_ip"),
        ("dest_address", "dest_ip"),
        ("source_port", "src_port"),
        ("destination_port", "dest_port"),
        ("source_mac", "src_mac"),
        ("destination_mac", "dest_mac"),
        ("process", "command_line"),
        ("parent_process", "parent_command_line"),
        ("uri", "url"),
        ("referer", "http_referrer"),
        ("referrer", "http_referrer"),
        ("useragent", "http_user_agent"),
        ("filename", "file_name"),
        ("filepath", "file_path"),
        ("outcome", "status"),
        ("response_code", "http_status_code"),
        ("http_status", "http_status_code"),
        ("http_response_code", "http_status_code"),
        ("resp_code", "http_status_code"),
        ("request_method", "http_method"),
        ("method", "http_method"),
        ("dns_query", "query"),
        ("dns_response", "answer"),
        ("dns_answer", "answer"),
        ("cloud.provider", "cloud_provider"),
        ("cloud.account.id", "cloud_account_id"),
        ("cloud.account.name", "cloud_account_name"),
        ("cloud.region", "cloud_region"),
        ("cloud.service.name", "cloud_service"),
        ("service_name", "cloud_service"),
        ("event_id", "signature_id"),
        ("eventid", "signature_id"),
    ];

    #[test]
    fn test_explicit_alias_set_passes_under_udm_profile() {
        // The whole explicit alias set (every normalize_field_name entry whose
        // target is a UDM explicit column) must pass the input-side validator
        // under the UDM profile (NAN-1425) — previously the G5 typo gate
        // 400-rejected the near-miss-shaped ones (`sourcetype`, `_time`,
        // `username`, `filepath`, `cloud.provider`, …) on the RAW spelling
        // before alias canonicalization ever ran, even though codegen
        // normalized them fine.
        let udm = crate::schema::UdmProfile::new();
        for (alias, target) in UDM_ACCEPTED_ALIASES {
            let q = format!(r#"{alias}="x""#);
            let query = parse_query(&q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields_with_profile(&query, Some(&udm));
            assert_eq!(
                errors.len(),
                0,
                "alias {alias} (→ {target}) must pass under the UDM profile: {errors:?}"
            );
        }
    }

    #[test]
    fn test_alias_passes_in_pipeline_positions_under_udm_profile() {
        // Same gate fires in pipeline positions — pin the representative
        // alias (`sourcetype`, the NAN-1425 report) across where/stats/table
        // and the IN-list seam.
        let udm = crate::schema::UdmProfile::new();
        for q in [
            r#"sourcetype="windows_sysmon""#,
            r#"* | where sourcetype="windows_sysmon""#,
            "* | stats count() by sourcetype",
            "* | table sourcetype",
            r#"sourcetype IN ("windows_sysmon", "conduit_proxy")"#,
            r#"_time="2024-01-01""#,
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields_with_profile(&query, Some(&udm));
            assert_eq!(
                errors.len(),
                0,
                "alias must pass under the UDM profile: {q} -> {errors:?}"
            );
        }
    }

    #[test]
    fn test_pinned_typo_alias_source_ip_still_rejected_under_udm() {
        // COLLISION (recorded on NAN-1425): normalize_field_name DOES map
        // `source_ip` → `src_ip`, but the typo gate's rejection of `source_ip`
        // is pinned behavior (test_typos_still_rejected_under_both_profiles,
        // test_udm_profile_matches_profile_blind_behavior) and takes
        // precedence over the alias map — the profile must NOT claim it.
        let udm = crate::schema::UdmProfile::new();
        let query = parse_query(r#"source_ip="1.2.3.4""#).unwrap();
        let errors = validate_query_fields_with_profile(&query, Some(&udm));
        assert_eq!(
            errors.len(),
            1,
            "pinned typo case source_ip must stay rejected: {errors:?}"
        );
        assert_eq!(errors[0].field_name, "source_ip");
        assert!(
            errors[0].suggestions.contains(&"src_ip".to_string()),
            "did-you-mean must still suggest src_ip: {:?}",
            errors[0].suggestions
        );
    }

    #[test]
    fn test_aliases_without_explicit_target_unchanged_under_udm() {
        // `hostname` → `host` and `destination` → `dest` have no explicit
        // `logs` column as target, so the profile's gated alias authority
        // refuses the rewrite (mirroring NAN-1422's `hostname` pin on OCSF).
        // They are far from every UDM name, so the distance gate lets them
        // through as potential ext fields — exactly the pre-NAN-1425 outcome.
        let udm = crate::schema::UdmProfile::new();
        for q in [r#"hostname="web-01""#, r#"destination="db-01""#] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields_with_profile(&query, Some(&udm));
            assert_eq!(
                errors.len(),
                0,
                "non-rewriting alias must keep passing (as ext): {q} -> {errors:?}"
            );
        }
    }

    #[test]
    fn test_quoted_output_alias_not_format_checked() {
        // Output aliases (eval/rename `to`/spath `output`) are owned by codegen
        // escaping (NAN-1352), not format-validated here. A spaced quoted alias
        // plus a downstream reference to it (derived) must both pass.
        let query = parse_query(r#"* | eval "p95 latency"=1 | where "p95 latency" > 0"#).unwrap();
        let errors = validate_query_fields(&query);
        assert_eq!(
            errors.len(),
            0,
            "quoted output alias + downstream derived ref must pass: {:?}",
            errors
        );
    }

    #[test]
    fn nan2331_arithmetic_where_accepts_upstream_stats_aliases() {
        let query = parse_query(
            "* | stats min(timestamp) as first_seen, max(timestamp) as last_seen, \
             count() as event_count by user | where event_count > 5 AND \
             (last_seen - first_seen) >= 300",
        )
        .unwrap();
        let errors = validate_query_fields(&query);

        assert!(
            errors.is_empty(),
            "stats aliases referenced by arithmetic where must validate: {errors:?}"
        );
    }

    #[test]
    fn ocsf_typo_gate_preserves_camelcase_and_common_vendor_fields() {
        // Fable R2 P2-1: camelCase vendor identifiers and common single-segment
        // vendor variants (`rawData`, `rawdata`, `isMfa`, `classUid`, `class_id`,
        // `typeUid`, `activityId`, `activityName`, `className`, `dispositionId`)
        // that validated on rc.1 / ClickHouse must stay accepted bare under OCSF.
        let ocsf = crate::schema::OcsfProfile::new();
        for field in [
            "rawData",
            "rawdata",
            "isMfa",
            "ismfa",
            "classUid",
            "class_id",
            "category_id",
            "typeUid",
            "activityId",
            "activityName",
            "className",
            "dispositionId",
            "userId",
            "srcIp",
            "traceid",
            "spanid",
        ] {
            let q = format!(r#"{field}="*mimikatz*""#);
            let query = parse_query(&q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields_with_profile(&query, Some(&ocsf));
            assert!(
                errors.is_empty(),
                "saved vendor field `{field}` must remain accepted bare under OCSF: {errors:?}"
            );
            assert_eq!(
                crate::schema::OcsfProfile::unmapped_query_field(&format!("unmapped.{field}")),
                field,
                "unmapped_query_field must emit bare `{field}` in parity with validator"
            );
        }
    }

    #[test]
    fn ocsf_typo_gate_rejects_lowercase_typos_with_unmapped_hint() {
        // Genuine lowercase 1-edit typos (and pinned `source_ip`) remain rejected
        // under OCSF, with an explicit `unmapped.<field>` workaround hint.
        let ocsf = crate::schema::OcsfProfile::new();
        for typo in [
            "usre",
            "source_ip",
            "src_ipp",
            "user.nmae",
            "class_udi",
            "raw_dat",
            "srcip",
            "destip",
            "userid",
            "user_uid",
            "session_uid",
            "process_uid",
            "resource_uid",
            "messages",
            "stats",
            "states",
            "src_id",
        ] {
            let q = format!(r#"{typo}="x""#);
            let query = parse_query(&q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            let errors = validate_query_fields_with_profile(&query, Some(&ocsf));
            assert_eq!(
                errors.len(),
                1,
                "lowercase typo `{typo}` must be rejected under OCSF: {errors:?}"
            );
            assert_eq!(errors[0].field_name, typo);
            assert!(
                errors[0].message.contains(&format!("unmapped.{typo}")),
                "error for `{typo}` should mention unmapped.{typo} workaround: {}",
                errors[0].message
            );

            // Explicit `unmapped.<typo>` always validates cleanly.
            let escaped_q = format!(r#"unmapped.{typo}="x""#);
            let escaped = parse_query(&escaped_q).unwrap();
            assert!(
                validate_query_fields_with_profile(&escaped, Some(&ocsf)).is_empty(),
                "explicit `unmapped.{typo}` must validate cleanly"
            );
        }
    }

    #[test]
    fn vendor_key_characters_allowed_under_unmapped_and_ext_only() {
        for good in [
            "unmapped.x-forwarded-for",
            "unmapped.kubernetes.labels.app.kubernetes.io/name",
            "unmapped.aws:SourceIp",
            "unmapped.@timestamp",
            "unmapped.$id",
            "unmapped.Event Data",
            "unmapped.0.metric",
            "unmapped.123_code",
            "ext.x-custom-header",
            "ext.aws:PrincipalArn",
            "ext.@metadata.beat",
            "ext.$schema",
            "ext.User Agent",
            "ext.404_count",
            "unmapped.a~1b",
            "unmapped.a~0b~1c",
        ] {
            assert!(
                validate_field_name_format(good).is_ok(),
                "expected valid vendor field: {good}"
            );
        }

        // Control chars, NULs, SQL metacharacters, and invalid `~` escapes remain blocked
        // even inside `unmapped.*` and `ext.*`.
        for bad in [
            "unmapped.foo()",
            "unmapped.a;DROP TABLE logs",
            "unmapped.a' OR 1=1",
            "unmapped.a\"b",
            "unmapped.a`b",
            "unmapped.a\\b",
            "unmapped.a\nb",
            "unmapped.a\rb",
            "unmapped.a\tb",
            "unmapped.a\0b",
            "unmapped.a=1",
            "unmapped.a,version()",
            "unmapped.a/*comment*/",
            "unmapped.a~2b",
            "unmapped.a~",
            "ext.foo()",
            "ext.a;b",
            // Non-vendor fields still reject vendor punctuation.
            "x-forwarded-for",
            "aws:SourceIp",
            "foo/bar",
            "foo bar",
            "foo@bar",
            "foo$bar",
            "123_field",
        ] {
            assert!(
                validate_field_name_format(bad).is_err(),
                "expected rejected field: {bad:?}"
            );
        }
    }

    #[test]
    fn quoted_lhs_fields_parse_and_validate_in_in_list_word_and_regex_filters() {
        let ocsf = crate::schema::OcsfProfile::new();
        for q in [
            r#"unmapped."x-forwarded-for"="10.0.0.1""#,
            r#"unmapped."kubernetes.labels.app.kubernetes.io/name"="web""#,
            r#"unmapped."aws:SourceIp" IN ("10.0.0.1", "10.0.0.2")"#,
            r#""unmapped.aws:SourceIp" NOT IN ("*")"#,
            r#""ext.Event Data" CONTAINS "login""#,
            r#"unmapped."@timestamp" STARTSWITH "2026""#,
            r#""unmapped.$id" LIKE "abc%""#,
            r#"unmapped."Event Data"=/^line1\nline2$/"#,
            r#""ext.User Agent"!=/^it\x27s \x22bot\x22$/"#,
            r#""unmapped.x-forwarded-for" =~ "^10\\.""#,
        ] {
            let parsed = parse_query(q).unwrap_or_else(|e| panic!("failed to parse `{q}`: {e}"));
            let errs = validate_query_fields_with_profile(&parsed, Some(&ocsf));
            assert!(
                errs.is_empty(),
                "unexpected validation errors for `{q}`: {errs:?}"
            );
        }
    }

    #[test]
    fn quoted_ext_and_unmapped_equality_filters_parse_as_field_filters_not_literals() {
        use crate::query::ast::{Comparator, Query, SearchExpr, Value};
        use crate::query::{ClickHouseSqlGenerator, TimeRange};
        use chrono::{Duration, Utc};
        use std::sync::Arc;

        let ocsf = Arc::new(crate::schema::OcsfProfile::new());
        let gen = ClickHouseSqlGenerator::new().with_profile(ocsf.clone());
        let now = Utc::now();
        let tr = TimeRange::new(now - Duration::hours(1), now);

        for (query, expected_field, expected_op) in [
            (r#""ext.User Agent"="v""#, "ext.User Agent", Comparator::Eq),
            (r#""ext.User Agent"!="v""#, "ext.User Agent", Comparator::Ne),
            (
                r#""unmapped.User Agent"="v""#,
                "unmapped.User Agent",
                Comparator::Eq,
            ),
            (
                r#""unmapped.User Agent"!="v""#,
                "unmapped.User Agent",
                Comparator::Ne,
            ),
        ] {
            let parsed = parse_query(query)
                .unwrap_or_else(|e| panic!("failed to parse `{query}`: {e}"));
            match &parsed {
                Query::Search(SearchExpr::FieldFilter { field, op, value }) => {
                    assert_eq!(field, expected_field, "query: {query}");
                    assert_eq!(*op, expected_op, "query: {query}");
                    assert_eq!(*value, Value::String("v".to_string()), "query: {query}");
                }
                other => panic!("expected Query::Search(FieldFilter) for `{query}`, got {other:?}"),
            }
            let errs = validate_query_fields_with_profile(&parsed, Some(ocsf.as_ref()));
            assert!(errs.is_empty(), "unexpected validation errors for `{query}`: {errs:?}");

            let sql = gen
                .generate(&parsed, &tr)
                .unwrap_or_else(|e| panic!("failed to generate SQL for `{query}`: {e}"));
            assert!(
                sql.contains(r#"unmapped."User Agent""#),
                "expected field access to unmapped.\"User Agent\" for `{query}`, got:\n{sql}"
            );
            assert!(
                !sql.contains("'ext.User Agent'") && !sql.contains("'unmapped.User Agent'"),
                "quoted extension field must not compile as a string constant for `{query}`, got:\n{sql}"
            );
        }

        // Parameter-expansion constant comparisons like `"$user"="*"` stay LiteralComparison.
        let param_parsed = parse_query(r#""$user"="*""#).unwrap();
        assert!(
            matches!(
                param_parsed,
                Query::Search(SearchExpr::LiteralComparison { .. })
            ),
            "expected LiteralComparison for parameter check, got {param_parsed:?}"
        );
    }
}

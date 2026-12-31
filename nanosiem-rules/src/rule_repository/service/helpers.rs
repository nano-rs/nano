// SPDX-License-Identifier: AGPL-3.0-or-later

//! Helper functions for rule repository operations.
//!
//! Contains utilities for string conversion, MITRE mapping,
//! query customization, file collection, and lookback parsing.

use nanosiem_core::github_client::TreeEntry;

/// Parse lookback duration string (e.g., "15m", "1h", "30m") to minutes
pub(crate) fn parse_lookback_to_minutes(lookback: &str) -> Option<i32> {
    let lookback = lookback.trim().to_lowercase();

    // Try to parse formats like "15m", "1h", "30m", "2h", "1d"
    if let Some(stripped) = lookback.strip_suffix('m') {
        stripped.parse().ok()
    } else if let Some(stripped) = lookback.strip_suffix('h') {
        stripped.parse::<i32>().ok().map(|h| h * 60)
    } else if let Some(stripped) = lookback.strip_suffix('d') {
        stripped.parse::<i32>().ok().map(|d| d * 24 * 60)
    } else {
        // Try parsing as just a number (assume minutes)
        lookback.parse().ok()
    }
}

/// Convert a string to snake_case, preserving acronyms
/// "AppX Package" -> "appx_package"
/// "AppInstaller.EXE" -> "appinstaller_exe"
pub(crate) fn to_snake_case(s: &str) -> String {
    let mut result = String::new();
    let mut prev_was_underscore = true;
    let mut prev_was_lower = false;

    for c in s.chars() {
        if c.is_alphanumeric() {
            // Only add underscore before uppercase if previous was lowercase
            // This keeps acronyms together: "EXE" stays "exe", "AppX" stays "appx"
            if c.is_uppercase() && prev_was_lower && !result.is_empty() {
                result.push('_');
            }
            result.push(c.to_ascii_lowercase());
            prev_was_underscore = false;
            prev_was_lower = c.is_lowercase();
        } else if c == ' ' || c == '-' || c == '.' || c == '_' {
            if !prev_was_underscore && !result.is_empty() {
                result.push('_');
                prev_was_underscore = true;
                prev_was_lower = false;
            }
        }
        // Skip other characters (like quotes, parentheses, etc.)
    }

    // Remove trailing underscore
    while result.ends_with('_') {
        result.pop();
    }

    result
}

/// Convert MITRE ATT&CK tactic name to ID
pub(crate) fn convert_mitre_tactic_to_id(tactic: &str) -> String {
    let normalized = tactic.to_lowercase().replace([' ', '-'], "_");

    match normalized.as_str() {
        "reconnaissance" => "TA0043".to_string(),
        "resource_development" => "TA0042".to_string(),
        "initial_access" => "TA0001".to_string(),
        "execution" => "TA0002".to_string(),
        "persistence" => "TA0003".to_string(),
        "privilege_escalation" => "TA0004".to_string(),
        "defense_evasion" => "TA0005".to_string(),
        "credential_access" => "TA0006".to_string(),
        "discovery" => "TA0007".to_string(),
        "lateral_movement" => "TA0008".to_string(),
        "collection" => "TA0009".to_string(),
        "command_and_control" | "c2" => "TA0011".to_string(),
        "exfiltration" => "TA0010".to_string(),
        "impact" => "TA0040".to_string(),
        // If it's already an ID (starts with TA), return as-is
        _ if tactic.starts_with("TA") => tactic.to_string(),
        // Return original if unknown
        _ => tactic.to_string(),
    }
}

/// Apply stored customizations (source_type mappings) to an upstream query.
/// This ensures that when computing diffs, the user's source_type overrides are
/// reapplied to the upstream query so only real upstream changes appear in the diff.
pub(crate) fn apply_customizations_to_query(
    query: String,
    customizations: &Option<serde_json::Value>,
) -> String {
    let cust = match customizations {
        Some(v) => v,
        None => return query,
    };

    let obj = match cust.as_object() {
        Some(o) => o,
        None => return query,
    };

    // If merge_to_single_source_type is set, replace all source_type= expressions
    if let Some(merged) = obj
        .get("merge_to_single_source_type")
        .and_then(|v| v.as_str())
    {
        if !merged.is_empty() {
            return apply_merged_source_type(&query, merged);
        }
    }

    // Otherwise, apply individual source_type mappings
    if let Some(mappings) = obj.get("source_type_mappings").and_then(|v| v.as_object()) {
        let mut result = query;
        for (original, replacement) in mappings {
            if let Some(replacement_str) = replacement.as_str() {
                if replacement_str.is_empty() {
                    continue;
                }
                result = apply_single_source_type_mapping(&result, original, replacement_str);
            }
        }
        return result;
    }

    query
}

/// `value` as an nPL literal, with `quote` when it can be used. `None` when no literal holds it:
/// it has a line break or another control character, or both kinds of quote.
fn format_source_value(value: &str, quote: Option<char>) -> Option<String> {
    if value.chars().any(char::is_control) || (value.contains('"') && value.contains('\'')) {
        return None;
    }
    // A backslash does not escape a quote in nPL, so a value that holds `q` needs the other kind.
    if let Some(q) = quote.filter(|q| !value.contains(*q)) {
        let escaped = value.replace('\\', "\\\\");
        return Some(format!("{q}{escaped}{q}"));
    }
    if reads_as_text_without_quotes(value) {
        Some(value.to_string())
    } else {
        Some(nanosiem_core::query::npl_quoted_literal(value))
    }
}

/// Without quotes, nPL reads `0123` as a number, `true` as a boolean and `10.0.0.1` as an address.
fn reads_as_text_without_quotes(value: &str) -> bool {
    use nanosiem_core::query::{parse_query, Query, SearchExpr, Value};
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        && matches!(
            parse_query(&format!("metadata.log_source={value}")),
            Ok(Query::Search(SearchExpr::FieldFilter { value: Value::String(read), .. })) if read == value
        )
}

/// `field=value`. When no literal holds the value, the exact term that does; when nPL cannot
/// write it at all, `original`, so the rule keeps the source it had.
///
/// `*` and `?` stay wildcards, unlike in `npl_exact_term`: the import API takes any text as a
/// mapped source, so `corp*` can be meant as a pattern, and it has always worked as one. As an
/// exact name, it would make such a rule stop matching with its next upstream update.
fn source_equals(field: &str, value: &str, quote: Option<char>, original: &str) -> String {
    match format_source_value(value, quote) {
        Some(literal) => format!("{field}={literal}"),
        None => nanosiem_core::query::npl_exact_term(field, value)
            .unwrap_or_else(|| original.to_string()),
    }
}

/// Replace all `metadata.log_source` / `source_type` predicates (including `IN (...)`
/// lists and `OR` chains) with a single source type while preserving the canonical field name.
fn apply_merged_source_type(query: &str, merged_type: &str) -> String {
    // 1. Match `metadata.log_source IN (...)` or `source_type IN (...)`
    let in_pattern = regex::Regex::new(
        r#"(?i)\(?\b(?P<field>metadata\.log_source|source_type)\s+IN\s*\([^)]*\)\)?"#,
    )
    .unwrap();
    let in_result = in_pattern.replace_all(query, |caps: &regex::Captures| {
        source_equals(&caps["field"], merged_type, None, &caps[0])
    });
    if in_result != query {
        return in_result.to_string();
    }

    // 2. Match OR chains: `metadata.log_source=X OR metadata.log_source=Y` or `source_type=...`
    let chain_pattern = regex::Regex::new(
        r#"(?i)\(?\b(?P<field>metadata\.log_source|source_type)\s*=\s*["']?[a-zA-Z0-9_.:-]+["']?(?:\s+OR\s+(?:metadata\.log_source|source_type)\s*=\s*["']?[a-zA-Z0-9_.:-]+["']?)+\)?"#,
    )
    .unwrap();
    let chain_result = chain_pattern.replace_all(query, |caps: &regex::Captures| {
        source_equals(&caps["field"], merged_type, None, &caps[0])
    });
    if chain_result != query {
        return chain_result.to_string();
    }

    // 3. Fallback: replace individual `metadata.log_source=` / `source_type=` occurrences
    let single_pattern = regex::Regex::new(
        r#"(?i)\b(?P<field>metadata\.log_source|source_type)\s*=\s*["']?[a-zA-Z0-9_.:-]+["']?"#,
    )
    .unwrap();
    single_pattern
        .replace_all(query, |caps: &regex::Captures| {
            source_equals(&caps["field"], merged_type, None, &caps[0])
        })
        .to_string()
}

/// Replace a single `metadata.log_source` / `source_type` value (in `=` predicates or
/// `IN (...)` lists) with its mapped replacement, preserving the field name and quoting.
fn apply_single_source_type_mapping(query: &str, original: &str, replacement: &str) -> String {
    let orig_lower = original.to_ascii_lowercase();
    let mut result = query.to_string();

    // 1. Rewrite matching items inside `metadata.log_source IN (...)` / `source_type IN (...)`.
    let in_re = regex::Regex::new(
        r#"(?i)\b(?P<field>metadata\.log_source|source_type)\s+IN\s*\((?P<list>[^)]*)\)"#,
    )
    .unwrap();
    result = in_re
        .replace_all(&result, |caps: &regex::Captures| {
            let field = &caps["field"];
            let list = &caps["list"];
            let items: Vec<String> = list
                .split(',')
                .map(|raw_item| {
                    let trimmed_start = raw_item.trim_start();
                    let lead_len = raw_item.len() - trimmed_start.len();
                    let lead = &raw_item[..lead_len];
                    let trimmed = trimmed_start.trim_end();
                    let trail = &trimmed_start[trimmed.len()..];

                    let (quote, inner) =
                        if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"')
                        {
                            (Some('"'), &trimmed[1..trimmed.len() - 1])
                        } else if trimmed.len() >= 2
                            && trimmed.starts_with('\'')
                            && trimmed.ends_with('\'')
                        {
                            (Some('\''), &trimmed[1..trimmed.len() - 1])
                        } else {
                            (None, trimmed)
                        };

                    if inner.trim().to_ascii_lowercase() == orig_lower {
                        match format_source_value(replacement, quote) {
                            Some(literal) => format!("{lead}{literal}{trail}"),
                            // A list holds literals only: keep the source it had.
                            None => raw_item.to_string(),
                        }
                    } else {
                        raw_item.to_string()
                    }
                })
                .collect();
            format!("{field} IN ({})", items.join(","))
        })
        .to_string();

    // 2. Rewrite `metadata.log_source=<original>` and legacy `source_type=<original>`.
    let escaped = regex::escape(original);
    let dq_re = regex::Regex::new(&format!(
        r#"(?i)\b(?P<field>metadata\.log_source|source_type)\s*=\s*"{}""#,
        escaped
    ));
    if let Ok(re) = dq_re {
        result = re
            .replace_all(&result, |caps: &regex::Captures| {
                source_equals(&caps["field"], replacement, Some('"'), &caps[0])
            })
            .to_string();
    }

    let sq_re = regex::Regex::new(&format!(
        r#"(?i)\b(?P<field>metadata\.log_source|source_type)\s*=\s*'{}'"#,
        escaped
    ));
    if let Ok(re) = sq_re {
        result = re
            .replace_all(&result, |caps: &regex::Captures| {
                source_equals(&caps["field"], replacement, Some('\''), &caps[0])
            })
            .to_string();
    }

    // Bare (unquoted) token without lookahead (Rust `regex` crate does not support lookahead):
    // match optional trailing boundary char and preserve it.
    let bare_re = regex::Regex::new(&format!(
        r#"(?i)\b(?P<field>metadata\.log_source|source_type)\s*=\s*{}(?P<tail>$|\s|\)|\|)"#,
        escaped
    ));
    if let Ok(re) = bare_re {
        result = re
            .replace_all(&result, |caps: &regex::Captures| {
                let tail = &caps["tail"];
                let original = &caps[0][..caps[0].len() - tail.len()];
                source_equals(&caps["field"], replacement, None, original) + tail
            })
            .to_string();
    }

    result
}

/// Recursively collect rule files from a directory
pub(crate) fn collect_rule_files(
    dir: &std::path::Path,
    base_dir: &std::path::Path,
    extensions: &[String],
    files: &mut Vec<TreeEntry>,
) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rule_files(&path, base_dir, extensions, files);
            } else if path.is_file() {
                let path_str = path.to_string_lossy();
                if extensions.iter().any(|ext| path_str.ends_with(ext)) {
                    // Get relative path from base_dir
                    if let Ok(rel_path) = path.strip_prefix(base_dir) {
                        files.push(TreeEntry {
                            path: rel_path.to_string_lossy().to_string(),
                            entry_type: "blob".to_string(),
                            sha: String::new(), // We'll compute this differently for local files
                            size: path.metadata().ok().map(|m| m.len() as i64),
                            url: None,
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// NAN-6312: `\"` does not escape a quote in nPL.
    #[test]
    fn a_source_name_with_a_quote_stays_one_value() {
        for quote in [None, Some('"'), Some('\'')] {
            for value in ["corp_sysmon", "my \"best\" source", "bob's source", "a\\b c"] {
                let query = source_equals("metadata.log_source", value, quote, "");
                let parsed = format!("{:?}", nanosiem_core::query::parse_query(&query).unwrap());
                assert!(parsed.contains(&format!("String({value:?})")), "{query}: {parsed}");
            }
        }
    }

    #[test]
    fn a_source_name_with_a_line_break_is_not_changed_into_another_name() {
        for value in ["corp\nsysmon", "corp\rsysmon", "both \" and '"] {
            let exact = nanosiem_core::query::npl_exact_term("metadata.log_source", value).unwrap();
            for (query, want) in [
                (r#"metadata.log_source="old" | head 5"#, format!("{exact} | head 5")),
                ("metadata.log_source='old'", exact.clone()),
                ("metadata.log_source=old | head 5", format!("{exact} | head 5")),
                (
                    r#"metadata.log_source IN ("old", "other")"#,
                    r#"metadata.log_source IN ("old", "other")"#.to_string(),
                ),
            ] {
                let got = apply_single_source_type_mapping(query, "old", value);
                assert_eq!(got, want);
                nanosiem_core::query::parse_query(&got).unwrap_or_else(|e| panic!("{got}: {e}"));
            }
            assert_eq!(
                apply_merged_source_type(r#"metadata.log_source IN ("a", "b")"#, value),
                exact
            );
        }
    }

    /// Every form in which a rule can name its source, mapped and merged.
    #[test]
    fn a_mapped_source_name_stays_text_and_keeps_its_wildcards() {
        use nanosiem_core::query::{parse_query, Query, SearchExpr, Value};
        for value in ["*", "corp*", "a?b", "0123", "1.0", "true", "FALSE", "null", "10.0.0.1", "::1", "corp_sysmon"] {
            for query in [
                "metadata.log_source=old",
                r#"metadata.log_source="old""#,
                "metadata.log_source='old'",
            ] {
                for got in [
                    apply_single_source_type_mapping(query, "old", value),
                    apply_merged_source_type(query, value),
                ] {
                    // `=` with a text value is what reads `*` and `?` as wildcards.
                    match parse_query(&got) {
                        Ok(Query::Search(SearchExpr::FieldFilter { field, value: Value::String(read), .. })) => {
                            assert_eq!((field.as_str(), read.as_str()), ("metadata.log_source", value), "{got}");
                        }
                        other => panic!("{query} to {value}: {got}: {other:?}"),
                    }
                }
            }
            for query in [
                r#"metadata.log_source IN ("a", "b")"#,
                r#"(metadata.log_source="a" OR metadata.log_source="b")"#,
            ] {
                let got = apply_merged_source_type(query, value);
                assert_eq!(got, apply_merged_source_type("metadata.log_source=a", value));
            }
            for query in [
                "metadata.log_source IN (old, other)",
                r#"metadata.log_source IN ("old", "other")"#,
            ] {
                let got = apply_single_source_type_mapping(query, "old", value);
                let parsed = format!("{:?}", parse_query(&got).unwrap_or_else(|e| panic!("{got}: {e}")));
                assert!(parsed.contains(&format!("String({value:?})")), "{got}: {parsed}");
            }
        }
        assert_eq!(
            apply_merged_source_type("metadata.log_source=a", "0123"),
            r#"metadata.log_source="0123""#
        );
        assert_eq!(
            apply_merged_source_type("metadata.log_source=a", "corp*"),
            r#"metadata.log_source="corp*""#
        );
    }

    #[test]
    fn maps_and_merges_ocsf_metadata_log_source_and_legacy_source_type() {
        // 1. OCSF equality + IN list individual mapping
        let q1 = r#"metadata.log_source="windows_sysmon" AND class_uid=1007"#.to_string();
        let cust = Some(json!({
            "source_type_mappings": { "windows_sysmon": "corp_sysmon" }
        }));
        assert_eq!(
            apply_customizations_to_query(q1, &cust),
            r#"metadata.log_source="corp_sysmon" AND class_uid=1007"#
        );

        let q_in = r#"metadata.log_source IN ("windows_sysmon", "windows_security") AND class_uid=1007"#.to_string();
        assert_eq!(
            apply_customizations_to_query(q_in, &cust),
            r#"metadata.log_source IN ("corp_sysmon", "windows_security") AND class_uid=1007"#
        );

        // 2. OCSF OR-chain and IN-list merge
        let merge_cust = Some(json!({
            "merge_to_single_source_type": "corp_windows"
        }));
        assert_eq!(
            apply_customizations_to_query(
                r#"(metadata.log_source="windows_sysmon" OR metadata.log_source="windows_security") AND class_uid=1007"#.to_string(),
                &merge_cust
            ),
            r#"metadata.log_source=corp_windows AND class_uid=1007"#
        );
        assert_eq!(
            apply_customizations_to_query(
                r#"metadata.log_source IN ("windows_sysmon", "windows_security") AND class_uid=1007"#.to_string(),
                &merge_cust
            ),
            r#"metadata.log_source=corp_windows AND class_uid=1007"#
        );

        // 3. Legacy `source_type` still supported cleanly
        assert_eq!(
            apply_customizations_to_query(
                r#"(source_type=windows_sysmon OR source_type=windows_security) AND event_id=1"#.to_string(),
                &merge_cust
            ),
            r#"source_type=corp_windows AND event_id=1"#
        );
        assert_eq!(
            apply_customizations_to_query(
                r#"source_type=windows_sysmon AND event_id=1"#.to_string(),
                &cust
            ),
            r#"source_type=corp_sysmon AND event_id=1"#
        );
    }
}

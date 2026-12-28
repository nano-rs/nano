// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared helper functions for post-processing
//!
//! Provides utility functions used across multiple post-processing submodules:
//! - Nested field access with dot-notation support
//! - JSON value to raw string conversion

use std::borrow::Cow;

const MAX_NESTED_JSON_STRING_BYTES: usize = 1024 * 1024;
const MAX_JSON_STRING_PARSE_DEPTH: u8 = 4;

fn try_parse_json_container(s: &str) -> Option<serde_json::Value> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_NESTED_JSON_STRING_BYTES {
        return None;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !((first == b'{' && last == b'}') || (first == b'[' && last == b']')) {
        return None;
    }
    serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .filter(|v| matches!(v, serde_json::Value::Object(_) | serde_json::Value::Array(_)))
}

fn try_parse_primitive_json_array(s: &str) -> Option<Vec<serde_json::Value>> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 3 || bytes.len() > MAX_NESTED_JSON_STRING_BYTES {
        return None;
    }
    if bytes[0] != b'[' || bytes[bytes.len() - 1] != b']' {
        return None;
    }
    let serde_json::Value::Array(items) = serde_json::from_str::<serde_json::Value>(trimmed).ok()?
    else {
        return None;
    };
    if items.is_empty()
        || !items.iter().all(|v| {
            matches!(
                v,
                serde_json::Value::String(_)
                    | serde_json::Value::Number(_)
                    | serde_json::Value::Bool(_)
            )
        })
    {
        return None;
    }
    Some(items)
}

fn collect_nested_values_in_object(
    obj: &serde_json::Map<String, serde_json::Value>,
    parts: &[&str],
    depth: u8,
    out: &mut Vec<serde_json::Value>,
) {
    let clean = parts[0].strip_suffix("[]").unwrap_or(parts[0]);
    let before = out.len();
    if let Some(next) = obj.get(clean) {
        collect_nested_values(next, &parts[1..], depth, out);
    }
    if out.len() == before && parts.len() > 1 {
        let mut deferred_empty: Option<&serde_json::Value> = None;
        for split_idx in (1..parts.len()).rev() {
            let key: String = parts[..=split_idx]
                .iter()
                .map(|seg| seg.strip_suffix("[]").unwrap_or(seg))
                .collect::<Vec<_>>()
                .join(".");
            if let Some(next) = obj.get(&key) {
                let rest = &parts[split_idx + 1..];
                let is_empty_leaf = matches!(next, serde_json::Value::Null)
                    || matches!(next, serde_json::Value::String(s) if s.is_empty());
                if rest.is_empty() && is_empty_leaf {
                    if deferred_empty.is_none() {
                        deferred_empty = Some(next);
                    }
                    continue;
                }
                let pre = out.len();
                collect_nested_values(next, rest, depth, out);
                if out.len() > pre {
                    return;
                }
            }
        }
        if let Some(val) = deferred_empty {
            if !val.is_null() {
                out.push(val.clone());
            }
        }
    }
}

fn collect_nested_values(
    cur: &serde_json::Value,
    parts: &[&str],
    depth: u8,
    out: &mut Vec<serde_json::Value>,
) {
    if parts.is_empty() {
        match cur {
            serde_json::Value::Null => {}
            serde_json::Value::Array(items) => {
                for item in items {
                    collect_nested_values(item, &[], depth, out);
                }
            }
            other => out.push(other.clone()),
        }
        return;
    }
    match cur {
        serde_json::Value::Array(items) => {
            for item in items {
                collect_nested_values(item, parts, depth, out);
            }
        }
        serde_json::Value::Object(obj) => {
            collect_nested_values_in_object(obj, parts, depth, out);
        }
        serde_json::Value::String(s) if depth < MAX_JSON_STRING_PARSE_DEPTH => {
            if let Some(parsed) = try_parse_json_container(s) {
                collect_nested_values(&parsed, parts, depth + 1, out);
            }
        }
        _ => {}
    }
}

/// Get a value from a JSON object using dot-notation for nested fields.
/// Supports both flat fields (e.g., "host_count") and nested fields (e.g., "_prevalence.hash.artifact").
///
/// # Arguments
/// * `row` - The JSON value to search in
/// * `field` - The field path (can use dot notation for nested access)
///
/// # Returns
/// * `Some(&serde_json::Value)` - The value at the field path
/// * `None` - If the field doesn't exist or path is invalid
pub(crate) fn get_nested_value<'a>(
    row: &'a serde_json::Value,
    field: &str,
) -> Option<&'a serde_json::Value> {
    // First try direct access (most common case)
    if let Some(val) = row.get(field) {
        return Some(val);
    }

    // If field contains dots, try nested access
    if field.contains('.') {
        let parts: Vec<&str> = field.split('.').collect();
        let mut current = row;

        for part in parts {
            current = current.get(part)?;
        }

        return Some(current);
    }

    None
}

fn get_nested_value_from_map<'a>(
    row: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Option<&'a serde_json::Value> {
    if let Some(val) = row.get(field) {
        return Some(val);
    }
    if field.contains('.') {
        let mut parts = field.split('.');
        let first = parts.next()?;
        let mut current = row.get(first)?;
        for part in parts {
            current = current.get(part)?;
        }
        return Some(current);
    }
    None
}

fn is_empty_or_null(v: &serde_json::Value) -> bool {
    matches!(v, serde_json::Value::Null)
        || matches!(v, serde_json::Value::String(s) if s.is_empty())
}

fn finish_resolved_values<'a>(
    vals: Vec<serde_json::Value>,
    expand_prim_arr: bool,
) -> Option<Cow<'a, serde_json::Value>> {
    match vals.len() {
        0 => None,
        1 => {
            let single = vals.into_iter().next().unwrap();
            if expand_prim_arr {
                if let serde_json::Value::String(ref s) = single {
                    if let Some(items) = try_parse_primitive_json_array(s) {
                        return Some(Cow::Owned(serde_json::Value::Array(items)));
                    }
                }
            }
            Some(Cow::Owned(single))
        }
        _ => Some(Cow::Owned(serde_json::Value::Array(vals))),
    }
}

fn resolve_direct_non_empty<'a>(
    v: &'a serde_json::Value,
    expand_prim_arr: bool,
) -> Option<Cow<'a, serde_json::Value>> {
    if is_empty_or_null(v) {
        return None;
    }
    if expand_prim_arr {
        if let serde_json::Value::String(s) = v {
            if let Some(items) = try_parse_primitive_json_array(s) {
                return Some(Cow::Owned(serde_json::Value::Array(items)));
            }
        }
    }
    Some(Cow::Borrowed(v))
}

fn can_fallback_bare_to_unmapped(field: &str) -> bool {
    if field.is_empty() || field.starts_with('_') {
        return false;
    }
    let clean = field.replace("[]", "");
    !clean.is_empty() && !crate::schema::OcsfProfile::bare_unmapped_collides(&clean)
}

/// Resolve a field path from a JSON object map without cloning the map into `Value::Object`.
pub(crate) fn resolve_nested_value_from_map<'a>(
    row: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Option<Cow<'a, serde_json::Value>> {
    let is_unmapped_ns = field == "unmapped"
        || field.starts_with("unmapped.")
        || field == "ext"
        || field.starts_with("ext.");
    let direct = get_nested_value_from_map(row, field);
    if let Some(v) = direct {
        if let Some(found) = resolve_direct_non_empty(v, is_unmapped_ns) {
            return Some(found);
        }
    }

    let parts: Vec<&str> = field.split('.').collect();
    let mut vals = Vec::new();
    collect_nested_values_in_object(row, &parts, 0, &mut vals);
    let non_empty_vals: Vec<_> = vals.into_iter().filter(|v| !is_empty_or_null(v)).collect();
    if let Some(found) = finish_resolved_values(non_empty_vals, is_unmapped_ns) {
        return Some(found);
    }

    // Treat `ext.*` and `unmapped.*` consistently: if `ext.<rest>` isn't present directly,
    // resolve via `unmapped.<rest>` (OCSF spill column); and vice versa when `ext` is present.
    if let Some(rest) = field.strip_prefix("ext.") {
        let mapped = format!("unmapped.{rest}");
        if let Some(v) = get_nested_value_from_map(row, &mapped) {
            if let Some(found) = resolve_direct_non_empty(v, true) {
                return Some(found);
            }
        }
        let mparts: Vec<&str> = mapped.split('.').collect();
        let mut mvals = Vec::new();
        collect_nested_values_in_object(row, &mparts, 0, &mut mvals);
        let non_empty: Vec<_> = mvals.into_iter().filter(|v| !is_empty_or_null(v)).collect();
        if let Some(found) = finish_resolved_values(non_empty, true) {
            return Some(found);
        }
    } else if let Some(rest) = field.strip_prefix("unmapped.") {
        let mapped = format!("ext.{rest}");
        if let Some(v) = get_nested_value_from_map(row, &mapped) {
            if let Some(found) = resolve_direct_non_empty(v, true) {
                return Some(found);
            }
        }
        let mparts: Vec<&str> = mapped.split('.').collect();
        let mut mvals = Vec::new();
        collect_nested_values_in_object(row, &mparts, 0, &mut mvals);
        let non_empty: Vec<_> = mvals.into_iter().filter(|v| !is_empty_or_null(v)).collect();
        if let Some(found) = finish_resolved_values(non_empty, true) {
            return Some(found);
        }
    } else if !is_unmapped_ns && can_fallback_bare_to_unmapped(field) {
        // Bare vendor fallback into `unmapped.<field>` (and `ext.<field>` for UDM spill rows).
        for ns in ["unmapped", "ext"] {
            let prefixed = format!("{ns}.{field}");
            if let Some(v) = get_nested_value_from_map(row, &prefixed) {
                if let Some(found) = resolve_direct_non_empty(v, true) {
                    return Some(found);
                }
            }
            let prefixed_parts: Vec<&str> = prefixed.split('.').collect();
            let mut pvals = Vec::new();
            collect_nested_values_in_object(row, &prefixed_parts, 0, &mut pvals);
            let non_empty: Vec<_> = pvals.into_iter().filter(|v| !is_empty_or_null(v)).collect();
            if let Some(found) = finish_resolved_values(non_empty, true) {
                return Some(found);
            }
        }
    }

    // Preserve genuine direct null / empty-string hits when no nested or JSON-string value exists.
    direct.map(Cow::Borrowed)
}

/// Resolve a field path from a JSON row, transparently supporting:
/// - direct borrowed access (zero-allocation fast path),
/// - traversal through intermediate JSON arrays of objects (`authorization_info.granted`),
/// - traversal through JSON-encoded string containers (`unmapped.authorization_info = "[{...}]"`),
/// - bare vendor fallback into `unmapped.*` / `unmapped.<field>` (including JSON-encoded `unmapped`),
/// - symmetric `ext.*` <-> `unmapped.*` namespace traversal,
/// - leaf primitive JSON array strings under `unmapped.*` / `ext.*` / bare fallback (`user_groups = '["a","b"]'`).
#[doc(hidden)]
pub fn resolve_nested_value<'a>(
    row: &'a serde_json::Value,
    field: &str,
) -> Option<Cow<'a, serde_json::Value>> {
    if let Some(obj) = row.as_object() {
        return resolve_nested_value_from_map(obj, field);
    }
    let is_unmapped_ns = field == "unmapped"
        || field.starts_with("unmapped.")
        || field == "ext"
        || field.starts_with("ext.");
    let direct = get_nested_value(row, field);
    if let Some(v) = direct {
        if let Some(found) = resolve_direct_non_empty(v, is_unmapped_ns) {
            return Some(found);
        }
    }

    let parts: Vec<&str> = field.split('.').collect();
    let mut vals = Vec::new();
    collect_nested_values(row, &parts, 0, &mut vals);
    let non_empty_vals: Vec<_> = vals.into_iter().filter(|v| !is_empty_or_null(v)).collect();
    if let Some(found) = finish_resolved_values(non_empty_vals, is_unmapped_ns) {
        return Some(found);
    }

    direct.map(Cow::Borrowed)
}

/// Get the raw string representation of a JSON value without JSON quotes
/// For strings, returns the string content directly
/// For other types, returns the JSON representation
pub(crate) fn json_value_to_raw_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => String::new(),
        _ => v.to_string(), // Arrays and objects use JSON repr
    }
}

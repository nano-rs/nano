//! Refuses parser IR that sets who or where an event came from to a fixed value.
//!
//! A valid IR can hide a constant in more places than a plain `Constant` binding: inside an
//! object, behind a string transform, as an `EnumMap` result, or next to an optional field in a
//! `Concat`. The rule: the value must be read from the event, and so must any part taken out of it.
//! Text written in the parser may only join event values.
//!
//! Every place that accepts an IR (LLM and offline synthesis, analyst recipes, `parser.yaml`
//! validation, promotion) uses this module, so they all apply one rule.

use crate::ir::{OcsfParserIr, TransformOp};
use crate::types::Diagnostic;
use serde_json::Value;

/// Diagnostic code of a refused binding.
pub const IR_CONSTANT_IDENTITY: &str = "IR_CONSTANT_IDENTITY";

/// One identity or endpoint field that gets a fixed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstantIdentity {
    pub branch: String,
    /// Full OCSF path, including keys inside an `Object` transform.
    pub path: String,
    /// The fixed value as JSON.
    pub value: String,
    /// The binding itself is a plain `Constant` (not hidden inside another transform).
    pub direct: bool,
}

/// Identity and endpoint paths that must come from the event (R2 B2).
fn is_identity_path(path: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        ".ip", ".hostname", ".mac", ".uid", ".email_addr", ".domain", ".name", "url_string",
    ];
    const ROOTS: &[&str] = &[
        "src_endpoint.", "dst_endpoint.", "device.", "user.", "actor.user.", "actor.process.user.",
        "process.user.", "email.", "http_request.url.",
    ];
    ROOTS.iter().any(|r| path.starts_with(r))
        && SUFFIXES.iter().any(|s| path.ends_with(s))
        // The operating system product (`device.os.name = "ChromeOS"`) and the kind of agent
        // (`device.agent_list.name`) say what runs on the device, not which device it is.
        && !path.contains(".os.")
        && !path.contains(".agent_list.")
}

fn is_placeholder(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => {
            let t = s.trim().to_ascii_lowercase();
            matches!(t.as_str(), "" | "unknown" | "-" | "n/a")
        }
        _ => false,
    }
}

/// Where a piece of an identity value ends up, which decides what fixed text is harmless there.
#[derive(Clone, Copy, PartialEq)]
enum Use {
    /// It is the whole value: only a placeholder such as `unknown`.
    Whole,
    /// It joins other parts: only text without a letter or digit, or the scheme of a URL field.
    Joined { url: bool },
    /// A piece is cut out of it later: only text without a letter or digit.
    Cut,
}

impl Use {
    fn allows(self, value: &Value) -> bool {
        let no_name = match value {
            Value::Null => true,
            Value::String(s) => !s.chars().any(char::is_alphanumeric),
            _ => false,
        };
        match self {
            Self::Whole => is_placeholder(value),
            Self::Joined { url } => {
                no_name || (url && matches!(value.as_str(), Some("http://" | "https://")))
            }
            Self::Cut => no_name,
        }
    }
}

/// The first text written in the parser that `op` can put into an identity value.
fn fixed_value(op: &TransformOp, use_as: Use, url: bool) -> Option<Value> {
    match op {
        TransformOp::Constant { value } => (!use_as.allows(value)).then(|| value.clone()),
        TransformOp::Concat { parts, separator } => {
            let part_use = if use_as == Use::Cut { Use::Cut } else { Use::Joined { url } };
            let separator = Value::String(separator.clone());
            if !part_use.allows(&separator) {
                return Some(separator);
            }
            parts.iter().find_map(|p| fixed_value(p, part_use, url)).or_else(|| {
                // Joiners alone are not a value either.
                let reads_event = !op.all_source_paths().is_empty();
                (!reads_event).then(|| Value::String("only fixed text".to_string()))
            })
        }
        // The input only selects a row: the output is always text written in the parser.
        TransformOp::EnumMap { table, default, .. } => {
            std::iter::once(default).chain(table.values()).find(|v| !use_as.allows(v)).cloned()
        }
        // As text, these carry field names and labels written in the parser.
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            Some(Value::String(fields.keys().next().cloned().unwrap_or_default()))
        }
        TransformOp::HashEntryArray { algo, .. } => Some(Value::String(format!("{algo:?}"))),
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input } => fixed_value(input, use_as, url),
        TransformOp::SplitHostPort { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::KvHashExtract { input, .. } => fixed_value(input, Use::Cut, url),
        TransformOp::Path { .. }
        | TransformOp::Coalesce { .. }
        | TransformOp::KvArrayLookup { .. } => None,
    }
}

/// Fixed identity values inside JSON objects or arrays written in the parser (an `EnumMap` can
/// return one).
fn literal_identities(value: &Value, path: &str, found: &mut Vec<(String, String)>) {
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                literal_identities(v, &format!("{path}.{key}"), found);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| literal_identities(v, path, found)),
        _ if is_identity_path(path) && !is_placeholder(value) => {
            found.push((path.to_string(), value.to_string()));
        }
        _ => {}
    }
}

/// Visit every fixed identity value below `op`. With `prune`, remove the object fields that hold
/// one. Returns false when `op` as a whole must go.
fn check(op: &mut TransformOp, path: &str, prune: bool, found: &mut Vec<(String, String)>) -> bool {
    match op {
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            let had_fields = !fields.is_empty();
            fields.retain(|key, field| {
                check(field, &format!("{path}.{key}"), prune, found) || !prune
            });
            !had_fields || !fields.is_empty()
        }
        // An object can sit inside a wrapper or be passed through one.
        TransformOp::WrapArray { input } => check(input, path, prune, found),
        _ => {
            let before = found.len();
            if is_identity_path(path) {
                let url = path.ends_with("url_string");
                if let Some(value) = fixed_value(op, Use::Whole, url) {
                    found.push((path.to_string(), value.to_string()));
                }
            } else {
                match op {
                    TransformOp::Constant { value } => literal_identities(value, path, found),
                    TransformOp::EnumMap { table, default, .. } => {
                        std::iter::once(&*default)
                            .chain(table.values())
                            .for_each(|v| literal_identities(v, path, found));
                    }
                    _ => {}
                }
            }
            found.len() == before
        }
    }
}

/// Every identity or endpoint field `ir` sets to a fixed value.
pub fn constant_identities(ir: &OcsfParserIr) -> Vec<ConstantIdentity> {
    let mut out = Vec::new();
    for branch in &ir.router.branches {
        for binding in &branch.bindings {
            let mut found = Vec::new();
            check(&mut binding.transform.clone(), &binding.target_path, false, &mut found);
            let direct = matches!(binding.transform, TransformOp::Constant { .. });
            out.extend(found.into_iter().map(|(path, value)| ConstantIdentity {
                branch: branch.name.clone(),
                path,
                value,
                direct,
            }));
        }
    }
    out
}

impl ConstantIdentity {
    pub fn diagnostic(&self) -> Diagnostic {
        let Self { branch, path, value, .. } = self;
        Diagnostic {
            gate: "gate1_compile".to_string(),
            code: IR_CONSTANT_IDENTITY.to_string(),
            attribute_path: path.clone(),
            message: format!(
                "branch `{branch}` sets identity or endpoint field `{path}` to the constant {value}; identity and endpoint fields must come from the event"
            ),
            suggestion: Some("Bind the field to a source path, or leave it unset.".to_string()),
        }
    }
}

/// Remove fixed identity values from a freshly synthesized or merged IR, leaving the field unset.
pub fn remove_constant_identities(ir: &mut OcsfParserIr) -> usize {
    let mut removed = 0;
    for branch in &mut ir.router.branches {
        let name = &branch.name;
        branch.bindings.retain_mut(|binding| {
            let mut found = Vec::new();
            let keep = check(&mut binding.transform, &binding.target_path, true, &mut found);
            for (path, value) in &found {
                tracing::warn!(branch = %name, %path, %value, "removed a constant identity value from a synthesized parser");
            }
            removed += found.len();
            keep
        });
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ir(bindings: Value) -> OcsfParserIr {
        serde_json::from_value(json!({
            "parser_name": "t", "source_type": "t", "vendor_name": "v", "product_name": "p", "ocsf_version": "1.10.0",
            "framing": {"format": {"kind": "json"}},
            "router": {"branches": [{
                "name": "b", "match_values": [], "class_uid": 3002, "class_name": "Authentication",
                "category_uid": 3, "category_name": "Identity & Access Management",
                "activity": {"kind": "constant", "activity_id": 1, "activity_name": "Logon"},
                "bindings": bindings
            }]}
        }))
        .expect("test IR")
    }
    fn bind(path: &str, op: Value) -> Value {
        json!([{"target_path": path, "transform": op}])
    }
    fn path(p: &str) -> Value {
        json!({"op": "path", "segments": [p]})
    }

    #[test]
    fn f113_finds_constants_hidden_in_any_transform() {
        let c = |v: &str| json!({"op": "constant", "value": v});
        for (target, op, want) in [
            ("src_endpoint.ip", c("10.0.0.1"), "src_endpoint.ip"),
            ("user.name", json!({"op": "lowercase", "input": c("ADMIN")}), "user.name"),
            ("src_endpoint.ip", json!({"op": "ip_guard", "input": {"op": "to_string", "input": c("10.0.0.1")}}), "src_endpoint.ip"),
            ("user.name", json!({"op": "concat", "parts": [c("ad"), c("min")]}), "user.name"),
            // The optional part can be missing, which leaves only the fixed text.
            ("user.name", json!({"op": "concat", "parts": [c("admin"), path("nope")]}), "user.name"),
            ("user.name", json!({"op": "enum_map", "input": path("x"), "table": {}, "default": "admin"}), "user.name"),
            ("user.name", json!({"op": "enum_map", "input": path("x"), "table": {"a": "admin"}, "default": null}), "user.name"),
            ("device", json!({"op": "object", "fields": {"hostname": c("dc01")}}), "device.hostname"),
            // Text in the separator, alone or cut out again.
            ("src_endpoint.ip", json!({"op": "ip_guard", "input": {"op": "concat", "parts": [c(" "), c(" ")], "separator": "10.0.0.1"}}), "src_endpoint.ip"),
            ("user.name", json!({"op": "split_index", "input": {"op": "concat", "parts": [c("!"), c("!")], "separator": "admin"}, "delim": "!", "index": 1}), "user.name"),
            ("user.name", json!({"op": "concat", "parts": [path("a"), path("b")], "separator": "admin"}), "user.name"),
            // A scheme joins only URLs, and nothing may be cut out of it.
            ("user.name", json!({"op": "split_index", "input": {"op": "concat", "parts": [c("admin://")]}, "delim": ":", "index": 0}), "user.name"),
            ("user.name", json!({"op": "concat", "parts": [c("https://"), path("u")]}), "user.name"),
            ("http_request.url.url_string", json!({"op": "concat", "parts": [c("evil://"), path("h")]}), "http_request.url.url_string"),
            ("http_request.url.url_string", json!({"op": "split_index", "input": {"op": "concat", "parts": [c("https://"), path("h")]}, "delim": ":", "index": 0}), "http_request.url.url_string"),
            ("http_request.url.url_string", json!({"op": "concat", "parts": [c("https://"), c("/")]}), "http_request.url.url_string"),
            // A placeholder is a whole value, not a source of text.
            ("user.name", json!({"op": "regex_extract", "input": c("unknown"), "pattern": "(?P<x>know)", "group": "x"}), "user.name"),
            // Field names and labels of an object, read back as text.
            ("user.name", json!({"op": "split_index", "input": {"op": "to_string", "input": {"op": "object", "fields": {"admin": path("x")}}}, "delim": "\"", "index": 1}), "user.name"),
            ("user.name", json!({"op": "regex_extract", "input": {"op": "to_string", "input": {"op": "hash_entry_array", "input": path("x"), "algo": "sha256"}}, "pattern": "(?P<x>SHA)", "group": "x"}), "user.name"),
            // Whole objects from a lookup table.
            ("user", json!({"op": "enum_map", "input": path("x"), "table": {}, "default": {"name": "admin"}}), "user.name"),
            ("actor", json!({"op": "enum_map", "input": path("x"), "table": {"a": {"user": {"name": "root"}}}, "default": null}), "actor.user.name"),
            ("device", json!({"op": "wrap_array", "input": {"op": "enum_map", "input": path("x"), "table": {}, "default": [{"ip": "10.0.0.1"}]}}), "device.ip"),
            ("actor", json!({"op": "object", "fields": {"user": {"op": "object", "fields": {"name": c("root")}}}}), "actor.user.name"),
        ] {
            let mut ir = ir(bind(target, op.clone()));
            let found = constant_identities(&ir);
            assert_eq!(found.len(), 1, "{target} {op}");
            assert_eq!(found[0].path, want);
            assert_eq!(remove_constant_identities(&mut ir), 1);
            assert!(ir.router.branches[0].bindings.is_empty(), "{target} {op}");
        }
    }

    #[test]
    fn f113_keeps_event_values_placeholders_and_non_identity_constants() {
        for (target, op) in [
            ("user.name", path("user")),
            ("user.name", json!({"op": "constant", "value": "unknown"})),
            ("device.os.name", json!({"op": "constant", "value": "ChromeOS"})),
            ("device.agent_list", json!({"op": "object_array", "fields": {
                "name": {"op": "constant", "value": "endpoint_agent"}, "version": path("v")}})),
            ("user.name", json!({"op": "concat", "parts": [path("domain"), path("user")], "separator": "\\"})),
            ("user.name", json!({"op": "split_index", "input": {"op": "concat", "parts": [path("a"), path("b")], "separator": ":"}, "delim": ":", "index": 0})),
            ("user.type", json!({"op": "enum_map", "input": path("t"), "table": {"a": "Admin"}, "default": "User"})),
            ("user", json!({"op": "enum_map", "input": path("t"), "table": {"a": {"type": "Admin"}}, "default": null})),
            ("severity", json!({"op": "constant", "value": "High"})),
            ("http_request.url.url_string", json!({"op": "concat", "parts": [
                {"op": "constant", "value": "https://"}, path("host"), {"op": "constant", "value": "/"}, path("p")]})),
            ("device", json!({"op": "object", "fields": {"hostname": path("h"), "type_id": {"op": "constant", "value": 0}}})),
        ] {
            let mut ir = ir(bind(target, op.clone()));
            let before = ir.clone();
            assert_eq!(constant_identities(&ir), vec![], "{target} {op}");
            assert_eq!(remove_constant_identities(&mut ir), 0);
            assert_eq!(ir, before);
        }
    }

    /// The offline synthesizer writes no fixed identity value, so the guard changes none of its
    /// output: checked before normalization would remove one.
    #[test]
    fn f113_offline_synthesis_of_real_feeds_passes_the_guard() {
        let feeds: std::collections::BTreeMap<String, Vec<String>> =
            serde_json::from_str(include_str!("../tests/fixtures/real_feeds.json")).unwrap();
        let devices: Vec<String> = (0..20)
            .map(|i| format!(r#"{{"device_id":"d-{i}","device_name":"wks-{i}","serial_number":"SN{i}","os_name":"Windows","os_version":"11.{i}","agent_version":"7.{i}.0","is_managed":true,"last_checkin":"2026-06-01T12:00:{i:02}Z"}}"#))
            .collect();
        let mut agent_list = false;
        for (name, samples) in feeds.into_iter().chain([("mdm_devices".to_string(), devices)]) {
            let profile = crate::profiler::profile_samples(&samples);
            let ir = crate::deterministic_synth::synthesize_ir_deterministic(&profile, Some(&name), None, &[])
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(constant_identities(&ir), vec![], "{name}");
            agent_list |= ir.router.branches.iter().any(|b| b.bindings.iter().any(|x| x.target_path == "device.agent_list"));
        }
        assert!(agent_list, "the feeds must cover the agent list");
    }

    #[test]
    fn f113_removes_only_the_fixed_field_of_an_object() {
        let mut ir = ir(bind("device", json!({"op": "object", "fields": {
            "hostname": {"op": "constant", "value": "dc01"}, "ip": path("ip")}})));
        assert_eq!(remove_constant_identities(&mut ir), 1);
        assert_eq!(ir.router.branches[0].bindings.len(), 1);
        assert_eq!(constant_identities(&ir), vec![]);
    }

    /// Every synthesis path (LLM, offline, sharded, repair, merge) runs this normalization.
    #[test]
    fn f113_synthesis_normalization_removes_constant_identities() {
        let mut ir = ir(bind("user.name", json!({"op": "lowercase", "input": {"op": "constant", "value": "ADMIN"}})));
        crate::ir_normalize::normalize_ir(&mut ir, crate::contract::OcsfContract::global(), Some("t"));
        assert!(ir.router.branches[0].bindings.iter().all(|b| b.target_path != "user.name"));
    }
}

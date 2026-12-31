// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic `OcsfParserIr` → Strict VRL 0.38 Compiler + `parser.yaml` renderer.
//! Owned by Worker 3 (`NAN-6005`).

use crate::contract::{ContractFieldType, ContractPathInfo, OcsfContract};
use crate::ir::{
    ActivityRule, BranchMatch, BranchSpec, DiscriminatorNormalize, FieldBinding, FramingSpec,
    HashAlgo, HostPortPart, OcsfParserIr, StatusRule, TransformOp, URL_ID_SEGMENT_REGEX,
    URL_SCHEME_AUTHORITY_REGEX,
};
use crate::types::{DetectedFormat, EnvelopeKind};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

/// Placeholder string literals synthesized by the VRL compiler (or fallback stubs) solely to
/// satisfy required OCSF object/attribute constraints when a real source value is absent.
/// Gate 4 (`FAB-001`) warns operators when required attributes rely solely on these defaults,
/// and Gate 5 entity coverage MUST NOT credit them unless literally present as a distinct token
/// in the raw input.
pub const COMPILER_PLACEHOLDER_STRINGS: &[&str] = &[
    "unknown",
    "unknown@unknown.invalid",
    "unknown.invalid",
    "n/a",
    "none",
    "0.0.0.0",
];

/// Returns `true` when `s` (trimmed, ASCII case-insensitive) matches a synthesized placeholder
/// literal (`"unknown"`, `"Unknown"`, `"n/a"`, `"none"`, `"0.0.0.0"`, `"unknown@unknown.invalid"`,
/// `"unknown.invalid"`).
pub fn is_compiler_placeholder_str(s: &str) -> bool {
    let t = s.trim();
    COMPILER_PLACEHOLDER_STRINGS
        .iter()
        .any(|p| t.eq_ignore_ascii_case(p))
}

/// Returns `true` when `(class_uid, norm_attr_path)` is a required OCSF attribute path for which
/// this compiler synthesizes a fallback placeholder literal when no source value exists at runtime.
pub fn is_compiler_fallback_required_path(class_uid: u32, norm_attr_path: &str) -> bool {
    match class_uid {
        3002 => matches!(norm_attr_path, "user.name"),
        6002 => matches!(norm_attr_path, "app.name" | "application.name"),
        6003 => matches!(norm_attr_path, "src_endpoint.svc_name" | "api.operation"),
        1001 => matches!(norm_attr_path, "file.name" | "device.hostname"),
        1005 => matches!(norm_attr_path, "device.hostname" | "module.load_type_id"),
        1007 => matches!(
            norm_attr_path,
            "process.name" | "process.uid" | "device.hostname"
        ),
        4009 => matches!(norm_attr_path, "email.from"),
        2002 => matches!(
            norm_attr_path,
            "finding_info.uid" | "vulnerabilities.advisory.uid"
        ),
        5001 => matches!(norm_attr_path, "device.hostname"),
        5003 => matches!(norm_attr_path, "user.name"),
        5021 => matches!(norm_attr_path, "osint.value"),
        5023 => matches!(norm_attr_path, "cloud.provider"),
        _ => false,
    }
}

/// Safely escape any untrusted string as a VRL 0.38 literal (including `{{` template escape).
pub fn vrl_quote_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            '{' if chars.peek() == Some(&'{') => {
                // Escape ONLY the first `{` without consuming the second so ANY run of
                // `{{`, `{{{`, `{{{{` becomes `\{{`, `\{\{{`, `\{\{\{{` — making VRL
                // template interpolation impossible while keeping `{{` -> `\{{`.
                out.push_str("\\{");
            }
            c if (c as u32) < 0x20 || c == '\x7f' => {
                let _ = write!(&mut out, "\\u{{{:04x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Safely format a validated regex pattern into a VRL 0.38 raw regex literal (`r'...'`).
/// Encodes every single quote (`'` or `\'`) as `\x27` so NO `'` byte ever appears inside
/// `r'...'`, preventing `\\'` literal breakout in VRL's `quoted_literal` lexer.
fn vrl_regex_lit(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    out.push_str("r'");
    let mut escaped = false;
    for ch in pattern.chars() {
        if escaped {
            if ch == '\'' {
                // Previous `\` + `'` -> `\x27`
                out.push_str("x27");
            } else {
                out.push(ch);
            }
            escaped = false;
        } else if ch == '\\' {
            out.push('\\');
            escaped = true;
        } else if ch == '\'' {
            out.push_str("\\x27");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Render an arbitrary JSON value as an injection-safe VRL 0.38 literal expression.
fn vrl_json_lit(val: &Value) -> String {
    match val {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => vrl_quote_str(s),
        Value::Array(items) => {
            let elems: Vec<String> = items.iter().map(vrl_json_lit).collect();
            format!("[{}]", elems.join(", "))
        }
        Value::Object(map) => {
            let pairs: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}: {}", vrl_quote_str(k), vrl_json_lit(v)))
                .collect();
            format!("{{ {} }}", pairs.join(", "))
        }
    }
}

/// Format a VRL field-access segment on a known object variable, quoting any non-identifier key.
fn vrl_assign_path(root: &str, seg: &str) -> String {
    let prefix = if root == "." { "" } else { root };
    if !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !seg.as_bytes()[0].is_ascii_digit()
    {
        format!("{prefix}.{seg}")
    } else {
        format!("{prefix}.{}", vrl_quote_str(seg))
    }
}

/// One segment in a VRL `get!(obj, [...])` path (string object key, non-negative array index,
/// or wildcard `*` projecting across all elements of a JSON array of objects).
#[derive(Debug, Clone, PartialEq, Eq)]
enum VrlPathSeg {
    Key(String),
    Index(usize),
    Wildcard,
}

fn parse_small_array_index(seg: &str) -> Option<usize> {
    if seg.is_empty() || seg.len() > 2 || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if seg.len() > 1 && seg.starts_with('0') {
        return None;
    }
    seg.parse::<usize>().ok().filter(|&n| n <= 99)
}

/// Expand dotted and bracketed path syntax (e.g. `["target[0].displayName"]`, `["target", "0", "id"]`,
/// `["msgParts", "*", "sha256"]`, `["msgParts[*].urls[].url"]`) into normalized VRL segments.
fn normalize_vrl_path_segments(segments: &[String]) -> Vec<VrlPathSeg> {
    let mut out = Vec::with_capacity(segments.len() + 2);
    for seg in segments {
        for dot_part in seg.split('.').filter(|s| !s.is_empty()) {
            if dot_part == "*" {
                out.push(VrlPathSeg::Wildcard);
                continue;
            }
            let mut rest = dot_part;
            while let Some(open) = rest.find('[') {
                let head = &rest[..open];
                if !head.is_empty() {
                    if head == "*" {
                        out.push(VrlPathSeg::Wildcard);
                    } else if let Some(idx) = parse_small_array_index(head) {
                        out.push(VrlPathSeg::Index(idx));
                    } else {
                        out.push(VrlPathSeg::Key(head.to_string()));
                    }
                }
                if let Some(close_rel) = rest[open + 1..].find(']') {
                    let inner = &rest[open + 1..open + 1 + close_rel];
                    if inner.is_empty() || inner == "*" {
                        out.push(VrlPathSeg::Wildcard);
                    } else if let Some(idx) = parse_small_array_index(inner) {
                        out.push(VrlPathSeg::Index(idx));
                    } else {
                        out.push(VrlPathSeg::Key(inner.to_string()));
                    }
                    rest = &rest[open + 1 + close_rel + 1..];
                } else {
                    if !rest[open..].is_empty() {
                        out.push(VrlPathSeg::Key(rest[open..].to_string()));
                    }
                    rest = "";
                    break;
                }
            }
            if !rest.is_empty() {
                if rest == "*" {
                    out.push(VrlPathSeg::Wildcard);
                } else if let Some(idx) = parse_small_array_index(rest) {
                    out.push(VrlPathSeg::Index(idx));
                } else {
                    out.push(VrlPathSeg::Key(rest.to_string()));
                }
            }
        }
    }
    out
}

fn vrl_path_seg_array(segments: &[VrlPathSeg]) -> String {
    let formatted: Vec<String> = segments
        .iter()
        .map(|s| match s {
            VrlPathSeg::Key(k) => vrl_quote_str(k),
            VrlPathSeg::Index(i) => i.to_string(),
            VrlPathSeg::Wildcard => "\"*\"".to_string(),
        })
        .collect();
    format!("[{}]", formatted.join(", "))
}

/// Format a VRL path array literal for `get!(obj, ["a", 0, "b"])`.
fn vrl_path_array(segments: &[String]) -> String {
    let quoted: Vec<String> = segments.iter().map(|s| vrl_quote_str(s)).collect();
    format!("[{}]", quoted.join(", "))
}

/// The same lookup as `get!(var, [...])`, written as a direct path: `var."a"[0]."b"`
/// (NAN-6180). VRL copies the whole of `var` to pass it to `get!`, but reads a direct path in
/// place. Both return `null` for a missing segment. Keys are quoted by [`vrl_quote_str`], so no
/// key can end the path. A direct path keeps `var`'s static type, so `var` must hold fields of
/// any type: see the `p` widening in [`generate_vrl`].
fn vrl_direct_path(var: &str, segments: &[VrlPathSeg]) -> String {
    let mut out = String::from(var);
    for segment in segments {
        match segment {
            VrlPathSeg::Key(k) => {
                out.push('.');
                out.push_str(&vrl_quote_str(k));
            }
            VrlPathSeg::Index(i) => {
                let _ = write!(out, "[{i}]");
            }
            VrlPathSeg::Wildcard => out.push_str(".\"*\""),
        }
    }
    out
}

/// [`vrl_direct_path`] for literal keys (flat dotted JSON keys like `"client.ip"` included).
fn vrl_direct_key_path(var: &str, keys: &[String]) -> String {
    let segments: Vec<VrlPathSeg> = keys.iter().cloned().map(VrlPathSeg::Key).collect();
    vrl_direct_path(var, &segments)
}

/// Emit wildcard array projection for paths containing one or two `*` segments
/// (e.g. `msgParts.*.sha256` or `msgParts.*.urls.*.url`), collecting all non-empty
/// non-sentinel values into an array (or `null` when nothing matched).
fn emit_wildcard_path_get(cg: &mut Codegen<'_>, out_var: &str, normalized: &[VrlPathSeg]) {
    let first_star = normalized
        .iter()
        .position(|s| matches!(s, VrlPathSeg::Wildcard))
        .expect("emit_wildcard_path_get called with wildcard");
    let prefix = &normalized[..first_star];
    let after_first = &normalized[first_star + 1..];
    let second_star = after_first
        .iter()
        .position(|s| matches!(s, VrlPathSeg::Wildcard));

    cg.line("_wacc = []");
    if prefix.is_empty() {
        cg.line("_wsrc = p");
    } else {
        cg.line(&format!("_wsrc = {}", vrl_direct_path("p", prefix)));
    }
    cg.line("if is_array(_wsrc) {");
    cg.push_indent();
    cg.line("for_each(array!(_wsrc)) -> |_wi, _we| {");
    cg.push_indent();
    if let Some(s2) = second_star {
        let mid = &after_first[..s2];
        let tail = &after_first[s2 + 1..];
        if mid.is_empty() {
            cg.line("_wsrc2 = _we");
        } else {
            cg.line(&format!("_wsrc2 = {}", vrl_direct_path("_we", mid)));
        }
        cg.line("if is_array(_wsrc2) {");
        cg.push_indent();
        cg.line("for_each(array!(_wsrc2)) -> |_wi2, _we2| {");
        cg.push_indent();
        if tail.is_empty() {
            cg.line("_wval = _we2");
        } else {
            cg.line(&format!("_wval = {}", vrl_direct_path("_we2", tail)));
        }
        cg.line("if _wval != null && _wval != \"\" && _wval != \"-\" { _wacc = push(_wacc, _wval) }");
        cg.pop_indent();
        cg.line("}");
        cg.pop_indent();
        cg.line("}");
    } else {
        if after_first.is_empty() {
            cg.line("_wval = _we");
        } else {
            cg.line(&format!("_wval = {}", vrl_direct_path("_we", after_first)));
        }
        cg.line("if _wval != null && _wval != \"\" && _wval != \"-\" { _wacc = push(_wacc, _wval) }");
    }
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.line(&format!(
        "{out_var} = if length(_wacc) > 0 {{ _wacc }} else {{ null }}"
    ));
}

/// Emit forgiving path lookup on parsed object `p`:
/// 1. If `segments` contains wildcard `*` / `[]` / `[*]`, emits a linear `for_each` projection.
/// 2. Otherwise tries literal `segments` first (preserving flat dotted JSON keys like `"client.ip"`).
/// 3. Falls back to normalized nested keys and integer array indices when literal lookup yields `null`.
fn emit_forgiving_path_get(cg: &mut Codegen<'_>, out_var: &str, segments: &[String]) {
    let normalized = normalize_vrl_path_segments(segments);
    // Inside an atomic per-element object-array `for_each` loop, resolve wildcard paths sharing
    // the active `elem_scope` prefix directly against the current element variable so sibling
    // fields (e.g. `msgParts[*].labeledName`, `labeledMime`, `sizeDecodedBytes`, `sha256`) stay
    // strictly aligned on the same source array element!
    if let Some((prefix, elem_var)) = cg.elem_scope.clone() {
        if normalized.len() > prefix.len() + 1
            && normalized[..prefix.len()] == prefix[..]
            && matches!(normalized[prefix.len()], VrlPathSeg::Wildcard)
        {
            let tail = &normalized[prefix.len() + 1..];
            if !tail.iter().any(|s| matches!(s, VrlPathSeg::Wildcard)) {
                cg.line(&format!("{out_var} = {}", vrl_direct_path(&elem_var, tail)));
                return;
            }
        }
    }
    if normalized.iter().any(|s| matches!(s, VrlPathSeg::Wildcard)) {
        emit_wildcard_path_get(cg, out_var, &normalized);
        return;
    }
    let exact = vrl_direct_key_path("p", segments);
    let nested = vrl_direct_path("p", &normalized);
    cg.line(&format!("{out_var} = {exact}"));
    if nested != exact {
        cg.line(&format!("if {out_var} == null {{ {out_var} = {nested} }}"));
    }
}

/// Emit decimal + `0x`/`0X` hexadecimal string-to-integer coercion into `(_t, _err)`.
fn emit_str_to_int(cg: &mut Codegen<'_>, str_expr: &str) {
    cg.line(&format!("_sw = strip_whitespace({str_expr})"));
    cg.line("_t, _err = to_int(_sw)");
    cg.line("if _err != null && match(_sw, r'^-?\\d+\\.\\d+$') { _tf, _ferr = to_float(_sw); if _ferr == null { _t = to_int(_tf); _err = null } }");
    cg.line("if _err != null && match(_sw, r'^0[xX][0-9a-fA-F]+$') { _t, _err = parse_int(slice!(_sw, 2), base: 16) }");
}

/// Extract bare RFC-5322 email from `"Display Name <user@domain.com>"` (or JSON-stringified array
/// `'["user@domain.com"]'` as emitted by Azure Log Analytics `*_s` columns) into `_em`.
fn emit_email_extract(cg: &mut Codegen<'_>, str_expr: &str) {
    cg.line(&format!("_em = strip_whitespace({str_expr})"));
    cg.line("if starts_with(_em, \"[\") && ends_with(_em, \"]\") { _ej, _eje = parse_json(_em); if _eje == null && is_array(_ej) && length(array!(_ej)) > 0 && is_string(array!(_ej)[0]) { _em = strip_whitespace(string!(array!(_ej)[0])) } else { _es = split(replace(replace(_em, \"[\", \"\"), \"]\", \"\"), \",\"); if length(_es) > 0 { _em = strip_whitespace(string!(_es[0])) } } }");
    cg.line("if contains(_em, \"<\") && contains(_em, \">\") {");
    cg.push_indent();
    cg.line("_em_cap, _em_err = parse_regex(_em, r'<(?P<e>[a-zA-Z0-9!#$%&*+/=?^_`{|}~.-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+)>')");
    cg.line("if _em_err == null { _em_g = get!(_em_cap, [\"e\"]); if is_string(_em_g) { _em = string!(_em_g) } }");
    cg.pop_indent();
    cg.line("}");
    // Exchange writes addresses as `smtp:user@host` (`SMTP:` for the primary one).
    cg.line("if starts_with(_em, \"smtp:\", case_sensitive: false) { _em = slice!(_em, 5) }");
}

/// Hostname guard regex: RFC-safe hostname labels (length `<= 255` checked explicitly in VRL
/// to avoid a 254-state `{0,253}` NFA expansion in debug builds).
const HOSTNAME_REGEX: &str = r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?$";

/// Static VRL type approximation tracked at compile time to guarantee zero `E103`, `E104`, and `E651`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VrlKind {
    Any,
    String,
    OptString,
    Int,
    OptInt,
    Float,
    OptFloat,
    Bool,
    OptBool,
    OptArray,
    OptStringArray,
}

/// Unique KV-array indexing specification hoisted once per program to avoid O(B^2) VRL
/// compile-time closure expansion and O(B * K) per-event scanning.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct KvHoistKey {
    array_path: Vec<String>,
    key_field: String,
    value_field: String,
}

/// Bounded-register VRL 0.38 code emitter.
/// Reusing a tiny fixed set of depth-indexed scratch registers keeps VRL's static type-state
/// environment small (`~15` locals instead of hundreds), ensuring sub-100ms compilation even
/// for large 6+ branch multi-event routers.
struct Codegen<'a> {
    buf: String,
    indent: usize,
    contract: &'a OcsfContract,
    kv_hoists: BTreeMap<KvHoistKey, String>,
    elem_scope: Option<(Vec<VrlPathSeg>, String)>,
    /// Verification only (round 3 #5): tag each output with the branch that produced it.
    branch_markers: bool,
}

/// Output key carrying the branch index in a [`compile_ir_to_vrl_with_branch_markers`] build.
pub const BRANCH_MARKER_KEY: &str = "_forge_branch";

impl<'a> Codegen<'a> {
    fn new(contract: &'a OcsfContract) -> Self {
        Self {
            buf: String::with_capacity(4096),
            indent: 0,
            contract,
            kv_hoists: BTreeMap::new(),
            elem_scope: None,
            branch_markers: false,
        }
    }

    fn line(&mut self, s: &str) {
        for _ in 0..self.indent {
            self.buf.push_str("    ");
        }
        self.buf.push_str(s);
        self.buf.push('\n');
    }

    fn push_indent(&mut self) {
        self.indent += 1;
    }

    fn pop_indent(&mut self) {
        self.indent = self.indent.saturating_sub(1);
    }

    /// Emit compact, E103-free & E651-free conversion of `(src_var, kind)` into `_s` (`Bytes`).
    fn emit_to_string(&mut self, src_var: &str, kind: VrlKind) -> String {
        match kind {
            VrlKind::String => src_var.to_string(),
            VrlKind::Int
            | VrlKind::Float
            | VrlKind::Bool
            | VrlKind::OptString
            | VrlKind::OptInt
            | VrlKind::OptFloat
            | VrlKind::OptBool => {
                self.line(&format!("_s = to_string({src_var})"));
                "_s".to_string()
            }
            VrlKind::OptArray | VrlKind::OptStringArray => {
                self.line("_s = \"\"");
                "_s".to_string()
            }
            VrlKind::Any => {
                self.line(&format!(
                    "_s_in = if is_array({src_var}) && length(array!({src_var})) > 0 {{ array!({src_var})[0] }} else {{ {src_var} }}"
                ));
                self.line("_s, _err = to_string(_s_in)");
                self.line("if _err != null { _s = \"\" }");
                "_s".to_string()
            }
        }
    }

    /// Compile a [`TransformOp`] tree into VRL statements storing result in `_v{depth}`.
    fn emit_transform(&mut self, op: &TransformOp, depth: usize) -> (String, VrlKind) {
        self.emit_transform_with_target(op, depth, None)
    }

    /// Compile a [`TransformOp`] tree with optional `(class_uid, target_path)` context so
    /// [`TransformOp::ObjectArray`] can apply contract-driven type coercion to its inner fields.
    fn emit_transform_with_target(
        &mut self,
        op: &TransformOp,
        depth: usize,
        target_ctx: Option<(u32, &str)>,
    ) -> (String, VrlKind) {
        let out = format!("_v{depth}");
        match op {
            TransformOp::Path { segments } => {
                emit_forgiving_path_get(self, &out, segments);
                (out, VrlKind::Any)
            }
            TransformOp::Coalesce { paths } => {
                self.line(&format!("{out} = null"));
                for segs in paths {
                    emit_forgiving_path_get(self, "_t", segs);
                    self.line(&format!(
                        "if {out} == null && _t != null && _t != \"\" && _t != \"-\" {{ {out} = _t }}"
                    ));
                }
                (out, VrlKind::Any)
            }
            TransformOp::Constant { value } => {
                self.line(&format!("{out} = {}", vrl_json_lit(value)));
                let kind = match value {
                    Value::String(_) => VrlKind::String,
                    Value::Bool(_) => VrlKind::Bool,
                    Value::Number(n) if n.is_i64() || n.is_u64() => VrlKind::Int,
                    Value::Number(_) => VrlKind::Float,
                    Value::Array(items)
                        if !items.is_empty()
                            && items.iter().all(|v| {
                                v.as_str().is_some_and(|s| !s.is_empty() && s != "-")
                            }) =>
                    {
                        VrlKind::OptStringArray
                    }
                    Value::Array(_) => VrlKind::OptArray,
                    _ => VrlKind::Any,
                };
                (out, kind)
            }
            TransformOp::Lowercase { input } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                self.line(&format!(
                    "{out} = if {s} != \"\" {{ downcase({s}) }} else {{ null }}"
                ));
                (out, VrlKind::OptString)
            }
            TransformOp::Uppercase { input } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                self.line(&format!(
                    "{out} = if {s} != \"\" {{ upcase({s}) }} else {{ null }}"
                ));
                (out, VrlKind::OptString)
            }
            TransformOp::ToInt { input } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                match ink {
                    VrlKind::Int => {
                        self.line(&format!("{out} = {inv}"));
                        (out, VrlKind::Int)
                    }
                    VrlKind::OptInt => {
                        self.line(&format!("{out} = {inv}"));
                        (out, VrlKind::OptInt)
                    }
                    VrlKind::Float => {
                        self.line(&format!("{out} = to_int({inv})"));
                        (out, VrlKind::Int)
                    }
                    VrlKind::OptFloat => {
                        self.line(&format!(
                            "{out} = if is_float({inv}) {{ to_int(float!({inv})) }} else {{ null }}"
                        ));
                        (out, VrlKind::OptInt)
                    }
                    VrlKind::String => {
                        self.line(&format!("{out} = null"));
                        emit_str_to_int(self, &inv);
                        self.line(&format!("if _err == null {{ {out} = _t }}"));
                        (out, VrlKind::OptInt)
                    }
                    VrlKind::OptString => {
                        self.line(&format!("{out} = null"));
                        self.line(&format!("if is_string({inv}) {{"));
                        self.push_indent();
                        emit_str_to_int(self, &format!("string!({inv})"));
                        self.line(&format!("if _err == null {{ {out} = _t }}"));
                        self.pop_indent();
                        self.line("}");
                        (out, VrlKind::OptInt)
                    }
                    VrlKind::Bool
                    | VrlKind::OptBool
                    | VrlKind::OptArray
                    | VrlKind::OptStringArray => {
                        self.line(&format!("{out} = null"));
                        (out, VrlKind::OptInt)
                    }
                    VrlKind::Any => {
                        self.line(&format!(
                            "_ai = if is_array({inv}) {{ get!(array!({inv}), [0]) }} else {{ {inv} }}"
                        ));
                        self.line(&format!("{out} = null"));
                        self.line(&format!(
                            "if is_integer(_ai) || is_float(_ai) {{ {out} = to_int(_ai) ?? null }} else if is_string(_ai) {{"
                        ));
                        self.push_indent();
                        emit_str_to_int(self, "string!(_ai)");
                        self.line(&format!("if _err == null {{ {out} = _t }}"));
                        self.pop_indent();
                        self.line("}");
                        (out, VrlKind::OptInt)
                    }
                }
            }
            TransformOp::ToFloat { input } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                match ink {
                    VrlKind::Float => {
                        self.line(&format!("{out} = {inv}"));
                        (out, VrlKind::Float)
                    }
                    VrlKind::OptFloat => {
                        self.line(&format!("{out} = {inv}"));
                        (out, VrlKind::OptFloat)
                    }
                    VrlKind::Int => {
                        self.line(&format!("{out} = to_float({inv})"));
                        (out, VrlKind::Float)
                    }
                    VrlKind::OptInt => {
                        self.line(&format!(
                            "{out} = if is_integer({inv}) {{ to_float(int!({inv})) }} else {{ null }}"
                        ));
                        (out, VrlKind::OptFloat)
                    }
                    VrlKind::String => {
                        self.line(&format!("{out} = null"));
                        self.line(&format!("_t, _err = to_float(strip_whitespace({inv}))"));
                        self.line(&format!("if _err == null {{ {out} = _t }}"));
                        (out, VrlKind::OptFloat)
                    }
                    VrlKind::OptString => {
                        self.line(&format!("{out} = null"));
                        self.line(&format!("if is_string({inv}) {{"));
                        self.push_indent();
                        self.line(&format!(
                            "_t, _err = to_float(strip_whitespace(string!({inv})))"
                        ));
                        self.line(&format!("if _err == null {{ {out} = _t }}"));
                        self.pop_indent();
                        self.line("}");
                        (out, VrlKind::OptFloat)
                    }
                    VrlKind::Bool
                    | VrlKind::OptBool
                    | VrlKind::OptArray
                    | VrlKind::OptStringArray => {
                        self.line(&format!("{out} = null"));
                        (out, VrlKind::OptFloat)
                    }
                    VrlKind::Any => {
                        self.line(&format!("{out} = null"));
                        self.line(&format!("if is_float({inv}) {{"));
                        self.push_indent();
                        self.line(&format!("{out} = float!({inv})"));
                        self.pop_indent();
                        self.line(&format!("}} else if is_integer({inv}) {{"));
                        self.push_indent();
                        self.line(&format!("{out} = to_float(int!({inv}))"));
                        self.pop_indent();
                        self.line(&format!("}} else if is_string({inv}) {{"));
                        self.push_indent();
                        self.line(&format!(
                            "_t, _err = to_float(strip_whitespace(string!({inv})))"
                        ));
                        self.line(&format!("if _err == null {{ {out} = _t }}"));
                        self.pop_indent();
                        self.line("}");
                        (out, VrlKind::OptFloat)
                    }
                }
            }
            TransformOp::ToBool { input } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                match ink {
                    VrlKind::Bool => {
                        self.line(&format!("{out} = {inv}"));
                        (out, VrlKind::Bool)
                    }
                    VrlKind::OptBool => {
                        self.line(&format!("{out} = {inv}"));
                        (out, VrlKind::OptBool)
                    }
                    VrlKind::Int => {
                        self.line(&format!("{out} = ({inv} != 0)"));
                        (out, VrlKind::Bool)
                    }
                    VrlKind::OptInt => {
                        self.line(&format!(
                            "{out} = if is_integer({inv}) {{ int!({inv}) != 0 }} else {{ null }}"
                        ));
                        (out, VrlKind::OptBool)
                    }
                    VrlKind::String => {
                        self.line(&format!("{out} = null"));
                        self.line(&format!(
                            "_t, _err = to_bool(downcase(strip_whitespace({inv})))"
                        ));
                        self.line(&format!("if _err == null {{ {out} = _t }}"));
                        (out, VrlKind::OptBool)
                    }
                    VrlKind::OptString => {
                        self.line(&format!("{out} = null"));
                        self.line(&format!("if is_string({inv}) {{"));
                        self.push_indent();
                        self.line(&format!(
                            "_t, _err = to_bool(downcase(strip_whitespace(string!({inv}))))"
                        ));
                        self.line(&format!("if _err == null {{ {out} = _t }}"));
                        self.pop_indent();
                        self.line("}");
                        (out, VrlKind::OptBool)
                    }
                    VrlKind::Float
                    | VrlKind::OptFloat
                    | VrlKind::OptArray
                    | VrlKind::OptStringArray => {
                        self.line(&format!("{out} = null"));
                        (out, VrlKind::OptBool)
                    }
                    VrlKind::Any => {
                        self.line(&format!("{out} = null"));
                        self.line(&format!("if is_boolean({inv}) {{"));
                        self.push_indent();
                        self.line(&format!("{out} = bool!({inv})"));
                        self.pop_indent();
                        self.line(&format!("}} else if is_string({inv}) {{"));
                        self.push_indent();
                        self.line(&format!(
                            "_t, _err = to_bool(downcase(strip_whitespace(string!({inv}))))"
                        ));
                        self.line(&format!("if _err == null {{ {out} = _t }}"));
                        self.pop_indent();
                        self.line(&format!("}} else if is_integer({inv}) {{"));
                        self.push_indent();
                        self.line(&format!("{out} = (int!({inv}) != 0)"));
                        self.pop_indent();
                        self.line("}");
                        (out, VrlKind::OptBool)
                    }
                }
            }
            TransformOp::SplitHostPort { input, part } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                self.line(&format!("{out} = null"));
                self.line(&format!(
                    "_m, _err = parse_regex(strip_whitespace({s}), r'^(?:\\[(?P<v6>[^\\]]+)\\]|(?P<v4>[^:]+)):(?P<port>\\d+)(?::[A-Za-z0-9_./-]+)?$')"
                ));
                let res_kind = match part {
                    HostPortPart::Host => {
                        self.line("_t = if _err == null { get!(_m, [\"v6\"]) } else { null }");
                        self.line(&format!(
                            "if is_string(_t) && string!(_t) != \"\" {{ {out} = string!(_t) }}"
                        ));
                        self.line(&format!(
                            "_t = if _err == null && {out} == null {{ get!(_m, [\"v4\"]) }} else {{ null }}"
                        ));
                        self.line(&format!(
                            "if is_string(_t) && string!(_t) != \"\" {{ {out} = string!(_t) }}"
                        ));
                        self.line(&format!(
                            "if {out} == null {{ _sh = strip_whitespace({s}); if is_ipv4(_sh) || is_ipv6(_sh) {{ {out} = _sh }} }}"
                        ));
                        VrlKind::OptString
                    }
                    HostPortPart::Port => {
                        self.line("_t = if _err == null { get!(_m, [\"port\"]) } else { null }");
                        self.line("_k = if is_string(_t) { string!(_t) } else { \"\" }");
                        self.line("_t, _err = to_int(_k)");
                        self.line(&format!(
                            "if _err == null && _t >= 0 && _t <= 65535 {{ {out} = _t }}"
                        ));
                        VrlKind::OptInt
                    }
                };
                (out, res_kind)
            }
            TransformOp::SplitIndex {
                input,
                delim,
                index,
            } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                self.line(&format!("{out} = null"));
                self.line(&format!("_m = split({s}, {})", vrl_quote_str(delim)));
                if *index >= 0 {
                    let idx = *index as usize;
                    self.line(&format!(
                        "if {s} != \"\" && {idx} < length(_m) {{ {out} = _m[{idx}] }}"
                    ));
                } else {
                    let abs_idx = index.unsigned_abs() as usize;
                    self.line(&format!("_t, _err = slice(_m, {index})"));
                    self.line(&format!(
                        "if {s} != \"\" && length(_m) >= {abs_idx} && _err == null && length(_t) > 0 {{ {out} = _t[0] }}"
                    ));
                }
                (out, VrlKind::OptString)
            }
            TransformOp::Basename { input } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                self.line(&format!("{out} = null"));
                self.line(&format!(
                    "if {s} != \"\" {{ _t, _err = basename(replace({s}, \"\\\\\", \"/\")); if _err == null && is_string(_t) && string!(_t) != \"\" {{ {out} = string!(_t) }} }}"
                ));
                (out, VrlKind::OptString)
            }
            TransformOp::RegexExtract {
                input,
                pattern,
                group,
            } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                let fixed_owned = crate::ir::auto_fix_regex_extract_pattern(pattern, group);
                let eff_pattern = fixed_owned.as_deref().unwrap_or(pattern.as_str());
                self.line(&format!(
                    "_m, _err = parse_regex({s}, {})",
                    vrl_regex_lit(eff_pattern)
                ));
                self.line(&format!(
                    "_t = if _err == null {{ get!(_m, [{}]) }} else {{ null }}",
                    vrl_quote_str(group)
                ));
                self.line(&format!(
                    "{out} = if is_string(_t) && string!(_t) != \"\" {{ string!(_t) }} else {{ null }}"
                ));
                (out, VrlKind::OptString)
            }
            TransformOp::ParseTimestamp { input, format_hint } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                self.emit_parse_timestamp_from_input(&out, &inv, ink, format_hint);
                (out, VrlKind::OptInt)
            }
            TransformOp::KvHashExtract { input, algo } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                let (kv_pat, expected_len) = match algo {
                    HashAlgo::Md5 => (r"(?i)(?:^|[,;\s])MD5=(?P<h>[0-9a-f]+)(?:$|[,;\s])", 32usize),
                    HashAlgo::Sha1 => (r"(?i)(?:^|[,;\s])SHA-?1=(?P<h>[0-9a-f]+)(?:$|[,;\s])", 40usize),
                    HashAlgo::Sha256 => (r"(?i)(?:^|[,;\s])SHA-?256=(?P<h>[0-9a-f]+)(?:$|[,;\s])", 64usize),
                    HashAlgo::Sha512 => (r"(?i)(?:^|[,;\s])SHA-?512=(?P<h>[0-9a-f]+)(?:$|[,;\s])", 128usize),
                };
                self.line(&format!("_k = strip_whitespace({s})"));
                self.line(&format!(
                    "_m, _err = parse_regex(_k, {})",
                    vrl_regex_lit(kv_pat)
                ));
                self.line("_t = if _err == null { get!(_m, [\"h\"]) } else { null }");
                self.line(&format!(
                    "if !is_string(_t) && length(_k) == {expected_len} && match(_k, r'^(?i)[0-9a-f]+$') {{ _t = _k }}"
                ));
                self.line(&format!(
                    "{out} = if is_string(_t) && length(string!(_t)) == {expected_len} {{ downcase(string!(_t)) }} else {{ null }}"
                ));
                (out, VrlKind::OptString)
            }
            TransformOp::EnumMap {
                input,
                table,
                default,
            } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                self.line(&format!("_k = downcase(strip_whitespace({s}))"));
                let all_int = default.is_i64() && table.values().all(|v| v.is_i64());
                let all_str = default.is_string() && table.values().all(|v| v.is_string());
                if table.is_empty() {
                    self.line(&format!("{out} = {}", vrl_json_lit(default)));
                } else {
                    let pairs: Vec<String> = table
                        .iter()
                        .map(|(k, v)| {
                            format!(
                                "{}: {}",
                                vrl_quote_str(&k.to_ascii_lowercase()),
                                vrl_json_lit(v)
                            )
                        })
                        .collect();
                    self.line(&format!("_em = {{ {} }}", pairs.join(", ")));
                    self.line("_ev = if _k != \"\" { get!(_em, [_k]) } else { null }");
                    if all_int {
                        self.line(&format!(
                            "{out} = if is_integer(_ev) {{ int!(_ev) }} else {{ {} }}",
                            vrl_json_lit(default)
                        ));
                    } else if all_str {
                        self.line(&format!(
                            "{out} = if is_string(_ev) {{ string!(_ev) }} else {{ {} }}",
                            vrl_json_lit(default)
                        ));
                    } else {
                        self.line(&format!(
                            "{out} = if _ev != null {{ _ev }} else {{ {} }}",
                            vrl_json_lit(default)
                        ));
                    }
                }
                let kind = if all_int {
                    VrlKind::Int
                } else if all_str {
                    VrlKind::String
                } else {
                    VrlKind::Any
                };
                (out, kind)
            }
            TransformOp::IpGuard { input } => {
                // When guarding a multi-path `Coalesce`, evaluate each candidate path through the
                // IP guard in order so a non-IP value on one path (e.g. hostname or freeform label)
                // falls through to subsequent valid IP paths instead of turning the field null
                // (`NAN-6226`).
                if let TransformOp::Coalesce { paths } = input.as_ref() {
                    if paths.len() >= 2 {
                        self.line(&format!("{out} = null"));
                        for segs in paths {
                            self.line(&format!("if {out} == null {{"));
                            self.push_indent();
                            emit_forgiving_path_get(self, "_t", segs);
                            let s = self.emit_to_string("_t", VrlKind::Any);
                            self.line(&format!("_k = strip_whitespace({s})"));
                            self.line("if _k != \"\" && !is_ipv4(_k) && !is_ipv6(_k) {");
                            self.push_indent();
                            self.line("_k = replace(_k, r'[,;]+$', \"\")");
                            self.line("if starts_with(_k, \"<\") && ends_with(_k, \">\") && length(_k) >= 3 { _k = slice!(_k, 1, -1) }");
                            self.line("if starts_with(_k, \"[\") && ends_with(_k, \"]\") && length(_k) >= 3 { _k = slice!(_k, 1, -1) }");
                            self.line("if !is_ipv4(_k) && !is_ipv6(_k) {");
                            self.push_indent();
                            self.line("_ipm, _iperr = parse_regex(_k, r'^(?:\\[(?P<v6>[^\\]]+)\\]|(?P<v4>\\d{1,3}(?:\\.\\d{1,3}){3})):\\d{1,5}$')");
                            self.line("if _iperr == null {");
                            self.push_indent();
                            self.line("_iv = get!(_ipm, [\"v6\"])");
                            self.line("if !is_string(_iv) || string!(_iv) == \"\" { _iv = get!(_ipm, [\"v4\"]) }");
                            self.line("if is_string(_iv) && string!(_iv) != \"\" { _k = string!(_iv) }");
                            self.pop_indent();
                            self.line("}");
                            self.pop_indent();
                            self.line("}");
                            self.pop_indent();
                            self.line("}");
                            self.line(&format!(
                                "if _k != \"\" && (is_ipv4(_k) || is_ipv6(_k)) {{ {out} = downcase(_k) }}"
                            ));
                            self.pop_indent();
                            self.line("}");
                        }
                        return (out, VrlKind::OptString);
                    }
                }
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                self.line(&format!("_k = strip_whitespace({s})"));
                self.line("if _k != \"\" && !is_ipv4(_k) && !is_ipv6(_k) {");
                self.push_indent();
                self.line("_k = replace(_k, r'[,;]+$', \"\")");
                self.line("if starts_with(_k, \"<\") && ends_with(_k, \">\") && length(_k) >= 3 { _k = slice!(_k, 1, -1) }");
                self.line("if starts_with(_k, \"[\") && ends_with(_k, \"]\") && length(_k) >= 3 { _k = slice!(_k, 1, -1) }");
                self.line("if !is_ipv4(_k) && !is_ipv6(_k) {");
                self.push_indent();
                self.line("_ipm, _iperr = parse_regex(_k, r'^(?:\\[(?P<v6>[^\\]]+)\\]|(?P<v4>\\d{1,3}(?:\\.\\d{1,3}){3})):\\d{1,5}$')");
                self.line("if _iperr == null {");
                self.push_indent();
                self.line("_iv = get!(_ipm, [\"v6\"])");
                self.line("if !is_string(_iv) || string!(_iv) == \"\" { _iv = get!(_ipm, [\"v4\"]) }");
                self.line("if is_string(_iv) && string!(_iv) != \"\" { _k = string!(_iv) }");
                self.pop_indent();
                self.line("}");
                self.pop_indent();
                self.line("}");
                self.pop_indent();
                self.line("}");
                self.line(&format!(
                    "{out} = if _k != \"\" && (is_ipv4(_k) || is_ipv6(_k)) {{ downcase(_k) }} else {{ null }}"
                ));
                (out, VrlKind::OptString)
            }
            TransformOp::HostnameGuard { input } => {
                // When guarding a multi-path `Coalesce`, evaluate each candidate path through the
                // hostname guard in order so an IP or invalid hostname on one path falls through
                // to subsequent valid hostname paths instead of dropping `src_endpoint.hostname`
                // to `null` (`NAN-6226`).
                if let TransformOp::Coalesce { paths } = input.as_ref() {
                    if paths.len() >= 2 {
                        self.line(&format!("{out} = null"));
                        for segs in paths {
                            self.line(&format!("if {out} == null {{"));
                            self.push_indent();
                            emit_forgiving_path_get(self, "_t", segs);
                            let s = self.emit_to_string("_t", VrlKind::Any);
                            self.line(&format!("_k = strip_whitespace({s})"));
                            self.line(&format!(
                                "if _k != \"\" && _k != \"-\" && !is_ipv4(_k) && !is_ipv6(_k) && !match(_k, {}) {{",
                                vrl_regex_lit(HOSTNAME_REGEX)
                            ));
                            self.push_indent();
                            self.line("_k = replace(_k, r'[,;]+$', \"\")");
                            self.line("if starts_with(_k, \"<\") && ends_with(_k, \">\") && length(_k) >= 3 { _k = slice!(_k, 1, -1) }");
                            self.line("_hm, _herr = parse_regex(_k, r'^(?P<h>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?):\\d{1,5}$')");
                            self.line("if _herr == null { _hv = get!(_hm, [\"h\"]); if is_string(_hv) && string!(_hv) != \"\" { _k = string!(_hv) } }");
                            self.pop_indent();
                            self.line("}");
                            self.line(&format!(
                                "if _k != \"\" && _k != \"-\" && length(_k) <= 255 && !is_ipv4(_k) && !is_ipv6(_k) && match(_k, {}) {{ {out} = _k }}",
                                vrl_regex_lit(HOSTNAME_REGEX)
                            ));
                            self.pop_indent();
                            self.line("}");
                        }
                        return (out, VrlKind::OptString);
                    }
                }
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                self.line(&format!("_k = strip_whitespace({s})"));
                self.line(&format!(
                    "if _k != \"\" && _k != \"-\" && !is_ipv4(_k) && !is_ipv6(_k) && !match(_k, {}) {{",
                    vrl_regex_lit(HOSTNAME_REGEX)
                ));
                self.push_indent();
                self.line("_k = replace(_k, r'[,;]+$', \"\")");
                self.line("if starts_with(_k, \"<\") && ends_with(_k, \">\") && length(_k) >= 3 { _k = slice!(_k, 1, -1) }");
                self.line("_hm, _herr = parse_regex(_k, r'^(?P<h>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?):\\d{1,5}$')");
                self.line("if _herr == null { _hv = get!(_hm, [\"h\"]); if is_string(_hv) && string!(_hv) != \"\" { _k = string!(_hv) } }");
                self.pop_indent();
                self.line("}");
                self.line(&format!(
                    "{out} = if _k != \"\" && _k != \"-\" && length(_k) <= 255 && !is_ipv4(_k) && !is_ipv6(_k) && match(_k, {}) {{ _k }} else {{ null }}",
                    vrl_regex_lit(HOSTNAME_REGEX)
                ));
                (out, VrlKind::OptString)
            }
            TransformOp::HashEntryArray { input, algo } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let (algo_id, algo_name) = algo.ocsf_algorithm();
                let algo_q = vrl_quote_str(algo_name);
                if ink == VrlKind::Any {
                    self.line(&format!("{out} = null"));
                    self.line(&format!("if is_array({inv}) {{"));
                    self.push_indent();
                    self.line("_h_arr = []");
                    self.line(&format!("for_each(array!({inv})) -> |_hi, _hv| {{"));
                    self.push_indent();
                    self.line("_hs, _herr = to_string(_hv)");
                    self.line("if _herr == null {");
                    self.push_indent();
                    self.line("_hk = replace(replace(strip_whitespace(_hs), r'^[\\x27\"]+|[\\x27\"]+$', \"\"), r'(?i)^(?:MD5|SHA-?1|SHA-?256|SHA-?512)[#:=\\s]+', \"\")");
                    self.line(&format!(
                        "if _hk != \"\" && _hk != \"-\" {{ _h_arr = push(_h_arr, {{ \"algorithm_id\": {algo_id}, \"algorithm\": {algo_q}, \"value\": downcase(_hk) }}) }}"
                    ));
                    self.pop_indent();
                    self.line("}");
                    self.pop_indent();
                    self.line("}");
                    self.line(&format!("if length(_h_arr) > 0 {{ {out} = _h_arr }}"));
                    self.pop_indent();
                    self.line("} else {");
                    self.push_indent();
                    self.line(&format!("_s, _err = to_string({inv})"));
                    self.line("if _err != null { _s = \"\" }");
                    self.line("_k = replace(replace(strip_whitespace(_s), r'^[\\x27\"]+|[\\x27\"]+$', \"\"), r'(?i)^(?:MD5|SHA-?1|SHA-?256|SHA-?512)[#:=\\s]+', \"\")");
                    self.line(&format!(
                        "if _k != \"\" && _k != \"-\" {{ {out} = [{{ \"algorithm_id\": {algo_id}, \"algorithm\": {algo_q}, \"value\": downcase(_k) }}] }}"
                    ));
                    self.pop_indent();
                    self.line("}");
                } else {
                    let s = self.emit_to_string(&inv, ink);
                    self.line(&format!("_k = replace(replace(strip_whitespace({s}), r'^[\\x27\"]+|[\\x27\"]+$', \"\"), r'(?i)^(?:MD5|SHA-?1|SHA-?256|SHA-?512)[#:=\\s]+', \"\")"));
                    self.line(&format!("{out} = null"));
                    self.line(&format!(
                        "if _k != \"\" && _k != \"-\" {{ {out} = [{{ \"algorithm_id\": {algo_id}, \"algorithm\": {algo_q}, \"value\": downcase(_k) }}] }}"
                    ));
                }
                (out, VrlKind::OptArray)
            }
            TransformOp::Concat { parts, separator } => {
                let acc = format!("_a{depth}");
                let q_sep = vrl_quote_str(separator);
                self.line(&format!("{acc} = \"\""));
                for part in parts {
                    let (pv, pk) = self.emit_transform(part, depth + 1);
                    let ps = self.emit_to_string(&pv, pk);
                    if matches!(part, TransformOp::Constant { .. }) {
                        self.line(&format!(
                            "if {ps} != \"\" {{ {acc} = if {acc} == \"\" {{ {ps} }} else {{ {acc} + {q_sep} + {ps} }} }}"
                        ));
                    } else {
                        self.line(&format!(
                            "if {ps} != \"\" && {ps} != \"-\" {{ {acc} = if {acc} == \"\" {{ {ps} }} else {{ {acc} + {q_sep} + {ps} }} }}"
                        ));
                    }
                }
                self.line(&format!(
                    "{out} = if {acc} != \"\" {{ {acc} }} else {{ null }}"
                ));
                (out, VrlKind::OptString)
            }
            TransformOp::ToString { input } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                let s = self.emit_to_string(&inv, ink);
                self.line(&format!(
                    "{out} = if {s} != \"\" && {s} != \"-\" {{ {s} }} else {{ null }}"
                ));
                (out, VrlKind::OptString)
            }
            TransformOp::WrapArray { input } => {
                let (inv, ink) = self.emit_transform(input, depth + 1);
                match ink {
                    VrlKind::OptStringArray => {
                        self.line(&format!("{out} = {inv}"));
                        return (out, VrlKind::OptStringArray);
                    }
                    VrlKind::OptArray => {
                        self.line(&format!("{out} = {inv}"));
                    }
                    VrlKind::Int | VrlKind::Float | VrlKind::Bool => {
                        self.line(&format!("{out} = [{inv}]"));
                    }
                    VrlKind::String => {
                        self.line(&format!(
                            "{out} = if {inv} != \"\" && {inv} != \"-\" {{ [{inv}] }} else {{ null }}"
                        ));
                        return (out, VrlKind::OptStringArray);
                    }
                    VrlKind::OptString => {
                        self.line(&format!(
                            "{out} = if {inv} != null && {inv} != \"\" && {inv} != \"-\" {{ [{inv}] }} else {{ null }}"
                        ));
                        return (out, VrlKind::OptStringArray);
                    }
                    VrlKind::OptInt | VrlKind::OptFloat | VrlKind::OptBool => {
                        self.line(&format!(
                            "{out} = if {inv} != null {{ [{inv}] }} else {{ null }}"
                        ));
                    }
                    VrlKind::Any => {
                        self.line(&format!("{out} = null"));
                        self.line(&format!("if is_array({inv}) {{"));
                        self.push_indent();
                        self.line(&format!("_t = array!({inv})"));
                        self.line(&format!("if length(_t) > 0 {{ {out} = _t }}"));
                        self.pop_indent();
                        self.line(&format!(
                            "}} else if {inv} != null && {inv} != \"\" && {inv} != \"-\" && {inv} != {{}} {{"
                        ));
                        self.push_indent();
                        self.line(&format!("{out} = [{inv}]"));
                        self.pop_indent();
                        self.line("}");
                    }
                }
                (out, VrlKind::OptArray)
            }
            TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
                let default_wrap = matches!(op, TransformOp::ObjectArray { .. });
                let wrap_in_array = target_ctx
                    .and_then(|(cuid, parent_path)| {
                        self.contract.resolve_path_info(cuid, parent_path)
                    })
                    .map(|info| info.is_array)
                    .unwrap_or(default_wrap);

                let oa = format!("_oa{depth}");
                let oa_dyn = format!("_oa_dyn{depth}");
                let is_envelope = target_ctx.is_some_and(|(_, parent_path)| {
                    parent_path == "metadata" || parent_path == "unmapped"
                });
                let has_dynamic = fields.values().any(transform_is_dynamic);
                let has_constant = fields.values().any(|sub| !transform_is_dynamic(sub));
                let track_dyn = !is_envelope && has_dynamic && has_constant;

                self.line(&format!("{oa} = {{}}"));
                if track_dyn {
                    self.line(&format!("{oa_dyn} = false"));
                }
                let mut used_nested_set = false;
                for (k, sub_op) in fields {
                    let is_const = !transform_is_dynamic(sub_op);
                    let sub_path = target_ctx.map(|(_, parent)| format!("{parent}.{k}"));
                    let sub_ctx = match (target_ctx, sub_path.as_deref()) {
                        (Some((cuid, _)), Some(sp)) => Some((cuid, sp)),
                        _ => None,
                    };
                    let (fv, fk) = self.emit_transform_with_target(sub_op, depth + 1, sub_ctx);
                    let class_uid = target_ctx.map(|(c, _)| c).unwrap_or(0);
                    let full_path = sub_path.as_deref().unwrap_or(k.as_str());
                    if k.contains('.') {
                        used_nested_set = true;
                        let segs: Vec<String> = k.split('.').map(str::to_string).collect();
                        let path_arr = vrl_path_array(&segs);
                        self.line("_oav = {}");
                        emit_conditional_leaf_assign(
                            self,
                            "_oav.v",
                            &fv,
                            fk,
                            class_uid,
                            full_path,
                            true,
                        );
                        self.line("if exists(_oav.v) {");
                        self.push_indent();
                        self.line(&format!("{oa} = set!({oa}, {path_arr}, _oav.v)"));
                        if track_dyn && !is_const {
                            self.line(&format!("{oa_dyn} = true"));
                        }
                        self.pop_indent();
                        self.line("}");
                    } else {
                        let lhs = vrl_assign_path(&oa, k);
                        emit_conditional_leaf_assign(
                            self,
                            &lhs,
                            &fv,
                            fk,
                            class_uid,
                            full_path,
                            true,
                        );
                        if track_dyn && !is_const {
                            self.line(&format!("if exists({lhs}) {{ {oa_dyn} = true }}"));
                        }
                    }
                }
                if track_dyn {
                    self.line(&format!("if !{oa_dyn} {{ {oa} = {{}} }}"));
                }

                // Run the exact same schema-driven OCSF object guard used by TargetNode::Object:
                // deepest nested dotted sub-objects first (for direct un-normalized IR callers),
                // then the outer object itself.
                if used_nested_set {
                    if let Some((cuid, parent_path)) = target_ctx {
                        let mut prefixes: BTreeSet<String> = BTreeSet::new();
                        for k in fields.keys() {
                            let parts: Vec<&str> = k.split('.').collect();
                            for len in 1..parts.len() {
                                prefixes.insert(parts[..len].join("."));
                            }
                        }
                        let mut sorted_prefixes: Vec<String> = prefixes.into_iter().collect();
                        sorted_prefixes.sort_by(|a, b| {
                            b.matches('.')
                                .count()
                                .cmp(&a.matches('.').count())
                                .then_with(|| a.cmp(b))
                        });
                        for sub_prefix in sorted_prefixes {
                            let segs: Vec<String> =
                                sub_prefix.split('.').map(str::to_string).collect();
                            let sub_arr = vrl_path_array(&segs);
                            let full_sub = format!("{parent_path}.{sub_prefix}");
                            self.line(&format!("_sub_raw = get!({oa}, {sub_arr})"));
                            self.line("if is_object(_sub_raw) {");
                            self.push_indent();
                            self.line("_sub_obj = object!(_sub_raw)");
                            emit_contract_object_guard(self, cuid, &full_sub, "_sub_obj");
                            self.line(&format!(
                                "if _sub_obj == {{}} {{ {oa} = remove!({oa}, {sub_arr}, compact: true) }} else {{ {oa} = set!({oa}, {sub_arr}, _sub_obj) }}"
                            ));
                            self.pop_indent();
                            self.line("}");
                        }
                    }
                }
                if let Some((cuid, parent_path)) = target_ctx {
                    emit_contract_object_guard(self, cuid, parent_path, &oa);
                }

                if wrap_in_array {
                    self.line(&format!("{out} = if {oa} != {{}} {{ [{oa}] }} else {{ null }}"));
                    (out, VrlKind::OptArray)
                } else {
                    self.line(&format!("{out} = if {oa} != {{}} {{ {oa} }} else {{ null }}"));
                    (out, VrlKind::Any)
                }
            }
            TransformOp::KvArrayLookup {
                array_path,
                key_field,
                key_value,
                value_field,
            } => {
                let hoist_key = KvHoistKey {
                    array_path: array_path.clone(),
                    key_field: key_field.clone(),
                    value_field: value_field.clone(),
                };
                if let Some(kv_var) = self.kv_hoists.get(&hoist_key).cloned() {
                    let q_kv = vrl_quote_str(key_value);
                    self.line(&format!("{out} = get!({kv_var}, [{q_kv}])"));
                    return (out, VrlKind::Any);
                }

                let q_kf = vrl_quote_str(key_field);
                let alt_kf = kv_alt_key_field(key_field).map(|s| vrl_quote_str(&s));
                let q_kv = vrl_quote_str(key_value);
                let q_vf = vrl_quote_str(value_field);
                let alt_vf = kv_alt_value_field(value_field).map(vrl_quote_str);

                let emit_kv_obj_check = |cg: &mut Self, out: &str, obj_var: &str| {
                    cg.line(&format!("_kval = get!({obj_var}, [{q_kf}])"));
                    if let Some(ref akf) = alt_kf {
                        cg.line(&format!(
                            "if _kval == null {{ _kval = get!({obj_var}, [{akf}]) }}"
                        ));
                    }
                    cg.line("_ks, _kerr = to_string(_kval)");
                    cg.line(&format!("if _kerr == null && _ks == {q_kv} {{"));
                    cg.push_indent();
                    cg.line(&format!("_kvv = get!({obj_var}, [{q_vf}])"));
                    if let Some(ref avf) = alt_vf {
                        cg.line(&format!(
                            "if _kvv == null {{ _kvv = get!({obj_var}, [{avf}]) }}"
                        ));
                    }
                    cg.line(&format!("if _kvv != null {{ {out} = _kvv }}"));
                    cg.pop_indent();
                    cg.line("}");
                };

                self.line(&format!("{out} = null"));
                emit_forgiving_path_get(self, "_kvarr", array_path);
                self.line("if is_array(_kvarr) {");
                self.push_indent();
                self.line("for_each(array!(_kvarr)) -> |_ki, _ke| {");
                self.push_indent();
                self.line(&format!("if {out} == null && is_object(_ke) {{"));
                self.push_indent();
                self.line("_kobj = object!(_ke)");
                emit_kv_obj_check(self, &out, "_kobj");
                self.pop_indent();
                self.line("}");
                self.pop_indent();
                self.line("}");
                self.pop_indent();
                self.line("} else if is_object(_kvarr) {");
                self.push_indent();
                self.line("_kobj = object!(_kvarr)");
                emit_kv_obj_check(self, &out, "_kobj");
                self.pop_indent();
                self.line("}");
                (out, VrlKind::Any)
            }
        }
    }

    /// Emit `ParseTimestamp` conversion from an already-evaluated `(inv, ink)` expression into `out`.
    fn emit_parse_timestamp_from_input(
        &mut self,
        out: &str,
        inv: &str,
        ink: VrlKind,
        format_hint: &Option<String>,
    ) {
        self.line(&format!("{out} = null"));

        let emit_str_ts = |cg: &mut Self, out: &str, hint: &Option<String>| {
            let emit_yearless_rollover =
                |cg: &mut Self, out: &str, primary_fmt: &str, alt_fmt: Option<&str>| {
                    let q_primary = vrl_quote_str(&format!("%Y {primary_fmt}"));
                    let q_alt = alt_fmt.map(|f| vrl_quote_str(&format!("%Y {f}")));
                    cg.line(&format!("if {out} == null && _s != \"\" {{"));
                    cg.push_indent();
                    cg.line("_ry_str = slice!(to_string(_ref_ts), 0, 4)");
                    cg.line(&format!(
                        "_t, _err = parse_timestamp(_ry_str + \" \" + _s, {q_primary})"
                    ));
                    if let Some(ref qa) = q_alt {
                        cg.line(&format!(
                            "if _err != null {{ _t, _err = parse_timestamp(_ry_str + \" \" + _s, {qa}) }}"
                        ));
                    }
                    cg.line("if _err == null {");
                    cg.push_indent();
                    cg.line("_ts_ms = to_unix_timestamp(_t, unit: \"milliseconds\")");
                    cg.line("_ref_ms = to_unix_timestamp(_ref_ts, unit: \"milliseconds\")");
                    cg.line("_ry_int, _yierr = to_int(_ry_str)");
                    cg.line("if _yierr == null && _ts_ms > _ref_ms + 86400000 {");
                    cg.push_indent();
                    cg.line(&format!(
                        "_t2, _e2 = parse_timestamp(to_string(_ry_int - 1) + \" \" + _s, {q_primary})"
                    ));
                    if let Some(ref qa) = q_alt {
                        cg.line(&format!(
                            "if _e2 != null {{ _t2, _e2 = parse_timestamp(to_string(_ry_int - 1) + \" \" + _s, {qa}) }}"
                        ));
                    }
                    cg.line(
                        "if _e2 == null { _ts_ms = to_unix_timestamp(_t2, unit: \"milliseconds\") }",
                    );
                    cg.pop_indent();
                    cg.line("} else if _yierr == null && _ts_ms < _ref_ms - 31104000000 {");
                    cg.push_indent();
                    cg.line(&format!(
                        "_t2, _e2 = parse_timestamp(to_string(_ry_int + 1) + \" \" + _s, {q_primary})"
                    ));
                    if let Some(ref qa) = q_alt {
                        cg.line(&format!(
                            "if _e2 != null {{ _t2, _e2 = parse_timestamp(to_string(_ry_int + 1) + \" \" + _s, {qa}) }}"
                        ));
                    }
                    cg.line(
                        "if _e2 == null { _ts_ms = to_unix_timestamp(_t2, unit: \"milliseconds\") }",
                    );
                    cg.pop_indent();
                    cg.line("}");
                    cg.line(&format!("{out} = _ts_ms"));
                    cg.pop_indent();
                    cg.line("}");
                    cg.pop_indent();
                    cg.line("}");
                };

            if let Some(fmt) = hint {
                let has_year = fmt.contains("%Y")
                    || fmt.contains("%y")
                    || fmt.contains("%G")
                    || fmt.contains("%+")
                    || fmt.contains("%s")
                    || fmt.contains("%D")
                    || fmt.contains("%F")
                    || fmt.contains("%x");
                let has_tz = fmt.contains("%z")
                    || fmt.contains("%Z")
                    || fmt.contains("%:z")
                    || fmt.contains("%#z")
                    || fmt.contains("%+")
                    || fmt.contains("%s");
                if !has_year && !has_tz {
                    emit_yearless_rollover(cg, out, fmt, None);
                } else {
                    // Explicit-offset hints honor their parsed offset; zone-less hints inherit VRL's
                    // runtime `ctx.timezone()` (UTC by default, or `log_sources.timezone` at ingest).
                    cg.line(&format!(
                        "if {out} == null && _s != \"\" {{ _t, _err = parse_timestamp(_s, {}); if _err == null {{ {out} = to_unix_timestamp(_t, unit: \"milliseconds\") }} }}",
                        vrl_quote_str(fmt)
                    ));
                }
            }
            cg.line(&format!("if is_integer({out}) && int!({out}) <= 0 {{ {out} = null }}"));
            cg.line(&format!("if {out} == null && _s != \"\" {{"));
            cg.push_indent();
            cg.line("_sn = replace(replace(_s, r'^\\[', \"\"), r'\\]$', \"\")");
            cg.line("_sn = replace(_sn, r'(\\d{2}:\\d{2}:\\d{2})[:,](\\d{3,9})', \"$1.$2\")");
            cg.line("_sn = replace(_sn, r'(?i)\\b(?:GMT|UTC)([+-]\\d{2}:?\\d{2})$', \"$1\")");
            // Preserve explicit trailing UTC/GMT markers as `+0000` so zone-aware UTC logs are
            // never shifted when `ctx.timezone()` is a non-UTC local zone.
            cg.line("_sn_explicit = replace(_sn, r'(?i)\\s+(?:UTC|GMT)$', \" +0000\")");
            cg.line("_sn_tz = replace(_sn, r'(?i)\\s+(?:UTC|GMT|IST|EST|EDT|CST|CDT|MST|MDT|PST|PDT|CET|CEST|EET|EEST|BST|JST|AEST|AEDT)$', \"\")");
            cg.line(&format!(
                "_t, _err = parse_timestamp(_sn, \"%+\"); if _err == null {{ {out} = to_unix_timestamp(_t, unit: \"milliseconds\") }}"
            ));
            cg.line(&format!(
                "if {out} == null {{ _ts2 = replace(_sn, \" \", \"T\", count: 1); _t, _err = parse_timestamp(_ts2, \"%+\"); if _err == null {{ {out} = to_unix_timestamp(_t, unit: \"milliseconds\") }} }}"
            ));
            cg.line(&format!(
                "if {out} == null {{ for_each([\"%Y-%m-%dT%H:%M:%S%.f%z\", \"%Y-%m-%dT%H:%M:%S%z\", \"%Y-%m-%d %H:%M:%S%.f %z\", \"%Y-%m-%d %H:%M:%S%.f%z\", \"%Y-%m-%d %H:%M:%S %z\", \"%Y-%m-%d %H:%M:%S%z\", \"%m-%d-%Y %H:%M:%S%.f %z\", \"%m-%d-%Y %H:%M:%S %z\", \"%m/%d/%Y:%H:%M:%S %z\", \"%d/%m/%Y:%H:%M:%S %z\", \"%d/%b/%Y:%H:%M:%S %z\", \"%d/%b/%Y:%H:%M:%S%.f %z\", \"%b %e %Y %H:%M:%S %z\", \"%b %e %Y %H:%M:%S %Z\", \"%e %b %Y %H:%M:%S %z\", \"%e %b %Y %H:%M:%S %Z\", \"%a %b %e %H:%M:%S %Y %z\", \"%a %b %e %H:%M:%S %Y %Z\", \"%a, %d %b %Y %H:%M:%S %z\"]) -> |_ti, _tf| {{ if {out} == null {{ _t, _err = parse_timestamp(_sn_explicit, _tf); if _err == null {{ {out} = to_unix_timestamp(_t, unit: \"milliseconds\") }} }} }} }}"
            ));
            cg.line(&format!(
                "if {out} == null {{ _t, _err = parse_timestamp(_sn, \"%a %b %e %H:%M:%S UTC %Y\", timezone: \"UTC\"); if _err == null {{ {out} = to_unix_timestamp(_t, unit: \"milliseconds\") }} }}"
            ));
            cg.line(&format!(
                "if {out} == null {{ for_each([\"%Y-%m-%dT%H:%M:%S%.f\", \"%Y-%m-%dT%H:%M:%S\", \"%Y-%m-%d %k:%M:%S%.f\", \"%Y-%m-%d %k:%M:%S\", \"%Y-%m-%d-%H.%M.%S%.f\", \"%Y-%m-%d-%H.%M.%S\", \"%Y/%m/%d %H:%M:%S%.f\", \"%Y/%m/%d %H:%M:%S\", \"%Y/%m/%d - %H:%M:%S\", \"%Y %b %e %H:%M:%S%.f\", \"%Y %b %e %H:%M:%S\", \"%y%m%d %k:%M:%S\", \"%Y%m%d %H:%M:%S%.f\", \"%Y%m%d %H:%M:%S\", \"%Y%m%d%H%M%S%.f\", \"%Y%m%d%H%M%S\", \"%d-%b-%Y %H:%M:%S%.f\", \"%d-%b-%Y %H:%M:%S\", \"%d/%b/%Y %H:%M:%S%.f\", \"%d/%b/%Y %H:%M:%S\", \"%e/%b/%Y %H:%M:%S\", \"%d/%b/%Y:%H:%M:%S%.f\", \"%d/%b/%Y:%H:%M:%S\", \"%m/%d/%Y:%H:%M:%S\", \"%d/%m/%Y:%H:%M:%S\", \"%m/%d/%Y-%H:%M:%S%.f\", \"%m/%d/%Y-%H:%M:%S\", \"%m-%d-%Y %H:%M:%S%.f\", \"%m-%d-%Y %H:%M:%S\", \"%d-%m-%Y %H:%M:%S%.f\", \"%d-%m-%Y %H:%M:%S\", \"%m/%d/%Y %I:%M:%S%.f %p\", \"%m/%d/%Y %I:%M:%S %p\", \"%m/%d/%Y %H:%M:%S%.f\", \"%m/%d/%Y %H:%M:%S\", \"%m/%d/%Y, %I:%M:%S%.f %p\", \"%m/%d/%Y, %I:%M:%S %p\", \"%m/%d/%Y, %H:%M:%S%.f\", \"%m/%d/%Y, %H:%M:%S\", \"%d/%m/%Y, %H:%M:%S%.f\", \"%d/%m/%Y, %H:%M:%S\", \"%d/%m/%Y, %I:%M:%S%.f %p\", \"%d/%m/%Y, %I:%M:%S %p\", \"%d/%m/%Y %H:%M:%S%.f\", \"%d/%m/%Y %H:%M:%S\", \"%m/%d/%y %H:%M:%S%.f\", \"%m/%d/%y %H:%M:%S\", \"%m/%d/%yT%H:%M:%S\", \"%m/%d/%YT%H:%M:%S\", \"%d/%m/%YT%H:%M:%S\", \"%b %e %Y %H:%M:%S%.f\", \"%b %e %Y %H:%M:%S\", \"%b %e, %Y %H:%M:%S%.f\", \"%b %e, %Y %H:%M:%S\", \"%e %b %Y %H:%M:%S%.f\", \"%e %b %Y %H:%M:%S\", \"%a %b %e %H:%M:%S%.f %Y\", \"%a %b %e %H:%M:%S %Y\", \"%a, %d %b %Y %H:%M:%S\", \"%Y-%m-%d\"]) -> |_ti, _tf| {{ if {out} == null {{ _t, _err = parse_timestamp(_sn_tz, _tf); if _err == null {{ {out} = to_unix_timestamp(_t, unit: \"milliseconds\") }} }} }} }}"
            ));
            cg.pop_indent();
            cg.line("}");
            // Time-of-day only (`HH:MM:SS` / `HH:MM:SS.fff` with optional `Z`/offset): anchor to date of `_ref_ts`, honoring explicit offset or runtime `ctx.timezone()`.
            cg.line(&format!(
                "if {out} == null && _s != \"\" && match(_s, r'^\\d{{2}}:\\d{{2}}:\\d{{2}}(?:\\.\\d+)?(?:Z|[+-]\\d{{2}}:?\\d{{2}})?$') {{"
            ));
            cg.push_indent();
            cg.line("_rd_str = slice!(to_string(_ref_ts), 0, 10)");
            cg.line("_t, _err = parse_timestamp(_rd_str + \"T\" + _s, \"%+\")");
            cg.line("if _err != null { _t, _err = parse_timestamp(_rd_str + \"T\" + _s, \"%Y-%m-%dT%H:%M:%S%.f\") }");
            cg.line("if _err != null { _t, _err = parse_timestamp(_rd_str + \"T\" + _s, \"%Y-%m-%dT%H:%M:%S\") }");
            cg.line(&format!(
                "if _err == null {{ {out} = to_unix_timestamp(_t, unit: \"milliseconds\") }}"
            ));
            cg.pop_indent();
            cg.line("}");
            // RFC3164 (`%b %e %H:%M:%S` / `%b %e %H:%M:%S%.f`): runtime-timezone anchored with Dec 31 <-> Jan 1 year rollover.
            emit_yearless_rollover(cg, out, "%b %e %H:%M:%S", Some("%b %e %H:%M:%S%.f"));
            cg.line(&format!(
                "if {out} == null && _s != \"\" {{ _t, _err = to_int(_s); if _err == null {{ if _t > 100000000000000000 {{ {out} = to_int(_t / 1000000) }} else if _t > 100000000000000 {{ {out} = to_int(_t / 1000) }} else if _t > 100000000000 {{ {out} = _t }} else if _t > 1000000000 {{ {out} = _t * 1000 }} }} }}"
            ));
            cg.line(&format!(
                "if {out} == null && _s != \"\" {{ _k, _err = to_float(_s); if _err == null {{ _t = to_int(_k); if _t > 100000000000000000 {{ {out} = to_int(_t / 1000000) }} else if _t > 100000000000000 {{ {out} = to_int(_t / 1000) }} else if _t > 100000000000 {{ {out} = _t }} else if _t > 1000000000 {{ {out} = to_int(round(_k * 1000.0)) }} }} }}"
            ));
            cg.line(&format!("if is_integer({out}) && int!({out}) <= 0 {{ {out} = null }}"));
        };

        match ink {
            VrlKind::Int => {
                self.line(&format!(
                    "if {inv} > 100000000000000000 {{ {out} = to_int({inv} / 1000000) }} else if {inv} > 100000000000000 {{ {out} = to_int({inv} / 1000) }} else if {inv} > 100000000000 {{ {out} = {inv} }} else if {inv} > 1000000000 {{ {out} = {inv} * 1000 }}"
                ));
            }
            VrlKind::OptInt => {
                self.line(&format!("if is_integer({inv}) {{ _t = int!({inv}); if _t > 100000000000000000 {{ {out} = to_int(_t / 1000000) }} else if _t > 100000000000000 {{ {out} = to_int(_t / 1000) }} else if _t > 100000000000 {{ {out} = _t }} else if _t > 1000000000 {{ {out} = _t * 1000 }} }}"));
            }
            VrlKind::Float => {
                self.line(&format!("_t = to_int({inv}); if _t > 100000000000000000 {{ {out} = to_int(_t / 1000000) }} else if _t > 100000000000000 {{ {out} = to_int(_t / 1000) }} else if _t > 100000000000 {{ {out} = _t }} else if _t > 1000000000 {{ {out} = to_int(round({inv} * 1000.0)) }}"));
            }
            VrlKind::OptFloat => {
                self.line(&format!("if is_float({inv}) {{ _k = float!({inv}); _t = to_int(_k); if _t > 100000000000000000 {{ {out} = to_int(_t / 1000000) }} else if _t > 100000000000000 {{ {out} = to_int(_t / 1000) }} else if _t > 100000000000 {{ {out} = _t }} else if _t > 1000000000 {{ {out} = to_int(round(_k * 1000.0)) }} }}"));
            }
            VrlKind::String => {
                self.line(&format!("_s = strip_whitespace({inv})"));
                emit_str_ts(self, out, format_hint);
            }
            VrlKind::OptString => {
                self.line(&format!(
                    "_s = if is_string({inv}) {{ strip_whitespace(string!({inv})) }} else {{ \"\" }}"
                ));
                emit_str_ts(self, out, format_hint);
            }
            VrlKind::Bool | VrlKind::OptBool | VrlKind::OptArray | VrlKind::OptStringArray => {}
            VrlKind::Any => {
                self.line(&format!(
                    "if is_timestamp({inv}) {{ {out} = to_unix_timestamp(timestamp!({inv}), unit: \"milliseconds\") }}"
                ));
                self.line(&format!(
                    "if {out} == null && is_integer({inv}) {{ _t = int!({inv}); if _t > 100000000000000000 {{ {out} = to_int(_t / 1000000) }} else if _t > 100000000000000 {{ {out} = to_int(_t / 1000) }} else if _t > 100000000000 {{ {out} = _t }} else if _t > 1000000000 {{ {out} = _t * 1000 }} }}"
                ));
                self.line(&format!(
                    "if {out} == null && is_float({inv}) {{ _k = float!({inv}); _t = to_int(_k); if _t > 100000000000000000 {{ {out} = to_int(_t / 1000000) }} else if _t > 100000000000000 {{ {out} = to_int(_t / 1000) }} else if _t > 100000000000 {{ {out} = _t }} else if _t > 1000000000 {{ {out} = to_int(round(_k * 1000.0)) }} }}"
                ));
                self.line(&format!(
                    "_s = if {out} == null && is_string({inv}) {{ strip_whitespace(string!({inv})) }} else {{ \"\" }}"
                ));
                emit_str_ts(self, out, format_hint);
            }
        }
    }

    /// Emit whether a raw source expression `(src_var, kind)` is genuinely absent/null/empty
    /// (`""` or `"-"`) into `_ts_missing`. Non-empty unparseable strings (e.g. `"not-a-date"`)
    /// yield `_ts_missing = false` so broken timestamp parsers are still caught by Gate 2.
    fn emit_ts_source_missing_flag(&mut self, src_var: &str, kind: VrlKind) {
        match kind {
            VrlKind::Int | VrlKind::Float | VrlKind::Bool => {
                self.line("_ts_missing = false");
            }
            VrlKind::OptInt
            | VrlKind::OptFloat
            | VrlKind::OptBool
            | VrlKind::OptArray
            | VrlKind::OptStringArray => {
                self.line(&format!("_ts_missing = ({src_var} == null)"));
            }
            VrlKind::String => {
                self.line(&format!("_ts_chk = strip_whitespace({src_var})"));
                self.line("_ts_missing = (_ts_chk == \"\" || _ts_chk == \"-\")");
            }
            VrlKind::OptString | VrlKind::Any => {
                self.line(&format!("_ts_missing = ({src_var} == null)"));
                self.line(&format!(
                    "if !_ts_missing && is_string({src_var}) {{ _ts_chk = strip_whitespace(string!({src_var})); if _ts_chk == \"\" || _ts_chk == \"-\" {{ _ts_missing = true }} }}"
                ));
            }
        }
    }

    /// Emit event-level `time` computation into `dest_var` (`> 0` epoch ms or `0` on parse error).
    /// When `fallback_syslog_ts` is true (SyslogPrefix envelope), parses `p._syslog_ts` BEFORE
    /// falling back to ingest time (`_ref_ts`) so syslog-wrapped KV/JSON feeds (e.g. iptables)
    /// always preserve their wire syslog timestamp rather than stamping `now()`.
    fn emit_event_time_ms(&mut self, dest_var: &str, time_op: &TransformOp, fallback_syslog_ts: bool) {
        match time_op {
            TransformOp::ParseTimestamp { input, format_hint } => {
                let (inv, ink) = self.emit_transform(input, 1);
                self.emit_ts_source_missing_flag(&inv, ink);
                self.emit_parse_timestamp_from_input("_v0", &inv, ink, format_hint);
                self.line(&format!(
                    "if is_integer(_v0) {{ _t = int!(_v0); if _t > 0 {{ {dest_var} = _t }} }}"
                ));
            }
            other => {
                let (tv, tk) = self.emit_transform(other, 0);
                self.emit_ts_source_missing_flag(&tv, tk);
                match tk {
                    VrlKind::Int => {
                        self.line(&format!("if {tv} > 0 {{ {dest_var} = {tv} }}"));
                    }
                    VrlKind::OptInt | VrlKind::Any => {
                        self.line(&format!(
                            "if is_integer({tv}) {{ _t = int!({tv}); if _t > 0 {{ {dest_var} = _t }} }}"
                        ));
                    }
                    _ => {}
                }
            }
        }
        if fallback_syslog_ts {
            self.line(&format!(
                "if {dest_var} <= 0 && get!(p, [\"_syslog_ts\"]) != null {{"
            ));
            self.push_indent();
            self.line("_sts_fb = get!(p, [\"_syslog_ts\"])");
            self.emit_parse_timestamp_from_input("_sv0", "_sts_fb", VrlKind::Any, &None);
            self.line(&format!(
                "if is_integer(_sv0) {{ _st = int!(_sv0); if _st > 0 {{ {dest_var} = _st; _ts_missing = false }} }}"
            ));
            self.pop_indent();
            self.line("}");
        }
        self.line(&format!(
            "if {dest_var} <= 0 && _ts_missing {{ {dest_var} = to_unix_timestamp(_ref_ts, unit: \"milliseconds\") }}"
        ));
    }
}

/// Hierarchical object tree assembled from flat dotted `FieldBinding` paths.
enum TargetNode<'a> {
    Leaf(Vec<&'a FieldBinding>),
    Object(BTreeMap<String, TargetNode<'a>>),
}

fn insert_binding<'a>(
    root: &mut BTreeMap<String, TargetNode<'a>>,
    segments: &[&str],
    binding: &'a FieldBinding,
) {
    if segments.is_empty() {
        return;
    }
    let key = segments[0].to_string();
    if segments.len() == 1 {
        match root.get_mut(&key) {
            Some(TargetNode::Leaf(list)) => list.push(binding),
            _ => {
                root.insert(key, TargetNode::Leaf(vec![binding]));
            }
        }
        return;
    }
    let entry = root
        .entry(key)
        .or_insert_with(|| TargetNode::Object(BTreeMap::new()));
    if let TargetNode::Object(children) = entry {
        insert_binding(children, &segments[1..], binding);
    }
}

/// Emit nested object tree depth-first using depth-indexed registers `_o{depth}` so siblings
/// reuse the exact same register and `State.local` stays tiny. Guarantees zero empty `{}` objects
/// and enforces generic `OcsfContract`-driven structural guards across all 201+ OCSF objects.
fn collect_op_wildcard_prefixes(op: &TransformOp, prefixes: &mut Vec<Option<Vec<VrlPathSeg>>>) {
    match op {
        TransformOp::Path { segments } => {
            let norm = normalize_vrl_path_segments(segments);
            if let Some(pos) = norm.iter().position(|s| matches!(s, VrlPathSeg::Wildcard)) {
                let tail = &norm[pos + 1..];
                if pos >= 1
                    && !tail.is_empty()
                    && !tail.iter().any(|s| matches!(s, VrlPathSeg::Wildcard))
                {
                    prefixes.push(Some(norm[..pos].to_vec()));
                } else {
                    prefixes.push(None);
                }
            }
        }
        TransformOp::Coalesce { paths } => {
            for segs in paths {
                let norm = normalize_vrl_path_segments(segs);
                if let Some(pos) = norm.iter().position(|s| matches!(s, VrlPathSeg::Wildcard)) {
                    let tail = &norm[pos + 1..];
                    if pos >= 1
                        && !tail.is_empty()
                        && !tail.iter().any(|s| matches!(s, VrlPathSeg::Wildcard))
                    {
                        prefixes.push(Some(norm[..pos].to_vec()));
                    } else {
                        prefixes.push(None);
                    }
                }
            }
        }
        TransformOp::Constant { .. } | TransformOp::KvArrayLookup { .. } => {}
        TransformOp::Concat { parts, .. } => {
            for p in parts {
                collect_op_wildcard_prefixes(p, prefixes);
            }
        }
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            for v in fields.values() {
                collect_op_wildcard_prefixes(v, prefixes);
            }
        }
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::HashEntryArray { input, .. } => {
            collect_op_wildcard_prefixes(input, prefixes);
        }
    }
}

fn find_common_wildcard_array_prefix(
    children: &BTreeMap<String, TargetNode<'_>>,
) -> Option<Vec<VrlPathSeg>> {
    fn walk_node(node: &TargetNode<'_>, prefixes: &mut Vec<Option<Vec<VrlPathSeg>>>) {
        match node {
            TargetNode::Leaf(bindings) => {
                for b in bindings {
                    collect_op_wildcard_prefixes(&b.transform, prefixes);
                }
            }
            TargetNode::Object(sub) => {
                for child in sub.values() {
                    walk_node(child, prefixes);
                }
            }
        }
    }
    let mut prefixes = Vec::new();
    for node in children.values() {
        walk_node(node, &mut prefixes);
    }
    if prefixes.is_empty() || prefixes.iter().any(Option::is_none) {
        return None;
    }
    let first = prefixes[0].as_ref()?;
    if prefixes.iter().all(|p| p.as_ref() == Some(first)) {
        Some(first.clone())
    } else {
        None
    }
}

/// Emit an atomic per-element `for_each` projection over a shared source array for an OCSF
/// array-of-objects target (e.g. `email.files` from `msgParts[*]`), running OCSF contract
/// object guards per element so elements missing required fields are pruned cleanly and
/// sibling fields (name, mime_type, size, hashes) can never mix across array indices.
fn emit_atomic_object_array_node(
    cg: &mut Codegen<'_>,
    class_uid: u32,
    sub_path: &str,
    sub: &BTreeMap<String, TargetNode<'_>>,
    arr_prefix: Vec<VrlPathSeg>,
    obj_depth: usize,
) -> String {
    let arr_var = format!("_oa{obj_depth}");
    let src_var = format!("_osrc{obj_depth}");
    let idx_var = format!("_oai{obj_depth}");
    let elem_var = format!("_oae{obj_depth}");

    cg.line(&format!("{arr_var} = []"));
    cg.line(&format!(
        "{src_var} = {}",
        vrl_direct_path("p", &arr_prefix)
    ));
    cg.line(&format!("if is_array({src_var}) {{"));
    cg.push_indent();
    cg.line(&format!(
        "for_each(array!({src_var})) -> |{idx_var}, {elem_var}| {{"
    ));
    cg.push_indent();
    cg.line(&format!("if is_object({elem_var}) {{"));
    cg.push_indent();
    let prev_scope = cg.elem_scope.replace((arr_prefix, elem_var));
    let cvar = emit_object_node(cg, class_uid, sub_path, sub, obj_depth + 1);
    cg.elem_scope = prev_scope;
    cg.line(&format!(
        "if {cvar} != {{}} {{ {arr_var} = push({arr_var}, {cvar}) }}"
    ));
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    arr_var
}

fn transform_is_dynamic(op: &TransformOp) -> bool {
    match op {
        TransformOp::Constant { .. } => false,
        TransformOp::Path { .. }
        | TransformOp::Coalesce { .. }
        | TransformOp::KvArrayLookup { .. } => true,
        TransformOp::Concat { parts, .. } => parts.iter().any(transform_is_dynamic),
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            fields.values().any(transform_is_dynamic)
        }
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::HashEntryArray { input, .. } => transform_is_dynamic(input),
    }
}

fn node_has_dynamic(node: &TargetNode<'_>) -> bool {
    match node {
        TargetNode::Leaf(bindings) => bindings.iter().any(|b| transform_is_dynamic(&b.transform)),
        TargetNode::Object(sub) => sub.values().any(node_has_dynamic),
    }
}

fn node_has_constant(node: &TargetNode<'_>) -> bool {
    match node {
        TargetNode::Leaf(bindings) => bindings.iter().any(|b| !transform_is_dynamic(&b.transform)),
        TargetNode::Object(sub) => sub.values().any(node_has_constant),
    }
}

fn emit_object_node(
    cg: &mut Codegen<'_>,
    class_uid: u32,
    path_prefix: &str,
    children: &BTreeMap<String, TargetNode<'_>>,
    obj_depth: usize,
) -> String {
    let obj_var = format!("_o{obj_depth}");
    let dyn_var = format!("_od{obj_depth}");

    // Track whether this object mixes dynamic bindings/sub-objects with constant-only leaves.
    // When both are present, prune the object if ZERO dynamic inputs populated at runtime
    // (preserving identical constant-only pruning semantics after flattening `Object`/`ObjectArray`).
    // Never prune `metadata` or `unmapped` envelopes — they pre-exist on every event and routinely
    // carry intentional constant tags (e.g. `metadata.log_name: "unifi"`) alongside optional
    // dynamic fields.
    let is_envelope = path_prefix == "metadata" || path_prefix == "unmapped";
    let mut has_dynamic = false;
    let mut has_constant = false;
    for node in children.values() {
        if node_has_dynamic(node) {
            has_dynamic = true;
        }
        if node_has_constant(node) {
            has_constant = true;
        }
    }
    let track_dyn = !is_envelope && has_dynamic && has_constant;

    cg.line(&format!("{obj_var} = {{}}"));
    if track_dyn {
        cg.line(&format!("{dyn_var} = false"));
    }

    // 1. Emit leaf bindings at this level
    for (k, node) in children {
        if let TargetNode::Leaf(bindings) = node {
            let full_path = if path_prefix.is_empty() {
                k.clone()
            } else {
                format!("{path_prefix}.{k}")
            };
            let assign_lhs = vrl_assign_path(&obj_var, k);
            let mut key_has_dyn = false;
            for b in bindings {
                let is_const = !transform_is_dynamic(&b.transform);
                if !is_const {
                    key_has_dyn = true;
                }
                let (val_var, val_kind) =
                    cg.emit_transform_with_target(&b.transform, 0, Some((class_uid, &full_path)));
                emit_conditional_leaf_assign(
                    cg,
                    &assign_lhs,
                    &val_var,
                    val_kind,
                    class_uid,
                    &full_path,
                    b.omit_if_empty,
                );
            }
            if track_dyn && key_has_dyn {
                cg.line(&format!("if exists({assign_lhs}) {{ {dyn_var} = true }}"));
            }
        }
    }

    // 2. Emit each child object one at a time in `_o{obj_depth + 1}` and attach immediately
    for (k, node) in children {
        if let TargetNode::Object(sub) = node {
            let sub_has_dyn = node_has_dynamic(node);
            let sub_path = if path_prefix.is_empty() {
                k.clone()
            } else {
                format!("{path_prefix}.{k}")
            };
            let assign_lhs = vrl_assign_path(&obj_var, k);
            let is_obj_arr = cg
                .contract
                .resolve_path_info(class_uid, &sub_path)
                .is_some_and(|info| info.is_array && info.field_type == ContractFieldType::Object);
            if is_obj_arr {
                if let Some(arr_prefix) = find_common_wildcard_array_prefix(sub) {
                    let arr_var = emit_atomic_object_array_node(
                        cg,
                        class_uid,
                        &sub_path,
                        sub,
                        arr_prefix,
                        obj_depth,
                    );
                    if track_dyn && sub_has_dyn {
                        cg.line(&format!(
                            "if length({arr_var}) > 0 {{ {assign_lhs} = {arr_var}; {dyn_var} = true }}"
                        ));
                    } else {
                        cg.line(&format!(
                            "if length({arr_var}) > 0 {{ {assign_lhs} = {arr_var} }}"
                        ));
                    }
                } else {
                    let cvar = emit_object_node(cg, class_uid, &sub_path, sub, obj_depth + 1);
                    if track_dyn && sub_has_dyn {
                        cg.line(&format!(
                            "if {cvar} != {{}} {{ {assign_lhs} = [{cvar}]; {dyn_var} = true }}"
                        ));
                    } else {
                        cg.line(&format!("if {cvar} != {{}} {{ {assign_lhs} = [{cvar}] }}"));
                    }
                }
            } else {
                let cvar = emit_object_node(cg, class_uid, &sub_path, sub, obj_depth + 1);
                if track_dyn && sub_has_dyn {
                    cg.line(&format!(
                        "if {cvar} != {{}} {{ {assign_lhs} = {cvar}; {dyn_var} = true }}"
                    ));
                } else {
                    cg.line(&format!("if {cvar} != {{}} {{ {assign_lhs} = {cvar} }}"));
                }
            }
        }
    }

    if track_dyn {
        cg.line(&format!("if !{dyn_var} {{ {obj_var} = {{}} }}"));
    }

    // 3. Apply unified schema-driven OCSF structural guards & Tier-1 defaults on non-empty objects
    emit_contract_object_guard(cg, class_uid, path_prefix, &obj_var);

    obj_var
}

fn emit_conditional_leaf_assign(
    cg: &mut Codegen<'_>,
    lhs: &str,
    val_var: &str,
    val_kind: VrlKind,
    class_uid: u32,
    full_path: &str,
    omit_if_empty: bool,
) {
    let contract_info: Option<ContractPathInfo> = if full_path.starts_with("unmapped.") {
        None
    } else {
        cg.contract.resolve_path_info(class_uid, full_path)
    };

    let is_port = contract_info.is_some_and(|i| i.is_port) || full_path.ends_with(".port");
    let is_pid = full_path.ends_with(".pid");
    let is_risk_score = !full_path.starts_with("unmapped.")
        && (full_path == "risk_score" || full_path.ends_with(".risk_score"));

    // Array targets (e.g. `answers`, `resources`, `email.to`, `file.hashes`): auto-wrap scalar/object if not already array.
    if let Some(info) = contract_info {
        if info.is_array {
            match val_kind {
                VrlKind::OptStringArray => {
                    cg.line(&format!("if {val_var} != null {{ {lhs} = {val_var} }}"));
                }
                VrlKind::OptArray => {
                    if info.field_type == ContractFieldType::String && !info.is_email {
                        cg.line(&format!("if {val_var} != null {{ _sa = []; for_each(array!({val_var})) -> |_si, _sv| {{ _ss, _se = to_string(_sv); if _se == null && _ss != \"\" && _ss != \"-\" {{ _sa = push(_sa, _ss) }} }}; if length(_sa) > 0 {{ {lhs} = _sa }} }}"));
                    } else {
                        cg.line(&format!("if {val_var} != null {{ {lhs} = {val_var} }}"));
                    }
                }
                VrlKind::Int | VrlKind::Float | VrlKind::Bool => {
                    if info.field_type == ContractFieldType::String {
                        cg.line(&format!("{lhs} = [to_string({val_var})]"));
                    } else {
                        cg.line(&format!("{lhs} = [{val_var}]"));
                    }
                }
                VrlKind::OptInt | VrlKind::OptFloat | VrlKind::OptBool => {
                    if info.field_type == ContractFieldType::String {
                        cg.line(&format!(
                            "if {val_var} != null {{ {lhs} = [to_string({val_var})] }}"
                        ));
                    } else {
                        cg.line(&format!("if {val_var} != null {{ {lhs} = [{val_var}] }}"));
                    }
                }
                VrlKind::String => {
                    if omit_if_empty {
                        cg.line(&format!(
                            "if {val_var} != \"\" && {val_var} != \"-\" {{ {lhs} = [{val_var}] }}"
                        ));
                    } else {
                        cg.line(&format!("{lhs} = [{val_var}]"));
                    }
                }
                VrlKind::OptString => {
                    if omit_if_empty {
                        cg.line(&format!(
                            "if {val_var} != null && {val_var} != \"\" && {val_var} != \"-\" {{ {lhs} = [{val_var}] }}"
                        ));
                    } else {
                        cg.line(&format!("if {val_var} != null {{ {lhs} = [{val_var}] }}"));
                    }
                }
                VrlKind::Any => {
                    cg.line(&format!("if is_array({val_var}) {{"));
                    cg.push_indent();
                    cg.line(&format!("_t = array!({val_var})"));
                    if info.is_email {
                        cg.line("_em_arr = []");
                        cg.line("for_each(_t) -> |_ei, _ev| {");
                        cg.push_indent();
                        cg.line("if is_string(_ev) {");
                        cg.push_indent();
                        emit_email_extract(cg, "string!(_ev)");
                        cg.line("if match(_em, r'^[a-zA-Z0-9!#$%&*+/=?^_`{|}~.-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+$') { _em_arr = push(_em_arr, _em) }");
                        cg.pop_indent();
                        cg.line("}");
                        cg.pop_indent();
                        cg.line("}");
                        cg.line(&format!("if length(_em_arr) > 0 {{ {lhs} = _em_arr }}"));
                    } else if info.field_type == ContractFieldType::String {
                        cg.line("_sa = []");
                        cg.line("for_each(_t) -> |_si, _sv| { _ss, _se = to_string(_sv); if _se == null && _ss != \"\" && _ss != \"-\" { _sa = push(_sa, _ss) } }");
                        cg.line(&format!("if length(_sa) > 0 {{ {lhs} = _sa }}"));
                    } else if omit_if_empty {
                        cg.line(&format!("if length(_t) > 0 {{ {lhs} = _t }}"));
                    } else {
                        cg.line(&format!("{lhs} = _t"));
                    }
                    cg.pop_indent();
                    if info.field_type == ContractFieldType::String {
                        cg.line(&format!("}} else if is_string({val_var}) {{"));
                        cg.push_indent();
                        cg.line(&format!("_s = string!({val_var})"));
                        if info.is_email {
                            emit_email_extract(cg, "_s");
                            cg.line(&format!(
                                "if match(_em, r'^[a-zA-Z0-9!#$%&*+/=?^_`{{|}}~.-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+$') {{ {lhs} = [_em] }}"
                            ));
                        } else if omit_if_empty {
                            cg.line(&format!("if _s != \"\" && _s != \"-\" {{ {lhs} = [_s] }}"));
                        } else {
                            cg.line(&format!("{lhs} = [_s]"));
                        }
                        cg.pop_indent();
                        if !info.is_email {
                            cg.line(&format!("}} else if is_integer({val_var}) {{"));
                            cg.push_indent();
                            cg.line(&format!("{lhs} = [to_string(int!({val_var}))]"));
                            cg.pop_indent();
                        }
                        cg.line("}");
                    } else {
                        cg.line(&format!(
                            "}} else if {val_var} != null && {val_var} != \"\" && {val_var} != \"-\" && {val_var} != {{}} {{"
                        ));
                        cg.push_indent();
                        cg.line(&format!("{lhs} = [{val_var}]"));
                        cg.pop_indent();
                        cg.line("}");
                    }
                }
            }
            return;
        }
    }

    // Port & PID range-validated integer fields (auto-coercing numeric strings too!)
    if is_port {
        let min_port = if omit_if_empty { 1 } else { 0 };
        match val_kind {
            VrlKind::Int => {
                cg.line(&format!(
                    "if {val_var} >= {min_port} && {val_var} <= 65535 {{ {lhs} = {val_var} }}"
                ));
            }
            VrlKind::OptInt => {
                cg.line(&format!("if is_integer({val_var}) {{"));
                cg.push_indent();
                cg.line(&format!("_t = int!({val_var})"));
                cg.line(&format!("if _t >= {min_port} && _t <= 65535 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("}");
            }
            VrlKind::String => {
                cg.line(&format!("_t, _err = to_int(strip_whitespace({val_var}))"));
                cg.line(&format!(
                    "if _err == null && _t >= {min_port} && _t <= 65535 {{ {lhs} = _t }}"
                ));
            }
            VrlKind::OptString => {
                cg.line(&format!("if is_string({val_var}) {{"));
                cg.push_indent();
                cg.line(&format!(
                    "_t, _err = to_int(strip_whitespace(string!({val_var})))"
                ));
                cg.line(&format!(
                    "if _err == null && _t >= {min_port} && _t <= 65535 {{ {lhs} = _t }}"
                ));
                cg.pop_indent();
                cg.line("}");
            }
            VrlKind::Any => {
                cg.line(&format!("if is_integer({val_var}) {{"));
                cg.push_indent();
                cg.line(&format!("_t = int!({val_var})"));
                cg.line(&format!("if _t >= {min_port} && _t <= 65535 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line(&format!("}} else if is_string({val_var}) {{"));
                cg.push_indent();
                cg.line(&format!(
                    "_t, _err = to_int(strip_whitespace(string!({val_var})))"
                ));
                cg.line(&format!(
                    "if _err == null && _t >= {min_port} && _t <= 65535 {{ {lhs} = _t }}"
                ));
                cg.pop_indent();
                cg.line("}");
            }
            _ => {}
        }
        return;
    }

    if is_pid {
        match val_kind {
            VrlKind::Int => {
                cg.line(&format!("if {val_var} >= 0 {{ {lhs} = {val_var} }}"));
            }
            VrlKind::OptInt => {
                cg.line(&format!("if is_integer({val_var}) {{"));
                cg.push_indent();
                cg.line(&format!("_t = int!({val_var})"));
                cg.line(&format!("if _t >= 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("}");
            }
            VrlKind::String => {
                emit_str_to_int(cg, val_var);
                cg.line(&format!("if _err == null && _t >= 0 {{ {lhs} = _t }}"));
            }
            VrlKind::OptString => {
                cg.line(&format!("if is_string({val_var}) {{"));
                cg.push_indent();
                emit_str_to_int(cg, &format!("string!({val_var})"));
                cg.line(&format!("if _err == null && _t >= 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("}");
            }
            VrlKind::Any => {
                cg.line(&format!("if is_integer({val_var}) {{"));
                cg.push_indent();
                cg.line(&format!("_t = int!({val_var})"));
                cg.line(&format!("if _t >= 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line(&format!("}} else if is_string({val_var}) {{"));
                cg.push_indent();
                emit_str_to_int(cg, &format!("string!({val_var})"));
                cg.line(&format!("if _err == null && _t >= 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("}");
            }
            _ => {}
        }
        return;
    }

    // NAN-6256: Never emit `risk_score <= 0` goose-eggs. Only set `risk_score` when the parsed
    // integer value is strictly positive (`> 0`); omit/skip otherwise.
    if is_risk_score {
        match val_kind {
            VrlKind::Int => {
                cg.line(&format!("if {val_var} > 0 {{ {lhs} = {val_var} }}"));
            }
            VrlKind::OptInt => {
                cg.line(&format!("if is_integer({val_var}) {{"));
                cg.push_indent();
                cg.line(&format!("_t = int!({val_var})"));
                cg.line(&format!("if _t > 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("}");
            }
            VrlKind::Float => {
                cg.line(&format!("_t = to_int({val_var})"));
                cg.line(&format!("if _t > 0 {{ {lhs} = _t }}"));
            }
            VrlKind::OptFloat => {
                cg.line(&format!("if is_float({val_var}) {{"));
                cg.push_indent();
                cg.line(&format!("_t = to_int(float!({val_var}))"));
                cg.line(&format!("if _t > 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("}");
            }
            VrlKind::String => {
                emit_str_to_int(cg, val_var);
                cg.line(&format!("if _err == null && _t > 0 {{ {lhs} = _t }}"));
            }
            VrlKind::OptString => {
                cg.line(&format!("if is_string({val_var}) {{"));
                cg.push_indent();
                emit_str_to_int(cg, &format!("string!({val_var})"));
                cg.line(&format!("if _err == null && _t > 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("}");
            }
            VrlKind::Any => {
                cg.line(&format!("_i_in = {val_var}"));
                cg.line("if is_array(_i_in) { _i_in = get!(array!(_i_in), [0]) }");
                cg.line("if is_integer(_i_in) {");
                cg.push_indent();
                cg.line("_t = int!(_i_in)");
                cg.line(&format!("if _t > 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("} else if is_float(_i_in) {");
                cg.push_indent();
                cg.line("_t = to_int(float!(_i_in))");
                cg.line(&format!("if _t > 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("} else if is_string(_i_in) {");
                cg.push_indent();
                emit_str_to_int(cg, "string!(_i_in)");
                cg.line(&format!("if _err == null && _t > 0 {{ {lhs} = _t }}"));
                cg.pop_indent();
                cg.line("}");
            }
            _ => {}
        }
        return;
    }

    // Contract-driven scalar type coercion: string_t / ip_t / hostname_t / uuid_t / email_t / url_t,
    // integer_t / long_t / timestamp_t, float_t, boolean_t.
    if let Some(info) = contract_info {
        match info.field_type {
            ContractFieldType::String => {
                let emit_str_assign = |cg: &mut Codegen<'_>, expr: &str| {
                    if info.is_email {
                        emit_email_extract(cg, expr);
                        if let Some(parent) = lhs.strip_suffix(".email_addr") {
                            cg.line(&format!(
                                "if match(_em, r'^[a-zA-Z0-9!#$%&*+/=?^_`{{|}}~.-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+$') {{ {lhs} = _em }} else if !exists({parent}.name) {{ {parent}.name = _em }}"
                            ));
                        } else {
                            cg.line(&format!(
                                "if match(_em, r'^[a-zA-Z0-9!#$%&*+/=?^_`{{|}}~.-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+$') {{ {lhs} = _em }}"
                            ));
                        }
                    } else if info.is_uuid {
                        cg.line(&format!(
                            "_uu = replace(strip_whitespace({expr}), r'^\\{{|\\}}$', \"\")"
                        ));
                        cg.line(&format!(
                            "if match(_uu, r'^[0-9a-fA-F]{{8}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{12}}$') {{ {lhs} = _uu }}"
                        ));
                    } else if info.is_ip {
                        cg.line(&format!(
                            "if is_ipv4({expr}) || is_ipv6({expr}) {{ {lhs} = {expr} }}"
                        ));
                    } else if info.is_mac {
                        // Netfilter 14-byte Ethernet header `MAC=dst(6):src(6):ethertype(2)`:
                        // extract dst (octets 0..6 = bytes 0..17) for `dst_endpoint.*` or src
                        // (octets 6..12 = bytes 18..35) otherwise; else require valid 6-byte MAC.
                        let is_dst_mac = full_path.starts_with("dst_endpoint.")
                            || full_path.contains(".dst_")
                            || full_path.contains("dest_");
                        let slice_args = if is_dst_mac { "0, 17" } else { "18, 35" };
                        cg.line(&format!(
                            "if match({expr}, r'^[0-9a-fA-F]{{2}}(:[0-9a-fA-F]{{2}}){{13}}$') {{ {lhs} = downcase(slice!({expr}, {slice_args})) }} else if match({expr}, r'^[0-9a-fA-F]{{2}}([:-][0-9a-fA-F]{{2}}){{5}}$') {{ {lhs} = {expr} }} else if match({expr}, r'^[0-9a-fA-F]{{12}}$') {{ _mh = downcase({expr}); {lhs} = slice!(_mh, 0, 2) + \":\" + slice!(_mh, 2, 4) + \":\" + slice!(_mh, 4, 6) + \":\" + slice!(_mh, 6, 8) + \":\" + slice!(_mh, 8, 10) + \":\" + slice!(_mh, 10, 12) }} else if match({expr}, r'^[0-9a-fA-F]{{4}}\\.[0-9a-fA-F]{{4}}\\.[0-9a-fA-F]{{4}}$') {{ _mh = downcase(replace({expr}, \".\", \"\")); {lhs} = slice!(_mh, 0, 2) + \":\" + slice!(_mh, 2, 4) + \":\" + slice!(_mh, 4, 6) + \":\" + slice!(_mh, 6, 8) + \":\" + slice!(_mh, 8, 10) + \":\" + slice!(_mh, 10, 12) }}"
                        ));
                    } else if full_path == "malware.name" && omit_if_empty {
                        cg.line(&format!(
                            "_mn_lc = downcase(strip_whitespace({expr})); if _mn_lc != \"\" && _mn_lc != \"-\" && _mn_lc != \"none\" && _mn_lc != \"n/a\" && _mn_lc != \"na\" && _mn_lc != \"null\" && _mn_lc != \"clean\" {{ {lhs} = {expr} }}"
                        ));
                    } else if full_path == "http_request.http_method" {
                        cg.line(&format!(
                            "_hm_u = upcase(strip_whitespace({expr})); if match(_hm_u, r'^(?:ACL|BASELINE-CONTROL|BIND|CHECKIN|CHECKOUT|CONNECT|COPY|DELETE|GET|HEAD|LABEL|LINK|LOCK|MERGE|MKACTIVITY|MKCALENDAR|MKCOL|MKREDIRECTREF|MKWORKSPACE|MOVE|OPTIONS|ORDERPATCH|PATCH|POST|PRI|PROPFIND|PROPPATCH|PUT|QUERY|REBIND|REPORT|SEARCH|TRACE|UNBIND|UNCHECKOUT|UNLINK|UNLOCK|UPDATE|UPDATEREDIRECTREF|VERSION-CONTROL)$') {{ {lhs} = _hm_u }}"
                        ));
                    } else {
                        cg.line(&format!("{lhs} = {expr}"));
                    }
                };
                match val_kind {
                    VrlKind::String => {
                        if omit_if_empty {
                            cg.line(&format!(
                                "if {val_var} != \"\" && {val_var} != \"-\" {{"
                            ));
                            cg.push_indent();
                            emit_str_assign(cg, val_var);
                            cg.pop_indent();
                            cg.line("}");
                        } else {
                            emit_str_assign(cg, val_var);
                        }
                    }
                    VrlKind::OptString => {
                        if omit_if_empty {
                            cg.line(&format!(
                                "if {val_var} != null && {val_var} != \"\" && {val_var} != \"-\" {{"
                            ));
                        } else {
                            cg.line(&format!("if {val_var} != null {{"));
                        }
                        cg.push_indent();
                        cg.line(&format!("_sv = string!({val_var})"));
                        emit_str_assign(cg, "_sv");
                        cg.pop_indent();
                        cg.line("}");
                    }
                    VrlKind::Int | VrlKind::Float | VrlKind::Bool => {
                        if !(info.is_email || info.is_uuid || info.is_ip || info.is_mac) {
                            cg.line(&format!("{lhs} = to_string({val_var})"));
                        }
                    }
                    VrlKind::OptInt | VrlKind::OptFloat | VrlKind::OptBool => {
                        if !(info.is_email || info.is_uuid || info.is_ip || info.is_mac) {
                            cg.line(&format!(
                                "if {val_var} != null {{ {lhs} = to_string({val_var}) }}"
                            ));
                        }
                    }
                    VrlKind::OptArray | VrlKind::OptStringArray => {}
                    VrlKind::Any => {
                        // Unwrap 1-element scalar arrays (e.g. `msg.header.subject = ["..."]` or wildcard `*` projections)
                        cg.line(&format!("_s_in = {val_var}"));
                        cg.line("if is_array(_s_in) { _s_in = get!(array!(_s_in), [0]) }");
                        cg.line("_s, _err = to_string(_s_in)");
                        if omit_if_empty {
                            cg.line("if _err == null && _s != \"\" && _s != \"-\" {");
                        } else {
                            cg.line("if _err == null {");
                        }
                        cg.push_indent();
                        emit_str_assign(cg, "_s");
                        cg.pop_indent();
                        cg.line("}");
                    }
                }
                return;
            }
            ContractFieldType::Integer => {
                match val_kind {
                    VrlKind::Int => cg.line(&format!("{lhs} = {val_var}")),
                    VrlKind::OptInt => {
                        cg.line(&format!("if {val_var} != null {{ {lhs} = {val_var} }}"));
                    }
                    VrlKind::Float => cg.line(&format!("{lhs} = to_int({val_var})")),
                    VrlKind::OptFloat => {
                        cg.line(&format!(
                            "if is_float({val_var}) {{ {lhs} = to_int(float!({val_var})) }}"
                        ));
                    }
                    VrlKind::String => {
                        emit_str_to_int(cg, val_var);
                        cg.line(&format!("if _err == null {{ {lhs} = _t }}"));
                    }
                    VrlKind::OptString => {
                        cg.line(&format!("if is_string({val_var}) {{"));
                        cg.push_indent();
                        emit_str_to_int(cg, &format!("string!({val_var})"));
                        cg.line(&format!("if _err == null {{ {lhs} = _t }}"));
                        cg.pop_indent();
                        cg.line("}");
                    }
                    VrlKind::Bool
                    | VrlKind::OptBool
                    | VrlKind::OptArray
                    | VrlKind::OptStringArray => {}
                    VrlKind::Any => {
                        cg.line(&format!("_i_in = {val_var}"));
                        cg.line("if is_array(_i_in) { _i_in = get!(array!(_i_in), [0]) }");
                        cg.line("if is_integer(_i_in) {");
                        cg.push_indent();
                        cg.line(&format!("{lhs} = int!(_i_in)"));
                        cg.pop_indent();
                        cg.line("} else if is_float(_i_in) {");
                        cg.push_indent();
                        cg.line(&format!("{lhs} = to_int(float!(_i_in))"));
                        cg.pop_indent();
                        cg.line("} else if is_string(_i_in) {");
                        cg.push_indent();
                        emit_str_to_int(cg, "string!(_i_in)");
                        cg.line(&format!("if _err == null {{ {lhs} = _t }}"));
                        cg.pop_indent();
                        cg.line("}");
                    }
                }
                return;
            }
            ContractFieldType::Float => {
                match val_kind {
                    VrlKind::Float | VrlKind::Int => cg.line(&format!("{lhs} = {val_var}")),
                    VrlKind::OptFloat | VrlKind::OptInt => {
                        cg.line(&format!("if {val_var} != null {{ {lhs} = {val_var} }}"));
                    }
                    VrlKind::String => {
                        cg.line(&format!("_t, _err = to_float(strip_whitespace({val_var}))"));
                        cg.line(&format!("if _err == null {{ {lhs} = _t }}"));
                    }
                    VrlKind::OptString => {
                        cg.line(&format!("if is_string({val_var}) {{"));
                        cg.push_indent();
                        cg.line(&format!(
                            "_t, _err = to_float(strip_whitespace(string!({val_var})))"
                        ));
                        cg.line(&format!("if _err == null {{ {lhs} = _t }}"));
                        cg.pop_indent();
                        cg.line("}");
                    }
                    VrlKind::Bool
                    | VrlKind::OptBool
                    | VrlKind::OptArray
                    | VrlKind::OptStringArray => {}
                    VrlKind::Any => {
                        cg.line(&format!("if is_float({val_var}) {{"));
                        cg.push_indent();
                        cg.line(&format!("{lhs} = float!({val_var})"));
                        cg.pop_indent();
                        cg.line(&format!("}} else if is_integer({val_var}) {{"));
                        cg.push_indent();
                        cg.line(&format!("{lhs} = to_float(int!({val_var}))"));
                        cg.pop_indent();
                        cg.line(&format!("}} else if is_string({val_var}) {{"));
                        cg.push_indent();
                        cg.line(&format!(
                            "_t, _err = to_float(strip_whitespace(string!({val_var})))"
                        ));
                        cg.line(&format!("if _err == null {{ {lhs} = _t }}"));
                        cg.pop_indent();
                        cg.line("}");
                    }
                }
                return;
            }
            ContractFieldType::Boolean => {
                match val_kind {
                    VrlKind::Bool => cg.line(&format!("{lhs} = {val_var}")),
                    VrlKind::OptBool => {
                        cg.line(&format!("if {val_var} != null {{ {lhs} = {val_var} }}"));
                    }
                    VrlKind::String => {
                        cg.line(&format!(
                            "_t, _err = to_bool(downcase(strip_whitespace({val_var})))"
                        ));
                        cg.line(&format!("if _err == null {{ {lhs} = _t }}"));
                    }
                    VrlKind::OptString => {
                        cg.line(&format!("if is_string({val_var}) {{"));
                        cg.push_indent();
                        cg.line(&format!(
                            "_t, _err = to_bool(downcase(strip_whitespace(string!({val_var}))))"
                        ));
                        cg.line(&format!("if _err == null {{ {lhs} = _t }}"));
                        cg.pop_indent();
                        cg.line("}");
                    }
                    VrlKind::Int => cg.line(&format!("{lhs} = ({val_var} != 0)")),
                    VrlKind::OptInt => {
                        cg.line(&format!(
                            "if is_integer({val_var}) {{ {lhs} = (int!({val_var}) != 0) }}"
                        ));
                    }
                    VrlKind::Float
                    | VrlKind::OptFloat
                    | VrlKind::OptArray
                    | VrlKind::OptStringArray => {}
                    VrlKind::Any => {
                        cg.line(&format!("if is_boolean({val_var}) {{"));
                        cg.push_indent();
                        cg.line(&format!("{lhs} = bool!({val_var})"));
                        cg.pop_indent();
                        cg.line(&format!("}} else if is_string({val_var}) {{"));
                        cg.push_indent();
                        cg.line(&format!(
                            "_t, _err = to_bool(downcase(strip_whitespace(string!({val_var}))))"
                        ));
                        cg.line(&format!("if _err == null {{ {lhs} = _t }}"));
                        cg.pop_indent();
                        cg.line(&format!("}} else if is_integer({val_var}) {{"));
                        cg.push_indent();
                        cg.line(&format!("{lhs} = (int!({val_var}) != 0)"));
                        cg.pop_indent();
                        cg.line("}");
                    }
                }
                return;
            }
            ContractFieldType::Object | ContractFieldType::Json => {}
        }
    }

    if !omit_if_empty {
        cg.line(&format!("if {val_var} != null {{ {lhs} = {val_var} }}"));
        return;
    }

    match val_kind {
        VrlKind::Int | VrlKind::Float | VrlKind::Bool => {
            cg.line(&format!("{lhs} = {val_var}"));
        }
        VrlKind::OptInt
        | VrlKind::OptFloat
        | VrlKind::OptBool
        | VrlKind::OptArray
        | VrlKind::OptStringArray => {
            cg.line(&format!("if {val_var} != null {{ {lhs} = {val_var} }}"));
        }
        VrlKind::String => {
            cg.line(&format!(
                "if {val_var} != \"\" && {val_var} != \"-\" {{ {lhs} = {val_var} }}"
            ));
        }
        VrlKind::OptString => {
            cg.line(&format!(
                "if {val_var} != null && {val_var} != \"\" && {val_var} != \"-\" {{ {lhs} = {val_var} }}"
            ));
        }
        VrlKind::Any => {
            cg.line(&format!(
                "if {val_var} != null && {val_var} != \"\" && {val_var} != \"-\" && {val_var} != [] && {val_var} != {{}} {{ {lhs} = {val_var} }}"
            ));
        }
    }
}

/// Unified, schema-driven OCSF object guard applied identically to BOTH `TargetNode::Object`
/// and expression-level `TransformOp::Object` / `TransformOp::ObjectArray` across all 201+ OCSF
/// objects under the strict 3-Tier Safety Boundary:
/// - **Tier 1 (SAFE generic taxonomy `0`-enums + lossless intra-object derivations)**:
///   Only when `{obj_var} != {}` (at least one dynamic field populated):
///   1. `file`: derive `name = basename(path)` from `path`, normalize `hashes` entries, default
///      `type_id = 1` when `name` is present.
///   2. `fingerprint`: infer `algorithm_id` (`1/2/3/4/0`) from `algorithm` or hex length iff `value` exists.
///   3. `user`: copy `email_addr -> name` when `name` is absent.
///   4. `finding_info` / `finding`: populate `uid = uuid_v4()` when absent.
///   5. `process`: lossless unknown-PID guard (`pid = 0`) iff `name` / `cmd_line` / `file` is present.
///   6. `module`: unknown `load_type_id = 0` when neither `load_type_id` nor `function_name` is set.
///   7. Generically auto-default ALL `rule.zero_enum_required_attrs` (`0` or `[0]`) from `OcsfContract`.
/// - **Tier 2 (MUST PRUNE `{obj_var} = {}`, never fabricate fake strings/codes)**:
///   Prune if ANY `non_defaultable_required_attrs` is missing, OR `at_least_one` has 0 present keys,
///   OR `just_one` has `!= 1` present keys.
fn emit_contract_object_guard(
    cg: &mut Codegen<'_>,
    class_uid: u32,
    path_prefix: &str,
    obj_var: &str,
) {
    // Top-level `metadata` is merged into the pre-populated `ocsf.metadata` envelope (which already
    // provides required `version` & `product`); guarding `_o0` before `merge()` would wipe all
    // extra `metadata.*` bindings (`log_name`, `logged_time`, `sequence`, `event_code`, etc.).
    // Nested `metadata.product` / `metadata.data_classification` still retain their own guards.
    if path_prefix == "metadata" {
        return;
    }
    let Some(rule) = cg.contract.object_rule_at_path(class_uid, path_prefix) else {
        return;
    };

    let has_special_derivation = matches!(
        rule.object_type.as_str(),
        "file"
            | "fingerprint"
            | "user"
            | "finding_info"
            | "finding"
            | "process"
            | "module"
            | "api"
            | "application"
    );
    let has_constraints = !rule.non_defaultable_required_attrs.is_empty()
        || !rule.at_least_one.is_empty()
        || !rule.just_one.is_empty()
        || !rule.zero_enum_required_attrs.is_empty();
    if !has_special_derivation && !has_constraints {
        return;
    }

    cg.line(&format!("if {obj_var} != {{}} {{"));
    cg.push_indent();

    // --- Step 1: Deterministic lossless intra-object derivations (keyed by OCSF object_type) ---
    match rule.object_type.as_str() {
        "file" => {
            cg.line(&format!(
                "if get!({obj_var}, [\"name\"]) == null && is_string(get!({obj_var}, [\"path\"])) {{"
            ));
            cg.push_indent();
            cg.line(&format!(
                "_fp_raw = replace(string!(get!({obj_var}, [\"path\"])), \"\\\\\", \"/\")"
            ));
            cg.line("_fp_trim = replace(_fp_raw, r'/+$', \"\")");
            cg.line("_fbn = split(_fp_trim, \"/\")");
            cg.line("_fbn_last = _fbn[-1]");
            cg.line(&format!(
                "if is_string(_fbn_last) && string!(_fbn_last) != \"\" {{ {obj_var} = set!({obj_var}, [\"name\"], string!(_fbn_last)) }} else if _fp_raw != \"\" {{ {obj_var} = set!({obj_var}, [\"name\"], _fp_raw) }}"
            ));
            cg.pop_indent();
            cg.line("}");
            // Normalize `file.hashes` entries (raw strings or fingerprint objects missing `algorithm_id`).
            cg.line(&format!(
                "_fh_raw = get!({obj_var}, [\"hashes\"]); if is_array(_fh_raw) {{"
            ));
            cg.push_indent();
            cg.line("_fh_norm = []");
            cg.line("for_each(array!(_fh_raw)) -> |_hi, _he| {");
            cg.push_indent();
            cg.line("if is_object(_he) {");
            cg.push_indent();
            cg.line("_ho = object!(_he)");
            cg.line("_hv = get!(_ho, [\"value\"])");
            cg.line("if is_string(_hv) && string!(_hv) != \"\" {");
            cg.push_indent();
            cg.line("if get!(_ho, [\"algorithm_id\"]) == null {");
            cg.push_indent();
            cg.line("_ha_v = get!(_ho, [\"algorithm\"])");
            cg.line("_ha = if is_string(_ha_v) { downcase(string!(_ha_v)) } else { \"\" }");
            cg.line("_hl = length(string!(_hv))");
            cg.line("_ho.algorithm_id = if contains(_ha, \"256\") { 3 } else if contains(_ha, \"512\") { 4 } else if contains(_ha, \"md5\") { 1 } else if contains(_ha, \"sha1\") || contains(_ha, \"sha-1\") { 2 } else if _hl == 64 { 3 } else if _hl == 32 { 1 } else if _hl == 40 { 2 } else if _hl == 128 { 4 } else { 0 }");
            cg.pop_indent();
            cg.line("}");
            cg.line("_fh_norm = push(_fh_norm, _ho)");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("} else if is_string(_he) && string!(_he) != \"\" {");
            cg.push_indent();
            cg.line("_hs = string!(_he)");
            cg.line("_hl = length(_hs)");
            cg.line("_hid = if _hl == 64 { 3 } else if _hl == 32 { 1 } else if _hl == 40 { 2 } else if _hl == 128 { 4 } else { 0 }");
            cg.line("_hnm = if _hid == 3 { \"SHA-256\" } else if _hid == 1 { \"MD5\" } else if _hid == 2 { \"SHA-1\" } else if _hid == 4 { \"SHA-512\" } else { \"Unknown\" }");
            cg.line("_fh_norm = push(_fh_norm, { \"algorithm_id\": _hid, \"algorithm\": _hnm, \"value\": _hs })");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line(&format!(
                "if length(_fh_norm) > 0 {{ {obj_var} = set!({obj_var}, [\"hashes\"], _fh_norm) }} else {{ {obj_var} = remove!({obj_var}, [\"hashes\"]) }}"
            ));
            cg.pop_indent();
            cg.line("}");
            cg.line(&format!(
                "if get!({obj_var}, [\"name\"]) != null && get!({obj_var}, [\"type_id\"]) == null {{ {obj_var} = set!({obj_var}, [\"type_id\"], 1) }}"
            ));
        }
        "fingerprint" => {
            cg.line(&format!(
                "if get!({obj_var}, [\"value\"]) != null && get!({obj_var}, [\"algorithm_id\"]) == null {{"
            ));
            cg.push_indent();
            cg.line(&format!("_ha_v = get!({obj_var}, [\"algorithm\"])"));
            cg.line("_ha = if is_string(_ha_v) { downcase(string!(_ha_v)) } else { \"\" }");
            cg.line(&format!("_hv_v = get!({obj_var}, [\"value\"])"));
            cg.line("_hl = if is_string(_hv_v) { length(string!(_hv_v)) } else { 0 }");
            cg.line("_ha_id = if contains(_ha, \"256\") { 3 } else if contains(_ha, \"512\") { 4 } else if contains(_ha, \"md5\") { 1 } else if contains(_ha, \"sha1\") || contains(_ha, \"sha-1\") { 2 } else if _hl == 64 { 3 } else if _hl == 32 { 1 } else if _hl == 40 { 2 } else if _hl == 128 { 4 } else { 0 }");
            cg.line(&format!(
                "{obj_var} = set!({obj_var}, [\"algorithm_id\"], _ha_id)"
            ));
            cg.pop_indent();
            cg.line("}");
        }
        "user" => {
            cg.line(&format!(
                "if get!({obj_var}, [\"name\"]) == null && get!({obj_var}, [\"email_addr\"]) != null {{ {obj_var} = set!({obj_var}, [\"name\"], get!({obj_var}, [\"email_addr\"])) }}"
            ));
        }
        "finding_info" | "finding" => {
            cg.line(&format!(
                "if get!({obj_var}, [\"uid\"]) == null {{ {obj_var} = set!({obj_var}, [\"uid\"], uuid_v4()) }}"
            ));
        }
        "process" => {
            cg.line(&format!(
                "if get!({obj_var}, [\"pid\"]) == null && get!({obj_var}, [\"uid\"]) == null && get!({obj_var}, [\"cpid\"]) == null && (get!({obj_var}, [\"name\"]) != null || get!({obj_var}, [\"cmd_line\"]) != null || get!({obj_var}, [\"file\"]) != null) {{ {obj_var} = set!({obj_var}, [\"pid\"], 0) }}"
            ));
        }
        "module" => {
            cg.line(&format!(
                "if get!({obj_var}, [\"load_type_id\"]) == null && get!({obj_var}, [\"function_name\"]) == null {{ {obj_var} = set!({obj_var}, [\"load_type_id\"], 0) }}"
            ));
        }
        "api" => {
            cg.line(&format!(
                "if get!({obj_var}, [\"operation\"]) == null {{ _api_op = if activity_name != \"\" {{ activity_name }} else {{ \"Unknown\" }}; {obj_var} = set!({obj_var}, [\"operation\"], _api_op) }}"
            ));
        }
        "application" if class_uid == 6002 => {
            cg.line(&format!(
                "if get!({obj_var}, [\"name\"]) == null && get!({obj_var}, [\"uid\"]) == null {{ _app_p = get!(., [\"metadata\", \"product\", \"name\"]); _app_n = if is_string(_app_p) && string!(_app_p) != \"\" {{ string!(_app_p) }} else {{ \"unknown\" }}; {obj_var} = set!({obj_var}, [\"name\"], _app_n) }}"
            ));
        }
        _ => {}
    }

    // --- Step 2: Tier-2 MUST-PRUNE checks (non-defaultable required attrs, at_least_one, just_one) ---
    // Emit flat single-condition checks and `for_each` for 3+ `at_least_one` keys instead of
    // deeply chained `&&`/`||` predicates to avoid VRL 0.39's exponential `Op` type-state check.
    for req_k in &rule.non_defaultable_required_attrs {
        cg.line(&format!(
            "if get!({obj_var}, [{}]) == null {{ {obj_var} = {{}} }}",
            vrl_quote_str(req_k)
        ));
    }
    if !rule.at_least_one.is_empty() {
        if rule.at_least_one.len() <= 2 {
            let alo_none = rule
                .at_least_one
                .iter()
                .map(|k| format!("get!({obj_var}, [{}]) == null", vrl_quote_str(k)))
                .collect::<Vec<_>>()
                .join(" && ");
            cg.line(&format!("if {alo_none} {{ {obj_var} = {{}} }}"));
        } else {
            let keys_arr = rule
                .at_least_one
                .iter()
                .map(|k| vrl_quote_str(k))
                .collect::<Vec<_>>()
                .join(", ");
            cg.line(&format!(
                "_alo_ok = false; for_each([{keys_arr}]) -> |_ai, _ak| {{ if get!({obj_var}, [_ak]) != null {{ _alo_ok = true }} }}; if !_alo_ok {{ {obj_var} = {{}} }}"
            ));
        }
    }
    if !rule.just_one.is_empty() {
        cg.line(&format!("if {obj_var} != {{}} {{"));
        cg.push_indent();
        cg.line("_jo = 0");
        for k in &rule.just_one {
            cg.line(&format!(
                "if get!({obj_var}, [{}]) != null {{ _jo = _jo + 1 }}",
                vrl_quote_str(k)
            ));
        }
        cg.line(&format!("if _jo != 1 {{ {obj_var} = {{}} }}"));
        cg.pop_indent();
        cg.line("}");
    }

    // --- Step 3: Tier-1 generic OcsfContract `0`-enum auto-defaults across all 201+ OCSF objects ---
    for (attr_name, is_array) in &rule.zero_enum_required_attrs {
        let qk = vrl_quote_str(attr_name);
        let default_lit = if *is_array { "[0]" } else { "0" };
        cg.line(&format!(
            "if {obj_var} != {{}} && get!({obj_var}, [{qk}]) == null {{ {obj_var} = set!({obj_var}, [{qk}], {default_lit}) }}"
        ));
    }

    cg.pop_indent();
    cg.line("}");
}

fn emit_base_event(
    cg: &mut Codegen<'_>,
    ir: &OcsfParserIr,
    include_unmapped: bool,
    use_hoisted_time: bool,
) {
    let q_ver = vrl_quote_str(&ir.ocsf_version);
    let q_src = vrl_quote_str(&ir.source_type);
    let prod = if ir.product_name.trim().is_empty() {
        ir.source_type.as_str()
    } else {
        ir.product_name.as_str()
    };
    let vend = if ir.vendor_name.trim().is_empty() {
        "Unknown"
    } else {
        ir.vendor_name.as_str()
    };
    let q_prod = vrl_quote_str(prod);
    let q_vend = vrl_quote_str(vend);

    cg.line(". = {");
    cg.push_indent();
    cg.line("\"class_uid\": 0,");
    cg.line("\"class_name\": \"Base Event\",");
    cg.line("\"category_uid\": 0,");
    cg.line("\"category_name\": \"Uncategorized\",");
    cg.line("\"activity_id\": 0,");
    cg.line("\"activity_name\": \"Unknown\",");
    cg.line("\"type_uid\": 0,");
    cg.line("\"severity_id\": 1,");
    cg.line("\"severity\": \"Informational\",");
    cg.line("\"status_id\": 0,");
    cg.line("\"status\": \"Unknown\",");
    if use_hoisted_time {
        cg.line("\"time\": _hoisted_time_ms,");
    } else {
        cg.line("\"time\": 0,");
    }
    cg.line("\"raw_data\": raw_log,");
    if include_unmapped {
        cg.line("\"unmapped\": p,");
    } else {
        cg.line("\"unmapped\": { \"parse_fallback\": true },");
    }
    cg.line("\"metadata\": {");
    cg.push_indent();
    cg.line(&format!("\"version\": {q_ver},"));
    cg.line("\"uid\": uuid_v4(),");
    cg.line(&format!("\"log_source\": {q_src},"));
    cg.line(&format!(
        "\"product\": {{ \"name\": {q_prod}, \"vendor_name\": {q_vend} }}"
    ));
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    if include_unmapped {
        if ir.framing.envelope == EnvelopeKind::SyslogPrefix {
            cg.line("del(.unmapped._syslog_ts)");
        }
        cg.line("del(.unmapped.parse_fallback); del(.unmapped.parse_error); del(.unmapped.parse_failure)");
        cg.line(".unmapped.parse_fallback = true");
    }
}

/// Emit O(1) VRL normalization on `disc_val: String` before route-table lookup and branch checks.
/// Semantics MUST stay 100% identical to [`DiscriminatorNormalize::apply`].
fn emit_discriminator_normalize(cg: &mut Codegen<'_>, norm: &DiscriminatorNormalize) {
    match norm {
        DiscriminatorNormalize::AfterDelimiter { delimiter } => {
            let qd = vrl_quote_str(delimiter);
            cg.line(&format!("_dn_parts = split(disc_val, {qd}, limit: 2)"));
            cg.line("if length(_dn_parts) == 2 && is_string(_dn_parts[1]) && string!(_dn_parts[1]) != \"\" { disc_val = string!(_dn_parts[1]) }");
        }
        DiscriminatorNormalize::AwsArnResource => {
            cg.line("_dn_arn = split(disc_val, \":\", limit: 6)");
            cg.line("if length(_dn_arn) == 6 && is_string(_dn_arn[0]) && string!(_dn_arn[0]) == \"arn\" && is_string(_dn_arn[2]) && string!(_dn_arn[2]) != \"\" && is_string(_dn_arn[5]) && string!(_dn_arn[5]) != \"\" {");
            cg.push_indent();
            cg.line("_dn_res = string!(_dn_arn[5])");
            cg.line("_dn_rp = split(_dn_res, r'[/:]', limit: 2)");
            cg.line("_dn_pfx = if length(_dn_rp) > 0 && is_string(_dn_rp[0]) && string!(_dn_rp[0]) != \"\" { string!(_dn_rp[0]) } else { _dn_res }");
            cg.line("disc_val = string!(_dn_arn[2]) + \":\" + _dn_pfx");
            cg.pop_indent();
            cg.line("}");
        }
        DiscriminatorNormalize::UrlPath => {
            let scheme_re = vrl_regex_lit(URL_SCHEME_AUTHORITY_REGEX);
            let id_re = vrl_regex_lit(URL_ID_SEGMENT_REGEX);
            cg.line(&format!(
                "if match(disc_val, {scheme_re}) || starts_with(disc_val, \"/\") {{"
            ));
            cg.push_indent();
            cg.line("_dn_h = split(disc_val, \"#\", limit: 2)");
            cg.line("_dn_u = if length(_dn_h) > 0 && is_string(_dn_h[0]) { string!(_dn_h[0]) } else { disc_val }");
            cg.line("_dn_q = split(_dn_u, \"?\", limit: 2)");
            cg.line("_dn_u = if length(_dn_q) > 0 && is_string(_dn_q[0]) { string!(_dn_q[0]) } else { _dn_u }");
            cg.line(&format!("if match(_dn_u, {scheme_re}) {{"));
            cg.push_indent();
            cg.line(&format!("_dn_u = replace(_dn_u, {scheme_re}, \"\")"));
            cg.line("if _dn_u == \"\" { _dn_u = \"/\" }");
            cg.pop_indent();
            cg.line("}");
            cg.line(&format!("_dn_u = replace(_dn_u, {id_re}, \"/{{id}}$1\")"));
            cg.line(&format!("_dn_u = replace(_dn_u, {id_re}, \"/{{id}}$1\")"));
            cg.line("disc_val = _dn_u");
            cg.pop_indent();
            cg.line("}");
        }
        DiscriminatorNormalize::LastSegment { delimiter } => {
            let qd = vrl_quote_str(delimiter);
            let trim_re = vrl_regex_lit(&format!("(?:{})+$", regex::escape(delimiter)));
            cg.line(&format!("_dn_trim = replace(disc_val, {trim_re}, \"\")"));
            cg.line("if _dn_trim != \"\" {");
            cg.push_indent();
            cg.line(&format!("_dn_parts = split(_dn_trim, {qd})"));
            cg.line("_dn_last = _dn_parts[-1]");
            cg.line("if is_string(_dn_last) && string!(_dn_last) != \"\" { disc_val = string!(_dn_last) }");
            cg.pop_indent();
            cg.line("}");
        }
    }
}

fn transform_uses_parse_timestamp(op: &TransformOp) -> bool {
    match op {
        TransformOp::ParseTimestamp { .. } => true,
        TransformOp::Path { .. }
        | TransformOp::Coalesce { .. }
        | TransformOp::Constant { .. }
        | TransformOp::KvArrayLookup { .. } => false,
        TransformOp::Concat { parts, .. } => parts.iter().any(transform_uses_parse_timestamp),
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            fields.values().any(transform_uses_parse_timestamp)
        }
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::HashEntryArray { input, .. } => transform_uses_parse_timestamp(input),
    }
}

fn ir_uses_ref_ts(ir: &OcsfParserIr) -> bool {
    ir.framing.envelope == EnvelopeKind::SyslogPrefix
        || ir.router.branches.iter().any(|b| {
        b.time.is_some()
            || b.bindings
                .iter()
                .any(|bind| bind.target_path == "time" || transform_uses_parse_timestamp(&bind.transform))
            || b.status
                .as_ref()
                .is_some_and(|st| transform_uses_parse_timestamp(&st.source))
            || b.severity_source
                .as_ref()
                .is_some_and(transform_uses_parse_timestamp)
            || matches!(&b.activity, ActivityRule::Mapped { source, .. } if transform_uses_parse_timestamp(source))
    })
}

/// Compile ONLY the Stage-3 wire framing prologue (envelope unwrap + inner wire format parse)
/// for `framing` as a standalone VRL 0.38 program that evaluates to the parsed `p` object (or
/// `null` when `parse_ok == false`). Used by Stage-1 `profiler.rs` so Stage-1 probing and Stage-3
/// VRL runtime framing execute the exact same VRL code with zero drift.
pub fn compile_framing_only_vrl(framing: &FramingSpec) -> String {
    let mut cg = Codegen::new(OcsfContract::global());
    emit_framing_body(&mut cg, framing);
    cg.line(". = if parse_ok { p } else { {} }");
    cg.line("if parse_ok { p } else { null }");
    cg.buf
}

fn emit_framing_preamble(cg: &mut Codegen<'_>, ir: &OcsfParserIr) {
    if ir_uses_ref_ts(ir) {
        cg.line("_ref_ts = now()");
        cg.line("if is_timestamp(.timestamp) {");
        cg.push_indent();
        cg.line("_ref_ts = timestamp!(.timestamp)");
        cg.pop_indent();
        cg.line("} else if is_string(.timestamp) {");
        cg.push_indent();
        cg.line("_rt, _rerr = parse_timestamp(string!(.timestamp), \"%+\")");
        cg.line("if _rerr == null { _ref_ts = _rt }");
        cg.pop_indent();
        cg.line("}");
    }
    emit_framing_body(cg, &ir.framing);
}

fn emit_framing_body(cg: &mut Codegen<'_>, framing: &FramingSpec) {
    cg.line("raw_log = \"\"");
    cg.line("if is_string(.message) {");
    cg.push_indent();
    cg.line("raw_log = string!(.message)");
    cg.pop_indent();
    cg.line("} else if .message != null {");
    cg.push_indent();
    cg.line("raw_log = encode_json(.message)");
    cg.pop_indent();
    cg.line("}");
    cg.line("work = replace(raw_log, \"\u{feff}\", \"\")");
    cg.line("p = {}");
    cg.line("parse_ok = false");

    let is_json = matches!(
        framing.format,
        DetectedFormat::Json | DetectedFormat::NativeOcsf | DetectedFormat::JsonOrKv
    );

    match framing.envelope {
        EnvelopeKind::None => {
            emit_inner_format_parse(cg, framing);
        }
        EnvelopeKind::SingleMessageJson => {
            cg.line("_env, _err = parse_json(work)");
            cg.line("if _err == null && is_object(_env) {");
            cg.push_indent();
            cg.line("_env_obj = object!(_env)");
            cg.line("_inner = get!(_env_obj, [\"logEvents\", 0, \"message\"])");
            cg.line("if !is_string(_inner) { _inner = get!(_env_obj, [\"event\", \"original\"]) }");
            cg.line("if !is_string(_inner) { _inner = get!(_env_obj, [\"_raw\"]) }");
            cg.line("if !is_string(_inner) { _inner = get!(_env_obj, [\"Message\"]) }");
            cg.line("if !is_string(_inner) && !is_object(_inner) { _inner = get!(_env_obj, [\"message\"]) }");
            cg.line("if !is_string(_inner) && !is_object(_inner) { _inner = get!(_env_obj, [\"payload\"]) }");
            cg.line("if !is_string(_inner) && !is_object(_inner) { _inner = get!(_env_obj, [\"log\"]) }");
            cg.line("if !is_string(_inner) && !is_object(_inner) { _inner = get!(_env_obj, [\"body\"]) }");
            cg.line("if !is_string(_inner) && !is_object(_inner) { _plog = get!(_env_obj, [\"properties\", \"log\"]); if is_string(_plog) && starts_with(strip_whitespace(string!(_plog)), \"{\") { _inner = _plog } }");
            cg.line("if !is_string(_inner) && !is_object(_inner) { _pmsg = get!(_env_obj, [\"properties\", \"message\"]); if is_string(_pmsg) && starts_with(strip_whitespace(string!(_pmsg)), \"{\") { _inner = _pmsg } }");
            cg.line("if is_string(_inner) {");
            cg.push_indent();
            cg.line("work = string!(_inner)");
            // Unwrap nested EventBridge `detail` when SNS `Message` carried an EventBridge JSON envelope.
            cg.line("if starts_with(strip_whitespace(work), \"{\") { _eb2, _eb2e = parse_json(work); if _eb2e == null && is_object(_eb2) { _eb2o = object!(_eb2); if (exists(_eb2o.\"detail-type\") || exists(_eb2o.source)) && is_object(get!(_eb2o, [\"detail\"])) { work = encode_json(get!(_eb2o, [\"detail\"])) } } }");
            cg.line("_cri, _cerr = parse_regex(work, r'^\\d{4}-\\d{2}-\\d{2}T\\S+\\s+(?:stdout|stderr)\\s+[FP]\\s+(?P<body>.*)$')");
            cg.line("if _cerr == null { _cbody = get!(_cri, [\"body\"]); if is_string(_cbody) { work = string!(_cbody) } }");
            emit_inner_format_parse(cg, framing);
            cg.line("if parse_ok {");
            cg.push_indent();
            cg.line("_emeta = {}");
            cg.line("if exists(_env_obj.host) { _emeta.host = _env_obj.host }");
            cg.line("if exists(_env_obj.kubernetes) { _emeta.kubernetes = _env_obj.kubernetes }");
            cg.line("if exists(_env_obj.collector) { _emeta.collector = _env_obj.collector }");
            cg.line("if _emeta != {} && !exists(p._envelope) { p._envelope = _emeta }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("} else if is_object(_inner) {");
            cg.push_indent();
            if is_json {
                cg.line("p = object!(_inner)");
                cg.line("parse_ok = true");
            } else {
                cg.line("work = encode_json(_inner)");
                emit_inner_format_parse(cg, framing);
            }
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
        }
        EnvelopeKind::AwsEventBridge => {
            cg.line("_env, _err = parse_json(work)");
            cg.line("if _err == null && is_object(_env) {");
            cg.push_indent();
            cg.line("_env_obj = object!(_env)");
            cg.line("_detail = get!(_env_obj, [\"detail\"])");
            cg.line("if is_object(_detail) {");
            cg.push_indent();
            if is_json {
                cg.line("p = object!(_detail)");
                cg.line("parse_ok = true");
            } else {
                cg.line("work = encode_json(_detail)");
                emit_inner_format_parse(cg, framing);
            }
            cg.pop_indent();
            cg.line("} else if is_string(_detail) {");
            cg.push_indent();
            cg.line("work = string!(_detail)");
            emit_inner_format_parse(cg, framing);
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            if is_json {
                cg.line("p = _env_obj");
                cg.line("parse_ok = true");
            } else {
                emit_inner_format_parse(cg, framing);
            }
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
        }
        EnvelopeKind::AzureEventHub => {
            cg.line("_env, _err = parse_json(work)");
            cg.line("if _err == null && is_object(_env) {");
            cg.push_indent();
            cg.line("_env_obj = object!(_env)");
            cg.line("_recs = get!(_env_obj, [\"records\"])");
            cg.line("if is_array(_recs) {");
            cg.push_indent();
            cg.line("_recs_arr = array!(_recs)");
            cg.line("if length(_recs_arr) > 0 {");
            cg.push_indent();
            cg.line("_first = _recs_arr[0]");
            cg.line("if is_object(_first) {");
            cg.push_indent();
            if is_json {
                cg.line("p = object!(_first)");
                cg.line("parse_ok = true");
            } else {
                cg.line("work = encode_json(_first)");
                emit_inner_format_parse(cg, framing);
            }
            cg.pop_indent();
            cg.line("} else if is_string(_first) {");
            cg.push_indent();
            cg.line("work = string!(_first)");
            emit_inner_format_parse(cg, framing);
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            if is_json {
                cg.line("p = _env_obj");
                cg.line("parse_ok = true");
            } else {
                emit_inner_format_parse(cg, framing);
            }
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
        }
        EnvelopeKind::SplunkHec => {
            cg.line("_env, _err = parse_json(work)");
            cg.line("if _err == null && is_object(_env) {");
            cg.push_indent();
            cg.line("_env_obj = object!(_env)");
            cg.line("_ev = get!(_env_obj, [\"event\"])");
            cg.line("if is_string(_ev) {");
            cg.push_indent();
            cg.line("work = string!(_ev)");
            emit_inner_format_parse(cg, framing);
            cg.pop_indent();
            cg.line("} else if is_object(_ev) {");
            cg.push_indent();
            if is_json {
                cg.line("p = object!(_ev)");
                cg.line("parse_ok = true");
            } else {
                cg.line("work = encode_json(_ev)");
                emit_inner_format_parse(cg, framing);
            }
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            if is_json {
                cg.line("p = _env_obj");
                cg.line("parse_ok = true");
            } else {
                emit_inner_format_parse(cg, framing);
            }
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
        }
        EnvelopeKind::SyslogPrefix => {
            cg.line("_syslog_ts = \"\"");
            // Peel double-wrapped syslog collector prefix (`2022-01-01 00:00:00 host :<11>Nov 14 ...`)
            cg.line("_dw, _dwe = parse_regex(work, r'^\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?\\s+\\S+\\s*:\\s*(?P<inner><\\d{1,3}>.*)$')");
            cg.line("if _dwe == null { _dwi = get!(_dw, [\"inner\"]); if is_string(_dwi) && string!(_dwi) != \"\" { work = string!(_dwi) } }");
            // CEF and LEEF inner parsers slice directly from `CEF:` / `LEEF:` so we must NOT run
            // the RFC3164 `[^:]+:` tag stripper (which would eat `CEF:` / `LEEF:` as an appname!).
            if !matches!(
                framing.format,
                DetectedFormat::Cef | DetectedFormat::Leef
            ) {
                cg.line("_sm, _err = parse_regex(work, r'^<\\d+>(?:1\\s+(?P<ts5424>\\d{4}-\\d{2}-\\d{2}T\\S+)\\s+\\S+\\s+\\S+\\s+\\S+\\s+\\S+\\s+(?:-\\s+|(?:\\[[^\\]]*\\])+\\s+)?|(?P<ts3164>[A-Z][a-z]{2}\\s+\\d+\\s+\\d{2}:\\d{2}:\\d{2})\\s+\\S+\\s+[^\\s:]+:\\s*)(?P<body>.*)$')");
                cg.line("if _err == null {");
                cg.push_indent();
                cg.line("_sts = get!(_sm, [\"ts5424\"])");
                cg.line("if !is_string(_sts) || string!(_sts) == \"\" { _sts = get!(_sm, [\"ts3164\"]) }");
                cg.line("if is_string(_sts) && string!(_sts) != \"\" { _syslog_ts = string!(_sts) }");
                cg.line("_sbody = get!(_sm, [\"body\"])");
                cg.line("if is_string(_sbody) { work = string!(_sbody) }");
                cg.pop_indent();
                cg.line("} else {");
                cg.push_indent();
                cg.line("_sm_noc, _err_noc = parse_regex(work, r'^<\\d+>(?P<ts3164>[A-Z][a-z]{2}\\s+\\d+\\s+\\d{2}:\\d{2}:\\d{2})\\s+\\S+\\s+(?P<body>(?:[0-9]+,|\\{|[A-Za-z_][A-Za-z0-9_.-]*=).*)$')");
                cg.line("if _err_noc == null {");
                cg.push_indent();
                cg.line("_sts_noc = get!(_sm_noc, [\"ts3164\"])");
                cg.line("if is_string(_sts_noc) && string!(_sts_noc) != \"\" { _syslog_ts = string!(_sts_noc) }");
                cg.line("_sb_noc = get!(_sm_noc, [\"body\"])");
                cg.line("if is_string(_sb_noc) { work = string!(_sb_noc) }");
                cg.pop_indent();
                cg.line("} else {");
                cg.push_indent();
                cg.line("_sm_ep, _err_ep = parse_regex(work, r'^<\\d+>1\\s+(?P<tsep>\\d{9,10}(?:\\.\\d+)?)\\s+\\S+\\s+[A-Za-z0-9_.-]+\\s+(?:[A-Za-z0-9_.-]+\\s+)?(?P<body>[A-Za-z_][A-Za-z0-9_.-]*=.*)$')");
                cg.line("if _err_ep == null {");
                cg.push_indent();
                cg.line("_sts_ep = get!(_sm_ep, [\"tsep\"])");
                cg.line("if is_string(_sts_ep) && string!(_sts_ep) != \"\" { _syslog_ts = string!(_sts_ep) }");
                cg.line("_sb_ep = get!(_sm_ep, [\"body\"])");
                cg.line("if is_string(_sb_ep) { work = string!(_sb_ep) }");
                cg.pop_indent();
                cg.line("} else {");
                cg.push_indent();
                cg.line("_sm2, _err2 = parse_regex(work, r'^<\\d+>\\s*(?P<body>.*)$')");
                cg.line("if _err2 == null {");
                cg.push_indent();
                cg.line("_sbody2 = get!(_sm2, [\"body\"])");
                cg.line("if is_string(_sbody2) { work = string!(_sbody2) }");
                cg.pop_indent();
                cg.line("} else {");
                cg.push_indent();
                cg.line("_cri, _cerr = parse_regex(work, r'^(?P<tscri>\\d{4}-\\d{2}-\\d{2}T\\S+)\\s+(?:stdout|stderr)\\s+[FP]\\s+(?P<body>.*)$')");
                cg.line("if _cerr == null { _cts = get!(_cri, [\"tscri\"]); if is_string(_cts) { _syslog_ts = string!(_cts) }; _cbody = get!(_cri, [\"body\"]); if is_string(_cbody) { work = string!(_cbody) } }");
                if is_json {
                    cg.line("_wtr = replace(strip_whitespace(work), r'\\s+\\[\\]$', \"\")");
                    cg.line("if !starts_with(_wtr, \"{\") && ends_with(_wtr, \"}\") { _tj, _tje = parse_regex(_wtr, r'^(?P<pre>.*?)[\\s:]+(?P<jb>\\{.*\\})$'); if _tje == null { _jbs = get!(_tj, [\"jb\"]); if is_string(_jbs) { _jchk, _jerr = parse_json(string!(_jbs)); if _jerr == null && is_object(_jchk) { work = string!(_jbs); _tpre = get!(_tj, [\"pre\"]); if is_string(_tpre) && _syslog_ts == \"\" { _pts, _ptse = parse_regex(string!(_tpre), r'(?P<ts>\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:[.,]\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?)'); if _ptse == null { _ptsv = get!(_pts, [\"ts\"]); if is_string(_ptsv) && string!(_ptsv) != \"\" { _syslog_ts = string!(_ptsv) } } } } } } }");
                }
                cg.pop_indent();
                cg.line("}");
                cg.pop_indent();
                cg.line("}");
                cg.pop_indent();
                cg.line("}");
                cg.pop_indent();
                cg.line("}");
            }
            if framing.format == DetectedFormat::Xml {
                cg.line("_xw = strip_whitespace(work)");
                cg.line("if !starts_with(_xw, \"<\") && contains(_xw, \"<\") { _xm, _xme = parse_regex(_xw, r'(?P<xml><\\?xml[\\s\\S]*$|<[A-Za-z_][\\s\\S]*$)'); if _xme == null { _xv = get!(_xm, [\"xml\"]); if is_string(_xv) && string!(_xv) != \"\" { work = string!(_xv) } } }");
            }
            emit_inner_format_parse(cg, framing);
            cg.line("if parse_ok && _syslog_ts != \"\" && get!(p, [\"_syslog_ts\"]) == null { p._syslog_ts = _syslog_ts }");
        }
    }
}

/// Shared forgiving Key-Value VRL parser used by BOTH `DetectedFormat::KeyValue` and
/// `DetectedFormat::JsonOrKv` (and compiled directly by Stage-1 `profiler.rs` via
/// `compile_framing_only_vrl` so Stage-1 and Stage-3 KV framing can never diverge).
fn emit_lenient_kv_parse(cg: &mut Codegen<'_>, framing: &FramingSpec) {
    cg.line("_kv_work = work");
    cg.line("_kv_extra = {}");
    cg.line("_aud, _aud_err = parse_regex(work, r'^(?:node=(?P<node>\\S+)\\s+)?(?:type=(?P<audit_type>[A-Za-z0-9_]+)\\s+)?msg=audit\\((?P<audit_ts>[^:)]+):(?P<audit_id>\\d+)\\)\\s*:\\s*(?P<rest>.+)$')");
    cg.line("if _aud_err == null {");
    cg.push_indent();
    cg.line("_an = get!(_aud, [\"node\"])");
    cg.line("if is_string(_an) && string!(_an) != \"\" { _kv_extra.node = string!(_an) }");
    cg.line("_at = get!(_aud, [\"audit_type\"])");
    cg.line("if is_string(_at) && string!(_at) != \"\" { _kv_extra.type = string!(_at) }");
    cg.line("_ats = get!(_aud, [\"audit_ts\"])");
    cg.line("if is_string(_ats) && string!(_ats) != \"\" { _kv_extra.timestamp = strip_whitespace(string!(_ats)) }");
    cg.line("_aid = get!(_aud, [\"audit_id\"])");
    cg.line("if is_string(_aid) && string!(_aid) != \"\" { _kv_extra.audit_id = string!(_aid) }");
    cg.line("_ar = get!(_aud, [\"rest\"])");
    cg.line("if is_string(_ar) && string!(_ar) != \"\" { _kv_work = string!(_ar) }");
    cg.pop_indent();
    cg.line("} else {");
    cg.push_indent();
    cg.line("_kv_pre, _kv_pre_err = parse_regex(work, r'^(?P<prefix>.*?)(?:^|\\s)(?P<rest>[A-Za-z_][A-Za-z0-9_.-]*=.*)$')");
    cg.line("if _kv_pre_err == null {");
    cg.push_indent();
    cg.line("_pre_s = get!(_kv_pre, [\"prefix\"])");
    cg.line("if is_string(_pre_s) {");
    cg.push_indent();
    cg.line("_pre_trim = strip_whitespace(string!(_pre_s))");
    cg.line("_kr = get!(_kv_pre, [\"rest\"])");
    cg.line("if length(_pre_trim) >= 8 && !contains(_pre_trim, \" - \") {");
    cg.push_indent();
    cg.line("_pts, _ptserr = parse_regex(_pre_trim, r'(?P<ts>\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:[.,]\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?|\\d{1,2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\\d{4}:\\d{2}:\\d{2}:\\d{2}(?:\\s+[+-]\\d{4})?|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?|\\b1[3-9]\\d{8}(?:\\.\\d+)?\\b)')");
    cg.line("if _ptserr == null {");
    cg.push_indent();
    cg.line("_ts_v = get!(_pts, [\"ts\"])");
    cg.line("if is_string(_ts_v) { _kv_extra.timestamp = string!(_ts_v) }");
    cg.line("if is_string(_kr) && string!(_kr) != \"\" { _kv_work = string!(_kr) }");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.line("if _kv_work == work && length(_pre_trim) > 0 && length(_pre_trim) <= 64 && !contains(_pre_trim, \" - \") && match(_pre_trim, r'^(?:(?:\\[[^\\]]+\\]\\s*)+|[A-Z][A-Z0-9_-]{1,24}\\s*[|:])$') {");
    cg.push_indent();
    cg.line("if is_string(_kr) && string!(_kr) != \"\" { _kv_work = string!(_kr) }");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    for rule in framing
        .regex_templates
        .iter()
        .filter(|r| r.name.starts_with("kv_strip_prefix_"))
    {
        cg.line(&format!(
            "if _kv_work == work {{ _dp, _dp_err = parse_regex(work, {}); if _dp_err == null {{ _dr = get!(_dp, [\"rest\"]); if is_string(_dr) && contains(string!(_dr), \"=\") {{ _kv_work = string!(_dr) }} }} }}",
            vrl_regex_lit(&rule.pattern)
        ));
    }
    // Normalize unquoted ` | ` delimiters while preserving literal ` | ` inside double- or single-quoted values.
    cg.line(r#"if contains(_kv_work, " | ") { _kv_work = replace_with(_kv_work, r'(?P<q>"(?:\\.|[^"\\])*"|=\x27(?:\\\\|\\\x27|[^\x27])*\x27)|\s+\|\s+', count: 512) -> |_pm| { if _pm.q != null { string!(_pm.q) } else { " " } } }"#);
    // Unwrap bracketed `Audit:[k=v, k2='v2']` (Splunk AuditLogger) or `<Title Prefix>: k=v` (Stealthwatch/Forescout).
    cg.line("_kvab, _kvabe = parse_regex(_kv_work, r'^(?:(?P<ts>\\d{2,4}[-/]\\d{2}[-/]\\d{2,4}\\s+\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:\\s+[+-]\\d{4})?)\\s+)?[^\\n]*?\\b[A-Za-z][A-Za-z0-9_.-]*:\\[(?P<inner>[^\\]]+)\\]\\s*$')");
    cg.line("if _kvabe == null && contains(string!(_kvab.inner), \"=\") { _ats2 = get!(_kvab, [\"ts\"]); if is_string(_ats2) && string!(_ats2) != \"\" { _kv_extra.timestamp = string!(_ats2) }; _kv_work = string!(_kvab.inner) }");
    cg.line("_kvti, _kvtie = parse_regex(_kv_work, r'^[A-Za-z][A-Za-z0-9 _-]{2,48}:\\s+(?P<rest>[A-Za-z_][A-Za-z0-9_.-]*=.*)$')");
    cg.line("if _kvtie == null { _kv_work = string!(_kvti.rest) }");
    // Peel common trailing prose clauses from KV streams (e.g. Meraki `request: GET https://...`,
    // `message: ...`, `pattern: allow all`), skipping matches that would split an open quoted value.
    cg.line("_kvrq, _kvrqe = parse_regex(_kv_work, r'^(?P<head>.+?)\\s+request:\\s+(?P<m>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\\s+(?P<u>\\S+)\\s*$')");
    cg.line("if _kvrqe == null {");
    cg.push_indent();
    cg.line(r#"_rq_chk = replace(replace(string!(_kvrq.head), r'"(?:\\.|[^"\\])*"', ""), r'=\x27(?:\\\\|\\\x27|[^\x27])*\x27', "=")"#);
    cg.line("if !contains(_rq_chk, \"=\\\"\") && !contains(_rq_chk, \"='\") { _kv_extra.http_method = string!(_kvrq.m); _kv_extra.url = string!(_kvrq.u); _kv_work = string!(_kvrq.head) }");
    cg.pop_indent();
    cg.line("}");
    cg.line("_kvms, _kvmse = parse_regex(_kv_work, r'^(?P<head>.+?)\\s+message:\\s+(?P<msg>.+)$')");
    cg.line("if _kvmse == null && contains(string!(_kvms.head), \"=\") {");
    cg.push_indent();
    cg.line(r#"_ms_chk = replace(replace(string!(_kvms.head), r'"(?:\\.|[^"\\])*"', ""), r'=\x27(?:\\\\|\\\x27|[^\x27])*\x27', "=")"#);
    cg.line("if !contains(_ms_chk, \"=\\\"\") && !contains(_ms_chk, \"='\") { _kv_extra.message = string!(_kvms.msg); _kv_work = string!(_kvms.head) }");
    cg.pop_indent();
    cg.line("}");
    cg.line("_kvpt, _kvpte = parse_regex(_kv_work, r'^(?P<head>.+?)\\s+pattern:\\s+(?P<pat>.+)$')");
    cg.line("if _kvpte == null && contains(string!(_kvpt.head), \"=\") {");
    cg.push_indent();
    cg.line(r#"_pt_chk = replace(replace(string!(_kvpt.head), r'"(?:\\.|[^"\\])*"', ""), r'=\x27(?:\\\\|\\\x27|[^\x27])*\x27', "=")"#);
    cg.line("if !contains(_pt_chk, \"=\\\"\") && !contains(_pt_chk, \"='\") { _kv_extra.action_pattern = string!(_kvpt.pat); _kv_work = string!(_kvpt.head) }");
    cg.pop_indent();
    cg.line("}");
    emit_kv_quote_and_delim_normalize(cg);
    cg.line("_parsed = {}; _err = null");
    cg.line("if _kv_pipe { _parsed, _err = parse_key_value(_kv_work, field_delimiter: \"|\") } else { _parsed, _err = parse_key_value(_kv_work) }");
    cg.line("_kv_clean = {}");
    cg.line("if _err == null {");
    cg.push_indent();
    cg.line(r#"_kv_nq = if contains(_kv_work, "\"") { replace(_kv_work, r'"(?:\\.|[^"\\])*"', "\"\"") } else { _kv_work }"#);
    cg.line("_kv_comma = match(_kv_nq, r'[A-Za-z0-9_.-]+=(?:\"[^\"]*\"|[^\\s,]+),\\s+[A-Za-z_][A-Za-z0-9_.-]*=')");
    cg.line("_kv_semi = match(_kv_nq, r'[A-Za-z0-9_.-]+=(?:\"[^\"]*\"|[^\\s;]+);\\s+[A-Za-z_][A-Za-z0-9_.-]*=')");
    cg.line("for_each(_parsed) -> |_kk, _kv| {");
    cg.push_indent();
    cg.line("if is_string(_kv) {");
    cg.push_indent();
    cg.line("_kvs = string!(_kv)");
    cg.line("if _kv_comma && ends_with(_kvs, \",\") { _kvs = slice!(_kvs, 0, -1) } else if _kv_semi && ends_with(_kvs, \";\") { _kvs = slice!(_kvs, 0, -1) }");
    cg.line("if starts_with(_kvs, \"\\\"\") && ends_with(_kvs, \"\\\"\") && length(_kvs) >= 2 { _kvs = replace(replace(slice!(_kvs, 1, -1), \"\\\\\\\"\", \"\\\"\"), \"\\\\\\\\\", \"\\\\\") }");
    cg.line("if starts_with(_kvs, \"<\") && ends_with(_kvs, \">\") && length(_kvs) >= 3 && !contains(_kvs, \" \") { _kvs = slice!(_kvs, 1, -1) }");
    cg.line("_kv_clean = set!(_kv_clean, [_kk], _kvs)");
    cg.pop_indent();
    cg.line("} else if !is_boolean(_kv) {");
    cg.push_indent();
    cg.line("_kv_clean = set!(_kv_clean, [_kk], _kv)");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.line("if _kv_extra != {} { if is_string(get!(_kv_extra, [\"timestamp\"])) && contains(string!(_kv_extra.timestamp), \":\") && is_string(get!(_kv_clean, [\"timestamp\"])) && !contains(string!(_kv_clean.timestamp), \":\") { _kv_clean.timestamp = _kv_extra.timestamp }; _kv_clean = merge(_kv_extra, _kv_clean) }");
    // Parse strictly allowlisted single-quoted nested-KV container payloads separately and merge
    // UNDER `_kv_clean` (`merge(_np_clean, _kv_clean)`) so inner keys can ONLY backfill absent
    // top-level keys and can NEVER overwrite or hijack top-level `src`/`dst`/`action`/`user`.
    cg.line("if length(_kv_nested) > 0 {");
    cg.push_indent();
    cg.line("_kv_nstr = join(_kv_nested, \" \")");
    cg.line("if contains(_kv_nstr, \"\\\\\") {");
    cg.push_indent();
    cg.line("_kvn_prot = replace(replace(_kv_nstr, \"\\\\\\\\\", \"__NANO_ESC_BS__\"), \"\\\\\\\"\", \"__NANO_ESC_Q__\")");
    cg.line(r#"_kvn_prot = replace_with(_kvn_prot, r'"[^"]*"') -> |_nqm| { if contains(_nqm.string, "\\") { replace(_nqm.string, "\\", "\\\\") } else { _nqm.string } }"#);
    cg.line("_kv_nstr = replace(replace(_kvn_prot, \"__NANO_ESC_Q__\", \"\\\\\\\"\"), \"__NANO_ESC_BS__\", \"\\\\\\\\\")");
    cg.pop_indent();
    cg.line("}");
    cg.line("_np, _nerr = parse_key_value(_kv_nstr)");
    cg.line("if _nerr == null {");
    cg.push_indent();
    cg.line("_np_clean = {}");
    cg.line("for_each(_np) -> |_nk, _nv| {");
    cg.push_indent();
    cg.line("if is_string(_nv) {");
    cg.push_indent();
    cg.line("_nvs = string!(_nv)");
    cg.line("if starts_with(_nvs, \"\\\"\") && ends_with(_nvs, \"\\\"\") && length(_nvs) >= 2 { _nvs = replace(replace(slice!(_nvs, 1, -1), \"\\\\\\\"\", \"\\\"\"), \"\\\\\\\\\", \"\\\\\") }");
    cg.line("if starts_with(_nvs, \"<\") && ends_with(_nvs, \">\") && length(_nvs) >= 3 && !contains(_nvs, \" \") { _nvs = slice!(_nvs, 1, -1) }");
    cg.line("_np_clean = set!(_np_clean, [_nk], _nvs)");
    cg.pop_indent();
    cg.line("} else if !is_boolean(_nv) {");
    cg.push_indent();
    cg.line("_np_clean = set!(_np_clean, [_nk], _nv)");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.line("_kv_clean = merge(_np_clean, _kv_clean)");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.line("if length(keys(_kv_clean)) > 0 {");
    cg.push_indent();
    cg.line("p = _kv_clean");
    cg.line("parse_ok = true");
    cg.pop_indent();
    cg.line("}");
}

/// Normalize single-quoted KV values (strictly allowlisted container keys with genuine nested
/// `key=val` payloads are extracted into `_kv_nested` so they never overwrite top-level keys,
/// while all other single-quoted values have embedded quotes/backslashes safely escaped),
/// bracketed values with spaces, double-quoted backslashes (O(n) single-pass), and trailing
/// `,`/`;` delimiters after closing double quotes.
fn emit_kv_quote_and_delim_normalize(cg: &mut Codegen<'_>) {
    cg.line("_kv_pipe = !contains(_kv_work, \" | \") && contains(_kv_work, \"|\") && match(_kv_work, r'^[A-Za-z_][A-Za-z0-9_.-]*=[^|]*\\|[A-Za-z_][A-Za-z0-9_.-]*=')");
    cg.line("_kv_nested = []");
    // Generic single-quoted KV handler with STRICT container-key allowlist (prevents attacker-
    // controlled fields like `ua`, `user`, `referer`, `url`, `cmd`, `note`, `cookie` from ever
    // injecting or hijacking top-level security fields). Double-quoted values are skipped verbatim.
    cg.line("if contains(_kv_work, \"='\") {");
    cg.push_indent();
    cg.line(r#"_kv_work = replace_with(_kv_work, r'(?P<dq>"(?:\\.|[^"\\])*")|(?P<pre>^|[\s,;|])(?P<k>[A-Za-z_][A-Za-z0-9_.-]*)=\x27(?P<v>(?:\\\\|\\\x27|[^\x27])*)\x27', count: 512) -> |_sqm| {"#);
    cg.push_indent();
    cg.line("if _sqm.dq != null {");
    cg.push_indent();
    cg.line("string!(_sqm.dq)");
    cg.pop_indent();
    cg.line("} else {");
    cg.push_indent();
    cg.line("_sqp = string!(_sqm.pre)");
    cg.line("_sqk = string!(_sqm.k)");
    cg.line("_sqv = string!(_sqm.v)");
    cg.line("_sqt = strip_whitespace(_sqv)");
    cg.line("_sqkl = downcase(_sqk)");
    cg.line("_sq_unwrap = false");
    cg.line("if !_kv_pipe && contains(_sqt, \"=\") && includes([\"msg\", \"message\", \"payload\", \"data\", \"detail\", \"details\", \"body\", \"audit\", \"event_data\", \"extra\", \"raw\", \"log\", \"text\", \"meta\", \"attrs\"], _sqkl) {");
    cg.push_indent();
    cg.line(r#"if match(_sqt, r'^[A-Za-z_][A-Za-z0-9_.-]{0,47}=(?:"(?:\\.|[^"\\])*"|[^=\s"\x27,;](?:[^\s"\x27]*[^\s"\x27,;])?)(?:\s+[A-Za-z_][A-Za-z0-9_.-]{0,47}=(?:"(?:\\.|[^"\\])*"|[^=\s"\x27,;](?:[^\s"\x27]*[^\s"\x27,;])?))+$') {"#);
    cg.push_indent();
    cg.line("_sq_unwrap = true");
    cg.pop_indent();
    cg.line(r#"} else if match(_sqt, r'^[A-Za-z_][A-Za-z0-9_.-]{0,47}=(?:"(?:\\.|[^"\\])*"|[^=\s"\x27,;&](?:[^\s"\x27=&]*[^\s"\x27,;&=])?)$') {"#);
    cg.push_indent();
    cg.line("_sq_unwrap = true");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.line("if _sq_unwrap {");
    cg.push_indent();
    cg.line("_squ = _sqt");
    cg.line("if contains(_squ, \"\\\\'\") {");
    cg.push_indent();
    cg.line("_squ = replace(_squ, \"\\\\\\\\\", \"__NANO_SQ_BS__\")");
    cg.line("_squ = replace(_squ, \"\\\\'\", \"'\")");
    cg.line("_squ = replace(_squ, \"__NANO_SQ_BS__\", \"\\\\\\\\\")");
    cg.pop_indent();
    cg.line("}");
    cg.line("_kv_nested = push(_kv_nested, _squ)");
    cg.line("_sqp");
    cg.pop_indent();
    cg.line("} else if !contains(_sqv, \"\\\\\") {");
    cg.push_indent();
    cg.line("_sqe = if contains(_sqv, \"\\\"\") { replace(_sqv, \"\\\"\", \"\\\\\\\"\") } else { _sqv }");
    cg.line("_sqp + _sqk + \"=\\\"\" + _sqe + \"\\\"\"");
    cg.pop_indent();
    cg.line("} else {");
    cg.push_indent();
    cg.line("_sqe = replace(_sqv, \"\\\\\\\\\", \"__NANO_SQ_BS__\")");
    cg.line("_sqe = replace(_sqe, \"\\\\'\", \"'\")");
    cg.line("_sqe = replace(_sqe, \"\\\\\\\"\", \"__NANO_SQ_EQ__\")");
    cg.line("_sqe = replace(_sqe, \"\\\\\", \"\\\\\\\\\")");
    cg.line("_sqe = replace(_sqe, \"\\\"\", \"\\\\\\\"\")");
    cg.line("_sqe = replace(_sqe, \"__NANO_SQ_EQ__\", \"\\\\\\\"\")");
    cg.line("_sqe = replace(_sqe, \"__NANO_SQ_BS__\", \"\\\\\\\\\")");
    cg.line("_sqp + _sqk + \"=\\\"\" + _sqe + \"\\\"\"");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    // Quote bracketed KV values containing spaces (e.g. `tags=["web", "prod"]`, `time=[22/Dec/2026:10:15:30 +0000]`)
    // without touching IPv6 `[addr]:port` or double-quoted strings.
    cg.line("if !_kv_pipe && contains(_kv_work, \"=[\") {");
    cg.push_indent();
    cg.line(r#"_kv_work = replace_with(_kv_work, r'(?P<dq>="(?:\\.|[^"\\])*")|(?P<pre>^|[\s,;|])(?P<k>[A-Za-z_][A-Za-z0-9_.-]*)=\[(?P<bv>[^\[\]]*\s[^\[\]]*)\]', count: 512) -> |_brm| {"#);
    cg.push_indent();
    cg.line("if _brm.dq != null {");
    cg.push_indent();
    cg.line("string!(_brm.dq)");
    cg.pop_indent();
    cg.line("} else {");
    cg.push_indent();
    cg.line("_brp = string!(_brm.pre)");
    cg.line("_brk = string!(_brm.k)");
    cg.line("_brv = string!(_brm.bv)");
    cg.line("if !contains(_brv, \"\\\\\") {");
    cg.push_indent();
    cg.line("_bre = if contains(_brv, \"\\\"\") { replace(_brv, \"\\\"\", \"\\\\\\\"\") } else { _brv }");
    cg.line("_brp + _brk + \"=\\\"[\" + _bre + \"]\\\"\"");
    cg.pop_indent();
    cg.line("} else {");
    cg.push_indent();
    cg.line("_bre = replace(_brv, \"\\\\\\\\\", \"__NANO_BR_BS__\")");
    cg.line("_bre = replace(_bre, \"\\\\\\\"\", \"__NANO_BR_EQ__\")");
    cg.line("_bre = replace(_bre, \"\\\\\", \"\\\\\\\\\")");
    cg.line("_bre = replace(_bre, \"\\\"\", \"\\\\\\\"\")");
    cg.line("_bre = replace(_bre, \"__NANO_BR_EQ__\", \"\\\\\\\"\")");
    cg.line("_bre = replace(_bre, \"__NANO_BR_BS__\", \"\\\\\\\\\")");
    cg.line("_brp + _brk + \"=\\\"[\" + _bre + \"]\\\"\"");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    // Protect already-escaped `\\` before `\"` so a trailing escaped backslash (`"C:\\dir\\"`)
    // never masquerades as an escaped closing quote and lone `\` inside `"..."` is doubled in
    // strictly O(n) single-pass linear time (never quadratic `for_each` + `push` cloning).
    cg.line("if contains(_kv_work, \"\\\\\") {");
    cg.push_indent();
    cg.line("_kv_prot = replace(_kv_work, \"\\\\\\\\\", \"__NANO_ESC_BS__\")");
    cg.line("_kv_prot = replace(_kv_prot, \"\\\\\\\"\", \"__NANO_ESC_Q__\")");
    cg.line("if contains(_kv_prot, \"\\\"\") && contains(_kv_prot, \"\\\\\") {");
    cg.push_indent();
    cg.line(r#"_kv_prot = replace_with(_kv_prot, r'"[^"]*"') -> |_qm| { if contains(_qm.string, "\\") { replace(_qm.string, "\\", "\\\\") } else { _qm.string } }"#);
    cg.pop_indent();
    cg.line("}");
    cg.line("_kv_work = replace(replace(_kv_prot, \"__NANO_ESC_Q__\", \"\\\\\\\"\"), \"__NANO_ESC_BS__\", \"\\\\\\\\\")");
    cg.pop_indent();
    cg.line("}");
    // Strip `,` / `;` separators immediately following a double-quoted value before the next `key=`
    // so `parse_key_value` (space-delimited) keeps quoted values with embedded spaces intact.
    cg.line("if !_kv_pipe && (contains(_kv_work, \"\\\",\") || contains(_kv_work, \"\\\";\")) {");
    cg.push_indent();
    cg.line(r#"_kv_work = replace_with(_kv_work, r'(?P<dq>"(?:\\.|[^"\\])*")(?:(?P<sep>[,;])(?P<next>\s*[A-Za-z_][A-Za-z0-9_.-]*=))?', count: 512) -> |_qm| {"#);
    cg.push_indent();
    cg.line("if _qm.sep != null { string!(_qm.dq) + \" \" + strip_whitespace(string!(_qm.next)) } else { _qm.string }");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
}

const SYSLOG_DELIM_DATA_CELL_RE: &str = concat!(
    r"^(?:",
    r"(?i:-?\d+(?:\.\d+)?(?:e[+-]?\d+)?)",
    r"|\d{1,3}(?:\.\d{1,3}){3}",
    r"|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}",
    r"|[0-9a-fA-F:]*::[0-9a-fA-F:.]*",
    r"|\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}|\s+(?:UTC|GMT))?",
    r"|\d{2}/\d{2}/\d{4},?\s+\d{1,2}:\d{2}:\d{2}(?:\.\d+)?(?:\s+[APap][Mm])?(?:\s+(?:UTC|GMT))?",
    r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s+(?:UTC|GMT))?",
    r"|(?i:(?:https?|ftp|wss?)://\S+)",
    r"|(?i:tcp|udp|icmp|icmpv6|http|https|tls|ssl|dns|ssh|rdp|smb|ftp|smtp|imap|pop3|ldap|ldaps|kerberos|ntp|snmp|gre|esp|ah|sctp|quic|ipv4|ipv6)",
    r"|(?i:allow|allowed|permit|permitted|accept|accepted|pass|passed|success|succeeded|ok|block|blocked|deny|denied|drop|dropped|reject|rejected|fail|failed|failure|error|audit success|audit failure|quarantined|alert)",
    r")$"
);

fn emit_syslog_delimited_unpack(
    cg: &mut Codegen<'_>,
    cols_var: &str,
    pfx: &str,
    check_first_cell_prose: bool,
) {
    let data_var = format!("_{pfx}_data");
    let ne_var = format!("_{pfx}_ne");
    let words_var = format!("_{pfx}_words");
    let c0w_var = format!("_{pfx}_c0w");
    let idx_var = format!("_{pfx}_i");
    let val_var = format!("_{pfx}_v");
    let trim_var = format!("_{pfx}_vs");
    let key_var = format!("_{pfx}_k");
    cg.line(&format!("{data_var} = 0"));
    cg.line(&format!("{ne_var} = 0"));
    cg.line(&format!("{words_var} = 0"));
    if check_first_cell_prose {
        cg.line(&format!("{c0w_var} = 0"));
    }
    cg.line(&format!("for_each({cols_var}) -> |{idx_var}, {val_var}| {{"));
    cg.push_indent();
    cg.line(&format!("{trim_var} = strip_whitespace({val_var})"));
    if check_first_cell_prose {
        cg.line(&format!(
            "if {idx_var} == 0 && {trim_var} != \"\" {{ {c0w_var} = length(split({trim_var}, r'\\s+')) }}"
        ));
    }
    cg.line(&format!("if {trim_var} != \"\" && {trim_var} != \"-\" {{"));
    cg.push_indent();
    cg.line(&format!("{ne_var} = {ne_var} + 1"));
    cg.line(&format!(
        "{words_var} = {words_var} + length(split({trim_var}, r'\\s+'))"
    ));
    cg.line(&format!(
        "if match({trim_var}, r'{SYSLOG_DELIM_DATA_CELL_RE}') {{ {data_var} = {data_var} + 1 }}"
    ));
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    let cond = if check_first_cell_prose {
        format!(
            "if {data_var} >= 2 && {ne_var} >= 2 && {words_var} <= {ne_var} * 5 && {c0w_var} <= 6 {{"
        )
    } else {
        format!("if {data_var} >= 2 && {ne_var} >= 2 && {words_var} <= {ne_var} * 5 {{")
    };
    cg.line(&cond);
    cg.push_indent();
    cg.line(&format!(
        "for_each({cols_var}) -> |{idx_var}, {val_var}| {{ {trim_var} = strip_whitespace({val_var}); if {trim_var} != \"\" && {trim_var} != \"-\" {{ {key_var} = \"col_\" + to_string({idx_var}); if get!(p, [{key_var}]) == null {{ p = set!(p, [{key_var}], {trim_var}) }} }} }}"
    ));
    cg.line("_sk_done = true");
    cg.pop_indent();
    cg.line("}");
}

fn emit_inner_format_parse(cg: &mut Codegen<'_>, framing: &FramingSpec) {
    match &framing.format {
        DetectedFormat::Json | DetectedFormat::NativeOcsf => {
            cg.line("_parsed, _err = parse_json(work)");
            cg.line("if _err != null && starts_with(work, \"{\") {");
            cg.push_indent();
            cg.line("_dirty_json = replace(work, r':\\s*(?:-|NaN|-?Infinity)(\\s*[,}\\]])', \":null$1\")");
            cg.line("if _dirty_json != work { _parsed, _err = parse_json(_dirty_json) }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if _err == null && is_object(_parsed) {");
            cg.push_indent();
            cg.line("p = object!(_parsed)");
            cg.line("for_each(p) -> |_jk, _jv| { if is_string(_jv) && _jk != \"RawData\" && _jk != \"raw_data\" && _jk != \"raw\" && _jk != \"original\" && _jk != \"raw_event\" && _jk != \"rawEvent\" && downcase(_jk) != \"description\" && downcase(_jk) != \"description_s\" { _js = strip_whitespace(string!(_jv)); if starts_with(_js, \"{\") && ends_with(_js, \"}\") { _jp, _je = parse_json(_js); if _je == null && is_object(_jp) && length(object!(_jp)) > 0 { p = set!(p, [_jk], _jp) } } } }");
            cg.line("if get!(p, [\"id.orig_h\"]) == null { _dc = 0; for_each(p) -> |_dk, _dv| { if contains(_dk, \".\") && !contains(_dk, \" \") { _dc = _dc + 1 } }; if _dc >= 4 { _uf = {}; for_each(p) -> |_uk, _uv| { if contains(_uk, \".\") && !contains(_uk, \" \") { _utry, _uerr = set(_uf, split(_uk, \".\"), _uv); if _uerr == null { _uf = _utry } else { _uf = set!(_uf, [_uk], _uv) } } else if get!(_uf, [_uk]) == null { _uf = set!(_uf, [_uk], _uv) } }; p = _uf } }");
            cg.line("for_each(p) -> |_pk, _pv| { if is_object(_pv) { _po = object!(_pv); _pdc = 0; for_each(_po) -> |_sk, _sv| { if contains(_sk, \".\") && !contains(_sk, \" \") { _pdc = _pdc + 1 } }; if _pdc >= 3 { _suf = {}; for_each(_po) -> |_sk, _sv| { if contains(_sk, \".\") && !contains(_sk, \" \") { _st, _se = set(_suf, split(_sk, \".\"), _sv); if _se == null { _suf = _st } else { _suf = set!(_suf, [_sk], _sv) } } else if get!(_suf, [_sk]) == null { _suf = set!(_suf, [_sk], _sv) } }; p = set!(p, [_pk], _suf) } else { for_each(_po) -> |_sk2, _sv2| { if is_object(_sv2) { _po2 = object!(_sv2); _pdc2 = 0; for_each(_po2) -> |_s2k, _s2v| { if contains(_s2k, \".\") && !contains(_s2k, \" \") { _pdc2 = _pdc2 + 1 } }; if _pdc2 >= 3 { _suf2 = {}; for_each(_po2) -> |_s2k, _s2v| { if contains(_s2k, \".\") && !contains(_s2k, \" \") { _st2, _se2 = set(_suf2, split(_s2k, \".\"), _s2v); if _se2 == null { _suf2 = _st2 } else { _suf2 = set!(_suf2, [_s2k], _s2v) } } else if get!(_suf2, [_s2k]) == null { _suf2 = set!(_suf2, [_s2k], _s2v) } }; p = set!(p, [_pk, _sk2], _suf2) } } } } } }");
            cg.line("_nsgt = get!(p, [\"properties\", \"flows\", 0, \"flows\", 0, \"flowTuples\", 0]); if !is_string(_nsgt) { _nsgt = get!(p, [\"flowRecords\", \"flows\", 0, \"flowGroups\", 0, \"flowTuples\", 0]) }; if is_string(_nsgt) { _np = split(string!(_nsgt), \",\"); if length(_np) >= 8 && (is_ipv4(string!(_np[1])) || is_ipv6(string!(_np[1]))) && (is_ipv4(string!(_np[2])) || is_ipv6(string!(_np[2]))) { if get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_np[1]) }; if get!(p, [\"dst_ip\"]) == null { p.dst_ip = string!(_np[2]) }; if string!(_np[3]) != \"\" && get!(p, [\"src_port\"]) == null { p.src_port = string!(_np[3]) }; if string!(_np[4]) != \"\" && get!(p, [\"dst_port\"]) == null { p.dst_port = string!(_np[4]) }; if string!(_np[5]) != \"\" && get!(p, [\"protocol\"]) == null { p.protocol = if string!(_np[5]) == \"T\" || string!(_np[5]) == \"6\" { \"TCP\" } else if string!(_np[5]) == \"U\" || string!(_np[5]) == \"17\" { \"UDP\" } else if string!(_np[5]) == \"1\" { \"ICMP\" } else { string!(_np[5]) } }; if string!(_np[6]) != \"\" && get!(p, [\"direction\"]) == null { p.direction = if string!(_np[6]) == \"I\" { \"Inbound\" } else if string!(_np[6]) == \"O\" { \"Outbound\" } else { string!(_np[6]) } }; if string!(_np[7]) != \"\" && get!(p, [\"action\"]) == null { p.action = if string!(_np[7]) == \"A\" { \"Allow\" } else if string!(_np[7]) == \"D\" { \"Deny\" } else if string!(_np[7]) == \"B\" { \"Begin\" } else if string!(_np[7]) == \"C\" { \"Continuing\" } else if string!(_np[7]) == \"E\" { \"End\" } else { string!(_np[7]) } }; if length(_np) >= 13 { if string!(_np[9]) != \"\" && get!(p, [\"packets_out\"]) == null { p.packets_out = string!(_np[9]) }; if string!(_np[10]) != \"\" && get!(p, [\"bytes_out\"]) == null { p.bytes_out = string!(_np[10]) }; if string!(_np[11]) != \"\" && get!(p, [\"packets_in\"]) == null { p.packets_in = string!(_np[11]) }; if string!(_np[12]) != \"\" && get!(p, [\"bytes_in\"]) == null { p.bytes_in = string!(_np[12]) } } } }");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("}");
        }
        DetectedFormat::JsonOrKv => {
            cg.line("_parsed, _err = parse_json(work)");
            cg.line("if _err != null && starts_with(work, \"{\") {");
            cg.push_indent();
            cg.line("_dirty_json = replace(work, r':\\s*(?:-|NaN|-?Infinity)(\\s*[,}\\]])', \":null$1\")");
            cg.line("if _dirty_json != work { _parsed, _err = parse_json(_dirty_json) }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if _err == null && is_object(_parsed) {");
            cg.push_indent();
            cg.line("p = object!(_parsed)");
            cg.line("for_each(p) -> |_jk, _jv| { if is_string(_jv) && _jk != \"RawData\" && _jk != \"raw_data\" && _jk != \"raw\" && _jk != \"original\" && _jk != \"raw_event\" && _jk != \"rawEvent\" && downcase(_jk) != \"description\" && downcase(_jk) != \"description_s\" { _js = strip_whitespace(string!(_jv)); if starts_with(_js, \"{\") && ends_with(_js, \"}\") { _jp, _je = parse_json(_js); if _je == null && is_object(_jp) && length(object!(_jp)) > 0 { p = set!(p, [_jk], _jp) } } } }");
            cg.line("if get!(p, [\"id.orig_h\"]) == null { _dc = 0; for_each(p) -> |_dk, _dv| { if contains(_dk, \".\") && !contains(_dk, \" \") { _dc = _dc + 1 } }; if _dc >= 4 { _uf = {}; for_each(p) -> |_uk, _uv| { if contains(_uk, \".\") && !contains(_uk, \" \") { _utry, _uerr = set(_uf, split(_uk, \".\"), _uv); if _uerr == null { _uf = _utry } else { _uf = set!(_uf, [_uk], _uv) } } else if get!(_uf, [_uk]) == null { _uf = set!(_uf, [_uk], _uv) } }; p = _uf } }");
            cg.line("for_each(p) -> |_pk, _pv| { if is_object(_pv) { _po = object!(_pv); _pdc = 0; for_each(_po) -> |_sk, _sv| { if contains(_sk, \".\") && !contains(_sk, \" \") { _pdc = _pdc + 1 } }; if _pdc >= 3 { _suf = {}; for_each(_po) -> |_sk, _sv| { if contains(_sk, \".\") && !contains(_sk, \" \") { _st, _se = set(_suf, split(_sk, \".\"), _sv); if _se == null { _suf = _st } else { _suf = set!(_suf, [_sk], _sv) } } else if get!(_suf, [_sk]) == null { _suf = set!(_suf, [_sk], _sv) } }; p = set!(p, [_pk], _suf) } else { for_each(_po) -> |_sk2, _sv2| { if is_object(_sv2) { _po2 = object!(_sv2); _pdc2 = 0; for_each(_po2) -> |_s2k, _s2v| { if contains(_s2k, \".\") && !contains(_s2k, \" \") { _pdc2 = _pdc2 + 1 } }; if _pdc2 >= 3 { _suf2 = {}; for_each(_po2) -> |_s2k, _s2v| { if contains(_s2k, \".\") && !contains(_s2k, \" \") { _st2, _se2 = set(_suf2, split(_s2k, \".\"), _s2v); if _se2 == null { _suf2 = _st2 } else { _suf2 = set!(_suf2, [_s2k], _s2v) } } else if get!(_suf2, [_s2k]) == null { _suf2 = set!(_suf2, [_s2k], _s2v) } }; p = set!(p, [_pk, _sk2], _suf2) } } } } } }");
            cg.line("_nsgt = get!(p, [\"properties\", \"flows\", 0, \"flows\", 0, \"flowTuples\", 0]); if !is_string(_nsgt) { _nsgt = get!(p, [\"flowRecords\", \"flows\", 0, \"flowGroups\", 0, \"flowTuples\", 0]) }; if is_string(_nsgt) { _np = split(string!(_nsgt), \",\"); if length(_np) >= 8 && (is_ipv4(string!(_np[1])) || is_ipv6(string!(_np[1]))) && (is_ipv4(string!(_np[2])) || is_ipv6(string!(_np[2]))) { if get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_np[1]) }; if get!(p, [\"dst_ip\"]) == null { p.dst_ip = string!(_np[2]) }; if string!(_np[3]) != \"\" && get!(p, [\"src_port\"]) == null { p.src_port = string!(_np[3]) }; if string!(_np[4]) != \"\" && get!(p, [\"dst_port\"]) == null { p.dst_port = string!(_np[4]) }; if string!(_np[5]) != \"\" && get!(p, [\"protocol\"]) == null { p.protocol = if string!(_np[5]) == \"T\" || string!(_np[5]) == \"6\" { \"TCP\" } else if string!(_np[5]) == \"U\" || string!(_np[5]) == \"17\" { \"UDP\" } else if string!(_np[5]) == \"1\" { \"ICMP\" } else { string!(_np[5]) } }; if string!(_np[6]) != \"\" && get!(p, [\"direction\"]) == null { p.direction = if string!(_np[6]) == \"I\" { \"Inbound\" } else if string!(_np[6]) == \"O\" { \"Outbound\" } else { string!(_np[6]) } }; if string!(_np[7]) != \"\" && get!(p, [\"action\"]) == null { p.action = if string!(_np[7]) == \"A\" { \"Allow\" } else if string!(_np[7]) == \"D\" { \"Deny\" } else if string!(_np[7]) == \"B\" { \"Begin\" } else if string!(_np[7]) == \"C\" { \"Continuing\" } else if string!(_np[7]) == \"E\" { \"End\" } else { string!(_np[7]) } }; if length(_np) >= 13 { if string!(_np[9]) != \"\" && get!(p, [\"packets_out\"]) == null { p.packets_out = string!(_np[9]) }; if string!(_np[10]) != \"\" && get!(p, [\"bytes_out\"]) == null { p.bytes_out = string!(_np[10]) }; if string!(_np[11]) != \"\" && get!(p, [\"packets_in\"]) == null { p.packets_in = string!(_np[11]) }; if string!(_np[12]) != \"\" && get!(p, [\"bytes_in\"]) == null { p.bytes_in = string!(_np[12]) } } } }");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("} else if contains(work, \"=\") {");
            cg.push_indent();
            emit_lenient_kv_parse(cg, framing);
            cg.pop_indent();
            cg.line("}");
        }
        DetectedFormat::Xml => {
            cg.line("_parsed, _err = parse_xml(work)");
            cg.line("if _err == null && is_object(_parsed) { p = object!(_parsed); parse_ok = true }");
        }
        DetectedFormat::ApacheCombined => {
            cg.line("_parsed, _err = parse_apache_log(work, \"combined\")");
            cg.line("if _err == null { p = _parsed; parse_ok = true }");
        }
        DetectedFormat::ApacheCommon => {
            cg.line("_parsed, _err = parse_apache_log(work, \"common\")");
            cg.line("if _err == null { p = _parsed; parse_ok = true }");
        }
        DetectedFormat::ApacheError => {
            cg.line("_parsed, _err = parse_apache_log(work, \"error\")");
            cg.line("if _err == null {");
            cg.push_indent();
            cg.line("p = _parsed");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line("_am, _aerr = parse_regex(work, r'^\\[(?P<timestamp>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?\\s+\\d{4}|\\d{2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\\d{4}:\\d{2}:\\d{2}:\\d{2}\\s+[+-]\\d{4})\\]\\s+\\[(?:(?P<module>[A-Za-z0-9_.-]*):)?(?P<severity>[A-Za-z0-9_]+)\\](?:\\s+\\[pid\\s+(?P<pid>\\d+)(?::tid\\s+(?P<tid>\\d+))?\\])?(?:\\s+(?P<os_err>\\(\\d+\\)[^\\[\\n]+?))?(?:\\s+\\[client\\s+(?P<client>[^\\]]+)\\])?(?:\\s+\\[client\\s+[^\\]]+\\])*(?:\\s+(?P<message>.*))?$')");
            cg.line("if _aerr == null {");
            cg.push_indent();
            cg.line("_ap = {}");
            cg.line("_ats = get!(_am, [\"timestamp\"])");
            cg.line("if is_string(_ats) && string!(_ats) != \"\" { _ap.timestamp = string!(_ats) }");
            cg.line("_amod = get!(_am, [\"module\"])");
            cg.line("if is_string(_amod) && string!(_amod) != \"\" { _ap.module = string!(_amod) }");
            cg.line("_asev = get!(_am, [\"severity\"])");
            cg.line("if is_string(_asev) && string!(_asev) != \"\" { _ap.severity = string!(_asev) }");
            cg.line("_apid = get!(_am, [\"pid\"])");
            cg.line("if is_string(_apid) && string!(_apid) != \"\" { _pi, _perr = to_int(string!(_apid)); _ap.pid = if _perr == null { _pi } else { string!(_apid) } }");
            cg.line("_atid = get!(_am, [\"tid\"])");
            cg.line("if is_string(_atid) && string!(_atid) != \"\" { _ti, _terr = to_int(string!(_atid)); _ap.tid = if _terr == null { _ti } else { string!(_atid) } }");
            cg.line("_acli = get!(_am, [\"client\"])");
            cg.line("if is_string(_acli) && string!(_acli) != \"\" {");
            cg.push_indent();
            cg.line("_cs = strip_whitespace(string!(_acli))");
            cg.line("if is_ipv4(_cs) || is_ipv6(_cs) {");
            cg.push_indent();
            cg.line("_ap.client = _cs");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line("_cm, _cerr = parse_regex(_cs, r'^(?:\\[(?P<v6>[^\\]]+)\\]|(?P<h>.+)):(?P<p>\\d+)$')");
            cg.line("if _cerr == null {");
            cg.push_indent();
            cg.line("_ch = get!(_cm, [\"v6\"])");
            cg.line("if !is_string(_ch) || string!(_ch) == \"\" { _ch = get!(_cm, [\"h\"]) }");
            cg.line("_cp = get!(_cm, [\"p\"])");
            cg.line("if is_string(_ch) && (is_ipv4(string!(_ch)) || is_ipv6(string!(_ch))) {");
            cg.push_indent();
            cg.line("_split_ok = false");
            cg.line("if is_string(_cp) { _cpi, _cperr = to_int(string!(_cp)); if _cperr == null && _cpi >= 0 && _cpi <= 65535 { _ap.client = string!(_ch); _ap.port = _cpi; _split_ok = true } }");
            cg.line("if !_split_ok { _ap.client = _cs }");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line("_ap.client = _cs");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line("_ap.client = _cs");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("_amsg = get!(_am, [\"message\"])");
            cg.line("_aos = get!(_am, [\"os_err\"])");
            cg.line("if is_string(_amsg) && string!(_amsg) != \"\" {");
            cg.push_indent();
            cg.line("_ap.message = if is_string(_aos) && string!(_aos) != \"\" { strip_whitespace(string!(_aos)) + \" \" + string!(_amsg) } else { string!(_amsg) }");
            cg.pop_indent();
            cg.line("} else if is_string(_aos) && string!(_aos) != \"\" {");
            cg.push_indent();
            cg.line("_ap.message = strip_whitespace(string!(_aos))");
            cg.pop_indent();
            cg.line("}");
            cg.line("p = _ap");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // Extract bracketed `[key "val"]` attributes (e.g. ModSecurity / Apache module brackets)
            // without overwriting existing Apache header fields.
            cg.line("if parse_ok {");
            cg.push_indent();
            cg.line("_bmsg = get!(p, [\"message\"])");
            cg.line("if is_string(_bmsg) && contains(string!(_bmsg), \"[\") {");
            cg.push_indent();
            cg.line("_bms, _berr = parse_regex_all(string!(_bmsg), r'\\[(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,47})\\s+\"(?P<v>(?:\\\\.|[^\"\\\\])*)\"\\]')");
            cg.line("if _berr == null {");
            cg.push_indent();
            cg.line("for_each(_bms) -> |_bi, _bm| {");
            cg.push_indent();
            cg.line("_bk = get!(_bm, [\"k\"])");
            cg.line("_bv = get!(_bm, [\"v\"])");
            cg.line("if is_string(_bk) && is_string(_bv) { _bks = string!(_bk); if get!(p, [_bks]) == null { p = set!(p, [_bks], string!(_bv)) } }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
        }
        DetectedFormat::NginxCombined => {
            cg.line("_parsed, _err = parse_nginx_log(work, \"combined\")");
            cg.line("if _err == null { p = _parsed; parse_ok = true }");
        }
        DetectedFormat::Syslog => {
            // 1. VMware double-timestamp syslog (`May  9 17:31:14 relay 2025-05-09T17:29:25Z host app[pid]: msg`)
            cg.line("_vmw, _vmw_err = parse_regex(work, r'^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}\\s+(?P<relay>\\S+)\\s+(?P<timestamp>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2}))\\s+(?P<hostname>\\S+)\\s+(?:(?P<appname>[A-Za-z0-9_.\\-/]+)(?:\\[(?P<procid>\\d+)\\])?:\\s+)?(?P<message>.+)$')");
            cg.line("if _vmw_err == null {");
            cg.push_indent();
            cg.line("_sp = {}");
            cg.line("for_each(_vmw) -> |_sk, _sv| { if is_string(_sv) && string!(_sv) != \"\" { _sp = set!(_sp, [_sk], string!(_sv)) } }");
            cg.line("p = _sp");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            // 2. Standard RFC5424/RFC3164 syslog + SD-ELEMENTS flattening
            cg.line("_parsed, _err = parse_syslog(work)");
            cg.line("if _err == null {");
            cg.push_indent();
            cg.line("_sd_flat = {}");
            cg.line("_sd_clean = {}");
            cg.line("for_each(_parsed) -> |_sk, _sv| {");
            cg.push_indent();
            cg.line("if is_object(_sv) {");
            cg.push_indent();
            cg.line("for_each(object!(_sv)) -> |_sdk, _sdv| {");
            cg.push_indent();
            cg.line("_nk = replace(_sdk, \"-\", \"_\")");
            cg.line("if _nk != \"\" && get!(_sd_flat, [_nk]) == null { _sd_flat = set!(_sd_flat, [_nk], _sdv) }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line("_sd_clean = set!(_sd_clean, [_sk], _sv)");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("p = merge(_sd_flat, _sd_clean)");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            // 2b. RFC5424 Structured Data fallback when APP-NAME contains whitespace (`<PRI>1 TS HOST APP ... MSGID [id@pen k="v" ...]`).
            cg.line("_sdf, _sdf_err = parse_regex(work, r'^<\\d+>\\d+\\s+(?P<timestamp>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2}))\\s+(?P<hostname>\\S+)\\s+(?P<appname>\\S+)(?:\\s+\\S+){0,6}?\\s+(?P<msgid>[A-Za-z0-9_.-]+)\\s+\\[(?P<sd_id>[^\\]\\s]+@\\d+)\\s+(?P<sd_body>[^\\]]+)\\](?:\\s*(?P<message>.*))?$')");
            cg.line("if _sdf_err == null {");
            cg.push_indent();
            cg.line("_sp = {}");
            cg.line("for_each([\"timestamp\", \"hostname\", \"appname\", \"msgid\", \"message\"]) -> |_si, _sk| { _sv = get!(_sdf, [_sk]); if is_string(_sv) && strip_whitespace(string!(_sv)) != \"\" { _sp = set!(_sp, [_sk], strip_whitespace(string!(_sv))) } }");
            cg.line("_sdb = get!(_sdf, [\"sd_body\"])");
            cg.line("if is_string(_sdb) { _sdkvs, _sdke = parse_regex_all(string!(_sdb), r'(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,47})=\"(?P<v>(?:\\\\.|[^\"\\\\])*)\"'); if _sdke == null { for_each(_sdkvs) -> |_ki, _km| { _kk = get!(_km, [\"k\"]); _kv = get!(_km, [\"v\"]); if is_string(_kk) && is_string(_kv) { _kks = replace(string!(_kk), \"-\", \"_\"); _kvs = replace(replace(string!(_kv), \"\\\\\\\"\", \"\\\"\"), \"\\\\\\\\\", \"\\\\\"); if _kvs != \"\" && get!(_sp, [_kks]) == null { _sp = set!(_sp, [_kks], _kvs) } } } } }");
            cg.line("p = _sp");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            // 3. Headerless ISO-8601/RFC3339 syslog (`2024-12-31T06:56:17+01:00 host app: msg`)
            cg.line("_iso, _iso_err = parse_regex(work, r'^(?P<timestamp>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2}))\\s+(?P<hostname>[A-Za-z0-9_.\\-:]+)\\s+(?:(?P<appname>[A-Za-z0-9_.\\-/]+)(?:\\[(?P<procid>\\d+)\\])?:\\s+)?(?P<message>.+)$')");
            cg.line("if _iso_err == null {");
            cg.push_indent();
            cg.line("_ih = get!(_iso, [\"hostname\"])");
            cg.line("if is_string(_ih) && !contains(string!(_ih), \"=\") {");
            cg.push_indent();
            cg.line("_sp = {}");
            cg.line("for_each(_iso) -> |_sk, _sv| { if is_string(_sv) && string!(_sv) != \"\" { _sp = set!(_sp, [_sk], string!(_sv)) } }");
            cg.line("p = _sp");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // Extract inline KV pairs from syslog `message` when >= 3 valid pairs appear
            // (mirrors `profiler::enrich_syslog_inline_kv` without overwriting syslog headers):
            // 1. Colon-quoted KV (`key:"value"`, e.g. Check Point RFC 5424 `[action:"Drop"; src:"..."; ...]`)
            // 2. Standard `key=val` KV (e.g. Dovecot/Asterisk)
            cg.line("if parse_ok {");
            cg.push_indent();
            cg.line("_smsg = get!(p, [\"message\"])");
            cg.line("_sk_done = false");
            cg.line("_csrc = if is_string(_smsg) && (contains(string!(_smsg), \":\\\"\") || contains(string!(_smsg), \":[\")) { string!(_smsg) } else if contains(work, \":\\\"\") || contains(work, \":[\") { work } else { \"\" }");
            cg.line("if _csrc != \"\" {");
            cg.push_indent();
            cg.line("_ckvs, _ckerr = parse_regex_all(_csrc, r'(?:^|[\\[\\s;,])(?P<k>[A-Za-z_][A-Za-z0-9_.$-]{0,47}):(?:\\[\\d+\\])?\\s*\"(?P<qv>(?:\\\\.|[^\"\\\\])*)\"')");
            cg.line("if _ckerr == null && length(_ckvs) >= 3 {");
            cg.push_indent();
            cg.line("_ck_acc = {}");
            cg.line("for_each(_ckvs) -> |_cki, _ckm| {");
            cg.push_indent();
            cg.line("_ckk = get!(_ckm, [\"k\"])");
            cg.line("_ckq = get!(_ckm, [\"qv\"])");
            cg.line("if is_string(_ckk) && string!(_ckk) != \"\" && is_string(_ckq) {");
            cg.push_indent();
            cg.line("_ckks = replace(string!(_ckk), \"$\", \"_\")");
            cg.line("_ckv = replace(replace(string!(_ckq), \"\\\\\\\"\", \"\\\"\"), \"\\\\\\\\\", \"\\\\\")");
            cg.line("if _ckv != \"\" && get!(_ck_acc, [_ckks]) == null { _ck_acc = set!(_ck_acc, [_ckks], _ckv) }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if length(keys(_ck_acc)) >= 3 {");
            cg.push_indent();
            cg.line("for_each(_ck_acc) -> |_fk, _fv| { if get!(p, [_fk]) == null { p = set!(p, [_fk], _fv) } }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 1b. Universal MTA / Postfix / Sendmail embedded KV + SMTP envelope extractor inside syslog.
            cg.line("if !_sk_done && is_string(_smsg) {");
            cg.push_indent();
            cg.line("_smsg_mta = strip_whitespace(string!(_smsg))");
            cg.line("if contains(_smsg_mta, \"from=<\") || contains(_smsg_mta, \"to=<\") || contains(_smsg_mta, \"relay=\") || contains(_smsg_mta, \"nrcpt\") || starts_with(_smsg_mta, \"connect from \") || (contains(_smsg_mta, \"client=\") && contains(_smsg_mta, \"[\")) {");
            cg.push_indent();
            cg.line("_mta_hit = false");
            cg.line("_mq, _mqerr = parse_regex(_smsg_mta, r'^(?P<qid>[A-Za-z0-9]{6,16}):\\s+')");
            cg.line("if _mqerr == null { _mqs = get!(_mq, [\"qid\"]); if is_string(_mqs) && downcase(string!(_mqs)) != \"noqueue\" && get!(p, [\"queue_id\"]) == null { p.queue_id = string!(_mqs); _mta_hit = true } }");
            cg.line("_mkvs, _mkerr = parse_regex_all(_smsg_mta, r'(?:^|[\\s,;])(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,47})=(?:\"(?P<qv>(?:\\\\.|[^\"\\\\])*)\"|(?P<uv>[^\\s,;]+))')");
            cg.line("if _mkerr == null { for_each(_mkvs) -> |_mi, _mm| { _mk = get!(_mm, [\"k\"]); _mqv = get!(_mm, [\"qv\"]); _muv = get!(_mm, [\"uv\"]); if is_string(_mk) && string!(_mk) != \"\" { _mks = string!(_mk); _mv = if is_string(_mqv) { replace(replace(string!(_mqv), \"\\\\\\\"\", \"\\\"\"), \"\\\\\\\\\", \"\\\\\") } else if is_string(_muv) { _u = replace(string!(_muv), r'[,;]+$', \"\"); if starts_with(_u, \"<\") && ends_with(_u, \">\") && length(_u) >= 3 && !contains(_u, \" \") { slice!(_u, 1, -1) } else { _u } } else { \"\" }; if _mv != \"\" && get!(p, [_mks]) == null { p = set!(p, [_mks], _mv); _mta_hit = true } } } }");
            cg.line("_msrc, _msrcerr = parse_regex(_smsg_mta, r'(?:connect from |from |client=)(?P<sh>[^\\s\\[]+)\\[(?P<sip>[0-9a-fA-F.:]+)\\]')");
            cg.line("if _msrcerr == null { _msip = get!(_msrc, [\"sip\"]); if is_string(_msip) && get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_msip); _mta_hit = true }; _msh = get!(_msrc, [\"sh\"]); if is_string(_msh) { _mshs = string!(_msh); if downcase(_mshs) != \"unknown\" && !is_ipv4(_mshs) && !is_ipv6(_mshs) && get!(p, [\"src_hostname\"]) == null { p.src_hostname = _mshs; _mta_hit = true } } }");
            cg.line("_mrel, _mrelerr = parse_regex(_smsg_mta, r'relay=(?P<rh>[^\\s\\[]+)\\s*\\[(?P<rip>[0-9a-fA-F.:]+)\\](?::(?P<rport>\\d+))?')");
            cg.line("if _mrelerr == null { _mrip = get!(_mrel, [\"rip\"]); if is_string(_mrip) && get!(p, [\"dst_ip\"]) == null { p.dst_ip = string!(_mrip); _mta_hit = true }; _mrp = get!(_mrel, [\"rport\"]); if is_string(_mrp) && string!(_mrp) != \"\" && get!(p, [\"dst_port\"]) == null { p.dst_port = string!(_mrp); _mta_hit = true } }");
            cg.line("if _mta_hit { if get!(p, [\"event_type\"]) == null { p.event_type = if get!(p, [\"from\"]) != null || get!(p, [\"to\"]) != null { \"email_activity\" } else { \"smtp_connect\" } }; if contains(_smsg_mta, \"reject:\") && get!(p, [\"action\"]) == null { p.action = \"reject\" }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done {");
            cg.push_indent();
            cg.line("_smsg_t = if is_string(_smsg) { strip_whitespace(string!(_smsg)) } else { \"\" }");
            cg.line("_is_sso_ln = starts_with(_smsg_t, \"AuthAccept \") || starts_with(_smsg_t, \"AuthReject \") || starts_with(_smsg_t, \"AzAccept \") || starts_with(_smsg_t, \"AzReject \") || starts_with(_smsg_t, \"ValidateAccept \") || starts_with(_smsg_t, \"ValidateReject \") || contains(_smsg_t, \"DHCP4_\") || contains(_smsg_t, \"DHCP6_\")");
            cg.line("_kvsrc = if _is_sso_ln { \"\" } else if is_string(_smsg) && contains(string!(_smsg), \"=\") { string!(_smsg) } else if length(keys(p)) <= 8 && contains(work, \"[\") && contains(work, \"=\\\"\") { work } else { \"\" }");
            cg.line("if _kvsrc != \"\" {");
            cg.push_indent();
            cg.line("_skvs, _skerr = parse_regex_all(_kvsrc, r'(?:^|[\\[\\s,;|])(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,47})=(?:\"(?P<qv>(?:\\\\.|[^\"\\\\])*)\"|(?P<uv>[^\\s,;|\\]]+))')");
            cg.line("if _skerr == null && length(_skvs) >= 3 {");
            cg.push_indent();
            cg.line("_sk_acc = {}");
            cg.line("for_each(_skvs) -> |_ski, _skm| {");
            cg.push_indent();
            cg.line("_skk = get!(_skm, [\"k\"])");
            cg.line("_skq = get!(_skm, [\"qv\"])");
            cg.line("_sku = get!(_skm, [\"uv\"])");
            cg.line("if is_string(_skk) && string!(_skk) != \"\" {");
            cg.push_indent();
            cg.line("_skks = string!(_skk)");
            cg.line("_skv = if is_string(_skq) { replace(replace(string!(_skq), \"\\\\\\\"\", \"\\\"\"), \"\\\\\\\\\", \"\\\\\") } else if is_string(_sku) { _u = replace(string!(_sku), r'[,;\\]]+$', \"\"); if starts_with(_u, \"<\") && ends_with(_u, \">\") && length(_u) >= 3 && !contains(_u, \" \") { slice!(_u, 1, -1) } else { _u } } else { \"\" }");
            cg.line("if _skv != \"\" && get!(_sk_acc, [_skks]) == null { _sk_acc = set!(_sk_acc, [_skks], _skv) }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if length(keys(_sk_acc)) >= 3 {");
            cg.push_indent();
            cg.line("for_each(_sk_acc) -> |_fk, _fv| { if get!(p, [_fk]) == null { p = set!(p, [_fk], _fv) } }");
            cg.line("if !contains(_kvsrc, \"[Originator@\") { _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 2b. Comma-delimited `Key: Value` inline KV inside syslog `message` (Cisco FTD/Firepower, Symantec SEP, WSA, text alerts).
            cg.line("if !_sk_done && is_string(_smsg) {");
            cg.push_indent();
            cg.line("_smsg_s = strip_whitespace(string!(_smsg))");
            cg.line("if _smsg_s != \"\" && !contains(_smsg_s, \":\\\"\") && !contains(_smsg_s, \"[Classification:\") && contains(_smsg_s, \": \") && contains(_smsg_s, \",\") {");
            cg.push_indent();
            cg.line("_cc_body = replace(_smsg_s, r'^%[A-Za-z0-9_.-]+:\\s+', \"\")");
            cg.line("_cckvs, _ccerr = parse_regex_all(_cc_body, r'(?:^|,\\s*)(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,30}(?:\\s[A-Za-z0-9_.-]{1,20})?):\\s+(?P<v>[^,]+)')");
            cg.line("if _ccerr == null && length(_cckvs) >= 4 {");
            cg.push_indent();
            cg.line("_cc_acc = {}");
            cg.line("for_each(_cckvs) -> |_cci, _ccm| { _cck = get!(_ccm, [\"k\"]); _ccv = get!(_ccm, [\"v\"]); if is_string(_cck) && is_string(_ccv) { _ccks = replace(strip_whitespace(string!(_cck)), \" \", \"_\"); _cckl = downcase(_ccks); _ccvs = strip_whitespace(string!(_ccv)); if starts_with(_ccvs, \"(\") && ends_with(_ccvs, \")\") && length(_ccvs) >= 3 && !contains(_ccvs, \" \") { _ccvs = slice!(_ccvs, 1, -1) }; if _ccvs != \"\" && _cckl != \"http\" && _cckl != \"https\" && _cckl != \"ftp\" && _cckl != \"tcp\" && _cckl != \"udp\" && _cckl != \"client\" && _cckl != \"query\" && _cckl != \"response\" && get!(_cc_acc, [_ccks]) == null { _cc_acc = set!(_cc_acc, [_ccks], _ccvs) } } }");
            cg.line("if length(keys(_cc_acc)) >= 4 { for_each(_cc_acc) -> |_fk, _fv| { if get!(p, [_fk]) == null { p = set!(p, [_fk], _fv) } }; if get!(p, [\"file_path\"]) == null { for_each(split(_cc_body, \",\")) -> |_fi, _fs| { _fst = strip_whitespace(_fs); if get!(p, [\"file_path\"]) == null && (match(_fst, r'^[A-Za-z]:\\\\.+') || (starts_with(_fst, \"/\") && length(_fst) >= 3 && !contains(_fst, \": \"))) { p.file_path = _fst } } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 2c. Dash-separated `Key Value` inline KV after ` : ` (Citrix NetScaler ADC).
            cg.line("if !_sk_done && contains(_smsg_s, \" : \") && contains(_smsg_s, \" - \") {");
            cg.push_indent();
            cg.line("_dc_parts = split(_smsg_s, \" : \")");
            cg.line("_dc_body = string!(_dc_parts[-1])");
            cg.line("_dc_segs = split(_dc_body, \" - \")");
            cg.line("if length(_dc_segs) >= 3 {");
            cg.push_indent();
            cg.line("_dc_acc = {}");
            cg.line("for_each(_dc_segs) -> |_di, _ds| { _dm, _derr = parse_regex(strip_whitespace(_ds), r'^(?P<k>[A-Za-z][A-Za-z0-9_.-]{1,40}):?\\s+(?P<v>.+)$'); if _derr == null { _dk = get!(_dm, [\"k\"]); _dv = get!(_dm, [\"v\"]); if is_string(_dk) && is_string(_dv) { _dks = string!(_dk); _dvs = replace(strip_whitespace(string!(_dv)), r'^\"|\"$', \"\"); if _dvs != \"\" && get!(_dc_acc, [_dks]) == null { _dc_acc = set!(_dc_acc, [_dks], _dvs) } } } }");
            cg.line("if length(keys(_dc_acc)) >= 3 { for_each(_dc_acc) -> |_fk, _fv| { if get!(p, [_fk]) == null { p = set!(p, [_fk], _fv) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 2d. Parenthesized `KEY(VALUE)` inline KV (IBM z/OS RACF / mainframe syslog).
            cg.line("if !_sk_done && contains(_smsg_s, \"(\") && contains(_smsg_s, \")\") {");
            cg.push_indent();
            cg.line("_pkvs, _pkerr = parse_regex_all(_smsg_s, r'\\b(?P<k>[A-Z][A-Z0-9_]{1,24})\\((?P<v>[^()]{1,64})\\)')");
            cg.line("if _pkerr == null && length(_pkvs) >= 3 {");
            cg.push_indent();
            cg.line("_pk_acc = {}");
            cg.line("for_each(_pkvs) -> |_pi, _pm| { _pk = get!(_pm, [\"k\"]); _pv = get!(_pm, [\"v\"]); if is_string(_pk) && is_string(_pv) { _pks = downcase(string!(_pk)); _pvs = strip_whitespace(string!(_pv)); if _pvs != \"\" && get!(_pk_acc, [_pks]) == null { _pk_acc = set!(_pk_acc, [_pks], _pvs) } } }");
            cg.line("if length(keys(_pk_acc)) >= 3 { for_each(_pk_acc) -> |_fk, _fv| { if get!(p, [_fk]) == null { p = set!(p, [_fk], _fv) } }; _fip, _fiperr = parse_regex(_smsg_s, r'(?i)\\bFROM\\s+IP\\s+(?P<ip>[0-9a-fA-F.:]+)'); if _fiperr == null && get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_fip.ip) }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && is_string(_smsg) && contains(string!(_smsg), \"\\t\") {");
            cg.push_indent();
            cg.line("_tcols = split(string!(_smsg), \"\\t\")");
            cg.line("if length(_tcols) >= 6 && length(_tcols) <= 128 {");
            cg.push_indent();
            cg.line("for_each(_tcols) -> |_ti, _tv| { _tvs = strip_whitespace(_tv); if _tvs != \"\" { _tk = \"col_\" + to_string(_ti); if get!(p, [_tk]) == null { p = set!(p, [_tk], _tvs) } } }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && is_string(_smsg) {");
            cg.push_indent();
            cg.line("_smsg_s = strip_whitespace(string!(_smsg))");
            cg.line(r#"_smsg_struct = _smsg_s != "" && !starts_with(_smsg_s, "{") && !starts_with(_smsg_s, "[") && !starts_with(_smsg_s, "<") && !match(_smsg_s, r'(?:^|[\s:])(?:CEF|LEEF):\d')"#);
            // 3b. Pipe-delimited (`|`) positional telemetry payload inside syslog `message` (excluding CEF/LEEF).
            cg.line("if _smsg_struct && contains(_smsg_s, \"|\") {");
            cg.push_indent();
            cg.line("_dp_cols = split(_smsg_s, \"|\")");
            cg.line("if length(_dp_cols) >= 6 && length(_dp_cols) <= 128 {");
            cg.push_indent();
            emit_syslog_delimited_unpack(cg, "_dp_cols", "dp", false);
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 3c. Semicolon-delimited (`;`) positional telemetry payload inside syslog `message` (excluding colon-quoted KV).
            cg.line("if !_sk_done && _smsg_struct && contains(_smsg_s, \";\") && !contains(_smsg_s, \":\\\"\") {");
            cg.push_indent();
            cg.line("_ds_cols, _ds_err = parse_csv(_smsg_s, delimiter: \";\")");
            cg.line("if _ds_err == null && length(_ds_cols) >= 6 && length(_ds_cols) <= 128 {");
            cg.push_indent();
            emit_syslog_delimited_unpack(cg, "_ds_cols", "ds", false);
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 3d. Comma-delimited CSV (`,`) positional telemetry payload inside syslog `message`.
            cg.line("if !_sk_done && _smsg_struct && contains(_smsg_s, \",\") && !contains(_smsg_s, \":\\\"\") {");
            cg.push_indent();
            cg.line("_dc_cols, _dc_err = parse_csv(_smsg_s)");
            cg.line("if _dc_err == null && length(_dc_cols) >= 6 && length(_dc_cols) <= 128 {");
            cg.push_indent();
            emit_syslog_delimited_unpack(cg, "_dc_cols", "dc", true);
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 4. Space/bracket/quoted positional telemetry inside syslog `message` (Broadcom ELFF, HAProxy HTTP/TCP, Squid, Varnish, Radware, Barracuda).
            cg.line("if !_sk_done && !starts_with(_smsg_s, \"#\") && !starts_with(_smsg_s, \"[\") && !contains(_smsg_s, \" -> \") && !contains(_smsg_s, \" qid \") && (match(_smsg_s, r'^(?:\\d{4}-\\d{2}-\\d{2}|\\d{2}-\\d{2}-\\d{4})\\s+\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?\\s+') || match(_smsg_s, r'^\\d{10}(?:\\.\\d+|-[A-Za-z0-9-]+(?:\\[\\d+\\])?:)?\\s+') || match(_smsg_s, r'^\\d{1,3}(?:\\.\\d{1,3}){3}:\\d+\\s+\\[') || (contains(_smsg_s, \" - \") && contains(_smsg_s, \"\\\"\"))) {");
            cg.push_indent();
            cg.line("_etoks, _eerr = parse_regex_all(_smsg_s, r'(?:\"(?P<q>(?:\\\\.|[^\"\\\\])*)\"|\\[(?P<b>[^\\]]*)\\]|(?P<u>\\S+))')");
            cg.line("_emin_toks = if match(_smsg_s, r'^\\d{1,3}(?:\\.\\d{1,3}){3}:\\d+\\s+\\[') { 8 } else { 10 }");
            cg.line("if _eerr == null && length(_etoks) >= _emin_toks && length(_etoks) <= 128 {");
            cg.push_indent();
            cg.line("for_each(_etoks) -> |_ei, _em| {");
            cg.push_indent();
            cg.line("_eq = get!(_em, [\"q\"])");
            cg.line("_eb = get!(_em, [\"b\"])");
            cg.line("_eu = get!(_em, [\"u\"])");
            cg.line("_ev = if is_string(_eq) { replace(replace(string!(_eq), \"\\\\\\\"\", \"\\\"\"), \"\\\\\\\\\", \"\\\\\") } else if is_string(_eb) { string!(_eb) } else if is_string(_eu) { string!(_eu) } else { \"\" }");
            cg.line("if _ev != \"\" && _ev != \"-\" {");
            cg.push_indent();
            cg.line("if is_string(_eq) { _rq, _rqe = parse_regex(_ev, r'^(?P<m>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\\s+(?P<t>\\S+)(?:\\s+(?P<v>HTTP/\\S+))?$'); if _rqe == null { if get!(p, [\"http_method\"]) == null { p.http_method = string!(_rq.m) }; if get!(p, [\"http_target\"]) == null { p.http_target = string!(_rq.t) }; _rqv = get!(_rq, [\"v\"]); if is_string(_rqv) && string!(_rqv) != \"\" && get!(p, [\"http_version\"]) == null { p.http_version = string!(_rqv) } } } else if is_string(_eu) { _cs, _cse = parse_regex(_ev, r'^(?P<act>[A-Z][A-Z0-9_]{2,})/(?P<code>[1-5]\\d\\d)$'); if _cse == null { if get!(p, [\"http_status\"]) == null { p.http_status = string!(_cs.code) }; if get!(p, [\"cache_action\"]) == null { p.cache_action = string!(_cs.act) } } else { _hi, _hie = parse_regex(_ev, r'^(?P<hier>[A-Z][A-Z0-9_]{2,})/(?P<dip>\\d{1,3}(?:\\.\\d{1,3}){3})$'); if _hie == null && get!(p, [\"dst_ip\"]) == null { p.dst_ip = string!(_hi.dip) } } }");
            cg.line("_ek = \"col_\" + to_string(_ei)");
            cg.line("if get!(p, [_ek]) == null { p = set!(p, [_ek], _ev) }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 5. Universal Snort / Suricata fast-alert IDS/IPS micro-grammar inside syslog `message`.
            cg.line("if !_sk_done && contains(_smsg_s, \"[Classification:\") && contains(_smsg_s, \"->\") {");
            cg.push_indent();
            cg.line("_idm, _iderr = parse_regex(_smsg_s, r'^\\[(?P<signature_id>\\d+:\\d+:\\d+)\\]\\s+(?P<signature_name>.+?)\\s+\\[Classification:\\s*(?P<threatclassification>[^\\]]+)\\]\\s+\\[Priority:\\s*(?P<priority>\\d+)\\]\\s+\\{(?P<proto>[^\\}]+)\\}\\s+(?P<src>\\S+)\\s*->\\s*(?P<dst>\\S+)')");
            cg.line("if _iderr == null { for_each(_idm) -> |_ik, _iv| { if is_string(_iv) && strip_whitespace(string!(_iv)) != \"\" && get!(p, [_ik]) == null { p = set!(p, [_ik], strip_whitespace(string!(_iv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 6. Universal ISC BIND / Infoblox / BlueCat `named` DNS query, RPZ rewrite, & denial micro-grammar.
            cg.line("if !_sk_done && contains(_smsg_s, \"client \") && (contains(_smsg_s, \"query\") || contains(_smsg_s, \"zone transfer\") || contains(_smsg_s, \"rpz \")) {");
            cg.push_indent();
            cg.line("_bq, _bqerr = parse_regex(_smsg_s, r'client\\s+(?:@\\S+\\s+)?(?P<src_ip>[0-9a-fA-F.:]+)#(?P<src_port>\\d+)(?:\\s+\\([^)]*\\))?:\\s+(?:view\\s+\\S+:\\s+)?(?:(?P<proto>UDP|TCP):\\s+)?query:\\s+(?P<query_name>\\S+)\\s+(?P<query_class>[A-Z]+)\\s+(?P<query_type>[A-Z0-9]+)(?:\\s+(?:response:\\s+(?P<rcode>[A-Z]+)\\s+[+-](?:\\s+(?P<rdata>.+?))?|[+-]\\S*(?:\\s+\\((?P<dst_ip>[0-9a-fA-F.:]+)\\))?))?\\s*$')");
            cg.line("if _bqerr == null {");
            cg.push_indent();
            cg.line("for_each(_bq) -> |_bk, _bv| { if is_string(_bv) && strip_whitespace(string!(_bv)) != \"\" && get!(p, [_bk]) == null { p = set!(p, [_bk], strip_whitespace(string!(_bv))) } }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line("_rpz, _rpzerr = parse_regex(_smsg_s, r'client\\s+(?:@\\S+\\s+)?(?P<src_ip>[0-9a-fA-F.:]+)#(?P<src_port>\\d+)(?:\\s+\\([^)]*\\))?:\\s+(?:view\\s+\\S+:\\s+)?rpz\\s+(?P<rpz_type>\\S+)\\s+(?P<rcode>\\S+)\\s+rewrite\\s+(?P<query_name>[^/\\s]+)/(?P<query_type>[A-Z0-9]+)/(?P<query_class>[A-Z]+)')");
            cg.line("if _rpzerr == null {");
            cg.push_indent();
            cg.line("for_each(_rpz) -> |_rk, _rv| { if is_string(_rv) && strip_whitespace(string!(_rv)) != \"\" && get!(p, [_rk]) == null { p = set!(p, [_rk], strip_whitespace(string!(_rv))) } }");
            cg.line("if get!(p, [\"action\"]) == null { p.action = \"rpz_rewrite\" }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line(r#"_bd, _bderr = parse_regex(_smsg_s, r'client\s+(?:@\S+\s+)?(?P<src_ip>[0-9a-fA-F.:]+)#(?P<src_port>\d+)(?:\s+\([^)]*\))?:\s+(?:view\s+\S+:\s+)?(?P<action>query\s+\([^)]+\)|zone\s+transfer)\s+\x27(?P<query_name>[^/\x27]+)/(?P<query_type>[^/\x27]+)/(?P<query_class>[^/\x27]+)\x27\s+(?P<status>\S+)')"#);
            cg.line("if _bderr == null {");
            cg.push_indent();
            cg.line("for_each(_bd) -> |_bk, _bv| { if is_string(_bv) && strip_whitespace(string!(_bv)) != \"\" && get!(p, [_bk]) == null { p = set!(p, [_bk], strip_whitespace(string!(_bv))) } }");
            cg.line("_bds = get!(_bd, [\"status\"]); if is_string(_bds) && downcase(string!(_bds)) == \"denied\" && get!(p, [\"rcode\"]) == null { p.rcode = \"REFUSED\" }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 6b. Universal Unbound & dnsmasq DNS resolver syslog micro-grammars.
            cg.line("if !_sk_done && contains(_smsg_s, \"info: \") {");
            cg.push_indent();
            cg.line("_ub, _uberr = parse_regex(_smsg_s, r'info:\\s+(?P<src_ip>[0-9a-fA-F.:]+)\\s+(?P<query_name>[A-Za-z0-9_.-]+?)\\.?\\s+(?P<query_type>[A-Z0-9]+)\\s+(?P<query_class>IN|CH|HS)\\s+(?P<rcode>[A-Z]+)')");
            cg.line("if _uberr == null { for_each(_ub) -> |_uk, _uv| { if is_string(_uv) && strip_whitespace(string!(_uv)) != \"\" && get!(p, [_uk]) == null { p = set!(p, [_uk], strip_whitespace(string!(_uv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && (starts_with(_smsg_s, \"query[\") || starts_with(_smsg_s, \"forwarded \") || starts_with(_smsg_s, \"reply \") || starts_with(_smsg_s, \"cached \")) {");
            cg.push_indent();
            cg.line("_dm, _dmerr = parse_regex(_smsg_s, r'^(?:query\\[(?P<query_type>[A-Z0-9]+)\\]|(?P<action>forwarded|reply|cached))\\s+(?P<query_name>\\S+)\\s+(?P<prep>from|to|is)\\s+(?P<peer>\\S+)')");
            cg.line("if _dmerr == null {");
            cg.push_indent();
            cg.line("_dmqn = get!(_dm, [\"query_name\"]); if is_string(_dmqn) && get!(p, [\"query_name\"]) == null { p.query_name = string!(_dmqn) }");
            cg.line("_dmqt = get!(_dm, [\"query_type\"]); if is_string(_dmqt) && string!(_dmqt) != \"\" && get!(p, [\"query_type\"]) == null { p.query_type = string!(_dmqt) }");
            cg.line("_dmact = get!(_dm, [\"action\"]); if is_string(_dmact) && string!(_dmact) != \"\" && get!(p, [\"action\"]) == null { p.action = string!(_dmact) }");
            cg.line("_dmp = string!(get!(_dm, [\"prep\"]))");
            cg.line("_dmv = strip_whitespace(string!(get!(_dm, [\"peer\"])))");
            cg.line("if _dmp == \"from\" && get!(p, [\"src_ip\"]) == null { p.src_ip = _dmv } else if _dmp == \"to\" && get!(p, [\"dst_ip\"]) == null { p.dst_ip = _dmv } else if _dmp == \"is\" { _dmvu = upcase(_dmv); if _dmvu == \"NXDOMAIN\" || _dmvu == \"NODATA\" || _dmvu == \"REFUSED\" { if get!(p, [\"rcode\"]) == null { p.rcode = _dmvu } } else { if get!(p, [\"rdata\"]) == null { p.rdata = _dmv }; if (is_ipv4(_dmv) || is_ipv6(_dmv)) && get!(p, [\"dst_ip\"]) == null { p.dst_ip = _dmv } } }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 7. Universal ISC `dhcpd` / Infoblox DHCP, FreeRADIUS, and WatchGuard Firebox syslog micro-grammars.
            cg.line("if !_sk_done && starts_with(_smsg_s, \"DHCP\") {");
            cg.push_indent();
            cg.line("_dh, _dherr = parse_regex(_smsg_s, r'^(?P<dhcp_type>DHCP(?:DISCOVER|OFFER|REQUEST|ACK|NAK|RELEASE|INFORM))\\s+(?:on\\s+(?P<assigned_ip>[0-9a-fA-F.:]+)\\s+)?(?:from|to)\\s+(?P<src_mac>[0-9a-fA-F:]{11,17})(?:\\s+\\((?P<src_hostname>[^)]+)\\))?(?:\\s+via\\s+(?P<relay_ip>\\S+))?')");
            cg.line("if _dherr == null { for_each(_dh) -> |_dk, _dv| { if is_string(_dv) && strip_whitespace(string!(_dv)) != \"\" && get!(p, [_dk]) == null { p = set!(p, [_dk], strip_whitespace(string!(_dv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && (contains(_smsg_s, \"Login OK:\") || contains(_smsg_s, \"Login incorrect\")) {");
            cg.push_indent();
            cg.line("_fr, _frerr = parse_regex(_smsg_s, r'Login\\s+(?P<auth_status>OK|incorrect)(?:\\s+\\((?P<failure_reason>[^)]+)\\))?:\\s+\\[(?P<user>[^\\]]+)\\]\\s+\\(from client\\s+(?P<nas_name>\\S+)\\s+port\\s+(?P<nas_port>\\d+)(?:\\s+cli\\s+(?P<calling_station_id>[^\\s\\)]+))?\\)')");
            cg.line("if _frerr == null { for_each(_fr) -> |_fk, _fv| { if is_string(_fv) && strip_whitespace(string!(_fv)) != \"\" && get!(p, [_fk]) == null { p = set!(p, [_fk], strip_whitespace(string!(_fv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && contains(_smsg_s, \"msg_id=\\\"\") {");
            cg.push_indent();
            cg.line("_wg, _wgerr = parse_regex(_smsg_s, r'msg_id=\"(?P<rule_id>[^\"]+)\"\\s+(?P<action>Allow|Deny)\\s+(?P<src_zone>\\S+)\\s+(?P<dst_zone>\\S+)\\s+(?P<proto>\\S+)\\s+(?P<src_ip>[0-9a-fA-F.:]+)\\s+(?P<dst_ip>[0-9a-fA-F.:]+)\\s+(?P<src_port>\\d+)\\s+(?P<dst_port>\\d+)')");
            cg.line("if _wgerr == null { for_each(_wg) -> |_wk, _wv| { if is_string(_wv) && strip_whitespace(string!(_wv)) != \"\" && get!(p, [_wk]) == null { p = set!(p, [_wk], strip_whitespace(string!(_wv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 6c. Universal CoreDNS, PowerDNS Recursor, and F5 BIG-IP GTM DNS syslog.
            cg.line("if !_sk_done && starts_with(_smsg_s, \"[\") && contains(_smsg_s, \"\\\"\") {");
            cg.push_indent();
            cg.line(r#"_cdns, _cdnse = parse_regex(_smsg_s, r'^\[(?P<log_level>[A-Z]+)\]\s+(?P<src_ip>[^\s:]+):(?P<src_port>\d+)\s+-\s+(?P<dns_id>\d+)\s+"(?P<query_type>[A-Z0-9]+)\s+(?P<query_class>[A-Z]+)\s+(?P<query_name>[^\s"]+?)\.?\s+(?P<proto>udp|tcp)\s+\d+\s+\S+\s+\d+"\s+(?P<rcode>[A-Z]+)')"#);
            cg.line("if _cdnse == null { for_each(_cdns) -> |_ck, _cv| { if _ck != \"log_level\" && _ck != \"dns_id\" && is_string(_cv) && string!(_cv) != \"\" && get!(p, [_ck]) == null { p = set!(p, [_ck], string!(_cv)) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && (contains(_smsg_s, \"question for '\") || contains(_smsg_s, \"answer to question '\")) {");
            cg.push_indent();
            cg.line(r#"_pdns, _pdnse = parse_regex(_smsg_s, r'(?:question for|answer to question)\s+\x27(?P<query_name>[^\x27|]+)\|(?P<query_type>[A-Z0-9]+)\x27(?:.*?from\s+(?P<src_ip>[^\s:]+):(?P<src_port>\d+))?(?:.*?rcode=(?P<rcode>\d+))?')"#);
            cg.line("if _pdnse == null { for_each(_pdns) -> |_pk, _pv| { if is_string(_pv) && string!(_pv) != \"\" && get!(p, [_pk]) == null { p = set!(p, [_pk], string!(_pv)) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && contains(_smsg_s, \" qid \") && (contains(_smsg_s, \"query:\") || contains(_smsg_s, \"response:\")) {");
            cg.push_indent();
            cg.line("_gtm, _gtme = parse_regex(_smsg_s, r'\\bqid\\s+\\d+\\s+(?:from|to)\\s+(?P<src_ip>[0-9a-fA-F.:]+)#(?P<src_port>\\d+):(?:\\s+\\[(?P<rcode>[A-Z]+)\\s+[^\\]]*\\])?.*?(?:query|response):\\s+(?P<query_name>[^\\s]+?)\\.?\\s+(?:\\d+\\s+)?(?P<query_class>IN|CH|HS)\\s+(?P<query_type>[A-Z0-9]+)')");
            cg.line("if _gtme == null { for_each(_gtm) -> |_gk, _gv| { if is_string(_gv) && string!(_gv) != \"\" && get!(p, [_gk]) == null { p = set!(p, [_gk], string!(_gv)) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7b. Universal MIT Kerberos / Heimdal / FreeIPA KDC syslog (`AS_REQ` / `TGS_REQ`).
            cg.line("if !_sk_done && (starts_with(_smsg_s, \"AS_REQ \") || starts_with(_smsg_s, \"TGS_REQ \")) {");
            cg.push_indent();
            cg.line("_kb, _kberr = parse_regex(_smsg_s, r'^(?P<auth_protocol>AS_REQ|TGS_REQ)\\s+\\([^\\n]+?\\}\\)\\s+(?P<src_ip>[0-9a-fA-F.:]+):\\s+(?P<auth_status>[A-Z0-9_]+):\\s+(?:authtime\\s+\\d+,\\s+etypes\\s+\\{[^}]+\\},\\s+)?(?P<user>\\S+)\\s+for\\s+(?P<service>[^,\\s]+)')");
            cg.line("if _kberr == null { for_each(_kb) -> |_kk, _kv| { if is_string(_kv) && strip_whitespace(string!(_kv)) != \"\" && get!(p, [_kk]) == null { p = set!(p, [_kk], strip_whitespace(string!(_kv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7c. Universal OpenVPN server syslog (`[user/]ip:port TLS/VERIFY/MULTI_sva ...`).
            cg.line("if !_sk_done && (contains(_smsg_s, \"TLS\") || contains(_smsg_s, \"VERIFY \") || contains(_smsg_s, \"MULTI_sva:\") || contains(_smsg_s, \"Peer Connection Initiated\")) {");
            cg.push_indent();
            cg.line("_ov, _overr = parse_regex(_smsg_s, r'^(?:(?P<user>[A-Za-z0-9_.@-]+)/)?(?P<src>\\d{1,3}(?:\\.\\d{1,3}){3}:\\d+)\\s+(?P<event_msg>.+)$')");
            cg.line("if _overr == null {");
            cg.push_indent();
            cg.line("if get!(p, [\"src\"]) == null { p.src = string!(_ov.src) }");
            cg.line("_ovu = get!(_ov, [\"user\"]); if is_string(_ovu) && string!(_ovu) != \"\" && get!(p, [\"user\"]) == null { p.user = string!(_ovu) }");
            cg.line(r#"_ovcn, _ovcne = parse_regex(_smsg_s, r'(?:CN=(?P<u1>[^,\s]+)|for peer \x27(?P<u2>[^\x27]+)\x27)')"#);
            cg.line("if _ovcne == null && get!(p, [\"user\"]) == null { _ou1 = get!(_ovcn, [\"u1\"]); _ou2 = get!(_ovcn, [\"u2\"]); if is_string(_ou1) && string!(_ou1) != \"\" { p.user = string!(_ou1) } else if is_string(_ou2) && string!(_ou2) != \"\" { p.user = string!(_ou2) } }");
            cg.line("_ovip, _ovipe = parse_regex(_smsg_s, r'IPv4=(?P<tip>\\d{1,3}(?:\\.\\d{1,3}){3})')");
            cg.line("if _ovipe == null && get!(p, [\"tunnel_ip\"]) == null { p.tunnel_ip = string!(_ovip.tip) }");
            cg.line("if get!(p, [\"auth_protocol\"]) == null { p.auth_protocol = \"OpenVPN\" }");
            cg.line("if get!(p, [\"auth_status\"]) == null { if contains(_smsg_s, \"VERIFY OK\") || contains(_smsg_s, \"MULTI_sva:\") { p.auth_status = \"success\" } else if contains(_smsg_s, \"Error\") || contains(_smsg_s, \"ERROR\") || contains(_smsg_s, \"failed\") { p.auth_status = \"failure\" } }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 7d. Cisco ESA / IronPort Mail Gateway syslog (`ICID`/`MID`).
            cg.line("if !_sk_done && (contains(_smsg_s, \"ICID \") || contains(_smsg_s, \"MID \")) {");
            cg.push_indent();
            cg.line("_esa_hit = false");
            cg.line("_ei, _eie = parse_regex(_smsg_s, r'\\bICID\\s+(?P<icid>\\d+)'); if _eie == null && get!(p, [\"icid\"]) == null { p.icid = string!(_ei.icid); _esa_hit = true }");
            cg.line("_em, _eme = parse_regex(_smsg_s, r'\\bMID\\s+(?P<mid>\\d+)'); if _eme == null && get!(p, [\"mid\"]) == null { p.mid = string!(_em.mid); _esa_hit = true }");
            cg.line("_ef, _efe = parse_regex(_smsg_s, r'From:\\s*<(?P<from>[^>]+)>'); if _efe == null && get!(p, [\"from\"]) == null { p.from = string!(_ef.from); _esa_hit = true }");
            cg.line("_et, _ete = parse_regex(_smsg_s, r'To:\\s*<(?P<to>[^>]+)>'); if _ete == null && get!(p, [\"to\"]) == null { p.to = string!(_et.to); _esa_hit = true }");
            cg.line(r#"_es, _ese = parse_regex(_smsg_s, r'Subject\s+\x27(?P<subject>[^\x27]+)\x27'); if _ese == null && get!(p, ["subject"]) == null { p.subject = string!(_es.subject); _esa_hit = true }"#);
            cg.line("_ea, _eae = parse_regex(_smsg_s, r'\\baddress\\s+(?P<src_ip>[0-9a-fA-F.:]+)'); if _eae == null && get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_ea.src_ip); _esa_hit = true }");
            cg.line("_eh, _ehe = parse_regex(_smsg_s, r'\\bhost\\s+(?P<src_hostname>[A-Za-z0-9.-]+\\.[A-Za-z]{2,})'); if _ehe == null && get!(p, [\"src_hostname\"]) == null { p.src_hostname = string!(_eh.src_hostname); _esa_hit = true }");
            cg.line("if _esa_hit { if get!(p, [\"event_type\"]) == null { p.event_type = if get!(p, [\"from\"]) != null || get!(p, [\"to\"]) != null { \"email_activity\" } else { \"smtp_connect\" } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7e. VMware ESXi / vCenter Hostd / shell / vobd / sshd mixed hypervisor syslog.
            cg.line("if !_sk_done && (contains(_smsg_s, \"[Originator@\") || starts_with(_smsg_s, \"[esx.\") || (starts_with(_smsg_s, \"[\") && contains(_smsg_s, \"]: \")) || ((starts_with(_smsg_s, \"Accepted \") || starts_with(_smsg_s, \"Failed \")) && contains(_smsg_s, \" from \"))) {");
            cg.push_indent();
            cg.line("_exu, _exue = parse_regex(_smsg_s, r'(?:User|login)\\s+(?P<user>[A-Za-z0-9_.\\\\-]+)@(?P<src_ip>[0-9a-fA-F.:]+)')");
            cg.line("if _exue == null { if get!(p, [\"user\"]) == null { p.user = string!(_exu.user) }; if get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_exu.src_ip) }; if get!(p, [\"auth_status\"]) == null { p.auth_status = if contains(_smsg_s, \"Cannot login\") { \"failure\" } else { \"success\" } }; if get!(p, [\"event_type\"]) == null { p.event_type = \"esxi_audit\" }; _sk_done = true }");
            cg.line("if !_sk_done { _exs, _exse = parse_regex(_smsg_s, r'^\\[(?P<user>[A-Za-z0-9_.-]+)\\]:\\s+(?P<command_name>.+)$'); if _exse == null { if get!(p, [\"user\"]) == null { p.user = string!(_exs.user) }; if get!(p, [\"command_name\"]) == null { p.command_name = string!(_exs.command_name) }; if get!(p, [\"event_type\"]) == null { p.event_type = \"esxi_audit\" }; _sk_done = true } }");
            cg.line("if !_sk_done { _exv, _exve = parse_regex(_smsg_s, r'^\\[(?P<event_name>esx\\.[A-Za-z0-9_.-]+)\\]\\s+'); if _exve == null { if get!(p, [\"audit_event\"]) == null { p.audit_event = string!(_exv.event_name) }; if get!(p, [\"event_type\"]) == null { p.event_type = \"esxi_audit\" }; _sk_done = true } }");
            cg.line("if !_sk_done { _exa, _exae = parse_regex(_smsg_s, r'^(?P<auth_status>Accepted|Failed)\\s+(?P<auth_method>\\S+)\\s+for\\s+(?:invalid user\\s+)?(?P<user>\\S+)\\s+from\\s+(?P<src_ip>[0-9a-fA-F.:]+)(?:\\s+port\\s+(?P<src_port>\\d+))?'); if _exae == null { for_each(_exa) -> |_ek, _ev| { if is_string(_ev) && string!(_ev) != \"\" && get!(p, [_ek]) == null { p = set!(p, [_ek], string!(_ev)) } }; if get!(p, [\"event_type\"]) == null { p.event_type = \"esxi_audit\" }; _sk_done = true } }");
            cg.pop_indent();
            cg.line("}");
            // 7f. Cisco IOS-XE / Catalyst / C9800 WLC `%FACILITY-SEV-MNEMONIC:` syslog messages.
            cg.line("if !_sk_done && starts_with(_smsg_s, \"%\") && contains(_smsg_s, \": \") {");
            cg.push_indent();
            cg.line("_cmn, _cmne = parse_regex(_smsg_s, r'^%(?P<cisco_facility>[A-Z0-9_]+)-(?P<cisco_sev>\\d)-(?P<cisco_mnemonic>[A-Z0-9_]+):\\s+(?P<cisco_body>.+)$')");
            cg.line("if _cmne == null {");
            cg.push_indent();
            cg.line("if get!(p, [\"cisco_facility\"]) == null { p.cisco_facility = string!(_cmn.cisco_facility) }");
            cg.line("if get!(p, [\"cisco_sev\"]) == null { p.cisco_sev = string!(_cmn.cisco_sev) }");
            cg.line("if get!(p, [\"cisco_mnemonic\"]) == null { p.cisco_mnemonic = string!(_cmn.cisco_mnemonic) }");
            cg.line("_cb = string!(_cmn.cisco_body)");
            cg.line("_cu, _cue = parse_regex(_cb, r'Username(?: entry)?\\s+\\(?(?P<u>[A-Za-z0-9_.@\\\\-]+)\\)?'); if _cue == null && get!(p, [\"user\"]) == null { p.user = replace(string!(_cu.u), r'[,.]+$', \"\") }");
            cg.line("_cmc, _cmce = parse_regex(_cb, r'(?:MAC(?: address)?[:\\s]+|client\\s+\\(?)(?P<m>[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}|[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})'); if _cmce == null && get!(p, [\"src_mac\"]) == null { p.src_mac = string!(_cmc.m) }");
            cg.line("_cip, _cipe = parse_regex(_cb, r'IP(?: address)?[:\\s]+(?P<ip>\\d{1,3}(?:\\.\\d{1,3}){3})'); if _cipe == null && get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_cip.ip) }");
            cg.line("_cif, _cife = parse_regex(_cb, r'\\b(?:Interface|port)\\s+(?P<ifn>[A-Za-z][A-Za-z0-9/_.-]+)'); if _cife == null && get!(p, [\"src_intf\"]) == null { p.src_intf = replace(string!(_cif.ifn), r'[,.]+$', \"\") }");
            cg.line("_css, _csse = parse_regex(_cb, r'\\bssid\\s+\\((?P<s>[^)]+)\\)'); if _csse == null && get!(p, [\"ssid\"]) == null { p.ssid = string!(_css.s) }");
            cg.line("_cvl, _cvle = parse_regex(_cb, r'\\bvlan\\s+(?P<v>\\d+)'); if _cvle == null && get!(p, [\"vlan\"]) == null { p.vlan = string!(_cvl.v) }");
            cg.line("_cst, _cste = parse_regex(_cb, r'\\bchanged state to\\s+(?P<st>\\w+)'); if _cste == null && get!(p, [\"status\"]) == null { p.status = string!(_cst.st) }");
            cg.line("_cau, _caue = parse_regex(_cb, r'Authorization\\s+(?P<a>succeeded|failed)'); if _caue == null && get!(p, [\"auth_status\"]) == null { p.auth_status = string!(_cau.a) }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 7g. MikroTik RouterOS topic-tagged syslog (`dhcp,info`, `wireless,info`, `ipsec,info`, `dns,packet`, `firewall,info`).
            cg.line("if !_sk_done {");
            cg.push_indent();
            cg.line("_mt_app = get!(p, [\"appname\"])");
            cg.line("_mt_al = if is_string(_mt_app) { downcase(string!(_mt_app)) } else { \"\" }");
            cg.line("if starts_with(_mt_al, \"dns,\") { _mtdn, _mtdne = parse_regex(_smsg_s, r'^(?:query|response)\\s+(?:from|to)\\s+(?P<src_ip>[0-9a-fA-F.:]+):\\s+#\\d+\\s+(?P<query_name>[^\\s]+?)\\.?\\s+(?P<query_type>[A-Z0-9]+)'); if _mtdne == null { for_each(_mtdn) -> |_mk, _mv| { if is_string(_mv) && string!(_mv) != \"\" && get!(p, [_mk]) == null { p = set!(p, [_mk], string!(_mv)) } }; _sk_done = true } else { _mtdd, _mtdde = parse_regex(_smsg_s, r'^done\\s+query:\\s+#\\d+\\s+(?P<query_name>[^\\s]+?)\\.?\\s+(?P<answer>\\S+)'); if _mtdde == null { _dqn = get!(_mtdd, [\"query_name\"]); if is_string(_dqn) && string!(_dqn) != \"\" && get!(p, [\"query_name\"]) == null { p.query_name = string!(_dqn) }; _dan = get!(_mtdd, [\"answer\"]); if is_string(_dan) && string!(_dan) != \"\" { _dans = string!(_dan); _danu = upcase(_dans); if _danu == \"NXDOMAIN\" || _danu == \"SERVFAIL\" || _danu == \"REFUSED\" || _danu == \"NOERROR\" || _danu == \"FORMERR\" { if get!(p, [\"rcode\"]) == null { p.rcode = _dans } } else { if get!(p, [\"rdata\"]) == null { p.rdata = _dans }; if get!(p, [\"rcode\"]) == null { p.rcode = \"NOERROR\" } } }; _sk_done = true } } }");
            cg.line("else if starts_with(_mt_al, \"firewall,\") { _mtf, _mtfe = parse_regex(_smsg_s, r'^(?P<rule_name>[A-Za-z0-9_ .-]+?):\\s+in:(?P<src_intf>\\S+)\\s+out:(?P<dst_intf>[^,]+),.*?proto\\s+(?P<proto>[A-Za-z0-9]+)(?:\\s+\\([^)]*\\))?,\\s+(?P<src_ip>[0-9a-fA-F.:]+)(?::(?P<src_port>\\d+))?->(?P<dst_ip>[0-9a-fA-F.:]+)(?::(?P<dst_port>\\d+))?(?:.*?,\\s*len\\s+(?P<bytes>\\d+))?'); if _mtfe == null { for_each(_mtf) -> |_mk, _mv| { if is_string(_mv) && strip_whitespace(string!(_mv)) != \"\" && get!(p, [_mk]) == null { p = set!(p, [_mk], strip_whitespace(string!(_mv))) } }; _sk_done = true } }");
            cg.line("else if starts_with(_mt_al, \"dhcp,\") { _mtd, _mtde = parse_regex(_smsg_s, r'^(?P<dhcp_pool>\\S+)\\s+(?P<dhcp_action>assigned|deassigned|offering|offered|released|expired|bound|conflict)\\s+(?P<lease_ip>\\d{1,3}(?:\\.\\d{1,3}){3})\\s+(?:for|to|from)\\s+(?P<client_mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})(?:\\s+(?P<client_hostname>\\S+))?'); if _mtde == null { for_each(_mtd) -> |_mk, _mv| { if is_string(_mv) && string!(_mv) != \"\" && get!(p, [_mk]) == null { p = set!(p, [_mk], string!(_mv)) } }; _sk_done = true } }");
            cg.line("else if starts_with(_mt_al, \"wireless,\") { _mtw, _mtwe = parse_regex(_smsg_s, r'^(?P<src_mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})@(?P<src_intf>[^:\\s]+):\\s+(?P<action>connected|disconnected|reassociated|deauth|roamed)(?:,\\s*(?P<reason>.*))?$'); if _mtwe == null { for_each(_mtw) -> |_mk, _mv| { if is_string(_mv) && string!(_mv) != \"\" && get!(p, [_mk]) == null { p = set!(p, [_mk], string!(_mv)) } }; _sk_done = true } }");
            cg.line("else if starts_with(_mt_al, \"ipsec,\") { _mti, _mtie = parse_regex(_smsg_s, r'(?P<src_ip>\\d{1,3}(?:\\.\\d{1,3}){3})(?:\\[(?P<src_port>\\d+)\\])?(?:<=>|->|-)(?P<dst_ip>\\d{1,3}(?:\\.\\d{1,3}){3})(?:\\[(?P<dst_port>\\d+)\\])?'); if _mtie == null { for_each(_mti) -> |_mk, _mv| { if is_string(_mv) && string!(_mv) != \"\" && get!(p, [_mk]) == null { p = set!(p, [_mk], string!(_mv)) } }; if get!(p, [\"tunnel_type\"]) == null { p.tunnel_type = \"IPsec\" }; _sk_done = true } }");
            cg.pop_indent();
            cg.line("}");
            // 7h. Bracketed KV `[k=v][k2=v2]` (Cisco ACI APIC), spaced-equals KV `Key = Val` (Kafka), arrow flow (Hillstone).
            cg.line("if !_sk_done && contains(_smsg_s, \"][\") && contains(_smsg_s, \"=\") {");
            cg.push_indent();
            cg.line("_bkvs, _bke = parse_regex_all(_smsg_s, r'\\[(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,31})=(?P<v>[^\\]]+)\\]')");
            cg.line("if _bke == null && length(_bkvs) >= 2 { for_each(_bkvs) -> |_bi, _bm| { _bk = get!(_bm, [\"k\"]); _bv = get!(_bm, [\"v\"]); if is_string(_bk) && is_string(_bv) && string!(_bk) != \"\" && string!(_bv) != \"\" && get!(p, [string!(_bk)]) == null { p = set!(p, [string!(_bk)], strip_whitespace(string!(_bv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && contains(_smsg_s, \" = \") {");
            cg.push_indent();
            cg.line("_spvs, _spe = parse_regex_all(_smsg_s, r'\\b(?P<k>[A-Za-z][A-Za-z0-9_.-]{1,31})\\s+=\\s+(?P<v>[^\\s,;]+)')");
            cg.line("if _spe == null && length(_spvs) >= 3 { for_each(_spvs) -> |_si, _sm| { _sk = get!(_sm, [\"k\"]); _sv = get!(_sm, [\"v\"]); if is_string(_sk) && is_string(_sv) { _skl = downcase(string!(_sk)); if _skl != \"\" && string!(_sv) != \"\" && get!(p, [_skl]) == null { p = set!(p, [_skl], strip_whitespace(string!(_sv))) } } }; if get!(p, [\"action\"]) == null { if contains(_smsg_s, \" is Allowed \") { p.action = \"Allowed\" } else if contains(_smsg_s, \" is Denied \") { p.action = \"Denied\" } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && contains(_smsg_s, \"->\") && contains(_smsg_s, \", action \") {");
            cg.push_indent();
            cg.line("_af, _afe = parse_regex(_smsg_s, r'(?P<src_ip>[0-9a-fA-F.:]+):(?P<src_port>\\d+)->(?P<dst_ip>[0-9a-fA-F.:]+):(?P<dst_port>\\d+)\\((?P<proto>[A-Za-z0-9]+)\\)(?:,\\s*from\\s+(?P<src_zone>\\S+)\\s+to\\s+(?P<dst_zone>\\S+))?(?:.*?,\\s*policy\\s+(?P<rule_id>\\S+))?(?:.*?,\\s*user\\s+(?P<user>[^,]+))?(?:.*?,\\s*app\\s+(?P<app_name>[^,]+))?(?:.*?,\\s*action\\s+(?P<action>[A-Za-z0-9_-]+))?(?:.*?,\\s*send\\s+(?P<bytes_out>\\d+)\\s+bytes)?(?:.*?,\\s*recv\\s+(?P<bytes_in>\\d+)\\s+bytes)?')");
            cg.line("if _afe == null { for_each(_af) -> |_ak, _av| { if is_string(_av) && strip_whitespace(string!(_av)) != \"\" && get!(p, [_ak]) == null { p = set!(p, [_ak], strip_whitespace(string!(_av))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-2. Space-separated arrow 5-tuple network/ADC/firewall syslog (`TCP src:p -> dst:p`).
            cg.line("if !_sk_done && contains(_smsg_s, \" -> \") {");
            cg.push_indent();
            cg.line("_saf, _safe = parse_regex(_smsg_s, r'\\b(?P<proto>TCP|UDP|ICMP|ICMP6|SCTP|GRE|ESP)\\s+(?P<src_ip>\\d{1,3}(?:\\.\\d{1,3}){3}):(?P<src_port>\\d+)\\s*->\\s*(?P<dst_ip>\\d{1,3}(?:\\.\\d{1,3}){3}):(?P<dst_port>\\d+)(?:.*?\\brule\\s+(?P<rule_id>\\S+))?(?:.*?\\baction\\s+(?P<action>[A-Za-z0-9_-]+))?')");
            cg.line("if _safe == null { for_each(_saf) -> |_ak, _av| { if is_string(_av) && strip_whitespace(string!(_av)) != \"\" && get!(p, [_ak]) == null { p = set!(p, [_ak], strip_whitespace(string!(_av))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-3. Extended CLF HTTP access line inside syslog (SAP ICM, Tomcat, Envoy, Nginx/Apache with timing).
            cg.line("if !_sk_done && contains(_smsg_s, \" HTTP/\") && contains(_smsg_s, \"[\") && contains(_smsg_s, \"\\\"\") {");
            cg.push_indent();
            cg.line(r#"_clf, _clfe = parse_regex(_smsg_s, r'^(?P<src_ip>[0-9a-fA-F.:]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<req_ts>[^\]]+)\]\s+"(?P<http_method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(?P<http_target>\S+)(?:\s+(?P<http_version>HTTP/[\d.]+))?"\s+(?P<http_status>\d{3})\s+(?P<bytes_out>\d+|-)(?:.*?"(?P<user_agent>[^"]+)")?')"#);
            cg.line("if _clfe == null { for_each(_clf) -> |_ck, _cv| { if _ck != \"req_ts\" && is_string(_cv) { _cvs = strip_whitespace(string!(_cv)); if _cvs != \"\" && _cvs != \"-\" && get!(p, [_ck]) == null { p = set!(p, [_ck], _cvs) } } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-4. Bracketed colon-KV + trailing command exec inside syslog (e.g. Snoopy).
            cg.line("if !_sk_done && starts_with(_smsg_s, \"[\") && contains(_smsg_s, \"]: \") {");
            cg.push_indent();
            cg.line("_bckv, _bckve = parse_regex(_smsg_s, r'^\\[(?P<kv>[^\\]]+)\\]:\\s+(?P<cmd_line>.+)$')");
            cg.line("if _bckve == null { _ckvs, _ckve = parse_regex_all(string!(_bckv.kv), r'(?:^|\\s)(?P<k>[A-Za-z_][A-Za-z0-9_.-]{1,24}):(?P<v>\\S+)'); if _ckve == null && length(_ckvs) >= 3 { for_each(_ckvs) -> |_ci, _cm| { _ck = downcase(string!(get!(_cm, [\"k\"]))); _cv = string!(get!(_cm, [\"v\"])); if _ck != \"\" && _cv != \"\" && get!(p, [_ck]) == null { p = set!(p, [_ck], _cv) } }; _cmdl = strip_whitespace(string!(_bckv.cmd_line)); if _cmdl != \"\" && get!(p, [\"cmd_line\"]) == null { p.cmd_line = _cmdl }; _sk_done = true } }");
            cg.pop_indent();
            cg.line("}");
            // 7h-5. Universal FIM / file-integrity syslog prose (AIDE, Tripwire, OSSEC/Samhain FIM).
            cg.line("if !_sk_done {");
            cg.push_indent();
            cg.line("_fiml = downcase(_smsg_s)");
            cg.line("if (contains(_fiml, \"found differences\") || contains(_fiml, \"integrity violation\") || contains(_fiml, \"file integrity\") || contains(_fiml, \"checksum mismatch\")) && (contains(_smsg_s, \"/\") || contains(_smsg_s, \":\\\\\")) {");
            cg.push_indent();
            cg.line("_fim, _fime = parse_regex(_smsg_s, r'(?i)\\b(?P<action>changed|added|removed|modified|created|deleted)\\b(?::\\s+|\\s+file\\s+)(?P<file_path>(?:/|[A-Za-z]:\\\\)[^\\s,;()]+)')");
            cg.line("if _fime == null {");
            cg.push_indent();
            cg.line("for_each(_fim) -> |_fk, _fv| { if is_string(_fv) && strip_whitespace(string!(_fv)) != \"\" && get!(p, [_fk]) == null { p = set!(p, [_fk], strip_whitespace(string!(_fv))) } }");
            cg.line(r#"_frl, _frle = parse_regex(_smsg_s, r'(?i)\bRule\s+"(?P<rule_name>[^"]+)"'); if _frle == null && get!(p, ["rule_name"]) == null { p.rule_name = string!(_frl.rule_name) }"#);
            cg.line("_fnd, _fnde = parse_regex(_smsg_s, r'(?i)\\bon\\s+node\\s+(?P<device_hostname>[A-Za-z0-9_.-]+)(?:\\s+\\((?P<src_ip>[0-9a-fA-F.:]+)\\))?'); if _fnde == null { _fh = get!(_fnd, [\"device_hostname\"]); if is_string(_fh) && string!(_fh) != \"\" && get!(p, [\"device_hostname\"]) == null { p.device_hostname = string!(_fh) }; _fi = get!(_fnd, [\"src_ip\"]); if is_string(_fi) && string!(_fi) != \"\" && get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_fi) } }");
            cg.line("_fus, _fuse = parse_regex(_smsg_s, r'(?i)\\bby\\s+user\\s+(?P<user>[A-Za-z0-9_.@\\\\-]+)'); if _fuse == null && get!(p, [\"user\"]) == null { p.user = string!(_fus.user) }");
            cg.line("_fsv, _fsve = parse_regex(_smsg_s, r'(?i)\\bseverity:\\s*(?P<severity>[A-Za-z0-9_-]+)'); if _fsve == null && get!(p, [\"severity\"]) == null { p.severity = string!(_fsv.severity) }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 7h-6. Universal `[AUDIT]` / HSM / appliance operation prose.
            cg.line("if !_sk_done && contains(_fiml, \"operation \") && contains(_fiml, \" by user \") {");
            cg.push_indent();
            cg.line("_aop, _aope = parse_regex(_smsg_s, r'(?i)\\boperation\\s+(?P<api_operation>[A-Za-z0-9_.-]+)\\s+by\\s+user\\s+(?P<user>[A-Za-z0-9_.@\\\\-]+)(?:\\s+from\\s+(?P<src_ip>[0-9a-fA-F.:]+))?(?:.*?\\bon\\s+(?:key|object|resource|file|vault)\\s+(?P<resource>\\S+))?(?:.*?\\bstatus\\s+(?P<status>[A-Za-z0-9_-]+))?')");
            cg.line("if _aope == null { for_each(_aop) -> |_ak, _av| { if is_string(_av) && strip_whitespace(string!(_av)) != \"\" && get!(p, [_ak]) == null { p = set!(p, [_ak], strip_whitespace(string!(_av))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-7. Access Manager / SSO syslog (`AuthAccept|AuthReject|AzAccept|AzReject <user> [<ts>] "<ip> <uri>"`).
            cg.line("if !_sk_done && (starts_with(_smsg_s, \"AuthAccept \") || starts_with(_smsg_s, \"AuthReject \") || starts_with(_smsg_s, \"AzAccept \") || starts_with(_smsg_s, \"AzReject \") || starts_with(_smsg_s, \"ValidateAccept \") || starts_with(_smsg_s, \"ValidateReject \")) {");
            cg.push_indent();
            cg.line(r#"_sso, _ssoe = parse_regex(_smsg_s, r'^(?P<event_type>(?:Auth|Az|Validate)(?:Accept|Reject))\s+(?P<user>\S+)\s+\[(?P<req_ts>[^\]]+)\]\s+"(?P<src_ip>[0-9a-fA-F.:]+)\s+(?P<url>\S+)"')"#);
            cg.line("if _ssoe == null { for_each(_sso) -> |_sk, _sv| { if _sk != \"req_ts\" && is_string(_sv) && strip_whitespace(string!(_sv)) != \"\" && get!(p, [_sk]) == null { p = set!(p, [_sk], strip_whitespace(string!(_sv))) } }; if get!(p, [\"auth_status\"]) == null { p.auth_status = if contains(string!(_sso.event_type), \"Reject\") { \"failure\" } else { \"success\" } }; if get!(p, [\"auth_protocol\"]) == null { p.auth_protocol = \"SSO\" }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-8. Bracketed FTP session syslog (`[FTP Session <id> <ip> <user>] <CMD> ... -> <code> <msg>`).
            cg.line("if !_sk_done && contains(_smsg_s, \"[FTP Session \") && contains(_smsg_s, \" -> \") {");
            cg.push_indent();
            cg.line("_fz, _fze = parse_regex(_smsg_s, r'\\[FTP Session\\s+(?P<session_id>\\d+)\\s+(?P<src_ip>[0-9a-fA-F.:]+)(?:\\s+(?P<user>[^\\]]+))?\\]\\s+(?P<ftp_command>[A-Z]+)(?:\\s+(?P<ftp_arg>.*?))?\\s*->\\s*(?P<reply_code>\\d{3})(?:\\s+(?P<reply_msg>.+))?$')");
            cg.line("if _fze == null { for_each(_fz) -> |_fk, _fv| { if is_string(_fv) && strip_whitespace(string!(_fv)) != \"\" && get!(p, [_fk]) == null { p = set!(p, [_fk], strip_whitespace(string!(_fv))) } }; if get!(p, [\"auth_protocol\"]) == null { p.auth_protocol = \"FTP\" }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-9. Windows Netlogon syslog (`[LOGON] [pid] DOMAIN: SamLogon: ... of user from host ... Returns 0x...`).
            cg.line("if !_sk_done && contains(_smsg_s, \"[LOGON]\") && contains(_smsg_s, \"SamLogon:\") {");
            cg.push_indent();
            cg.line("_nl, _nle = parse_regex(_smsg_s, r'\\[LOGON\\]\\s+\\[(?P<pid>\\d+)\\]\\s+(?P<domain>[A-Za-z0-9_.-]+):\\s+SamLogon:.*?\\blogon\\s+of\\s+(?P<user>\\S+)\\s+from\\s+(?P<workstation>\\S+)(?:.*?\\bReturns\\s+(?P<status_code>0x[0-9a-fA-F]+))?')");
            cg.line("if _nle == null { for_each(_nl) -> |_nk, _nv| { if is_string(_nv) && strip_whitespace(string!(_nv)) != \"\" && get!(p, [_nk]) == null { p = set!(p, [_nk], strip_whitespace(string!(_nv))) } }; _nlc = get!(_nl, [\"status_code\"]); if get!(p, [\"auth_status\"]) == null { p.auth_status = if is_string(_nlc) && downcase(string!(_nlc)) == \"0x0\" { \"success\" } else { \"failure\" } }; if get!(p, [\"auth_protocol\"]) == null { p.auth_protocol = \"Netlogon\" }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-10. Universal ISC Kea DHCPv4/v6 syslog.
            cg.line("if !_sk_done && (contains(_smsg_s, \"DHCP4_\") || contains(_smsg_s, \"DHCP6_\")) {");
            cg.push_indent();
            cg.line("_kea, _keae = parse_regex(_smsg_s, r'(?P<dhcp_action>DHCP[46]_[A-Z0-9_]+)\\s+\\[hwtype=\\d+\\s+(?P<src_mac>[0-9a-fA-F:]+)\\].*?lease\\s+(?P<lease_ip>[0-9a-fA-F.:]+)(?:.*?for\\s+(?P<lease_duration>\\d+)\\s+seconds)?')");
            cg.line("if _keae == null { for_each(_kea) -> |_kk, _kv| { if is_string(_kv) && strip_whitespace(string!(_kv)) != \"\" && get!(p, [_kk]) == null { p = set!(p, [_kk], strip_whitespace(string!(_kv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-11. Universal firewall `proto:<P> ... ip/port:<src>:<spt> -> <dst>:<dpt>` syslog.
            cg.line("if !_sk_done && contains(_smsg_s, \"ip/port:\") && contains(_smsg_s, \" -> \") {");
            cg.push_indent();
            cg.line(r#"_ipa, _ipae = parse_regex(_smsg_s, r'(?P<action>PERMIT|DENY|DROP|ALLOW|BLOCK|REJECT)\s+"(?P<rule_name>[^"]+)".*?proto:(?P<proto>[A-Za-z0-9]+)(?:,\s*len:(?P<bytes_out>\d+))?.*?ip/port:(?P<src_ip>[0-9a-fA-F.:]+):(?P<src_port>\d+)\s*->\s*(?P<dst_ip>[0-9a-fA-F.:]+):(?P<dst_port>\d+)')"#);
            cg.line("if _ipae == null { for_each(_ipa) -> |_ik, _iv| { if is_string(_iv) && strip_whitespace(string!(_iv)) != \"\" && get!(p, [_ik]) == null { p = set!(p, [_ik], strip_whitespace(string!(_iv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-12. Timestamp-first CLF HTTP inside syslog.
            cg.line("if !_sk_done && starts_with(_smsg_s, \"[\") && contains(_smsg_s, \" HTTP/\") && contains(_smsg_s, \"\\\"\") {");
            cg.push_indent();
            cg.line(r#"_tclf, _tclfe = parse_regex(_smsg_s, r'^\[(?P<req_ts>[^\]]+)\]\s+(?P<src_ip>[0-9a-fA-F.:]+)\s+\S+\s+(?P<user>\S+)\s+"(?P<http_method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(?P<url_path>\S+)\s+HTTP/(?P<http_version>[0-9.]+)"\s+(?P<http_status>\d{3})\s+(?P<bytes_out>\d+|-)(?:\s+(?P<duration_us>\d+))?(?:\s+backend=(?P<dst_addr>\S+))?')"#);
            cg.line("if _tclfe == null { for_each(_tclf) -> |_tk, _tv| { if _tk != \"req_ts\" && is_string(_tv) && strip_whitespace(string!(_tv)) != \"\" && strip_whitespace(string!(_tv)) != \"-\" && get!(p, [_tk]) == null { p = set!(p, [_tk], strip_whitespace(string!(_tv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-13. Universal RFC 8907 TACACS+ (`tac_plus`) authentication/authorization syslog.
            cg.line("if !_sk_done && contains(_smsg_s, \" for '\") && (contains(_smsg_s, \"login query\") || contains(_smsg_s, \"shell login\") || contains(_smsg_s, \"authorization query\") || contains(_smsg_s, \"enable query\") || contains(_smsg_s, \"pap login\")) {");
            cg.push_indent();
            cg.line(r#"_tac, _tace = parse_regex(_smsg_s, r'(?P<event_type>login\s+query|shell\s+login|authorization\s+query|enable\s+query|pap\s+login)\s+for\s+\x27(?P<user>[^\x27]+)\x27(?:.*?from\s+(?P<src_ip>[0-9a-fA-F.:]+))?(?:.*?on\s+(?P<dst_ip>[0-9a-fA-F.:]+))?(?:.*?cmd=\x27(?P<cmd_line>[^\x27]*)\x27)?.*?\b(?P<action>accepted|denied|failed|succeeded|permitted|rejected)\b')"#);
            cg.line("if _tace == null { for_each(_tac) -> |_tk, _tv| { if is_string(_tv) && strip_whitespace(string!(_tv)) != \"\" && get!(p, [_tk]) == null { p = set!(p, [_tk], strip_whitespace(string!(_tv))) } }; _tav = get!(_tac, [\"action\"]); _ta = if is_string(_tav) { string!(_tav) } else { \"\" }; if get!(p, [\"auth_status\"]) == null { p.auth_status = if _ta == \"accepted\" || _ta == \"succeeded\" || _ta == \"permitted\" { \"success\" } else { \"failure\" } }; if get!(p, [\"auth_protocol\"]) == null { p.auth_protocol = \"TACACS+\" }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-14. Universal proto-num 5-tuple syslog (`tcp(6) - <src> <spt> <dst> <dpt>: ...`).
            cg.line("if !_sk_done && (contains(_smsg_s, \"tcp(\") || contains(_smsg_s, \"udp(\") || contains(_smsg_s, \"icmp(\")) {");
            cg.push_indent();
            cg.line("_pn5, _pn5e = parse_regex(_smsg_s, r'(?P<proto>tcp|udp|icmp)\\(\\d+\\)\\s+\\S+\\s+(?P<src_ip>\\d{1,3}(?:\\.\\d{1,3}){3})\\s+(?P<src_port>\\d+)\\s+(?P<dst_ip>\\d{1,3}(?:\\.\\d{1,3}){3})\\s+(?P<dst_port>\\d+):(?:\\s+\\S+\\s+\\[(?P<bytes_in>\\d+)\\s+bytes\\])?')");
            cg.line("if _pn5e == null { for_each(_pn5) -> |_pk, _pv| { if is_string(_pv) && strip_whitespace(string!(_pv)) != \"\" && get!(p, [_pk]) == null { p = set!(p, [_pk], strip_whitespace(string!(_pv))) } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            // 7h-15. Oracle WebLogic angle-bracket delimited syslog (`####<ts> <sev> <subsys> <host> <srv> <thread> <user> ...`).
            cg.line("if !_sk_done && starts_with(_smsg_s, \"####<\") {");
            cg.push_indent();
            cg.line("_wlt, _wlte = parse_regex_all(slice!(_smsg_s, 4), r'<(?P<t>[^>]*)>')");
            cg.line("if _wlte == null && length(_wlt) >= 7 {");
            cg.push_indent();
            cg.line("_wv1 = get!(_wlt, [1, \"t\"]); _wl_sev = if is_string(_wv1) { strip_whitespace(string!(_wv1)) } else { \"\" }; if _wl_sev != \"\" && get!(p, [\"severity\"]) == null { p.severity = _wl_sev }");
            cg.line("_wv2 = get!(_wlt, [2, \"t\"]); _wl_svc = if is_string(_wv2) { strip_whitespace(string!(_wv2)) } else { \"\" }; if _wl_svc != \"\" && get!(p, [\"api_service\"]) == null { p.api_service = _wl_svc }");
            cg.line("_wv3 = get!(_wlt, [3, \"t\"]); _wl_hst = if is_string(_wv3) { strip_whitespace(string!(_wv3)) } else { \"\" }; if _wl_hst != \"\" && get!(p, [\"device_hostname\"]) == null { p.device_hostname = _wl_hst }");
            cg.line("_wv4 = get!(_wlt, [4, \"t\"]); _wl_srv = if is_string(_wv4) { strip_whitespace(string!(_wv4)) } else { \"\" }; if _wl_srv != \"\" && get!(p, [\"server_name\"]) == null { p.server_name = _wl_srv }");
            cg.line("_wv6 = get!(_wlt, [6, \"t\"]); _wl_usr = if is_string(_wv6) { strip_whitespace(string!(_wv6)) } else { \"\" }; if _wl_usr != \"\" && get!(p, [\"user\"]) == null { p.user = _wl_usr }");
            cg.line("_wv10 = get!(_wlt, [10, \"t\"]); _wl_cod = if is_string(_wv10) { strip_whitespace(string!(_wv10)) } else { \"\" }; if _wl_cod != \"\" && get!(p, [\"event_code\"]) == null { p.event_code = _wl_cod }");
            cg.line("_wv11 = get!(_wlt, [11, \"t\"]); _wl_dtl = if is_string(_wv11) { strip_whitespace(string!(_wv11)) } else { \"\" }; if _wl_dtl != \"\" && get!(p, [\"detail\"]) == null { p.detail = _wl_dtl }");
            cg.line("if get!(p, [\"api_operation\"]) == null { p.api_operation = if _wl_cod != \"\" { _wl_cod } else if _wl_svc != \"\" { _wl_svc } else { \"weblogic_event\" } }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 7h-16. Serverless FaaS `RequestId:` syslog & ADC/SLB bracketed-tag syslog.
            cg.line("if !_sk_done && contains(_smsg_s, \"RequestId:\") {");
            cg.push_indent();
            cg.line("_faas, _faase = parse_regex(_smsg_s, r'^(?P<api_operation>START|END|REPORT|INFO|WARN|WARNING|ERROR|DEBUG)\\s+RequestId:\\s+(?P<request_id>[A-Za-z0-9-]+)')");
            cg.line("if _faase == null { for_each(_faas) -> |_fk, _fv| { if is_string(_fv) && string!(_fv) != \"\" && get!(p, [_fk]) == null { p = set!(p, [_fk], string!(_fv)) } }; _fkvs, _fkve = parse_regex_all(_smsg_s, r'(?:^|\\s)(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,31})=(?:\"(?P<qv>[^\"]*)\"|(?P<uv>\\S+))'); if _fkve == null { for_each(_fkvs) -> |_fi, _fm| { _fk2 = get!(_fm, [\"k\"]); _fqv = get!(_fm, [\"qv\"]); _fuv = get!(_fm, [\"uv\"]); if is_string(_fk2) { _fv2 = if is_string(_fqv) { string!(_fqv) } else if is_string(_fuv) { string!(_fuv) } else { \"\" }; if _fv2 != \"\" && get!(p, [string!(_fk2)]) == null { p = set!(p, [string!(_fk2)], _fv2) } } } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_sk_done && starts_with(_smsg_s, \"[\") && (contains(_smsg_s, \"VIP \") || contains(_smsg_s, \"Real Server \") || contains(_smsg_s, \" from \")) {");
            cg.push_indent();
            cg.line("_adc_hit = false");
            cg.line("_avip, _avipe = parse_regex(_smsg_s, r'VIP\\s+(?P<dst_ip>\\d{1,3}(?:\\.\\d{1,3}){3})(?::(?P<dst_port>\\d+))?')");
            cg.line("if _avipe == null { _adip = get!(_avip, [\"dst_ip\"]); if is_string(_adip) && get!(p, [\"dst_ip\"]) == null { p.dst_ip = string!(_adip); _adc_hit = true }; _adpt = get!(_avip, [\"dst_port\"]); if is_string(_adpt) && string!(_adpt) != \"\" && get!(p, [\"dst_port\"]) == null { p.dst_port = string!(_adpt) } }");
            cg.line("_ars, _arse = parse_regex(_smsg_s, r'Real\\s+Server\\s+(?P<server_ip>\\d{1,3}(?:\\.\\d{1,3}){3})(?::(?P<server_port>\\d+))?')");
            cg.line("if _arse == null { _asip = get!(_ars, [\"server_ip\"]); if is_string(_asip) { if get!(p, [\"dst_ip\"]) == null { p.dst_ip = string!(_asip) } else if get!(p, [\"backend_ip\"]) == null { p.backend_ip = string!(_asip) }; _adc_hit = true }; _aspt = get!(_ars, [\"server_port\"]); if is_string(_aspt) && string!(_aspt) != \"\" && get!(p, [\"dst_port\"]) == null { p.dst_port = string!(_aspt) } }");
            cg.line("_afrm, _afrme = parse_regex(_smsg_s, r'\\bfrom\\s+(?P<src_ip>\\d{1,3}(?:\\.\\d{1,3}){3})(?::(?P<src_port>\\d+))?')");
            cg.line("if _afrme == null { _afip = get!(_afrm, [\"src_ip\"]); if is_string(_afip) && get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_afip); _adc_hit = true } }");
            cg.line("if _adc_hit { _akvs, _akve = parse_regex_all(_smsg_s, r'(?:^|\\s)(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,31})=(?:\"(?P<qv>[^\"]*)\"|(?P<uv>\\S+))'); if _akve == null { for_each(_akvs) -> |_ai, _am| { _ak2 = get!(_am, [\"k\"]); _aqv = get!(_am, [\"qv\"]); _auv = get!(_am, [\"uv\"]); if is_string(_ak2) { _av2 = if is_string(_aqv) { string!(_aqv) } else if is_string(_auv) { string!(_auv) } else { \"\" }; if _av2 != \"\" && get!(p, [string!(_ak2)]) == null { p = set!(p, [string!(_ak2)], _av2) } } } }; _sk_done = true }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            // 7i. Universal syslog app auth/HTTP security prose (sshd, lfd, LemonLDAP, Open-WebUI, Exim, ProFTPD, Dovecot).
            cg.line("if !_sk_done {");
            cg.push_indent();
            cg.line("_uv, _uve = parse_regex(_smsg_s, r'(?i)(?:INFO|WARN|WARNING|ERROR):\\s+(?P<src_ip>[0-9a-fA-F.:]+)(?::(?P<src_port>\\d+))?\\s+-\\s+\"(?P<http_method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\\s+(?P<url>\\S+)\\s+HTTP/[\\d.]+\"\\s+(?P<http_status>\\d{3})')");
            cg.line("if _uve == null { for_each(_uv) -> |_uk, _uvv| { if is_string(_uvv) && string!(_uvv) != \"\" && get!(p, [_uk]) == null { p = set!(p, [_uk], string!(_uvv)) } }; _sk_done = true }");
            cg.line("if !_sk_done {");
            cg.push_indent();
            cg.line("_sml = downcase(_smsg_s)");
            cg.line("_sm_fail = contains(_sml, \"login failed\") || contains(_sml, \"login failure\") || contains(_sml, \"failed login\") || contains(_sml, \"failed ssh login\") || contains(_sml, \"failed to login\") || contains(_sml, \"failed to auth\") || contains(_sml, \"failed to validate user\") || contains(_sml, \"failed password\") || contains(_sml, \"bad password\") || contains(_sml, \"bad pam password\") || contains(_sml, \"wrong password\") || contains(_sml, \"incorrect password\") || contains(_sml, \"incorrect username\") || contains(_sml, \"invalid user\") || contains(_sml, \"invalid auth\") || contains(_sml, \"invalid cred\") || contains(_sml, \"invalid handshake initiation\") || contains(_sml, \"authentication fail\") || contains(_sml, \"authentication error\") || contains(_sml, \"authentication attempt\") || contains(_sml, \"auth failure\") || contains(_sml, \"auth-failure\") || contains(_sml, \"auth-unauthorized\") || contains(_sml, \"auth-invalid\") || contains(_sml, \"mfa failure\") || contains(_sml, \"can't find user\") || contains(_sml, \"unknown user\") || contains(_sml, \"no such user found\") || contains(_sml, \"access denied\") || contains(_sml, \"unauthorized\") || contains(_sml, \"forbidden\") || contains(_sml, \"ssl handshake failure\") || contains(_sml, \"blocked in csf\") || contains(_sml, \"banning \") || contains(_sml, \"rejected rcpt\") || contains(_sml, \"password authentication failed\") || contains(_sml, \"failed sign-in\") || contains(_sml, \"unable to negotiate with\") || contains(_sml, \"banner exchange: connection from\") || contains(_sml, \"disconnected from authenticating user\") || contains(_sml, \"nt_status_\") || contains(_sml, \"fail login: client\") || contains(_sml, \"530 permission denied\") || contains(_sml, \"attempted to login\")");
            cg.line("_sm_ok = !_sm_fail && (contains(_sml, \"has succeeded\") || contains(_sml, \"logged in\") || contains(_sml, \"login succeeded\") || contains(_sml, \"auth-success\") || contains(_sml, \"authenticated\") || contains(_sml, \"accepted password\") || contains(_sml, \"accepted publickey\") || contains(_sml, \"close session: user\"))");
            cg.line("if _sm_fail || _sm_ok {");
            cg.push_indent();
            cg.line("if get!(p, [\"auth_status\"]) == null { p.auth_status = if _sm_ok { \"success\" } else { \"failure\" } }");
            cg.line("_sip, _sipe = parse_regex(_smsg_s, r'(?:::ffff:)?(?P<src_ip>(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3})(?:(?::|\\s+port\\s+)(?P<src_port>\\d{1,5}))?')");
            cg.line("if _sipe == null { _sipv = get!(_sip, [\"src_ip\"]); if is_string(_sipv) && string!(_sipv) != \"\" && get!(p, [\"src_ip\"]) == null { p.src_ip = string!(_sipv) }; _sptv = get!(_sip, [\"src_port\"]); if is_string(_sptv) && string!(_sptv) != \"\" && get!(p, [\"src_port\"]) == null { p.src_port = string!(_sptv) } }");
            cg.line(r#"_su, _sue = parse_regex(_smsg_s, r'(?i)(?:invalid\s+user\s+|for\s+(?:invalid\s+user\s+|username\s+|user\s+)?|user(?:name)?\s*[=:\s\[]+)[\x27"]?(?P<u>[A-Za-z0-9_.@\\-]{2,64})[\x27"\]]?')"#);
            cg.line("if _sue == null { _suv = get!(_su, [\"u\"]); if is_string(_suv) { _sus = replace(replace(string!(_suv), r'^[\\x27\"\\[\\(,;:]+', \"\"), r'[\\x27\"\\]\\),;:]+$', \"\"); _sul = downcase(_sus); if _sus != \"\" && !is_ipv4(_sus) && _sul != \"user\" && _sul != \"username\" && _sul != \"from\" && _sul != \"ip\" && _sul != \"the\" && _sul != \"with\" && _sul != \"failed\" && _sul != \"invalid\" && _sul != \"password\" && _sul != \"login\" && _sul != \"auth\" && get!(p, [\"user\"]) == null { p.user = _sus } } }");
            cg.line("_sk_done = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
        }
        DetectedFormat::Cef => {
            cg.line("_cp = split(work, \"CEF:\", limit: 2)");
            cg.line("_cwork = if length(_cp) == 2 { \"CEF:\" + strip_whitespace(string!(_cp[1])) } else if match(work, r'^\\d+\\|[^|]+\\|[^|]+\\|[^|]*\\|[^|]+\\|[^|]+\\|[^|]+\\|') { \"CEF:\" + work } else { work }");
            // Boundary-aware unescaped `=` escaper on the CEF extension substring only (after the
            // 7th unescaped `|`), leaving the 7 CEF header fields untouched. Mirrors
            // `profiler::sanitize_cef_unescaped_equals` 1:1.
            cg.line(r#"_cm, _cmerr = parse_regex(_cwork, r'^(?P<hdr>CEF:[^|\\]*(?:\\.[^|\\]*)*(?:\|[^|\\]*(?:\\.[^|\\]*)*){6}\|)(?P<ext>[\s\S]*)$')"#);
            cg.line("if _cmerr == null {");
            cg.push_indent();
            cg.line("_chdr = get!(_cm, [\"hdr\"])");
            cg.line("_cext_raw = get!(_cm, [\"ext\"])");
            cg.line("if is_string(_chdr) && is_string(_cext_raw) && contains(string!(_cext_raw), \"=\") {");
            cg.push_indent();
            cg.line("_cext_norm = string!(_cext_raw)");
            cg.line("if match(_cext_norm, r';\\s*[A-Za-z_][A-Za-z0-9_.-]{0,47}=') { _cext_norm = replace(_cext_norm, r'\\s*;\\s*([A-Za-z_][A-Za-z0-9_.-]{0,47}=)', \" $1\") }");
            cg.line("_cext_norm = replace(_cext_norm, r'(^|\\s)([A-Za-z_][A-Za-z0-9_.-]{0,47})=\\s+', \"$1$2=\")");
            cg.line("_ctoks = split(_cext_norm, \" \")");
            cg.line("_cout = []");
            cg.line("_prev_comma = false");
            cg.line("for_each(_ctoks) -> |_ci, _ct| {");
            cg.push_indent();
            cg.line("_ct_out = _ct");
            cg.line("if contains(_ct, \"=\") {");
            cg.push_indent();
            cg.line(r#"_is_cef_key = match(_ct, r'^[A-Za-z][A-Za-z0-9._-]{0,47}=') && !(_prev_comma && match(_ct, r'(?i)^(?:CN|OU|O|DC|L|ST|C|UID|E|EMAILADDRESS)='))"#);
            cg.line("if _is_cef_key {");
            cg.push_indent();
            cg.line("_ckv = split(_ct, \"=\", limit: 2)");
            cg.line("if length(_ckv) == 2 {");
            cg.push_indent();
            cg.line("_ck = string!(_ckv[0])");
            cg.line("_cv = string!(_ckv[1])");
            cg.line(r#"if contains(_cv, "=") { _cv = replace(replace(replace(replace(replace(_cv, "\\\\", "__NANO_BS__"), "\\=", "__NANO_EQ__"), "=", "\\="), "__NANO_EQ__", "\\="), "__NANO_BS__", "\\\\") }"#);
            cg.line("_ct_out = _ck + \"=\" + _cv");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line(r#"_ct_out = replace(replace(replace(replace(replace(_ct, "\\\\", "__NANO_BS__"), "\\=", "__NANO_EQ__"), "=", "\\="), "__NANO_EQ__", "\\="), "__NANO_BS__", "\\\\")"#);
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("_cout = push(_cout, _ct_out)");
            cg.line("if _ct != \"\" { _prev_comma = ends_with(_ct, \",\") }");
            cg.pop_indent();
            cg.line("}");
            cg.line("_cwork = string!(_chdr) + join(_cout, \" \")");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("_parsed, _err = parse_cef(_cwork, translate_custom_fields: true)");
            cg.line("if _err != null { _parsed, _err = parse_cef(_cwork, translate_custom_fields: false, strict: false); if _err == null { for_each([\"cs1\",\"cs2\",\"cs3\",\"cs4\",\"cs5\",\"cs6\",\"cn1\",\"cn2\",\"cn3\"]) -> |_cki, _ck| { _lk = _ck + \"Label\"; _lbl = get!(_parsed, [_lk]); _val = get!(_parsed, [_ck]); if is_string(_lbl) && string!(_lbl) != \"\" && _val != null { _parsed = set!(_parsed, [string!(_lbl)], _val); _parsed = remove!(_parsed, [_ck]); _parsed = remove!(_parsed, [_lk]) } } } }");
            cg.line("if _err == null {");
            cg.push_indent();
            cg.line("p = _parsed");
            cg.line("if length(_cp) == 2 {");
            cg.push_indent();
            cg.line("_cpre = replace(strip_whitespace(string!(_cp[0])), r'^<\\d{1,3}>(?:\\d+\\s+)?', \"\")");
            cg.line("if _cpre != \"\" {");
            cg.push_indent();
            cg.line("_cpm, _cperr = parse_regex(_cpre, r'^(?P<timestamp>\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+\\d{1,2}\\s+(?:\\d{4}\\s+)?\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)(?:\\s+(?P<hostname>[A-Za-z0-9_.-]+))?')");
            cg.line("if _cperr == null {");
            cg.push_indent();
            cg.line("if get!(p, [\"timestamp\"]) == null && get!(p, [\"rt\"]) == null && get!(p, [\"deviceReceiptTime\"]) == null { _cts = get!(_cpm, [\"timestamp\"]); if is_string(_cts) && string!(_cts) != \"\" { p.timestamp = string!(_cts) } }");
            cg.line("if get!(p, [\"hostname\"]) == null && get!(p, [\"dvchost\"]) == null { _ch = get!(_cpm, [\"hostname\"]); if is_string(_ch) && string!(_ch) != \"\" && !ends_with(string!(_ch), \":\") { p.hostname = string!(_ch) } }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("}");
        }
        DetectedFormat::Leef => {
            cg.line("_lp = split(work, \"LEEF:\", limit: 2)");
            cg.line("_lwork = if length(_lp) == 2 { \"LEEF:\" + string!(_lp[1]) } else { work }");
            cg.line("_lm, _err = parse_regex(_lwork, r'^LEEF:(?P<leef_ver>[^|]+)\\|(?P<vendor>[^|]*)\\|(?P<product>[^|]*)\\|(?P<version>[^|]*)\\|(?P<event_id>[^|]*)\\|(?P<body>.*)$')");
            cg.line("if _err == null {");
            cg.push_indent();
            cg.line("_lver_raw = get!(_lm, [\"leef_ver\"])");
            cg.line("_lver = if is_string(_lver_raw) { string!(_lver_raw) } else { \"\" }");
            cg.line("_lbody = get!(_lm, [\"body\"])");
            cg.line("_body_s = if is_string(_lbody) { string!(_lbody) } else { \"\" }");
            cg.line("_delim = if contains(_body_s, \"\\t\") { \"\\t\" } else { \" \" }");
            cg.line("if starts_with(_lver, \"2\") {");
            cg.push_indent();
            cg.line("if starts_with(_body_s, \"||\") {");
            cg.push_indent();
            cg.line("_delim = \"|\"");
            cg.line("_body_s = slice!(_body_s, 2)");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line("_dm, _derr = parse_regex(_body_s, r'^(?P<d>[^|]|0[xX][0-9A-Fa-f]{2}|x[0-9A-Fa-f]{2})\\|(?P<rest>.*)$')");
            cg.line("if _derr == null {");
            cg.push_indent();
            cg.line("_dtok_raw = get!(_dm, [\"d\"])");
            cg.line("_drest_raw = get!(_dm, [\"rest\"])");
            cg.line("_dtok = if is_string(_dtok_raw) { string!(_dtok_raw) } else { \"\" }");
            cg.line("if is_string(_drest_raw) { _body_s = string!(_drest_raw) }");
            cg.line("_dtok_lc = downcase(_dtok)");
            cg.line("if _dtok_lc == \"0x09\" || _dtok_lc == \"x09\" { _delim = \"\\t\" } else if _dtok_lc == \"0x7c\" || _dtok_lc == \"x7c\" { _delim = \"|\" } else if _dtok_lc == \"0x5e\" || _dtok_lc == \"x5e\" { _delim = \"^\" } else if _dtok_lc == \"0x2c\" || _dtok_lc == \"x2c\" { _delim = \",\" } else if _dtok_lc == \"0x3b\" || _dtok_lc == \"x3b\" { _delim = \";\" } else if length(_dtok) == 1 { _delim = _dtok }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("_kv, _err = parse_key_value(_body_s, field_delimiter: _delim)");
            cg.line("if _err == null { p = _kv }");
            cg.line("p.leef_version = _lver");
            cg.line("p.vendor = get!(_lm, [\"vendor\"])");
            cg.line("p.product = get!(_lm, [\"product\"])");
            cg.line("p.product_version = get!(_lm, [\"version\"])");
            cg.line("p.version = get!(_lm, [\"version\"])");
            cg.line("p.event_id = get!(_lm, [\"event_id\"])");
            cg.line("if length(_lp) == 2 {");
            cg.push_indent();
            cg.line("_lpre = replace(strip_whitespace(string!(_lp[0])), r'^<\\d{1,3}>(?:\\d+\\s+)?', \"\")");
            cg.line("if _lpre != \"\" {");
            cg.push_indent();
            cg.line("_lpm, _lperr = parse_regex(_lpre, r'^(?P<timestamp>\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+\\d{1,2}\\s+(?:\\d{4}\\s+)?\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)(?:\\s+(?P<hostname>[A-Za-z0-9_.-]+))?')");
            cg.line("if _lperr == null {");
            cg.push_indent();
            cg.line("if get!(p, [\"timestamp\"]) == null && get!(p, [\"devTime\"]) == null && get!(p, [\"rt\"]) == null { _lts = get!(_lpm, [\"timestamp\"]); if is_string(_lts) && string!(_lts) != \"\" { p.timestamp = string!(_lts) } }");
            cg.line("if get!(p, [\"hostname\"]) == null && get!(p, [\"dvchost\"]) == null && get!(p, [\"devName\"]) == null { _lh = get!(_lpm, [\"hostname\"]); if is_string(_lh) && string!(_lh) != \"\" && !ends_with(string!(_lh), \":\") { p.hostname = string!(_lh) } }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("parse_ok = true");
            cg.pop_indent();
            cg.line("}");
        }
        DetectedFormat::KeyValue => {
            cg.line("if contains(work, \"=\") {");
            cg.push_indent();
            emit_lenient_kv_parse(cg, framing);
            cg.pop_indent();
            cg.line("}");
        }
        DetectedFormat::SectionKv => {
            cg.line("_skv_raw = replace(work, \"\\r\\n\", \"\\n\")");
            cg.line("_skv_lines = split(_skv_raw, \"\\n\")");
            cg.line("_skv_p = {}");
            cg.line("_skv_sec = \"\"");
            cg.line("_skv_last_sec = \"\"");
            cg.line("_skv_last_key = \"\"");
            cg.line("_skv_kv = 0");
            cg.line("_skv_secs = 0");
            cg.line("for_each(_skv_lines) -> |_li, _ln| {");
            cg.push_indent();
            cg.line("_trim = strip_whitespace(_ln)");
            cg.line("if _trim != \"\" {");
            cg.push_indent();
            cg.line("_is_ind = starts_with(_ln, \"\\t\") || starts_with(_ln, \"  \")");
            cg.line("if !_is_ind {");
            cg.push_indent();
            cg.line("_skv_handled = false");
            cg.line("if _li == 0 && !contains(_trim, \"=\") && get!(_skv_p, [\"timestamp\"]) == null && match(_trim, r'^(?:\\d{1,2}/\\d{1,2}/\\d{4}\\s+\\d{1,2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:\\s+[APap][Mm])?|\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}|[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})') {");
            cg.push_indent();
            cg.line("_skv_p = set!(_skv_p, [\"timestamp\"], _trim)");
            cg.line("_skv_last_sec = \"\"");
            cg.line("_skv_last_key = \"\"");
            cg.line("_skv_handled = true");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_skv_handled && _li == 0 && starts_with(_trim, \"MSWinEventLog\\t\") {");
            cg.push_indent();
            cg.line("_sn = split(_trim, \"\\t\")");
            cg.line("if length(_sn) >= 12 {");
            cg.push_indent();
            cg.line("if is_string(_sn[2]) { _skv_p = set!(_skv_p, [\"LogName\"], strip_whitespace(string!(_sn[2]))) }");
            cg.line("if is_string(_sn[4]) { _skv_p = set!(_skv_p, [\"timestamp\"], strip_whitespace(string!(_sn[4]))) }");
            cg.line("if is_string(_sn[5]) { _skv_p = set!(_skv_p, [\"EventCode\"], strip_whitespace(string!(_sn[5]))) }");
            cg.line("if is_string(_sn[6]) { _skv_p = set!(_skv_p, [\"SourceName\"], strip_whitespace(string!(_sn[6]))) }");
            cg.line("if is_string(_sn[10]) { _skv_p = set!(_skv_p, [\"ComputerName\"], strip_whitespace(string!(_sn[10]))) }");
            cg.line("_skv_kv = _skv_kv + 5");
            cg.line("_skv_handled = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_skv_handled {");
            cg.push_indent();
            cg.line("_sh, _sh_err = parse_regex(_trim, r'^(?P<sec>[A-Za-z][A-Za-z0-9 _/()-]{1,60}):$')");
            cg.line("if _sh_err == null {");
            cg.push_indent();
            cg.line("_sh_s = get!(_sh, [\"sec\"])");
            cg.line("if is_string(_sh_s) {");
            cg.push_indent();
            cg.line("_skv_sec = replace(downcase(strip_whitespace(string!(_sh_s))), r'[^a-z0-9]+', \"_\")");
            cg.line("_skv_sec = replace(_skv_sec, r'^_+|_+$', \"\")");
            cg.line("_skv_secs = _skv_secs + 1");
            cg.line("_skv_last_sec = \"\"");
            cg.line("_skv_last_key = \"\"");
            cg.line("_skv_handled = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_skv_handled {");
            cg.push_indent();
            cg.line("_eq, _eq_err = parse_regex(_trim, r'^(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,60})=(?P<v>.*)$')");
            cg.line("if _eq_err == null {");
            cg.push_indent();
            cg.line("_ek = get!(_eq, [\"k\"])");
            cg.line("_ev = get!(_eq, [\"v\"])");
            cg.line("if is_string(_ek) && is_string(_ev) {");
            cg.push_indent();
            cg.line("_skv_sec = \"\"");
            cg.line("_k_raw = string!(_ek)");
            cg.line("_v_raw = strip_whitespace(string!(_ev))");
            cg.line("_skv_p = set!(_skv_p, [_k_raw], _v_raw)");
            cg.line("_skv_kv = _skv_kv + 1");
            cg.line("_skv_last_sec = \"\"");
            cg.line("_skv_last_key = _k_raw");
            cg.line("_skv_handled = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_skv_handled {");
            cg.push_indent();
            cg.line("_cl, _cl_err = parse_regex(_trim, r'^(?P<k>[A-Za-z][A-Za-z0-9 _/().-]{0,60}?):\\s+(?P<v>.*)$')");
            cg.line("if _cl_err == null {");
            cg.push_indent();
            cg.line("_ck = get!(_cl, [\"k\"])");
            cg.line("_cv = get!(_cl, [\"v\"])");
            cg.line("if is_string(_ck) && is_string(_cv) {");
            cg.push_indent();
            cg.line("_skv_sec = \"\"");
            cg.line("_kn = replace(downcase(strip_whitespace(string!(_ck))), r'[^a-z0-9]+', \"_\")");
            cg.line("_kn = replace(_kn, r'^_+|_+$', \"\")");
            cg.line("_v_raw = strip_whitespace(string!(_cv))");
            cg.line("if _kn != \"\" { _skv_p = set!(_skv_p, [_kn], _v_raw); _skv_kv = _skv_kv + 1; _skv_last_sec = \"\"; _skv_last_key = _kn; _skv_handled = true }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_skv_handled && get!(_skv_p, [\"message\"]) == null { _skv_p = set!(_skv_p, [\"message\"], _trim) }");
            cg.pop_indent();
            cg.line("} else {");
            cg.push_indent();
            cg.line("_ind_handled = false");
            cg.line("_ik, _ik_err = parse_regex(_ln, r'^\\s+(?P<k>[A-Za-z][A-Za-z0-9 _/().-]{0,60}?)\\s*(?::(?:\\s+|$)|=\\s*)(?P<v>.*)$')");
            cg.line("if _ik_err == null {");
            cg.push_indent();
            cg.line("_ikk = get!(_ik, [\"k\"])");
            cg.line("_ikv = get!(_ik, [\"v\"])");
            cg.line("if is_string(_ikk) && is_string(_ikv) {");
            cg.push_indent();
            cg.line("_kn = replace(downcase(strip_whitespace(string!(_ikk))), r'[^a-z0-9]+', \"_\")");
            cg.line("_kn = replace(_kn, r'^_+|_+$', \"\")");
            cg.line("_v_raw = strip_whitespace(string!(_ikv))");
            cg.line("if _kn != \"\" {");
            cg.push_indent();
            cg.line("if _skv_sec != \"\" { _skv_p = set!(_skv_p, [_skv_sec, _kn], _v_raw); _skv_last_sec = _skv_sec; _skv_last_key = _kn } else { _skv_p = set!(_skv_p, [_kn], _v_raw); _skv_last_sec = \"\"; _skv_last_key = _kn }");
            cg.line("_skv_kv = _skv_kv + 1");
            cg.line("_ind_handled = true");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if !_ind_handled && _skv_last_key != \"\" {");
            cg.push_indent();
            cg.line("_prev = if _skv_last_sec != \"\" { get!(_skv_p, [_skv_last_sec, _skv_last_key]) } else { get!(_skv_p, [_skv_last_key]) }");
            cg.line("_prev_s = if is_string(_prev) { string!(_prev) } else { \"\" }");
            cg.line("_joined = if _prev_s == \"\" || _prev_s == \"-\" { _trim } else { _prev_s + \" \" + _trim }");
            cg.line("if _skv_last_sec != \"\" { _skv_p = set!(_skv_p, [_skv_last_sec, _skv_last_key], _joined) } else { _skv_p = set!(_skv_p, [_skv_last_key], _joined) }");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            cg.line("if _skv_kv >= 3 && (_skv_secs >= 1 || _skv_kv >= 5) { p = _skv_p; parse_ok = true }");
        }
        DetectedFormat::Csv { headers } => {
            let min_cols = headers.len().clamp(1, 2);
            let is_named_header = headers.len() >= 2
                && !headers
                    .iter()
                    .enumerate()
                    .all(|(i, h)| h == &format!("col_{i}"));
            if headers.len() >= 2 {
                cg.line("if contains(work, \",\") && !starts_with(strip_whitespace(work), \"#\") {");
                cg.push_indent();
            }
            cg.line("_row, _err = parse_csv(work)");
            cg.line("if _err == null {");
            cg.push_indent();
            cg.line("_rlen = length(_row)");
            cg.line(&format!("if _rlen >= {min_cols} {{"));
            cg.push_indent();
            if is_named_header {
                let check_n = headers.len().min(3);
                let mut checks = Vec::with_capacity(check_n);
                for (i, hdr) in headers.iter().take(check_n).enumerate() {
                    cg.line(&format!("_h{i} = if {i} < _rlen && is_string(_row[{i}]) {{ strip_whitespace(string!(_row[{i}])) }} else {{ \"\" }}"));
                    checks.push(format!("_h{i} == {}", vrl_quote_str(hdr)));
                }
                cg.line(&format!("if !({}) {{", checks.join(" && ")));
                cg.push_indent();
            }
            if !is_named_header {
                cg.line("for_each(_row) -> |_ci, _cv| {");
                cg.push_indent();
                cg.line("p = set!(p, [\"col_\" + to_string(_ci)], _cv)");
                cg.pop_indent();
                cg.line("}");
            } else if headers.len() > 16 {
                let hdr_lits: Vec<String> = headers.iter().map(|h| vrl_quote_str(h)).collect();
                cg.line(&format!("_hdrs = [{}]", hdr_lits.join(", ")));
                cg.line("for_each(_row) -> |_ci, _cv| {");
                cg.push_indent();
                cg.line("_h, _herr = get(_hdrs, [_ci])");
                cg.line("if _herr == null && is_string(_h) { p = set!(p, [string!(_h)], _cv) }");
                cg.pop_indent();
                cg.line("}");
            } else {
                for (idx, hdr) in headers.iter().enumerate() {
                    let lhs = vrl_assign_path("p", hdr);
                    cg.line(&format!("if {idx} < _rlen {{ {lhs} = _row[{idx}] }}"));
                }
            }
            cg.line("parse_ok = true");
            if is_named_header {
                cg.pop_indent();
                cg.line("}");
            }
            cg.pop_indent();
            cg.line("}");
            cg.pop_indent();
            cg.line("}");
            if headers.len() >= 2 {
                cg.pop_indent();
                cg.line("}");
            }
        }
        DetectedFormat::UnstructuredText => {
            for rule in &framing.regex_templates {
                if rule.name == "app_security_prose" {
                    // 1:1 mirror of `profiler::parse_app_security_prose_line`
                    cg.line("if !parse_ok && !starts_with(strip_whitespace(work), \"#\") && !starts_with(strip_whitespace(work), \"{\") {");
                    cg.push_indent();
                    cg.line("_apw = strip_whitespace(work)");
                    cg.line("_ap_gin, _ap_gine = parse_regex(_apw, r'^(?:\\[GIN\\]\\s+)?(?P<timestamp>\\d{4}[-/]\\d{2}[-/]\\d{2}(?:[T ]|\\s+-\\s+)\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?)\\s*\\|\\s*(?P<http_status>\\d{3})\\s*\\|\\s*[^|]+\\|\\s*(?P<src_ip>[0-9a-fA-F.:]+)\\s*\\|\\s*(?P<http_method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\\s+\"?(?P<url>[^\"\\s]+)\"?')");
                    cg.line("if _ap_gine == null { p = _ap_gin; p.message = _apw; p._matched_template = \"app_security_prose\"; parse_ok = true }");
                    cg.line("if !parse_ok { _ap_uv, _ap_uve = parse_regex(_apw, r'(?i)(?:INFO|WARN|WARNING|ERROR):\\s+(?P<src_ip>[0-9a-fA-F.:]+)(?::(?P<src_port>\\d+))?\\s+-\\s+\"(?P<http_method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\\s+(?P<url>\\S+)\\s+HTTP/[\\d.]+\"\\s+(?P<http_status>\\d{3})'); if _ap_uve == null { p = _ap_uv; p.message = _apw; p._matched_template = \"app_security_prose\"; parse_ok = true } }");
                    cg.line("if !parse_ok && starts_with(_apw, \"RT_FLOW_SESSION_\") { _ap_srx, _ap_srxe = parse_regex(_apw, r'^(?P<event_type>RT_FLOW_SESSION_[A-Z_]+):\\s+.*?(?P<src_ip>\\d{1,3}(?:\\.\\d{1,3}){3})/(?P<src_port>\\d+)->(?P<dst_ip>\\d{1,3}(?:\\.\\d{1,3}){3})/(?P<dst_port>\\d+)(?:\\s+(?P<app_name>\\S+))?'); if _ap_srxe == null { p = _ap_srx; p.message = _apw; p._matched_template = \"app_security_prose\"; parse_ok = true } }");
                    cg.line("if !parse_ok && contains(_apw, \"[**]\") { _ap_sn, _ap_sne = parse_regex(_apw, r'^(?P<timestamp>\\d{2}/\\d{2}/\\d{4}-\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)\\s+\\[\\*\\*\\]\\s+\\[(?P<signature_id>[^\\]]+)\\]\\s+(?P<signature>.+?)\\s+\\[\\*\\*\\](?:.*?\\{(?P<proto>[A-Za-z0-9_-]+)\\}\\s+(?P<src_ip>[0-9a-fA-F.:]+?)(?::(?P<src_port>\\d+))?\\s*->\\s*(?P<dst_ip>[0-9a-fA-F.:]+?)(?::(?P<dst_port>\\d+))?)?'); if _ap_sne == null { p = _ap_sn; p.message = _apw; p._matched_template = \"app_security_prose\"; parse_ok = true } }");
                    cg.line("if !parse_ok { _ap_td, _ap_tde = parse_regex(_apw, r'^(?P<timestamp>\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)\\s+(?P<proto>IP6?|ARP)\\s+(?P<src_ip>\\d{1,3}(?:\\.\\d{1,3}){3})\\.(?P<src_port>\\d+)\\s*>\\s*(?P<dst_ip>\\d{1,3}(?:\\.\\d{1,3}){3})\\.(?P<dst_port>\\d+):'); if _ap_tde == null { p = _ap_td; p.message = _apw; p._matched_template = \"app_security_prose\"; parse_ok = true } }");
                    cg.line(r#"if !parse_ok && contains(_apw, "[pid ") && contains(_apw, ": Client \"") { _ap_ftp, _ap_ftpe = parse_regex(_apw, r'^(?P<timestamp>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+\[pid\s+(?P<pid>\d+)\]\s+(?:\[(?P<user>[^\]]+)\]\s+)?(?P<event_type>(?:OK|FAIL)\s+[A-Z]+|CONNECT):\s+Client\s+"(?P<src_ip>[0-9a-fA-F.:]+)"(?:,\s*"(?P<file_path>[^"]+)")?'); if _ap_ftpe == null { _fo = { "auth_protocol": "FTP", "message": _apw, "_matched_template": "app_security_prose" }; for_each(_ap_ftp) -> |_fk, _fv| { if is_string(_fv) && strip_whitespace(string!(_fv)) != "" { _fo = set!(_fo, [_fk], strip_whitespace(string!(_fv))) } }; _fev = get!(_ap_ftp, ["event_type"]); _fo.auth_status = if is_string(_fev) && starts_with(upcase(string!(_fev)), "FAIL") { "failure" } else { "success" }; p = _fo; parse_ok = true } }"#);
                    cg.line("if !parse_ok {");
                    cg.push_indent();
                    cg.line("_apl = downcase(_apw)");
                    cg.line("_ap_fail = false; for_each([\"login failed\", \"login failure\", \"failed login\", \"failed ssh login\", \"failed to login\", \"failed to auth\", \"failed to validate user\", \"failed password\", \"bad password\", \"bad pam password\", \"wrong password\", \"incorrect password\", \"incorrect username\", \"bad credentials\", \"password authentication failed\", \"invalid user\", \"invalid auth\", \"invalid cred\", \"invalid handshake initiation\", \"authentication fail\", \"authentication error\", \"authentication attempt\", \"auth failure\", \"auth-failure\", \"auth-unauthorized\", \"auth-invalid\", \"mfa failure\", \"can't find user\", \"unknown user\", \"no such user found\", \"access denied\", \"unauthorized\", \"forbidden\", \"ssl handshake failure\", \"blocked in csf\", \"rate-limited\", \"to denylist\", \"banning \", \"failed sign-in\", \"client login failed\", \"does not exist\", \"logon failed\", \"mislukte login\", \"echec de la tentative de connexion\", \"unable to negotiate with\", \"banner exchange: connection from\", \"disconnected from authenticating user\", \"nt_status_\", \"fail login: client\", \"530 permission denied\", \"attempted to login\"]) -> |_fi, _fk| { if !_ap_fail && contains(_apl, _fk) { _ap_fail = true } }");
                    cg.line("_ap_ok = false; if !_ap_fail { for_each([\"has succeeded\", \"logged in\", \"login succeeded\", \"auth-success\", \"authenticated\", \"accepted password\", \"accepted publickey\", \"close session: user\"]) -> |_oi, _okw| { if !_ap_ok && contains(_apl, _okw) { _ap_ok = true } } }");
                    cg.line("if _ap_fail || _ap_ok {");
                    cg.push_indent();
                    cg.line("_ap_st = if _ap_ok { \"success\" } else { \"failure\" }");
                    cg.line("_apo = { \"auth_status\": _ap_st, \"message\": _apw, \"_matched_template\": \"app_security_prose\" }");
                    cg.line("_ap_has = false");
                    cg.line("_ap_ip, _ap_ipe = parse_regex(_apw, r'(?:::ffff:)?(?P<src_ip>(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3})(?:(?::|\\s+port\\s+)(?P<src_port>\\d{1,5}))?')");
                    cg.line("if _ap_ipe == null { _aip = get!(_ap_ip, [\"src_ip\"]); if is_string(_aip) && string!(_aip) != \"\" { _apo.src_ip = string!(_aip); _ap_has = true }; _apt = get!(_ap_ip, [\"src_port\"]); if is_string(_apt) && string!(_apt) != \"\" { _apo.src_port = string!(_apt) } }");
                    cg.line(r#"_ap_u, _ap_ue = parse_regex(_apw, r'(?i)(?:invalid\s+user\s+|for\s+(?:invalid\s+user\s+|username\s+|user\s+)?|user(?:name)?\s*[=:\s\[]+|role\s+|login:\s+)[\x27"]?(?P<u>[A-Za-z0-9_.@\\-]{2,64})[\x27"\]]?')"#);
                    cg.line("if _ap_ue != null { _ap_u, _ap_ue = parse_regex(_apw, r'/(?P<u>[A-Za-z_][A-Za-z0-9_.-]{1,63})@\\d{1,3}\\.') }");
                    cg.line("if _ap_ue == null { _au = get!(_ap_u, [\"u\"]); if is_string(_au) { _aus = replace(replace(string!(_au), r'^[\\x27\"\\[\\(,;:]+', \"\"), r'[\\x27\"\\]\\),;:]+$', \"\"); _aul = downcase(_aus); if _aus != \"\" && !is_ipv4(_aus) && !includes([\"user\", \"username\", \"from\", \"ip\", \"the\", \"with\", \"failed\", \"invalid\", \"password\", \"login\", \"auth\"], _aul) { _apo.user = _aus; _ap_has = true } } }");
                    cg.line("if _ap_has {");
                    cg.push_indent();
                    cg.line("_ap_ts, _ap_tse = parse_regex(_apw, r'(?P<ts>\\d{4}[-/]\\d{2}[-/]\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:[.,]\\d+)?(?:\\s*[+-]\\d{2}:?\\d{2}|Z)?|\\d{2}/\\d{2}/\\d{4},?\\s+\\d{1,2}:\\d{2}:\\d{2}(?:\\s+[APap][Mm])?|\\d{2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\\d{4}:\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:\\s+[+-]\\d{4})?|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})')");
                    cg.line("if _ap_tse == null { _ats = get!(_ap_ts, [\"ts\"]); if is_string(_ats) && string!(_ats) != \"\" { _apo.timestamp = string!(_ats) } }");
                    cg.line("_ap_lv, _ap_lve = parse_regex(_apw, r'(?i)\\b(?P<lvl>CRIT|CRITICAL|ERR|ERROR|WARN|WARNING|INFO|INF|NOTICE|FATAL|AUDIT)\\b')");
                    cg.line("if _ap_lve == null { _alv = get!(_ap_lv, [\"lvl\"]); if is_string(_alv) && string!(_alv) != \"\" { _apo.log_level = string!(_alv) } }");
                    cg.line("p = _apo; parse_ok = true");
                    cg.pop_indent();
                    cg.line("}");
                    cg.pop_indent();
                    cg.line("}");
                    cg.pop_indent();
                    cg.line("}");
                    cg.pop_indent();
                    cg.line("}");
                    continue;
                }
                let skip_hash_comments = rule.name.starts_with("positional_")
                    || rule.pattern.contains("(?P<col_0>");
                if skip_hash_comments {
                    cg.line("if !parse_ok && !starts_with(strip_whitespace(work), \"#\") {");
                } else {
                    cg.line("if !parse_ok {");
                }
                cg.push_indent();
                cg.line(&format!(
                    "_m, _err = parse_regex(work, {})",
                    vrl_regex_lit(&rule.pattern)
                ));
                cg.line("if _err == null {");
                cg.push_indent();
                // For headered positional regexes (TSV, space-delimited VPC Flow, pipe-delimited),
                // skip row 0 when the first 2 named captures equal their own column names!
                let tsv_hdr_names: Vec<String> = if rule.name.starts_with("positional_") {
                    let mut names = Vec::new();
                    let mut rest = rule.pattern.as_str();
                    while let Some(pos) = rest.find("(?P<") {
                        rest = &rest[pos + 4..];
                        if let Some(end) = rest.find('>') {
                            let nm = &rest[..end];
                            if !nm.starts_with("col_") {
                                names.push(nm.to_string());
                            }
                            rest = &rest[end + 1..];
                        } else {
                            break;
                        }
                        if names.len() >= 2 {
                            break;
                        }
                    }
                    names
                } else {
                    Vec::new()
                };
                if tsv_hdr_names.len() == 2 {
                    let h0 = vrl_quote_str(&tsv_hdr_names[0]);
                    let h1 = vrl_quote_str(&tsv_hdr_names[1]);
                    cg.line(&format!(
                        "_th0 = replace(downcase(strip_whitespace(to_string(get!(_m, [{h0}])) ?? \"\")), r'[^a-z0-9]+', \"_\")"
                    ));
                    cg.line(&format!(
                        "_th1 = replace(downcase(strip_whitespace(to_string(get!(_m, [{h1}])) ?? \"\")), r'[^a-z0-9]+', \"_\")"
                    ));
                    cg.line(&format!(
                        "if !(_th0 == {h0} && _th1 == {h1}) {{"
                    ));
                    cg.push_indent();
                }
                cg.line("p = _m");
                cg.line(&format!(
                    "p._matched_template = {}",
                    vrl_quote_str(&rule.name)
                ));
                cg.line("parse_ok = true");
                if tsv_hdr_names.len() == 2 {
                    cg.pop_indent();
                    cg.line("}");
                }
                cg.pop_indent();
                cg.line("}");
                cg.pop_indent();
                cg.line("}");
            }
        }
    }
}

/// Built-in deterministic OCSF 1.9/1.10 profile inference unioned with `OcsfContract::global()`.
pub(crate) fn canonicalize_target_path<'a>(
    contract: &OcsfContract,
    class_uid: u32,
    raw_path: &'a str,
) -> Option<&'a str> {
    if raw_path.starts_with("unmapped.") || contract.attribute_exists(class_uid, raw_path) {
        return Some(raw_path);
    }
    let alias = match raw_path {
        "module.name" => Some("module.file.name"),
        "module.path" => Some("module.file.path"),
        "module.hashes" => Some("module.file.hashes"),
        "process.path" => Some("process.file.path"),
        "actor.process.path" => Some("actor.process.file.path"),
        "process.parent_process.path" => Some("process.parent_process.file.path"),
        "file.hash" => Some("file.hashes"),
        _ => None,
    };
    if let Some(a) = alias {
        if contract.attribute_exists(class_uid, a) {
            return Some(a);
        }
    }
    None
}

fn collect_object_array_subpaths(
    canon_root: &str,
    op: &TransformOp,
    out: &mut BTreeSet<String>,
) {
    if let TransformOp::Object { fields } | TransformOp::ObjectArray { fields } = op {
        for (k, sub) in fields {
            let child = format!("{canon_root}.{k}");
            out.insert(child.clone());
            collect_object_array_subpaths(&child, sub, out);
        }
    }
}

fn infer_static_profiles(branch: &BranchSpec, contract: &OcsfContract) -> BTreeSet<String> {
    let mut emitted_paths = BTreeSet::new();
    for b in &branch.bindings {
        if let Some(canon) = canonicalize_target_path(contract, branch.class_uid, &b.target_path) {
            emitted_paths.insert(canon.to_string());
            collect_object_array_subpaths(canon, &b.transform, &mut emitted_paths);
        }
    }
    if let Some(st) = &branch.status {
        if st.emit_disposition {
            emitted_paths.insert("disposition_id".to_string());
            emitted_paths.insert("disposition".to_string());
        }
    }

    let valid_contract_profiles: BTreeSet<&str> = contract.valid_profiles().into_iter().collect();
    let valid_explicit: BTreeSet<String> = branch
        .explicit_profiles
        .iter()
        .filter(|p| valid_contract_profiles.contains(p.as_str()))
        .cloned()
        .collect();

    let mut profiles: BTreeSet<String> = contract
        .infer_required_profiles_with_declared(branch.class_uid, &emitted_paths, &valid_explicit)
        .into_iter()
        .collect();

    // Ensure any explicit valid profile stays declared even if it has no class-level required attrs.
    for p in valid_explicit {
        profiles.insert(p);
    }

    profiles
}

fn emit_activity(cg: &mut Codegen<'_>, rule: &ActivityRule) {
    match rule {
        ActivityRule::Constant {
            activity_id,
            activity_name,
        } => {
            cg.line(&format!("activity_id = {activity_id}"));
            cg.line(&format!("activity_name = {}", vrl_quote_str(activity_name)));
        }
        ActivityRule::Mapped {
            source,
            cases,
            default_id,
            default_name,
        } => {
            let (src_v, src_k) = cg.emit_transform(source, 0);
            let src_s = cg.emit_to_string(&src_v, src_k);
            cg.line(&format!("_k = downcase(strip_whitespace({src_s}))"));
            if cases.is_empty() {
                cg.line(&format!("activity_id = {default_id}"));
                cg.line(&format!("activity_name = {}", vrl_quote_str(default_name)));
            } else {
                let id_pairs: Vec<String> = cases
                    .iter()
                    .map(|(tok, (aid, _))| {
                        format!("{}: {aid}", vrl_quote_str(&tok.to_ascii_lowercase()))
                    })
                    .collect();
                let name_pairs: Vec<String> = cases
                    .iter()
                    .map(|(tok, (_, aname))| {
                        format!(
                            "{}: {}",
                            vrl_quote_str(&tok.to_ascii_lowercase()),
                            vrl_quote_str(aname)
                        )
                    })
                    .collect();
                cg.line(&format!("_aid_map = {{ {} }}", id_pairs.join(", ")));
                cg.line(&format!("_aname_map = {{ {} }}", name_pairs.join(", ")));
                cg.line("_av_id = if _k != \"\" { get!(_aid_map, [_k]) } else { null }");
                cg.line("_av_name = if _k != \"\" { get!(_aname_map, [_k]) } else { null }");
                cg.line(&format!(
                    "activity_id = if is_integer(_av_id) {{ int!(_av_id) }} else {{ {default_id} }}"
                ));
                cg.line(&format!(
                    "activity_name = if is_string(_av_name) {{ string!(_av_name) }} else {{ {} }}",
                    vrl_quote_str(default_name)
                ));
            }
        }
    }
}

fn emit_status(cg: &mut Codegen<'_>, rule: Option<&StatusRule>) {
    cg.line("status_id = 0");
    cg.line("status_str = \"Unknown\"");

    let Some(rule) = rule else {
        return;
    };

    if rule.emit_disposition {
        cg.line("disposition_id = 0");
        cg.line("disposition_str = \"Unknown\"");
    }

    let (src_v, src_k) = cg.emit_transform(&rule.source, 0);
    let src_s = cg.emit_to_string(&src_v, src_k);
    cg.line(&format!("_k = downcase(strip_whitespace({src_s}))"));

    let fail_arr: Vec<String> = rule
        .failure_values
        .iter()
        .map(|s| vrl_quote_str(&s.to_ascii_lowercase()))
        .collect();
    let succ_arr: Vec<String> = rule
        .success_values
        .iter()
        .map(|s| vrl_quote_str(&s.to_ascii_lowercase()))
        .collect();

    if !fail_arr.is_empty() && !succ_arr.is_empty() {
        cg.line(&format!("if includes([{}], _k) {{", fail_arr.join(", ")));
        cg.push_indent();
        cg.line("status_id = 2; status_str = \"Failure\"");
        if rule.emit_disposition {
            cg.line("disposition_id = 2; disposition_str = \"Blocked\"");
        }
        cg.pop_indent();
        cg.line(&format!(
            "}} else if includes([{}], _k) {{",
            succ_arr.join(", ")
        ));
        cg.push_indent();
        cg.line("status_id = 1; status_str = \"Success\"");
        if rule.emit_disposition {
            cg.line("disposition_id = 1; disposition_str = \"Allowed\"");
        }
        cg.pop_indent();
        cg.line("}");
    } else if !fail_arr.is_empty() {
        cg.line(&format!("if includes([{}], _k) {{", fail_arr.join(", ")));
        cg.push_indent();
        cg.line("status_id = 2; status_str = \"Failure\"");
        if rule.emit_disposition {
            cg.line("disposition_id = 2; disposition_str = \"Blocked\"");
        }
        cg.pop_indent();
        cg.line("}");
    } else if !succ_arr.is_empty() {
        cg.line(&format!("if includes([{}], _k) {{", succ_arr.join(", ")));
        cg.push_indent();
        cg.line("status_id = 1; status_str = \"Success\"");
        if rule.emit_disposition {
            cg.line("disposition_id = 1; disposition_str = \"Allowed\"");
        }
        cg.pop_indent();
        cg.line("}");
    }
}

fn is_windows_xml_level_source(format: &DetectedFormat, severity_source: Option<&TransformOp>) -> bool {
    if *format != DetectedFormat::Xml {
        return false;
    }
    fn op_ends_with_level(op: &TransformOp) -> bool {
        match op {
            TransformOp::Path { segments } => segments
                .last()
                .is_some_and(|s| s.eq_ignore_ascii_case("level")),
            TransformOp::Coalesce { paths } => paths
                .iter()
                .any(|p| p.last().is_some_and(|s| s.eq_ignore_ascii_case("level"))),
            _ => false,
        }
    }
    severity_source.is_some_and(op_ends_with_level)
}

fn emit_severity(
    cg: &mut Codegen<'_>,
    severity_source: Option<&TransformOp>,
    windows_xml_level: bool,
) {
    cg.line("severity_id = 1");
    cg.line("severity_str = \"Informational\"");

    let Some(op) = severity_source else {
        return;
    };

    let (sv, sk_kind) = cg.emit_transform(op, 0);
    let ss = cg.emit_to_string(&sv, sk_kind);
    cg.line(&format!("_k = downcase(strip_whitespace({ss}))"));
    if windows_xml_level {
        // Windows Event Log XML `<Level>`: 1=Critical(5), 2=Error->High(4), 3=Warning->Medium(3),
        // 0/4/5=LogAlways/Information/Verbose->Informational(1). Textual levels remain supported.
        cg.line("if includes([\"1\", \"critical\", \"crit\", \"alert\"], _k) { severity_id = 5; severity_str = \"Critical\" } else if includes([\"2\", \"high\", \"error\", \"err\"], _k) { severity_id = 4; severity_str = \"High\" } else if includes([\"3\", \"medium\", \"warn\", \"warning\"], _k) { severity_id = 3; severity_str = \"Medium\" } else if includes([\"low\"], _k) { severity_id = 2; severity_str = \"Low\" } else if includes([\"fatal\", \"emerg\", \"emergency\"], _k) { severity_id = 6; severity_str = \"Fatal\" } else if includes([\"0\", \"4\", \"5\", \"info\", \"informational\", \"verbose\"], _k) { severity_id = 1; severity_str = \"Informational\" }");
    } else {
        cg.line("if includes([\"low\", \"2\"], _k) { severity_id = 2; severity_str = \"Low\" } else if includes([\"medium\", \"warn\", \"warning\", \"3\"], _k) { severity_id = 3; severity_str = \"Medium\" } else if includes([\"high\", \"error\", \"err\", \"4\"], _k) { severity_id = 4; severity_str = \"High\" } else if includes([\"critical\", \"crit\", \"alert\", \"5\"], _k) { severity_id = 5; severity_str = \"Critical\" } else if includes([\"fatal\", \"emerg\", \"emergency\", \"6\"], _k) { severity_id = 6; severity_str = \"Fatal\" } else if _k != \"\" { _sf, _sferr = to_float(_k); if _sferr == null { if _sf >= 9.0 { severity_id = 5; severity_str = \"Critical\" } else if _sf >= 7.0 { severity_id = 4; severity_str = \"High\" } else if _sf >= 4.0 { severity_id = 3; severity_str = \"Medium\" } else if _sf >= 1.0 { severity_id = 2; severity_str = \"Low\" } } }");
    }
}

fn collect_strippable_source_paths(
    op: &TransformOp,
    uncond_out: &mut BTreeSet<Vec<String>>,
    coalesce_out: &mut Vec<Vec<Vec<String>>>,
) {
    match op {
        TransformOp::Path { segments } => {
            if is_strippable_segment_path(segments) {
                uncond_out.insert(segments.clone());
            }
        }
        TransformOp::Coalesce { paths } => {
            let mut group: Vec<Vec<String>> = Vec::new();
            for segs in paths {
                if is_strippable_segment_path(segs) && !group.contains(segs) {
                    group.push(segs.clone());
                }
            }
            if group.len() == 1 {
                uncond_out.insert(group.remove(0));
            } else if group.len() > 1 && !coalesce_out.contains(&group) {
                coalesce_out.push(group);
            }
        }
        // Do NOT strip the entire `KvArrayLookup` array (e.g. Windows EventData.Data[]) since a
        // lookup consumes only one named key/value element from a multi-entry array.
        TransformOp::KvArrayLookup { .. } | TransformOp::Constant { .. } => {}
        TransformOp::Concat { parts, .. } => {
            for part in parts {
                collect_strippable_source_paths(part, uncond_out, coalesce_out);
            }
        }
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            for sub in fields.values() {
                collect_strippable_source_paths(sub, uncond_out, coalesce_out);
            }
        }
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::HashEntryArray { input, .. } => {
            collect_strippable_source_paths(input, uncond_out, coalesce_out);
        }
    }
}

/// Extract canonical duplicate-sibling leaf stems for a consumed source path (zero vendor hardcoding).
/// Returns only meaningful stems (`host`, `path`, `timestamp`/`time`, `region`, `method`, `scheme`,
/// `ip`/`clientip`, `useragent`, `statuscode`, `referer`, `message`, `id`) so runtime value-aware
/// duplicate stripping removes identical sibling copies (e.g. `proxy.host == host`,
/// `proxy.path == path`, `timestamp == proxy.timestamp`, `executionRegion == proxy.region`)
/// while preserving any differing value or distinct vendor field losslessly.
fn canonical_duplicate_stems(segments: &[String]) -> Vec<&'static str> {
    let normalized = normalize_vrl_path_segments(segments);
    let Some(raw_leaf) = normalized.iter().rev().find_map(|s| match s {
        VrlPathSeg::Key(k) => Some(k.as_str()),
        _ => None,
    }) else {
        return Vec::new();
    };
    let norm: String = raw_leaf
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if norm.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut push = |s: &'static str| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    if norm == "id" {
        push("id");
        return out;
    }
    if norm == "timestamp" || norm.ends_with("timestamp") {
        push("timestamp");
        push("time");
    } else if norm == "time" || norm.ends_with("time") {
        push("time");
        push("timestamp");
    }
    if norm == "host"
        || norm == "hostname"
        || norm.ends_with("host")
        || norm.ends_with("hostname")
    {
        push("host");
        push("hostname");
    }
    if norm == "path" || norm.ends_with("path") {
        push("path");
    }
    if norm == "region" || norm.ends_with("region") {
        push("region");
    }
    if norm == "method" || norm.ends_with("method") {
        push("method");
    }
    if norm == "scheme" || norm.ends_with("scheme") {
        push("scheme");
    }
    if norm == "clientip" || norm.ends_with("clientip") {
        push("clientip");
        push("ip");
    } else if norm == "ip"
        || raw_leaf.ends_with("_ip")
        || raw_leaf.ends_with("-ip")
        || raw_leaf.ends_with("Ip")
        || raw_leaf.ends_with("IP")
        || matches!(
            norm.as_str(),
            "srcip"
                | "dstip"
                | "destip"
                | "sourceip"
                | "remoteip"
                | "callerip"
                | "userip"
                | "proxyip"
                | "natip"
                | "trueip"
                | "socketip"
                | "edgeip"
                | "originip"
                | "serverip"
                | "cip"
                | "sip"
        )
    {
        push("ip");
    }
    if norm == "useragent" || norm.ends_with("useragent") {
        push("useragent");
    }
    if norm == "statuscode" || norm.ends_with("statuscode") {
        push("statuscode");
    }
    if norm == "referer"
        || norm == "referrer"
        || norm.ends_with("referer")
        || norm.ends_with("referrer")
    {
        push("referer");
    }
    if norm == "message" || norm.ends_with("message") {
        push("message");
    }
    out
}

fn is_strippable_segment_path(segments: &[String]) -> bool {
    if segments.is_empty() || segments.iter().any(|s| s.is_empty()) {
        return false;
    }
    let normalized = normalize_vrl_path_segments(segments);
    !normalized.is_empty()
        && !normalized
            .iter()
            .any(|seg| matches!(seg, VrlPathSeg::Wildcard))
}

/// Remove paths whose strict prefix is already being stripped, and sort any numeric array
/// indices in descending order so removing a higher index never shifts a lower index.
fn prune_redundant_consumed_paths(paths: BTreeSet<Vec<String>>) -> Vec<Vec<String>> {
    let mut kept: Vec<Vec<String>> = paths
        .iter()
        .filter(|segs| {
            !(1..segs.len()).any(|prefix_len| paths.contains(&segs[..prefix_len].to_vec()))
        })
        .cloned()
        .collect();
    kept.sort_by(|a, b| {
        let na = normalize_vrl_path_segments(a);
        let nb = normalize_vrl_path_segments(b);
        for (sa, sb) in na.iter().zip(nb.iter()) {
            let ord = match (sa, sb) {
                (VrlPathSeg::Index(ia), VrlPathSeg::Index(ib)) => ib.cmp(ia),
                (VrlPathSeg::Key(ka), VrlPathSeg::Key(kb)) => ka.cmp(kb),
                (VrlPathSeg::Key(_), VrlPathSeg::Index(_)) => std::cmp::Ordering::Less,
                (VrlPathSeg::Index(_), VrlPathSeg::Key(_)) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Equal,
            };
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        na.len().cmp(&nb.len()).then_with(|| a.cmp(b))
    });
    kept
}

/// Remove a consumed path from `_u`: as literal keys, then as the nested path. `del` edits `_u`
/// in place; `_u = remove!(_u, ...)` copied it for every consumed field (NAN-6180).
fn emit_strip(cg: &mut Codegen<'_>, segments: &[String], normalized: &[VrlPathSeg]) {
    let exact = vrl_direct_key_path("_u", segments);
    let nested = vrl_direct_path("_u", normalized);
    cg.line(&format!("del({exact}, compact: true)"));
    if nested != exact {
        cg.line(&format!("del({nested}, compact: true)"));
    }
}

fn emit_stripped_unmapped_var(
    cg: &mut Codegen<'_>,
    consumed_paths: &[Vec<String>],
    coalesce_groups: &[Vec<Vec<String>>],
) {
    cg.line("_u = p");
    for segs in consumed_paths {
        let normalized = normalize_vrl_path_segments(segs);
        if normalized.is_empty()
            || normalized
                .iter()
                .any(|seg| matches!(seg, VrlPathSeg::Wildcard))
        {
            continue;
        }
        emit_strip(cg, segs, &normalized);
    }

    // Collect canonical-stem lookup entries from unconditional consumed paths.
    let mut stem_entries: Vec<(String, &'static str)> = Vec::new();
    let mut seen_entries: BTreeSet<(String, &'static str)> = BTreeSet::new();
    for segs in consumed_paths {
        let normalized = normalize_vrl_path_segments(segs);
        if normalized.is_empty()
            || normalized
                .iter()
                .any(|seg| matches!(seg, VrlPathSeg::Wildcard))
        {
            continue;
        }
        let stems = canonical_duplicate_stems(segs);
        if stems.is_empty() {
            continue;
        }
        let exact_arr = vrl_path_array(segs);
        let norm_arr = vrl_path_seg_array(&normalized);
        for stem in stems {
            if seen_entries.insert((exact_arr.clone(), stem)) {
                stem_entries.push((exact_arr.clone(), stem));
            }
            if norm_arr != exact_arr && seen_entries.insert((norm_arr.clone(), stem)) {
                stem_entries.push((norm_arr.clone(), stem));
            }
        }
    }

    let has_coalesce_stems = coalesce_groups
        .iter()
        .flat_map(|g| g.iter())
        .any(|segs| !canonical_duplicate_stems(segs).is_empty());
    let track_cv_map = !stem_entries.is_empty() || has_coalesce_stems;

    if track_cv_map && !coalesce_groups.is_empty() {
        cg.line("_cv_map = {}");
    }

    // For `Coalesce` ops, strip ONLY the winning non-empty branch (plus empty/sentinel candidates)
    // so if an event carries two different non-empty sibling values (e.g. `host != proxy.host` or
    // `executionRegion != proxy.region`), the non-winning distinct value is preserved in `.unmapped`!
    for group in coalesce_groups {
        cg.line("_cwin = false");
        for segs in group {
            let normalized = normalize_vrl_path_segments(segs);
            if normalized.is_empty()
                || normalized
                    .iter()
                    .any(|seg| matches!(seg, VrlPathSeg::Wildcard))
            {
                continue;
            }
            let exact = vrl_direct_key_path("p", segs);
            let nested = vrl_direct_path("p", &normalized);
            cg.line(&format!("_ct = {exact}"));
            if nested != exact {
                cg.line(&format!("if _ct == null {{ _ct = {nested} }}"));
            }
            cg.line("if _ct == \"\" || _ct == \"-\" {");
            cg.push_indent();
            emit_strip(cg, segs, &normalized);
            cg.pop_indent();
            cg.line("} else if !_cwin && _ct != null {");
            cg.push_indent();
            emit_strip(cg, segs, &normalized);
            cg.line("_cwin = true");
            let stems = canonical_duplicate_stems(segs);
            if !stems.is_empty() {
                cg.line("_cv = if is_array(_ct) { if length(array!(_ct)) == 1 { array!(_ct)[0] } else { null } } else { _ct }");
                cg.line("if _cv != null && _cv != \"\" && !is_object(_cv) {");
                cg.push_indent();
                for stem in stems {
                    let qs = vrl_quote_str(stem);
                    cg.line(&format!(
                        "_cl = get!(_cv_map, [{qs}]); _cn = if is_array(_cl) {{ push(array!(_cl), _cv) }} else {{ [_cv] }}; _cv_map = set!(_cv_map, [{qs}], _cn)"
                    ));
                }
                cg.pop_indent();
                cg.line("}");
            }
            cg.pop_indent();
            cg.line("}");
        }
    }

    // Runtime value-aware duplicate-sibling strip over top-level and 1-level-nested keys in `_u`:
    // strips a scalar leaf ONLY when its normalized leaf name matches a consumed canonical stem
    // (exact or suffix match, with `id` exact-only) AND its runtime value equals the consumed raw
    // value. Any differing value (e.g. `proxy.host != host`) or distinct vendor key is preserved.
    if track_cv_map {
        cg.line("if _u != {} {");
        cg.push_indent();
        if coalesce_groups.is_empty() {
            cg.line("_cv_map = {}");
        }
        if !stem_entries.is_empty() {
            let items: Vec<String> = stem_entries
                .iter()
                .map(|(path_arr, stem)| {
                    format!("{{ \"p\": {path_arr}, \"s\": {} }}", vrl_quote_str(stem))
                })
                .collect();
            cg.line(&format!("for_each([{}]) -> |_ci, _ce| {{", items.join(", ")));
            cg.push_indent();
            cg.line("_cv = get!(p, _ce.p)");
            cg.line("if is_array(_cv) { _cv = if length(array!(_cv)) == 1 { array!(_cv)[0] } else { null } }");
            cg.line("if _cv != null && _cv != \"\" && !is_object(_cv) { _cl = get!(_cv_map, [_ce.s]); _cn = if is_array(_cl) { push(array!(_cl), _cv) } else { [_cv] }; _cv_map = set!(_cv_map, [_ce.s], _cn) }");
            cg.pop_indent();
            cg.line("}");
        }
        cg.line("if _cv_map != {} {");
        cg.push_indent();
        cg.line("_cs_keys = keys(_cv_map)");
        cg.line("for_each(_u) -> |_uk, _uv| {");
        cg.push_indent();
        cg.line("if is_object(_uv) {");
        cg.push_indent();
        cg.line("for_each(object!(_uv)) -> |_sk, _sv| {");
        cg.push_indent();
        cg.line("_svv = if is_array(_sv) && length(array!(_sv)) == 1 { array!(_sv)[0] } else { _sv }");
        cg.line("if _svv != null && _svv != \"\" && !is_object(_svv) && !is_array(_svv) {");
        cg.push_indent();
        cg.line("_nk = replace(replace(downcase(_sk), \"_\", \"\"), \"-\", \"\")");
        cg.line("if _nk == \"referrer\" { _nk = \"referer\" }");
        cg.line("_dup = false");
        cg.line("_vals = get!(_cv_map, [_nk])");
        cg.line("if is_array(_vals) && includes(array!(_vals), _svv) { _dup = true } else { for_each(_cs_keys) -> |_ki, _ks| { if !_dup && _ks != \"id\" && ends_with(_nk, _ks) { _vals2 = get!(_cv_map, [_ks]); if is_array(_vals2) && includes(array!(_vals2), _svv) { _dup = true } } } }");
        cg.line("if _dup { _u = remove!(_u, [_uk, _sk], compact: true) }");
        cg.pop_indent();
        cg.line("}");
        cg.pop_indent();
        cg.line("}");
        cg.pop_indent();
        cg.line("} else {");
        cg.push_indent();
        cg.line("_uvv = if is_array(_uv) && length(array!(_uv)) == 1 { array!(_uv)[0] } else { _uv }");
        cg.line("if _uvv != null && _uvv != \"\" && !is_object(_uvv) && !is_array(_uvv) {");
        cg.push_indent();
        cg.line("_nk = replace(replace(downcase(_uk), \"_\", \"\"), \"-\", \"\")");
        cg.line("if _nk == \"referrer\" { _nk = \"referer\" }");
        cg.line("_dup = false");
        cg.line("_vals = get!(_cv_map, [_nk])");
        cg.line("if is_array(_vals) && includes(array!(_vals), _uvv) { _dup = true } else { for_each(_cs_keys) -> |_ki, _ks| { if !_dup && _ks != \"id\" && ends_with(_nk, _ks) { _vals2 = get!(_cv_map, [_ks]); if is_array(_vals2) && includes(array!(_vals2), _uvv) { _dup = true } } } }");
        cg.line("if _dup { _u = remove!(_u, [_uk], compact: true) }");
        cg.pop_indent();
        cg.line("}");
        cg.pop_indent();
        cg.line("}");
        cg.pop_indent();
        cg.line("}");
        cg.line("_u = compact(_u, string: false, array: false, null: false, object: true)");
        cg.pop_indent();
        cg.line("}");
        cg.pop_indent();
        cg.line("}");
    }
}

fn emit_branch(
    cg: &mut Codegen<'_>,
    ir: &OcsfParserIr,
    branch: &BranchSpec,
    hoisted_time: Option<&TransformOp>,
    emit_static_marker: bool,
) {
    cg.line(&format!(
        "# Branch: {} -> {} ({})",
        branch.name.replace('\n', " "),
        branch.class_name.replace('\n', " "),
        branch.class_uid
    ));

    // 1. Time (reuse program-level hoisted `time_ms` whenever identical across branches,
    // or when a non-Base branch omitted `time` in a partial-timestamp shard while the feed
    // has a canonical hoisted timestamp).
    let has_syslog_prefix = ir.framing.envelope == EnvelopeKind::SyslogPrefix;
    if hoisted_time.is_some()
        && (branch.time.as_ref() == hoisted_time
            || (branch.time.is_none() && branch.class_uid != 0))
    {
        cg.line("time_ms = _hoisted_time_ms");
    } else {
        cg.line("time_ms = 0");
        if let Some(time_op) = &branch.time {
            cg.emit_event_time_ms("time_ms", time_op, has_syslog_prefix);
        } else if has_syslog_prefix {
            let syslog_ts_op = TransformOp::ParseTimestamp {
                input: Box::new(TransformOp::Path {
                    segments: vec!["_syslog_ts".to_string()],
                }),
                format_hint: None,
            };
            cg.emit_event_time_ms("time_ms", &syslog_ts_op, false);
        }
    }

    // 2. Activity & type_uid
    emit_activity(cg, &branch.activity);
    cg.line(&format!("class_uid = {}", branch.class_uid));
    cg.line("type_uid = class_uid * 100 + activity_id");

    // 3. Status & optional disposition
    emit_status(cg, branch.status.as_ref());

    // 4. Severity
    emit_severity(
        cg,
        branch.severity_source.as_ref(),
        is_windows_xml_level_source(&ir.framing.format, branch.severity_source.as_ref()),
    );

    // 5. Base OCSF envelope (assign directly to `.` rather than a local `ocsf` variable so
    // VRL 0.39's `TypeState::local` stays small across nested `if` blocks — 2.4x faster compile).
    let q_class = vrl_quote_str(&branch.class_name);
    let q_cat = vrl_quote_str(&branch.category_name);
    let q_ver = vrl_quote_str(&ir.ocsf_version);
    let q_src = vrl_quote_str(&ir.source_type);
    let prod = if ir.product_name.trim().is_empty() {
        ir.source_type.as_str()
    } else {
        ir.product_name.as_str()
    };
    let vend = if ir.vendor_name.trim().is_empty() {
        "Unknown"
    } else {
        ir.vendor_name.as_str()
    };
    let q_prod = vrl_quote_str(prod);
    let q_vend = vrl_quote_str(vend);

    cg.line(". = {");
    cg.push_indent();
    cg.line("\"class_uid\": class_uid,");
    cg.line(&format!("\"class_name\": {q_class},"));
    cg.line(&format!("\"category_uid\": {},", branch.category_uid));
    cg.line(&format!("\"category_name\": {q_cat},"));
    cg.line("\"activity_id\": activity_id,");
    cg.line("\"activity_name\": activity_name,");
    cg.line("\"type_uid\": type_uid,");
    cg.line("\"severity_id\": severity_id,");
    cg.line("\"severity\": severity_str,");
    cg.line("\"status_id\": status_id,");
    cg.line("\"status\": status_str,");
    cg.line("\"time\": time_ms,");
    cg.line("\"raw_data\": raw_log,");
    cg.line("\"metadata\": {");
    cg.push_indent();
    cg.line(&format!("\"version\": {q_ver},"));
    cg.line("\"uid\": uuid_v4(),");
    cg.line(&format!("\"log_source\": {q_src},"));
    cg.line(&format!(
        "\"product\": {{ \"name\": {q_prod}, \"vendor_name\": {q_vend} }}"
    ));
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");

    if branch
        .status
        .as_ref()
        .is_some_and(|st| st.emit_disposition)
    {
        cg.line("if disposition_id != 0 { .disposition_id = disposition_id; .disposition = disposition_str }");
    }

    // 6. Nested object tree built depth-first from flat dotted bindings.
    // Enforce OCSF contract path validity at compile time: rewrite unambiguous nested aliases
    // (e.g. `module.name -> module.file.name`) and skip hallucinated non-OCSF attributes cleanly
    // so genuinely unmapped raw data is still preserved in `.unmapped` without failing Gate 3.
    let contract = cg.contract;
    let mut tree: BTreeMap<String, TargetNode<'_>> = BTreeMap::new();
    let mut consumed_paths_set: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut coalesce_groups: Vec<Vec<Vec<String>>> = Vec::new();
    if let Some(time_op) = branch.time.as_ref().or_else(|| {
        if branch.class_uid != 0 {
            hoisted_time
        } else {
            None
        }
    }) {
        collect_strippable_source_paths(time_op, &mut consumed_paths_set, &mut coalesce_groups);
    }
    if let ActivityRule::Mapped { source, .. } = &branch.activity {
        collect_strippable_source_paths(source, &mut consumed_paths_set, &mut coalesce_groups);
    }
    if let Some(status_rule) = &branch.status {
        collect_strippable_source_paths(
            &status_rule.source,
            &mut consumed_paths_set,
            &mut coalesce_groups,
        );
    }
    if let Some(sev_op) = &branch.severity_source {
        collect_strippable_source_paths(sev_op, &mut consumed_paths_set, &mut coalesce_groups);
    }
    if ir.framing.envelope == EnvelopeKind::SyslogPrefix {
        consumed_paths_set.insert(vec!["_syslog_ts".to_string()]);
    }
    // P1-3: Strip platform-reserved health markers (`parse_fallback`, `parse_error`,
    // `parse_failure`) from `.unmapped` spill unless explicitly bound to `unmapped.<key>`,
    // so untrusted log senders can never spoof fallback/error status on healthy matched events.
    let mut explicit_unmapped_targets: BTreeSet<String> = BTreeSet::new();
    for binding in &branch.bindings {
        if let Some(canon) =
            canonicalize_target_path(contract, branch.class_uid, &binding.target_path)
        {
            if canon == "unmapped" || canon.starts_with("unmapped.") {
                explicit_unmapped_targets.insert(canon.to_string());
            }
        }
    }
    const RESERVED_UNMAPPED_HEALTH_KEYS: &[&str] =
        &["parse_fallback", "parse_error", "parse_failure"];
    for &reserved in RESERVED_UNMAPPED_HEALTH_KEYS {
        if !explicit_unmapped_targets.contains(&format!("unmapped.{reserved}")) {
            consumed_paths_set.insert(vec![reserved.to_string()]);
        }
    }

    for binding in &branch.bindings {
        let Some(canon_path) =
            canonicalize_target_path(contract, branch.class_uid, &binding.target_path)
        else {
            cg.line(&format!(
                "# skipped non-OCSF binding for class {}: {}",
                branch.class_uid,
                binding.target_path.replace('\n', " ")
            ));
            continue;
        };
        // NAN-6279: Never permit a binding to overwrite `.raw_data` — the OCSF
        // envelope already preserves verbatim `raw_log`, and overwriting it with
        // a sub-field poisons future Fetch events / Draft with etch / backparse runs.
        let low_canon = canon_path
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if low_canon == "raw_data" || low_canon.starts_with("raw_data.") {
            cg.line(&format!(
                "# skipped reserved raw_data binding (envelope preserves verbatim raw_log): {}",
                canon_path.replace('\n', " ")
            ));
            continue;
        }
        if canon_path != "unmapped" && !canon_path.starts_with("unmapped.") {
            collect_strippable_source_paths(
                &binding.transform,
                &mut consumed_paths_set,
                &mut coalesce_groups,
            );
        }
        let segs: Vec<&str> = canon_path.split('.').collect();
        insert_binding(&mut tree, &segs, binding);
    }
    let consumed_paths = prune_redundant_consumed_paths(consumed_paths_set);

    // Seed stripped unmapped before explicit `unmapped.*` bindings; otherwise attach at the end
    // so `.`'s static VRL type-state stays minimal across all intermediate assignments.
    if tree.contains_key("unmapped") {
        emit_stripped_unmapped_var(cg, &consumed_paths, &coalesce_groups);
        cg.line(".unmapped = _u");
    }

    for (top_key, node) in &tree {
        let lhs = vrl_assign_path(".", top_key);
        match node {
            TargetNode::Leaf(bindings) => {
                for b in bindings {
                    if top_key == "time" && branch.time.is_none() {
                        cg.line("_bt_ms = 0");
                        cg.emit_event_time_ms("_bt_ms", &b.transform, false);
                        cg.line("if _bt_ms > 0 { .time = _bt_ms }");
                        continue;
                    }
                    let (val_var, val_kind) = cg.emit_transform_with_target(
                        &b.transform,
                        0,
                        Some((branch.class_uid, top_key.as_str())),
                    );
                    emit_conditional_leaf_assign(
                        cg,
                        &lhs,
                        &val_var,
                        val_kind,
                        branch.class_uid,
                        top_key,
                        b.omit_if_empty,
                    );
                }
            }
            TargetNode::Object(children) => {
                if top_key == "metadata" || top_key == "unmapped" {
                    let obj_var = emit_object_node(cg, branch.class_uid, top_key, children, 0);
                    // Preserve pre-populated metadata.{version,uid,log_source,product} and stripped unmapped spill!
                    cg.line(&format!(
                        "if {obj_var} != {{}} {{ {lhs} = merge({lhs}, {obj_var}, deep: true) }}"
                    ));
                } else {
                    let is_obj_arr = contract
                        .resolve_path_info(branch.class_uid, top_key)
                        .is_some_and(|info| {
                            info.is_array && info.field_type == ContractFieldType::Object
                        });
                    if is_obj_arr {
                        if let Some(arr_prefix) = find_common_wildcard_array_prefix(children) {
                            let arr_var = emit_atomic_object_array_node(
                                cg,
                                branch.class_uid,
                                top_key,
                                children,
                                arr_prefix,
                                0,
                            );
                            cg.line(&format!("if length({arr_var}) > 0 {{ {lhs} = {arr_var} }}"));
                        } else {
                            let obj_var =
                                emit_object_node(cg, branch.class_uid, top_key, children, 0);
                            cg.line(&format!("if {obj_var} != {{}} {{ {lhs} = [{obj_var}] }}"));
                        }
                    } else {
                        let obj_var = emit_object_node(cg, branch.class_uid, top_key, children, 0);
                        cg.line(&format!("if {obj_var} != {{}} {{ {lhs} = {obj_var} }}"));
                    }
                }
            }
        }
    }

    if tree.contains_key("unmapped") {
        // Also scrub reserved health markers if a binding wrote the whole `unmapped` object
        // without explicitly binding `unmapped.<marker>`.
        if explicit_unmapped_targets.contains("unmapped") {
            let mut dels = Vec::new();
            for &reserved in RESERVED_UNMAPPED_HEALTH_KEYS {
                if !explicit_unmapped_targets.contains(&format!("unmapped.{reserved}")) {
                    dels.push(format!("del(.unmapped.{reserved})"));
                }
            }
            if !dels.is_empty() {
                cg.line(&format!("if exists(.unmapped) {{ {} }}", dels.join("; ")));
            }
        }
        cg.line("if exists(.unmapped) && .unmapped == {} { del(.unmapped) }");
    } else {
        emit_stripped_unmapped_var(cg, &consumed_paths, &coalesce_groups);
        cg.line("if _u != {} { .unmapped = _u }");
    }

    // Always re-assert `.metadata.version` after merging any `metadata` bindings so vendor
    // `version` fields (e.g. Okta `"version": "0"`) can NEVER clobber OCSF schema version!
    if tree.contains_key("metadata") {
        cg.line(&format!(".metadata.version = {q_ver}"));
        cg.line(&format!(
            "if !exists(.metadata.product) {{ .metadata.product = {{ \"name\": {q_prod}, \"vendor_name\": {q_vend} }} }}"
        ));
    }

    // SaaS Authentication (3002) fallback: satisfy OCSF `at_least_one [service, dst_endpoint]`
    // automatically when neither `service` nor `dst_endpoint` is populated at runtime.
    if branch.class_uid == 3002 {
        match (
            tree.contains_key("service"),
            tree.contains_key("dst_endpoint"),
        ) {
            (false, false) => {
                cg.line(&format!(".service = {{ \"name\": {q_prod} }}"));
            }
            (true, false) => {
                cg.line(&format!(
                    "if !exists(.service) {{ .service = {{ \"name\": {q_prod} }} }}"
                ));
            }
            (false, true) => {
                cg.line(&format!(
                    "if !exists(.dst_endpoint) {{ .service = {{ \"name\": {q_prod} }} }}"
                ));
            }
            (true, true) => {
                cg.line(&format!(
                    "if !exists(.service) && !exists(.dst_endpoint) {{ .service = {{ \"name\": {q_prod} }} }}"
                ));
            }
        }
        // Anonymous/IP-only auth failure fallback (e.g. Vaultwarden `Invalid admin token` or
        // error lines where no username is logged): satisfy OCSF 3002 required `user` object.
        cg.line("if !exists(.user) { .user = { \"name\": \"unknown\" } }");
    }

    // Cloud / SaaS / CLI API Activity (6003) fallbacks:
    // - Satisfy required `actor` on system-initiated rows (e.g. Azure MonitorActivity) using
    //   `api.service.name` -> `metadata.product.name` -> `"system"`.
    // - Satisfy required `src_endpoint` when no client IP/endpoint is logged (fall back to
    //   `device.hostname` if present, else `{ "svc_name": "unknown" }`).
    // Guarded on having at least one entity/context binding beyond bare `api` so incomplete stubs
    // that forgot to bind any actor/endpoint/cloud/device/resource still surface Gate 3 errors.
    if branch.class_uid == 6002
        && (tree.contains_key("app")
            || tree.contains_key("application")
            || tree.contains_key("device")
            || tree.contains_key("cloud")
            || tree.contains_key("actor")
            || tree.contains_key("message")
            || tree.contains_key("metadata")
            || tree.contains_key("status")
            || tree.contains_key("status_detail")
            || tree.contains_key("duration"))
    {
        // OCSF 1.10.0 Application Lifecycle (6002) requires `at_least_one: ["app", "application"]`
        // AND `application` object constraint `at_least_one: ["uid", "name"]`. Satisfy both even
        // when `.application` was partially populated (e.g. only `type`/`region`) while `name` and
        // `uid` were null at runtime.
        cg.line("if !exists(.app) && (!exists(.application) || (!exists(.application.name) && !exists(.application.uid))) {");
        cg.push_indent();
        cg.line("_app_p = get!(., [\"metadata\", \"product\", \"name\"])");
        cg.line("_app_n = if is_string(_app_p) && string!(_app_p) != \"\" { string!(_app_p) } else { \"unknown\" }");
        cg.line("if !is_object(.application) { .application = {} }");
        cg.line(".application.name = _app_n");
        cg.pop_indent();
        cg.line("}");
    }
    if branch.class_uid == 6003
        && (tree.contains_key("actor")
            || tree.contains_key("src_endpoint")
            || tree.contains_key("device")
            || tree.contains_key("cloud")
            || tree.contains_key("resources")
            || tree.contains_key("http_request")
            || tree.contains_key("email")
            || tree.contains_key("message")
            || tree.contains_key("metadata")
            || tree.contains_key("status")
            || tree.contains_key("status_detail"))
    {
        cg.line("if !exists(.actor) {");
        cg.push_indent();
        cg.line("_a_svc = get!(., [\"api\", \"service\", \"name\"])");
        cg.line("_a_prod = get!(., [\"metadata\", \"product\", \"name\"])");
        cg.line("_a_app = if is_string(_a_svc) && string!(_a_svc) != \"\" { string!(_a_svc) } else if is_string(_a_prod) && string!(_a_prod) != \"\" { string!(_a_prod) } else { \"system\" }");
        cg.line(".actor = { \"app_name\": _a_app }");
        cg.pop_indent();
        cg.line("}");
        cg.line("if !exists(.src_endpoint) {");
        cg.push_indent();
        cg.line("if exists(.device.hostname) { .src_endpoint = { \"hostname\": .device.hostname } } else { .src_endpoint = { \"svc_name\": \"unknown\" } }");
        cg.pop_indent();
        cg.line("}");
        cg.line("if !exists(.api) { _api_op = if activity_name != \"\" { activity_name } else { \"Unknown\" }; .api = { \"operation\": _api_op } }");
    }
    // DNS Activity (4003) passive-DNS / threat-intel fallback: satisfy `at least one of [dst_endpoint, src_endpoint]`
    // when query/answer telemetry carries no client/resolver IP (e.g. GCP DNS, Infoblox Dossier, Passive DNS).
    if branch.class_uid == 4003
        && (tree.contains_key("query")
            || tree.contains_key("answers")
            || tree.contains_key("metadata")
            || tree.contains_key("device"))
    {
        cg.line("if !exists(.src_endpoint) && !exists(.dst_endpoint) { if exists(.device.hostname) { .src_endpoint = { \"hostname\": .device.hostname } } else { .src_endpoint = { \"svc_name\": \"dns\" } } }");
    }
    // Endpoint Process (1007), File System (1001), Module (1005), Datastore (6005), and File Hosting (6006)
    // required `actor` / `file` / `module` fallbacks: derive `actor` from `process.parent_process` -> `user`
    // -> `process` -> `metadata.product.name` when optional user/parent-process fields are absent
    // on a subset of rows (e.g. eBPF/Tetragon, Osquery snapshots, CrowdStrike FDR, Velociraptor, NetApp XML).
    if matches!(branch.class_uid, 1001 | 1005 | 1007 | 6005 | 6006)
        && (tree.contains_key("process")
            || tree.contains_key("file")
            || tree.contains_key("module")
            || tree.contains_key("device")
            || tree.contains_key("query")
            || tree.contains_key("datastore")
            || tree.contains_key("resources")
            || tree.contains_key("actor"))
    {
        cg.line("if !exists(.actor) {");
        cg.push_indent();
        cg.line("if exists(.process.parent_process) { .actor = { \"process\": .process.parent_process } } else if exists(.user) { .actor = { \"user\": .user } } else if exists(.process) { .actor = { \"process\": .process } } else { _a_p = get!(., [\"metadata\", \"product\", \"name\"]); _a_an = if is_string(_a_p) && string!(_a_p) != \"\" { string!(_a_p) } else { \"system\" }; .actor = { \"app_name\": _a_an } }");
        cg.pop_indent();
        cg.line("}");
    }
    if branch.class_uid == 1001 && tree.contains_key("file") {
        cg.line("if !exists(.file) { if exists(.process.file) { .file = .process.file } else { .file = { \"name\": \"unknown\", \"type_id\": 0 } } }");
    }
    if branch.class_uid == 1005
        && (tree.contains_key("module") || tree.contains_key("device") || tree.contains_key("actor"))
    {
        cg.line("if !exists(.module) { .module = { \"load_type_id\": 0 } }");
    }
    if branch.class_uid == 1007 && (tree.contains_key("process") || tree.contains_key("device")) {
        cg.line("if !exists(.process) { if exists(.actor.process) { .process = .actor.process } else { .process = { \"name\": \"unknown\", \"uid\": \"unknown\" } } }");
        cg.line("if exists(.process) && !exists(.process.pid) && !exists(.process.uid) && !exists(.process.cpid) { .process.uid = \"unknown\" }");
    }

    // EDR File/Module/Process (1001/1005/1007) fallbacks:
    // - When `actor` is missing at runtime, derive `actor.process` from `process`.
    // - Satisfy required `device` object (including required `type_id: 0`).
    if matches!(branch.class_uid, 1001 | 1005 | 1007) {
        cg.line("if !exists(.actor) && exists(.process) { .actor = { \"process\": .process } }");
        cg.line("if !exists(.device) { .device = { \"hostname\": \"unknown\", \"type_id\": 0 } }");
    }

    // Detection Finding (2004) fallback: ensure required `finding_info` object is always present.
    if branch.class_uid == 2004 {
        cg.line(&format!(
            "if !exists(.finding_info) {{ .finding_info = {{ \"uid\": uuid_v4(), \"title\": {q_class} }} }}"
        ));
    }

    // Email Activity (4009) fallback: ensure required `direction_id` defaults to 0 (Unknown)
    // and required `email` object is present when email-security rows omit sender/recipient fields.
    if branch.class_uid == 4009 {
        if !tree.contains_key("direction_id") {
            cg.line(".direction_id = 0");
        } else {
            cg.line("if !exists(.direction_id) { .direction_id = 0 }");
        }
        if tree.contains_key("src_endpoint")
            || tree.contains_key("message")
            || tree.contains_key("metadata")
            || tree.contains_key("status")
        {
            cg.line("if !exists(.email) { .email = { \"from\": \"unknown@unknown.invalid\" } }");
        }
    }

    // OCSF 1.10.0 Discovery / Inventory (5001/5003/5021/5023), Vulnerability (2002), & Scan (6007) fallbacks.
    if branch.class_uid == 2002 {
        cg.line("if !exists(.finding_info) { .finding_info = { \"title\": \"Vulnerability Finding\", \"uid\": \"unknown\" } }");
        cg.line("if !exists(.vulnerabilities) { .vulnerabilities = [{ \"advisory\": { \"uid\": \"unknown\" } }] }");
    }
    if branch.class_uid == 6007 {
        cg.line("if !exists(.scan) { .scan = { \"name\": \"Security Scan\", \"type_id\": 0 } }");
        cg.line("if exists(.scan) && !exists(.scan.type_id) { .scan.type_id = 0 }");
    }
    if branch.class_uid == 5001 {
        cg.line("if !exists(.device) { .device = { \"hostname\": \"unknown\", \"type_id\": 0 } }");
        cg.line("if exists(.device) && !exists(.device.type_id) { .device.type_id = 0 }");
    }
    if branch.class_uid == 5003 {
        cg.line("if !exists(.user) { .user = { \"name\": \"unknown\" } }");
    }
    if branch.class_uid == 5021 {
        cg.line("if !exists(.osint) { .osint = [{ \"type_id\": 0, \"value\": \"unknown\" }] }");
    }
    if branch.class_uid == 5023 {
        cg.line("if !exists(.cloud) && !exists(.resources) && !exists(.container) && !exists(.database) && !exists(.databucket) && !exists(.idp) && !exists(.table) { .cloud = { \"provider\": \"Unknown\" } }");
    }

    // Heterogeneous row Base-Event degradation (`1007` on multi-branch routers, `4001`/`4002`/`4003`/`4009`):
    // When a branch binds required core objects (`process`, endpoints, HTTP req/resp, or `email`),
    // and an individual heterogeneous row lacks them at runtime after object guards run, degrade
    // ONLY that individual row cleanly to OCSF Base Event (`class_uid = 0`) instead of failing Gate 2.
    let degrade_cond = match branch.class_uid {
        1007 if ir.router.branches.len() > 1 && tree.contains_key("process") => {
            Some("!exists(.process)")
        }
        4001 | 4003 if tree.contains_key("src_endpoint") || tree.contains_key("dst_endpoint") => {
            Some("!exists(.src_endpoint) && !exists(.dst_endpoint)")
        }
        4002 if tree.contains_key("http_request") || tree.contains_key("http_response") => {
            Some("!exists(.http_request) && !exists(.http_response)")
        }
        4009 if tree.contains_key("email") => Some("!exists(.email)"),
        _ => None,
    };
    if let Some(cond) = degrade_cond {
        cg.line(&format!("if {cond} {{"));
        cg.push_indent();
        cg.line("_deg_msg = get!(., [\"message\"])");
        cg.line(". = {");
        cg.push_indent();
        cg.line("\"class_uid\": 0,");
        cg.line("\"class_name\": \"Base Event\",");
        cg.line("\"category_uid\": 0,");
        cg.line("\"category_name\": \"Uncategorized\",");
        cg.line("\"activity_id\": 0,");
        cg.line("\"activity_name\": \"Unknown\",");
        cg.line("\"type_uid\": 0,");
        cg.line("\"type_name\": \"Base Event: Unknown\",");
        cg.line("\"severity_id\": .severity_id,");
        cg.line("\"severity\": .severity,");
        cg.line("\"status_id\": .status_id,");
        cg.line("\"status\": .status,");
        cg.line("\"time\": .time,");
        cg.line("\"raw_data\": .raw_data,");
        cg.line("\"unmapped\": p,");
        cg.line("\"metadata\": .metadata");
        cg.pop_indent();
        cg.line("}");
        if ir.framing.envelope == EnvelopeKind::SyslogPrefix {
            cg.line("del(.unmapped._syslog_ts)");
        }
        cg.line("del(.unmapped.parse_fallback); del(.unmapped.parse_error); del(.unmapped.parse_failure)");
        cg.line("if is_string(_deg_msg) && string!(_deg_msg) != \"\" { .message = string!(_deg_msg) }");
        cg.pop_indent();
        cg.line("}");
    }

    // 8. Auto `metadata.profiles`
    let static_profiles = infer_static_profiles(branch, contract);
    if !static_profiles.is_empty() {
        if degrade_cond.is_some() {
            cg.line("if .class_uid != 0 {");
            cg.push_indent();
        }
        cg.line("_profiles = []");
        for prof in &static_profiles {
            let qp = vrl_quote_str(prof);
            match prof.as_str() {
                "cloud" => {
                    cg.line(&format!(
                        "if exists(.cloud) {{ _profiles = push(_profiles, {qp}) }}"
                    ));
                }
                "osint" => {
                    cg.line(&format!(
                        "if exists(.osint) {{ _profiles = push(_profiles, {qp}) }}"
                    ));
                }
                _ => {
                    cg.line(&format!("_profiles = push(_profiles, {qp})"));
                }
            }
        }
        cg.line("if length(_profiles) > 0 { .metadata.profiles = _profiles }");
        if degrade_cond.is_some() {
            cg.pop_indent();
            cg.line("}");
        }
    }
    if emit_static_marker {
        let idx = ir
            .router
            .branches
            .iter()
            .position(|b| std::ptr::eq(b, branch))
            .unwrap_or(usize::MAX);
        cg.line(&format!(".{BRANCH_MARKER_KEY} = {idx}"));
    }
}

/// Emit VRL statements evaluating whether `branch` matches (`_bm: bool`) under the router.
fn emit_branch_match_eval(
    cg: &mut Codegen<'_>,
    ir: &OcsfParserIr,
    branch: &BranchSpec,
    has_disc: bool,
) {
    cg.line("_bm = false");
    let norm_disc = ir.router.discriminator_normalize.as_ref();
    if has_disc && !branch.match_values.is_empty() {
        let vals: Vec<String> = branch
            .match_values
            .iter()
            .map(|v| {
                let eff = norm_disc.map(|n| n.apply_to_match_literal(v));
                vrl_quote_str(eff.as_deref().unwrap_or(v.as_str()))
            })
            .collect();
        cg.line(&format!(
            "if includes([{}], disc_val) {{ _bm = true }}",
            vals.join(", ")
        ));
    }

    let is_text_or_syslog = matches!(
        ir.framing.format,
        DetectedFormat::Syslog | DetectedFormat::UnstructuredText
    );

    for cond in &branch.match_conditions {
        cg.line("if !_bm {");
        cg.push_indent();
        let (target_var, also_check_work) = match cond.field_path() {
            Some(fp) if fp.len() == 1 && matches!(fp[0].as_str(), "_raw" | "raw_log") => {
                ("work".to_string(), false)
            }
            Some(fp) => {
                emit_forgiving_path_get(cg, "_mraw", fp);
                let s = cg.emit_to_string("_mraw", VrlKind::Any);
                let check_work = is_text_or_syslog
                    && fp.len() == 1
                    && fp[0] == "message"
                    && matches!(cond, BranchMatch::RegexMatch { .. });
                (s, check_work)
            }
            None if has_disc => ("disc_val".to_string(), false),
            None => ("work".to_string(), false),
        };

        let uses_disc_val = cond.field_path().is_none() && has_disc;
        match cond {
            BranchMatch::Equals { value, .. } => {
                let eff = if uses_disc_val {
                    norm_disc.map(|n| n.apply_to_match_literal(value))
                } else {
                    None
                };
                cg.line(&format!(
                    "if {target_var} == {} {{ _bm = true }}",
                    vrl_quote_str(eff.as_deref().unwrap_or(value.as_str()))
                ));
            }
            BranchMatch::EqualsAny { values, .. } => {
                let vals: Vec<String> = values
                    .iter()
                    .map(|v| {
                        let eff = if uses_disc_val {
                            norm_disc.map(|n| n.apply_to_match_literal(v))
                        } else {
                            None
                        };
                        vrl_quote_str(eff.as_deref().unwrap_or(v.as_str()))
                    })
                    .collect();
                cg.line(&format!(
                    "if includes([{}], {target_var}) {{ _bm = true }}",
                    vals.join(", ")
                ));
            }
            BranchMatch::StartsWith { prefix, .. } => {
                cg.line(&format!(
                    "if starts_with({target_var}, {}) {{ _bm = true }}",
                    vrl_quote_str(prefix)
                ));
            }
            BranchMatch::EndsWith { suffix, .. } => {
                cg.line(&format!(
                    "if ends_with({target_var}, {}) {{ _bm = true }}",
                    vrl_quote_str(suffix)
                ));
            }
            BranchMatch::RegexMatch { pattern, .. } => {
                let pat = vrl_regex_lit(pattern);
                if also_check_work {
                    cg.line(&format!(
                        "if match({target_var}, {pat}) || match(work, {pat}) {{ _bm = true }}"
                    ));
                } else {
                    cg.line(&format!("if match({target_var}, {pat}) {{ _bm = true }}"));
                }
            }
        }
        cg.pop_indent();
        cg.line("}");
    }
}

/// Compile a validated [`OcsfParserIr`] deterministically into strict VRL 0.38 source code
/// using the default embedded [`OcsfContract::global()`].
pub fn compile_ir_to_vrl(ir: &OcsfParserIr) -> Result<String> {
    compile_ir_to_vrl_with_contract(ir, OcsfContract::global())
}

fn kv_alt_key_field(key_field: &str) -> Option<String> {
    if let Some(stripped) = key_field.strip_prefix('@') {
        Some(stripped.to_string())
    } else {
        Some(format!("@{key_field}"))
    }
}

fn kv_alt_value_field(value_field: &str) -> Option<&'static str> {
    match value_field {
        "#text" => Some("text"),
        "text" => Some("#text"),
        "value" => Some("Value"),
        "Value" => Some("value"),
        _ => None,
    }
}

fn collect_kv_hoist_keys_op(op: &TransformOp, out: &mut BTreeMap<KvHoistKey, BTreeSet<String>>) {
    match op {
        TransformOp::KvArrayLookup {
            array_path,
            key_field,
            key_value,
            value_field,
        } => {
            out.entry(KvHoistKey {
                array_path: array_path.clone(),
                key_field: key_field.clone(),
                value_field: value_field.clone(),
            })
            .or_default()
            .insert(key_value.clone());
        }
        TransformOp::Concat { parts, .. } => {
            for p in parts {
                collect_kv_hoist_keys_op(p, out);
            }
        }
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            for sub in fields.values() {
                collect_kv_hoist_keys_op(sub, out);
            }
        }
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::HashEntryArray { input, .. } => collect_kv_hoist_keys_op(input, out),
        TransformOp::Path { .. }
        | TransformOp::Coalesce { .. }
        | TransformOp::Constant { .. } => {}
    }
}

fn collect_kv_hoist_keys_ir(ir: &OcsfParserIr) -> BTreeMap<KvHoistKey, BTreeSet<String>> {
    let mut keys = BTreeMap::new();
    for branch in &ir.router.branches {
        if let Some(t) = &branch.time {
            collect_kv_hoist_keys_op(t, &mut keys);
        }
        if let ActivityRule::Mapped { source, .. } = &branch.activity {
            collect_kv_hoist_keys_op(source, &mut keys);
        }
        if let Some(st) = &branch.status {
            collect_kv_hoist_keys_op(&st.source, &mut keys);
        }
        if let Some(sev) = &branch.severity_source {
            collect_kv_hoist_keys_op(sev, &mut keys);
        }
        for b in &branch.bindings {
            collect_kv_hoist_keys_op(&b.transform, &mut keys);
        }
    }
    keys
}

/// Emit hoisted flat KV-array index maps (`_kv_0`, `_kv_1`, ...) once per unique
/// `(array_path, key_field, value_field)` tuple across the IR, preserving single-object XML
/// collapse while lowering every `KvArrayLookup` to an O(1) map lookup.
fn emit_hoisted_kv_indexes(cg: &mut Codegen<'_>, ir: &OcsfParserIr) {
    let keys = collect_kv_hoist_keys_ir(ir);
    if keys.is_empty() {
        return;
    }
    for (idx, (key, _used_keys)) in keys.into_iter().enumerate() {
        let var = format!("_kv_{idx}");
        cg.kv_hoists.insert(key.clone(), var.clone());
        let q_kf = vrl_quote_str(&key.key_field);
        let alt_kf = kv_alt_key_field(&key.key_field).map(|s| vrl_quote_str(&s));
        let q_vf = vrl_quote_str(&key.value_field);
        let alt_vf = kv_alt_value_field(&key.value_field).map(vrl_quote_str);

        let emit_extract = |cg: &mut Codegen<'_>, check_absent: bool| {
            cg.line("_kobj = object!(_ke_cur)");
            cg.line(&format!("_kval = get!(_kobj, [{q_kf}])"));
            if let Some(ref akf) = alt_kf {
                cg.line(&format!(
                    "if _kval == null {{ _kval = get!(_kobj, [{akf}]) }}"
                ));
            }
            cg.line("_ks, _kerr = to_string(_kval)");
            cg.line("if _kerr == null && _ks != \"\" {");
            cg.push_indent();
            cg.line(&format!("_kvv = get!(_kobj, [{q_vf}])"));
            if let Some(ref avf) = alt_vf {
                cg.line(&format!(
                    "if _kvv == null {{ _kvv = get!(_kobj, [{avf}]) }}"
                ));
            }
            if check_absent {
                cg.line(&format!(
                    "if _kvv != null && get!({var}, [_ks]) == null {{ {var} = set!({var}, [_ks], _kvv) }}"
                ));
            } else {
                cg.line(&format!(
                    "if _kvv != null {{ {var} = set!({var}, [_ks], _kvv) }}"
                ));
            }
            cg.pop_indent();
            cg.line("}");
        };

        cg.line(&format!("{var} = {{}}"));
        emit_forgiving_path_get(cg, "_kvarr", &key.array_path);
        cg.line("if is_array(_kvarr) {");
        cg.push_indent();
        cg.line("for_each(array!(_kvarr)) -> |_ki, _ke| {");
        cg.push_indent();
        cg.line("if is_object(_ke) {");
        cg.push_indent();
        cg.line("_ke_cur = _ke");
        emit_extract(cg, true);
        cg.pop_indent();
        cg.line("}");
        cg.pop_indent();
        cg.line("}");
        cg.pop_indent();
        cg.line("} else if is_object(_kvarr) {");
        cg.push_indent();
        cg.line("_ke_cur = _kvarr");
        emit_extract(cg, false);
        cg.pop_indent();
        cg.line("}");
    }
}

/// Emitted VRL byte size for a single compiled IR branch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchVrlSize {
    pub name: String,
    pub class_uid: u32,
    pub bytes: usize,
}

/// Deterministic VRL compilation output accompanied by per-branch byte-size telemetry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompiledVrlWithMetrics {
    pub vrl: String,
    pub vrl_bytes: usize,
    pub vrl_byte_limit: usize,
    pub framing_vrl_bytes: usize,
    pub branch_vrl_bytes: Vec<BranchVrlSize>,
}

/// Compile a validated [`OcsfParserIr`] deterministically into strict VRL 0.38 source code
/// against an explicit [`OcsfContract`] (e.g. embedded 1.10.0, 1.9.0, or custom OCSF 2.0.0).
pub fn compile_ir_to_vrl_with_contract(
    ir: &OcsfParserIr,
    contract: &OcsfContract,
) -> Result<String> {
    Ok(generate_vrl(ir, contract, false)?.vrl)
}

/// [`compile_ir_to_vrl_with_contract`] for an IR that this process synthesized: its program may be
/// compiled and run outside a worker process (NAN-6314). Never call it with an IR from a request.
pub(crate) fn compile_own_ir(ir: &OcsfParserIr, contract: &OcsfContract) -> Result<String> {
    let vrl = generate_vrl(ir, contract, false)?.vrl;
    crate::vrl_sandbox::remember_generated(&vrl);
    Ok(vrl)
}

/// Compile a validated [`OcsfParserIr`] deterministically into strict VRL 0.38 source code and
/// return total, framing/preamble, and per-branch VRL byte metrics against
/// [`crate::verifier::MAX_SAFE_VRL_SOURCE_BYTES`].
pub fn compile_ir_to_vrl_with_metrics(
    ir: &OcsfParserIr,
    contract: &OcsfContract,
) -> Result<CompiledVrlWithMetrics> {
    generate_vrl(ir, contract, false)
}

/// Verification-only build (round 3 #5): the same program, but every branch also sets
/// `._forge_branch = <branch index>`, so the verifier can tell which branches the samples
/// exercise. Never deployed.
pub fn compile_ir_to_vrl_with_branch_markers(
    ir: &OcsfParserIr,
    contract: &OcsfContract,
) -> Result<String> {
    let marked = generate_vrl(ir, contract, true)?.vrl;
    if crate::vrl_sandbox::is_generated(&generate_vrl(ir, contract, false)?.vrl) {
        crate::vrl_sandbox::remember_generated(&marked);
    }
    Ok(marked)
}

fn emit_native_ocsf_passthrough_vrl(
    cg: &mut Codegen<'_>,
    ir: &OcsfParserIr,
) -> CompiledVrlWithMetrics {
    let parser_name_clean = ir.parser_name.replace('\n', " ");
    let ocsf_ver_clean = ir.ocsf_version.replace('\n', " ");
    let source_type_lit = vrl_quote_str(&ir.source_type);
    let ocsf_ver_lit = vrl_quote_str(&ir.ocsf_version);
    let product_name_lit = vrl_quote_str(if ir.product_name.trim().is_empty() {
        &ir.source_type
    } else {
        &ir.product_name
    });
    let vendor_name_lit = vrl_quote_str(if ir.vendor_name.trim().is_empty() {
        "OCSF"
    } else {
        &ir.vendor_name
    });

    cg.line(&format!(
        "# Deterministically compiled by etch from OcsfParserIr: {parser_name_clean} (OCSF {ocsf_ver_clean}) [native-ocsf]"
    ));
    cg.line("raw_log = \"\"");
    cg.line("p = {}");
    cg.line("parse_ok = false");
    // 1. Prefer JSON-encoded OCSF wrapped in `.message` (standard ingest envelope),
    //    validating strict OCSF envelope bounds (1..=999_999, excluding reserved 2099).
    cg.line("if is_string(.message) {");
    cg.push_indent();
    cg.line("raw_log = string!(.message)");
    cg.line("if raw_log != \"\" {");
    cg.push_indent();
    cg.line("_parsed_json, _perr = parse_json(raw_log)");
    cg.line("if _perr == null && is_object(_parsed_json) {");
    cg.push_indent();
    cg.line("_cand = object!(_parsed_json)");
    cg.line("if is_integer(_cand.class_uid) && int!(_cand.class_uid) > 0 && int!(_cand.class_uid) <= 999999 && int!(_cand.class_uid) != 2099 && is_integer(_cand.category_uid) && int!(_cand.category_uid) > 0 && is_integer(_cand.type_uid) && int!(_cand.type_uid) > 0 && is_object(_cand.metadata) {");
    cg.push_indent();
    cg.line("p = _cand");
    cg.line("parse_ok = true");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    // 2. Fall back to pre-parsed root OCSF JSON objects (including those carrying a human-readable
    //    prose `.message` field like "Admin updated policy"!).
    cg.line("if !parse_ok && is_object(.) && is_integer(.class_uid) && int!(.class_uid) > 0 && int!(.class_uid) <= 999999 && int!(.class_uid) != 2099 && is_integer(.category_uid) && int!(.category_uid) > 0 && is_integer(.type_uid) && int!(.type_uid) > 0 && is_object(.metadata) {");
    cg.push_indent();
    cg.line("p = object!(.)");
    cg.line("raw_log = encode_json(.)");
    cg.line("parse_ok = true");
    cg.pop_indent();
    cg.line("}");
    cg.line("if !parse_ok {");
    cg.push_indent();
    cg.line("if raw_log == \"\" && is_object(.) { raw_log = encode_json(.) }");
    emit_base_event(cg, ir, false, false);
    cg.line("return .");
    cg.pop_indent();
    cg.line("}");
    let framing_vrl_bytes = cg.buf.len();
    // Scrub reserved NanoSIEM internal root fields (aligned with `pipe.rs`) so untrusted payloads
    // can NEVER inject tenant/enclave identity, parser-health flags, or deviation markers.
    cg.line(". = filter(p) -> |_k, _v| { !starts_with(_k, \"_nano_\") && _k != \"_nano\" && _k != \"tenant_id\" && _k != \"nano_tenant_id\" && _k != \"enclave_id\" && _k != \"source_type\" && _k != \"deviation\" }");
    // Validate & coerce core OCSF integer discriminators so non-integer / negative / out-of-enum
    // values never slip through, bound `activity_id` to 0..=99 so `type_uid` can never collide
    // across classes or overflow, and preserve valid per-class `status_id` ranges (`NAN-6226`).
    cg.line("if !is_integer(.activity_id) || int!(.activity_id) < 0 || int!(.activity_id) > 99 {");
    cg.push_indent();
    cg.line("if is_string(.activity_id) {");
    cg.push_indent();
    cg.line("_act_i, _act_err = to_int(strip_whitespace(string!(.activity_id)))");
    cg.line("if _act_err == null && _act_i >= 0 && _act_i <= 99 { .activity_id = _act_i } else { .activity_id = 99 }");
    cg.pop_indent();
    cg.line("} else { .activity_id = 99 }");
    cg.pop_indent();
    cg.line("}");
    cg.line(".type_uid = int!(.class_uid) * 100 + int!(.activity_id)");
    cg.line("if !is_integer(.severity_id) || !((int!(.severity_id) >= 0 && int!(.severity_id) <= 6) || int!(.severity_id) == 99) {");
    cg.push_indent();
    cg.line("if is_string(.severity_id) {");
    cg.push_indent();
    cg.line("_sev_i, _sev_err = to_int(strip_whitespace(string!(.severity_id)))");
    cg.line("if _sev_err == null && ((_sev_i >= 0 && _sev_i <= 6) || _sev_i == 99) { .severity_id = _sev_i } else { .severity_id = 1 }");
    cg.pop_indent();
    cg.line("} else { .severity_id = 1 }");
    cg.pop_indent();
    cg.line("}");
    cg.line("if exists(.status_id) && !is_null(.status_id) {");
    cg.push_indent();
    cg.line("_max_st = if (int!(.class_uid) >= 2002 && int!(.class_uid) <= 2008) || (int!(.class_uid) >= 7001 && int!(.class_uid) <= 7004) || int!(.class_uid) == 8001 { if int!(.class_uid) == 2005 { 5 } else { 6 } } else { 2 }");
    cg.line("if !is_integer(.status_id) || !((int!(.status_id) >= 0 && int!(.status_id) <= _max_st) || int!(.status_id) == 99) {");
    cg.push_indent();
    cg.line("if is_string(.status_id) {");
    cg.push_indent();
    cg.line("_st_i, _st_err = to_int(strip_whitespace(string!(.status_id)))");
    cg.line("if _st_err == null && ((_st_i >= 0 && _st_i <= _max_st) || _st_i == 99) { .status_id = _st_i } else { del(.status_id) }");
    cg.pop_indent();
    cg.line("} else { del(.status_id) }");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    // Normalize epoch ns / us / ms / sec (int, float, numeric string) or RFC3339 -> epoch ms;
    // reject bogus small integers (< 1e9 sec) by falling back cleanly to `now()`.
    cg.line("_t_ms = 0");
    cg.line("if is_integer(.time) {");
    cg.push_indent();
    cg.line("_ti = int!(.time)");
    cg.line("if _ti >= 1000000000000000000 { _t_ms = to_int(floor(_ti / 1000000)) } else if _ti >= 1000000000000000 { _t_ms = to_int(floor(_ti / 1000)) } else if _ti >= 1000000000000 { _t_ms = _ti } else if _ti >= 1000000000 { _t_ms = _ti * 1000 }");
    cg.pop_indent();
    cg.line("} else if is_float(.time) {");
    cg.push_indent();
    cg.line("_tf = float!(.time)");
    cg.line("if _tf >= 1000000000000000000.0 { _t_ms = to_int(floor(_tf / 1000000.0)) } else if _tf >= 1000000000000000.0 { _t_ms = to_int(floor(_tf / 1000.0)) } else if _tf >= 1000000000000.0 { _t_ms = to_int(_tf) } else if _tf >= 1000000000.0 { _t_ms = to_int(_tf * 1000.0) }");
    cg.pop_indent();
    cg.line("} else if is_string(.time) {");
    cg.push_indent();
    cg.line("_ts_str = strip_whitespace(string!(.time))");
    cg.line("_ti, _ti_err = to_int(_ts_str)");
    cg.line("if _ti_err == null && _ti > 0 {");
    cg.push_indent();
    cg.line("if _ti >= 1000000000000000000 { _t_ms = to_int(floor(_ti / 1000000)) } else if _ti >= 1000000000000000 { _t_ms = to_int(floor(_ti / 1000)) } else if _ti >= 1000000000000 { _t_ms = _ti } else if _ti >= 1000000000 { _t_ms = _ti * 1000 }");
    cg.pop_indent();
    cg.line("} else {");
    cg.push_indent();
    cg.line("_tp, _tp_err = parse_timestamp(_ts_str, \"%+\")");
    cg.line("if _tp_err == null { _t_ms = to_unix_timestamp(_tp, unit: \"milliseconds\") }");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.line("if _t_ms <= 0 { _t_ms = to_unix_timestamp(now(), unit: \"milliseconds\") }");
    cg.line(".time = _t_ms");
    // Scrub reserved platform `metadata.*` identity keys (aligned with `pipe.rs`) and
    // unconditionally assert authoritative `version` + `log_source`.
    cg.line("if is_object(.metadata) { .metadata = filter(object!(.metadata)) -> |_k, _v| { !starts_with(_k, \"_nano_\") && _k != \"tenant_id\" && _k != \"tenant_uid\" && _k != \"nano_credential_id\" && _k != \"nano_input\" } } else { .metadata = {} }");
    cg.line(&format!(".metadata.version = {ocsf_ver_lit}"));
    cg.line(&format!(".metadata.log_source = {source_type_lit}"));
    cg.line("if !is_string(.metadata.uid) || strip_whitespace(string!(.metadata.uid)) == \"\" { .metadata.uid = uuid_v4() }");
    cg.line(&format!(
        "if !is_object(.metadata.product) {{ .metadata.product = {{ \"name\": {product_name_lit}, \"vendor_name\": {vendor_name_lit} }} }}"
    ));
    cg.line(&format!(
        "if (!is_string(.metadata.product.name) || strip_whitespace(string!(.metadata.product.name)) == \"\") && (!is_string(.metadata.product.uid) || strip_whitespace(string!(.metadata.product.uid)) == \"\") {{ .metadata.product.name = {product_name_lit} }}"
    ));
    // Reconcile `metadata.profiles` dynamically from the active OCSF contract's `valid_profiles()`
    // so both OCSF 1.9.0 and 1.10.0 native feeds infer only profiles valid in that schema version
    // (`NAN-6226`).
    let mut valid_profiles: Vec<&str> = cg.contract.valid_profiles();
    valid_profiles.sort_unstable();
    valid_profiles.dedup();
    let known_profs_vrl = valid_profiles
        .iter()
        .map(|p| vrl_quote_str(p))
        .collect::<Vec<_>>()
        .join(", ");
    let has_prof = |name: &str| valid_profiles.binary_search(&name).is_ok();
    cg.line(&format!("_known_profs = [{known_profs_vrl}]"));
    cg.line("_profs = []");
    cg.line("if is_array(.metadata.profiles) { for_each(array!(.metadata.profiles)) -> |_pi, _pv| { if is_string(_pv) && includes(_known_profs, string!(_pv)) && !includes(_profs, string!(_pv)) { _profs = push(_profs, string!(_pv)) } } }");
    if has_prof("cloud") {
        cg.line("if exists(.cloud) && !is_null(.cloud) && !includes(_profs, \"cloud\") { _profs = push(_profs, \"cloud\") }");
        cg.line(&format!(
            "if is_object(.cloud) && (!is_string(.cloud.provider) || strip_whitespace(string!(.cloud.provider)) == \"\") {{ .cloud.provider = {vendor_name_lit} }}"
        ));
        cg.line(&format!(
            "if exists(.api) && !is_null(.api) && int!(.class_uid) != 6003 {{ if !includes(_profs, \"cloud\") {{ _profs = push(_profs, \"cloud\") }}; if !is_object(.cloud) {{ .cloud = {{ \"provider\": {vendor_name_lit} }} }} }}"
        ));
    }
    if has_prof("host") {
        cg.line("if exists(.device) && !is_null(.device) && !includes(_profs, \"host\") { _profs = push(_profs, \"host\") }");
    }
    cg.line("if is_object(.device) && (!is_integer(.device.type_id) || !((int!(.device.type_id) >= 0 && int!(.device.type_id) <= 15) || int!(.device.type_id) == 99)) { .device.type_id = 0 }");
    if has_prof("datetime") {
        cg.line("if ((exists(.time_dt) && !is_null(.time_dt)) || (exists(.start_time_dt) && !is_null(.start_time_dt)) || (exists(.end_time_dt) && !is_null(.end_time_dt))) && !includes(_profs, \"datetime\") { _profs = push(_profs, \"datetime\") }");
    }
    // NAN-6256: Never emit `risk_score <= 0` goose-eggs on pass-through OCSF events (delete
    // before `security_control` profile inference so zero-score rows don't add spurious profiles).
    // Preserve positive numeric strings (e.g. `"75"` -> `75`), drop `<= 0`/null/invalid, and scrub
    // nested `*.risk_score` (e.g. `osint[].risk_score`) outside `unmapped` and `raw_data`.
    cg.line("if exists(.risk_score) { if is_integer(.risk_score) { if int!(.risk_score) <= 0 { del(.risk_score) } } else if is_float(.risk_score) { _rs_i = to_int(float!(.risk_score)); if _rs_i > 0 { .risk_score = _rs_i } else { del(.risk_score) } } else if is_string(.risk_score) { _rs_s = strip_whitespace(string!(.risk_score)); _rs_i, _rs_e = to_int(_rs_s); if _rs_e != null { _rs_f, _rs_fe = to_float(_rs_s); if _rs_fe == null { _rs_i = to_int(_rs_f); _rs_e = null } }; if _rs_e == null && _rs_i > 0 { .risk_score = _rs_i } else { del(.risk_score) } } else { del(.risk_score) } }");
    cg.line("_rs_root = object!(.)");
    cg.line("for_each(_rs_root) -> |_rk, _rv| {");
    cg.push_indent();
    cg.line("if _rk != \"unmapped\" && _rk != \"raw_data\" {");
    cg.push_indent();
    cg.line("if is_object(_rv) {");
    cg.push_indent();
    cg.line("_ro_rs = object!(_rv)");
    cg.line("if exists(_ro_rs.risk_score) { if is_integer(_ro_rs.risk_score) { if int!(_ro_rs.risk_score) <= 0 { del(_ro_rs.risk_score) } } else if is_float(_ro_rs.risk_score) { _nrs = to_int(float!(_ro_rs.risk_score)); if _nrs > 0 { _ro_rs.risk_score = _nrs } else { del(_ro_rs.risk_score) } } else if is_string(_ro_rs.risk_score) { _nrss = strip_whitespace(string!(_ro_rs.risk_score)); _nrs, _nrse = to_int(_nrss); if _nrse != null { _nrsf, _nrsfe = to_float(_nrss); if _nrsfe == null { _nrs = to_int(_nrsf); _nrse = null } }; if _nrse == null && _nrs > 0 { _ro_rs.risk_score = _nrs } else { del(_ro_rs.risk_score) } } else { del(_ro_rs.risk_score) }; . = set!(., [_rk], _ro_rs) }");
    cg.pop_indent();
    cg.line("} else if is_array(_rv) {");
    cg.push_indent();
    cg.line("_ra_changed = false");
    cg.line("_ra_clean = []");
    cg.line("for_each(array!(_rv)) -> |_rai, _rae| {");
    cg.push_indent();
    cg.line("if is_object(_rae) {");
    cg.push_indent();
    cg.line("_rao = object!(_rae)");
    cg.line("if exists(_rao.risk_score) { _ra_changed = true; if is_integer(_rao.risk_score) { if int!(_rao.risk_score) <= 0 { del(_rao.risk_score) } } else if is_float(_rao.risk_score) { _nrs = to_int(float!(_rao.risk_score)); if _nrs > 0 { _rao.risk_score = _nrs } else { del(_rao.risk_score) } } else if is_string(_rao.risk_score) { _nrss = strip_whitespace(string!(_rao.risk_score)); _nrs, _nrse = to_int(_nrss); if _nrse != null { _nrsf, _nrsfe = to_float(_nrss); if _nrsfe == null { _nrs = to_int(_nrsf); _nrse = null } }; if _nrse == null && _nrs > 0 { _rao.risk_score = _nrs } else { del(_rao.risk_score) } } else { del(_rao.risk_score) } }");
    cg.line("_ra_clean = push(_ra_clean, _rao)");
    cg.pop_indent();
    cg.line("} else { _ra_clean = push(_ra_clean, _rae) }");
    cg.pop_indent();
    cg.line("}");
    cg.line("if _ra_changed { . = set!(., [_rk], _ra_clean) }");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    if has_prof("security_control") {
        cg.line("if ((exists(.action_id) && !is_null(.action_id)) || (exists(.disposition_id) && !is_null(.disposition_id)) || (exists(.policy) && !is_null(.policy)) || (exists(.firewall_rule) && !is_null(.firewall_rule)) || (exists(.is_alert) && !is_null(.is_alert)) || (exists(.malware) && !is_null(.malware)) || (exists(.attacks) && !is_null(.attacks)) || (exists(.risk_score) && !is_null(.risk_score)) || (exists(.risk_level_id) && !is_null(.risk_level_id))) && !includes(_profs, \"security_control\") { _profs = push(_profs, \"security_control\") }");
    }
    if has_prof("network_proxy") {
        cg.line("if ((exists(.proxy_endpoint) && !is_null(.proxy_endpoint)) || (exists(.proxy_http_request) && !is_null(.proxy_http_request)) || (exists(.proxy_http_response) && !is_null(.proxy_http_response)) || (exists(.proxy_connection_info) && !is_null(.proxy_connection_info))) && !includes(_profs, \"network_proxy\") { _profs = push(_profs, \"network_proxy\") }");
    }
    if has_prof("osint") {
        cg.line("if exists(.osint) && !is_null(.osint) && !includes(_profs, \"osint\") { _profs = push(_profs, \"osint\") }");
    }
    if has_prof("trace") {
        cg.line("if exists(.trace) && !is_null(.trace) && !includes(_profs, \"trace\") { _profs = push(_profs, \"trace\") }");
    }
    if has_prof("ai_operation") {
        cg.line("if ((exists(.ai_model) && !is_null(.ai_model)) || (exists(.ai_agent) && !is_null(.ai_agent)) || (exists(.delegation) && !is_null(.delegation))) && !includes(_profs, \"ai_operation\") { _profs = push(_profs, \"ai_operation\") }");
    }
    if has_prof("load_balancer") {
        cg.line("if exists(.load_balancer) && !is_null(.load_balancer) && !includes(_profs, \"load_balancer\") { _profs = push(_profs, \"load_balancer\") }");
    }
    if has_prof("physical_site") {
        cg.line("if exists(.physical_site) && !is_null(.physical_site) && !includes(_profs, \"physical_site\") { _profs = push(_profs, \"physical_site\") }");
    }
    if has_prof("record_integrity") {
        cg.line("if exists(.attestation_list) && !is_null(.attestation_list) && !includes(_profs, \"record_integrity\") { _profs = push(_profs, \"record_integrity\") }");
    }
    cg.line("if length(_profs) > 0 { .metadata.profiles = _profs } else { del(.metadata.profiles) }");
    // Sanitize common strict-regex OCSF scalar attributes (`ip_t`, `email_t`) so empty strings,
    // X-Forwarded-For chains, or placeholder tokens never trip Gate 3 `type_regex_mismatch`.
    for ep in [".src_endpoint", ".dst_endpoint", ".device"] {
        cg.line(&format!("if is_object({ep}) && is_string({ep}.ip) {{"));
        cg.push_indent();
        cg.line(&format!("_ep_ip = strip_whitespace(string!({ep}.ip))"));
        cg.line("if contains(_ep_ip, \",\") { _ep_parts = split(_ep_ip, \",\", limit: 2); _ep_ip = strip_whitespace(string!(_ep_parts[0])) }");
        cg.line("if starts_with(downcase(_ep_ip), \"::ffff:\") && is_ipv4(slice!(_ep_ip, 7)) { _ep_ip = slice!(_ep_ip, 7) }");
        cg.line(&format!("if _ep_ip != \"\" && (is_ipv4(_ep_ip) || is_ipv6(_ep_ip)) {{ {ep}.ip = downcase(_ep_ip) }} else {{ del({ep}.ip) }}"));
        cg.pop_indent();
        cg.line("}");
    }
    // Enforce `device` `at_least_one` AFTER `.device.ip` sanitization so deleting an invalid IP
    // can never leave `.device` without an identifier while preserving cloud/interface IDs.
    cg.line("if is_object(.device) && (!is_string(.device.hostname) || strip_whitespace(string!(.device.hostname)) == \"\") && (!is_string(.device.ip) || strip_whitespace(string!(.device.ip)) == \"\") && (!is_string(.device.name) || strip_whitespace(string!(.device.name)) == \"\") && (!is_string(.device.uid) || strip_whitespace(string!(.device.uid)) == \"\") && (!is_string(.device.mac) || strip_whitespace(string!(.device.mac)) == \"\") && (!is_string(.device.instance_uid) || strip_whitespace(string!(.device.instance_uid)) == \"\") && (!is_string(.device.interface_uid) || strip_whitespace(string!(.device.interface_uid)) == \"\") && (!is_string(.device.interface_name) || strip_whitespace(string!(.device.interface_name)) == \"\") { .device.name = \"unknown\" }");
    for u_path in [".actor.user", ".user"] {
        cg.line(&format!("if is_object({u_path}) {{"));
        cg.push_indent();
        cg.line(&format!("if is_string({u_path}.email_addr) {{ _em = strip_whitespace(string!({u_path}.email_addr)); if _em == \"\" || !match(_em, r'^[A-Za-z0-9!#$%&\\x27*+/=?^_`{{|}}~.-]+@[A-Za-z0-9-]+\\.[A-Za-z0-9-.]+$') {{ del({u_path}.email_addr) }} else {{ {u_path}.email_addr = _em }} }}"));
        cg.line(&format!("if (!is_string({u_path}.name) || strip_whitespace(string!({u_path}.name)) == \"\") && (!is_string({u_path}.uid) || strip_whitespace(string!({u_path}.uid)) == \"\") && !is_object({u_path}.account) {{ if is_string({u_path}.email_addr) {{ {u_path}.name = {u_path}.email_addr }} else {{ {u_path}.name = \"unknown\" }} }}"));
        cg.pop_indent();
        cg.line("}");
    }
    // Enforce `resource_details` `at_least_one: [name, uid]` on `resources[]` items.
    cg.line("if is_array(.resources) {");
    cg.push_indent();
    cg.line("_res_clean = []");
    cg.line("for_each(array!(.resources)) -> |_ri, _rv| {");
    cg.push_indent();
    cg.line("if is_object(_rv) {");
    cg.push_indent();
    cg.line("_ro = object!(_rv)");
    cg.line("if (!is_string(_ro.name) || strip_whitespace(string!(_ro.name)) == \"\") && (!is_string(_ro.uid) || strip_whitespace(string!(_ro.uid)) == \"\") { _ro.name = if is_string(_ro.type) && strip_whitespace(string!(_ro.type)) != \"\" { string!(_ro.type) } else { \"unknown\" } }");
    cg.line("_res_clean = push(_res_clean, _ro)");
    cg.pop_indent();
    cg.line("}");
    cg.pop_indent();
    cg.line("}");
    cg.line("if length(_res_clean) > 0 { .resources = _res_clean } else { del(.resources) }");
    cg.pop_indent();
    cg.line("}");
    // Enforce required OCSF object & `at_least_one` fallbacks for common native audit/auth/app
    // classes (e.g. server/cron `ops_platform_audit` 6003 events lacking client IP `src_endpoint`).
    cg.line("if int!(.class_uid) == 6003 {");
    cg.push_indent();
    cg.line("if !is_object(.src_endpoint) { .src_endpoint = {} }");
    cg.line(&format!(
        "if (!is_string(.src_endpoint.ip) || strip_whitespace(string!(.src_endpoint.ip)) == \"\") && (!is_string(.src_endpoint.mac) || strip_whitespace(string!(.src_endpoint.mac)) == \"\") && (!is_string(.src_endpoint.uid) || strip_whitespace(string!(.src_endpoint.uid)) == \"\") && (!is_string(.src_endpoint.name) || strip_whitespace(string!(.src_endpoint.name)) == \"\") && (!is_string(.src_endpoint.hostname) || strip_whitespace(string!(.src_endpoint.hostname)) == \"\") && (!is_string(.src_endpoint.svc_name) || strip_whitespace(string!(.src_endpoint.svc_name)) == \"\") && (!is_string(.src_endpoint.instance_uid) || strip_whitespace(string!(.src_endpoint.instance_uid)) == \"\") && (!is_string(.src_endpoint.interface_uid) || strip_whitespace(string!(.src_endpoint.interface_uid)) == \"\") && (!is_string(.src_endpoint.interface_name) || strip_whitespace(string!(.src_endpoint.interface_name)) == \"\") && (!is_string(.src_endpoint.domain) || strip_whitespace(string!(.src_endpoint.domain)) == \"\") {{ .src_endpoint.svc_name = {product_name_lit} }}"
    ));
    cg.line("if !is_object(.actor) { .actor = {} }");
    cg.line(&format!(
        "if !is_object(.actor.user) && !is_object(.actor.process) && !is_object(.actor.iam_role) && !is_object(.actor.session) && !is_object(.actor.application) && (!is_string(.actor.invoked_by) || strip_whitespace(string!(.actor.invoked_by)) == \"\") && (!is_string(.actor.app_name) || strip_whitespace(string!(.actor.app_name)) == \"\") && (!is_string(.actor.app_uid) || strip_whitespace(string!(.actor.app_uid)) == \"\") {{ .actor.app_name = {product_name_lit} }}"
    ));
    cg.line("if !is_object(.api) { .api = {} }");
    cg.line("if !is_string(.api.operation) || strip_whitespace(string!(.api.operation)) == \"\" { .api.operation = \"unknown\" }");
    cg.pop_indent();
    cg.line("} else if int!(.class_uid) == 3002 {");
    cg.push_indent();
    cg.line("if !is_object(.user) { .user = { \"name\": \"unknown\" } }");
    cg.line(&format!(
        "if !is_object(.service) && !is_object(.dst_endpoint) {{ .service = {{ \"name\": {product_name_lit} }} }}"
    ));
    cg.pop_indent();
    cg.line("} else if int!(.class_uid) == 3001 || int!(.class_uid) == 3005 {");
    cg.push_indent();
    cg.line("if !is_object(.user) { .user = { \"name\": \"unknown\" } }");
    cg.pop_indent();
    cg.line("} else if int!(.class_uid) == 6002 {");
    cg.push_indent();
    cg.line(&format!(
        "if !is_object(.app) && !is_object(.application) {{ .application = {{ \"name\": {product_name_lit} }} }}"
    ));
    cg.pop_indent();
    cg.line("}");
    // Normalize non-string `message` and non-object `unmapped`, and scrub reserved `unmapped._nano_*`
    // (including `_nano_replay`!) and parser-health markers so untrusted native OCSF events can
    // NEVER evade Tier-1 detections or spoof fallback flags.
    cg.line("if exists(.message) && !is_null(.message) && !is_string(.message) { .message = encode_json(.message) }");
    cg.line("if exists(.unmapped) && is_null(.unmapped) { del(.unmapped) } else if exists(.unmapped) && !is_object(.unmapped) { .unmapped = { \"value\": .unmapped } }");
    cg.line("if is_object(.unmapped) {");
    cg.push_indent();
    cg.line(".unmapped = filter(object!(.unmapped)) -> |_k, _v| { !starts_with(_k, \"_nano_\") && _k != \"parse_fallback\" && _k != \"parse_error\" && _k != \"parse_failure\" }");
    cg.line("if .unmapped == {} { del(.unmapped) }");
    cg.pop_indent();
    cg.line("}");
    cg.line("if !is_string(.raw_data) || strip_whitespace(string!(.raw_data)) == \"\" { .raw_data = raw_log }");
    if cg.branch_markers {
        cg.line(&format!(".{BRANCH_MARKER_KEY} = 0"));
    }

    let vrl = std::mem::take(&mut cg.buf);
    let vrl_bytes = vrl.len();
    let branch_name = ir
        .router
        .branches
        .first()
        .map(|b| b.name.clone())
        .unwrap_or_else(|| "native_ocsf_passthrough".to_string());
    let branch_class = ir
        .router
        .branches
        .first()
        .map(|b| b.class_uid)
        .unwrap_or(6003);
    CompiledVrlWithMetrics {
        vrl,
        vrl_bytes,
        vrl_byte_limit: crate::verifier::MAX_SAFE_VRL_SOURCE_BYTES,
        framing_vrl_bytes,
        branch_vrl_bytes: vec![BranchVrlSize {
            name: branch_name,
            class_uid: branch_class,
            bytes: vrl_bytes.saturating_sub(framing_vrl_bytes),
        }],
    }
}

fn generate_vrl(
    ir: &OcsfParserIr,
    contract: &OcsfContract,
    branch_markers: bool,
) -> Result<CompiledVrlWithMetrics> {
    if let Err(errs) = ir.validate_static() {
        bail!("OcsfParserIr static validation failed: {}", errs.join("; "));
    }

    let mut cg = Codegen::new(contract);
    cg.branch_markers = branch_markers;
    if matches!(ir.framing.format, DetectedFormat::NativeOcsf) {
        return Ok(emit_native_ocsf_passthrough_vrl(&mut cg, ir));
    }
    cg.line(&format!(
        "# Deterministically compiled by etch from OcsfParserIr: {} (OCSF {})",
        ir.parser_name.replace('\n', " "),
        ir.ocsf_version.replace('\n', " ")
    ));

    // Framing preamble -> yields `(parse_ok: bool, p: Object)`
    emit_framing_preamble(&mut cg, ir);

    // SEM005 BaseEvent fallback on parse failure — early `return .` removes one full level of
    // `if parse_ok { ... }` nesting across every downstream block, avoiding VRL 0.39's 3^D
    // nested `IfStatement::type_info` re-evaluation multiplier.
    cg.line("if !parse_ok {");
    cg.push_indent();
    emit_base_event(&mut cg, ir, false, false);
    cg.line("return .");
    cg.pop_indent();
    cg.line("}");

    // Never runs: the block above returned. It only makes `p`'s static type an object with fields
    // of any type, as `get!` results are, so that direct paths type-check the same whichever
    // framing filled `p` (`parse_regex` and `parse_apache_log` give it exact field types).
    cg.line("if !parse_ok { p = object!(get!({}, [])) }");

    // Hoist KvArrayLookup indexing once per unique (array_path, key_field, value_field)
    emit_hoisted_kv_indexes(&mut cg, ir);

    let has_disc = ir.router.discriminator_path.is_some();
    let matched: Vec<&BranchSpec> = ir
        .router
        .branches
        .iter()
        .filter(|b| !b.match_conditions.is_empty() || (has_disc && !b.match_values.is_empty()))
        .collect();
    let default_branch = ir
        .router
        .branches
        .iter()
        .find(|b| !b.has_match_criteria());
    let use_router = !matched.is_empty()
        && (ir.router.branches.len() > 1
            || ir
                .router
                .branches
                .iter()
                .any(|b| !b.match_conditions.is_empty()));

    // Hoist shared branch timestamp parsing once when >= 2 branches share the identical `time` op
    // (cuts duplicate 60-line ParseTimestamp compilation on multi-branch XML/EDR/firewall feeds),
    // OR whenever the router emits a Base Event fallback (`use_router && default_branch.is_none()`)
    // and at least one matched branch specifies `b.time` so unmatched events retain real event time.
    let needs_router_fallback = use_router && default_branch.is_none();
    let min_hoist_count = if needs_router_fallback { 1 } else { 2 };
    let hoisted_time: Option<TransformOp> =
        if ir.router.branches.len() >= 2 || needs_router_fallback {
            let mut best_t: Option<(&TransformOp, usize, String)> = None;
            for b in &ir.router.branches {
                if let Some(t) = &b.time {
                    let cnt = ir
                        .router
                        .branches
                        .iter()
                        .filter(|other| other.time.as_ref() == Some(t))
                        .count();
                    if cnt >= min_hoist_count {
                        let key = serde_json::to_string(t).unwrap_or_default();
                        let better = match &best_t {
                            None => true,
                            Some((_, bc, bkey)) => cnt > *bc || (cnt == *bc && key < *bkey),
                        };
                        if better {
                            best_t = Some((t, cnt, key));
                        }
                    }
                }
            }
            best_t.map(|(t, _, _)| t.clone())
        } else {
            None
        };
    if let Some(ref ht) = hoisted_time {
        cg.line("_hoisted_time_ms = 0");
        cg.emit_event_time_ms(
            "_hoisted_time_ms",
            ht,
            ir.framing.envelope == EnvelopeKind::SyslogPrefix,
        );
    }

    let mut branch_vrl_bytes: Vec<BranchVrlSize> = Vec::new();
    let framing_vrl_bytes: usize;

    if use_router {
        if let Some(disc_path) = &ir.router.discriminator_path {
            emit_forgiving_path_get(&mut cg, "_disc_raw", disc_path);
            if matches!(ir.framing.format, DetectedFormat::Xml) {
                cg.line("if is_object(_disc_raw) { _dt = get!(object!(_disc_raw), [\"#text\"]); if _dt != null { _disc_raw = _dt } }");
            }
            let disc_val = cg.emit_to_string("_disc_raw", VrlKind::Any);
            cg.line(&format!("disc_val = {disc_val}"));
            if let Some(norm) = &ir.router.discriminator_normalize {
                emit_discriminator_normalize(&mut cg, norm);
            }
        }

        let pure_exact_disc_router = has_disc
            && matched.len() >= 2
            && matched.iter().all(|b| {
                b.match_conditions.iter().all(|c| {
                    c.field_path().is_none()
                        && matches!(c, BranchMatch::Equals { .. } | BranchMatch::EqualsAny { .. })
                })
            });

        if pure_exact_disc_router {
            // O(1) discriminator route-table lookup supporting up to 256+ distinct discriminator
            // values cleanly without repeated linear `includes([...], disc_val)` scans, while
            // deduplicating identical branch bodies and isolating branches with early `return .`
            // so VRL 0.39's type-state checker never unions `.` across sibling branches.
            let mut unique_branches: Vec<&BranchSpec> = Vec::new();
            let mut body_key_to_idx: BTreeMap<String, usize> = BTreeMap::new();
            let mut route_map: BTreeMap<String, usize> = BTreeMap::new();
            let mut marker_map: BTreeMap<String, usize> = BTreeMap::new();
            for branch in &matched {
                let orig_branch_idx = ir
                    .router
                    .branches
                    .iter()
                    .position(|b| std::ptr::eq(b, *branch))
                    .unwrap_or(usize::MAX);
                let body_key = serde_json::to_string(&(
                    branch.class_uid,
                    &branch.class_name,
                    branch.category_uid,
                    &branch.category_name,
                    &branch.activity,
                    &branch.time,
                    &branch.status,
                    &branch.severity_source,
                    &branch.bindings,
                    &branch.explicit_profiles,
                ))
                .unwrap_or_default();
                let u_idx = if let Some(&idx) = body_key_to_idx.get(&body_key) {
                    idx
                } else {
                    let idx = unique_branches.len();
                    unique_branches.push(branch);
                    body_key_to_idx.insert(body_key, idx);
                    idx
                };
                let norm_key = |raw_k: &str| -> String {
                    match &ir.router.discriminator_normalize {
                        Some(norm) => norm.apply_to_match_literal(raw_k),
                        None => raw_k.to_string(),
                    }
                };
                for mv in &branch.match_values {
                    let nk = norm_key(mv);
                    route_map.entry(nk.clone()).or_insert(u_idx);
                    if cg.branch_markers {
                        marker_map.entry(nk).or_insert(orig_branch_idx);
                    }
                }
                for cond in &branch.match_conditions {
                    match cond {
                        BranchMatch::Equals { value, .. } => {
                            let nk = norm_key(value);
                            route_map.entry(nk.clone()).or_insert(u_idx);
                            if cg.branch_markers {
                                marker_map.entry(nk).or_insert(orig_branch_idx);
                            }
                        }
                        BranchMatch::EqualsAny { values, .. } => {
                            for v in values {
                                let nk = norm_key(v);
                                route_map.entry(nk.clone()).or_insert(u_idx);
                                if cg.branch_markers {
                                    marker_map.entry(nk).or_insert(orig_branch_idx);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            let pairs: Vec<String> = route_map
                .iter()
                .map(|(k, v)| format!("{}: {v}", vrl_quote_str(k)))
                .collect();
            cg.line(&format!("_disc_routes = {{ {} }}", pairs.join(", ")));
            cg.line("_route_idx = null");
            cg.line("if disc_val != \"\" { _route_idx = get!(_disc_routes, [disc_val]) }");
            if cg.branch_markers {
                let mpairs: Vec<String> = marker_map
                    .iter()
                    .map(|(k, v)| format!("{}: {v}", vrl_quote_str(k)))
                    .collect();
                cg.line(&format!("_disc_markers = {{ {} }}", mpairs.join(", ")));
                cg.line("_marker_idx = null");
                cg.line("if disc_val != \"\" { _marker_idx = get!(_disc_markers, [disc_val]) }");
            }
            framing_vrl_bytes = cg.buf.len();
            for (b_idx, branch) in unique_branches.iter().enumerate() {
                let start = cg.buf.len();
                cg.line(&format!("if _route_idx == {b_idx} {{"));
                cg.push_indent();
                emit_branch(&mut cg, ir, branch, hoisted_time.as_ref(), false);
                if cg.branch_markers {
                    cg.line(&format!(
                        "if _marker_idx != null {{ .{BRANCH_MARKER_KEY} = _marker_idx }}"
                    ));
                }
                cg.line("return .");
                cg.pop_indent();
                cg.line("}");
                branch_vrl_bytes.push(BranchVrlSize {
                    name: branch.name.clone(),
                    class_uid: branch.class_uid,
                    bytes: cg.buf.len().saturating_sub(start),
                });
            }
            if let Some(def) = default_branch {
                let start = cg.buf.len();
                let emit_m = cg.branch_markers;
                emit_branch(&mut cg, ir, def, hoisted_time.as_ref(), emit_m);
                branch_vrl_bytes.push(BranchVrlSize {
                    name: def.name.clone(),
                    class_uid: def.class_uid,
                    bytes: cg.buf.len().saturating_sub(start),
                });
            } else {
                emit_base_event(&mut cg, ir, true, hoisted_time.is_some());
            }
        } else {
            framing_vrl_bytes = cg.buf.len();
            let emit_m = cg.branch_markers;
            for branch in &matched {
                let start = cg.buf.len();
                emit_branch_match_eval(&mut cg, ir, branch, has_disc);
                cg.line("if _bm {");
                cg.push_indent();
                emit_branch(&mut cg, ir, branch, hoisted_time.as_ref(), emit_m);
                cg.line("return .");
                cg.pop_indent();
                cg.line("}");
                branch_vrl_bytes.push(BranchVrlSize {
                    name: branch.name.clone(),
                    class_uid: branch.class_uid,
                    bytes: cg.buf.len().saturating_sub(start),
                });
            }
            if let Some(def) = default_branch {
                let start = cg.buf.len();
                emit_branch(&mut cg, ir, def, hoisted_time.as_ref(), emit_m);
                branch_vrl_bytes.push(BranchVrlSize {
                    name: def.name.clone(),
                    class_uid: def.class_uid,
                    bytes: cg.buf.len().saturating_sub(start),
                });
            } else {
                emit_base_event(&mut cg, ir, true, hoisted_time.is_some());
            }
        }
    } else {
        framing_vrl_bytes = cg.buf.len();
        let branch = &ir.router.branches[0];
        let start = cg.buf.len();
        let emit_m = cg.branch_markers;
        emit_branch(&mut cg, ir, branch, hoisted_time.as_ref(), emit_m);
        branch_vrl_bytes.push(BranchVrlSize {
            name: branch.name.clone(),
            class_uid: branch.class_uid,
            bytes: cg.buf.len().saturating_sub(start),
        });
    }

    let vrl_bytes = cg.buf.len();
    Ok(CompiledVrlWithMetrics {
        vrl: cg.buf,
        vrl_bytes,
        vrl_byte_limit: crate::verifier::MAX_SAFE_VRL_SOURCE_BYTES,
        framing_vrl_bytes,
        branch_vrl_bytes,
    })
}

#[derive(Serialize)]
struct ParserYamlExpect {
    class_uid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    activity_id: Option<u32>,
}

#[derive(Serialize)]
struct ParserYamlSample<'a> {
    raw: &'a str,
    expect: ParserYamlExpect,
}

#[derive(Serialize)]
struct ParserYamlDoc<'a> {
    name: &'a str,
    display_name: String,
    version: &'static str,
    ocsf_version: &'a str,
    match_values: Vec<&'a str>,
    vendor: &'a str,
    product: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    ocsf_auto_normalize: bool,
    parser_vrl: &'a str,
    samples: Vec<ParserYamlSample<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ir: Option<&'a OcsfParserIr>,
}

/// Render a full `parser.yaml` document (including deterministically sanitized golden
/// `samples:` & `expect:` plus optional IR) via `serde_yaml`.
pub fn render_parser_yaml(ir: &OcsfParserIr, parser_vrl: &str) -> Result<String> {
    render_parser_yaml_with_auto_normalize(ir, parser_vrl, false)
}

/// Render a full `parser.yaml` document with optional `ocsf_auto_normalize: true` post-pass flag.
pub fn render_parser_yaml_with_auto_normalize(
    ir: &OcsfParserIr,
    parser_vrl: &str,
    ocsf_auto_normalize: bool,
) -> Result<String> {
    let display_name = if ir.product_name.trim().is_empty() {
        format!("{} (OCSF)", ir.source_type)
    } else {
        format!("{} {} (OCSF)", ir.vendor_name, ir.product_name)
            .trim()
            .to_string()
    };

    // P0-09 Part A: Never emit raw unsanitized production PII literals in persisted parser
    // YAML or embedded IR `golden_samples`.
    let mut sanitized_ir = ir.clone();
    for g in &mut sanitized_ir.golden_samples {
        g.raw = sanitize_golden_sample_raw_for_ir(&g.raw, Some(ir));
    }

    let samples: Vec<ParserYamlSample<'_>> = sanitized_ir
        .golden_samples
        .iter()
        .map(|g| ParserYamlSample {
            raw: g.raw.as_str(),
            expect: ParserYamlExpect {
                class_uid: g.expect_class_uid,
                activity_id: g.expect_activity_id,
            },
        })
        .collect();

    let doc = ParserYamlDoc {
        name: &sanitized_ir.parser_name,
        display_name,
        version: "1.0.0",
        ocsf_version: &sanitized_ir.ocsf_version,
        match_values: vec![sanitized_ir.source_type.as_str()],
        vendor: &sanitized_ir.vendor_name,
        product: &sanitized_ir.product_name,
        ocsf_auto_normalize,
        parser_vrl,
        samples,
        ir: Some(&sanitized_ir),
    };

    Ok(serde_yaml::to_string(&doc)?)
}

// =============================================================================
// P0-09 Part A: Deterministic, Structure-Preserving Golden Sample PII Sanitizer
// =============================================================================

fn golden_hash64(domain: &str, value: &str) -> u64 {
    let mut buf = Vec::with_capacity(domain.len() + 1 + value.len());
    buf.extend_from_slice(domain.as_bytes());
    buf.push(0);
    buf.extend_from_slice(value.as_bytes());
    xxhash_rust::xxh3::xxh3_64(&buf)
}

fn synthetic_hex6(domain: &str, value: &str) -> String {
    let h = golden_hash64(domain, value);
    format!("{:06x}", (h & 0x00ff_ffff) as u32)
}

fn synthetic_hex8(domain: &str, value: &str) -> String {
    let h = golden_hash64(domain, value);
    format!("{:08x}", (h & 0xffff_ffff) as u32)
}

fn is_already_synthetic_ipv4(ip: &str) -> bool {
    let mut parts = ip.split('.');
    let (Some(a), Some(b), Some(c), Some(d), None) = (
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next(),
    ) else {
        return false;
    };
    ((a == 192 && b == 0 && c == 2) || (a == 198 && b == 51 && c == 100)) && d >= 100 && d <= 254
}

fn synthetic_ipv4(raw_ip: &str) -> String {
    if is_already_synthetic_ipv4(raw_ip) {
        return raw_ip.to_string();
    }
    let h = golden_hash64("nano-golden-ip4-v1", raw_ip);
    // Map deterministically across RFC 5737 TEST-NET-1 / TEST-NET-2 high octets (100..=254)
    // so customer IPs (and low-octet test fixtures) are always replaced while remaining idempotent.
    let prefix = if (h & 1) == 0 { "192.0.2" } else { "198.51.100" };
    let last = 100 + ((h >> 1) % 155) as u8;
    format!("{prefix}.{last}")
}

fn synthetic_ipv6(raw_ip: &str) -> String {
    if raw_ip.to_ascii_lowercase().starts_with("2001:db8:cafe::") {
        return raw_ip.to_string();
    }
    let h = golden_hash64("nano-golden-ip6-v1", raw_ip);
    let g1 = ((h >> 16) & 0xffff) as u16;
    let g2 = (h & 0xffff) as u16;
    format!("2001:db8:cafe::{g1:04x}:{g2:04x}")
}

fn is_already_synthetic_email(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    let Some(rest) = lc.strip_prefix("user_") else {
        return false;
    };
    let Some(hex) = rest.strip_suffix("@example.invalid") else {
        return false;
    };
    hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn synthetic_email(raw: &str) -> String {
    if is_already_synthetic_email(raw) {
        return raw.to_string();
    }
    format!("user_{}@example.invalid", synthetic_hex6("nano-golden-email-v1", raw))
}

fn is_already_synthetic_user(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    let Some(hex) = lc.strip_prefix("user_") else {
        return false;
    };
    hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn synthetic_user(raw: &str) -> String {
    if is_already_synthetic_user(raw) {
        return raw.to_string();
    }
    format!("user_{}", synthetic_hex6("nano-golden-user-v1", raw))
}

fn is_already_synthetic_host(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    let Some(rest) = lc.strip_prefix("host-") else {
        return false;
    };
    let Some(hex) = rest.strip_suffix(".example.invalid") else {
        return false;
    };
    hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn synthetic_host(raw: &str) -> String {
    if is_already_synthetic_host(raw) {
        return raw.to_string();
    }
    format!("host-{}.example.invalid", synthetic_hex6("nano-golden-host-v1", raw))
}

fn is_already_synthetic_id(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    let Some(hex) = lc.strip_prefix("id_") else {
        return false;
    };
    hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn synthetic_id(raw: &str) -> String {
    if is_already_synthetic_id(raw) {
        return raw.to_string();
    }
    format!("id_{}", synthetic_hex6("nano-golden-id-v1", raw))
}

fn is_already_synthetic_token(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    if let Some(hex) = lc.strip_prefix("tok_") {
        return hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(hex) = lc.strip_prefix("redacted_") {
        return hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn synthetic_token(raw: &str) -> String {
    if is_already_synthetic_token(raw) {
        return raw.to_string();
    }
    format!("tok_{}", synthetic_hex8("nano-golden-tok-v1", raw))
}

fn synthetic_uuid(raw: &str) -> String {
    if raw.to_ascii_lowercase().starts_with("00000000-0000-4000-8000-") {
        return raw.to_string();
    }
    let h = golden_hash64("nano-golden-uuid-v1", raw);
    format!("00000000-0000-4000-8000-{:012x}", h & 0xffff_ffff_ffff)
}

fn synthetic_mac(raw: &str) -> String {
    if raw.to_ascii_lowercase().starts_with("02:00:00:") {
        return raw.to_string();
    }
    let h = golden_hash64("nano-golden-mac-v1", raw);
    format!(
        "02:00:00:{:02x}:{:02x}:{:02x}",
        ((h >> 16) & 0xff) as u8,
        ((h >> 8) & 0xff) as u8,
        (h & 0xff) as u8
    )
}

/// How many URLs nested inside one another (`https://a/https://b/...`) are scrubbed one by one.
/// Whatever is nested deeper is replaced as a whole: every level used to recurse, so a single
/// sample could overflow the stack (NAN-6314).
const MAX_NESTED_URLS: usize = 8;

fn sanitize_url_string(raw: &str) -> String {
    sanitize_url_nested(raw, 0)
}

/// An authority written with a bracketed IPv6 address: `[<address>]` or `[<address>]:<port>`.
fn split_bracketed_authority(host_port: &str) -> Option<(&str, &str)> {
    let (ip6, port_part) = host_port.strip_prefix('[')?.split_once(']')?;
    let valid_port = port_part.is_empty()
        || port_part
            .strip_prefix(':')
            .is_some_and(|port| port.bytes().all(|b| b.is_ascii_digit()));
    valid_port.then_some((ip6, port_part))
}

fn sanitize_url_nested(raw: &str, depth: usize) -> String {
    let Some(scheme_end) = raw.find("://") else {
        return scrub_text_pii_nested(raw, depth);
    };
    if depth >= MAX_NESTED_URLS {
        return synthetic_token(raw);
    }
    let scheme = &raw[..scheme_end];
    let rest = &raw[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];

    // Strip optional `userinfo@` and preserve optional `:port`.
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let new_authority = if let Some((ip6, port_part)) = split_bracketed_authority(host_port) {
        format!("[{}]{}", synthetic_ipv6(ip6), port_part)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
            let new_h = if h.parse::<std::net::Ipv4Addr>().is_ok() {
                synthetic_ipv4(h)
            } else {
                synthetic_host(h)
            };
            format!("{new_h}:{p}")
        } else {
            synthetic_host(host_port)
        }
    } else if host_port.parse::<std::net::Ipv4Addr>().is_ok() {
        synthetic_ipv4(host_port)
    } else {
        synthetic_host(host_port)
    };

    // Preserve static path segments while redacting query values and inline PII in tail.
    let new_tail = if let Some((path, query)) = tail.split_once('?') {
        let clean_path = scrub_text_pii_nested(path, depth + 1);
        let clean_q: Vec<String> = query
            .split('&')
            .map(|pair| {
                if let Some((k, v)) = pair.split_once('=') {
                    format!("{k}={}", synthetic_token(v))
                } else {
                    scrub_text_pii_nested(pair, depth + 1)
                }
            })
            .collect();
        format!("{clean_path}?{}", clean_q.join("&"))
    } else {
        scrub_text_pii_nested(tail, depth + 1)
    };
    format!("{scheme}://{new_authority}{new_tail}")
}

fn scrub_text_pii_inline(raw: &str) -> String {
    scrub_text_pii_nested(raw, 0)
}

/// `depth`: how many URLs `raw` is nested in.
fn scrub_text_pii_nested(raw: &str, depth: usize) -> String {
    use regex::Regex;
    use std::sync::OnceLock;

    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_EMAIL: OnceLock<Regex> = OnceLock::new();
    static RE_JWT: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_SECRET_PREFIX: OnceLock<Regex> = OnceLock::new();
    static RE_UUID: OnceLock<Regex> = OnceLock::new();
    static RE_IPV6_BRACKET: OnceLock<Regex> = OnceLock::new();
    static RE_IPV4: OnceLock<Regex> = OnceLock::new();
    static RE_MAC: OnceLock<Regex> = OnceLock::new();
    static RE_KV_PII: OnceLock<Regex> = OnceLock::new();
    static RE_HOME_DIR: OnceLock<Regex> = OnceLock::new();
    static RE_SSH_USER: OnceLock<Regex> = OnceLock::new();

    let re_url = RE_URL.get_or_init(|| {
        Regex::new(r#"(?i)\bhttps?://[^\s"'<>|]+"#).expect("url regex")
    });
    let re_email = RE_EMAIL.get_or_init(|| {
        Regex::new(r#"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b"#).expect("email regex")
    });
    let re_jwt = RE_JWT.get_or_init(|| {
        Regex::new(r#"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b"#)
            .expect("jwt regex")
    });
    let re_bearer = RE_BEARER.get_or_init(|| {
        Regex::new(r#"(?i)\b(Bearer\s+)([A-Za-z0-9._\-+/=]{12,})"#).expect("bearer regex")
    });
    let re_secret_prefix = RE_SECRET_PREFIX.get_or_init(|| {
        Regex::new(r#"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_\-]{16,}|xox[baprs]-[A-Za-z0-9\-]{12,})\b"#)
            .expect("secret prefix regex")
    });
    let re_uuid = RE_UUID.get_or_init(|| {
        Regex::new(r#"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"#)
            .expect("uuid regex")
    });
    let re_ipv6_bracket = RE_IPV6_BRACKET.get_or_init(|| {
        Regex::new(r#"\[([0-9a-fA-F:]*:[0-9a-fA-F:]+)\]"#).expect("ipv6 bracket regex")
    });
    let re_ipv4 = RE_IPV4.get_or_init(|| {
        Regex::new(r#"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"#)
            .expect("ipv4 regex")
    });
    let re_mac = RE_MAC.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b"#).expect("mac regex")
    });
    let re_kv_pii = RE_KV_PII.get_or_init(|| {
        Regex::new(r#"(?i)\b(suser|duser|user|username|user_name|acct|account|actor|principal|subject|shost|dhost|host|hostname|src_host|dst_host|token|secret|password|passwd|api_key|session_id|cookie|email|mail)=(?:"([^"]+)"|'([^']+)'|([^\s,|;]+))"#)
            .expect("kv pii regex")
    });
    let re_home_dir = RE_HOME_DIR.get_or_init(|| {
        Regex::new(r#"(?i)((?:/Users/|/home/|C:\\Users\\))([^/\\\s"']+)"#).expect("home dir regex")
    });
    let re_ssh_user = RE_SSH_USER.get_or_init(|| {
        Regex::new(r#"(?i)\b(for\s+(?:invalid\s+)?user\s+|by\s+user\s+)([A-Za-z0-9._\-@]+)"#)
            .expect("ssh user regex")
    });

    let mut s = raw.to_string();
    s = re_url
        .replace_all(&s, |caps: &regex::Captures<'_>| sanitize_url_nested(&caps[0], depth))
        .into_owned();
    s = re_email
        .replace_all(&s, |caps: &regex::Captures<'_>| synthetic_email(&caps[0]))
        .into_owned();
    s = re_jwt
        .replace_all(&s, |caps: &regex::Captures<'_>| synthetic_token(&caps[0]))
        .into_owned();
    s = re_bearer
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            format!("{}{}", &caps[1], synthetic_token(&caps[2]))
        })
        .into_owned();
    s = re_secret_prefix
        .replace_all(&s, |caps: &regex::Captures<'_>| synthetic_token(&caps[0]))
        .into_owned();
    s = re_uuid
        .replace_all(&s, |caps: &regex::Captures<'_>| synthetic_uuid(&caps[0]))
        .into_owned();
    s = re_ipv6_bracket
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            format!("[{}]", synthetic_ipv6(&caps[1]))
        })
        .into_owned();
    s = re_ipv4
        .replace_all(&s, |caps: &regex::Captures<'_>| synthetic_ipv4(&caps[0]))
        .into_owned();
    s = re_mac
        .replace_all(&s, |caps: &regex::Captures<'_>| synthetic_mac(&caps[0]))
        .into_owned();
    s = re_kv_pii
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let key = &caps[1];
            let key_lc = key.to_ascii_lowercase();
            let (quote, val) = if let Some(m) = caps.get(2) {
                ("\"", m.as_str())
            } else if let Some(m) = caps.get(3) {
                ("'", m.as_str())
            } else {
                ("", caps.get(4).map_or("", |m| m.as_str()))
            };
            let repl = if key_lc.contains("email") || key_lc == "mail" {
                synthetic_email(val)
            } else if key_lc.contains("host") {
                synthetic_host(val)
            } else if key_lc.contains("token")
                || key_lc.contains("secret")
                || key_lc.contains("pass")
                || key_lc.contains("key")
                || key_lc.contains("cookie")
                || key_lc.contains("session")
            {
                synthetic_token(val)
            } else {
                synthetic_user(val)
            };
            format!("{key}={quote}{repl}{quote}")
        })
        .into_owned();
    s = re_home_dir
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            format!("{}{}", &caps[1], synthetic_user(&caps[2]))
        })
        .into_owned();
    s = re_ssh_user
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let u = &caps[2];
            let repl = if u.contains('@') {
                synthetic_email(u)
            } else {
                synthetic_user(u)
            };
            format!("{}{}", &caps[1], repl)
        })
        .into_owned();
    s
}

fn is_routing_or_enum_key(key_lc: &str) -> bool {
    matches!(
        key_lc,
        "type"
            | "event_type"
            | "eventtype"
            | "event_name"
            | "eventname"
            | "event_simplename"
            | "event_id"
            | "eventid"
            | "event_code"
            | "eventcode"
            | "action"
            | "outcome"
            | "result"
            | "status"
            | "status_code"
            | "status_id"
            | "method"
            | "http_method"
            | "protocol"
            | "proto"
            | "severity"
            | "severity_id"
            | "level"
            | "category"
            | "category_uid"
            | "class_uid"
            | "activity_id"
            | "activity_name"
            | "type_uid"
            | "ocsf_version"
            | "version"
            | "schema_version"
            | "provider"
            | "vendor"
            | "product"
            | "service"
            | "detail-type"
            | "kind"
            | "format"
            | "environment"
            | "env"
            | "direction"
            | "disposition"
            | "disposition_id"
            | "action_id"
            | "logon_type_id"
            | "log_source"
            | "source_type"
            | "subtype"
            | "op"
            | "operation"
            | "verb"
            | "mfa_verified"
            | "rule_id"
            | "waf_rule_id"
            | "sig_id"
            | "ja4_fingerprint"
    )
}

fn is_iso_timestamp_like(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 19
        && b.len() <= 35
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b' ')
        && b[13] == b':'
        && b[16] == b':'
}

fn collect_ir_preserved_paths(ir: &OcsfParserIr) -> BTreeSet<Vec<String>> {
    let mut paths = BTreeSet::new();
    if let Some(ref dp) = ir.router.discriminator_path {
        if !dp.is_empty() {
            paths.insert(dp.clone());
        }
    }
    for branch in &ir.router.branches {
        for cond in &branch.match_conditions {
            if let Some(fp) = cond.field_path() {
                if !fp.is_empty() {
                    paths.insert(fp.to_vec());
                }
            }
        }
        if let ActivityRule::Mapped { source, .. } = &branch.activity {
            for p in source.all_source_paths() {
                if !p.is_empty() {
                    paths.insert(p);
                }
            }
        }
        if let Some(status) = &branch.status {
            for p in status.source.all_source_paths() {
                if !p.is_empty() {
                    paths.insert(p);
                }
            }
        }
    }
    paths
}

fn sanitize_json_value_recursive(
    val: &mut Value,
    path: &mut Vec<String>,
    preserved_paths: &BTreeSet<Vec<String>>,
) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                path.push(k.clone());
                sanitize_json_value_recursive(v, path, preserved_paths);
                path.pop();
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                sanitize_json_value_recursive(item, path, preserved_paths);
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || is_compiler_placeholder_str(trimmed) {
                return;
            }
            let key_lc = path
                .last()
                .map(|k| k.to_ascii_lowercase())
                .unwrap_or_default();
            let parent_lc = if path.len() >= 2 {
                path[path.len() - 2].to_ascii_lowercase()
            } else {
                String::new()
            };

            // Preserve timestamps verbatim so time parsers stay valid.
            if is_iso_timestamp_like(trimmed) {
                return;
            }
            // Preserve exact routing / activity / status discriminator fields unless they are
            // freeform message strings (which still undergo inline PII scrubbing).
            if preserved_paths.contains(path) && !matches!(key_lc.as_str(), "message" | "msg" | "raw") {
                return;
            }
            if is_routing_or_enum_key(&key_lc) {
                return;
            }

            // Explicit URL / email / IP / IPv6 / UUID / MAC detection regardless of key name.
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                *s = sanitize_url_string(trimmed);
                return;
            }
            if trimmed.parse::<std::net::Ipv4Addr>().is_ok() {
                *s = synthetic_ipv4(trimmed);
                return;
            }
            if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
                *s = synthetic_ipv6(trimmed);
                return;
            }

            // Key-aware deterministic synthetic placeholders preserving exact field types.
            if key_lc.contains("email")
                || key_lc == "mail"
                || key_lc == "upn"
                || key_lc == "user_principal_name"
            {
                *s = synthetic_email(trimmed);
                return;
            }
            if key_lc == "ip"
                || key_lc.ends_with("_ip")
                || key_lc.starts_with("ip_")
                || key_lc == "ip_addr"
                || key_lc == "ip_address"
                || key_lc == "client"
                || key_lc == "remote_addr"
                || key_lc == "src_addr"
                || key_lc == "dst_addr"
            {
                if let Some((ip_part, port_part)) = trimmed.rsplit_once(':') {
                    if ip_part.parse::<std::net::Ipv4Addr>().is_ok()
                        && port_part.chars().all(|c| c.is_ascii_digit())
                    {
                        *s = format!("{}:{port_part}", synthetic_ipv4(ip_part));
                        return;
                    }
                }
                *s = synthetic_ipv4(trimmed);
                return;
            }
            if key_lc == "host"
                || key_lc.ends_with("_host")
                || key_lc.contains("hostname")
                || key_lc.contains("computer")
                || key_lc.contains("workstation")
                || key_lc == "fqdn"
                || key_lc == "domain"
                || key_lc == "device_name"
                || key_lc == "machine"
                || key_lc == "server_name"
            {
                if let Some((h, p)) = trimmed.rsplit_once(':') {
                    if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
                        *s = format!("{}:{p}", synthetic_host(h));
                        return;
                    }
                }
                *s = synthetic_host(trimmed);
                return;
            }
            if key_lc == "user"
                || key_lc == "username"
                || key_lc == "user_name"
                || key_lc == "account"
                || key_lc == "account_name"
                || key_lc == "login"
                || key_lc == "principal"
                || key_lc == "subject"
                || key_lc == "owner"
                || key_lc == "actor_name"
                || key_lc == "full_name"
                || key_lc == "display_name"
                || key_lc == "first_name"
                || key_lc == "last_name"
                || key_lc == "suser"
                || key_lc == "duser"
                || (key_lc == "name"
                    && matches!(
                        parent_lc.as_str(),
                        "actor" | "user" | "identity" | "person" | "account" | "owner" | "target" | "subject"
                    ))
            {
                *s = if trimmed.contains('@') {
                    synthetic_email(trimmed)
                } else {
                    synthetic_user(trimmed)
                };
                return;
            }
            if key_lc.contains("token")
                || key_lc.contains("secret")
                || key_lc.contains("password")
                || key_lc.contains("passwd")
                || key_lc.contains("api_key")
                || key_lc.contains("access_key")
                || key_lc.contains("session")
                || key_lc.contains("cookie")
                || key_lc.contains("authorization")
                || key_lc.contains("credential")
                || key_lc.contains("private_key")
                || key_lc == "jwt"
                || key_lc == "ssn"
                || key_lc == "phone"
                || key_lc == "mobile"
                || key_lc == "credit_card"
                || key_lc == "card_number"
                || key_lc == "street"
                || key_lc == "address"
            {
                *s = synthetic_token(trimmed);
                return;
            }
            if key_lc == "uid"
                || key_lc == "sid"
                || key_lc == "guid"
                || key_lc == "uuid"
                || key_lc == "user_id"
                || key_lc == "account_id"
                || key_lc == "actor_id"
                || key_lc == "employee_id"
                || key_lc == "subject_id"
                || key_lc == "customer_id"
                || key_lc == "tenant_id"
                || key_lc == "org_id"
                || key_lc == "workplace_id"
                || (key_lc == "id"
                    && matches!(
                        parent_lc.as_str(),
                        "" | "actor" | "user" | "identity" | "account" | "workplace" | "tenant" | "customer" | "org"
                    ))
            {
                *s = synthetic_id(trimmed);
                return;
            }

            // For all other string values (e.g. `message`, `cmd_line`, `path`, `user_agent`,
            // custom fields), scrub inline PII literals while preserving syntax & grammar.
            *s = scrub_text_pii_inline(s);
        }
        _ => {}
    }
}

/// Deterministically sanitize PII literals (emails, IPs -> RFC 5737 `192.0.2.x`/`198.51.100.x`,
/// IPv6 -> RFC 3849 `2001:db8:cafe::`, usernames/principals/UUIDs/tokens/secrets/hostnames)
/// inside a single raw log line while preserving exact structural format and grammar so VRL
/// parsing and 5-Gate verification continue to pass cleanly (`P0-09 Part A`).
pub fn sanitize_golden_sample_raw(raw: &str) -> String {
    sanitize_golden_sample_raw_for_ir(raw, None)
}

/// IR-aware variant of [`sanitize_golden_sample_raw`] that also preserves exact IR router,
/// activity, and status discriminator fields while sanitizing all PII literals.
pub fn sanitize_golden_sample_raw_for_ir(raw: &str, ir: Option<&OcsfParserIr>) -> String {
    let preserved = ir.map(collect_ir_preserved_paths).unwrap_or_default();
    let trimmed = raw.trim();

    // Structured JSON object: walk with key-awareness to preserve keys/enums/types.
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed) {
            let mut path = Vec::new();
            sanitize_json_value_recursive(&mut parsed, &mut path, &preserved);
            if let Ok(out) = serde_json::to_string(&parsed) {
                return out;
            }
        }
    }

    // Syslog prefix followed by JSON body (e.g., `<134>Nov 26 12:00:00 host app: {...}`):
    if trimmed.starts_with('<') {
        if let Some(brace_pos) = trimmed.find('{') {
            let prefix = &trimmed[..brace_pos];
            let json_part = trimmed[brace_pos..].trim();
            if json_part.ends_with('}') {
                if let Ok(mut parsed) = serde_json::from_str::<Value>(json_part) {
                    let mut path = Vec::new();
                    sanitize_json_value_recursive(&mut parsed, &mut path, &preserved);
                    if let Ok(clean_json) = serde_json::to_string(&parsed) {
                        return format!("{}{}", scrub_text_pii_inline(prefix), clean_json);
                    }
                }
            }
        }
    }

    // Unstructured / CEF / LEEF / KV / Syslog / XML text: inline deterministic PII scrub.
    scrub_text_pii_inline(raw)
}

/// Sanitize a list of golden samples and re-execute `parser_vrl` on every sanitized sample to
/// guarantee each retained golden passes compilation, runtime execution, OCSF contract validation,
/// and produces identical `class_uid` and `activity_id` (`P0-09 Part A`).
///
/// Never falls back to retaining an unsanitized raw production log line.
pub fn sanitize_and_revalidate_golden_samples(
    goldens: &[crate::ir::GoldenSample],
    ir: Option<&OcsfParserIr>,
    parser_vrl: &str,
    contract: &OcsfContract,
) -> Vec<crate::ir::GoldenSample> {
    let Ok(compiled) = crate::verifier::compile_vrl_shared(parser_vrl) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(goldens.len());
    for g in goldens {
        let sanitized_raw = sanitize_golden_sample_raw_for_ir(&g.raw, ir);
        if sanitized_raw.trim().is_empty() || !seen.insert(sanitized_raw.clone()) {
            continue;
        }
        let Ok(parsed_out) =
            crate::verifier::execute_vrl_on_sample(&compiled, &sanitized_raw)
        else {
            continue;
        };
        if crate::verifier::has_truthy_parse_fallback(&parsed_out) {
            continue;
        }
        let actual_class = parsed_out.get("class_uid").and_then(Value::as_u64);
        if actual_class != Some(u64::from(g.expect_class_uid)) {
            continue;
        }
        if let Some(exp_act) = g.expect_activity_id {
            let actual_act = parsed_out.get("activity_id").and_then(Value::as_u64);
            if actual_act != Some(u64::from(exp_act)) {
                continue;
            }
        }
        let validation = contract.validate_event(&parsed_out);
        if !validation.valid || !validation.errors.is_empty() {
            continue;
        }
        out.push(crate::ir::GoldenSample {
            raw: sanitized_raw,
            expect_class_uid: g.expect_class_uid,
            expect_activity_id: g.expect_activity_id,
        });
    }
    out
}

/// Sanitize embedded golden samples (`samples:` and `ir.golden_samples:`) in an existing
/// `parser.yaml` document (and optionally apply a caller-supplied GDPR subject scrub closure),
/// re-validating any modified golden against `parser_vrl` and the active OCSF contract (`P0-09 Part A`).
///
/// Compiles `parser_vrl` lazily ONLY when at least one golden sample actually changes (or
/// `extra_scrub` is provided), keeping already-sanitized YAML a sub-millisecond no-op.
///
/// Returns `(rewritten_yaml, changed)`.
pub fn sanitize_parser_yaml_goldens(
    parser_yaml: &str,
    extra_scrub: Option<&dyn Fn(&mut String) -> bool>,
) -> Result<(String, bool)> {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(parser_yaml)?;
    let Some(map) = doc.as_mapping_mut() else {
        return Ok((parser_yaml.to_string(), false));
    };
    let parser_vrl = map
        .get(serde_yaml::Value::String("parser_vrl".to_string()))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let ir_opt: Option<OcsfParserIr> = map
        .get(serde_yaml::Value::String("ir".to_string()))
        .and_then(|v| serde_yaml::from_value::<OcsfParserIr>(v.clone()).ok());

    let contract = OcsfContract::global();
    let mut compiled_cache: Option<Option<crate::verifier::CompiledVrl>> = None;
    let mut changed = false;

    let scrub_raw = |raw: &str| -> (String, bool) {
        let mut s = sanitize_golden_sample_raw_for_ir(raw, ir_opt.as_ref());
        let mut c = s != raw;
        if let Some(f) = extra_scrub {
            if f(&mut s) {
                c = true;
            }
        }
        (s, c)
    };

    let mut validate_modified_golden = |clean: &str| -> bool {
        if parser_vrl.trim().is_empty() {
            return true;
        }
        let compiled_ref = compiled_cache
            .get_or_insert_with(|| crate::verifier::compile_vrl_safe(&parser_vrl).ok());
        let Some(ref compiled) = compiled_ref else {
            return true;
        };
        if let Ok(out) = crate::verifier::execute_vrl_on_sample(&compiled, clean) {
            let validation = contract.validate_event(&out);
            validation.valid && validation.errors.is_empty()
        } else {
            false
        }
    };

    // 1. Scrub top-level `samples:` sequence.
    if let Some(samples_val) = map.get_mut(serde_yaml::Value::String("samples".to_string())) {
        if let Some(seq) = samples_val.as_sequence_mut() {
            let mut next_seq = Vec::with_capacity(seq.len());
            for mut item in seq.drain(..) {
                let mut keep = true;
                if let Some(imap) = item.as_mapping_mut() {
                    let raw_key = if imap.contains_key(serde_yaml::Value::String("raw".to_string())) {
                        "raw"
                    } else {
                        "input"
                    };
                    if let Some(orig_raw) = imap
                        .get(serde_yaml::Value::String(raw_key.to_string()))
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                    {
                        let (clean, c) = scrub_raw(&orig_raw);
                        if c {
                            changed = true;
                            imap.insert(
                                serde_yaml::Value::String(raw_key.to_string()),
                                serde_yaml::Value::String(clean.clone()),
                            );
                            // If sanitization/GDPR scrub broke VRL execution, drop the golden
                            // rather than reverting to unredacted PII.
                            if !validate_modified_golden(&clean) {
                                keep = false;
                            }
                        }
                    }
                }
                if keep {
                    next_seq.push(item);
                }
            }
            *seq = next_seq;
        }
    }

    // 2. Scrub `ir.golden_samples:` when embedded IR is present.
    if let Some(ir_val) = map.get_mut(serde_yaml::Value::String("ir".to_string())) {
        if let Some(ir_map) = ir_val.as_mapping_mut() {
            if let Some(gs_val) =
                ir_map.get_mut(serde_yaml::Value::String("golden_samples".to_string()))
            {
                if let Some(seq) = gs_val.as_sequence_mut() {
                    let mut next_seq = Vec::with_capacity(seq.len());
                    for mut item in seq.drain(..) {
                        let mut keep = true;
                        if let Some(gmap) = item.as_mapping_mut() {
                            if let Some(orig_raw) = gmap
                                .get(serde_yaml::Value::String("raw".to_string()))
                                .and_then(|v| v.as_str())
                                .map(str::to_owned)
                            {
                                let (clean, c) = scrub_raw(&orig_raw);
                                if c {
                                    changed = true;
                                    gmap.insert(
                                        serde_yaml::Value::String("raw".to_string()),
                                        serde_yaml::Value::String(clean.clone()),
                                    );
                                    if !validate_modified_golden(&clean) {
                                        keep = false;
                                    }
                                }
                            }
                        }
                        if keep {
                            next_seq.push(item);
                        }
                    }
                    *seq = next_seq;
                }
            }
        }
    }

    if !changed {
        return Ok((parser_yaml.to_string(), false));
    }
    Ok((serde_yaml::to_string(&doc)?, true))
}

/// Default floor for embedded golden samples persisted in `parser.yaml` for cold replay.
pub const DEFAULT_EMBEDDED_GOLDEN_CAP: usize = 12;
/// Maximum number of embedded golden samples persisted in `parser.yaml` (matches max 256 IR branches).
pub const MAX_EMBEDDED_GOLDEN_CAP: usize = 256;
/// Maximum cumulative raw payload bytes across embedded golden samples persisted in `parser.yaml` (256 KiB).
pub const MAX_EMBEDDED_GOLDEN_TOTAL_BYTES: usize = 256 * 1024;

/// Recommended embedded golden sample cap for an IR parser with `ir_branch_count` branches:
/// `max(12, min(ir_branch_count, 256))` so every branch (up to 256) can carry at least one golden.
pub fn recommended_embedded_golden_cap(ir_branch_count: usize) -> usize {
    ir_branch_count.clamp(DEFAULT_EMBEDDED_GOLDEN_CAP, MAX_EMBEDDED_GOLDEN_CAP)
}

pub(crate) fn bound_goldens_by_count_and_bytes(
    mut goldens: Vec<crate::ir::GoldenSample>,
    cap: usize,
    max_total_bytes: usize,
) -> Vec<crate::ir::GoldenSample> {
    // Prefer compact goldens first (stable sort preserves original order on ties) so oversized
    // payloads never starve remaining golden slots under `max_total_bytes`.
    goldens.retain(|g| !g.raw.trim().is_empty());
    goldens.sort_by_key(|g| g.raw.len());
    let mut selected = Vec::with_capacity(goldens.len().min(cap));
    let mut total_bytes = 0usize;
    for g in goldens {
        if selected.len() >= cap {
            break;
        }
        let g_len = g.raw.len();
        if total_bytes.saturating_add(g_len) > max_total_bytes {
            continue;
        }
        total_bytes = total_bytes.saturating_add(g_len);
        selected.push(g);
    }
    selected
}

/// Stratify `goldens` round-robin across exercised IR branches so every exercised branch receives
/// at least one golden before any branch receives a second, while enforcing both `cap` and
/// `max_total_bytes` (ordering each round ascending by `(front_len, branch_idx)` so compact
/// sibling branches are guaranteed coverage before 85–128 KiB payloads exhaust the byte budget).
/// Falls back to smallest-first bounded selection if the marker build cannot compile.
pub(crate) fn stratify_goldens_by_ir_branch(
    ir: &OcsfParserIr,
    contract: &OcsfContract,
    goldens: Vec<crate::ir::GoldenSample>,
    cap: usize,
    max_total_bytes: usize,
) -> Vec<crate::ir::GoldenSample> {
    let total_raw_bytes: usize = goldens.iter().map(|g| g.raw.len()).sum();
    if goldens.len() <= cap && total_raw_bytes <= max_total_bytes {
        return goldens;
    }
    let Ok(marker_vrl) = compile_ir_to_vrl_with_branch_markers(ir, contract) else {
        return bound_goldens_by_count_and_bytes(goldens, cap, max_total_bytes);
    };
    let Ok(marker_compiled) = crate::verifier::compile_vrl_shared(&marker_vrl) else {
        return bound_goldens_by_count_and_bytes(goldens, cap, max_total_bytes);
    };

    let mut buckets_vec: BTreeMap<usize, Vec<crate::ir::GoldenSample>> = BTreeMap::new();
    let mut unmarked_vec: Vec<crate::ir::GoldenSample> = Vec::new();
    for g in goldens {
        let branch_idx = crate::verifier::execute_vrl_on_sample(&marker_compiled, &g.raw)
            .ok()
            .and_then(|out| out.get(BRANCH_MARKER_KEY).and_then(Value::as_u64))
            .and_then(|b| usize::try_from(b).ok());
        if let Some(idx) = branch_idx {
            buckets_vec.entry(idx).or_default().push(g);
        } else {
            unmarked_vec.push(g);
        }
    }
    let mut buckets: BTreeMap<usize, VecDeque<crate::ir::GoldenSample>> = buckets_vec
        .into_iter()
        .map(|(idx, mut items)| {
            items.sort_by_key(|g| g.raw.len());
            (idx, VecDeque::from(items))
        })
        .collect();
    unmarked_vec.sort_by_key(|g| g.raw.len());
    let mut unmarked: VecDeque<crate::ir::GoldenSample> = VecDeque::from(unmarked_vec);

    let mut selected = Vec::with_capacity(cap);
    let mut total_bytes = 0usize;
    while selected.len() < cap {
        let mut round_order: Vec<(usize, usize)> = buckets
            .iter()
            .filter_map(|(&branch_idx, queue)| queue.front().map(|s| (s.raw.len(), branch_idx)))
            .collect();
        if round_order.is_empty() {
            break;
        }
        round_order.sort_unstable();
        let mut progressed = false;
        for (_, branch_idx) in round_order {
            if selected.len() >= cap {
                break;
            }
            let Some(queue) = buckets.get_mut(&branch_idx) else {
                continue;
            };
            if let Some(sample) = queue.pop_front() {
                let s_len = sample.raw.len();
                if total_bytes.saturating_add(s_len) <= max_total_bytes {
                    total_bytes = total_bytes.saturating_add(s_len);
                    selected.push(sample);
                    progressed = true;
                } else {
                    // Queue is sorted ascending by payload size; no remaining sample in this
                    // branch can fit in the residual byte budget.
                    queue.clear();
                }
            }
        }
        if !progressed {
            break;
        }
    }
    while selected.len() < cap {
        if let Some(sample) = unmarked.pop_front() {
            let s_len = sample.raw.len();
            if total_bytes.saturating_add(s_len) <= max_total_bytes {
                total_bytes = total_bytes.saturating_add(s_len);
                selected.push(sample);
            }
        } else {
            break;
        }
    }
    selected
}

/// Ensure a `parser.yaml` document carries bounded, deterministically sanitized, re-validated
/// embedded golden samples (deriving them from `external_samples` when `samples:` is empty, and
/// sanitizing any existing embedded goldens so no raw production PII is persisted) (`P0-09` +
/// `P1-01`). Multi-branch IR parsers stratify golden selection round-robin across exercised
/// branches so later branches are never dropped by linear truncation.
pub fn embed_sanitized_golden_samples_in_yaml(
    parser_yaml: &str,
    external_samples: &[String],
    max_goldens: usize,
) -> Result<String> {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(parser_yaml)?;
    let Some(map) = doc.as_mapping_mut() else {
        bail!("parser.yaml root must be a YAML mapping");
    };
    let parser_vrl = map
        .get(serde_yaml::Value::String("parser_vrl".to_string()))
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("parser.yaml is missing string `parser_vrl`"))?
        .to_string();
    let ir_opt: Option<OcsfParserIr> = map
        .get(serde_yaml::Value::String("ir".to_string()))
        .and_then(|v| serde_yaml::from_value::<OcsfParserIr>(v.clone()).ok());

    let existing_goldens = crate::cegis::parse_parser_yaml(parser_yaml)
        .map(|p| p.golden_samples)
        .unwrap_or_default();

    let cap = max_goldens.clamp(1, MAX_EMBEDDED_GOLDEN_CAP);
    let is_multi_branch_ir = ir_opt
        .as_ref()
        .is_some_and(|ir| ir.router.branches.len() > 1);
    // Fast path: if non-empty embedded goldens are already bounded and 100% sanitized (e.g.
    // freshly emitted by `render_parser_yaml`) and no extra multi-branch external samples add
    // unseen sanitized candidates, return the original YAML verbatim without a redundant compile.
    let has_top_level_samples = map
        .get(serde_yaml::Value::String("samples".to_string()))
        .and_then(|v| v.as_sequence())
        .is_some_and(|s| !s.is_empty());
    let all_existing_sanitized = !existing_goldens.is_empty()
        && existing_goldens
            .iter()
            .all(|g| sanitize_golden_sample_raw_for_ir(&g.raw, ir_opt.as_ref()) == g.raw);
    let all_external_already_present = if external_samples.is_empty() || !is_multi_branch_ir {
        true
    } else if all_existing_sanitized {
        let existing_raws: BTreeSet<&str> =
            existing_goldens.iter().map(|g| g.raw.as_str()).collect();
        external_samples.iter().all(|s| {
            let trimmed = s.trim();
            trimmed.is_empty()
                || existing_raws
                    .contains(sanitize_golden_sample_raw_for_ir(trimmed, ir_opt.as_ref()).as_str())
        })
    } else {
        false
    };
    let existing_total_bytes: usize = existing_goldens.iter().map(|g| g.raw.len()).sum();
    let existing_has_base_event = existing_goldens.iter().any(|g| g.expect_class_uid == 0);
    if has_top_level_samples
        && all_existing_sanitized
        && !existing_has_base_event
        && existing_goldens.len() <= cap
        && existing_total_bytes <= MAX_EMBEDDED_GOLDEN_TOTAL_BYTES
        && all_external_already_present
    {
        return Ok(parser_yaml.to_string());
    }

    let contract = OcsfContract::global();
    let compiled = crate::verifier::compile_vrl_shared(&parser_vrl)
        .map_err(|e| anyhow::anyhow!("safe VRL compile failed while embedding goldens: {e}"))?;

    let mut seen = BTreeSet::new();
    let mut final_goldens = Vec::new();
    if !existing_goldens.is_empty() {
        for g in &existing_goldens {
            let sanitized_raw = sanitize_golden_sample_raw_for_ir(&g.raw, ir_opt.as_ref());
            if sanitized_raw.trim().is_empty() || !seen.insert(sanitized_raw.clone()) {
                continue;
            }
            let Ok(parsed_out) =
                crate::verifier::execute_vrl_on_sample(&compiled, &sanitized_raw)
            else {
                continue;
            };
            if crate::verifier::has_truthy_parse_fallback(&parsed_out) {
                continue;
            }
            if parsed_out.get("class_uid").and_then(Value::as_u64)
                != Some(u64::from(g.expect_class_uid))
            {
                continue;
            }
            if let Some(exp_act) = g.expect_activity_id {
                if parsed_out.get("activity_id").and_then(Value::as_u64)
                    != Some(u64::from(exp_act))
                {
                    continue;
                }
            }
            let validation = contract.validate_event(&parsed_out);
            if !validation.valid || !validation.errors.is_empty() {
                continue;
            }
            final_goldens.push(crate::ir::GoldenSample {
                raw: sanitized_raw,
                expect_class_uid: g.expect_class_uid,
                expect_activity_id: g.expect_activity_id,
            });
        }
    }

    // Derive from external samples when no valid embedded goldens existed, OR supplement a
    // multi-branch IR parser whose embedded goldens may only cover a subset of branches (e.g.
    // 5-sample preview seeds) so round-robin stratification covers every exercised branch.
    let collect_external =
        !external_samples.is_empty() && (final_goldens.is_empty() || is_multi_branch_ir);
    if collect_external {
        let candidate_limit = if is_multi_branch_ir { 500 } else { cap };
        for raw in external_samples {
            if final_goldens.len() >= candidate_limit {
                break;
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let sanitized = sanitize_golden_sample_raw_for_ir(trimmed, ir_opt.as_ref());
            if !seen.insert(sanitized.clone()) {
                continue;
            }
            let Ok(out) = crate::verifier::execute_vrl_on_sample(&compiled, &sanitized)
            else {
                continue;
            };
            if crate::verifier::has_truthy_parse_fallback(&out) {
                continue;
            }
            let Some(class_uid) = out
                .get("class_uid")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
            else {
                continue;
            };
            let validation = contract.validate_event(&out);
            if !validation.valid || !validation.errors.is_empty() {
                continue;
            }
            let activity_id = out
                .get("activity_id")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            final_goldens.push(crate::ir::GoldenSample {
                raw: sanitized,
                expect_class_uid: class_uid,
                expect_activity_id: activity_id,
            });
        }
    }

    if final_goldens.is_empty() {
        bail!("failed to derive any valid sanitized golden samples for cold replay");
    }
    let total_raw_bytes: usize = final_goldens.iter().map(|g| g.raw.len()).sum();
    if final_goldens.len() > cap || total_raw_bytes > MAX_EMBEDDED_GOLDEN_TOTAL_BYTES {
        if let Some(ref ir) = ir_opt {
            if ir.router.branches.len() > 1 {
                final_goldens = stratify_goldens_by_ir_branch(
                    ir,
                    contract,
                    final_goldens,
                    cap,
                    MAX_EMBEDDED_GOLDEN_TOTAL_BYTES,
                );
            } else {
                final_goldens = bound_goldens_by_count_and_bytes(
                    final_goldens,
                    cap,
                    MAX_EMBEDDED_GOLDEN_TOTAL_BYTES,
                );
            }
        } else {
            final_goldens = bound_goldens_by_count_and_bytes(
                final_goldens,
                cap,
                MAX_EMBEDDED_GOLDEN_TOTAL_BYTES,
            );
        }
    }

    let yaml_samples: Vec<serde_yaml::Value> = final_goldens
        .iter()
        .map(|g| {
            let mut expect = serde_yaml::Mapping::new();
            expect.insert(
                serde_yaml::Value::String("class_uid".to_string()),
                serde_yaml::Value::Number(g.expect_class_uid.into()),
            );
            if let Some(act) = g.expect_activity_id {
                expect.insert(
                    serde_yaml::Value::String("activity_id".to_string()),
                    serde_yaml::Value::Number(act.into()),
                );
            }
            let mut item = serde_yaml::Mapping::new();
            item.insert(
                serde_yaml::Value::String("raw".to_string()),
                serde_yaml::Value::String(g.raw.clone()),
            );
            item.insert(
                serde_yaml::Value::String("expect".to_string()),
                serde_yaml::Value::Mapping(expect),
            );
            serde_yaml::Value::Mapping(item)
        })
        .collect();

    map.insert(
        serde_yaml::Value::String("samples".to_string()),
        serde_yaml::Value::Sequence(yaml_samples),
    );

    if let Some(ir_val) = map.get_mut(serde_yaml::Value::String("ir".to_string())) {
        if let Some(ir_map) = ir_val.as_mapping_mut() {
            if let Ok(gs_val) = serde_yaml::to_value(&final_goldens) {
                ir_map.insert(
                    serde_yaml::Value::String("golden_samples".to_string()),
                    gs_val,
                );
            }
        }
    }

    Ok(serde_yaml::to_string(&doc)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NAN-6314 (f211): `]` first, a non-ASCII first character, or no `[` used to panic.
    #[test]
    fn url_sanitizer_accepts_malformed_brackets() {
        for host in ["]", "]:443", "é]", "é::1]:80", "a]b", "[", "[::1", "[::1]john.doe", "日本]", "u@]"] {
            for url in [format!("https://{host}/x"), format!("see https://{host} now"), format!("http://{host}")] {
                let clean = scrub_text_pii_inline(&url);
                assert!(clean.contains("host-") && clean.contains(".example.invalid"), "{url} -> {clean}");
                assert!(!clean.contains("john.doe"), "{url} -> {clean}");
                assert_eq!(scrub_text_pii_inline(&clean), clean, "scrubbing twice changes nothing");
            }
        }
        // Well-formed addresses keep their shape.
        assert!(sanitize_url_string("https://[2001:4860::1]:8443/a").starts_with("https://[2001:db8:cafe::"));
        assert!(sanitize_url_string("https://[2001:4860::1]:8443/a").ends_with("]:8443/a"));
    }

    /// NAN-6314 (f054): each nested URL was one more level of recursion.
    #[test]
    fn deeply_nested_urls_neither_overflow_the_stack_nor_leak() {
        for link in ["http://a/", "http://a/?", "http://a/?x&", "http://a#"] {
            let raw = format!("{}http://secret.corp/jane@corp.com", link.repeat(128 * 1024 / link.len()));
            let started = std::time::Instant::now();
            // A small stack: the old recursion died here, and in a request thread.
            let clean = std::thread::Builder::new()
                .stack_size(1024 * 1024)
                .spawn(move || scrub_text_pii_inline(&raw))
                .unwrap()
                .join()
                .unwrap();
            assert!(!clean.contains("secret.corp") && !clean.contains("jane@"), "{link}");
            assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
        }
    }

    /// Nesting that real logs have (redirectors, proxies) is still scrubbed level by level.
    #[test]
    fn ordinary_nested_urls_keep_their_structure() {
        let clean = sanitize_url_string("https://proxy.corp/fetch/https://site.corp/a/http://10.1.2.3/b?q=1&jane@corp.com");
        assert_eq!(clean.matches("://").count(), 3, "{clean}");
        assert!(clean.contains("/fetch/") && clean.contains("/a/") && clean.contains("/b?q=tok_"), "{clean}");
        assert!(!clean.contains("corp"), "{clean}");
    }

    use crate::ir::{FramingSpec, GoldenSample, NamedRegexRule, RouterSpec};
    use vrl::compiler::runtime::Runtime as VrlRuntime;
    use vrl::compiler::{TargetValue, TimeZone};
    use vrl::value::{KeyString, Secrets, Value as VrlValue};

    fn compile_and_run(vrl_src: &str, raw_message: &str) -> Value {
        let fns: Vec<_> = vrl::stdlib::all()
            .into_iter()
            .filter(|f| f.identifier() != "get_env_var")
            .collect();
        let compiled = vrl::compiler::compile(vrl_src, &fns).unwrap_or_else(|diags| {
            let formatted = vrl::diagnostic::Formatter::new(vrl_src, diags).to_string();
            panic!("VRL 0.38 compile failed:\n{formatted}\n--- SOURCE ---\n{vrl_src}");
        });
        assert!(
            compiled.warnings.is_empty(),
            "VRL 0.38 emitted warnings:\n{}",
            vrl::diagnostic::Formatter::new(vrl_src, compiled.warnings)
        );
        let mut obj = BTreeMap::new();
        obj.insert(
            KeyString::from("message"),
            VrlValue::Bytes(raw_message.as_bytes().to_vec().into()),
        );
        let mut target = TargetValue {
            value: VrlValue::Object(obj),
            metadata: VrlValue::Object(BTreeMap::new()),
            secrets: Secrets::default(),
        };
        let mut runtime = VrlRuntime::default();
        let utc = TimeZone::parse("UTC").expect("UTC timezone");
        runtime
            .resolve(&mut target, &compiled.program, &utc)
            .unwrap_or_else(|e| panic!("VRL runtime error: {e}\n--- SOURCE ---\n{vrl_src}"));
        serde_json::to_value(&target.value).expect("VrlValue -> serde_json::Value")
    }

    /// NAN-6180: `p."a"[0]` and `del(_u."a")` give exactly what `get!(p, ["a", 0])` and
    /// `remove!(_u, ["a"])` gave, for keys that try to end the path, start a template or pass
    /// for an index, and for paths that miss or cross a value of another type.
    #[test]
    fn direct_paths_read_and_remove_what_get_and_remove_did() {
        use serde_json::json;
        let keys = [
            "plain", "client.ip", "a b", "", "0", "-1", "@type", "a\"b", "a\\", "a\\\"b", "a]b[0", "a)b(",
            "a}b{", "{{x}}", "{{{{x}}}}", "\\{{x", "}}", "#c", "a;b", "a\nb", "a\tb", "a\u{0}b", "\u{7}", "é",
            "日本", "🦀", "'q'", "r'x'", "if", "null", "*", "$x", "a\u{2028}b", "a??b", "a|b", "a=b",
        ];
        let mut event = serde_json::Map::new();
        for (i, k) in keys.iter().enumerate() {
            event.insert((*k).to_string(), json!({ *k: [i, { *k: format!("v{i}") }], "sibling": i }));
        }
        event.insert("scalar".into(), json!("text"));
        event.insert("list".into(), json!([[{ "deep": 1 }], null, 7]));
        let event = Value::Object(event);

        let key = |k: &str| VrlPathSeg::Key(k.to_string());
        let mut paths = vec![
            vec![key("missing"), key("x")],
            vec![key("scalar"), key("x")],
            vec![key("scalar"), VrlPathSeg::Index(0)],
            vec![key("list"), VrlPathSeg::Index(0), VrlPathSeg::Index(0), key("deep")],
            vec![key("list"), VrlPathSeg::Index(99)],
            vec![key("list"), key("0")],
        ];
        for k in keys {
            paths.push(vec![key(k)]);
            paths.push(vec![key(k), key(k), VrlPathSeg::Index(1), key(k)]);
            paths.push(vec![key(k), key("sibling")]);
        }
        for path in &paths {
            let array = vrl_path_seg_array(path);
            let direct = vrl_direct_path("p", path);
            let vrl = format!(
                "p = object!(parse_json!(string!(.message)))\n\
                 a = get!(p, {array})\nb = {direct}\n\
                 c = remove!(p, {array}, compact: true)\nd = p\ndel({}, compact: true)\n\
                 . = {{ \"a\": a, \"b\": b, \"c\": c, \"d\": d, \"p\": p }}\n",
                vrl_direct_path("d", path)
            );
            let compiled = crate::verifier::compile_vrl_safe(&vrl).unwrap_or_else(|e| panic!("{direct}: {e}"));
            let out = crate::verifier::execute_vrl_on_sample(&compiled, &event.to_string()).unwrap();
            assert_eq!(out["a"], out["b"], "read {direct}");
            assert_eq!(out["c"], out["d"], "remove {direct}");
            assert_eq!(out["p"], event, "{direct} changed the source object");
        }
    }

    #[test]
    fn vrl_quote_str_blocks_injection_and_template_interpolation() {
        let evil = "a\"b\\c\n\r\t{{get_env_var(\"SECRET\")}}\x07";
        let quoted = vrl_quote_str(evil);
        assert!(quoted.contains("\\{{"));
        assert!(!quoted.contains("\n"));
        assert!(quoted.contains("\\u{0007}"));

        // Triple/quadruple braces must NEVER bypass template escaping!
        let triple = "{{{get_env_var(\"SECRET\")}}}";
        let q_triple = vrl_quote_str(triple);
        assert!(q_triple.contains("\\{\\{{"));

        let ir = OcsfParserIr {
            parser_name: "evil_test".to_string(),
            source_type: evil.to_string(),
            vendor_name: "Vendor {{1+1}} {{{2+2}}}".to_string(),
            product_name: "Prod \"quoted\"".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "b".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 0,
                    class_name: "Base Event".to_string(),
                    category_uid: 0,
                    category_name: "Uncategorized".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 0,
                        activity_name: "Unknown".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "message".to_string(),
                            transform: TransformOp::Constant {
                                value: Value::String(triple.to_string()),
                            },
                            omit_if_empty: true,
                        },
                        // Regex with escaped + backslash-preceded single quote must NEVER break out of r'...'!
                        FieldBinding {
                            target_path: "status_detail".to_string(),
                            transform: TransformOp::RegexExtract {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["k".to_string()],
                                }),
                                pattern: r"val='(?P<v>[^']+)'\\'(?P<tail>\w+)".to_string(),
                                group: "v".to_string(),
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let vrl = compile_ir_to_vrl(&ir).expect("compile");
        let out = compile_and_run(&vrl, r#"{"k":"val='safe'\\'ok"}"#);
        assert_eq!(out["message"], triple);
        assert_eq!(out["status_detail"], "safe");
        assert_eq!(out["metadata"]["version"], "1.10.0");
        assert_eq!(
            out["metadata"]["product"]["vendor_name"],
            "Vendor {{1+1}} {{{2+2}}}"
        );
        assert_eq!(out["metadata"]["product"]["name"], "Prod \"quoted\"");
    }

    #[test]
    fn parse_timestamp_handles_all_formats_and_epoch_units() {
        let ir = OcsfParserIr {
            parser_name: "ts_test".to_string(),
            source_type: "ts_test".to_string(),
            vendor_name: "Nano".to_string(),
            product_name: "TsTest".to_string(),
            ocsf_version: "1.9.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "ts".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 0,
                    class_name: "Base Event".to_string(),
                    category_uid: 0,
                    category_name: "Uncategorized".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 0,
                        activity_name: "Unknown".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: Vec::new(),
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let vrl = compile_ir_to_vrl(&ir).expect("compile ts");
        for raw in [
            r#"{"ts":1795736142375}"#,
            r#"{"ts":1795736142}"#,
            r#"{"ts":1795736142.375}"#,
            r#"{"ts":"1795736142375"}"#,
            r#"{"ts":"1795736142"}"#,
            r#"{"ts":"2026-11-26T23:35:42.375781000Z"}"#,
            r#"{"ts":"2026-11-26 23:35:42.375"}"#,
            r#"{"ts":"2026-11-26 23:35:42"}"#,
            r#"{"ts":"26/Nov/2026:23:35:42 +0000"}"#,
        ] {
            let out = compile_and_run(&vrl, raw);
            let t = out["time"].as_i64().unwrap();
            assert!(t > 1_790_000_000_000, "failed to parse timestamp in {raw}: got {t}");
        }
    }

    #[test]
    fn all_18_transform_ops_compile_and_execute_strictly_in_vrl_0_38() {
        let mut enum_table = BTreeMap::new();
        enum_table.insert("allow".to_string(), Value::from(1));
        enum_table.insert("block".to_string(), Value::from(2));

        let mut act_cases = BTreeMap::new();
        act_cases.insert("get".to_string(), (3, "Get".to_string()));
        act_cases.insert("post".to_string(), (6, "Post".to_string()));

        let ir = OcsfParserIr {
            parser_name: "all_ops_ocsf".to_string(),
            source_type: "all_ops".to_string(),
            vendor_name: "Nano".to_string(),
            product_name: "AllOps".to_string(),
            ocsf_version: "1.9.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "all_ops".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Mapped {
                        source: TransformOp::Path {
                            segments: vec!["method".to_string()],
                        },
                        cases: act_cases,
                        default_id: 99,
                        default_name: "Other".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["utc_ts".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: Some(StatusRule {
                        source: TransformOp::Path {
                            segments: vec!["action".to_string()],
                        },
                        failure_values: vec!["block".to_string()],
                        success_values: vec!["allow".to_string()],
                        emit_disposition: true,
                    }),
                    severity_source: Some(TransformOp::Path {
                        segments: vec!["sev".to_string()],
                    }),
                    bindings: vec![
                        FieldBinding {
                            target_path: "http_request.http_method".to_string(),
                            transform: TransformOp::Uppercase {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["method".to_string()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "actor.user.name".to_string(),
                            transform: TransformOp::Lowercase {
                                input: Box::new(TransformOp::Coalesce {
                                    paths: vec![
                                        vec!["missing_user".to_string()],
                                        vec!["user".to_string()],
                                    ],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "cloud.provider".to_string(),
                            transform: TransformOp::Constant {
                                value: Value::String("AWS".to_string()),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_response.code".to_string(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["code".to_string()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.location.lat".to_string(),
                            transform: TransformOp::ToFloat {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["score".to_string()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.location.country".to_string(),
                            transform: TransformOp::Constant {
                                value: Value::String("US".to_string()),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "is_alert".to_string(),
                            transform: TransformOp::ToBool {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["alert".to_string()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.ip".to_string(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::SplitHostPort {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["upstream".to_string()],
                                    }),
                                    part: HostPortPart::Host,
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.port".to_string(),
                            transform: TransformOp::SplitHostPort {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["upstream".to_string()],
                                }),
                                part: HostPortPart::Port,
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.ip".to_string(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["client".to_string()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.hostname".to_string(),
                            transform: TransformOp::HostnameGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["client".to_string()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.hostname".to_string(),
                            transform: TransformOp::HostnameGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["host".to_string()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.url.path".to_string(),
                            transform: TransformOp::SplitIndex {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["req_line".to_string()],
                                }),
                                delim: " ".to_string(),
                                index: -2,
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "file.name".to_string(),
                            transform: TransformOp::Basename {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["win_path".to_string()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "message".to_string(),
                            transform: TransformOp::RegexExtract {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["note".to_string()],
                                }),
                                pattern: r"rule=(?P<rid>[A-Z0-9-]+)".to_string(),
                                group: "rid".to_string(),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "file.hashes".to_string(),
                            transform: TransformOp::HashEntryArray {
                                input: Box::new(TransformOp::KvHashExtract {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["hashes".to_string()],
                                    }),
                                    algo: HashAlgo::Sha256,
                                }),
                                algo: HashAlgo::Sha256,
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "action_id".to_string(),
                            transform: TransformOp::EnumMap {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["action".to_string()],
                                }),
                                table: enum_table,
                                default: Value::from(0),
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: vec![GoldenSample {
                raw: r#"{"method":"post"}"#.to_string(),
                expect_class_uid: 4002,
                expect_activity_id: Some(6),
            }],
        };

        let vrl = compile_ir_to_vrl(&ir).expect("compile IR");

        let sample = r#"{
            "method": "post",
            "utc_ts": "2026-11-26 23:35:42.375",
            "action": "block",
            "sev": "high",
            "user": "Alice",
            "code": "403",
            "score": "88.5",
            "alert": "true",
            "upstream": "[2001:db8::1]:8443",
            "client": "10.0.0.5",
            "host": "api.example.com",
            "req_line": "POST /v1/login HTTP/1.1",
            "win_path": "C:\\Program Files\\App\\tool.exe",
            "note": "blocked rule=WAF-991 today",
            "hashes": "MD5=0123456789abcdef0123456789abcdef,SHA256=1CD644B750884906B707419C8F40598C04F1402E4E93CBF4A33F3254846DC870"
        }"#;
        let out = compile_and_run(&vrl, sample);
        assert_eq!(out["class_uid"], 4002);
        assert_eq!(out["activity_id"], 6);
        assert_eq!(out["activity_name"], "Post");
        assert_eq!(out["type_uid"], 400206);
        assert_eq!(out["status_id"], 2);
        assert_eq!(out["disposition_id"], 2);
        assert_eq!(out["disposition"], "Blocked");
        assert_eq!(out["severity_id"], 4);
        assert!(out["time"].as_i64().unwrap() > 1_700_000_000_000);
        assert_eq!(out["http_request"]["http_method"], "POST");
        assert_eq!(out["actor"]["user"]["name"], "alice");
        assert_eq!(out["http_response"]["code"], 403);
        assert_eq!(out["src_endpoint"]["location"]["lat"], 88.5);
        assert_eq!(out["is_alert"], true);
        assert_eq!(out["dst_endpoint"]["ip"], "2001:db8::1");
        assert_eq!(out["dst_endpoint"]["port"], 8443);
        assert_eq!(out["dst_endpoint"]["hostname"], "api.example.com");
        assert_eq!(out["src_endpoint"]["ip"], "10.0.0.5");
        assert!(out["src_endpoint"].get("hostname").is_none());
        assert_eq!(out["http_request"]["url"]["path"], "/v1/login");
        assert_eq!(out["file"]["name"], "tool.exe");
        assert_eq!(out["file"]["type_id"], 1);
        assert_eq!(out["message"], "WAF-991");
        assert_eq!(out["file"]["hashes"][0]["algorithm_id"], 3);
        assert_eq!(out["file"]["hashes"][0]["algorithm"], "SHA-256");
        assert_eq!(
            out["file"]["hashes"][0]["value"],
            "1cd644b750884906b707419c8f40598c04f1402e4e93cbf4a33f3254846dc870"
        );
        assert_eq!(out["action_id"], 2);
        let profiles = out["metadata"]["profiles"].as_array().unwrap();
        assert!(profiles.iter().any(|p| p == "host"));
        assert!(profiles.iter().any(|p| p == "security_control"));
        assert!(profiles.iter().any(|p| p == "cloud"));

        let garbage = compile_and_run(&vrl, "<<<GARBAGE>>>");
        assert_eq!(garbage["class_uid"], 0);
        assert_eq!(garbage["type_uid"], 0);
        assert_eq!(garbage["raw_data"], "<<<GARBAGE>>>");

        let yaml = render_parser_yaml(&ir, &vrl).expect("render yaml");
        let parsed_yaml: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("valid yaml");
        assert_eq!(parsed_yaml["name"], "all_ops_ocsf");
        assert_eq!(parsed_yaml["samples"][0]["expect"]["class_uid"], 4002);
        assert_eq!(parsed_yaml["samples"][0]["expect"]["activity_id"], 6);
    }

    #[test]
    fn all_envelopes_and_wire_formats_compile_and_fallback_on_garbage() {
        let format_cases: Vec<(EnvelopeKind, DetectedFormat, Vec<NamedRegexRule>, &str, &str)> = vec![
            (
                EnvelopeKind::AwsEventBridge,
                DetectedFormat::Json,
                vec![],
                r#"{"source":"aws.ec2","detail":{"msg":"eb_ok"}}"#,
                "eb_ok",
            ),
            (
                EnvelopeKind::AzureEventHub,
                DetectedFormat::Json,
                vec![],
                r#"{"records":[{"msg":"az_ok"}]}"#,
                "az_ok",
            ),
            (
                EnvelopeKind::SplunkHec,
                DetectedFormat::Json,
                vec![],
                r#"{"sourcetype":"test","event":{"msg":"hec_ok"}}"#,
                "hec_ok",
            ),
            (
                EnvelopeKind::SingleMessageJson,
                DetectedFormat::Json,
                vec![],
                r#"{"message":"{\"msg\":\"sm_ok\"}"}"#,
                "sm_ok",
            ),
            (
                EnvelopeKind::SyslogPrefix,
                DetectedFormat::Json,
                vec![],
                r#"<134>Nov 26 23:35:42 host app[1]: {"msg":"sys_ok"}"#,
                "sys_ok",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::ApacheCombined,
                vec![],
                r#"29.15.180.247 - alice [26/Nov/2026:23:35:42 +0000] "GET /admin HTTP/1.1" 200 1327 "-" "curl/8.5.0""#,
                "/admin",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::ApacheCommon,
                vec![],
                r#"29.15.180.247 - alice [26/Nov/2026:23:35:42 +0000] "GET /common HTTP/1.1" 200 1327"#,
                "/common",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::ApacheError,
                vec![],
                r#"[01/Mar/2021:12:00:19 +0000] [proxy:error] [pid 23964] (113)No route to host: AH00957: HTTP: attempt to connect to 10.1.0.244:9000 (hostname.domain.com) failed"#,
                "proxy",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::NginxCombined,
                vec![],
                r#"10.0.0.1 - - [26/Nov/2026:23:35:42 +0000] "GET /nx HTTP/1.1" 200 512 "-" "curl/8.5.0""#,
                "10.0.0.1",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::Cef,
                vec![],
                "CEF:0|Vendor|Prod|1.0|100|Login|5|src=10.1.1.1 suser=bob",
                "bob",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::Leef,
                vec![],
                "LEEF:1.0|Vendor|Prod|1.0|EV1|src=10.1.1.1\tusrName=carol",
                "carol",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::KeyValue,
                vec![],
                "action=allow src=10.1.1.1 msg=kv_ok",
                "kv_ok",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::Csv {
                    headers: vec!["ts".to_string(), "msg".to_string()],
                },
                vec![],
                "2026-11-26T23:35:42Z,csv_ok",
                "csv_ok",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::UnstructuredText,
                vec![NamedRegexRule {
                    name: "asa".to_string(),
                    pattern: r"^%ASA-\d+-\d+: (?P<msg>.+)$".to_string(),
                }],
                "%ASA-6-302013: Built outbound TCP",
                "Built outbound TCP",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::Syslog,
                vec![],
                "<34>1 2026-11-26T23:35:42Z myhost su - - - syslog_ok",
                "syslog_ok",
            ),
            (
                EnvelopeKind::None,
                DetectedFormat::Xml,
                vec![],
                "<Event><msg>xml_ok</msg></Event>",
                "xml_ok",
            ),
        ];

        for (env, fmt, rules, sample, expected_msg) in format_cases {
            let segments: Vec<String> = match &fmt {
                DetectedFormat::ApacheCombined | DetectedFormat::ApacheCommon => {
                    vec!["path".to_string()]
                }
                DetectedFormat::ApacheError => vec!["module".to_string()],
                DetectedFormat::NginxCombined => vec!["client".to_string()],
                DetectedFormat::Cef => vec!["suser".to_string()],
                DetectedFormat::Leef => vec!["usrName".to_string()],
                DetectedFormat::Syslog => vec!["message".to_string()],
                DetectedFormat::Xml => vec!["Event".to_string(), "msg".to_string()],
                _ => vec!["msg".to_string()],
            };
            let ir = OcsfParserIr {
                parser_name: "fmt_test".to_string(),
                source_type: "fmt_test".to_string(),
                vendor_name: "Nano".to_string(),
                product_name: "FmtTest".to_string(),
                ocsf_version: "1.9.0".to_string(),
                framing: FramingSpec {
                    envelope: env,
                    format: fmt.clone(),
                    regex_templates: rules,
                },
                router: RouterSpec {
                    discriminator_path: None,
                    discriminator_normalize: None,
                    branches: vec![BranchSpec {
                        name: "b".to_string(),
                        match_values: Vec::new(),
                        match_conditions: Vec::new(),
                        class_uid: 4002,
                        class_name: "HTTP Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 3,
                            activity_name: "Get".to_string(),
                        },
                        time: None,
                        status: None,
                        severity_source: None,
                        bindings: vec![FieldBinding {
                            target_path: "message".to_string(),
                            transform: TransformOp::Path { segments },
                            omit_if_empty: true,
                        }],
                        explicit_profiles: Vec::new(),
                    }],
                },
                golden_samples: Vec::new(),
            };
            let vrl = compile_ir_to_vrl(&ir).expect("compile");
            let out = compile_and_run(&vrl, sample);
            assert_eq!(
                out["class_uid"], 4002,
                "failed to parse {:?}/{:?}",
                env, fmt
            );
            assert_eq!(
                out["message"], expected_msg,
                "wrong field for {:?}/{:?}",
                env, fmt
            );

            for bad in ["<<<GARBAGE>>>", "<<<OCSF_FORGE_GARBAGE_LINE_9f8a7b>>>"] {
                let garbage = compile_and_run(&vrl, bad);
                assert_eq!(
                    garbage["class_uid"], 0,
                    "garbage {bad} did not route to Base Event for {:?}/{:?}",
                    env, fmt
                );
                assert_eq!(garbage["raw_data"], bad);
            }
        }
    }

    #[test]
    fn multi_branch_router_routes_each_discriminator_and_unknown_to_base() {
        let ir = OcsfParserIr {
            parser_name: "sysmon_router".to_string(),
            source_type: "sysmon".to_string(),
            vendor_name: "Microsoft".to_string(),
            product_name: "Sysmon".to_string(),
            ocsf_version: "1.9.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["event_id".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "eid1".to_string(),
                        match_values: vec!["1".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 1007,
                        class_name: "Process Activity".to_string(),
                        category_uid: 1,
                        category_name: "System Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Launch".to_string(),
                        },
                        time: None,
                        status: None,
                        severity_source: None,
                        bindings: vec![FieldBinding {
                            target_path: "process.name".to_string(),
                            transform: TransformOp::Basename {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["event_data".to_string(), "Image".to_string()],
                                }),
                            },
                            omit_if_empty: true,
                        }],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "eid22".to_string(),
                        match_values: vec!["22".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 4003,
                        class_name: "DNS Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Query".to_string(),
                        },
                        time: None,
                        status: None,
                        severity_source: None,
                        bindings: vec![FieldBinding {
                            target_path: "query.hostname".to_string(),
                            transform: TransformOp::Lowercase {
                                input: Box::new(TransformOp::Path {
                                    segments: vec![
                                        "event_data".to_string(),
                                        "QueryName".to_string(),
                                    ],
                                }),
                            },
                            omit_if_empty: true,
                        }],
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl(&ir).expect("compile router");
        let o1 = compile_and_run(&vrl, r#"{"event_id":1,"event_data":{"Image":"C:\\a\\cmd.exe"}}"#);
        assert_eq!(o1["class_uid"], 1007);
        assert_eq!(o1["process"]["name"], "cmd.exe");
        assert_eq!(o1["process"]["pid"], 0);

        let o22 = compile_and_run(&vrl, r#"{"event_id":22,"event_data":{"QueryName":"EXAMPLE.COM"}}"#);
        assert_eq!(o22["class_uid"], 4003);
        assert_eq!(o22["query"]["hostname"], "example.com");

        let o99 = compile_and_run(&vrl, r#"{"event_id":999,"foo":"bar"}"#);
        assert_eq!(o99["class_uid"], 0);
        assert_eq!(o99["unmapped"]["foo"], "bar");
    }

    #[test]
    fn v2_branch_match_ops_coercion_forgiving_paths_metadata_guard_and_saas_3002() {
        // 1. Rich BranchMatch (EqualsAny, StartsWith, RegexMatch, field_path override) +
        //    metadata.version protection + SaaS 3002 fallback + forgiving dotted/array paths +
        //    ObjectArray + auto-coercion + Base Event (class_uid == 0) guard!
        let mut res_fields = BTreeMap::new();
        res_fields.insert(
            "name".to_string(),
            TransformOp::Path {
                segments: vec!["target".to_string(), "0".to_string(), "displayName".to_string()],
            },
        );
        res_fields.insert(
            "uid".to_string(),
            TransformOp::Path {
                segments: vec!["target[0].id".to_string()],
            },
        );

        let ir = OcsfParserIr {
            parser_name: "v2_features_ocsf".to_string(),
            source_type: "v2_features".to_string(),
            vendor_name: "Okta".to_string(),
            product_name: "Okta".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["eventType".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "okta_auth_starts_with".to_string(),
                        match_values: Vec::new(),
                        match_conditions: vec![BranchMatch::StartsWith {
                            prefix: "user.authentication.".to_string(),
                            field_path: None,
                        }],
                        class_uid: 3002,
                        class_name: "Authentication".to_string(),
                        category_uid: 3,
                        category_name: "Identity & Access Management".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Logon".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Concat {
                                parts: vec![
                                    TransformOp::Path {
                                        segments: vec!["date".to_string()],
                                    },
                                    TransformOp::Path {
                                        segments: vec!["time".to_string()],
                                    },
                                ],
                                separator: "T".to_string(),
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            // Vendor "version": "0" must NEVER clobber metadata.version = "1.10.0"!
                            FieldBinding {
                                target_path: "metadata.version".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["version".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            // Forgiving dotted single-segment path on nested JSON
                            FieldBinding {
                                target_path: "src_endpoint.location.city".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["client.geographicalContext.city".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            // Numeric string -> port_t auto-coercion + forgiving array-index path
                            FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["client.ipAddress".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "src_endpoint.port".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["client_port".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            // Integer -> string_t auto-coercion on user.uid
                            FieldBinding {
                                target_path: "user.uid".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["actor_num_id".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            // Array index segment via ["target", "0", "displayName"]
                            FieldBinding {
                                target_path: "user.name".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["target".to_string(), "0".to_string(), "displayName".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            // Float-string coerced to integer_t on risk_score
                            FieldBinding {
                                target_path: "risk_score".to_string(),
                                transform: TransformOp::ToFloat {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["risk".to_string()],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "dns_auto_array_and_equals_any".to_string(),
                        match_values: Vec::new(),
                        match_conditions: vec![BranchMatch::EqualsAny {
                            values: vec!["DnsRequest".to_string(), "DnsResponse".to_string()],
                            field_path: Some(vec!["event_simpleName".to_string()]),
                        }],
                        class_uid: 4003,
                        class_name: "DNS Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 2,
                            activity_name: "Response".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ContextTimeStamp".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "query.hostname".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["qname".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["src_ip".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            // Dotted `answers.rdata` & `answers.type` auto-wrapped into `answers: [{...}]`!
                            FieldBinding {
                                target_path: "answers.rdata".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["rdata".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "answers.type".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["qtype".to_string()],
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "api_object_array_and_wrap".to_string(),
                        match_values: Vec::new(),
                        match_conditions: vec![BranchMatch::RegexMatch {
                            pattern: r"^system\.api_token\.".to_string(),
                            field_path: None,
                        }],
                        class_uid: 6003,
                        class_name: "API Activity".to_string(),
                        category_uid: 6,
                        category_name: "Application Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Create".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts_ns".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "api.operation".to_string(),
                                transform: TransformOp::ToString {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["op_code".to_string()],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "resources".to_string(),
                                transform: TransformOp::ObjectArray { fields: res_fields },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "unmapped.groups".to_string(),
                                transform: TransformOp::WrapArray {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["group".to_string()],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "base_event_guarded".to_string(),
                        match_values: Vec::new(),
                        match_conditions: vec![BranchMatch::Equals {
                            value: "generic.notice".to_string(),
                            field_path: None,
                        }],
                        class_uid: 0,
                        class_name: "Base Event".to_string(),
                        category_uid: 0,
                        category_name: "Uncategorized".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 0,
                            activity_name: "Unknown".to_string(),
                        },
                        time: None,
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            // Invalid on class_uid == 0 -> must be stripped by compiler guard!
                            FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["ip".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "user.name".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["user".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            // Valid on class_uid == 0 -> must be kept!
                            FieldBinding {
                                target_path: "message".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["msg".to_string()],
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl(&ir).expect("compile v2 IR");

        // Case A: StartsWith -> 3002, Concat date+time, metadata.version protected, SaaS service fallback,
        //         forgiving dotted path, array index path, numeric->string & string->int auto-coercion!
        let auth_out = compile_and_run(
            &vrl,
            r#"{"eventType":"user.authentication.sso","version":"0","date":"2024-10-30","time":"09:54:00","actor_num_id":9001,"client_port":"51234","risk":"88.5","client":{"ipAddress":"198.51.100.10","geographicalContext":{"city":"Boston"}},"target":[{"id":"0oa1","displayName":"alice@corp.com"}]}"#,
        );
        assert_eq!(auth_out["class_uid"], 3002);
        assert_eq!(auth_out["metadata"]["version"], "1.10.0");
        assert_eq!(auth_out["service"]["name"], "Okta");
        assert_eq!(auth_out["src_endpoint"]["ip"], "198.51.100.10");
        assert_eq!(auth_out["src_endpoint"]["port"], 51234);
        assert_eq!(auth_out["src_endpoint"]["location"]["city"], "Boston");
        assert_eq!(auth_out["user"]["uid"], "9001");
        assert_eq!(auth_out["user"]["name"], "alice@corp.com");
        assert_eq!(auth_out["risk_score"], 88);
        assert_eq!(auth_out["time"], 1_730_282_040_000_i64);
        assert!(
            crate::contract::OcsfContract::global()
                .validate_event(&auth_out)
                .valid,
            "auth_out failed OCSF Gate 3: {:?}",
            crate::contract::OcsfContract::global().validate_event(&auth_out).errors
        );

        // Case B: EqualsAny with field_path override + fractional-second epoch string + auto-wrapped answers[]!
        let dns_out = compile_and_run(
            &vrl,
            r#"{"event_simpleName":"DnsResponse","ContextTimeStamp":"1730281800.456","qname":"api.github.com","src_ip":"10.1.2.3","rdata":"140.82.121.6","qtype":"A"}"#,
        );
        assert_eq!(dns_out["class_uid"], 4003);
        assert_eq!(dns_out["time"], 1_730_281_800_456_i64);
        assert_eq!(dns_out["answers"][0]["rdata"], "140.82.121.6");
        assert_eq!(dns_out["answers"][0]["type"], "A");
        assert!(
            crate::contract::OcsfContract::global()
                .validate_event(&dns_out)
                .valid,
            "dns_out failed OCSF Gate 3: {:?}",
            crate::contract::OcsfContract::global().validate_event(&dns_out).errors
        );

        // Case C: RegexMatch + 19-digit ns epoch + ToString + ObjectArray (with target[0].id bracket path!) + WrapArray
        let api_out = compile_and_run(
            &vrl,
            r#"{"eventType":"system.api_token.create","ts_ns":1730281800456789123,"op_code":42,"group":"admins","target":[{"id":"tok-99","displayName":"CI Deploy Token"}]}"#,
        );
        assert_eq!(api_out["class_uid"], 6003);
        assert_eq!(api_out["time"], 1_730_281_800_456_i64);
        assert_eq!(api_out["api"]["operation"], "42");
        assert_eq!(api_out["resources"][0]["name"], "CI Deploy Token");
        assert_eq!(api_out["resources"][0]["uid"], "tok-99");
        assert_eq!(api_out["unmapped"]["groups"][0], "admins");

        // Case D: Base Event (class_uid == 0) strips invalid src_endpoint/user bindings cleanly
        let base_out = compile_and_run(
            &vrl,
            r#"{"eventType":"generic.notice","ip":"10.0.0.1","user":"bob","msg":"heartbeat ok"}"#,
        );
        assert_eq!(base_out["class_uid"], 0);
        assert_eq!(base_out["message"], "heartbeat ok");
        assert!(base_out.get("src_endpoint").is_none());
        assert!(base_out.get("user").is_none());
        assert!(
            crate::contract::OcsfContract::global()
                .validate_event(&base_out)
                .valid,
            "base_out failed OCSF Gate 3: {:?}",
            crate::contract::OcsfContract::global().validate_event(&base_out).errors
        );

        // Case E: Literal dotted key takes precedence over nested path fallback
        let flat_out = compile_and_run(
            &vrl,
            r#"{"eventType":"user.authentication.mfa","client.geographicalContext.city":"Denver","client.ipAddress":"10.9.9.9"}"#,
        );
        assert_eq!(flat_out["src_endpoint"]["location"]["city"], "Denver");
        assert_eq!(flat_out["src_endpoint"]["ip"], "10.9.9.9");

        // Case F: Microsecond (16-digit) and float-second epochs
        let us_out = compile_and_run(
            &vrl,
            r#"{"event_simpleName":"DnsRequest","ContextTimeStamp":1730281800456789,"qname":"example.com","src_ip":"10.1.2.3"}"#,
        );
        assert_eq!(us_out["time"], 1_730_281_800_456_i64);
        let flt_out = compile_and_run(
            &vrl,
            r#"{"event_simpleName":"DnsRequest","ContextTimeStamp":1730281800.456,"qname":"example.com","src_ip":"10.1.2.3"}"#,
        );
        assert_eq!(flt_out["time"], 1_730_281_800_456_i64);
    }

    fn compile_and_run_with_ts(vrl_src: &str, message: &str, ref_ts: Option<&str>) -> Value {
        let fns = crate::verifier::safe_vrl_functions();
        let compiled =
            vrl::compiler::compile(vrl_src, &fns).expect("VRL must compile with zero errors");
        assert!(
            compiled.warnings.is_empty(),
            "VRL must compile with zero warnings: {:?}",
            compiled.warnings
        );
        let mut target_obj = vrl::value::ObjectMap::new();
        target_obj.insert("message".into(), vrl::value::Value::from(message));
        if let Some(ts) = ref_ts {
            target_obj.insert("timestamp".into(), vrl::value::Value::from(ts));
        }
        let mut target = vrl::compiler::TargetValue {
            value: vrl::value::Value::Object(target_obj),
            metadata: vrl::value::Value::Object(Default::default()),
            secrets: vrl::value::Secrets::default(),
        };
        let tz = vrl::compiler::TimeZone::parse("UTC").expect("UTC");
        let mut rt = vrl::compiler::runtime::Runtime::default();
        rt.resolve(&mut target, &compiled.program, &tz)
            .expect("VRL runtime execution must succeed");
        serde_json::to_value(&target.value).expect("VRL output to JSON")
    }

    #[test]
    fn kv_array_lookup_extracts_windows_event_data_beyond_index_2_and_single_object_xml() {
        let ir = OcsfParserIr {
            parser_name: "win_evtx_kv_ocsf".to_string(),
            source_type: "win_evtx_kv".to_string(),
            vendor_name: "Microsoft".to_string(),
            product_name: "Windows Security".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Xml,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "logon".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name: "Authentication".to_string(),
                    category_uid: 3,
                    category_name: "Identity & Access Management".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec![
                                "Event".to_string(),
                                "System".to_string(),
                                "TimeCreated".to_string(),
                                "@SystemTime".to_string(),
                            ],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "user.name".to_string(),
                            transform: TransformOp::KvArrayLookup {
                                array_path: vec![
                                    "Event".to_string(),
                                    "EventData".to_string(),
                                    "Data".to_string(),
                                ],
                                key_field: "@Name".to_string(),
                                key_value: "TargetUserName".to_string(),
                                value_field: "#text".to_string(),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.ip".to_string(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::KvArrayLookup {
                                    array_path: vec![
                                        "Event".to_string(),
                                        "EventData".to_string(),
                                        "Data".to_string(),
                                    ],
                                    key_field: "@Name".to_string(),
                                    key_value: "IpAddress".to_string(),
                                    value_field: "#text".to_string(),
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "actor.process.cmd_line".to_string(),
                            transform: TransformOp::KvArrayLookup {
                                array_path: vec![
                                    "Event".to_string(),
                                    "EventData".to_string(),
                                    "Data".to_string(),
                                ],
                                key_field: "@Name".to_string(),
                                key_value: "CommandLine".to_string(),
                                value_field: "#text".to_string(),
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl(&ir).expect("compile KvArrayLookup IR");
        let xml_20 = r#"<Event><System><EventID>4624</EventID><TimeCreated SystemTime="2026-05-01T12:00:00Z"/></System><EventData><Data Name="F0">v0</Data><Data Name="F1">v1</Data><Data Name="F2">v2</Data><Data Name="F3">v3</Data><Data Name="F4">v4</Data><Data Name="F5">v5</Data><Data Name="F6">v6</Data><Data Name="F7">v7</Data><Data Name="F8">v8</Data><Data Name="F9">v9</Data><Data Name="F10">v10</Data><Data Name="F11">v11</Data><Data Name="F12">v12</Data><Data Name="F13">v13</Data><Data Name="TargetUserName">alice_admin</Data><Data Name="F15">v15</Data><Data Name="F16">v16</Data><Data Name="F17">v17</Data><Data Name="IpAddress">198.51.100.42</Data><Data Name="CommandLine">powershell.exe -nop</Data></EventData></Event>"#;
        let out = compile_and_run(&vrl, xml_20);
        assert_eq!(out["class_uid"], 3002);
        assert_eq!(out["user"]["name"], "alice_admin");
        assert_eq!(out["src_endpoint"]["ip"], "198.51.100.42");
        assert_eq!(out["actor"]["process"]["cmd_line"], "powershell.exe -nop");

        // Single `<Data>` element collapses to an object in parse_xml: KvArrayLookup must handle it too!
        let xml_single = r#"<Event><System><EventID>4624</EventID><TimeCreated SystemTime="2026-05-01T12:00:00Z"/></System><EventData><Data Name="TargetUserName">solo_user</Data></EventData></Event>"#;
        let out_single = compile_and_run(&vrl, xml_single);
        assert_eq!(out_single["class_uid"], 3002);
        assert_eq!(out_single["user"]["name"], "solo_user");
    }

    #[test]
    fn discriminator_o1_object_dispatch_supports_256_distinct_routes() {
        let mut branches = Vec::new();
        for i in 0..256usize {
            let (class_uid, class_name, cat_uid, cat_name) = match i % 4 {
                0 => (4002, "HTTP Activity", 4, "Network Activity"),
                1 => (3002, "Authentication", 3, "Identity & Access Management"),
                2 => (4001, "Network Activity", 4, "Network Activity"),
                _ => (6003, "API Activity", 6, "Application Activity"),
            };
            branches.push(BranchSpec {
                name: format!("evt_{i}"),
                match_values: vec![format!("EVT_{i:03}")],
                match_conditions: Vec::new(),
                class_uid,
                class_name: class_name.to_string(),
                category_uid: cat_uid,
                category_name: cat_name.to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Other".to_string(),
                },
                time: Some(TransformOp::ParseTimestamp {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["ts".to_string()],
                    }),
                    format_hint: None,
                }),
                status: None,
                severity_source: None,
                bindings: vec![FieldBinding {
                    target_path: "message".to_string(),
                    transform: TransformOp::Path {
                        segments: vec!["msg".to_string()],
                    },
                    omit_if_empty: true,
                }],
                explicit_profiles: Vec::new(),
            });
        }
        let ir = OcsfParserIr {
            parser_name: "many_disc_ocsf".to_string(),
            source_type: "many_disc".to_string(),
            vendor_name: "Mega".to_string(),
            product_name: "MultiEvent".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["event_code".to_string()]),
                discriminator_normalize: None,
                branches,
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl(&ir).expect("compile 256-route discriminator router");
        assert!(
            vrl.contains("_disc_routes = {"),
            "256-route exact discriminator router must emit O(1) _disc_routes map"
        );
        let o0 = compile_and_run(
            &vrl,
            r#"{"event_code":"EVT_000","ts":"2026-05-01T12:00:00Z","msg":"zero"}"#,
        );
        assert_eq!(o0["class_uid"], 4002);
        let o121 = compile_and_run(
            &vrl,
            r#"{"event_code":"EVT_121","ts":"2026-05-01T12:00:00Z","msg":"mid"}"#,
        );
        assert_eq!(o121["class_uid"], 3002);
        let o255 = compile_and_run(
            &vrl,
            r#"{"event_code":"EVT_255","ts":"2026-05-01T12:00:00Z","msg":"last"}"#,
        );
        assert_eq!(o255["class_uid"], 6003);
        let o_unk = compile_and_run(
            &vrl,
            r#"{"event_code":"EVT_999","ts":"2026-05-01T12:00:00Z","msg":"unknown"}"#,
        );
        assert_eq!(o_unk["class_uid"], 0);
    }

    #[test]
    fn rfc3164_parse_timestamp_defaults_to_utc_and_handles_dec31_jan1_year_rollover() {
        let ir = OcsfParserIr {
            parser_name: "rfc3164_utc_ocsf".to_string(),
            source_type: "rfc3164_utc".to_string(),
            vendor_name: "Test".to_string(),
            product_name: "Syslog".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "default".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name: "Authentication".to_string(),
                    category_uid: 3,
                    category_name: "Identity & Access Management".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".to_string()],
                        }),
                        format_hint: Some("%b %e %H:%M:%S".to_string()),
                    }),
                    status: None,
                    severity_source: None,
                    bindings: Vec::new(),
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let vrl = compile_ir_to_vrl(&ir).expect("compile RFC3164 IR");

        // Dec 31 23:59:58 arriving at 2027-01-01T00:00:02Z -> MUST resolve to 2026-12-31T23:59:58Z (NOT 2027-12-31!)
        let out_back = compile_and_run_with_ts(
            &vrl,
            r#"{"ts":"Dec 31 23:59:58"}"#,
            Some("2027-01-01T00:00:02Z"),
        );
        let expected_dec31 = chrono::DateTime::parse_from_rfc3339("2026-12-31T23:59:58Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            out_back["time"].as_i64(),
            Some(expected_dec31),
            "Dec 31 23:59:58 on Jan 1 2027 must roll back to 2026-12-31 UTC"
        );

        // Jan 1 00:00:02 arriving at 2026-12-31T23:59:58Z -> MUST roll forward to 2027-01-01T00:00:02Z!
        let out_fwd = compile_and_run_with_ts(
            &vrl,
            r#"{"ts":"Jan  1 00:00:02"}"#,
            Some("2026-12-31T23:59:58Z"),
        );
        let expected_jan1 = chrono::DateTime::parse_from_rfc3339("2027-01-01T00:00:02Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            out_fwd["time"].as_i64(),
            Some(expected_jan1),
            "Jan 1 00:00:02 on Dec 31 2026 must roll forward to 2027-01-01 UTC"
        );

        // Mid-year UTC (zero container local timezone shift)
        let out_mid = compile_and_run_with_ts(
            &vrl,
            r#"{"ts":"May  5 12:34:56"}"#,
            Some("2026-05-05T12:35:00Z"),
        );
        let expected_mid = chrono::DateTime::parse_from_rfc3339("2026-05-05T12:34:56Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(out_mid["time"].as_i64(), Some(expected_mid));
    }

    /// NAN-6314 (f083): only what this process synthesized may be compiled in it.
    #[test]
    fn only_an_ir_of_our_own_is_trusted() {
        use crate::vrl_sandbox::is_generated;
        let contract = OcsfContract::global();
        let mut ir = crate::ir::tests::minimal_valid_ir();
        ir.parser_name = "a_callers_parser".to_string();
        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).unwrap();
        let _ = compile_ir_to_vrl_with_metrics(&ir, contract).unwrap();
        let marked = compile_ir_to_vrl_with_branch_markers(&ir, contract).unwrap();
        assert!(!is_generated(&vrl) && !is_generated(&marked));
        assert_eq!(compile_own_ir(&ir, contract).unwrap(), vrl);
        assert_eq!(compile_ir_to_vrl_with_branch_markers(&ir, contract).unwrap(), marked);
        assert!(is_generated(&vrl) && is_generated(&marked));
    }

    #[test]
    fn compile_ir_to_vrl_with_contract_preserves_ocsf_2_0_attributes_without_global_stripping() {
        let schema_v2 = serde_json::json!({
            "version": "2.0.0",
            "profiles": ["quantum_guard"],
            "types": {
                "string_t": {},
                "integer_t": {},
                "long_t": {},
                "timestamp_t": {"type": "long_t"}
            },
            "objects": {
                "product": {
                    "attributes": {
                        "name": {"type": "string_t", "requirement": "optional"},
                        "vendor_name": {"type": "string_t", "requirement": "optional"}
                    }
                },
                "metadata": {
                    "attributes": {
                        "version": {"type": "string_t", "requirement": "required"},
                        "uid": {"type": "string_t", "requirement": "optional"},
                        "log_source": {"type": "string_t", "requirement": "optional"},
                        "product": {"type": "object_t", "object_type": "product", "requirement": "optional"},
                        "profiles": {"type": "string_t", "is_array": true, "requirement": "optional"}
                    }
                }
            },
            "classes": {
                "quantum_tunnel_activity": {
                    "uid": 9001,
                    "attributes": {
                        "class_uid": {"type": "integer_t", "requirement": "required", "enum_values": ["9001"]},
                        "class_name": {"type": "string_t", "requirement": "optional"},
                        "category_uid": {"type": "integer_t", "requirement": "required", "enum_values": ["9"]},
                        "category_name": {"type": "string_t", "requirement": "optional"},
                        "activity_id": {"type": "integer_t", "requirement": "required", "enum_values": ["0", "1", "99"]},
                        "activity_name": {"type": "string_t", "requirement": "optional"},
                        "type_uid": {"type": "long_t", "requirement": "required"},
                        "severity_id": {"type": "integer_t", "requirement": "optional"},
                        "severity": {"type": "string_t", "requirement": "optional"},
                        "status_id": {"type": "integer_t", "requirement": "optional"},
                        "status": {"type": "string_t", "requirement": "optional"},
                        "time": {"type": "timestamp_t", "requirement": "required"},
                        "metadata": {"type": "object_t", "object_type": "metadata", "requirement": "required"},
                        "raw_data": {"type": "string_t", "requirement": "optional"},
                        "unmapped": {"type": "object_t", "object_type": "object", "requirement": "optional"},
                        "q_token": {"type": "string_t", "requirement": "optional", "profiles": ["quantum_guard"]}
                    }
                }
            }
        });
        let contract_v2 = crate::contract::OcsfContract::from_json_slice(
            &serde_json::to_vec(&schema_v2).unwrap(),
        )
        .expect("load custom OCSF 2.0 contract");

        let ir = OcsfParserIr {
            parser_name: "quantum_v2_ocsf".to_string(),
            source_type: "quantum_v2".to_string(),
            vendor_name: "Quantum".to_string(),
            product_name: "Tunnel".to_string(),
            ocsf_version: "2.0.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "quantum".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 9001,
                    class_name: "Quantum Tunnel Activity".to_string(),
                    category_uid: 9,
                    category_name: "Other".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Open".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![FieldBinding {
                        target_path: "q_token".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["tok".to_string()],
                        },
                        omit_if_empty: true,
                    }],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, &contract_v2).expect("compile 2.0 IR");
        let out = compile_and_run(&vrl, r#"{"ts":"2026-05-01T12:00:00Z","tok":"qt-2026-abc"}"#);
        assert_eq!(out["class_uid"], 9001);
        assert_eq!(out["q_token"], "qt-2026-abc", "OCSF 2.0 attribute must NOT be stripped by global 1.10 contract");
        assert_eq!(out["metadata"]["version"], "2.0.0");
        assert_eq!(out["metadata"]["profiles"], serde_json::json!(["quantum_guard"]));
        let validation = contract_v2.validate_event(&out);
        assert!(validation.valid, "2.0 output failed validation: {:?}", validation.errors);
    }

    #[test]
    fn cef_translate_custom_fields_enabled_in_compiled_vrl() {
        let ir = OcsfParserIr {
            parser_name: "custom_cef_ocsf".to_string(),
            source_type: "custom_cef".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "Firewall".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::SyslogPrefix,
                format: DetectedFormat::Cef,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "cef".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4001,
                    class_name: "Network Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Open".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![FieldBinding {
                        target_path: "unmapped.custom_policy".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["PolicyName".to_string()],
                        },
                        omit_if_empty: true,
                    }],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl(&ir).expect("compile CEF IR");
        assert!(
            vrl.contains("translate_custom_fields: true"),
            "CEF VRL must enable translate_custom_fields: true"
        );
        let raw_cef = "<134>CEF:0|Acme|Firewall|1.0|100|ConnAllow|3|src=10.1.2.3 dst=198.51.100.1 cs1=dmz-egress-allow cs1Label=PolicyName";
        let out = compile_and_run(&vrl, raw_cef);
        assert_eq!(out["class_uid"], 4001);
        assert_eq!(out["unmapped"]["custom_policy"], "dmz-egress-allow");
    }

    #[test]
    fn bp2_hoists_kv_array_lookup_once_per_array_spec() {
        let mk_lookup = |k: &str| TransformOp::KvArrayLookup {
            array_path: vec!["Event".into(), "EventData".into(), "Data".into()],
            key_field: "@Name".into(),
            key_value: k.into(),
            value_field: "#text".into(),
        };
        let ir = OcsfParserIr {
            parser_name: "win_hoist_ocsf".to_string(),
            source_type: "win_hoist".to_string(),
            vendor_name: "Microsoft".to_string(),
            product_name: "Windows".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Xml,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "auth".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name: "Authentication".to_string(),
                    category_uid: 3,
                    category_name: "Identity & Access Management".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "user.name".to_string(),
                            transform: mk_lookup("TargetUserName"),
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "user.domain".to_string(),
                            transform: mk_lookup("TargetDomainName"),
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.ip".to_string(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(mk_lookup("IpAddress")),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "auth_protocol".to_string(),
                            transform: mk_lookup("AuthenticationPackageName"),
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl(&ir).expect("compile hoisted XML IR");
        assert_eq!(
            vrl.matches("for_each(array!(_kvarr))").count(),
            1,
            "all 4 KvArrayLookups on Event.EventData.Data must share ONE hoisted for_each loop:\n{vrl}"
        );
        assert!(
            vrl.matches("get!(_kv_0,").count() >= 4,
            "expected >=4 O(1) hoisted lookups into _kv_0:\n{vrl}"
        );
        let xml = r#"<Event><EventData><Data Name="TargetUserName">alice</Data><Data Name="TargetDomainName">CORP</Data><Data Name="IpAddress">198.51.100.14</Data><Data Name="AuthenticationPackageName">Kerberos</Data></EventData></Event>"#;
        let out = compile_and_run(&vrl, xml);
        assert_eq!(out["user"]["name"], "alice");
        assert_eq!(out["user"]["domain"], "CORP");
        assert_eq!(out["src_endpoint"]["ip"], "198.51.100.14");
        assert_eq!(out["auth_protocol"], "Kerberos");
    }

    #[test]
    fn bp4_leef_v2_custom_delimiter_and_headered_csv_row0_guard() {
        // 1. LEEF 2.0 with custom caret `^` and pipe `|` delimiters
        let leef_ir = OcsfParserIr {
            parser_name: "leef2_ocsf".to_string(),
            source_type: "leef2".to_string(),
            vendor_name: "IBM".to_string(),
            product_name: "QRadar".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Leef,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "net".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4001,
                    class_name: "Network Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 6,
                        activity_name: "Traffic".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["src".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.ip".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["dst".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let leef_vrl = compile_ir_to_vrl(&leef_ir).expect("compile LEEF 2.0");
        let out_caret = compile_and_run(
            &leef_vrl,
            "LEEF:2.0|IBM|QRadar|7.5|ConnAllow|^|src=10.1.2.3^dst=198.51.100.8",
        );
        assert_eq!(out_caret["class_uid"], 4001);
        assert_eq!(out_caret["src_endpoint"]["ip"], "10.1.2.3");
        assert_eq!(out_caret["dst_endpoint"]["ip"], "198.51.100.8");
        let out_pipe = compile_and_run(
            &leef_vrl,
            "LEEF:2.0|IBM|QRadar|7.5|ConnAllow|||src=10.1.2.4|dst=198.51.100.9",
        );
        assert_eq!(out_pipe["src_endpoint"]["ip"], "10.1.2.4");
        assert_eq!(out_pipe["dst_endpoint"]["ip"], "198.51.100.9");

        // 2. Headered CSV skips row-0 header cleanly (routes to class_uid=0)
        let csv_ir = OcsfParserIr {
            parser_name: "csv_hdr_ocsf".to_string(),
            source_type: "csv_hdr".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "FW".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Csv {
                    headers: vec!["timestamp".into(), "src_ip".into(), "dst_ip".into()],
                },
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "net".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4001,
                    class_name: "Network Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 6,
                        activity_name: "Traffic".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["timestamp".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![FieldBinding {
                        target_path: "src_endpoint.ip".to_string(),
                        transform: TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["src_ip".into()],
                            }),
                        },
                        omit_if_empty: true,
                    }],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let csv_vrl = compile_ir_to_vrl(&csv_ir).expect("compile headered CSV");
        let hdr_out = compile_and_run(&csv_vrl, "timestamp,src_ip,dst_ip");
        assert_eq!(hdr_out["class_uid"], 0, "CSV header row must route to Base Event");
        let data_out = compile_and_run(&csv_vrl, "2026-11-27T12:00:00Z,10.0.0.1,198.51.100.1");
        assert_eq!(data_out["class_uid"], 4001);
        assert_eq!(data_out["src_endpoint"]["ip"], "10.0.0.1");
    }

    #[test]
    fn bp5_bp8_bp10_object_array_gate_cri_envelope_and_rfc5424_sd_elements() {
        // 1. BP-5: DNS `answers` ObjectArray omitted when required `rdata` is empty
        let mut ans_fields = BTreeMap::new();
        ans_fields.insert(
            "rdata".to_string(),
            TransformOp::Path {
                segments: vec!["ipaddr".into()],
            },
        );
        ans_fields.insert(
            "type".to_string(),
            TransformOp::Path {
                segments: vec!["qtype".into()],
            },
        );
        let dns_ir = OcsfParserIr {
            parser_name: "dns_gate_ocsf".to_string(),
            source_type: "dns_gate".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "DNS".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "dns".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4003,
                    class_name: "DNS Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Query".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "query.hostname".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["qname".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "answers".to_string(),
                            transform: TransformOp::ObjectArray { fields: ans_fields },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let dns_vrl = compile_ir_to_vrl(&dns_ir).expect("compile DNS gate IR");
        let blocked = compile_and_run(&dns_vrl, r#"{"qname":"bad.example.com","qtype":"A","ipaddr":""}"#);
        assert!(
            blocked.get("answers").is_none(),
            "answers must be omitted when required rdata is empty: {blocked}"
        );
        let resolved = compile_and_run(&dns_vrl, r#"{"qname":"ok.example.com","qtype":"A","ipaddr":"198.51.100.7"}"#);
        assert_eq!(resolved["answers"][0]["rdata"], "198.51.100.7");

        // 2. BP-8: Multi-key JSON envelope with K8s CRI prefix + preserved `_envelope` metadata
        let cri_ir = OcsfParserIr {
            parser_name: "cri_env_ocsf".to_string(),
            source_type: "cri_env".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "App".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::SingleMessageJson,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "http".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 3,
                        activity_name: "Get".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "http_request.http_method".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["method".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "device.hostname".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["_envelope".into(), "host".into(), "name".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let cri_vrl = compile_ir_to_vrl(&cri_ir).expect("compile CRI envelope IR");
        let cri_raw = r#"{"host":{"name":"k8s-node-01"},"message":"2026-11-27T12:00:00.123Z stdout F {\"method\":\"GET\",\"path\":\"/health\"}"}"#;
        let cri_out = compile_and_run(&cri_vrl, cri_raw);
        assert_eq!(cri_out["http_request"]["http_method"], "GET");
        assert_eq!(cri_out["device"]["hostname"], "k8s-node-01");

        // 3. BP-10: RFC 5424 SD-ELEMENT parameters flattened with `-` -> `_`
        let sd_ir = OcsfParserIr {
            parser_name: "sd_elem_ocsf".to_string(),
            source_type: "sd_elem".to_string(),
            vendor_name: "Juniper".to_string(),
            product_name: "SRX".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Syslog,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "flow".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4001,
                    class_name: "Network Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 6,
                        activity_name: "Traffic".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![FieldBinding {
                        target_path: "src_endpoint.ip".to_string(),
                        transform: TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["source_address".into()],
                            }),
                        },
                        omit_if_empty: true,
                    }],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let sd_vrl = compile_ir_to_vrl(&sd_ir).expect("compile RFC5424 SD IR");
        let sd_raw = r#"<14>1 2026-11-27T12:00:00Z srx01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636.1.1.1.2.36 source-address="10.1.2.3" destination-address="198.51.100.5"] session created"#;
        let sd_out = compile_and_run(&sd_vrl, sd_raw);
        assert_eq!(sd_out["src_endpoint"]["ip"], "10.1.2.3");
    }

    #[test]
    fn w12_parse_timestamp_formats_absent_fallback_and_malformed_rejection() {
        let ir = OcsfParserIr {
            parser_name: "ts_polish_ocsf".to_string(),
            source_type: "ts_polish".to_string(),
            vendor_name: "Nano".to_string(),
            product_name: "TsPolish".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "default".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 2004,
                    class_name: "Detection Finding".to_string(),
                    category_uid: 2,
                    category_name: "Findings".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Create".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "finding_info.uid".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["id".to_string()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "finding_info.created_time".to_string(),
                            transform: TransformOp::ParseTimestamp {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["created".to_string()],
                                }),
                                format_hint: None,
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let vrl = compile_ir_to_vrl(&ir).expect("compile timestamp polish IR");

        // 1. Double-ZZ fix: space-separated ISO already ending in `Z`
        let out_zz = compile_and_run(&vrl, r#"{"id":"1","ts":"2021-10-08 19:55:04.448Z"}"#);
        assert_eq!(out_zz["time"], 1_633_722_904_448_i64);

        // 2. Space-separated ISO with `UTC`
        let out_utc = compile_and_run(&vrl, r#"{"id":"2","ts":"2021-10-08 19:55:04.448 UTC"}"#);
        assert_eq!(out_utc["time"], 1_633_722_904_448_i64);
        let out_utc_sec = compile_and_run(&vrl, r#"{"id":"2b","ts":"2021-10-08 19:55:04 UTC"}"#);
        assert_eq!(out_utc_sec["time"], 1_633_722_904_000_i64);

        // 3. ctime / Osquery (`Tue Sep 11 16:14:21 2018 UTC`)
        let out_ctime = compile_and_run(&vrl, r#"{"id":"3","ts":"Tue Sep 11 16:14:21 2018 UTC"}"#);
        assert_eq!(out_ctime["time"], 1_536_682_461_000_i64);

        // 4. Apache error format (`Thu Sep 30 13:27:06.010524 2021`)
        let out_apache =
            compile_and_run(&vrl, r#"{"id":"4","ts":"Thu Sep 30 13:27:06.010524 2021"}"#);
        assert_eq!(out_apache["time"], 1_633_008_426_010_i64);

        // 5. Time-of-day only (`19:33:35.083`) anchored to `_ref_ts` UTC date
        let out_tod = compile_and_run(&vrl, r#"{"id":"5","ts":"19:33:35.083"}"#);
        let tod_ms = out_tod["time"].as_i64().expect("time-of-day epoch ms");
        assert!(tod_ms > 1_700_000_000_000_i64, "tod_ms={tod_ms}");
        assert_eq!(
            tod_ms.rem_euclid(86_400_000),
            (19 * 3600 + 33 * 60 + 35) * 1000 + 83
        );

        // 6. Honest absent-timestamp fallback (`time` field ONLY -> ingest `_ref_ts`, while
        //    non-`time` ParseTimestamp `finding_info.created_time` stays omitted!)
        for raw in [r#"{"id":"6a"}"#, r#"{"id":"6b","ts":null}"#, r#"{"id":"6c","ts":""}"#] {
            let out_abs = compile_and_run(&vrl, raw);
            let t = out_abs["time"].as_i64().expect("absent fallback epoch ms");
            assert!(t > 1_700_000_000_000_i64, "expected >0 ingest fallback for {raw}, got {t}");
            assert!(
                out_abs["finding_info"].get("created_time").is_none(),
                "non-time ParseTimestamp must NOT fall back to ingest time"
            );
        }

        // 7. Malformed non-empty timestamp string MUST still return 0 (caught by Gate 2 verifier!)
        let out_bad = compile_and_run(&vrl, r#"{"id":"7","ts":"not-a-date"}"#);
        assert_eq!(
            out_bad["time"], 0,
            "malformed non-empty timestamp string must NOT fall back to ingest time"
        );
    }

    #[test]
    fn w12_quoted_kv_and_apache_error_bracketed_kv_compile_and_fallback() {
        // 1. KeyValue strips standalone boolean tokens while preserving quoted & short 2-pair lines
        let kv_ir = OcsfParserIr {
            parser_name: "kv_polish_ocsf".to_string(),
            source_type: "kv_polish".to_string(),
            vendor_name: "Linux".to_string(),
            product_name: "Auditd".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::KeyValue,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "kv".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 1007,
                    class_name: "Process Activity".to_string(),
                    category_uid: 1,
                    category_name: "System Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Launch".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "actor.user.name".to_string(),
                            transform: TransformOp::Coalesce {
                                paths: vec![vec!["AUID".into()], vec!["OUID".into()], vec!["ouid".into()]],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "process.name".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["comm".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let kv_vrl = compile_ir_to_vrl(&kv_ir).expect("compile KV IR");
        let short_out = compile_and_run(&kv_vrl, r#"OUID="root" OGID="root""#);
        assert_eq!(short_out["class_uid"], 1007);
        assert_eq!(short_out["actor"]["user"]["name"], "root");
        let audit_space_out = compile_and_run(
            &kv_vrl,
            r#"type=PATH msg=audit(03/12/2026 12:50:53.064:362729) : item=1 name="/etc/hosts" ouid=root ogid=root"#,
        );
        assert_eq!(audit_space_out["class_uid"], 1007);
        assert_eq!(audit_space_out["actor"]["user"]["name"], "root");
        assert!(
            audit_space_out["unmapped"].get(":").is_none(),
            "standalone `:` token must be stripped from KV unmapped: {}",
            audit_space_out["unmapped"]
        );
        let kv_garbage = compile_and_run(&kv_vrl, "<<<OCSF_FORGE_GARBAGE_LINE_9f8a7b>>>");
        assert_eq!(kv_garbage["class_uid"], 0);

        // 2. ApacheError handles Apache 2.4 `[:error]`, IPv6 `::1:37752`, duplicate `[client]`,
        //    and bracketed `[key "val"]` attributes
        let err_ir = OcsfParserIr {
            parser_name: "apache_err_polish_ocsf".to_string(),
            source_type: "apache_err_polish".to_string(),
            vendor_name: "Apache".to_string(),
            product_name: "ModSecurity".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::ApacheError,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "waf".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 3,
                        activity_name: "Get".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["timestamp".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: Some(TransformOp::Path {
                        segments: vec!["severity".into()],
                    }),
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".to_string(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["client".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.port".to_string(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["port".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.url.path".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["uri".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "message".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["msg".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let err_vrl = compile_ir_to_vrl(&err_ir).expect("compile ApacheError IR");
        let modsec_line = r#"[Thu Sep 30 13:27:06.010524 2021] [:error] [pid 2560:tid 140496349419264] [client ::1:37752] [client ::1] ModSecurity: Access denied with code 403. [file "/etc/rules/949.conf"] [id "949110"] [msg "Inbound Anomaly Score Exceeded"] [uri "/admin"]"#;
        let modsec_out = compile_and_run(&err_vrl, modsec_line);
        assert_eq!(modsec_out["class_uid"], 4002);
        assert_eq!(modsec_out["time"], 1_633_008_426_010_i64);
        assert_eq!(modsec_out["src_endpoint"]["ip"], "::1");
        assert_eq!(modsec_out["src_endpoint"]["port"], 37752);
        assert_eq!(modsec_out["http_request"]["url"]["path"], "/admin");
        assert_eq!(modsec_out["message"], "Inbound Anomaly Score Exceeded");
        assert_eq!(modsec_out["unmapped"]["id"], "949110");
        let err_garbage = compile_and_run(&err_vrl, "<<<OCSF_FORGE_GARBAGE_LINE_9f8a7b>>>");
        assert_eq!(err_garbage["class_uid"], 0);
    }

    #[test]
    fn emits_ocsf_1_10_metadata_profiles_for_profile_gated_fields_and_passes_gate3() {
        let contract = OcsfContract::v1_10_0();
        let ir = OcsfParserIr {
            parser_name: "profile_rich_ocsf".to_string(),
            source_type: "profile_rich".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "EdgeSensor".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["kind".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "net_cloud_fw".to_string(),
                        match_values: vec!["net".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 4001,
                        class_name: "Network Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 6,
                            activity_name: "Traffic".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts".into()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "src_endpoint.ip".into(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["src_ip".into()],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "dst_endpoint.ip".into(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["dst_ip".into()],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "cloud.provider".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["cloud_provider".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "cloud.region".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["aws_region".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "firewall_rule.name".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["rule_name".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "load_balancer.name".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["lb_name".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "proxy_endpoint.ip".into(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["proxy_ip".into()],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "tls.cipher".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["tls_cipher".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "device.hostname".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["host".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "device.container.name".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["container_name".into()],
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: vec!["bogus_hallucinated_profile".to_string()],
                    },
                    BranchSpec {
                        name: "linux_proc".to_string(),
                        match_values: vec!["proc".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 1007,
                        class_name: "Process Activity".to_string(),
                        category_uid: 1,
                        category_name: "System Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Launch".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts".into()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "device.hostname".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["host".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "actor.user.name".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["user".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "process.name".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["proc_name".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "process.auid".into(),
                                transform: TransformOp::ToInt {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["auid".into()],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "process.container.name".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["container_name".into()],
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile profile-rich IR");

        let net_raw = r#"{"kind":"net","ts":"2026-11-27T12:00:00Z","src_ip":"10.1.0.5","dst_ip":"198.51.100.10","cloud_provider":"AWS","aws_region":"us-east-1","rule_name":"allow-tls","lb_name":"edge-alb","proxy_ip":"10.1.0.2","tls_cipher":"TLS_AES_256_GCM_SHA384","host":"node-01","container_name":"api-gw"}"#;
        let net_out = compile_and_run(&vrl, net_raw);
        let net_val = contract.validate_event(&net_out);
        assert!(net_val.valid, "net event failed Gate 3: {:?}", net_val.errors);
        let net_profiles: Vec<&str> = net_out["metadata"]["profiles"]
            .as_array()
            .expect("metadata.profiles array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for expected in [
            "cloud",
            "container",
            "host",
            "load_balancer",
            "network_proxy",
            "security_control",
        ] {
            assert!(
                net_profiles.contains(&expected),
                "missing profile {expected:?} in {net_profiles:?}"
            );
        }
        assert!(
            !net_profiles.contains(&"bogus_hallucinated_profile"),
            "invalid explicit profile must be filtered out"
        );

        let proc_raw = r#"{"kind":"proc","ts":"2026-11-27T12:00:01Z","host":"node-01","user":"alice","proc_name":"sh","auid":1000,"container_name":"worker-1"}"#;
        let proc_out = compile_and_run(&vrl, proc_raw);
        let proc_val = contract.validate_event(&proc_out);
        assert!(proc_val.valid, "proc event failed Gate 3: {:?}", proc_val.errors);
        let proc_profiles: Vec<&str> = proc_out["metadata"]["profiles"]
            .as_array()
            .expect("metadata.profiles array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(proc_profiles.contains(&"linux/linux_users"), "{proc_profiles:?}");
        assert!(proc_profiles.contains(&"container"), "{proc_profiles:?}");
    }

    #[test]
    fn f01_and_f11_ir_yaml_persistence_object_guards_auth_user_fallback_and_json_or_kv() {
        let contract = OcsfContract::v1_10_0();

        // 1. Object guards (resources[*], location, container, firewall_rule, malware) + IR persistence
        let mut res_fields = BTreeMap::new();
        res_fields.insert(
            "name".to_string(),
            TransformOp::Path {
                segments: vec!["res_name".to_string()],
            },
        );
        res_fields.insert(
            "type".to_string(),
            TransformOp::Constant {
                value: Value::String("Bucket".to_string()),
            },
        );
        let mut mal_fields = BTreeMap::new();
        mal_fields.insert(
            "name".to_string(),
            TransformOp::Path {
                segments: vec!["mal_name".to_string()],
            },
        );

        let guard_ir = OcsfParserIr {
            parser_name: "f11_guard_ocsf".to_string(),
            source_type: "f11_guard".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "GuardTest".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["kind".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "net_guards".to_string(),
                        match_values: vec!["net".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 4001,
                        class_name: "Network Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Open".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "src_endpoint.ip".into(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["src_ip".into()],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "src_endpoint.location.isp".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["isp".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "src_endpoint.location.country".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["country".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "device.hostname".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["host".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "device.container.tag".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["ctag".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "device.container.name".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["cname".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "firewall_rule.desc".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["fw_desc".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "firewall_rule.uid".into(),
                                transform: TransformOp::Path {
                                    segments: vec!["fw_uid".into()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "malware".into(),
                                transform: TransformOp::ObjectArray { fields: mal_fields },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "api_resources".to_string(),
                        match_values: vec!["api".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 6003,
                        class_name: "API Activity".to_string(),
                        category_uid: 6,
                        category_name: "Application Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Create".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "api.operation".into(),
                                transform: TransformOp::Constant {
                                    value: Value::String("PutObject".to_string()),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "actor.user.name".into(),
                                transform: TransformOp::Constant {
                                    value: Value::String("alice".to_string()),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "src_endpoint.ip".into(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["src_ip".into()],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "resources".into(),
                                transform: TransformOp::ObjectArray { fields: res_fields },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: Vec::new(),
        };

        let guard_vrl = compile_ir_to_vrl_with_contract(&guard_ir, contract).expect("compile guard IR");

        // Missing at_least_one identifiers -> location, container, firewall_rule, malware, resources cleanly stripped!
        let missing_ids = r#"{"kind":"net","ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","host":"edge-1","isp":"Comcast","ctag":"latest","fw_desc":"deny all"}"#;
        let out_missing = compile_and_run(&guard_vrl, missing_ids);
        let val_missing = contract.validate_event(&out_missing);
        assert!(
            val_missing.valid,
            "missing at_least_one identifiers must be stripped cleanly: {:?}\nout={out_missing}",
            val_missing.errors
        );
        assert!(out_missing["src_endpoint"].get("location").is_none());
        assert!(out_missing["device"].get("container").is_none());
        assert!(out_missing.get("firewall_rule").is_none());
        assert!(out_missing.get("malware").is_none());

        let api_missing = r#"{"kind":"api","ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1"}"#;
        let out_api_missing = compile_and_run(&guard_vrl, api_missing);
        assert!(contract.validate_event(&out_api_missing).valid);
        assert!(out_api_missing.get("resources").is_none());

        // Present identifiers -> all objects kept and malware gets classification_ids=[0]!
        let present_ids = r#"{"kind":"net","ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","host":"edge-1","isp":"Comcast","country":"US","ctag":"latest","cname":"gw","fw_desc":"deny all","fw_uid":"fw-1","mal_name":"Emotet"}"#;
        let out_present = compile_and_run(&guard_vrl, present_ids);
        let val_present = contract.validate_event(&out_present);
        assert!(
            val_present.valid,
            "present at_least_one identifiers must validate: {:?}\nout={out_present}",
            val_present.errors
        );
        assert_eq!(out_present["src_endpoint"]["location"]["country"], "US");
        assert_eq!(out_present["device"]["container"]["name"], "gw");
        assert_eq!(out_present["firewall_rule"]["uid"], "fw-1");
        assert_eq!(out_present["malware"][0]["name"], "Emotet");
        assert_eq!(out_present["malware"][0]["classification_ids"], serde_json::json!([0]));

        let api_present = r#"{"kind":"api","ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","res_name":"s3-logs"}"#;
        let out_api_present = compile_and_run(&guard_vrl, api_present);
        let val_api = contract.validate_event(&out_api_present);
        assert!(val_api.valid, "api resources failed Gate 3: {:?}\nout={out_api_present}", val_api.errors);
        assert_eq!(out_api_present["resources"][0]["name"], "s3-logs");

        // F-01: parser.yaml persists `ir:` round-trippable back into OcsfParserIr
        let yaml = render_parser_yaml(&guard_ir, &guard_vrl).expect("render yaml with ir");
        let parsed_doc: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("parse yaml");
        assert!(parsed_doc.get("ir").is_some(), "parser.yaml must persist `ir`");
        let rt_ir: OcsfParserIr =
            serde_yaml::from_value(parsed_doc["ir"].clone()).expect("round-trip ir");
        assert_eq!(rt_ir.parser_name, guard_ir.parser_name);
        assert_eq!(rt_ir.router.branches.len(), guard_ir.router.branches.len());

        // 2. Class 3002 anonymous auth fallback (Vaultwarden Invalid admin token with src_endpoint only)
        let auth_ir = OcsfParserIr {
            parser_name: "vaultwarden_auth_ocsf".to_string(),
            source_type: "vaultwarden".to_string(),
            vendor_name: "Vaultwarden".to_string(),
            product_name: "Vaultwarden".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::JsonOrKv,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "auth".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name: "Authentication".to_string(),
                    category_uid: 3,
                    category_name: "Identity & Access Management".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["t".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["remote_addr".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "user.name".into(),
                            transform: TransformOp::Path {
                                segments: vec!["user".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let auth_vrl = compile_ir_to_vrl_with_contract(&auth_ir, contract).expect("compile dual auth IR");

        // JSON line with NO user -> synthesizes user.name="unknown" and validates Gate 3!
        let anon_json = r#"{"t":"2026-11-27T12:00:00Z","remote_addr":"198.51.100.7","msg":"Invalid admin token"}"#;
        let out_anon = compile_and_run(&auth_vrl, anon_json);
        let val_anon = contract.validate_event(&out_anon);
        assert!(val_anon.valid, "anonymous 3002 failed Gate 3: {:?}\nout={out_anon}", val_anon.errors);
        assert_eq!(out_anon["user"]["name"], "unknown");
        assert_eq!(out_anon["src_endpoint"]["ip"], "198.51.100.7");

        // Logfmt KV line in the SAME JsonOrKv parser -> parses KV cleanly!
        let kv_line = r#"t=2026-11-27T12:00:01Z remote_addr=198.51.100.8 user=alice msg="login ok""#;
        let out_kv = compile_and_run(&auth_vrl, kv_line);
        let val_kv = contract.validate_event(&out_kv);
        assert!(val_kv.valid, "JsonOrKv KV line failed Gate 3: {:?}\nout={out_kv}", val_kv.errors);
        assert_eq!(out_kv["user"]["name"], "alice");
        assert_eq!(out_kv["src_endpoint"]["ip"], "198.51.100.8");

        // Garbage line in JsonOrKv -> clean Base Event fallback
        let out_garbage = compile_and_run(&auth_vrl, "plain garbage without json or kv");
        assert_eq!(out_garbage["class_uid"], 0);
    }

    #[test]
    fn type_shape_guards_dirty_json_kv_prefix_timestamp_and_unconditional_3002_user() {
        let contract = OcsfContract::global();

        // 1. email_t guard (`admin@localhost` falls back to user.name), ip_t guard (`not-an-ip` skipped),
        //    uuid_t guard (`api-pod-3-7f9b` skipped), and unconditional 3002 required user fallback.
        let guard_ir = OcsfParserIr {
            parser_name: "grafana_type_guards".to_string(),
            source_type: "grafana".to_string(),
            vendor_name: "Grafana".to_string(),
            product_name: "Grafana".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "auth".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name: "Authentication".to_string(),
                    category_uid: 3,
                    category_name: "Identity & Access Management".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["t".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "user.email_addr".into(),
                            transform: TransformOp::Path {
                                segments: vec!["User".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::Path {
                                segments: vec!["remote_addr".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "device.hostname".into(),
                            transform: TransformOp::Path {
                                segments: vec!["host".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "device.container.pod_uuid".into(),
                            transform: TransformOp::Path {
                                segments: vec!["pod_uuid".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "device.container.name".into(),
                            transform: TransformOp::Path {
                                segments: vec!["container_name".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let guard_vrl =
            compile_ir_to_vrl_with_contract(&guard_ir, contract).expect("compile guard IR");

        // `admin@localhost` fails email_t regex -> moved to `user.name`; non-IP and non-UUID skipped; passes Gate 3!
        let out_local = compile_and_run(
            &guard_vrl,
            r#"{"t":"2026-11-27T12:00:00Z","host":"node-1","User":"admin@localhost","remote_addr":"not-an-ip","pod_uuid":"api-pod-3-7f9b","container_name":"api"}"#,
        );
        let val_local = contract.validate_event(&out_local);
        assert!(
            val_local.valid,
            "admin@localhost + non-uuid pod_uuid must validate: {:?}\nout={out_local}",
            val_local.errors
        );
        assert!(out_local["user"].get("email_addr").is_none());
        assert_eq!(out_local["user"]["name"], "admin@localhost");
        assert!(
            out_local.get("src_endpoint").is_none(),
            "non-IP string must not populate ip_t"
        );
        assert!(
            out_local["device"]["container"].get("pod_uuid").is_none(),
            "non-UUID pod_uuid must be skipped"
        );

        // Valid RFC email + IP + UUID -> all retained
        let out_valid = compile_and_run(
            &guard_vrl,
            r#"{"t":"2026-11-27T12:00:00Z","host":"node-1","User":"alice@example.com","remote_addr":"192.0.2.9","pod_uuid":"11bc8e94-f604-11ef-bcfe-eeb1de9c8a63","container_name":"api"}"#,
        );
        assert!(contract.validate_event(&out_valid).valid);
        assert_eq!(out_valid["user"]["email_addr"], "alice@example.com");
        assert_eq!(out_valid["src_endpoint"]["ip"], "192.0.2.9");
        assert_eq!(
            out_valid["device"]["container"]["pod_uuid"],
            "11bc8e94-f604-11ef-bcfe-eeb1de9c8a63"
        );

        // Missing BOTH user and src_endpoint on 3002 -> unconditional `user.name = "unknown"`
        let out_empty = compile_and_run(&guard_vrl, r#"{"t":"2026-11-27T12:00:00Z"}"#);
        let val_empty = contract.validate_event(&out_empty);
        assert!(
            val_empty.valid,
            "3002 without user or src_endpoint must validate: {:?}\nout={out_empty}",
            val_empty.errors
        );
        assert_eq!(out_empty["user"]["name"], "unknown");

        // 2. Dirty vendor JSON (`"Impact":-`, `"ApplicationID":-`, Cisco Firepower eStreamer)
        let dirty_json = r#"{"EventType":"IntrusionEvent","t":"2026-11-27T12:00:00Z","Impact":-,"ApplicationID":-,"User":"secops@corp.example","remote_addr":"198.51.100.23"}"#;
        let out_dirty = compile_and_run(&guard_vrl, dirty_json);
        let val_dirty = contract.validate_event(&out_dirty);
        assert!(
            val_dirty.valid,
            "dirty JSON with bare :- must parse cleanly: {:?}\nout={out_dirty}",
            val_dirty.errors
        );
        assert_eq!(out_dirty["class_uid"], 3002);
        assert_eq!(out_dirty["src_endpoint"]["ip"], "198.51.100.23");

        // 3. KeyValue leading prefix timestamp extraction (Proxmox iptables sample without action label)
        let kv_ir = OcsfParserIr {
            parser_name: "proxmox_kv_prefix_ts".to_string(),
            source_type: "proxmox_iptables".to_string(),
            vendor_name: "Proxmox".to_string(),
            product_name: "PVEFW".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::KeyValue,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "net".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4001,
                    class_name: "Network Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 6,
                        activity_name: "Traffic".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["timestamp".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::Path {
                                segments: vec!["SRC".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.ip".into(),
                            transform: TransformOp::Path {
                                segments: vec!["DST".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let kv_vrl = compile_ir_to_vrl_with_contract(&kv_ir, contract).expect("compile KV IR");
        let proxmox_line = "0 5 GROUP-security1-IN 20/Jun/2022:15:52:26 +0200 IN=fwbr101i0 OUT=fwbr101i0 SRC=10.3.95.34 DST=10.3.95.200 PROTO=TCP";
        let out_kv = compile_and_run(&kv_vrl, proxmox_line);
        let val_kv = contract.validate_event(&out_kv);
        assert!(
            val_kv.valid,
            "Proxmox KV prefix timestamp must validate: {:?}\nout={out_kv}",
            val_kv.errors
        );
        assert!(
            out_kv["time"].as_i64().unwrap_or(0) > 1_650_000_000_000,
            "prefix CLF timestamp must parse: {out_kv}"
        );
        assert_eq!(out_kv["src_endpoint"]["ip"], "10.3.95.34");
        assert_eq!(out_kv["dst_endpoint"]["ip"], "10.3.95.200");
    }

    #[test]
    fn w14_heterogeneous_base_degradation_fallbacks_mac_split_and_unconditional_ts_cascade() {
        let contract = OcsfContract::v1_10_0();

        // 1. Heterogeneous 4002 (HTTP) & 4001/4003 (Network/DNS) Base-Event degradation
        let http_ir = OcsfParserIr {
            parser_name: "hetero_http_ocsf".into(),
            source_type: "hetero_http".into(),
            vendor_name: "Grafana".into(),
            product_name: "Grafana".into(),
            ocsf_version: "1.10.0".into(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "http".into(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".into(),
                    category_uid: 4,
                    category_name: "Network Activity".into(),
                    activity: ActivityRule::Constant {
                        activity_id: 3,
                        activity_name: "Get".into(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["t".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::Path {
                                segments: vec!["remote_addr".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.http_method".into(),
                            transform: TransformOp::Path {
                                segments: vec!["method".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_response.code".into(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["status".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "message".into(),
                            transform: TransformOp::Path {
                                segments: vec!["msg".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let http_vrl = compile_ir_to_vrl_with_contract(&http_ir, contract).expect("compile http");
        let http_ok = compile_and_run(
            &http_vrl,
            r#"{"t":"2026-05-01T12:00:00Z","remote_addr":"192.168.1.1","method":"GET","status":200,"msg":"ok"}"#,
        );
        assert_eq!(http_ok["class_uid"], 4002);
        assert!(contract.validate_event(&http_ok).valid);

        let http_non_http = compile_and_run(
            &http_vrl,
            r#"{"t":"2026-05-01T12:00:01Z","remote_addr":"192.168.1.2","msg":"Invalid username or password"}"#,
        );
        assert_eq!(http_non_http["class_uid"], 0);
        assert_eq!(http_non_http["category_uid"], 0);
        assert_eq!(http_non_http["activity_id"], 0);
        assert_eq!(http_non_http["type_uid"], 0);
        assert_eq!(http_non_http["class_name"], "Base Event");
        assert_eq!(http_non_http["category_name"], "Uncategorized");
        assert_eq!(http_non_http["activity_name"], "Unknown");
        assert_eq!(http_non_http["type_name"], "Base Event: Unknown");
        assert_eq!(http_non_http["message"], "Invalid username or password");
        assert!(
            http_non_http.get("src_endpoint").is_none(),
            "degraded Base Event must not retain non-Base attributes: {http_non_http}"
        );
        let v_deg = contract.validate_event(&http_non_http);
        assert!(v_deg.valid, "degraded 4002 Base Event must validate: {:?}", v_deg.errors);

        // 4001 & 4003 degradation + mac_t guard + 14-byte Linux netfilter MAC= split
        let net_ir = OcsfParserIr {
            parser_name: "netfilter_mac_ocsf".into(),
            source_type: "netfilter_mac".into(),
            vendor_name: "Linux".into(),
            product_name: "Netfilter".into(),
            ocsf_version: "1.10.0".into(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "net".into(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4001,
                    class_name: "Network Activity".into(),
                    category_uid: 4,
                    category_name: "Network Activity".into(),
                    activity: ActivityRule::Constant {
                        activity_id: 6,
                        activity_name: "Traffic".into(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".into()],
                        }),
                        format_hint: Some("%a %b %e %H:%M:%S %Y UTC".into()),
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::Path {
                                segments: vec!["src".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.mac".into(),
                            transform: TransformOp::Path {
                                segments: vec!["mac".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.mac".into(),
                            transform: TransformOp::Path {
                                segments: vec!["mac".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let net_vrl = compile_ir_to_vrl_with_contract(&net_ir, contract).expect("compile net");

        // 14-byte netfilter Ethernet header MAC=dst(6):src(6):ethertype(2) + hinted ctime ts
        let net_out = compile_and_run(
            &net_vrl,
            r#"{"ts":"Tue Sep 11 16:14:21 2018 UTC","src":"10.3.95.34","mac":"AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:08:00"}"#,
        );
        assert_eq!(net_out["class_uid"], 4001);
        assert_eq!(net_out["src_endpoint"]["mac"], "11:22:33:44:55:66");
        assert_eq!(net_out["dst_endpoint"]["mac"], "aa:bb:cc:dd:ee:ff");
        assert!(net_out["time"].as_i64().unwrap_or(0) > 1_500_000_000_000);
        let v_net = contract.validate_event(&net_out);
        assert!(v_net.valid, "14-byte netfilter MAC split must validate: {:?}", v_net.errors);

        // Mixed timestamp feed: hinted ctime fails on space-separated nano ISO -> unconditional cascade succeeds!
        let mixed_ts_out = compile_and_run(
            &net_vrl,
            r#"{"ts":"2020-04-10 23:26:11.000000000","src":"10.3.95.35","mac":"00-11-22-33-44-55"}"#,
        );
        assert_eq!(mixed_ts_out["class_uid"], 4001);
        assert_eq!(mixed_ts_out["src_endpoint"]["mac"], "00-11-22-33-44-55");
        assert_eq!(mixed_ts_out["time"], 1_586_561_171_000_i64);
        assert!(contract.validate_event(&mixed_ts_out).valid);

        // Garbage MAC string rejected cleanly + row lacking both endpoints degrades to Base Event
        let bad_mac_out = compile_and_run(
            &net_vrl,
            r#"{"ts":"03/12/2026 12:50:53.064","src":"not-an-ip","mac":"not-a-valid-mac-at-all-way-too-long"}"#,
        );
        assert_eq!(bad_mac_out["class_uid"], 0);
        assert_eq!(bad_mac_out["type_name"], "Base Event: Unknown");
        assert!(bad_mac_out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000);
        let v_bad = contract.validate_event(&bad_mac_out);
        assert!(v_bad.valid, "degraded 4001 row must validate: {:?}", v_bad.errors);

        // 2. Expanded 6003 (actor + src_endpoint) and 1001/1007 (device) fallbacks
        let api_ir = OcsfParserIr {
            parser_name: "azure_sys_6003_ocsf".into(),
            source_type: "azure_sys".into(),
            vendor_name: "Microsoft".into(),
            product_name: "AzureMonitor".into(),
            ocsf_version: "1.10.0".into(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "api".into(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 6003,
                    class_name: "API Activity".into(),
                    category_uid: 6,
                    category_name: "Application Activity".into(),
                    activity: ActivityRule::Constant {
                        activity_id: 2,
                        activity_name: "Read".into(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["time".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "api.operation".into(),
                            transform: TransformOp::Path {
                                segments: vec!["op".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "api.service.name".into(),
                            transform: TransformOp::Path {
                                segments: vec!["svc".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "actor.user.name".into(),
                            transform: TransformOp::Path {
                                segments: vec!["caller".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::Path {
                                segments: vec!["ip".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let api_vrl = compile_ir_to_vrl_with_contract(&api_ir, contract).expect("compile 6003");
        let sys_row = compile_and_run(
            &api_vrl,
            r#"{"time":"2026-05-01T12:00:00Z","op":"DeleteBlob","svc":"Microsoft.Storage"}"#,
        );
        assert_eq!(sys_row["class_uid"], 6003);
        assert_eq!(sys_row["actor"]["app_name"], "Microsoft.Storage");
        assert_eq!(sys_row["src_endpoint"]["svc_name"], "unknown");
        let v_sys = contract.validate_event(&sys_row);
        assert!(v_sys.valid, "6003 system-initiated fallback must validate: {:?}", v_sys.errors);

        let sys_row_prod = compile_and_run(
            &api_vrl,
            r#"{"time":"2026-05-01T12:00:00Z","op":"AutoScale"}"#,
        );
        assert_eq!(sys_row_prod["actor"]["app_name"], "AzureMonitor");
        assert!(contract.validate_event(&sys_row_prod).valid);

        // 1007 & 1001 missing `device` fallback includes required `type_id: 0`
        for (cuid, cname, extra_path, extra_key) in [
            (1007_u32, "Process Activity", "process.name", "proc"),
            (1001_u32, "File System Activity", "file.path", "fpath"),
        ] {
            let mut bindings = vec![
                FieldBinding {
                    target_path: extra_path.into(),
                    transform: TransformOp::Path {
                        segments: vec![extra_key.into()],
                    },
                    omit_if_empty: true,
                },
                FieldBinding {
                    target_path: "actor.user.name".into(),
                    transform: TransformOp::Path {
                        segments: vec!["user".into()],
                    },
                    omit_if_empty: true,
                },
            ];
            if cuid == 1001 {
                bindings.push(FieldBinding {
                    target_path: "file.name".into(),
                    transform: TransformOp::Basename {
                        input: Box::new(TransformOp::Path {
                            segments: vec![extra_key.into()],
                        }),
                    },
                    omit_if_empty: true,
                });
            }
            let edr_ir = OcsfParserIr {
                parser_name: format!("edr_{cuid}_ocsf"),
                source_type: format!("edr_{cuid}"),
                vendor_name: "Linux".into(),
                product_name: "eBPF".into(),
                ocsf_version: "1.10.0".into(),
                framing: FramingSpec {
                    envelope: EnvelopeKind::None,
                    format: DetectedFormat::Json,
                    regex_templates: Vec::new(),
                },
                router: RouterSpec {
                    discriminator_path: None,
                    discriminator_normalize: None,
                    branches: vec![BranchSpec {
                        name: "edr".into(),
                        match_values: Vec::new(),
                        match_conditions: Vec::new(),
                        class_uid: cuid,
                        class_name: cname.into(),
                        category_uid: 1,
                        category_name: "System Activity".into(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: if cuid == 1007 { "Launch" } else { "Create" }.into(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts".into()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings,
                        explicit_profiles: Vec::new(),
                    }],
                },
                golden_samples: Vec::new(),
            };
            let edr_vrl = compile_ir_to_vrl_with_contract(&edr_ir, contract).expect("compile edr");
            let edr_out = compile_and_run(
                &edr_vrl,
                &format!(r#"{{"ts":"2026-05-01T12:00:00Z","{extra_key}":"/usr/bin/curl","user":"root"}}"#),
            );
            assert_eq!(edr_out["class_uid"], cuid);
            assert_eq!(edr_out["device"]["hostname"], "unknown");
            assert_eq!(edr_out["device"]["type_id"], 0);
            let v_edr = contract.validate_event(&edr_out);
            assert!(v_edr.valid, "class {cuid} device fallback must validate: {:?}", v_edr.errors);
        }
    }

    #[test]
    fn object_array_supports_nested_dotted_keys_for_ocsf_evidences() {
        let contract = OcsfContract::global();
        let mut ev_fields = BTreeMap::new();
        ev_fields.insert(
            "device.hostname".to_string(),
            TransformOp::Path {
                segments: vec!["host".into()],
            },
        );
        ev_fields.insert(
            "device.ip".to_string(),
            TransformOp::IpGuard {
                input: Box::new(TransformOp::Path {
                    segments: vec!["ip".into()],
                }),
            },
        );
        ev_fields.insert(
            "device.os.name".to_string(),
            TransformOp::Path {
                segments: vec!["os".into()],
            },
        );
        ev_fields.insert(
            "device.os.type_id".to_string(),
            TransformOp::Constant { value: serde_json::json!(99) },
        );
        ev_fields.insert(
            "device.type_id".to_string(),
            TransformOp::Constant { value: serde_json::json!(2) },
        );
        ev_fields.insert(
            "file.path".to_string(),
            TransformOp::Path {
                segments: vec!["file".into()],
            },
        );
        ev_fields.insert(
            "file.type_id".to_string(),
            TransformOp::Constant { value: serde_json::json!(1) },
        );
        let mut hash_obj_fields = BTreeMap::new();
        hash_obj_fields.insert(
            "value".to_string(),
            TransformOp::Path {
                segments: vec!["sha256".into()],
            },
        );
        hash_obj_fields.insert(
            "algorithm".to_string(),
            TransformOp::Constant { value: serde_json::json!("SHA-256") },
        );
        ev_fields.insert(
            "file.hashes".to_string(),
            TransformOp::ObjectArray { fields: hash_obj_fields },
        );
        ev_fields.insert(
            "process.name".to_string(),
            TransformOp::Path {
                segments: vec!["proc".into()],
            },
        );

        let ir = OcsfParserIr {
            parser_name: "nested_evidences_ocsf".into(),
            source_type: "nested_evidences".into(),
            vendor_name: "SentinelFang".into(),
            product_name: "AV".into(),
            ocsf_version: contract.version().to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "finding".into(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 2004,
                    class_name: "Detection Finding".into(),
                    category_uid: 2,
                    category_name: "Findings".into(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Create".into(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "finding_info.uid".into(),
                            transform: TransformOp::Path {
                                segments: vec!["id".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "finding_info.title".into(),
                            transform: TransformOp::Path {
                                segments: vec!["sig".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "evidences".into(),
                            transform: TransformOp::ObjectArray { fields: ev_fields },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        assert!(ir.validate_static().is_ok(), "nested dotted keys in ObjectArray must pass IR validation: {:?}", ir.validate_static());
        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile nested ObjectArray");
        let out = compile_and_run(
            &vrl,
            r#"{"ts":"2026-11-28T16:00:00Z","id":"SF-1","sig":"Trojan.Test","host":"wkst-1","ip":"10.1.2.3","os":"Windows 11","file":"C:\\temp\\a.exe","sha256":"7022c400cf8be81b2f6307c5a1afa90efe3dcd3f449c8ecf12d33678b13e0a55","proc":"cmd.exe"}"#,
        );
        assert_eq!(out["class_uid"], 2004);
        assert_eq!(out["evidences"][0]["device"]["hostname"], "wkst-1");
        assert_eq!(out["evidences"][0]["device"]["ip"], "10.1.2.3");
        assert_eq!(out["evidences"][0]["device"]["os"]["name"], "Windows 11");
        assert_eq!(out["evidences"][0]["file"]["path"], "C:\\temp\\a.exe");
        assert_eq!(out["evidences"][0]["file"]["name"], "a.exe");
        assert_eq!(out["evidences"][0]["file"]["hashes"][0]["algorithm_id"], 3);
        assert_eq!(out["evidences"][0]["process"]["name"], "cmd.exe");
        let v_full = contract.validate_event(&out);
        assert!(v_full.valid, "full nested evidences must validate: {:?}", v_full.errors);

        // When host/ip/os are absent, constant-only device & device.os must be stripped cleanly so Gate-3 passes!
        let partial = compile_and_run(
            &vrl,
            r#"{"ts":"2026-11-28T16:00:00Z","id":"SF-2","sig":"Trojan.Partial","file":"C:\\Users\\kpatel\\evil.dll","proc":"rundll32.exe"}"#,
        );
        assert_eq!(partial["class_uid"], 2004);
        assert!(partial["evidences"][0].get("device").is_none(), "constant-only device must be stripped: {partial}");
        assert_eq!(partial["evidences"][0]["file"]["name"], "evil.dll");
        let v_partial = contract.validate_event(&partial);
        assert!(v_partial.valid, "partial nested evidences must validate cleanly: {:?}", v_partial.errors);

        // Also test nested ObjectArray-inside-ObjectArray (e.g. Haiku emitting ObjectArray for
        // `evidences.device` / `evidences.file` / `evidences.device.os` — contract `is_array=false`
        // must emit plain objects while `evidences` and `file.hashes` keep `is_array=true` arrays).
        let mut os_fields = BTreeMap::new();
        os_fields.insert("name".to_string(), TransformOp::Path { segments: vec!["os".into()] });
        let mut dev_fields = BTreeMap::new();
        dev_fields.insert("hostname".to_string(), TransformOp::Path { segments: vec!["host".into()] });
        dev_fields.insert("ip".to_string(), TransformOp::IpGuard { input: Box::new(TransformOp::Path { segments: vec!["ip".into()] }) });
        dev_fields.insert("os".to_string(), TransformOp::ObjectArray { fields: os_fields });
        let mut h_fields = BTreeMap::new();
        h_fields.insert("value".to_string(), TransformOp::Path { segments: vec!["sha256".into()] });
        h_fields.insert("algorithm".to_string(), TransformOp::Constant { value: serde_json::json!("SHA-256") });
        let mut file_fields = BTreeMap::new();
        file_fields.insert("path".to_string(), TransformOp::Path { segments: vec!["file".into()] });
        file_fields.insert("hashes".to_string(), TransformOp::ObjectArray { fields: h_fields });
        let mut nested_ev = BTreeMap::new();
        nested_ev.insert("device".to_string(), TransformOp::ObjectArray { fields: dev_fields });
        nested_ev.insert("file".to_string(), TransformOp::ObjectArray { fields: file_fields });
        let mut ir_nested = ir.clone();
        ir_nested.router.branches[0].bindings[2].transform = TransformOp::ObjectArray { fields: nested_ev };
        let vrl_nested = compile_ir_to_vrl_with_contract(&ir_nested, contract).expect("compile nested ObjectArray-in-ObjectArray");
        let out_nested = compile_and_run(
            &vrl_nested,
            r#"{"ts":"2026-11-28T16:00:00Z","id":"SF-3","sig":"Trojan.Nested","host":"wkst-2","ip":"10.1.2.4","os":"Windows 11","file":"C:\\temp\\b.exe","sha256":"7022c400cf8be81b2f6307c5a1afa90efe3dcd3f449c8ecf12d33678b13e0a55"}"#,
        );
        assert!(out_nested["evidences"].is_array());
        assert!(out_nested["evidences"][0]["device"].is_object(), "evidences[0].device must be object, not array: {out_nested}");
        assert!(out_nested["evidences"][0]["device"]["os"].is_object());
        assert!(out_nested["evidences"][0]["file"].is_object());
        assert!(out_nested["evidences"][0]["file"]["hashes"].is_array());
        assert_eq!(out_nested["evidences"][0]["file"]["hashes"][0]["algorithm_id"], 3);
        let v_nested = contract.validate_event(&out_nested);
        assert!(v_nested.valid, "nested ObjectArray-in-ObjectArray must validate: {:?}", v_nested.errors);
    }

    #[test]
    fn cef_boundary_aware_equals_escaper_handles_urls_dns_base64_and_ua() {
        let contract = OcsfContract::v1_10_0();
        let ir = OcsfParserIr {
            parser_name: "cef_eq_fsm_ocsf".into(),
            source_type: "cef_eq_fsm".into(),
            vendor_name: "Acme".into(),
            product_name: "WAF".into(),
            ocsf_version: "1.10.0".into(),
            framing: FramingSpec {
                envelope: EnvelopeKind::SyslogPrefix,
                format: DetectedFormat::Cef,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "http".into(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".into(),
                    category_uid: 4,
                    category_name: "Network Activity".into(),
                    activity: ActivityRule::Constant {
                        activity_id: 3,
                        activity_name: "Get".into(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["timestamp".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::Path {
                                segments: vec!["src".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.http_method".into(),
                            transform: TransformOp::Path {
                                segments: vec!["requestMethod".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.url.url_string".into(),
                            transform: TransformOp::Path {
                                segments: vec!["request".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.user_agent".into(),
                            transform: TransformOp::Path {
                                segments: vec!["requestClientApplication".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_response.code".into(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["StatusCode".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.subject_dn".into(),
                            transform: TransformOp::Path {
                                segments: vec!["SubjectDN".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.issuer_dn".into(),
                            transform: TransformOp::Path {
                                segments: vec!["IssuerDN".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.auth_token".into(),
                            transform: TransformOp::Path {
                                segments: vec!["AuthToken".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.event_name".into(),
                            transform: TransformOp::Path {
                                segments: vec!["name".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.action".into(),
                            transform: TransformOp::Path {
                                segments: vec!["act".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile CEF IR");
        let raw_cef = r#"<134>2026-11-28T12:00:00Z waf-01 CEF:0|Acme|WAF|1.0|100|Rule a=b \| inspect|5|src=10.1.2.3 requestMethod=GET request=https://app.example.com/search?a=1&b=2 cn1Label=StatusCode cn1=200 cs1Label=SubjectDN cs1=CN=fw-01,OU=Sec,O=Corp cs2Label=IssuerDN cs2=CN=John Doe, OU=IT, O=Corp cs3Label=AuthToken cs3=YWJj== requestClientApplication=Mozilla/5.0 (x=1) act=Allowed"#;
        let out = compile_and_run(&vrl, raw_cef);
        assert_eq!(out["class_uid"], 4002);
        assert_eq!(out["src_endpoint"]["ip"], "10.1.2.3");
        assert_eq!(out["http_request"]["http_method"], "GET");
        assert_eq!(
            out["http_request"]["url"]["url_string"],
            "https://app.example.com/search?a=1&b=2"
        );
        assert_eq!(out["http_request"]["user_agent"], "Mozilla/5.0 (x=1)");
        assert_eq!(out["http_response"]["code"], 200);
        assert_eq!(out["unmapped"]["subject_dn"], "CN=fw-01,OU=Sec,O=Corp");
        assert_eq!(out["unmapped"]["issuer_dn"], "CN=John Doe, OU=IT, O=Corp");
        assert_eq!(out["unmapped"]["auth_token"], "YWJj==");
        assert_eq!(out["unmapped"]["event_name"], "Rule a=b | inspect");
        assert_eq!(out["unmapped"]["action"], "Allowed");
        let v1 = contract.validate_event(&out);
        assert!(v1.valid, "CEF event with unescaped `=` must validate: {:?}", v1.errors);

        // Already-escaped `\=` and escaped backslash + unescaped equals (`\\=`) remain exact
        let raw_escaped = r#"<134>2026-11-28T12:00:01Z waf-01 CEF:0|Acme|WAF|1.0|101|Escaped|3|src=10.1.2.4 requestMethod=GET request=https://app.example.com/p?x\=1&y=2 cn1Label=StatusCode cn1=200 cs1Label=SubjectDN cs1=CN\=already,O\=escaped cs2Label=IssuerDN cs2=a\\=b cs3Label=AuthToken cs3=dG9r= requestClientApplication=Mozilla/5.0 (k\=v) act=Allowed"#;
        let out2 = compile_and_run(&vrl, raw_escaped);
        assert_eq!(out2["class_uid"], 4002);
        assert_eq!(
            out2["http_request"]["url"]["url_string"],
            "https://app.example.com/p?x=1&y=2"
        );
        assert_eq!(out2["unmapped"]["subject_dn"], "CN=already,O=escaped");
        assert_eq!(out2["unmapped"]["issuer_dn"], "a\\=b");
        assert_eq!(out2["unmapped"]["auth_token"], "dG9r=");
        assert_eq!(out2["http_request"]["user_agent"], "Mozilla/5.0 (k=v)");
        let v2 = contract.validate_event(&out2);
        assert!(v2.valid, "already-escaped CEF event must validate: {:?}", v2.errors);
    }

    #[test]
    fn syslog_inline_delimited_pipe_semicolon_csv_and_prose_guards() {
        let contract = OcsfContract::v1_10_0();
        let ir = OcsfParserIr {
            parser_name: "syslog_delim_ocsf".into(),
            source_type: "syslog_delim".into(),
            vendor_name: "Acme".into(),
            product_name: "Gateway".into(),
            ocsf_version: "1.10.0".into(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Syslog,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "net".into(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4001,
                    class_name: "Network Activity".into(),
                    category_uid: 4,
                    category_name: "Network Activity".into(),
                    activity: ActivityRule::Constant {
                        activity_id: 6,
                        activity_name: "Traffic".into(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["timestamp".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["col_1".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.port".into(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["col_2".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.ip".into(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["col_3".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.port".into(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["col_4".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.c0".into(),
                            transform: TransformOp::Path {
                                segments: vec!["col_0".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.proto".into(),
                            transform: TransformOp::Path {
                                segments: vec!["col_5".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.c6".into(),
                            transform: TransformOp::Path {
                                segments: vec!["col_6".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.verdict".into(),
                            transform: TransformOp::Path {
                                segments: vec!["col_7".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "unmapped.ua".into(),
                            transform: TransformOp::Path {
                                segments: vec!["col_8".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile syslog delim IR");

        // 1. Pipe-delimited (`|`) syslog telemetry payload (skipping `-` at col_6)
        let pipe_raw = "<134>1 2026-11-28T12:00:00Z fw-01 vault - - - 2026-11-28T12:00:00Z|10.1.2.3|54321|198.51.100.10|443|TCP|-|ALLOW";
        let out_pipe = compile_and_run(&vrl, pipe_raw);
        assert_eq!(out_pipe["class_uid"], 4001);
        assert_eq!(out_pipe["src_endpoint"]["ip"], "10.1.2.3");
        assert_eq!(out_pipe["src_endpoint"]["port"], 54321);
        assert_eq!(out_pipe["dst_endpoint"]["ip"], "198.51.100.10");
        assert_eq!(out_pipe["dst_endpoint"]["port"], 443);
        assert_eq!(out_pipe["unmapped"]["c0"], "2026-11-28T12:00:00Z");
        assert_eq!(out_pipe["unmapped"]["proto"], "TCP");
        assert!(out_pipe["unmapped"].get("c6").is_none(), "dash cell col_6 must be skipped");
        assert_eq!(out_pipe["unmapped"]["verdict"], "ALLOW");
        let vp = contract.validate_event(&out_pipe);
        assert!(vp.valid, "pipe-delimited syslog event must validate: {:?}", vp.errors);

        // 2. Semicolon-delimited (`;`) syslog telemetry payload (with quoted `;` in col_8)
        let semi_raw = r#"<134>1 2026-11-28T12:00:01Z proxy-01 swg - - - 2026-11-28T12:00:01Z;10.2.3.4;51000;198.51.100.20;443;TCP;-;DENY;"Mozilla/5.0 (X11; Linux)""#;
        let out_semi = compile_and_run(&vrl, semi_raw);
        assert_eq!(out_semi["class_uid"], 4001);
        assert_eq!(out_semi["src_endpoint"]["ip"], "10.2.3.4");
        assert_eq!(out_semi["src_endpoint"]["port"], 51000);
        assert_eq!(out_semi["dst_endpoint"]["ip"], "198.51.100.20");
        assert_eq!(out_semi["dst_endpoint"]["port"], 443);
        assert_eq!(out_semi["unmapped"]["c0"], "2026-11-28T12:00:01Z");
        assert_eq!(out_semi["unmapped"]["proto"], "TCP");
        assert!(out_semi["unmapped"].get("c6").is_none(), "dash cell col_6 must be skipped");
        assert_eq!(out_semi["unmapped"]["verdict"], "DENY");
        assert_eq!(out_semi["unmapped"]["ua"], "Mozilla/5.0 (X11; Linux)");
        let vs = contract.validate_event(&out_semi);
        assert!(vs.valid, "semicolon-delimited syslog event must validate: {:?}", vs.errors);

        // 3. Comma-delimited CSV (`,`) syslog telemetry payload
        let csv_raw = "<134>1 2026-11-28T12:00:02Z pa-01 fw - - - 2026-11-28T12:00:02Z,10.3.4.5,60000,198.51.100.30,80,TCP,-,ALLOW";
        let out_csv = compile_and_run(&vrl, csv_raw);
        assert_eq!(out_csv["class_uid"], 4001);
        assert_eq!(out_csv["src_endpoint"]["ip"], "10.3.4.5");
        assert_eq!(out_csv["src_endpoint"]["port"], 60000);
        assert_eq!(out_csv["dst_endpoint"]["ip"], "198.51.100.30");
        assert_eq!(out_csv["dst_endpoint"]["port"], 80);
        assert!(out_csv["unmapped"].get("c6").is_none(), "dash cell col_6 must be skipped");
        assert_eq!(out_csv["unmapped"]["verdict"], "ALLOW");
        let vc = contract.validate_event(&out_csv);
        assert!(vc.valid, "CSV-in-syslog event must validate: {:?}", vc.errors);

        // 4. Guards: natural prose with commas and CEF-in-syslog must NOT unpack into col_*
        let prose_raw = "<134>1 2026-11-28T12:00:03Z web-01 app - - - Failed to connect to primary server after 3 retries, tried 10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4, giving up now";
        let out_prose = compile_and_run(&vrl, prose_raw);
        assert_eq!(out_prose["class_uid"], 0);
        assert!(out_prose.get("src_endpoint").is_none());

        let cef_in_syslog = "<134>1 2026-11-28T12:00:04Z gw-01 app - - - CEF:0|10.1.2.3|54321|198.51.100.10|443|TCP|ALLOW|src=10.1.2.3";
        let out_cef = compile_and_run(&vrl, cef_in_syslog);
        assert_eq!(out_cef["class_uid"], 0);
        assert!(out_cef.get("src_endpoint").is_none());
    }

    #[test]
    fn root_file_path_basename_hoisted_time_inheritance_and_module_1005_fallbacks() {
        let contract = OcsfContract::global();
        let ir = OcsfParserIr {
            parser_name: "edge_guards_ocsf".to_string(),
            source_type: "edge_guards".to_string(),
            vendor_name: "TestVendor".to_string(),
            product_name: "EdgeSensor".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["kind".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "mount_1007".to_string(),
                        match_values: vec!["mount".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 1007,
                        class_name: "Process Activity".to_string(),
                        category_uid: 1,
                        category_name: "System Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Launch".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "process.name".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["proc".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "process.file.path".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["path".to_string()],
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "mod_1005".to_string(),
                        match_values: vec!["mod".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 1005,
                        class_name: "Module Activity".to_string(),
                        category_uid: 1,
                        category_name: "System Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Load".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![FieldBinding {
                            target_path: "device.hostname".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["host".to_string()],
                            },
                            omit_if_empty: true,
                        }],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "partial_ts_6003".to_string(),
                        match_values: vec!["api".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 6003,
                        class_name: "API Activity".to_string(),
                        category_uid: 6,
                        category_name: "Application Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 2,
                            activity_name: "Read".to_string(),
                        },
                        // No per-branch time: must inherit hoisted `ts` (with `_ref_ts` fallback).
                        time: None,
                        status: None,
                        severity_source: None,
                        bindings: vec![FieldBinding {
                            target_path: "actor.user.name".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["user".to_string()],
                            },
                            omit_if_empty: true,
                        }],
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile edge guards IR");
        // 1. Root path `"/"` and trailing-slash `"/var/log/"` must derive non-empty `file.name`
        let out_root = compile_and_run(
            &vrl,
            r#"{"kind":"mount","ts":"2026-11-29T10:00:00Z","proc":"mountd","path":"/"}"#,
        );
        assert_eq!(out_root["process"]["file"]["path"], "/");
        assert_eq!(out_root["process"]["file"]["name"], "/");
        assert!(contract.validate_event(&out_root).valid);

        let out_dir = compile_and_run(
            &vrl,
            r#"{"kind":"mount","ts":"2026-11-29T10:00:00Z","proc":"mountd","path":"/var/log/"}"#,
        );
        assert_eq!(out_dir["process"]["file"]["name"], "log");
        assert!(contract.validate_event(&out_dir).valid);

        // 2. Module Activity (1005) missing module/actor on sparse row must pass OCSF 1.10 contract
        let out_mod = compile_and_run(
            &vrl,
            r#"{"kind":"mod","ts":"2026-11-29T10:00:00Z","host":"node-01"}"#,
        );
        assert_eq!(out_mod["class_uid"], 1005);
        assert!(out_mod.get("actor").is_some());
        assert!(out_mod.get("module").is_some());
        assert!(contract.validate_event(&out_mod).valid);

        // 3. Partial-timestamp branch inherits hoisted `ts` when present and `_ref_ts` when absent
        let out_api_ts = compile_and_run(
            &vrl,
            r#"{"kind":"api","ts":"2026-11-29T10:00:00Z","user":"alice"}"#,
        );
        assert_eq!(out_api_ts["time"], 1795946400000_i64);
        let out_api_nots = compile_and_run(&vrl, r#"{"kind":"api","user":"alice"}"#);
        assert!(
            out_api_nots["time"].as_i64().unwrap_or(0) > 0,
            "partial-timestamp branch must fall back to positive ingest time"
        );
    }

    #[test]
    fn b_unmapped_strips_consumed_raw_paths_and_prunes_empty_parents() {
        let contract = OcsfContract::v1_10_0();
        let ir = OcsfParserIr {
            parser_name: "vercel_strip_test_ocsf".to_string(),
            source_type: "vercel_strip_test".to_string(),
            vendor_name: "Vercel".to_string(),
            product_name: "Vercel Edge".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "http".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Mapped {
                        source: TransformOp::Path {
                            segments: vec!["proxy".into(), "method".into()],
                        },
                        cases: BTreeMap::from([
                            ("get".into(), (3, "Get".into())),
                            ("post".into(), (6, "Post".into())),
                        ]),
                        default_id: 99,
                        default_name: "Other".into(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["timestamp".into()],
                        }),
                        format_hint: None,
                    }),
                    status: Some(StatusRule {
                        source: TransformOp::Path {
                            segments: vec!["proxy".into(), "statusCode".into()],
                        },
                        failure_values: vec!["403".into(), "500".into()],
                        success_values: vec!["200".into()],
                        emit_disposition: false,
                    }),
                    severity_source: Some(TransformOp::Path {
                        segments: vec!["level".into()],
                    }),
                    bindings: vec![
                        FieldBinding {
                            target_path: "metadata.original_event_uid".into(),
                            transform: TransformOp::Path {
                                segments: vec!["id".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["proxy".into(), "clientIp".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.http_method".into(),
                            transform: TransformOp::Uppercase {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["proxy".into(), "method".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_response.code".into(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["proxy".into(), "statusCode".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.hostname".into(),
                            transform: TransformOp::Path {
                                segments: vec!["host".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "message".into(),
                            transform: TransformOp::Path {
                                segments: vec!["message".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile vercel strip IR");

        // 1. Sample with both mapped + vendor-specific unmapped fields
        let sample_partial = r#"{"id":"vcl_post_1","timestamp":1732800000000,"level":"info","host":"app.example.com","message":"ok","deploymentId":"dpl_123","projectId":"prj_456","proxy":{"clientIp":"203.0.113.10","method":"POST","statusCode":200,"vercelCache":"MISS","wafAction":"log","wafRuleId":"waf_01"}}"#;
        let out = compile_and_run(&vrl, sample_partial);
        assert_eq!(out["metadata"]["original_event_uid"], "vcl_post_1");
        assert_eq!(out["src_endpoint"]["ip"], "203.0.113.10");
        assert_eq!(out["http_response"]["code"], 200);
        let unmapped = out["unmapped"].as_object().expect("vendor unmapped preserved");
        assert_eq!(unmapped.get("deploymentId").and_then(Value::as_str), Some("dpl_123"));
        assert_eq!(unmapped.get("projectId").and_then(Value::as_str), Some("prj_456"));
        assert!(unmapped.get("id").is_none(), "mapped `id` must be stripped");
        assert!(unmapped.get("timestamp").is_none(), "mapped `timestamp` must be stripped");
        assert!(unmapped.get("level").is_none(), "mapped `level` must be stripped");
        assert!(unmapped.get("host").is_none(), "mapped `host` must be stripped");
        assert!(unmapped.get("message").is_none(), "mapped `message` must be stripped");
        let u_proxy = unmapped["proxy"].as_object().expect("unmapped proxy keys preserved");
        assert_eq!(u_proxy.get("vercelCache").and_then(Value::as_str), Some("MISS"));
        assert_eq!(u_proxy.get("wafAction").and_then(Value::as_str), Some("log"));
        assert_eq!(u_proxy.get("wafRuleId").and_then(Value::as_str), Some("waf_01"));
        assert!(u_proxy.get("clientIp").is_none(), "mapped `proxy.clientIp` must be stripped");
        assert!(u_proxy.get("method").is_none(), "mapped `proxy.method` must be stripped");
        assert!(u_proxy.get("statusCode").is_none(), "mapped `proxy.statusCode` must be stripped");

        // 2. Sample where ALL fields (including all `proxy.*`) are consumed -> `.unmapped` omitted cleanly!
        let sample_full = r#"{"id":"vcl_post_2","timestamp":1732800001000,"level":"info","host":"app.example.com","message":"ok","proxy":{"clientIp":"203.0.113.11","method":"GET","statusCode":200}}"#;
        let out_full = compile_and_run(&vrl, sample_full);
        assert!(
            out_full.get("unmapped").is_none(),
            "fully mapped event must omit empty `.unmapped` (and prune emptied parent `proxy`): {out_full}"
        );
    }

    #[test]
    fn runtime_value_aware_duplicate_sibling_strip_removes_identical_and_preserves_distinct() {
        let contract = OcsfContract::v1_10_0();
        let bind = |target: &str, op: TransformOp| FieldBinding {
            target_path: target.to_string(),
            transform: op,
            omit_if_empty: true,
        };
        let path = |segs: &[&str]| TransformOp::Path {
            segments: segs.iter().map(|s| (*s).to_string()).collect(),
        };

        let ir = OcsfParserIr {
            parser_name: "sibling_dedup_ocsf".to_string(),
            source_type: "sibling_dedup".to_string(),
            vendor_name: "Vercel".to_string(),
            product_name: "Vercel Edge".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "http".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Mapped {
                        source: path(&["proxy", "method"]),
                        cases: BTreeMap::from([
                            ("get".into(), (3, "Get".into())),
                            ("post".into(), (6, "Post".into())),
                        ]),
                        default_id: 99,
                        default_name: "Other".into(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(path(&["proxy", "timestamp"])),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: Some(path(&["level"])),
                    bindings: vec![
                        bind("metadata.original_event_uid", path(&["id"])),
                        bind("message", path(&["message"])),
                        bind("dst_endpoint.hostname", path(&["host"])),
                        bind("http_request.url.hostname", path(&["host"])),
                        bind("http_request.url.path", path(&["path"])),
                        bind("http_request.url.scheme", path(&["proxy", "scheme"])),
                        bind("http_request.http_method", path(&["proxy", "method"])),
                        bind("http_request.user_agent", path(&["proxy", "userAgent", "0"])),
                        bind("http_request.referrer", path(&["proxy", "referer"])),
                        bind(
                            "http_response.code",
                            TransformOp::ToInt {
                                input: Box::new(path(&["proxy", "statusCode"])),
                            },
                        ),
                        bind(
                            "src_endpoint.ip",
                            TransformOp::IpGuard {
                                input: Box::new(path(&["proxy", "clientIp"])),
                            },
                        ),
                        bind(
                            "cloud.region",
                            TransformOp::Coalesce {
                                paths: vec![
                                    vec!["executionRegion".into()],
                                    vec!["proxy".into(), "region".into()],
                                ],
                            },
                        ),
                        bind(
                            "cloud.provider",
                            TransformOp::Constant {
                                value: Value::String("Vercel".into()),
                            },
                        ),
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile sibling dedup IR");

        // 1. Identical sibling copies (`timestamp`, `proxy.host`, `proxy.path`, `proxy.region`, `referrer`)
        //    MUST be stripped while distinct vendor keys (`deploymentId`, `proxy.vercelCache`) stay!
        let sample_dup = r#"{"id":"e1","message":"POST /api/login 200","timestamp":1732800000000,"host":"app.example.com","path":"/api/login","level":"info","executionRegion":"iad1","deploymentId":"dpl_01","referrer":"https://app.example.com/","proxy":{"timestamp":1732800000000,"method":"POST","scheme":"https","host":"app.example.com","path":"/api/login","userAgent":["Mozilla/5.0"],"statusCode":200,"clientIp":"203.0.113.10","region":"iad1","referer":"https://app.example.com/","vercelCache":"MISS"}}"#;
        let out_dup = compile_and_run(&vrl, sample_dup);
        assert_eq!(out_dup["cloud"]["region"], "iad1");
        let u_dup = out_dup["unmapped"].as_object().expect("vendor unmapped preserved");
        assert_eq!(u_dup.get("deploymentId").and_then(Value::as_str), Some("dpl_01"));
        assert!(u_dup.get("timestamp").is_none(), "duplicate top-level timestamp must be stripped: {u_dup:?}");
        assert!(u_dup.get("executionRegion").is_none(), "consumed executionRegion must be stripped: {u_dup:?}");
        assert!(u_dup.get("referrer").is_none(), "duplicate referrer must be stripped: {u_dup:?}");
        let u_proxy = u_dup["proxy"].as_object().expect("proxy.vercelCache preserved");
        assert_eq!(u_proxy.get("vercelCache").and_then(Value::as_str), Some("MISS"));
        assert!(u_proxy.get("host").is_none(), "duplicate proxy.host must be stripped: {u_proxy:?}");
        assert!(u_proxy.get("path").is_none(), "duplicate proxy.path must be stripped: {u_proxy:?}");
        assert!(u_proxy.get("region").is_none(), "duplicate proxy.region must be stripped: {u_proxy:?}");

        // 2. Safety invariant: differing sibling values (`proxy.host != host`, `proxy.region != executionRegion`)
        //    MUST be preserved in `.unmapped` (ZERO data loss)!
        let sample_diff = r#"{"id":"e2","message":"GET /api/data 200","timestamp":1732800001000,"host":"app.example.com","path":"/api/data","level":"info","executionRegion":"iad1","proxy":{"timestamp":1732800001000,"method":"GET","scheme":"https","host":"origin-edge.example.com","path":"/internal/data","userAgent":["curl/8.7"],"statusCode":200,"clientIp":"198.51.100.5","region":"sfo1","vercelCache":"HIT"}}"#;
        let out_diff = compile_and_run(&vrl, sample_diff);
        assert_eq!(out_diff["dst_endpoint"]["hostname"], "app.example.com");
        assert_eq!(out_diff["cloud"]["region"], "iad1");
        let u_diff_proxy = out_diff["unmapped"]["proxy"]
            .as_object()
            .expect("differing proxy siblings must be preserved");
        assert_eq!(
            u_diff_proxy.get("host").and_then(Value::as_str),
            Some("origin-edge.example.com"),
            "differing proxy.host MUST NOT be stripped"
        );
        assert_eq!(
            u_diff_proxy.get("path").and_then(Value::as_str),
            Some("/internal/data"),
            "differing proxy.path MUST NOT be stripped"
        );
        assert_eq!(
            u_diff_proxy.get("region").and_then(Value::as_str),
            Some("sfo1"),
            "differing proxy.region MUST NOT be stripped"
        );
        assert_eq!(
            u_diff_proxy.get("vercelCache").and_then(Value::as_str),
            Some("HIT")
        );

        // 3. Empty parent compaction: when all keys under `proxy` are either consumed or identical duplicates,
        //    `unmapped.proxy` MUST NOT remain as an empty `{}` object!
        let sample_compact = r#"{"id":"e3","message":"GET /ok 200","timestamp":1732800002000,"host":"app.example.com","path":"/ok","level":"info","proxy":{"timestamp":1732800002000,"method":"GET","scheme":"https","host":"app.example.com","path":"/ok","userAgent":["curl/8.7"],"statusCode":200,"clientIp":"198.51.100.6","region":"iad1"}}"#;
        let out_compact = compile_and_run(&vrl, sample_compact);
        assert_eq!(out_compact["cloud"]["region"], "iad1");
        assert!(
            out_compact.get("unmapped").is_none(),
            "all duplicate siblings removed -> empty proxy & empty unmapped must be compacted away: {out_compact}"
        );
    }

    fn compile_and_run_in_tz(
        vrl_src: &str,
        raw_message: &str,
        tz_name: &str,
        ref_timestamp: Option<&str>,
    ) -> Value {
        let fns = crate::verifier::safe_vrl_functions();
        let compiled = vrl::compiler::compile(vrl_src, &fns).unwrap_or_else(|diags| {
            let formatted = vrl::diagnostic::Formatter::new(vrl_src, diags).to_string();
            panic!("VRL 0.38 compile failed:\n{formatted}\n--- SOURCE ---\n{vrl_src}");
        });
        assert!(
            compiled.warnings.is_empty(),
            "VRL 0.38 emitted warnings:\n{}",
            vrl::diagnostic::Formatter::new(vrl_src, compiled.warnings)
        );
        let mut obj = BTreeMap::new();
        obj.insert(
            KeyString::from("message"),
            VrlValue::Bytes(raw_message.as_bytes().to_vec().into()),
        );
        if let Some(ts) = ref_timestamp {
            obj.insert(
                KeyString::from("timestamp"),
                VrlValue::Bytes(ts.as_bytes().to_vec().into()),
            );
        }
        let mut target = TargetValue {
            value: VrlValue::Object(obj),
            metadata: VrlValue::Object(BTreeMap::new()),
            secrets: Secrets::default(),
        };
        let mut runtime = VrlRuntime::default();
        let tz = TimeZone::parse(tz_name).expect("valid IANA timezone");
        runtime
            .resolve(&mut target, &compiled.program, &tz)
            .unwrap_or_else(|e| panic!("VRL runtime error: {e}\n--- SOURCE ---\n{vrl_src}"));
        serde_json::to_value(&target.value).expect("VrlValue -> serde_json::Value")
    }

    #[test]
    fn wrap_array_over_string_fields_compiles_without_e104_and_validates() {
        let contract = OcsfContract::global();
        let ir = OcsfParserIr {
            parser_name: "wrap_array_str_test_ocsf".to_string(),
            source_type: "wrap_array_str_test".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "Detector".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["kind".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "detection".to_string(),
                        match_values: vec!["detection".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 2004,
                        class_name: "Detection Finding".to_string(),
                        category_uid: 2,
                        category_name: "Findings".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Create".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "finding_info.uid".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["id".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "finding_info.title".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["title".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            // OptString -> WrapArray -> OptStringArray on `finding_info.types` (string[])
                            FieldBinding {
                                target_path: "finding_info.types".to_string(),
                                transform: TransformOp::WrapArray {
                                    input: Box::new(TransformOp::Lowercase {
                                        input: Box::new(TransformOp::Path {
                                            segments: vec!["category".to_string()],
                                        }),
                                    }),
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "security".to_string(),
                        match_values: vec!["security".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 2001,
                        class_name: "Security Finding".to_string(),
                        category_uid: 2,
                        category_name: "Findings".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Create".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["ts".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "finding.uid".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["id".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "finding.title".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["title".to_string()],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "state_id".to_string(),
                                transform: TransformOp::Constant {
                                    value: Value::Number(1.into()),
                                },
                                omit_if_empty: true,
                            },
                            // String literal -> WrapArray -> OptStringArray on `data_sources` (string[])
                            FieldBinding {
                                target_path: "data_sources".to_string(),
                                transform: TransformOp::WrapArray {
                                    input: Box::new(TransformOp::Constant {
                                        value: Value::String("edr_telemetry".to_string()),
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            // OptString (ToString) -> WrapArray -> OptStringArray on `finding.types` (string[])
                            FieldBinding {
                                target_path: "finding.types".to_string(),
                                transform: TransformOp::WrapArray {
                                    input: Box::new(TransformOp::ToString {
                                        input: Box::new(TransformOp::Path {
                                            segments: vec!["category".to_string()],
                                        }),
                                    }),
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, contract)
            .expect("compile IR using wrap_array on string arrays");
        // Must compile through production safe VRL compiler without E104!
        let safe = crate::verifier::compile_vrl_safe(&vrl)
            .expect("wrap_array on string fields must compile without E104");

        // 1. Detection Finding (2004): `finding_info.types` populated from OptString WrapArray
        let det_sample = r#"{"kind":"detection","id":"f-1","ts":"2026-07-15T12:00:00Z","title":"Suspicious PowerShell","category":"Malware"}"#;
        let out_det = crate::verifier::execute_vrl_on_sample(&safe, det_sample)
            .expect("execute wrap_array VRL on detection finding");
        assert_eq!(out_det["finding_info"]["types"], serde_json::json!(["malware"]));
        let val_det = contract.validate_event(&out_det);
        assert!(
            val_det.valid && val_det.errors.is_empty(),
            "OCSF 2004 validation failed: {:?}",
            val_det.errors
        );

        // 2. Security Finding (2001): `data_sources` (String literal WrapArray) & `finding.types` (ToString WrapArray)
        let sec_sample = r#"{"kind":"security","id":"f-2","ts":"2026-07-15T12:00:00Z","title":"Threat Intel Match","category":"C2"}"#;
        let out_sec = crate::verifier::execute_vrl_on_sample(&safe, sec_sample)
            .expect("execute wrap_array VRL on security finding");
        assert_eq!(out_sec["data_sources"], serde_json::json!(["edr_telemetry"]));
        assert_eq!(out_sec["finding"]["types"], serde_json::json!(["C2"]));
        let val_sec = contract.validate_event(&out_sec);
        assert!(
            val_sec.valid && val_sec.errors.is_empty(),
            "OCSF 2001 validation failed: {:?}",
            val_sec.errors
        );

        // 3. Empty/sentinel input is cleanly omitted rather than emitting `["-"]`
        let empty_cat = r#"{"kind":"detection","id":"f-3","ts":"2026-07-15T12:00:00Z","title":"No Category","category":"-"}"#;
        let out_empty = compile_and_run(&vrl, empty_cat);
        assert!(out_empty["finding_info"].get("types").is_none());
    }

    #[test]
    fn nested_objects_with_constant_metadata_and_all_constant_subobjects_are_preserved() {
        let contract = OcsfContract::global();

        // 1. Constant-only `metadata.log_name`
        let make_ir = |bindings: Vec<FieldBinding>| OcsfParserIr {
            parser_name: "const_obj_test_ocsf".to_string(),
            source_type: "const_obj_test".to_string(),
            vendor_name: "Ubiquiti".to_string(),
            product_name: "UniFi".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "http".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Connect".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings,
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let sample = r#"{"ts":"2026-07-15T12:00:00Z","src":"192.0.2.10"}"#;

        // Case A: constant-only `metadata.log_name`
        let ir_const_only = make_ir(vec![
            FieldBinding {
                target_path: "src_endpoint.ip".to_string(),
                transform: TransformOp::Path {
                    segments: vec!["src".to_string()],
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "metadata.log_name".to_string(),
                transform: TransformOp::Constant {
                    value: Value::String("unifi".to_string()),
                },
                omit_if_empty: true,
            },
        ]);
        let vrl_a = compile_ir_to_vrl_with_contract(&ir_const_only, contract).unwrap();
        let out_a = compile_and_run(&vrl_a, sample);
        assert_eq!(out_a["metadata"]["log_name"], "unifi");

        // Case B: constant `metadata.log_name` alongside absent optional dynamic `metadata.correlation_uid`
        // AND absent dynamic nested `metadata.product.version`
        let ir_mixed_meta = make_ir(vec![
            FieldBinding {
                target_path: "src_endpoint.ip".to_string(),
                transform: TransformOp::Path {
                    segments: vec!["src".to_string()],
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "metadata.log_name".to_string(),
                transform: TransformOp::Constant {
                    value: Value::String("unifi".to_string()),
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "metadata.correlation_uid".to_string(),
                transform: TransformOp::Path {
                    segments: vec!["missing_corr".to_string()],
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "metadata.product.version".to_string(),
                transform: TransformOp::Path {
                    segments: vec!["missing_fw_ver".to_string()],
                },
                omit_if_empty: true,
            },
        ]);
        let vrl_b = compile_ir_to_vrl_with_contract(&ir_mixed_meta, contract).unwrap();
        let out_b = compile_and_run(&vrl_b, sample);
        assert_eq!(
            out_b["metadata"]["log_name"], "unifi",
            "metadata.log_name must not be dropped when optional dynamic metadata.* fields are absent: {out_b}"
        );
        assert!(out_b["metadata"].get("correlation_uid").is_none());

        // Case C: all-constant nested sub-object (`http_request.http_method` + `http_request.url.scheme`)
        // alongside mixed constant+dynamic non-metadata object (`file.type_id` + absent `file.path`, which MUST still prune!)
        let ir_const_nested = make_ir(vec![
            FieldBinding {
                target_path: "src_endpoint.ip".to_string(),
                transform: TransformOp::Path {
                    segments: vec!["src".to_string()],
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "http_request.http_method".to_string(),
                transform: TransformOp::Constant {
                    value: Value::String("GET".to_string()),
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "http_request.url.scheme".to_string(),
                transform: TransformOp::Constant {
                    value: Value::String("https".to_string()),
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "http_request.url.path".to_string(),
                transform: TransformOp::Constant {
                    value: Value::String("/health".to_string()),
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "file.type_id".to_string(),
                transform: TransformOp::Constant {
                    value: Value::Number(1.into()),
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "file.path".to_string(),
                transform: TransformOp::Path {
                    segments: vec!["missing_file".to_string()],
                },
                omit_if_empty: true,
            },
        ]);
        let vrl_c = compile_ir_to_vrl_with_contract(&ir_const_nested, contract).unwrap();
        let out_c = compile_and_run(&vrl_c, sample);
        assert_eq!(out_c["http_request"]["http_method"], "GET");
        assert_eq!(out_c["http_request"]["url"]["scheme"], "https");
        assert_eq!(out_c["http_request"]["url"]["path"], "/health");
        assert!(
            out_c.get("file").is_none(),
            "mixed constant+dynamic non-metadata object must still prune when dynamic field is absent"
        );
    }

    #[test]
    fn zoneless_syslog_and_iso_timestamps_inherit_runtime_timezone() {
        let contract = OcsfContract::global();
        let ir = OcsfParserIr {
            parser_name: "tz_syslog_test_ocsf".to_string(),
            source_type: "tz_syslog_test".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "Syslog".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "default".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4001,
                    class_name: "Network Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Open".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![FieldBinding {
                        target_path: "src_endpoint.ip".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["src".to_string()],
                        },
                        omit_if_empty: true,
                    }],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile tz IR");

        // 1. Zone-less BSD syslog (EDT = UTC-4 in July): shifts by +4 hours under America/New_York
        let bsd_july = r#"{"ts":"Jul 15 08:00:00","src":"192.0.2.1"}"#;
        let ref_july = Some("2026-07-15T12:00:00Z");
        let utc_july = compile_and_run_in_tz(&vrl, bsd_july, "UTC", ref_july);
        let ny_july = compile_and_run_in_tz(&vrl, bsd_july, "America/New_York", ref_july);
        assert_eq!(utc_july["time"], 1_784_102_400_000_i64); // 2026-07-15T08:00:00Z
        assert_eq!(ny_july["time"], 1_784_116_800_000_i64); // 2026-07-15T12:00:00Z

        // 2. Year-boundary rollover under America/New_York:
        //    `_ref_ts` is 2026-01-01T01:00:00Z (= 2025-12-31 20:00:00 EST);
        //    BSD syslog "Dec 31 20:00:00" MUST resolve to 2026-01-01T01:00:00Z, NOT 2027!
        let bsd_nye = r#"{"ts":"Dec 31 20:00:00","src":"192.0.2.1"}"#;
        let ref_nye = Some("2026-01-01T01:00:00Z");
        let ny_nye = compile_and_run_in_tz(&vrl, bsd_nye, "America/New_York", ref_nye);
        assert_eq!(ny_nye["time"], 1_767_229_200_000_i64); // 2026-01-01T01:00:00Z

        // 3. Zone-less ISO timestamp (both space and `T`) inherits America/New_York (+4h in July)
        for iso in [
            r#"{"ts":"2026-07-15 08:00:00","src":"192.0.2.1"}"#,
            r#"{"ts":"2026-07-15T08:00:00","src":"192.0.2.1"}"#,
        ] {
            let out_utc = compile_and_run_in_tz(&vrl, iso, "UTC", ref_july);
            let out_ny = compile_and_run_in_tz(&vrl, iso, "America/New_York", ref_july);
            assert_eq!(out_utc["time"], 1_784_102_400_000_i64, "UTC failed for {iso}");
            assert_eq!(out_ny["time"], 1_784_116_800_000_i64, "NY failed for {iso}");
        }

        // 4. Explicit-offset / explicit-UTC timestamps MUST NEVER shift under America/New_York!
        for explicit in [
            r#"{"ts":"2026-07-15T08:00:00Z","src":"192.0.2.1"}"#,
            r#"{"ts":"2026-07-15 08:00:00Z","src":"192.0.2.1"}"#,
            r#"{"ts":"2026-07-15 08:00:00 UTC","src":"192.0.2.1"}"#,
            r#"{"ts":"2026-07-15T10:00:00+02:00","src":"192.0.2.1"}"#,
        ] {
            let out_ny = compile_and_run_in_tz(&vrl, explicit, "America/New_York", ref_july);
            assert_eq!(
                out_ny["time"], 1_784_102_400_000_i64,
                "explicit-zone timestamp was shifted under America/New_York: {explicit}"
            );
        }
    }

    #[test]
    fn compile_with_metrics_and_15_branch_golden_stratification() {
        let contract = OcsfContract::global();
        let mut branches = Vec::new();
        let mut grouped_goldens = Vec::new();
        let mut grouped_external = Vec::new();

        for idx in 0..15_usize {
            let event_type = format!("evt_{idx:02}");
            branches.push(BranchSpec {
                name: format!("branch_{idx:02}"),
                match_values: vec![event_type.clone()],
                match_conditions: Vec::new(),
                class_uid: 4001,
                class_name: "Network Activity".to_string(),
                category_uid: 4,
                category_name: "Network Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Open".to_string(),
                },
                time: Some(TransformOp::ParseTimestamp {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["ts".to_string()],
                    }),
                    format_hint: None,
                }),
                status: None,
                severity_source: None,
                bindings: vec![
                    FieldBinding {
                        target_path: "src_endpoint.ip".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["src".to_string()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "metadata.event_code".to_string(),
                        transform: TransformOp::Constant {
                            value: Value::String(event_type.clone()),
                        },
                        omit_if_empty: true,
                    },
                ],
                explicit_profiles: Vec::new(),
            });
            // 3 goldens per branch grouped sequentially -> 45 total
            for rep in 0..3_usize {
                let raw = format!(
                    r#"{{"type":"{event_type}","ts":"2026-07-15T12:{idx:02}:{rep:02}Z","src":"192.0.2.{}"}}"#,
                    100 + idx * 3 + rep
                );
                grouped_external.push(raw.clone());
                grouped_goldens.push(GoldenSample {
                    raw,
                    expect_class_uid: 4001,
                    expect_activity_id: Some(1),
                });
            }
        }

        let ir = OcsfParserIr {
            parser_name: "multi_branch_15_ocsf".to_string(),
            source_type: "multi_branch_15".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "MultiBranch".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["type".to_string()]),
                discriminator_normalize: None,
                branches,
            },
            golden_samples: grouped_goldens,
        };

        // 1. Metrics telemetry (#4c)
        let metrics = compile_ir_to_vrl_with_metrics(&ir, contract).expect("compile with metrics");
        assert_eq!(metrics.vrl_bytes, metrics.vrl.len());
        assert_eq!(metrics.vrl_byte_limit, crate::verifier::MAX_SAFE_VRL_SOURCE_BYTES);
        assert!(metrics.framing_vrl_bytes > 0);
        assert_eq!(metrics.branch_vrl_bytes.len(), 15);
        for (idx, b) in metrics.branch_vrl_bytes.iter().enumerate() {
            assert_eq!(b.name, format!("branch_{idx:02}"));
            assert_eq!(b.class_uid, 4001);
            assert!(b.bytes > 0);
        }

        // 2. Round-robin stratification (#3b) from 45 embedded grouped goldens with cap = 15
        let yaml_with_45 = render_parser_yaml(&ir, &metrics.vrl).expect("render yaml");
        let cap = recommended_embedded_golden_cap(ir.router.branches.len());
        assert_eq!(cap, 15);
        let embedded_yaml =
            embed_sanitized_golden_samples_in_yaml(&yaml_with_45, &[], cap).expect("embed stratified");
        let parsed_embedded = crate::cegis::parse_parser_yaml(&embedded_yaml).expect("parse yaml");
        assert_eq!(parsed_embedded.golden_samples.len(), 15);

        // Verify ALL 15 branches are exercised by the 15 retained goldens!
        let marker_vrl = compile_ir_to_vrl_with_branch_markers(&ir, contract).unwrap();
        let marker_compiled = crate::verifier::compile_vrl_safe(&marker_vrl).unwrap();
        let mut hit_branches = BTreeSet::new();
        for g in &parsed_embedded.golden_samples {
            let out =
                crate::verifier::execute_vrl_on_sample(&marker_compiled, &g.raw).unwrap();
            let b = out[BRANCH_MARKER_KEY].as_u64().expect("branch marker") as usize;
            hit_branches.insert(b);
        }
        assert_eq!(
            hit_branches.len(),
            15,
            "round-robin stratification must cover all 15 branches, hit={hit_branches:?}"
        );

        // 3. Also verify deriving from 45 external samples when YAML has no embedded samples
        let mut ir_no_goldens = ir.clone();
        ir_no_goldens.golden_samples.clear();
        let yaml_empty = render_parser_yaml(&ir_no_goldens, &metrics.vrl).unwrap();
        let embedded_from_ext =
            embed_sanitized_golden_samples_in_yaml(&yaml_empty, &grouped_external, cap)
                .expect("embed from external");
        let parsed_ext = crate::cegis::parse_parser_yaml(&embedded_from_ext).unwrap();
        assert_eq!(parsed_ext.golden_samples.len(), 15);
        let mut hit_ext = BTreeSet::new();
        for g in &parsed_ext.golden_samples {
            let out =
                crate::verifier::execute_vrl_on_sample(&marker_compiled, &g.raw).unwrap();
            hit_ext.insert(out[BRANCH_MARKER_KEY].as_u64().unwrap() as usize);
        }
        assert_eq!(hit_ext.len(), 15);
    }

    #[test]
    fn nan_6256_compiler_guards_risk_score_strictly_positive_in_ir_and_native_ocsf() {
        let contract = OcsfContract::global();
        let ir = OcsfParserIr {
            parser_name: "edr_risk_guard_ocsf".to_string(),
            source_type: "edr_risk_guard".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "EDR".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "finding".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 2004,
                    class_name: "Detection Finding".to_string(),
                    category_uid: 2,
                    category_name: "Findings".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Create".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "finding_info.uid".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["id".to_string()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "finding_info.title".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["title".to_string()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "risk_score".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["risk_score".to_string()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile risk guard IR");
        let compiled = crate::verifier::compile_vrl_safe(&vrl).expect("vrl compiles");

        for (raw, expected) in [
            (r#"{"ts":"2026-12-27T19:00:00Z","id":"f1","title":"Zero int","risk_score":0}"#, None),
            (r#"{"ts":"2026-12-27T19:00:00Z","id":"f2","title":"Zero str","risk_score":"0"}"#, None),
            (r#"{"ts":"2026-12-27T19:00:00Z","id":"f3","title":"Neg int","risk_score":-12}"#, None),
            (r#"{"ts":"2026-12-27T19:00:00Z","id":"f4","title":"Zero float","risk_score":0.4}"#, None),
            (r#"{"ts":"2026-12-27T19:00:00Z","id":"f5","title":"Positive int","risk_score":85}"#, Some(85)),
            (r#"{"ts":"2026-12-27T19:00:00Z","id":"f6","title":"Positive str","risk_score":"72"}"#, Some(72)),
        ] {
            let out = crate::verifier::execute_vrl_on_sample(&compiled, raw).unwrap();
            assert_eq!(
                out.get("risk_score").and_then(|v| v.as_i64()),
                expected,
                "unexpected risk_score for input {raw}: {out}"
            );
        }

        // Also verify native OCSF passthrough VRL strips `risk_score <= 0` / null, coerces
        // positive numeric strings (`"75"` -> `75`), scrubs nested `osint[].risk_score <= 0`,
        // and preserves positive scores & `unmapped.risk_score`.
        let native_samples = vec![
            r#"{"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":1798398000000,"metadata":{"version":"1.5.0","product":{"name":"NativeEDR","vendor_name":"Acme"}},"finding_info":{"uid":"n1","title":"Zero risk"},"risk_score":0,"osint":[{"value":"1.2.3.4","type_id":1,"risk_score":0},{"value":"5.6.7.8","type_id":1,"risk_score":60}],"unmapped":{"risk_score":0}}"#.to_string(),
            r#"{"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":1798398060000,"metadata":{"version":"1.5.0","product":{"name":"NativeEDR","vendor_name":"Acme"}},"finding_info":{"uid":"n2","title":"Real risk"},"risk_score":85}"#.to_string(),
            r#"{"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":1798398120000,"metadata":{"version":"1.5.0","product":{"name":"NativeEDR","vendor_name":"Acme"}},"finding_info":{"uid":"n3","title":"String positive risk"},"risk_score":"75"}"#.to_string(),
            r#"{"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":1798398180000,"metadata":{"version":"1.5.0","product":{"name":"NativeEDR","vendor_name":"Acme"}},"finding_info":{"uid":"n4","title":"String zero risk"},"risk_score":"0"}"#.to_string(),
            r#"{"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":1798398240000,"metadata":{"version":"1.5.0","product":{"name":"NativeEDR","vendor_name":"Acme"}},"finding_info":{"uid":"n5","title":"Null risk"},"risk_score":null}"#.to_string(),
        ];
        let native_ir = crate::native_ocsf::build_native_ocsf_passthrough_ir(
            &native_samples,
            Some("native_edr"),
            contract,
        );
        let native_vrl =
            compile_ir_to_vrl_with_contract(&native_ir, contract).expect("compile native ocsf vrl");
        assert!(
            native_vrl.contains("[native-ocsf]"),
            "expected native OCSF passthrough compiler path"
        );
        let native_compiled =
            crate::verifier::compile_vrl_safe(&native_vrl).expect("native ocsf vrl compiles");
        let n_zero =
            crate::verifier::execute_vrl_on_sample(&native_compiled, &native_samples[0])
                .unwrap();
        let n_pos =
            crate::verifier::execute_vrl_on_sample(&native_compiled, &native_samples[1])
                .unwrap();
        let n_str_pos =
            crate::verifier::execute_vrl_on_sample(&native_compiled, &native_samples[2])
                .unwrap();
        let n_str_zero =
            crate::verifier::execute_vrl_on_sample(&native_compiled, &native_samples[3])
                .unwrap();
        let n_null =
            crate::verifier::execute_vrl_on_sample(&native_compiled, &native_samples[4])
                .unwrap();
        assert!(
            n_zero.get("risk_score").is_none(),
            "native OCSF passthrough must strip risk_score=0: {n_zero}"
        );
        assert!(
            n_zero["osint"][0].get("risk_score").is_none(),
            "native OCSF passthrough must strip nested osint[].risk_score=0: {n_zero}"
        );
        assert_eq!(
            n_zero["osint"][1].get("risk_score").and_then(|v| v.as_i64()),
            Some(60),
            "native OCSF passthrough must preserve positive osint[].risk_score=60: {n_zero}"
        );
        assert_eq!(
            n_zero["unmapped"].get("risk_score").and_then(|v| v.as_i64()),
            Some(0),
            "native OCSF passthrough must preserve raw unmapped.risk_score=0: {n_zero}"
        );
        assert_eq!(
            n_pos.get("risk_score").and_then(|v| v.as_i64()),
            Some(85),
            "native OCSF passthrough must preserve risk_score=85: {n_pos}"
        );
        assert_eq!(
            n_str_pos.get("risk_score").and_then(|v| v.as_i64()),
            Some(75),
            "native OCSF passthrough must coerce stringified risk_score=\"75\" to 75: {n_str_pos}"
        );
        assert!(
            n_str_zero.get("risk_score").is_none(),
            "native OCSF passthrough must strip stringified risk_score=\"0\": {n_str_zero}"
        );
        assert!(
            n_null.get("risk_score").is_none(),
            "native OCSF passthrough must strip null risk_score: {n_null}"
        );
    }
}

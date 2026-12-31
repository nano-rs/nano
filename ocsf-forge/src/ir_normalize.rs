// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic IR normalization and desugaring pass executed BEFORE static validation
//! (`OcsfParserIr::validate_static`) and VRL 0.38 lowering (`vrl_compiler`).
//!
//! Eliminates split-brain LLM workarounds across `vrl_compiler.rs` and `cegis.rs` by:
//! 1. Enforcing safe `[a-z0-9_-]` parser/source slugs so `/api/parsers/forge/promote` never rejects
//!    title-cased or punctuated LLM names.
//! 2. Canonicalizing branch `class_name`, `category_uid`, `category_name`, and non-99 `activity_name`
//!    directly from the active [`OcsfContract`].
//! 3. Stripping `[0]` array index suffixes (`evidences[0].file.path` -> `evidences.file.path`) and
//!    rewriting known safe OCSF attribute aliases (`file.hash` -> `file.hashes`, `module.name` -> `module.file.name`).
//! 4. Desugaring single-element `TransformOp::Object` / `TransformOp::ObjectArray` trees (including
//!    nested `Object`-in-`ObjectArray`, `ObjectArray`-in-`ObjectArray`, and dotted keys) into flat
//!    canonical [`FieldBinding`]s so 99% of object and array-of-object construction flows through
//!    the single contract-driven `TargetNode` compiler.

use crate::contract::{ContractFieldType, OcsfContract};
use crate::ir::{ActivityRule, BranchSpec, FieldBinding, OcsfParserIr, TransformOp};
use std::collections::{BTreeMap, BTreeSet};

/// Whether `s` is already a safe lowercase slug matching `[a-z0-9_-]+` (max 128 chars).
pub fn is_valid_parser_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Normalize an arbitrary string (e.g. `"SentinelFang Detection Finding Parser (v1)"`) into a
/// safe lowercase `[a-z0-9_-]` slug bounded to 96 characters.
pub fn sanitize_parser_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(96));
    let mut prev_sep = true;
    for ch in raw.chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_ascii_lowercase() || low.is_ascii_digit() {
            out.push(low);
            prev_sep = false;
        } else if (low == '_' || low == '-' || low.is_ascii_whitespace() || low == '.' || low == '/')
            && !prev_sep
        {
            out.push('_');
            prev_sep = true;
        }
        if out.len() >= 96 {
            break;
        }
    }
    out.trim_matches('_').to_string()
}

/// Guarantee `ir.parser_name` and `ir.source_type` are always safe lowercase `[a-z0-9_-]` slugs
/// accepted by `render_parser_yaml` and `/api/parsers/forge/promote`.
pub fn normalize_forged_identity(ir: &mut OcsfParserIr, source_hint: Option<&str>) {
    let hint_slug = source_hint
        .map(sanitize_parser_slug)
        .filter(|s| !s.is_empty());

    // When the caller provided an explicit source hint (e.g. custom log source `broad`),
    // ALWAYS anchor `ir.source_type` to that slug so an LLM emitting a generic wire-format
    // name like `"syslog"` or `"apache"` can never collide with a global built-in parser's
    // `match_values` during promotion.
    if let Some(ref hint) = hint_slug {
        ir.source_type = hint.clone();
    } else if !is_valid_parser_slug(&ir.source_type) {
        let fallback = {
            let s = sanitize_parser_slug(&ir.source_type);
            (!s.is_empty()).then_some(s)
        }
        .or_else(|| {
            let s = sanitize_parser_slug(&ir.parser_name);
            let trimmed = s.strip_suffix("_ocsf").unwrap_or(&s).to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        })
        .unwrap_or_else(|| "custom_source".to_string());
        ir.source_type = fallback;
    }

    if !is_valid_parser_slug(&ir.parser_name) {
        let base = hint_slug
            .or_else(|| {
                let s = sanitize_parser_slug(&ir.parser_name);
                (!s.is_empty()).then_some(s)
            })
            .unwrap_or_else(|| ir.source_type.clone());
        ir.parser_name = if base.ends_with("_ocsf") {
            base
        } else {
            format!("{base}_ocsf")
        };
    }
}

/// Strip `[0]`, `[1]`, etc. array index suffixes from dotted OCSF attribute paths
/// (e.g. `evidences[0].file.hashes[0].value` -> `evidences.file.hashes.value`).
pub fn strip_target_path_brackets(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for seg in path.trim().split('.') {
        let clean = match seg.find('[') {
            Some(pos) if seg.ends_with(']') => &seg[..pos],
            _ => seg,
        };
        if clean.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(clean);
    }
    out
}

/// Canonicalize common LLM alias target paths when the exact path doesn't exist in `contract`.
fn canonicalize_alias_path(contract: &OcsfContract, class_uid: u32, path: &str) -> String {
    if path.starts_with("unmapped.") || contract.attribute_exists(class_uid, path) {
        return path.to_string();
    }
    let candidate = match path {
        "file.hash" => Some("file.hashes".to_string()),
        "process.file.hash" => Some("process.file.hashes".to_string()),
        "evidences.file.hash" => Some("evidences.file.hashes".to_string()),
        "module.name" => Some("module.file.name".to_string()),
        "module.path" => Some("module.file.path".to_string()),
        _ if path.ends_with(".file.hash") => Some(format!("{path}es")),
        _ if path.ends_with(".hash") => {
            let plural = format!("{path}es");
            if contract.attribute_exists(class_uid, &plural) {
                Some(plural)
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(c) = candidate {
        if contract.attribute_exists(class_uid, &c) {
            return c;
        }
    }
    path.to_string()
}

/// Recursively flatten a single-element `TransformOp::Object` / `TransformOp::ObjectArray` tree
/// into flat canonical `FieldBinding`s rooted at `prefix`.
///
/// Only called when `fields` is non-empty and every leaf key produces a valid target path.
fn flatten_object_fields(
    contract: &OcsfContract,
    class_uid: u32,
    prefix: &str,
    fields: &BTreeMap<String, TransformOp>,
    omit_if_empty: bool,
    out: &mut Vec<FieldBinding>,
) {
    for (raw_key, sub_op) in fields {
        let clean_key = strip_target_path_brackets(raw_key);
        if clean_key.is_empty() {
            continue;
        }
        let joined = if prefix.is_empty() {
            clean_key
        } else {
            format!("{prefix}.{clean_key}")
        };
        let canon = canonicalize_alias_path(contract, class_uid, &joined);

        match sub_op {
            TransformOp::Object {
                fields: inner_fields,
            }
            | TransformOp::ObjectArray {
                fields: inner_fields,
            } if !inner_fields.is_empty() => {
                // Only flatten into nested paths if the target is an OCSF object (or array of
                // objects) defined in the contract — leave open-ended `json_t` / `unmapped` intact.
                let is_contract_obj = contract
                    .resolve_path_info(class_uid, &canon)
                    .is_some_and(|info| info.field_type == ContractFieldType::Object);
                if is_contract_obj {
                    flatten_object_fields(
                        contract,
                        class_uid,
                        &canon,
                        inner_fields,
                        omit_if_empty,
                        out,
                    );
                } else {
                    out.push(FieldBinding {
                        target_path: canon,
                        transform: sub_op.clone(),
                        omit_if_empty,
                    });
                }
            }
            _ => {
                out.push(FieldBinding {
                    target_path: canon,
                    transform: sub_op.clone(),
                    omit_if_empty,
                });
            }
        }
    }
}

/// Normalize wildcard bracket notation (`arr[]`, `arr[*]`, `[]`, `[*]`) inside source path
/// segments into explicit `"*"` wildcard segments so both LLM-emitted and offline wildcard
/// projections lower identically through `vrl_compiler::emit_wildcard_path_get`.
fn normalize_source_path_segments(segments: &mut Vec<String>) {
    let mut out = Vec::with_capacity(segments.len());
    for seg in segments.drain(..) {
        if seg == "[]" || seg == "[*]" {
            out.push("*".to_string());
        } else if let Some(prefix) = seg.strip_suffix("[]").or_else(|| seg.strip_suffix("[*]")) {
            if !prefix.is_empty() {
                out.push(prefix.to_string());
            }
            out.push("*".to_string());
        } else {
            out.push(seg);
        }
    }
    *segments = out;
}

fn normalize_source_op_wildcards(op: &mut TransformOp) {
    match op {
        TransformOp::Path { segments } => normalize_source_path_segments(segments),
        TransformOp::Coalesce { paths } => {
            for p in paths {
                normalize_source_path_segments(p);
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
        | TransformOp::HashEntryArray { input, .. } => normalize_source_op_wildcards(input),
        TransformOp::Concat { parts, .. } => {
            for part in parts {
                normalize_source_op_wildcards(part);
            }
        }
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            for sub in fields.values_mut() {
                normalize_source_op_wildcards(sub);
            }
        }
        TransformOp::Constant { .. } | TransformOp::KvArrayLookup { .. } => {}
    }
}

fn is_proxy_target_path(tp: &str) -> bool {
    tp == "proxy_endpoint"
        || tp.starts_with("proxy_endpoint.")
        || tp == "proxy_http_request"
        || tp.starts_with("proxy_http_request.")
        || tp == "proxy_http_response"
        || tp.starts_with("proxy_http_response.")
        || tp == "proxy_connection_info"
        || tp.starts_with("proxy_connection_info.")
}

fn collect_normalized_source_keys(op: &TransformOp, out: &mut BTreeSet<String>) {
    for segs in op.all_source_paths() {
        let mut parts: Vec<String> = Vec::with_capacity(segs.len());
        for seg in segs {
            for dot_part in seg.split('.').filter(|s| !s.is_empty()) {
                let mut rest = dot_part;
                while let Some(open) = rest.find('[') {
                    let head = &rest[..open];
                    if !head.is_empty() {
                        parts.push(head.to_ascii_lowercase());
                    }
                    if let Some(close_rel) = rest[open + 1..].find(']') {
                        let inner = &rest[open + 1..open + 1 + close_rel];
                        if inner.is_empty() || inner == "*" {
                            parts.push("*".to_string());
                        } else {
                            parts.push(inner.to_ascii_lowercase());
                        }
                        rest = &rest[open + 1 + close_rel + 1..];
                    } else {
                        parts.push(rest[open..].to_ascii_lowercase());
                        rest = "";
                        break;
                    }
                }
                if !rest.is_empty() {
                    parts.push(rest.to_ascii_lowercase());
                }
            }
        }
        if parts.is_empty() {
            continue;
        }
        out.insert(parts.join("."));
        if parts.len() >= 2
            && parts
                .last()
                .is_some_and(|l| l == "*" || l.bytes().all(|b| b.is_ascii_digit()))
        {
            out.insert(parts[..parts.len() - 1].join("."));
        }
    }
}

fn is_distinct_forward_proxy_leaf(src_key: &str) -> bool {
    let leaf = src_key.rsplit('.').next().unwrap_or("");
    matches!(
        leaf,
        "proxy_ip"
            | "proxyip"
            | "srcpostnat"
            | "src_post_nat"
            | "clientpublicip"
            | "client_public_ip"
            | "nat_ip"
            | "natip"
            | "src_nat_ip"
            | "xlatesrc"
            | "relay_ip"
            | "relayip"
    )
}

fn infer_cloud_provider_label(vendor_name: &str, product_name: &str, source_type: &str) -> String {
    let is_generic = |s: &str| {
        let t = s.trim();
        t.is_empty()
            || t.eq_ignore_ascii_case("unknown")
            || t.eq_ignore_ascii_case("autoocsf")
            || t.eq_ignore_ascii_case("custom")
            || t.eq_ignore_ascii_case("auto_custom")
            || t.eq_ignore_ascii_case("custom_source")
    };
    if !is_generic(vendor_name) {
        return vendor_name.trim().to_string();
    }
    if !is_generic(product_name) {
        return product_name.trim().to_string();
    }
    if !is_generic(source_type) {
        let head = source_type
            .trim()
            .split(['_', '-'])
            .next()
            .unwrap_or("")
            .trim();
        if !head.is_empty() {
            let mut chars = head.chars();
            if let Some(first) = chars.next() {
                return format!("{}{}", first.to_ascii_uppercase(), chars.as_str());
            }
        }
    }
    "Unknown".to_string()
}

/// Prune reverse-proxy duplication on HTTP (`4002`) / Network (`4001`) branches for ALL IRs
/// (both LLM-synthesized and deterministic):
/// 1. When `proxy_endpoint.ip` shares raw source paths with `src_endpoint.ip`, or
///    `proxy_http_request.*` / `proxy_http_response.*` share raw source paths with
///    `http_request.*` / `http_response.*` (or sibling `proxy.*` reverse-proxy envelope keys),
///    prune the duplicate `proxy_*` bindings.
/// 2. If `proxy_endpoint.location.region` is the only remaining `proxy_endpoint.*` binding
///    (and `cloud.region` is not already bound), re-target it cleanly to `cloud.region`
///    (ensuring `cloud.provider` so the OCSF `cloud` object guard keeps it intact).
/// 3. Drop `"network_proxy"` from `explicit_profiles` when no `proxy_*` bindings remain.
/// Drop directionally inverted `traffic.bytes_in` / `traffic.bytes_out` bindings produced by LLM
/// over-mapping (for example binding `proxy.responseSize` to BOTH `traffic.bytes_out` and
/// `traffic.bytes_in`).
///
/// Only prunes when EVERY source key referenced by the binding unambiguously names the opposite
/// traffic direction (`response*` / `*bytes_out*` / `*sent*` / `*tx*` / `sc_bytes` bound to
/// `traffic.bytes_in`, or `request*` / `*bytes_in*` / `*recv*` / `*received*` / `*rx*` / `cs_bytes`
/// bound to `traffic.bytes_out`).
fn prune_inverted_traffic_byte_bindings(branch: &mut BranchSpec) {
    let is_outbound_key = |raw: &str| -> bool {
        let leaf = raw.rsplit('.').next().unwrap_or(raw);
        let k = leaf.to_ascii_lowercase().replace(['_', '-'], "");
        k.contains("responsesize")
            || k.contains("responsebytes")
            || k.contains("responselength")
            || k.contains("bytesout")
            || k.contains("outbytes")
            || k.contains("bytessent")
            || k.contains("sentbytes")
            || k.contains("txbytes")
            || k.contains("bytestx")
            || k == "scbytes"
    };
    let is_inbound_key = |raw: &str| -> bool {
        let leaf = raw.rsplit('.').next().unwrap_or(raw);
        let k = leaf.to_ascii_lowercase().replace(['_', '-'], "");
        k.contains("requestsize")
            || k.contains("requestbytes")
            || k.contains("requestlength")
            || k.contains("bytesin")
            || k.contains("inbytes")
            || k.contains("bytesrecv")
            || k.contains("recvbytes")
            || k.contains("bytesreceived")
            || k.contains("receivedbytes")
            || k.contains("rxbytes")
            || k.contains("bytesrx")
            || k == "csbytes"
    };

    branch.bindings.retain(|b| {
        let mut srcs = BTreeSet::new();
        collect_normalized_source_keys(&b.transform, &mut srcs);
        if srcs.is_empty() {
            return true;
        }
        if b.target_path == "traffic.bytes_in" && srcs.iter().all(|k| is_outbound_key(k)) {
            return false;
        }
        if b.target_path == "traffic.bytes_out" && srcs.iter().all(|k| is_inbound_key(k)) {
            return false;
        }
        true
    });
}

fn prune_redundant_proxy_bindings(
    branch: &mut BranchSpec,
    contract: &OcsfContract,
    vendor_name: &str,
    product_name: &str,
    source_type: &str,
) {
    if branch.class_uid != 4001 && branch.class_uid != 4002 {
        return;
    }
    if !branch
        .bindings
        .iter()
        .any(|b| is_proxy_target_path(&b.target_path))
    {
        return;
    }

    let mut primary_sources = BTreeSet::new();
    let mut src_ip_sources = BTreeSet::new();
    let mut http_req_sources = BTreeSet::new();
    let mut http_resp_sources = BTreeSet::new();
    let mut primary_has_host = false;

    for b in &branch.bindings {
        if is_proxy_target_path(&b.target_path) {
            continue;
        }
        collect_normalized_source_keys(&b.transform, &mut primary_sources);
        if b.target_path == "src_endpoint.ip" {
            collect_normalized_source_keys(&b.transform, &mut src_ip_sources);
        } else if b.target_path.starts_with("http_request.") {
            collect_normalized_source_keys(&b.transform, &mut http_req_sources);
        } else if b.target_path.starts_with("http_response.") {
            collect_normalized_source_keys(&b.transform, &mut http_resp_sources);
        }
        if matches!(
            b.target_path.as_str(),
            "dst_endpoint.hostname" | "http_request.url.hostname"
        ) {
            primary_has_host = true;
        }
    }
    if let Some(t) = &branch.time {
        collect_normalized_source_keys(t, &mut primary_sources);
    }
    if let Some(st) = &branch.status {
        collect_normalized_source_keys(&st.source, &mut primary_sources);
        if branch.class_uid == 4002 {
            collect_normalized_source_keys(&st.source, &mut http_resp_sources);
        }
    }
    if let Some(sev) = &branch.severity_source {
        collect_normalized_source_keys(sev, &mut primary_sources);
    }
    if let ActivityRule::Mapped { source, .. } = &branch.activity {
        collect_normalized_source_keys(source, &mut primary_sources);
        if branch.class_uid == 4002 {
            collect_normalized_source_keys(source, &mut http_req_sources);
        }
    }

    let mut proxy_ip_duped = false;
    let mut proxy_http_req_duped = false;
    let mut proxy_http_resp_duped = false;
    for b in &branch.bindings {
        if !is_proxy_target_path(&b.target_path) {
            continue;
        }
        let mut srcs = BTreeSet::new();
        collect_normalized_source_keys(&b.transform, &mut srcs);
        if b.target_path == "proxy_endpoint.ip"
            && srcs
                .iter()
                .any(|s| src_ip_sources.contains(s) || primary_sources.contains(s))
        {
            proxy_ip_duped = true;
        } else if b.target_path.starts_with("proxy_http_request.")
            && srcs
                .iter()
                .any(|s| http_req_sources.contains(s) || primary_sources.contains(s))
        {
            proxy_http_req_duped = true;
        } else if b.target_path.starts_with("proxy_http_response.")
            && srcs
                .iter()
                .any(|s| http_resp_sources.contains(s) || primary_sources.contains(s))
        {
            proxy_http_resp_duped = true;
        }
    }

    let has_reverse_proxy_envelope = primary_sources.iter().any(|s| s.starts_with("proxy."));
    let any_proxy_duped = proxy_ip_duped || proxy_http_req_duped || proxy_http_resp_duped;

    branch.bindings.retain(|b| {
        if !is_proxy_target_path(&b.target_path) {
            return true;
        }
        let mut srcs = BTreeSet::new();
        collect_normalized_source_keys(&b.transform, &mut srcs);

        // Defer `proxy_endpoint.location.region` to the re-target pass below unless its source
        // is already bound to a primary target (e.g. `cloud.region`).
        if b.target_path == "proxy_endpoint.location.region" {
            return !srcs.iter().any(|s| primary_sources.contains(s));
        }

        // 1. Direct overlap with any primary binding's raw source path.
        if srcs.iter().any(|s| primary_sources.contains(s)) {
            return false;
        }

        // 2. Reverse-proxy `proxy.*` envelope sibling (excluding genuine NAT/forward-proxy IPs).
        if has_reverse_proxy_envelope
            && srcs
                .iter()
                .any(|s| s.starts_with("proxy.") && !is_distinct_forward_proxy_leaf(s))
        {
            return false;
        }

        // 3. Companion proxy_http_* / proxy_endpoint.hostname siblings when reverse-proxy
        //    duplication was detected on the branch (e.g. LLM mapped `host` -> `dst_endpoint`
        //    AND `proxy.host` -> `proxy_endpoint.hostname` / `proxy_http_request.url.hostname`).
        if any_proxy_duped {
            let from_proxy_ns = srcs
                .iter()
                .any(|s| s.starts_with("proxy.") && !is_distinct_forward_proxy_leaf(s));
            if from_proxy_ns
                && (b.target_path.starts_with("proxy_http_request.")
                    || b.target_path.starts_with("proxy_http_response.")
                    || b.target_path.starts_with("proxy_endpoint.")
                    || b.target_path.starts_with("proxy_connection_info."))
            {
                return false;
            }
            if b.target_path == "proxy_endpoint.hostname"
                && primary_has_host
                && srcs.iter().any(|s| s == "host" || s.ends_with(".host"))
            {
                return false;
            }
        }

        true
    });

    // Re-target lone `proxy_endpoint.location.region` -> `cloud.region` when no other
    // `proxy_endpoint.*` identifier remains after pruning duplicate `proxy_endpoint.*` fields.
    let remaining_other_proxy_ep = branch
        .bindings
        .iter()
        .any(|b| b.target_path.starts_with("proxy_endpoint.") && b.target_path != "proxy_endpoint.location.region");

    if !remaining_other_proxy_ep {
        let has_cloud_region = branch
            .bindings
            .iter()
            .any(|b| b.target_path == "cloud.region");
        let can_target_cloud_region = contract.attribute_exists(branch.class_uid, "cloud.region");
        let mut retargeted_cloud_region = false;

        if !has_cloud_region && can_target_cloud_region {
            for b in &mut branch.bindings {
                if b.target_path == "proxy_endpoint.location.region" {
                    b.target_path = "cloud.region".to_string();
                    retargeted_cloud_region = true;
                    break;
                }
            }
        }
        // Drop any leftover/orphaned `proxy_endpoint.location.region` (cannot satisfy `network_proxy`
        // `at_least_one` identifier constraint without a `proxy_endpoint` identifier).
        branch
            .bindings
            .retain(|b| b.target_path != "proxy_endpoint.location.region");

        if retargeted_cloud_region
            && !branch
                .bindings
                .iter()
                .any(|b| b.target_path == "cloud.provider")
            && contract.attribute_exists(branch.class_uid, "cloud.provider")
        {
            let prov = infer_cloud_provider_label(vendor_name, product_name, source_type);
            branch.bindings.push(FieldBinding {
                target_path: "cloud.provider".to_string(),
                transform: TransformOp::Constant {
                    value: serde_json::Value::String(prov),
                },
                omit_if_empty: true,
            });
        }
    }

    let has_any_proxy_target = branch
        .bindings
        .iter()
        .any(|b| is_proxy_target_path(&b.target_path));
    if !has_any_proxy_target {
        branch.explicit_profiles.retain(|p| p != "network_proxy");
    }
}

fn normalize_branch(
    branch: &mut BranchSpec,
    contract: &OcsfContract,
    vendor_name: &str,
    product_name: &str,
    source_type: &str,
) {
    // 1. Canonicalize class/category metadata directly from active OcsfContract.
    if let Some((class_name, category_uid, category_name)) =
        contract.class_metadata(branch.class_uid)
    {
        branch.class_name = class_name;
        branch.category_uid = category_uid;
        branch.category_name = category_name;
    }

    // 2. Canonicalize non-99 activity_name captions from OcsfContract.
    match &mut branch.activity {
        ActivityRule::Constant {
            activity_id,
            activity_name,
        } => {
            if *activity_id != 99 {
                if let Some(canon) = contract.activity_enum_name(branch.class_uid, *activity_id) {
                    *activity_name = canon;
                }
            }
        }
        ActivityRule::Mapped {
            cases,
            default_id,
            default_name,
            ..
        } => {
            for (aid, aname) in cases.values_mut() {
                if *aid != 99 {
                    if let Some(canon) = contract.activity_enum_name(branch.class_uid, *aid) {
                        *aname = canon;
                    }
                }
            }
            if *default_id != 99 {
                if let Some(canon) = contract.activity_enum_name(branch.class_uid, *default_id) {
                    *default_name = canon;
                }
            }
        }
    }

    // 3. Clean target paths (`[0]` stripping + safe alias rewrite) and count occurrences per target
    //    path so multi-element array appends (e.g. 2 `ObjectArray` bindings targeting `file.hashes`
    //    for MD5 + SHA-256) remain intact while single-element `Object`/`ObjectArray` trees flatten
    //    into canonical flat `FieldBinding`s routed through ONE `TargetNode` compiler.
    let mut cleaned: Vec<FieldBinding> = Vec::with_capacity(branch.bindings.len());
    let mut path_counts: BTreeMap<String, usize> = BTreeMap::new();
    for mut b in branch.bindings.drain(..) {
        let stripped = strip_target_path_brackets(&b.target_path);
        b.target_path = canonicalize_alias_path(contract, branch.class_uid, &stripped);
        normalize_source_op_wildcards(&mut b.transform);
        *path_counts.entry(b.target_path.clone()).or_insert(0) += 1;
        cleaned.push(b);
    }
    if let Some(time_op) = &mut branch.time {
        normalize_source_op_wildcards(time_op);
    }
    if let Some(status_rule) = &mut branch.status {
        normalize_source_op_wildcards(&mut status_rule.source);
    }
    if let Some(sev_op) = &mut branch.severity_source {
        normalize_source_op_wildcards(sev_op);
    }
    if let ActivityRule::Mapped { source, .. } = &mut branch.activity {
        normalize_source_op_wildcards(source);
    }

    let mut flattened: Vec<FieldBinding> = Vec::with_capacity(cleaned.len());
    for b in cleaned {
        let count = path_counts.get(&b.target_path).copied().unwrap_or(0);
        let is_contract_obj = contract
            .resolve_path_info(branch.class_uid, &b.target_path)
            .is_some_and(|info| info.field_type == ContractFieldType::Object);
        match &b.transform {
            TransformOp::Object { fields } if !fields.is_empty() && is_contract_obj => {
                flatten_object_fields(
                    contract,
                    branch.class_uid,
                    &b.target_path,
                    fields,
                    b.omit_if_empty,
                    &mut flattened,
                );
            }
            TransformOp::ObjectArray { fields }
                if !fields.is_empty() && is_contract_obj && count == 1 =>
            {
                // Also ensure no other flat binding shares this exact prefix (e.g. mixed flat +
                // ObjectArray bindings on the same array). Even if mixed, flattening merges them
                // cleanly into one TargetNode::Object!
                flatten_object_fields(
                    contract,
                    branch.class_uid,
                    &b.target_path,
                    fields,
                    b.omit_if_empty,
                    &mut flattened,
                );
            }
            _ => flattened.push(b),
        }
    }

    // 4. Deduplicate identical bindings while preserving deterministic order.
    let mut dedup: Vec<FieldBinding> = Vec::with_capacity(flattened.len());
    for b in flattened {
        if !dedup.contains(&b) {
            dedup.push(b);
        }
    }
    branch.bindings = dedup;

    // 4b. Prune reverse-proxy duplication (`proxy_endpoint.*` / `proxy_http_*`) on 4001/4002
    //     and cleanly re-target lone `proxy_endpoint.location.region` -> `cloud.region`.
    prune_redundant_proxy_bindings(branch, contract, vendor_name, product_name, source_type);

    // 4c. Drop directionally inverted `traffic.bytes_in`/`traffic.bytes_out` LLM bindings
    //     (e.g. `proxy.responseSize` falsely duplicated onto `traffic.bytes_in`).
    prune_inverted_traffic_byte_bindings(branch);

    // 4d. NAN-6279: Never allow any IR binding to target `raw_data` (or `raw_data.*`),
    //     case-insensitively and ignoring leading `.` / whitespace.
    //     The VRL compiler already stamps `"raw_data": raw_log` verbatim in the OCSF
    //     envelope; binding a sub-field (such as Doppler's `.html`) to `raw_data`
    //     overwrites the original raw payload and permanently poisons future
    //     Fetch events / Draft with etch / backparse runs.
    branch.bindings.retain(|b| {
        let low = b
            .target_path
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        low != "raw_data" && !low.starts_with("raw_data.")
    });

    // 5. Deduplicate & sort explicit_profiles deterministically.
    let profs: BTreeSet<String> = branch
        .explicit_profiles
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    branch.explicit_profiles = profs.into_iter().collect();
}

/// Run the full deterministic IR normalization & desugaring pass BEFORE `validate_static()` and
/// `compile_ir_to_vrl_with_contract`.
pub fn normalize_ir(ir: &mut OcsfParserIr, contract: &OcsfContract, source_hint: Option<&str>) {
    normalize_forged_identity(ir, source_hint);
    crate::identity_guard::remove_constant_identities(ir);
    if matches!(ir.framing.format, crate::types::DetectedFormat::NativeOcsf) {
        return;
    }
    ir.normalize_weak_model_transforms();
    let vendor_name = ir.vendor_name.clone();
    let product_name = ir.product_name.clone();
    let source_type = ir.source_type.clone();
    for branch in &mut ir.router.branches {
        normalize_branch(branch, contract, &vendor_name, &product_name, &source_type);
    }
}

/// [`normalize_ir`] followed by the sample-aware post-normalizations that need the feed
/// profile (currently [`upgrade_multi_operation_api_activity`]). Every synthesis path with a
/// profile at hand (LLM, deterministic, sharded, repair, contract-binder) runs this, so the
/// rules apply to LLM-synthesized IR as well as to the deterministic synthesizer's.
pub fn normalize_ir_with_profile(
    ir: &mut OcsfParserIr,
    contract: &OcsfContract,
    source_hint: Option<&str>,
    profile: &crate::types::FeedProfile,
) {
    normalize_ir(ir, contract, source_hint);
    upgrade_multi_operation_api_activity(ir, contract, profile);
}

/// The raw source an API Activity (6003) branch binds to `api.operation`: a `Path` or a
/// `Coalesce` of paths, optionally wrapped in `ToString`.
fn api_operation_source(branch: &BranchSpec) -> Option<TransformOp> {
    let binding = branch
        .bindings
        .iter()
        .find(|b| b.target_path == "api.operation")?;
    let mut op = &binding.transform;
    if let TransformOp::ToString { input } = op {
        op = input.as_ref();
    }
    match op {
        TransformOp::Path { .. } | TransformOp::Coalesce { .. } => Some(op.clone()),
        _ => None,
    }
}

/// FABLE wave 2 (blind gauntlet `01_doppler_audit`, `SEM004`): an API Activity (6003) branch
/// that hardcodes `ActivityRule::Constant` although its `api.operation` source shows several
/// operations that the CRUD verb mapping tells apart (for example `config.secrets.update`
/// -> Update, `security.secret_read` -> Read, `service_token.created` -> Create) becomes
/// `ActivityRule::Mapped` over those operations. The mapping is the deterministic
/// synthesizer's own (`classify_api_crud_operation`), so LLM-synthesized IR gets the same
/// activity ids. Operations it cannot classify, and any operation not seen in the samples,
/// keep the branch's original constant as the default. When the operations all map to one
/// activity id (or none map), the branch is left unchanged. Returns the branches upgraded.
pub fn upgrade_multi_operation_api_activity(
    ir: &mut OcsfParserIr,
    contract: &OcsfContract,
    profile: &crate::types::FeedProfile,
) -> usize {
    if matches!(ir.framing.format, crate::types::DetectedFormat::NativeOcsf) {
        return 0;
    }
    let mut upgrades: Vec<(usize, ActivityRule)> = Vec::new();
    for (idx, branch) in ir.router.branches.iter().enumerate() {
        if branch.class_uid != 6003 {
            continue;
        }
        let ActivityRule::Constant {
            activity_id,
            activity_name,
        } = &branch.activity
        else {
            continue;
        };
        let Some(source) = api_operation_source(branch) else {
            continue;
        };
        let operations = crate::linter::branch_source_values(profile, ir, branch, &source);
        let mut cases: BTreeMap<String, (u32, String)> = BTreeMap::new();
        let mut distinct_ids: BTreeSet<u32> = BTreeSet::new();
        for op in &operations {
            if let Some((id, name)) = crate::deterministic_synth::classify_api_crud_operation(op) {
                let name = contract
                    .activity_enum_name(6003, id)
                    .unwrap_or_else(|| name.to_string());
                cases.insert(op.trim().to_ascii_lowercase(), (id, name));
                distinct_ids.insert(id);
            }
        }
        if distinct_ids.len() < 2 {
            continue;
        }
        upgrades.push((
            idx,
            ActivityRule::Mapped {
                source,
                cases,
                default_id: *activity_id,
                default_name: activity_name.clone(),
            },
        ));
    }
    let upgraded = upgrades.len();
    for (idx, activity) in upgrades {
        ir.router.branches[idx].activity = activity;
    }
    upgraded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{FramingSpec, RouterSpec};
    use crate::types::{DetectedFormat, EnvelopeKind};
    use serde_json::Value;

    #[test]
    fn normalize_ir_flattens_nested_object_arrays_strips_brackets_and_slugifies() {
        let contract = OcsfContract::v1_10_0();
        let mut os_fields = BTreeMap::new();
        os_fields.insert(
            "name".to_string(),
            TransformOp::Path {
                segments: vec!["os".to_string()],
            },
        );
        let mut dev_fields = BTreeMap::new();
        dev_fields.insert(
            "hostname".to_string(),
            TransformOp::Path {
                segments: vec!["host".to_string()],
            },
        );
        dev_fields.insert("os".to_string(), TransformOp::Object { fields: os_fields });

        let mut hash_fields = BTreeMap::new();
        hash_fields.insert(
            "algorithm".to_string(),
            TransformOp::Constant {
                value: Value::String("SHA-256".to_string()),
            },
        );
        hash_fields.insert(
            "value".to_string(),
            TransformOp::Path {
                segments: vec!["sha256".to_string()],
            },
        );
        let mut file_fields = BTreeMap::new();
        file_fields.insert(
            "path".to_string(),
            TransformOp::Path {
                segments: vec!["file".to_string()],
            },
        );
        file_fields.insert(
            "hashes".to_string(),
            TransformOp::ObjectArray {
                fields: hash_fields,
            },
        );

        let mut ev_fields = BTreeMap::new();
        ev_fields.insert(
            "device".to_string(),
            TransformOp::ObjectArray { fields: dev_fields },
        );
        ev_fields.insert(
            "file".to_string(),
            TransformOp::Object {
                fields: file_fields,
            },
        );

        let mut ir = OcsfParserIr {
            parser_name: "SentinelFang AV Parser (v1)".to_string(),
            source_type: "SentinelFang AV".to_string(),
            vendor_name: "SentinelFang".to_string(),
            product_name: "SentinelFang AV".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::SyslogPrefix,
                format: DetectedFormat::KeyValue,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "av".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 2004,
                    class_name: "Wrong Name".to_string(),
                    category_uid: 99,
                    category_name: "Wrong Category".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Wrong".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "evidences[0].process.name".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["proc".to_string()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "evidences".to_string(),
                            transform: TransformOp::ObjectArray { fields: ev_fields },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        normalize_ir(&mut ir, contract, Some("toesarenice"));

        assert_eq!(ir.parser_name, "toesarenice_ocsf");
        assert_eq!(ir.source_type, "toesarenice");
        let br = &ir.router.branches[0];
        assert_eq!(br.class_name, "Detection Finding");
        assert_eq!(br.category_uid, 2);
        assert_eq!(br.category_name, "Findings");
        assert_eq!(
            br.activity,
            ActivityRule::Constant {
                activity_id: 1,
                activity_name: "Create".to_string(),
            }
        );
        let paths: Vec<&str> = br.bindings.iter().map(|b| b.target_path.as_str()).collect();
        assert!(paths.contains(&"evidences.process.name"), "got {paths:?}");
        assert!(paths.contains(&"evidences.device.hostname"), "got {paths:?}");
        assert!(paths.contains(&"evidences.device.os.name"), "got {paths:?}");
        assert!(paths.contains(&"evidences.file.path"), "got {paths:?}");
        assert!(
            paths.contains(&"evidences.file.hashes.value"),
            "got {paths:?}"
        );
        assert!(ir.validate_static().is_ok(), "{:?}", ir.validate_static());
    }

    #[test]
    fn normalize_ir_prunes_llm_duplicate_proxy_bindings_and_retargets_region_to_cloud() {
        let contract = OcsfContract::v1_10_0();
        let bind = |target: &str, op: TransformOp| FieldBinding {
            target_path: target.to_string(),
            transform: op,
            omit_if_empty: true,
        };
        let path = |segs: &[&str]| TransformOp::Path {
            segments: segs.iter().map(|s| (*s).to_string()).collect(),
        };

        let mut ir = OcsfParserIr {
            parser_name: "vercel_llm_ocsf".to_string(),
            source_type: "vercel".to_string(),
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
                        // Primary HTTP/endpoint bindings
                        bind("metadata.original_event_uid", path(&["id"])),
                        bind("message", path(&["message"])),
                        bind(
                            "src_endpoint.ip",
                            TransformOp::IpGuard {
                                input: Box::new(path(&["proxy", "clientIp"])),
                            },
                        ),
                        bind("dst_endpoint.hostname", path(&["host"])),
                        bind("http_request.url.hostname", path(&["host"])),
                        bind("http_request.url.path", path(&["path"])),
                        bind("http_request.url.scheme", path(&["proxy", "scheme"])),
                        bind("http_request.http_method", path(&["proxy", "method"])),
                        bind("http_request.user_agent", path(&["proxy", "userAgent", "0"])),
                        bind(
                            "http_response.code",
                            TransformOp::ToInt {
                                input: Box::new(path(&["proxy", "statusCode"])),
                            },
                        ),
                        // Duplicated LLM reverse-proxy bindings (the exact Haiku failure mode)
                        bind(
                            "proxy_endpoint.ip",
                            TransformOp::IpGuard {
                                input: Box::new(path(&["proxy", "clientIp"])),
                            },
                        ),
                        bind("proxy_endpoint.hostname", path(&["proxy", "host"])),
                        bind("proxy_endpoint.location.region", path(&["proxy", "region"])),
                        bind("proxy_http_request.http_method", path(&["proxy", "method"])),
                        bind("proxy_http_request.url.path", path(&["proxy", "path"])),
                        bind("proxy_http_request.url.scheme", path(&["proxy", "scheme"])),
                        bind("proxy_http_request.url.hostname", path(&["proxy", "host"])),
                        bind("proxy_http_request.user_agent", path(&["proxy", "userAgent"])),
                        bind(
                            "proxy_http_response.code",
                            TransformOp::ToInt {
                                input: Box::new(path(&["proxy", "statusCode"])),
                            },
                        ),
                    ],
                    explicit_profiles: vec!["network_proxy".to_string()],
                }],
            },
            golden_samples: Vec::new(),
        };

        normalize_ir(&mut ir, contract, Some("vercel"));
        assert!(ir.validate_static().is_ok(), "{:?}", ir.validate_static());

        let br = &ir.router.branches[0];
        let paths: Vec<&str> = br.bindings.iter().map(|b| b.target_path.as_str()).collect();
        assert!(
            !paths.iter().any(|p| p.starts_with("proxy_endpoint")
                || p.starts_with("proxy_http_request")
                || p.starts_with("proxy_http_response")),
            "all duplicated proxy_* bindings must be pruned: {paths:?}"
        );
        assert!(
            !br.explicit_profiles.iter().any(|p| p == "network_proxy"),
            "network_proxy profile must be removed when no proxy_* bindings remain: {:?}",
            br.explicit_profiles
        );
        assert!(
            paths.contains(&"cloud.region"),
            "lone proxy_endpoint.location.region must re-target to cloud.region: {paths:?}"
        );
        assert!(
            paths.contains(&"cloud.provider"),
            "re-targeted cloud.region must ensure cloud.provider for Gate 3: {paths:?}"
        );

        let samples = vec![
            r#"{"id":"vcl_1","message":"POST /api/login 200","timestamp":1732800000000,"host":"app.example.com","path":"/api/login","level":"info","executionRegion":"iad1","proxy":{"timestamp":1732800000000,"method":"POST","scheme":"https","host":"app.example.com","path":"/api/login","userAgent":["Mozilla/5.0"],"statusCode":200,"clientIp":"203.0.113.10","region":"iad1","vercelCache":"MISS"}}"#.to_string(),
            r#"{"id":"vcl_2","message":"GET /api/health 200","timestamp":1732800005000,"host":"app.example.com","path":"/api/health","level":"info","executionRegion":"sfo1","proxy":{"timestamp":1732800005000,"method":"GET","scheme":"https","host":"app.example.com","path":"/api/health","userAgent":["curl/8.7"],"statusCode":200,"clientIp":"198.51.100.22","region":"sfo1","vercelCache":"HIT"}}"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&samples);
        let vrl = crate::vrl_compiler::compile_ir_to_vrl_with_contract(&ir, contract)
            .expect("compile deduplicated LLM IR");
        let rep = crate::verifier::verify_parser(&profile, &ir, &vrl, &samples);
        assert!(rep.passed, "deduplicated LLM IR must pass all 5 Gates: {:?}", rep.errors);

        // Genuine forward-proxy/NAT hop (distinct raw IP source) must NOT be pruned!
        let mut nat_ir = OcsfParserIr {
            parser_name: "nat_fw_ocsf".to_string(),
            source_type: "nat_fw".to_string(),
            vendor_name: "ExampleFW".to_string(),
            product_name: "ExampleFW".to_string(),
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
                        bind("src_endpoint.ip", path(&["src"])),
                        bind("dst_endpoint.ip", path(&["dst"])),
                        bind("proxy_endpoint.ip", path(&["srcPostNAT"])),
                        bind("proxy_endpoint.location.region", path(&["proxy_region"])),
                    ],
                    explicit_profiles: vec!["network_proxy".to_string()],
                }],
            },
            golden_samples: Vec::new(),
        };
        normalize_ir(&mut nat_ir, contract, Some("nat_fw"));
        let nat_paths: Vec<&str> = nat_ir.router.branches[0]
            .bindings
            .iter()
            .map(|b| b.target_path.as_str())
            .collect();
        assert!(
            nat_paths.contains(&"proxy_endpoint.ip")
                && nat_paths.contains(&"proxy_endpoint.location.region"),
            "distinct forward-proxy NAT bindings must be preserved: {nat_paths:?}"
        );
    }

    #[test]
    fn prunes_directionally_inverted_traffic_byte_bindings() {
        let contract = OcsfContract::v1_10_0();
        let bind = |target: &str, op: TransformOp| FieldBinding {
            target_path: target.to_string(),
            transform: op,
            omit_if_empty: true,
        };
        let path = |segs: &[&str]| TransformOp::Path {
            segments: segs.iter().map(|s| (*s).to_string()).collect(),
        };
        let mut ir = OcsfParserIr {
            parser_name: "vercel_bytes_ocsf".to_string(),
            source_type: "vercel_bytes".to_string(),
            vendor_name: "Vercel".to_string(),
            product_name: "Vercel".to_string(),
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
                        activity_id: 3,
                        activity_name: "Get".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        bind("http_response.length", path(&["proxy", "responseSize"])),
                        bind("traffic.bytes_out", path(&["proxy", "responseSize"])),
                        bind("traffic.bytes_in", path(&["proxy", "responseSize"])),
                        bind("http_request.length", path(&["proxy", "requestSize"])),
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        normalize_ir(&mut ir, contract, Some("vercel_bytes"));
        let targets: Vec<&str> = ir.router.branches[0]
            .bindings
            .iter()
            .map(|b| b.target_path.as_str())
            .collect();
        assert!(
            !targets.contains(&"traffic.bytes_in"),
            "responseSize must NOT stay bound to traffic.bytes_in: {targets:?}"
        );
        assert!(targets.contains(&"traffic.bytes_out"));
        assert!(targets.contains(&"http_response.length"));
    }

    /// The 6003 API Activity samples of the blind-gauntlet `01_doppler_audit` fixture.
    fn doppler_api_samples() -> Vec<String> {
        let fixture: Value = serde_json::from_str(include_str!(
            "../benchmarks/blind_gauntlet/01_doppler_audit.json"
        ))
        .unwrap();
        fixture["samples"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
            .filter(|s| !s.contains("\"type\":\"auth."))
            .collect()
    }

    fn api_branch(name: &str, match_values: &[&str], activity_id: u32, activity_name: &str) -> BranchSpec {
        let p = |segs: &[&str]| TransformOp::Path {
            segments: segs.iter().map(|s| (*s).to_string()).collect(),
        };
        let bind = |target: &str, transform: TransformOp| FieldBinding {
            target_path: target.to_string(),
            transform,
            omit_if_empty: true,
        };
        BranchSpec {
            name: name.to_string(),
            match_values: match_values.iter().map(|s| (*s).to_string()).collect(),
            match_conditions: Vec::new(),
            class_uid: 6003,
            class_name: "API Activity".to_string(),
            category_uid: 6,
            category_name: "Application Activity".to_string(),
            activity: ActivityRule::Constant {
                activity_id,
                activity_name: activity_name.to_string(),
            },
            time: Some(p(&["timestamp"])),
            status: None,
            severity_source: None,
            bindings: vec![
                bind("api.operation", TransformOp::ToString { input: Box::new(p(&["type"])) }),
                bind("metadata.uid", p(&["id"])),
                bind("actor.user.uid", p(&["actor", "id"])),
                bind("actor.user.name", p(&["actor", "name"])),
                bind("src_endpoint.ip", p(&["source", "ip"])),
                bind("http_request.user_agent", p(&["source", "user_agent"])),
            ],
            explicit_profiles: Vec::new(),
        }
    }

    /// What live LLM synthesis emitted for `01_doppler_audit`: one 6003 branch hardcoding
    /// `Constant(3)` over three operations, next to a single-operation branch.
    fn llm_style_doppler_ir() -> OcsfParserIr {
        OcsfParserIr {
            parser_name: "doppler_audit_ocsf".to_string(),
            source_type: "doppler_audit".to_string(),
            vendor_name: "Doppler".to_string(),
            product_name: "Doppler Audit".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["type".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    api_branch(
                        "branch_config_secrets_update_6003",
                        &[
                            "config.secrets.update",
                            "security.secret_read",
                            "workplace.member.role_updated",
                        ],
                        3,
                        "Update",
                    ),
                    api_branch(
                        "branch_service_token_created_6003",
                        &["service_token.created"],
                        1,
                        "Create",
                    ),
                    api_branch(
                        "branch_service_token_revoked_6003",
                        &["service_token.revoked"],
                        4,
                        "Delete",
                    ),
                ],
            },
            golden_samples: Vec::new(),
        }
    }

    /// `SEM004` diagnostics (warnings and errors) of `ir` on `samples`, and `(sample, output)`
    /// pairs from running the compiled parser on each sample.
    fn sem004_diags(
        ir: &OcsfParserIr,
        profile: &crate::types::FeedProfile,
        samples: &[String],
    ) -> (Vec<String>, Vec<(String, Value)>) {
        let vrl = crate::vrl_compiler::compile_ir_to_vrl(ir).expect("compile doppler IR");
        let report = crate::verifier::verify_parser(profile, ir, &vrl, samples);
        let sem004 = report
            .warnings
            .iter()
            .chain(report.errors.iter())
            .filter(|d| d.code == "SEM004")
            .map(|d| d.message.clone())
            .collect();
        let compiled = crate::verifier::compile_vrl_safe(&vrl).expect("safe VRL");
        let outputs = samples
            .iter()
            .map(|raw| {
                let out = crate::verifier::execute_vrl_on_sample(&compiled, raw).expect("run parser");
                (raw.clone(), out)
            })
            .collect();
        (sem004, outputs)
    }

    #[test]
    fn llm_constant_activity_on_multi_operation_6003_branch_is_mapped_and_clears_sem004() {
        let samples = doppler_api_samples();
        assert_eq!(samples.len(), 8);
        let profile = crate::profiler::profile_samples(&samples);
        let contract = OcsfContract::global();

        let mut ir = llm_style_doppler_ir();
        normalize_ir(&mut ir, contract, Some("doppler_audit"));
        let (before, _) = sem004_diags(&ir, &profile, &samples);
        assert!(
            before.iter().any(|m| m.contains("branch_config_secrets_update_6003")),
            "the LLM-style Constant(3) branch must trip SEM004 before the upgrade: {before:?}"
        );

        let mut ir = llm_style_doppler_ir();
        normalize_ir_with_profile(&mut ir, contract, Some("doppler_audit"), &profile);
        let ActivityRule::Mapped {
            source,
            cases,
            default_id,
            ..
        } = &ir.router.branches[0].activity
        else {
            panic!("multi-operation 6003 branch must become Mapped: {:?}", ir.router.branches[0].activity);
        };
        assert_eq!(source, &TransformOp::Path { segments: vec!["type".to_string()] });
        assert_eq!(cases.get("config.secrets.update").map(|c| c.0), Some(3));
        assert_eq!(cases.get("security.secret_read").map(|c| c.0), Some(2));
        assert_eq!(cases.get("workplace.member.role_updated").map(|c| c.0), Some(3));
        assert_eq!(cases.get("security.secret_read").map(|c| c.1.as_str()), Some("Read"));
        // Only operations routed to this branch are mapped; the original constant is the default.
        assert!(!cases.contains_key("service_token.created"));
        assert_eq!(*default_id, 3);
        // Single-operation branches keep their constant.
        assert!(matches!(ir.router.branches[1].activity, ActivityRule::Constant { activity_id: 1, .. }));
        assert!(matches!(ir.router.branches[2].activity, ActivityRule::Constant { activity_id: 4, .. }));

        let (after, parsed) = sem004_diags(&ir, &profile, &samples);
        assert!(after.is_empty(), "SEM004 must not fire after the upgrade: {after:?}");
        let activity_for = |needle: &str| -> Vec<u64> {
            parsed
                .iter()
                .filter(|(raw, _)| raw.contains(needle))
                .filter_map(|(_, out)| out.get("activity_id").and_then(Value::as_u64))
                .collect()
        };
        assert_eq!(activity_for("config.secrets.update"), vec![3, 3]);
        assert_eq!(activity_for("security.secret_read"), vec![2, 2]);
        assert_eq!(activity_for("workplace.member.role_updated"), vec![3]);
        assert_eq!(activity_for("service_token.created"), vec![1, 1]);
        assert_eq!(activity_for("service_token.revoked"), vec![4]);
    }

    #[test]
    fn constant_activity_is_left_alone_when_operations_do_not_map_to_distinct_ids() {
        let samples = doppler_api_samples();
        let profile = crate::profiler::profile_samples(&samples);
        let contract = OcsfContract::global();
        let mut ir = llm_style_doppler_ir();
        // Two operations that both classify as Update (3): nothing to distinguish.
        ir.router.branches[0].match_values =
            vec!["config.secrets.update".to_string(), "workplace.member.role_updated".to_string()];
        ir.router.branches.push(api_branch("branch_secret_read_6003", &["security.secret_read"], 2, "Read"));
        let mut normalized = ir.clone();
        normalize_ir(&mut normalized, contract, Some("doppler_audit"));
        normalize_ir_with_profile(&mut ir, contract, Some("doppler_audit"), &profile);
        assert_eq!(ir, normalized, "no branch may change when operations share one activity id");
        assert_eq!(upgrade_multi_operation_api_activity(&mut ir, contract, &profile), 0);
    }

    #[test]
    fn nan6279_raw_data_binding_is_stripped_and_cannot_overwrite_verbatim_raw_log_in_compiled_vrl() {
        let contract = OcsfContract::v1_10_0();
        let mut ir = llm_style_doppler_ir();
        // Simulate the exact Doppler bug: an LLM binding `.html` onto `raw_data`
        // (and a nested `raw_data.html` variant).
        for target in ["raw_data", "raw_data.html"] {
            ir.router.branches[0].bindings.push(FieldBinding {
                target_path: target.to_string(),
                transform: TransformOp::Path {
                    segments: vec!["html".to_string()],
                },
                omit_if_empty: true,
            });
        }

        let doppler_sample = r#"{"id":"log_1","type":"config.secrets.update","timestamp":"2026-12-28T13:02:00Z","actor":{"id":"u_1","name":"dan@nano.rs"},"source":{"ip":"203.0.113.5","user_agent":"doppler-cli"},"html":"Modified secrets in <a class=\"link\">prod</a>"}"#;

        // 1. Direct compilation even BEFORE `normalize_ir` must NEVER emit `.raw_data = ...`
        //    from a binding — verbatim `raw_log` must survive intact.
        let unnormalized_vrl =
            crate::vrl_compiler::compile_ir_to_vrl_with_contract(&ir, contract)
                .expect("compile unnormalized IR");
        let unnorm_prog = crate::verifier::compile_vrl_safe(&unnormalized_vrl).expect("safe VRL");
        let unnorm_out = crate::verifier::execute_vrl_on_sample(&unnorm_prog, doppler_sample)
            .expect("execute unnormalized VRL");
        assert_eq!(
            unnorm_out.get("raw_data").and_then(Value::as_str),
            Some(doppler_sample),
            "compiled VRL must preserve verbatim raw_log in raw_data even if IR was not normalized"
        );
        assert_eq!(
            unnorm_out
                .get("unmapped")
                .and_then(|u| u.get("html"))
                .and_then(Value::as_str),
            Some("Modified secrets in <a class=\"link\">prod</a>"),
            "unconsumed .html should stay intact in unmapped"
        );

        // 2. `normalize_ir` strips any `raw_data` / `raw_data.*` binding cleanly, including
        //    uppercase and leading-dot variants (Fable P3 #8).
        for target in ["RAW_DATA", ".raw_data", "Raw_Data.nested"] {
            ir.router.branches[0].bindings.push(FieldBinding {
                target_path: target.to_string(),
                transform: TransformOp::Path {
                    segments: vec!["html".to_string()],
                },
                omit_if_empty: true,
            });
        }
        normalize_ir(&mut ir, contract, Some("doppler_activity"));
        assert!(
            !ir.router.branches[0].bindings.iter().any(|b| {
                let low = b.target_path.trim().trim_start_matches('.').to_ascii_lowercase();
                low == "raw_data" || low.starts_with("raw_data.")
            }),
            "normalize_ir must strip raw_data bindings: {:?}",
            ir.router.branches[0].bindings
        );

        let vrl = crate::vrl_compiler::compile_ir_to_vrl_with_contract(&ir, contract)
            .expect("compile normalized IR");
        let prog = crate::verifier::compile_vrl_safe(&vrl).expect("safe normalized VRL");
        let out = crate::verifier::execute_vrl_on_sample(&prog, doppler_sample)
            .expect("execute normalized VRL");
        assert_eq!(
            out.get("raw_data").and_then(Value::as_str),
            Some(doppler_sample),
            "normalized compiled VRL must preserve verbatim raw_log in raw_data"
        );
    }
}

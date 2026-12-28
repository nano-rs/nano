// SPDX-License-Identifier: AGPL-3.0-or-later

//! Layer-2 OCSF 1.10.0 Contract-Driven Direct-Match Auto-Binder.
//!
//! Runs after Layer-1 curated class synthesis in [`crate::deterministic_synth`] to map
//! remaining unmapped raw fields against **all** bindable leaf paths declared by the active
//! [`crate::contract::OcsfContract`] (including all 16 OCSF 1.10.0 profiles such as
//! `ai_operation`, `trace`, `container`, `cloud`, `osint`, `load_balancer`, `network_proxy`,
//! `data_classification`, `security_control`, and `linux/linux_users`).
//!
//! Safety guarantees:
//! 1. Never overwrites any Layer-1 binding.
//! 2. Rejects ambiguous bare keys (`id`, `name`, `type`, `status`, `model`, `agent`, `tool`, ...)
//!    unless disambiguated by parent-object alignment or an explicit profile signal.
//! 3. Strictly validates empirical value shapes (`ip_t`, `hostname_t`, `port_t`, `timestamp_t`,
//!    `email_t`, `uuid_t`, `mac_t`, `url_t`, `boolean_t`, `integer_t`, `float_t`, enums) before
//!    emitting a binding so VRL coercions never produce silent nulls.
//! 4. Runs a bottom-up fixed-point constraint check against [`OcsfContract::object_rule_at_path`]
//!    so every emitted nested object satisfies `non_defaultable_required_attrs`, `at_least_one`,
//!    and `just_one` — guaranteeing zero `SEM006_SILENT_NULL` from object pruning.

use crate::contract::{BindableLeafPath, ContractFieldType, OcsfContract};
use crate::ir::{
    ActivityRule, BranchSpec, FieldBinding, HashAlgo, HostPortPart, StatusRule, TransformOp,
};
use crate::profiler::{canonical_snake_ident, normalize_field_leaf_name};
use crate::types::{FieldShapeProfile, SubClusterProfile};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Bare leaf names that are too generic to bind without full-path match, parent-object token
/// alignment, or a Tier-A curated rule with explicit domain context.
const AMBIGUOUS_BARE_LEAVES: &[&str] = &[
    "id",
    "uid",
    "uuid",
    "name",
    "title",
    "type",
    "type_id",
    "kind",
    "status",
    "status_id",
    "code",
    "state",
    "result",
    "value",
    "values",
    "data",
    "desc",
    "description",
    "version",
    "label",
    "labels",
    "tag",
    "tags",
    "message",
    "msg",
    "count",
    "size",
    "time",
    "ts",
    "start_time",
    "end_time",
    "duration",
    "ip",
    "port",
    "host",
    "hostname",
    "domain",
    "path",
    "url",
    "uri",
    "region",
    "zone",
    "provider",
    "source",
    "target",
    "role",
    "scope",
    "namespace",
    "category",
    "class",
    "mode",
    "flags",
    "index",
    "key",
    "hash",
    "service",
    "app",
    "application",
    "account",
    "org",
    "user",
    "group",
    "policy",
    "rule",
    "error",
    "reason",
    "action",
    "operation",
    "method",
    "protocol",
    "model",
    "agent",
    "tool",
    "image",
    "severity",
    "level",
    "score",
    "location",
    "country",
    "city",
    "address",
    "email",
    "os",
    "product",
    "vendor",
];

#[derive(Debug, Clone)]
struct CandidateBinding {
    target_path: String,
    transform: TransformOp,
    /// Raw field path in `cluster.fields` (empty for synthesized anchor constants/mirrors).
    source_path: Option<String>,
    /// Null rate of the underlying raw source (`0.0` for synthesized constants).
    source_null_rate: f64,
    is_synthesized_anchor: bool,
}

/// Apply Layer-2 full-schema OCSF contract auto-binding across every non-Base branch of an
/// existing [`crate::ir::OcsfParserIr`] (e.g. an LLM-synthesized candidate IR) using the matching
/// profiled sub-cluster. Never overwrites target paths the IR already bound and never reuses source
/// leaves already consumed by the branch.
pub(crate) fn augment_ir_with_contract_binder(
    ir: &mut crate::ir::OcsfParserIr,
    profile: &crate::types::FeedProfile,
    contract: &OcsfContract,
) -> usize {
    if profile.sub_clusters.is_empty() || ir.framing.format != profile.format {
        return 0;
    }
    let fallback_cluster = profile
        .sub_clusters
        .iter()
        .max_by_key(|c| (c.fields.len(), c.sample_count));
    let mut added = 0usize;
    for branch in &mut ir.router.branches {
        if branch.class_uid == 0 {
            continue;
        }
        let matched_cluster = if !branch.match_values.is_empty() {
            profile.sub_clusters.iter().find(|c| {
                c.discriminator_value.as_deref().is_some_and(|dv| {
                    branch
                        .match_values
                        .iter()
                        .any(|mv| mv.eq_ignore_ascii_case(dv))
                })
            })
        } else {
            None
        };
        let Some(cluster) = matched_cluster.or(fallback_cluster) else {
            continue;
        };
        if cluster.fields.is_empty() {
            continue;
        }
        let before = branch.bindings.len();
        bind_remaining_from_ocsf_contract(contract, cluster, branch);
        added = added.saturating_add(branch.bindings.len().saturating_sub(before));
    }
    added
}

/// Bind remaining unmapped raw fields on `branch` directly against the active OCSF contract.
pub(crate) fn bind_remaining_from_ocsf_contract(
    contract: &OcsfContract,
    cluster: &SubClusterProfile,
    branch: &mut BranchSpec,
) {
    let class_uid = branch.class_uid;
    if class_uid == 0 || cluster.fields.is_empty() {
        return;
    }

    let leaves = contract.enumerate_bindable_leaf_paths_cached(class_uid, 4);
    if leaves.is_empty() {
        return;
    }
    let leaf_by_path: HashMap<&str, &BindableLeafPath> =
        leaves.iter().map(|l| (l.path.as_str(), l)).collect();

    // 1. Snapshot already-bound canonical OCSF targets and already-consumed raw sources.
    let mut existing_targets: HashSet<String> = HashSet::new();
    let mut source_consumers: HashMap<String, Vec<String>> = HashMap::new();
    for b in &branch.bindings {
        let canon = crate::vrl_compiler::canonicalize_target_path(contract, class_uid, &b.target_path)
            .unwrap_or(&b.target_path)
            .to_string();
        existing_targets.insert(canon.clone());
        let mut srcs = Vec::new();
        collect_source_paths(&b.transform, &mut srcs);
        for s in srcs {
            source_consumers.entry(s).or_default().push(canon.clone());
        }
    }
    if let Some(ref t) = branch.time {
        let mut srcs = Vec::new();
        collect_source_paths(t, &mut srcs);
        for s in srcs {
            source_consumers.entry(s).or_default().push("time".to_string());
        }
    }
    if let Some(ref st) = branch.status {
        collect_status_sources(st, &mut source_consumers);
        existing_targets.insert("status_id".to_string());
        existing_targets.insert("status".to_string());
        if st.emit_disposition {
            existing_targets.insert("disposition_id".to_string());
            existing_targets.insert("disposition".to_string());
        }
    }
    if let Some(ref sev) = branch.severity_source {
        let mut srcs = Vec::new();
        collect_source_paths(sev, &mut srcs);
        for s in srcs {
            source_consumers
                .entry(s)
                .or_default()
                .push("severity_id".to_string());
        }
    }
    if let ActivityRule::Mapped { ref source, .. } = branch.activity {
        let mut srcs = Vec::new();
        collect_source_paths(source, &mut srcs);
        for s in srcs {
            source_consumers
                .entry(s)
                .or_default()
                .push("activity_id".to_string());
        }
    }

    let fields_vec: Vec<FieldShapeProfile> = cluster.fields.values().cloned().collect();
    let matched_profiles: HashSet<String> = contract
        .detect_profiles_for_fields(class_uid, &fields_vec)
        .into_iter()
        .collect();
    let has_ai_signal = matched_profiles.contains("ai_operation");
    let has_container_signal = matched_profiles.contains("container");
    let has_cloud_signal = matched_profiles.contains("cloud");
    let has_proxy_signal = matched_profiles.contains("network_proxy");
    let has_lb_signal = matched_profiles.contains("load_balancer");
    let has_osint_signal = matched_profiles.contains("osint");

    let mut candidates: BTreeMap<String, CandidateBinding> = BTreeMap::new();
    let mut claimed_sources: HashSet<String> = HashSet::new();

    // Helper closure: check if raw field `f` is available for `target_path`.
    let source_available = |f: &FieldShapeProfile,
                            target_path: &str,
                            claimed: &HashSet<String>|
     -> bool {
        if f.non_empty_count == 0 || is_sentinel_only(f) {
            return false;
        }
        if f.path_segments
            .first()
            .is_some_and(|s| s.eq_ignore_ascii_case("_envelope"))
        {
            return false;
        }
        let key = f.path.to_ascii_lowercase();
        if claimed.contains(&key) {
            return false;
        }
        if let Some(consumers) = source_consumers.get(&key) {
            // Allow curated AI anchors to reuse a source field whose ONLY existing consumers are
            // generic API/resource fallbacks (`api.operation`, `api.service.name`, `resources.*`,
            // e.g. Bedrock `modelId` or MCP `tool_name`).
            let is_ai_anchor = matches!(
                target_path,
                "ai_model.name" | "ai_model.uid" | "ai_capability.name"
            );
            if is_ai_anchor
                && !consumers.is_empty()
                && consumers.iter().all(|c| {
                    matches!(c.as_str(), "api.operation" | "api.service.name" | "resources")
                        || c.starts_with("resources.")
                })
            {
                return true;
            }
            // Allow `http_request.http_method` to reuse a field consumed solely by `activity_id`
            // (e.g. `ActivityRule::Mapped` on `cs-method`/`reqmethod`), and `http_response.code`
            // to reuse a field consumed solely by `status_id` (e.g. `StatusRule` on `sc-status`).
            if target_path == "http_request.http_method"
                && !consumers.is_empty()
                && consumers.iter().all(|c| c == "activity_id")
            {
                return true;
            }
            if target_path == "http_response.code"
                && !consumers.is_empty()
                && consumers.iter().all(|c| c == "status_id")
            {
                return true;
            }
            return false;
        }
        true
    };

    // Index fields for fast exact-path and canonical-leaf lookup (deterministic BTree order).
    let sorted_fields: Vec<&FieldShapeProfile> = cluster.fields.values().collect();

    // Helper: pick best available field matching any of `raw_paths` (exact CI path) or `raw_leaves`
    // (normalized or canonical snake leaf).
    let find_best_field = |raw_paths: &[&str],
                           raw_leaves: &[&str],
                           target_path: &str,
                           claimed: &HashSet<String>|
     -> Option<&FieldShapeProfile> {
        // 1. Exact path match first (highest precision)
        for &rp in raw_paths {
            let rp_lc = rp.to_ascii_lowercase();
            let mut hits: Vec<&FieldShapeProfile> = sorted_fields
                .iter()
                .copied()
                .filter(|f| {
                    let norm_p = normalize_dotted_path(&f.path_segments);
                    (f.path.eq_ignore_ascii_case(rp) || norm_p == rp_lc)
                        && source_available(f, target_path, claimed)
                })
                .collect();
            hits.sort_by(|a, b| {
                b.non_empty_count
                    .cmp(&a.non_empty_count)
                    .then_with(|| a.path_segments.len().cmp(&b.path_segments.len()))
                    .then_with(|| a.path.cmp(&b.path))
            });
            if let Some(best) = hits.first() {
                return Some(*best);
            }
        }
        // 2. Leaf name match (normalized leaf or canonical snake)
        for &rl in raw_leaves {
            let mut hits: Vec<&FieldShapeProfile> = sorted_fields
                .iter()
                .copied()
                .filter(|f| {
                    let canon = canonical_snake_ident(&f.leaf_name);
                    (f.leaf_name == rl || canon == rl) && source_available(f, target_path, claimed)
                })
                .collect();
            hits.sort_by(|a, b| {
                b.non_empty_count
                    .cmp(&a.non_empty_count)
                    .then_with(|| a.path_segments.len().cmp(&b.path_segments.len()))
                    .then_with(|| a.path.cmp(&b.path))
            });
            if let Some(best) = hits.first() {
                return Some(*best);
            }
        }
        None
    };

    // Helper to attempt binding `target_path` from `f` using strict contract coercion.
    let try_insert = |target_path: &str,
                      f: &FieldShapeProfile,
                      candidates: &mut BTreeMap<String, CandidateBinding>,
                      claimed: &mut HashSet<String>|
     -> bool {
        if existing_targets.contains(target_path) || candidates.contains_key(target_path) {
            return false;
        }
        let Some(&leaf) = leaf_by_path.get(target_path) else {
            return false;
        };
        let base_op = build_base_op(f);
        let Some((op, sibling)) = coerce_for_leaf(leaf, f, base_op) else {
            return false;
        };
        candidates.insert(
            target_path.to_string(),
            CandidateBinding {
                target_path: target_path.to_string(),
                transform: op,
                source_path: Some(f.path.clone()),
                source_null_rate: f.null_rate,
                is_synthesized_anchor: false,
            },
        );
        if let Some((sib_path, sib_op)) = sibling {
            if !existing_targets.contains(&sib_path)
                && !candidates.contains_key(&sib_path)
                && leaf_by_path.contains_key(sib_path.as_str())
            {
                candidates.insert(
                    sib_path.clone(),
                    CandidateBinding {
                        target_path: sib_path,
                        transform: sib_op,
                        source_path: Some(f.path.clone()),
                        source_null_rate: f.null_rate,
                        is_synthesized_anchor: false,
                    },
                );
            }
        }
        claimed.insert(f.path.to_ascii_lowercase());
        true
    };

    // =========================================================================
    // TIER A: Curated OCSF 1.10.0 Profile & High-Signal Synonym Rules
    // =========================================================================

    // A1. AI Operations (`ai_operation` profile: ai_model, ai_agent, ai_capability, ai_status,
    //     message_context, delegation)
    if has_ai_signal {
        let ai_rules: &[(&str, &[&str], &[&str])] = &[
            (
                "ai_model.name",
                &[
                    "ai_model.name",
                    "gen_ai.request.model",
                    "gen_ai.response.model",
                    "bedrock.model_id",
                ],
                &["ai_model", "model_name", "llm_model", "model_id", "modelid", "model"],
            ),
            (
                "ai_model.uid",
                &["ai_model.uid", "gen_ai.response.model_id"],
                &["model_uid", "model_id", "modelid"],
            ),
            (
                "ai_model.ai_provider",
                &[
                    "ai_model.ai_provider",
                    "gen_ai.system",
                    "gen_ai.provider.name",
                ],
                &[
                    "ai_provider",
                    "custom_llm_provider",
                    "model_provider",
                    "llm_provider",
                    "provider",
                ],
            ),
            (
                "ai_model.version",
                &["ai_model.version"],
                &["model_version", "llm_version"],
            ),
            (
                "ai_agent.name",
                &["ai_agent.name", "gen_ai.agent.name"],
                &["ai_agent", "agent_name", "assistant_name", "copilot_name", "agent"],
            ),
            (
                "ai_agent.uid",
                &["ai_agent.uid", "gen_ai.agent.id"],
                &["agent_uid", "ai_agent_id", "agent_id", "assistant_id"],
            ),
            (
                "ai_agent.instance_uid",
                &["ai_agent.instance_uid"],
                &["agent_instance_id", "agent_session_id", "instance_uid"],
            ),
            (
                "ai_agent.version",
                &["ai_agent.version", "gen_ai.agent.version"],
                &["agent_version"],
            ),
            (
                "ai_agent.type",
                &["ai_agent.type", "gen_ai.agent.type"],
                &["agent_type", "agent_kind"],
            ),
            (
                "ai_capability.name",
                &[
                    "ai_capability.name",
                    "mcp.tool.name",
                    "mcp.tool",
                    "gen_ai.tool.name",
                    "attributes.tool_name",
                ],
                &[
                    "ai_capability",
                    "capability_name",
                    "capability",
                    "tool_name",
                    "mcp_tool",
                    "function_name",
                    "tool",
                ],
            ),
            (
                "ai_capability.uid",
                &["ai_capability.uid", "gen_ai.tool.call.id"],
                &["capability_id", "capability_uid", "tool_id", "tool_call_id"],
            ),
            (
                "ai_capability.type_id",
                &["ai_capability.type", "gen_ai.tool.type"],
                &["capability_type", "mcp_primitive", "tool_type"],
            ),
            (
                "ai_capability.transport",
                &["ai_capability.transport", "mcp.transport"],
                &["mcp_transport", "tool_transport", "capability_transport"],
            ),
            (
                "ai_capability.namespace",
                &["ai_capability.namespace", "mcp.server", "mcp.server.name"],
                &["mcp_server", "mcp_server_name", "tool_namespace", "capability_namespace"],
            ),
            (
                "ai_capability.source",
                &["ai_capability.source", "mcp.source"],
                &["capability_source", "tool_source"],
            ),
            (
                "ai_capability.uri",
                &["ai_capability.uri", "mcp.server.uri", "mcp.uri"],
                &["mcp_resource_uri", "resource_uri", "capability_uri"],
            ),
            (
                "ai_capability.task_uid",
                &["ai_capability.task_uid", "gen_ai.task.id"],
                &["task_uid", "task_id"],
            ),
            (
                "ai_capability.service.name",
                &[
                    "ai_capability.service.name",
                    "ai_capability.service",
                    "mcp.service.name",
                    "mcp.server.name",
                ],
                &["capability_service", "mcp_server_name"],
            ),
            (
                "ai_capability.is_destructive",
                &["ai_capability.is_destructive", "mcp.annotations.destructive_hint"],
                &["is_destructive", "destructive_hint"],
            ),
            (
                "ai_capability.is_readonly",
                &["ai_capability.is_readonly", "mcp.annotations.read_only_hint"],
                &["is_readonly", "read_only_hint"],
            ),
            (
                "ai_capability.is_idempotent",
                &["ai_capability.is_idempotent", "mcp.annotations.idempotent_hint"],
                &["is_idempotent", "idempotent_hint"],
            ),
            (
                "ai_capability.is_open_world",
                &["ai_capability.is_open_world", "mcp.annotations.open_world_hint"],
                &["is_open_world", "open_world_hint"],
            ),
            (
                "ai_status.stop_reason_id",
                &[
                    "ai_status.stop_reason",
                    "output.outputbodyjson.stop_reason",
                    "gen_ai.response.finish_reasons",
                ],
                &[
                    "stop_reason",
                    "finish_reason",
                    "finish_reasons",
                    "completion_reason",
                    "termination_reason",
                ],
            ),
            (
                "ai_status.permission_result_id",
                &[
                    "ai_status.permission_result",
                    "guardrail.decision",
                    "output.outputbodyjson.amazon-bedrock-guardrailaction",
                ],
                &[
                    "permission_result",
                    "permission_decision",
                    "guardrail_action",
                    "guardrailaction",
                    "amazon-bedrock-guardrailaction",
                    "guardrail_result",
                    "guardrail_decision",
                    "tool_permission",
                    "approval_status",
                ],
            ),
            (
                "message_context.prompt_tokens",
                &[
                    "input.inputtokencount",
                    "gen_ai.usage.input_tokens",
                    "gen_ai.usage.prompt_tokens",
                    "usage.prompt_tokens",
                    "usage.input_tokens",
                ],
                &["prompt_tokens", "input_tokens", "inputtokencount", "tokens_in"],
            ),
            (
                "message_context.completion_tokens",
                &[
                    "output.outputtokencount",
                    "gen_ai.usage.output_tokens",
                    "gen_ai.usage.completion_tokens",
                    "usage.completion_tokens",
                    "usage.output_tokens",
                ],
                &[
                    "completion_tokens",
                    "output_tokens",
                    "outputtokencount",
                    "tokens_out",
                ],
            ),
            (
                "message_context.total_tokens",
                &["gen_ai.usage.total_tokens", "usage.total_tokens"],
                &["total_tokens"],
            ),
            (
                "message_context.ai_role",
                &["gen_ai.role"],
                &["ai_role", "message_role", "chat_role"],
            ),
            (
                "message_context.prompt_text",
                &[],
                &["prompt_text", "user_prompt"],
            ),
            (
                "message_context.response_text",
                &[],
                &["response_text", "completion_text", "model_response"],
            ),
            (
                "delegation.uid",
                &["delegation.uid"],
                &["delegation_id", "delegation_uid"],
            ),
            (
                "delegation.issuer_uid",
                &["delegation.issuer_uid"],
                &["delegation_issuer"],
            ),
            (
                "delegation.audience",
                &["delegation.audience"],
                &["delegation_audience"],
            ),
            (
                "delegation.scopes",
                &["delegation.scopes"],
                &["delegation_scopes"],
            ),
        ];
        for &(target, rpaths, rleaves) in ai_rules {
            if let Some(f) = find_best_field(rpaths, rleaves, target, &claimed_sources) {
                try_insert(target, f, &mut candidates, &mut claimed_sources);
            }
        }
    }

    // A2. Distributed Tracing (`trace` profile — classes 4002 & 6003)
    if leaf_by_path.contains_key("trace.uid") {
        let trace_rules: &[(&str, &[&str], &[&str])] = &[
            (
                "trace.uid",
                &["trace.uid", "trace.id", "metadata.trace_id", "otel.trace_id"],
                &["trace_id", "traceid", "x_trace_id", "traceparent"],
            ),
            (
                "trace.span.uid",
                &["trace.span.uid", "span.id", "otel.span_id"],
                &["span_id", "spanid"],
            ),
            (
                "trace.span.parent_uid",
                &["trace.span.parent_uid", "span.parent_id"],
                &["parent_span_id", "parentspanid"],
            ),
            (
                "trace.span.operation",
                &["trace.span.operation", "span.name"],
                &["span_name", "span_operation"],
            ),
            (
                "trace.span.start_time",
                &["trace.span.start_time"],
                &["span_start_time"],
            ),
            (
                "trace.span.end_time",
                &["trace.span.end_time"],
                &["span_end_time"],
            ),
            (
                "trace.duration",
                &["trace.duration"],
                &["trace_duration", "trace_duration_ms"],
            ),
            (
                "trace.span.duration",
                &["trace.span.duration"],
                &["span_duration", "span_duration_ms"],
            ),
        ];
        for &(target, rpaths, rleaves) in trace_rules {
            if let Some(f) = find_best_field(rpaths, rleaves, target, &claimed_sources) {
                try_insert(target, f, &mut candidates, &mut claimed_sources);
            }
        }
    }

    // A3. Container (`container` profile — pick best satisfied parent object)
    if has_container_signal {
        let container_parent = pick_best_parent_prefix(
            &existing_targets,
            &leaf_by_path,
            if class_uid == 1007 {
                &["process.container", "device.container", "src_endpoint.container"]
            } else {
                &["device.container", "src_endpoint.container", "process.container"]
            },
            ".name",
        );
        if let Some(cp) = container_parent {
            let cont_rules: &[(&str, &[&str], &[&str])] = &[
                (
                    "name",
                    &["container.name", "k8s.container.name", "kubernetes.container_name"],
                    &["container_name", "pod_name"],
                ),
                (
                    "uid",
                    &["container.id", "k8s.container.id", "docker.container.id"],
                    &["container_id", "container_uid"],
                ),
                (
                    "pod_uuid",
                    &["k8s.pod.uid", "kubernetes.pod_uid"],
                    &["pod_uuid", "pod_uid"],
                ),
                (
                    "image.name",
                    &["container.image", "container.image.name", "k8s.container.image"],
                    &["container_image", "container_image_name"],
                ),
                (
                    "image.uid",
                    &["container.image.id"],
                    &["container_image_id", "image_id"],
                ),
                ("runtime", &["container.runtime"], &["container_runtime"]),
                (
                    "orchestrator",
                    &["container.orchestrator"],
                    &["orchestrator", "k8s_orchestrator"],
                ),
                ("tag", &["container.tag"], &["container_tag", "image_tag"]),
                (
                    "is_privileged",
                    &["container.is_privileged"],
                    &["is_privileged", "privileged"],
                ),
                ("network_driver", &[], &["network_driver"]),
            ];
            for &(sub, rpaths, rleaves) in cont_rules {
                let full = format!("{cp}.{sub}");
                if let Some(f) = find_best_field(rpaths, rleaves, &full, &claimed_sources) {
                    try_insert(&full, f, &mut candidates, &mut claimed_sources);
                }
            }
            if let Some(parent_root) = cp.strip_suffix(".container") {
                let ns_pid = format!("{parent_root}.namespace_pid");
                if let Some(f) =
                    find_best_field(&[], &["namespace_pid", "nspid", "ns_pid"], &ns_pid, &claimed_sources)
                {
                    try_insert(&ns_pid, f, &mut candidates, &mut claimed_sources);
                }
            }
        }
    }

    // A4. Cloud (`cloud` profile)
    if has_cloud_signal {
        let cloud_rules: &[(&str, &[&str], &[&str])] = &[
            ("cloud.provider", &["cloud.provider"], &["cloud_provider", "csp"]),
            (
                "cloud.region",
                &["cloud.region", "node_labels.failure-domain.beta.kubernetes.io/region"],
                &["cloud_region", "aws_region", "awsregion", "azure_region", "gcp_region"],
            ),
            (
                "cloud.zone",
                &["cloud.zone", "node_labels.failure-domain.beta.kubernetes.io/zone"],
                &["availability_zone", "cloud_zone"],
            ),
            (
                "cloud.cloud_partition",
                &["cloud.cloud_partition"],
                &["cloud_partition", "aws_partition"],
            ),
            (
                "cloud.project_uid",
                &["cloud.project_uid"],
                &["gcp_project_id", "project_uid"],
            ),
            (
                "cloud.account.uid",
                &["cloud.account.uid"],
                &[
                    "aws_account_id",
                    "cloud_account_id",
                    "subscription_id",
                    "subscriptionid",
                    "account_uid",
                ],
            ),
            (
                "cloud.account.name",
                &["cloud.account.name"],
                &["cloud_account_name"],
            ),
            (
                "cloud.org.uid",
                &["cloud.org.uid"],
                &["cloud_org_id", "organization_uid", "org_uid"],
            ),
            ("cloud.org.name", &["cloud.org.name"], &["cloud_org_name"]),
        ];
        for &(target, rpaths, rleaves) in cloud_rules {
            if let Some(f) = find_best_field(rpaths, rleaves, target, &claimed_sources) {
                try_insert(target, f, &mut candidates, &mut claimed_sources);
            }
        }
    }

    // A5. OSINT (`osint` profile)
    if has_osint_signal {
        let osint_rules: &[(&str, &[&str], &[&str])] = &[
            (
                "osint.value",
                &["osint.value"],
                &["ioc_value", "indicator_value", "osint_value", "threat_indicator"],
            ),
            ("osint.name", &["osint.name"], &["threat_feed", "ioc_name"]),
            ("osint.category", &["osint.category"], &["ioc_category", "threat_category"]),
            ("osint.vendor_name", &["osint.vendor_name"], &["intel_vendor"]),
            ("osint.tlp", &["osint.tlp"], &["tlp"]),
            (
                "osint.confidence_id",
                &["osint.confidence"],
                &["ioc_confidence", "threat_confidence"],
            ),
            ("osint.risk_score", &["osint.risk_score"], &["ioc_risk_score"]),
            ("osint.src_url", &["osint.src_url"], &["ioc_url", "osint_url"]),
        ];
        for &(target, rpaths, rleaves) in osint_rules {
            if let Some(f) = find_best_field(rpaths, rleaves, target, &claimed_sources) {
                try_insert(target, f, &mut candidates, &mut claimed_sources);
            }
        }
    }

    // A6. Load Balancer & Network Proxy (`load_balancer`, `network_proxy` profiles)
    if has_lb_signal {
        let lb_rules: &[(&str, &[&str], &[&str])] = &[
            (
                "load_balancer.name",
                &["load_balancer.name"],
                &["lb_name", "load_balancer_name", "alb_name", "elb_name", "nlb_name"],
            ),
            (
                "load_balancer.uid",
                &["load_balancer.uid"],
                &["lb_uid", "load_balancer_id", "target_group_arn"],
            ),
            ("load_balancer.ip", &["load_balancer.ip"], &["lb_ip", "load_balancer_ip"]),
            (
                "load_balancer.code",
                &["load_balancer.code"],
                &["lb_status_code", "target_status_code"],
            ),
            (
                "load_balancer.classification",
                &["load_balancer.classification"],
                &["lb_classification"],
            ),
            (
                "load_balancer.error_message",
                &["load_balancer.error_message"],
                &["lb_error"],
            ),
            (
                "load_balancer.status_detail",
                &["load_balancer.status_detail"],
                &["lb_status_detail"],
            ),
        ];
        for &(target, rpaths, rleaves) in lb_rules {
            if let Some(f) = find_best_field(rpaths, rleaves, target, &claimed_sources) {
                try_insert(target, f, &mut candidates, &mut claimed_sources);
            }
        }
    }
    if has_proxy_signal {
        let proxy_rules: &[(&str, &[&str], &[&str])] = &[
            ("proxy_endpoint.ip", &["proxy_endpoint.ip"], &["proxy_ip"]),
            (
                "proxy_endpoint.hostname",
                &["proxy_endpoint.hostname"],
                &["proxy_host", "proxy_hostname"],
            ),
            ("proxy_endpoint.port", &["proxy_endpoint.port"], &["proxy_port"]),
            ("proxy_endpoint.name", &["proxy_endpoint.name"], &["proxy_name"]),
            ("proxy_endpoint.domain", &["proxy_endpoint.domain"], &["proxy_domain"]),
        ];
        for &(target, rpaths, rleaves) in proxy_rules {
            if let Some(f) = find_best_field(rpaths, rleaves, target, &claimed_sources) {
                try_insert(target, f, &mut candidates, &mut claimed_sources);
            }
        }
    }

    // A7. Data Classification (`data_classification` profile)
    if matched_profiles.contains("data_classification") {
        if let Some(dc_prefix) = pick_best_parent_prefix(
            &existing_targets,
            &leaf_by_path,
            &[
                "file.data_classification",
                "email.data_classification",
                "metadata.data_classification",
            ],
            ".confidentiality_id",
        ) {
            let full = format!("{dc_prefix}.confidentiality_id");
            if let Some(f) = find_best_field(
                &[],
                &[
                    "data_classification",
                    "confidentiality",
                    "sensitivity_label",
                    "classification_label",
                    "dlp_classification",
                ],
                &full,
                &claimed_sources,
            ) {
                try_insert(&full, f, &mut candidates, &mut claimed_sources);
            }
        }
    }

    // A8. High-ROI Cross-Class Provenance, Network, Host, Linux Process, Email & Security Control
    let general_rules: &[(&str, &[&str], &[&str])] = &[
        // Metadata provenance (Sentinel `_CL` `Type`, WinEvent XML `Channel`/`EventRecordID`, Syslog `facility`, Corelight `write_ts`, CommonSecurityLog)
        (
            "metadata.log_name",
            &["event.system.channel"],
            &["log_name", "channel"],
        ),
        (
            "metadata.logged_time",
            &[],
            &[
                "write_ts",
                "_write_ts",
                "timegenerated",
                "time_generated",
                "logged_time",
                "ingestion_time",
                "ingestiontime",
            ],
        ),
        (
            "metadata.processed_time",
            &[],
            &["timegenerated", "time_generated", "processed_time", "received_time"],
        ),
        (
            "metadata.event_code",
            &[],
            &[
                "device_event_class_id",
                "deviceeventclassid",
                "logid",
                "event_code",
                "eventid",
                "event_id",
            ],
        ),
        (
            "metadata.original_event_uid",
            &[],
            &["original_event_uid", "audit_id"],
        ),
        (
            "metadata.correlation_uid",
            &[],
            &["correlation_id", "correlationid", "tx_id", "event_group_id", "eventgroupid"],
        ),
        (
            "metadata.sequence",
            &["event.system.eventrecordid"],
            &[
                "event_record_id",
                "eventrecordid",
                "sequencenum",
                "sequence_num",
                "seq_num",
                "sequence_number",
                "seqnum",
            ],
        ),
        ("metadata.log_facility", &[], &["log_facility", "facility"]),
        (
            "metadata.log_provider",
            &["event.system.provider.@name"],
            &["log_provider", "sourcesystem", "source_system"],
        ),
        (
            "metadata.product.vendor_name",
            &[],
            &["devicevendor", "device_vendor", "eventvendor", "event_vendor"],
        ),
        (
            "metadata.product.name",
            &[],
            &["deviceproduct", "device_product", "eventproduct", "event_product"],
        ),
        (
            "metadata.product.version",
            &[],
            &["deviceversion", "device_version", "eventproductversion", "event_product_version"],
        ),
        (
            "metadata.log_version",
            &[],
            &["schema_version", "schemaversion", "log_version", "logversion", "format_version", "version"],
        ),
        (
            "metadata.product.feature.name",
            &[],
            &["vpn_feature_name", "feature_name", "blade"],
        ),
        // Network flow extras
        ("connection_info.community_uid", &[], &["community_id"]),
        ("connection_info.flag_history", &[], &["flag_history"]),
        ("dst_endpoint.svc_name", &["dst_endpoint.svc_name"], &["service_id", "serviceid", "svc_name"]),
        ("traffic.bytes_missed", &[], &["missed_bytes"]),
        ("ja4_fingerprint_list.value", &["tls.ja4"], &["ja4", "ja4_fingerprint"]),
        // Host / OS / Hardware
        ("device.name", &[], &["originsicname", "origin_sic_name", "device_display_name"]),
        ("device.os.version", &[], &["os_version", "endpoint_os_version"]),
        (
            "device.hw_info.cpu_architecture",
            &["node_labels.kubernetes.io/arch"],
            &["cpu_architecture", "cpu_arch"],
        ),
        // Linux process credentials (`linux/linux_users` profile on 1007/1001)
        ("process.euid", &[], &["euid", "effective_uid"]),
        ("process.egid", &[], &["egid", "effective_gid"]),
        ("process.auid", &[], &["auid", "audit_uid"]),
        ("process.tid", &["process_exec.process.tid", "process_kprobe.process.tid"], &["tid", "thread_id"]),
        ("process.session.terminal", &[], &["tty"]),
        // CloudTrail / API session provenance
        ("actor.invoked_by", &["useridentity.invokedby"], &["invoked_by"]),
        (
            "actor.session.created_time",
            &["useridentity.sessioncontext.attributes.creationdate"],
            &["session_created_time"],
        ),
        // Email auth / HTTP request UID & latency / Duration
        ("email_auth.dkim_domain", &["filter.modules.dkimv.domain"], &["dkim_domain"]),
        ("http_response.latency", &[], &["response_latency", "origin_duration"]),
        ("http_request.uid", &["x-request-id"], &["x_request_id", "request_id"]),
        ("duration", &["metrics.latencyms"], &["latency_ms", "latencyms", "duration_ms"]),
        // Security Control (`firewall_rule`, `attacks`)
        (
            "firewall_rule.name",
            &["firewall_rule.name"],
            &["firewall_rule_name", "fw_rule"],
        ),
        (
            "firewall_rule.uid",
            &["firewall_rule.uid"],
            &["firewall_rule_id", "ruleset_id", "ruleid"],
        ),
        (
            "firewall_rule.category",
            &["firewall_rule.category"],
            &["layer_name", "layername", "policy_layer", "rule_category", "rule_layer"],
        ),
        (
            "attacks.technique.uid",
            &["attacks.technique.uid"],
            &["mitre_technique_id", "technique_id"],
        ),
        (
            "attacks.technique.name",
            &["attacks.technique.name"],
            &["mitre_technique", "technique_name"],
        ),
        (
            "attacks.tactic.uid",
            &["attacks.tactic.uid"],
            &["mitre_tactic_id", "tactic_id"],
        ),
        (
            "attacks.tactic.name",
            &["attacks.tactic.name"],
            &["mitre_tactic", "tactic_name"],
        ),
    ];
    for &(target, rpaths, rleaves) in general_rules {
        // Avoid binding bare `device.os.*` / `process.session.*` if parent entity doesn't exist
        if target.starts_with("device.os.")
            && !existing_targets.iter().any(|t| t.starts_with("device."))
        {
            continue;
        }
        if target.starts_with("process.")
            && !existing_targets.iter().any(|t| t.starts_with("process."))
        {
            continue;
        }
        if target == "firewall_rule.category"
            && !existing_targets.iter().any(|t| t.starts_with("firewall_rule."))
        {
            continue;
        }
        if target == "dst_endpoint.svc_name"
            && !existing_targets.iter().any(|t| t.starts_with("dst_endpoint."))
        {
            continue;
        }
        if target == "metadata.log_version" {
            if let Some(f) = find_best_field(rpaths, rleaves, target, &claimed_sources) {
                let is_nested_non_meta_bare_version = f.leaf_name == "version"
                    && f.path_segments.len() >= 2
                    && !f.path_segments[f.path_segments.len() - 2]
                        .eq_ignore_ascii_case("metadata")
                    && !is_top_or_shallow_wrapper(f);
                if !is_nested_non_meta_bare_version {
                    try_insert(target, f, &mut candidates, &mut claimed_sources);
                }
            }
            continue;
        }
        if let Some(f) = find_best_field(rpaths, rleaves, target, &claimed_sources) {
            try_insert(target, f, &mut candidates, &mut claimed_sources);
        }
    }
    // Promote Sentinel table `Type` (e.g. `Corelight_v3_conn_CL`, `CommonSecurityLog`, `SecurityEvent`)
    // and Corelight/Zeek stream `path` (non-filepath stream label like `conn`, `dns`, `ssl`, `http`)
    // into `metadata.log_name` (or `metadata.product.feature.name` if `log_name` is already bound).
    for cand_leaf in ["path", "type"] {
        if let Some(f) = sorted_fields.iter().copied().find(|f| {
            f.leaf_name == cand_leaf
                && !f.is_array
                && f.non_empty_count > 0
                && !is_sentinel_only(f)
                && f.path_segments.len() == 1
                && !claimed_sources.contains(&f.path.to_ascii_lowercase())
                && ((cand_leaf == "path"
                    && f.file_path_ratio < 0.5
                    && f.url_path_ratio < 0.5
                    && f.sample_values
                        .iter()
                        .all(|v| !v.contains('/') && !v.contains('\\') && v.len() <= 40))
                    || (cand_leaf == "type"
                        && f.sample_values.iter().any(|v| {
                            v.ends_with("_CL")
                                || v.ends_with("Log")
                                || v.ends_with("Logs")
                                || v.ends_with("Event")
                                || v.ends_with("Events")
                                || v == "Syslog"
                                || v == "CommonSecurityLog"
                        })))
        }) {
            let target = if !existing_targets.contains("metadata.log_name")
                && !candidates.contains_key("metadata.log_name")
            {
                "metadata.log_name"
            } else if !existing_targets.contains("metadata.product.feature.name")
                && !candidates.contains_key("metadata.product.feature.name")
            {
                "metadata.product.feature.name"
            } else if !existing_targets.contains("metadata.product.name")
                && !candidates.contains_key("metadata.product.name")
            {
                "metadata.product.name"
            } else {
                continue;
            };
            try_insert(target, f, &mut candidates, &mut claimed_sources);
        }
    }

    // =========================================================================
    // TIER A9: Cross-Standard Enterprise Vocabulary Auto-Binder
    // (CEF/ArcSight, LEEF/QRadar, W3C ELFF, Elastic ECS / Splunk CIM)
    // =========================================================================
    let mut cross_entries: Vec<(u8, u8, String, &FieldShapeProfile)> = Vec::new();
    for &f in &sorted_fields {
        if f.non_empty_count == 0
            || is_sentinel_only(f)
            || f.path_segments
                .first()
                .is_some_and(|s| s.eq_ignore_ascii_case("_envelope"))
            || f.path_segments.iter().any(|s| s == "*")
        {
            continue;
        }
        let Some(concept_key) = resolve_cross_standard_key(f) else {
            continue;
        };
        if is_short_or_generic_cross_standard_key(&concept_key)
            && !is_top_or_shallow_wrapper(f)
            && !(concept_key == "sev"
                && matches!(
                    f.leaf_name.as_str(),
                    "severity" | "logseverity" | "log_severity" | "eventseverity" | "event_severity"
                ))
        {
            continue;
        }
        let pass_prio = cross_standard_pass_priority(&concept_key);
        let sub_prio = cross_standard_sub_priority(&concept_key, class_uid);
        cross_entries.push((pass_prio, sub_prio, concept_key, f));
    }
    cross_entries.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.3.path_segments.len().cmp(&b.3.path_segments.len()))
            .then_with(|| b.3.non_empty_count.cmp(&a.3.non_empty_count))
            .then_with(|| a.3.path.cmp(&b.3.path))
    });
    for (_, _, concept_key, f) in cross_entries {
        if concept_key == "sev" {
            if branch.severity_source.is_none()
                && source_available(f, "severity_id", &claimed_sources)
            {
                branch.severity_source = Some(build_base_op(f));
                claimed_sources.insert(f.path.to_ascii_lowercase());
            }
            continue;
        }
        let Some(targets) = cross_standard_ocsf_targets(&concept_key) else {
            continue;
        };
        let raw_parent_tokens: HashSet<String> = f
            .path_segments
            .iter()
            .take(f.path_segments.len().saturating_sub(1))
            .flat_map(|seg| split_ident_tokens(&canonical_snake_ident(seg)))
            .collect();
        let all_raw_tokens: HashSet<String> = f
            .path_segments
            .iter()
            .flat_map(|seg| split_ident_tokens(&canonical_snake_ident(seg)))
            .collect();

        for &target_path in targets {
            if !source_available(f, target_path, &claimed_sources) {
                continue;
            }
            if !contract.attribute_exists(class_uid, target_path) {
                continue;
            }
            if existing_targets.contains(target_path) || candidates.contains_key(target_path) {
                continue;
            }
            if has_role_conflict(&all_raw_tokens, &raw_parent_tokens, f, target_path) {
                continue;
            }
            if target_path == "malware" {
                if try_insert_malware_binding(
                    contract,
                    class_uid,
                    f,
                    &existing_targets,
                    &mut candidates,
                    &mut claimed_sources,
                ) {
                    break;
                }
                continue;
            }
            if matches!(target_path, "file.hashes" | "process.file.hashes") {
                if try_insert_hash_binding(
                    contract,
                    class_uid,
                    target_path,
                    &concept_key,
                    f,
                    &existing_targets,
                    &mut candidates,
                    &mut claimed_sources,
                ) {
                    break;
                }
                continue;
            }
            // `process.parent_process.name` is excluded from `leaf_by_path` by the cyclic
            // `process -> process` traversal guard in `enumerate_bindable_leaf_paths`, even
            // though `contract.attribute_exists(1007, "process.parent_process.name")` is true.
            if target_path == "process.parent_process.name" {
                if !f.is_array
                    && f.ip_ratio < 0.5
                    && f.int_ratio < 0.5
                    && f.bool_ratio < 0.5
                    && f.url_ratio < 0.5
                {
                    candidates.insert(
                        target_path.to_string(),
                        CandidateBinding {
                            target_path: target_path.to_string(),
                            transform: TransformOp::ToString {
                                input: Box::new(build_base_op(f)),
                            },
                            source_path: Some(f.path.clone()),
                            source_null_rate: f.null_rate,
                            is_synthesized_anchor: false,
                        },
                    );
                    claimed_sources.insert(f.path.to_ascii_lowercase());
                    break;
                }
                continue;
            }
            if !cross_standard_parent_anchor_ready(target_path, &existing_targets, &candidates) {
                continue;
            }
            let Some(&leaf) = leaf_by_path.get(target_path) else {
                continue;
            };
            if !cross_standard_shape_compatible(target_path, leaf, f) {
                continue;
            }
            if try_insert(target_path, f, &mut candidates, &mut claimed_sources) {
                break;
            }
        }
    }

    // =========================================================================
    // TIER A10: General Security-Telemetry Key-Stemming & Abbreviation Binder
    // with Strict Value-Shape Disambiguation (zero vendor hardcoding)
    // =========================================================================
    let has_w3c_client = cluster_has_w3c_client_fields(&cluster.fields);
    let has_local_ep = cluster_has_local_endpoint_fields(&cluster.fields);
    let mut stemmed_entries: Vec<(u8, u8, CanonicalStemmedKey, &FieldShapeProfile)> = Vec::new();
    for &f in &sorted_fields {
        if f.non_empty_count == 0
            || is_sentinel_only(f)
            || f.path_segments
                .first()
                .is_some_and(|s| s.eq_ignore_ascii_case("_envelope"))
            || f.path_segments.iter().any(|s| s == "*")
        {
            continue;
        }
        let key_lc = f.path.to_ascii_lowercase();
        if claimed_sources.contains(&key_lc) {
            continue;
        }
        let stemmed = canonicalize_telemetry_key(f, has_w3c_client, has_local_ep);
        if stemmed.concept_without_dir.is_empty() && stemmed.expanded_tokens.is_empty() {
            continue;
        }
        let (pass_prio, sub_prio) = stemmed_pass_priority(&stemmed, class_uid);
        stemmed_entries.push((pass_prio, sub_prio, stemmed, f));
    }
    stemmed_entries.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.3.path_segments.len().cmp(&b.3.path_segments.len()))
            .then_with(|| b.3.non_empty_count.cmp(&a.3.non_empty_count))
            .then_with(|| a.3.path.cmp(&b.3.path))
    });
    for (_, _, stemmed, f) in stemmed_entries {
        bind_stemmed_field_candidate(
            contract,
            class_uid,
            &stemmed,
            f,
            branch,
            &leaf_by_path,
            &existing_targets,
            &source_consumers,
            &mut candidates,
            &mut claimed_sources,
        );
    }

    // =========================================================================
    // TIER B: Generic Full-Schema Contract-Driven Direct-Match (All ~1,000+ Leaves)
    // =========================================================================
    let mut tier_b_scored: Vec<(f64, &str, &FieldShapeProfile)> = Vec::new();
    for f in &sorted_fields {
        if f.non_empty_count == 0
            || is_sentinel_only(f)
            || f.path_segments
                .first()
                .is_some_and(|s| s.eq_ignore_ascii_case("_envelope"))
        {
            continue;
        }
        let key_lc = f.path.to_ascii_lowercase();
        if claimed_sources.contains(&key_lc) || source_consumers.contains_key(&key_lc) {
            continue;
        }
        let norm_raw_path = normalize_dotted_path(&f.path_segments);
        let canon_leaf = canonical_snake_ident(&f.leaf_name);
        let raw_parent_tokens: HashSet<String> = f
            .path_segments
            .iter()
            .take(f.path_segments.len().saturating_sub(1))
            .flat_map(|seg| split_ident_tokens(&canonical_snake_ident(seg)))
            .collect();
        let immediate_parent_tokens: HashSet<String> = if f.path_segments.len() >= 2 {
            split_ident_tokens(&canonical_snake_ident(
                &f.path_segments[f.path_segments.len() - 2],
            ))
            .into_iter()
            .collect()
        } else {
            HashSet::new()
        };
        let all_raw_tokens: HashSet<String> = f
            .path_segments
            .iter()
            .flat_map(|seg| split_ident_tokens(&canonical_snake_ident(seg)))
            .collect();
        let expanded_parent_tokens = expand_domain_parent_synonyms(&all_raw_tokens, &norm_raw_path);
        let raw_canon_leaf = f
            .path_segments
            .last()
            .map(|s| canonical_snake_ident(s))
            .unwrap_or_else(|| canon_leaf.clone());
        let expanded_leaf_synonyms =
            expand_domain_leaf_synonyms(&raw_canon_leaf, &all_raw_tokens, &norm_raw_path);

        let mut field_matches: Vec<(f64, &BindableLeafPath)> = Vec::new();
        for leaf in leaves.iter() {
            if leaf.ancestor_is_array {
                continue;
            }
            if existing_targets.contains(&leaf.path) || candidates.contains_key(&leaf.path) {
                continue;
            }
            if leaf.path.starts_with("evidences.")
                || leaf.path.starts_with("cumulative_")
                || leaf.path.starts_with("additional_")
                || (leaf.path.starts_with("proxy_") && !has_proxy_signal)
            {
                continue;
            }
            // Gate profile-specific leaves on matched profiles
            if !leaf.profiles.is_empty()
                && !leaf.profiles.iter().all(|p| matched_profiles.contains(p))
            {
                continue;
            }
            // Never stringify numeric enum codes into string sibling captions when `*_id` exists (e.g. DNS `opcode: 0`).
            if leaf.info.field_type == ContractFieldType::String
                && f.int_ratio >= 0.5
                && leaf_by_path.contains_key(format!("{}_id", leaf.path).as_str())
            {
                continue;
            }
            if has_role_conflict(&all_raw_tokens, &raw_parent_tokens, f, &leaf.path) {
                continue;
            }

            let score = score_leaf_match(
                leaf,
                &norm_raw_path,
                &canon_leaf,
                &raw_parent_tokens,
                &immediate_parent_tokens,
                &expanded_parent_tokens,
                &expanded_leaf_synonyms,
                &existing_targets,
                &candidates,
            );
            if score >= 7.5 {
                let base_op = build_base_op(f);
                if coerce_for_leaf(leaf, f, base_op).is_some() {
                    field_matches.push((score, leaf));
                }
            }
        }
        if field_matches.is_empty() {
            continue;
        }
        field_matches.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.depth.cmp(&b.1.depth))
                .then_with(|| a.1.path.cmp(&b.1.path))
        });
        // Ambiguity tie guard: if top 2 belong to unrelated parent objects within 1.0 pt, skip.
        if field_matches.len() >= 2 {
            let (s1, l1) = field_matches[0];
            let (s2, l2) = field_matches[1];
            if (s1 - s2) < 1.0 && l1.parent_object_path != l2.parent_object_path {
                continue;
            }
        }
        let (best_score, best_leaf) = field_matches[0];
        tier_b_scored.push((best_score, best_leaf.path.as_str(), f));
    }

    tier_b_scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(b.1))
            .then_with(|| a.2.path.cmp(&b.2.path))
    });
    for (_, target_path, f) in tier_b_scored {
        if !source_available(f, target_path, &claimed_sources) {
            continue;
        }
        try_insert(target_path, f, &mut candidates, &mut claimed_sources);
    }

    // =========================================================================
    // TIER C: Value-Shape Fallback Binder (unmapped IP, embedded structured IP,
    //         email, MAC, cryptographic hash, timestamp — strictly shape-verified)
    // =========================================================================
    bind_value_shape_fallbacks(
        contract,
        class_uid,
        &sorted_fields,
        has_w3c_client,
        has_local_ep,
        branch,
        &leaf_by_path,
        &existing_targets,
        &source_consumers,
        &mut candidates,
        &mut claimed_sources,
    );

    if candidates.is_empty() {
        return;
    }

    // =========================================================================
    // ANCHOR SYNTHESIS (Deterministic, Lossless — Only When Dynamic Leaves Exist)
    // =========================================================================
    synthesize_safe_anchors(
        contract,
        class_uid,
        branch,
        &leaf_by_path,
        &existing_targets,
        &sorted_fields,
        &mut candidates,
    );

    // =========================================================================
    // FIXED-POINT BOTTOM-UP OBJECT-CONSTRAINT PRUNING (ZERO SEM006_SILENT_NULL)
    // =========================================================================
    prune_unsatisfied_objects(contract, class_uid, &existing_targets, &mut candidates);

    // Class-level profile guard: never emit `api.*` on non-6003 without `cloud.provider`.
    if class_uid != 6003 {
        let has_cloud_prov =
            existing_targets.contains("cloud.provider") || candidates.contains_key("cloud.provider");
        if !has_cloud_prov {
            candidates.retain(|k, _| !k.starts_with("api."));
        }
    }

    if candidates.is_empty() {
        return;
    }

    // =========================================================================
    // COMMIT BINDINGS & SYNC `explicit_profiles`
    // =========================================================================
    for cand in candidates.into_values() {
        branch.bindings.push(FieldBinding {
            target_path: cand.target_path,
            transform: cand.transform,
            omit_if_empty: true,
        });
    }

    let all_paths: BTreeSet<String> = branch
        .bindings
        .iter()
        .map(|b| {
            crate::vrl_compiler::canonicalize_target_path(contract, class_uid, &b.target_path)
                .unwrap_or(&b.target_path)
                .to_string()
        })
        .collect();
    let declared: BTreeSet<String> = branch.explicit_profiles.iter().cloned().collect();
    let has_cloud_bound = all_paths.iter().any(|p| p == "cloud" || p.starts_with("cloud."));
    let has_osint_bound = all_paths.iter().any(|p| p == "osint" || p.starts_with("osint."));
    let inferred = contract.infer_required_profiles_with_declared(class_uid, &all_paths, &declared);
    for prof in inferred {
        if prof == "cloud" && !has_cloud_bound {
            continue;
        }
        if prof == "osint" && !has_osint_bound {
            continue;
        }
        if !branch.explicit_profiles.contains(&prof) {
            branch.explicit_profiles.push(prof);
        }
    }
}

fn pick_best_parent_prefix<'a>(
    existing_targets: &HashSet<String>,
    leaf_by_path: &HashMap<&str, &BindableLeafPath>,
    prefixes: &[&'a str],
    probe_suffix: &str,
) -> Option<&'a str> {
    // Prefer a prefix whose enclosing parent object already has Layer-1 bindings.
    for &pref in prefixes {
        let probe = format!("{pref}{probe_suffix}");
        if !leaf_by_path.contains_key(probe.as_str()) {
            continue;
        }
        let parent_root = pref.split('.').next().unwrap_or("");
        if parent_root == "metadata"
            || existing_targets
                .iter()
                .any(|t| t == parent_root || t.starts_with(&format!("{parent_root}.")))
        {
            return Some(pref);
        }
    }
    // Otherwise allow first contract-valid prefix whose parent is `metadata` or container-capable.
    for &pref in prefixes {
        let probe = format!("{pref}{probe_suffix}");
        if leaf_by_path.contains_key(probe.as_str()) {
            return Some(pref);
        }
    }
    None
}

/// Cross-standard enterprise vocabulary lookup mapping normalized lowercase field names from
/// CEF/ArcSight, LEEF/QRadar, W3C ELFF, Elastic ECS, and Splunk CIM to ranked candidate canonical
/// OCSF 1.10.0 target paths.
///
/// Every returned target path is verified against `contract.attribute_exists(class_uid, target)`,
/// Layer-1 non-overwrite rules, `has_role_conflict`, empirical shape/type guards, and bottom-up
/// `prune_unsatisfied_objects` before committing.
fn cross_standard_ocsf_targets(key: &str) -> Option<&'static [&'static str]> {
    match key {
        // ---- CEF / ArcSight ----
        "src" => Some(&["src_endpoint.ip", "src_endpoint.hostname"]),
        "spt" => Some(&["src_endpoint.port"]),
        "shost" => Some(&["src_endpoint.hostname", "src_endpoint.ip"]),
        "smac" => Some(&["src_endpoint.mac"]),
        "suser" => Some(&[
            "actor.user.email_addr",
            "actor.user.name",
            "user.email_addr",
            "user.name",
        ]),
        "sntdom" => Some(&["actor.user.domain", "user.domain"]),
        "suid" => Some(&["actor.user.uid", "user.uid"]),
        "dst" => Some(&["dst_endpoint.ip", "dst_endpoint.hostname"]),
        "dpt" => Some(&["dst_endpoint.port"]),
        "dhost" => Some(&[
            "dst_endpoint.hostname",
            "http_request.url.hostname",
            "dst_endpoint.ip",
        ]),
        "dmac" => Some(&["dst_endpoint.mac"]),
        "duser" => Some(&[
            "user.email_addr",
            "user.name",
            "actor.user.email_addr",
            "actor.user.name",
        ]),
        "dntdom" => Some(&["user.domain", "actor.user.domain"]),
        "duid" => Some(&["user.uid", "actor.user.uid"]),
        "dvchost" => Some(&["device.hostname", "device.ip"]),
        "dvc" => Some(&["device.ip", "device.hostname"]),
        "dvcmac" => Some(&["device.mac"]),
        "dvcpid" => Some(&["actor.process.pid", "process.pid"]),
        "act" => Some(&["action", "disposition"]),
        "cat" => Some(&["http_request.url.categories", "firewall_rule.category"]),
        "in" => Some(&["traffic.bytes_in"]),
        "out" => Some(&["traffic.bytes_out"]),
        "proto" => Some(&[
            "connection_info.protocol_name",
            "connection_info.protocol_num",
        ]),
        "app" => Some(&["app_name"]),
        "request" => Some(&["http_request.url.url_string", "http_request.url.path"]),
        "requestmethod" => Some(&["http_request.http_method"]),
        "requestclientapplication" => Some(&["http_request.user_agent"]),
        "fname" => Some(&["file.name", "process.file.name"]),
        "fpath" => Some(&["file.path", "process.file.path"]),
        "fsize" => Some(&["file.size", "process.file.size"]),
        "filehash" => Some(&["file.hashes", "process.file.hashes"]),
        "oldfilepath" => Some(&["file_result.path", "file.path"]),
        "sproc" => Some(&["actor.process.name", "process.parent_process.name"]),
        "dproc" => Some(&["process.name", "actor.process.name"]),
        "msg" => Some(&["message"]),
        "reason" => Some(&["status_detail", "message"]),
        "deviceexternalid" => Some(&["device.uid"]),
        "externalid" => Some(&["metadata.original_event_uid"]),
        "cnt" => Some(&["count"]),

        // ---- LEEF / QRadar ----
        "usrname" => Some(&[
            "user.email_addr",
            "user.name",
            "actor.user.email_addr",
            "actor.user.name",
        ]),
        "identhostname" => Some(&["src_endpoint.hostname", "device.hostname"]),
        "identhost" => Some(&["src_endpoint.hostname", "src_endpoint.ip", "device.hostname"]),
        "srcport" => Some(&["src_endpoint.port"]),
        "dstport" => Some(&["dst_endpoint.port"]),
        "srcbytes" => Some(&["traffic.bytes_out"]),
        "dstbytes" => Some(&["traffic.bytes_in"]),
        "srcpackets" => Some(&["traffic.packets_out"]),
        "dstpackets" => Some(&["traffic.packets_in"]),
        "srcmac" => Some(&["src_endpoint.mac"]),
        "dstmac" => Some(&["dst_endpoint.mac"]),
        "srcpostnat" => Some(&["proxy_endpoint.ip", "src_endpoint.intermediate_ips"]),
        "dstpostnat" => Some(&["dst_endpoint.intermediate_ips", "proxy_endpoint.ip"]),
        "srcpostnatport" => Some(&["proxy_endpoint.port", "src_endpoint.proxy_endpoint.port"]),
        "dstpostnatport" => Some(&["dst_endpoint.proxy_endpoint.port", "proxy_endpoint.port"]),
        "reqmethod" => Some(&["http_request.http_method"]),
        "respcode" => Some(&["http_response.code"]),
        "devname" => Some(&["device.hostname", "device.name"]),
        "dept" => Some(&["actor.user.org.name", "user.org.name"]),
        "rule" => Some(&["firewall_rule.name", "policy.name"]),
        "url" => Some(&["http_request.url.url_string", "http_request.url.path"]),
        "useragent" => Some(&["http_request.user_agent"]),
        "threatname" => Some(&["malware"]),
        "riskscore" => Some(&["risk_score"]),

        // ---- W3C ELFF / Proxy / Web ----
        "c_ip" => Some(&["src_endpoint.ip"]),
        "s_ip" => Some(&["dst_endpoint.ip", "proxy_endpoint.ip"]),
        "c_port" => Some(&["src_endpoint.port"]),
        "s_port" => Some(&["dst_endpoint.port", "proxy_endpoint.port"]),
        "cs_username" => Some(&[
            "actor.user.email_addr",
            "actor.user.name",
            "user.email_addr",
            "user.name",
        ]),
        "cs_method" => Some(&["http_request.http_method"]),
        "cs_host" => Some(&["http_request.url.hostname", "dst_endpoint.hostname"]),
        "cs_uri_stem" | "cs_uri_path" => Some(&["http_request.url.path"]),
        "cs_uri_query" => Some(&["http_request.url.query_string"]),
        "cs_uri_scheme" => Some(&["http_request.url.scheme"]),
        "cs_uri_port" => Some(&["http_request.url.port", "dst_endpoint.port"]),
        "cs_referer" | "cs_referrer" => Some(&["http_request.referrer"]),
        "cs_user_agent" => Some(&["http_request.user_agent"]),
        "cs_bytes" => Some(&["traffic.bytes_out"]),
        "sc_bytes" => Some(&["traffic.bytes_in"]),
        "sc_status" => Some(&["http_response.code"]),
        "sc_filter_result" => Some(&["disposition", "action"]),
        "cs_categories" => Some(&["http_request.url.categories"]),
        "rs_content_type" => Some(&["http_response.content_type"]),
        "s_supplier_ip" => Some(&["dst_endpoint.ip", "proxy_endpoint.ip"]),
        "s_supplier_name" => Some(&["dst_endpoint.hostname", "proxy_endpoint.hostname"]),
        "s_supplier_country" => Some(&["dst_endpoint.location.country"]),
        "time_taken" => Some(&["duration", "http_response.latency"]),
        "x_forwarded_for" => Some(&[
            "http_request.x_forwarded_for",
            "src_endpoint.intermediate_ips",
        ]),
        "x_virus_id" => Some(&["malware"]),
        "cs_threat_risk" => Some(&["risk_score"]),

        // ---- Elastic ECS / Splunk CIM / Firewall / Proxy Common ----
        "clientip" | "sourceip" | "srcip" | "senderip" => Some(&["src_endpoint.ip", "evidences.src_endpoint.ip"]),
        "serverip" | "destinationip" | "dstip" => Some(&["dst_endpoint.ip", "evidences.dst_endpoint.ip"]),
        "clientpublicip" => Some(&["proxy_endpoint.ip", "src_endpoint.intermediate_ips"]),
        "bytesin" | "rcvd" | "responderbytes" => Some(&["traffic.bytes_in"]),
        "bytesout" | "sent" | "initiatorbytes" => Some(&["traffic.bytes_out"]),
        "packetsin" | "rpkt" | "responderpackets" => Some(&["traffic.packets_in"]),
        "packetsout" | "spkt" | "initiatorpackets" => Some(&["traffic.packets_out"]),
        "fw" => Some(&["device.ip", "device.hostname"]),
        "sn" | "deviceuuid" => Some(&["device.uid"]),
        "connectionid" | "queueid" => Some(&["connection_info.uid", "metadata.correlation_uid"]),
        "ingressinterface" => Some(&["src_endpoint.interface_name"]),
        "egressinterface" => Some(&["dst_endpoint.interface_name"]),
        "accesscontrolruleaction" => Some(&["action", "disposition"]),
        "accesscontrolrulename" => Some(&["firewall_rule.name", "policy.name"]),
        "accesscontrolrulereason" => Some(&["status_detail", "message"]),
        "acpolicy" => Some(&["policy.name"]),
        "applicationprotocol" => Some(&["app_name"]),
        "cacheaction" => Some(&["disposition", "status_detail"]),
        "httpstatus" => Some(&["http_response.code"]),
        "httptarget" => Some(&["http_request.url.path", "http_request.url.url_string"]),
        "httpversion" => Some(&["http_request.version"]),
        "locip" | "remoteaddress" | "subjectip" => Some(&["src_endpoint.ip"]),
        "locport" | "subjectport" => Some(&["src_endpoint.port"]),
        "remip" | "vserver" | "assignedip" => Some(&["dst_endpoint.ip", "src_endpoint.ip"]),
        "remport" => Some(&["dst_endpoint.port"]),
        "natip" | "relayip" => Some(&["proxy_endpoint.ip", "src_endpoint.intermediate_ips"]),
        "vpntunnel" | "conn" | "sessionid" => Some(&["connection_info.uid", "metadata.correlation_uid"]),
        "cmdset" | "commandclass" | "actionid" => Some(&["api.operation", "action"]),
        "acctstatustype" | "dhcptype" => Some(&["action", "status_detail"]),
        "dn" => Some(&["user.uid", "actor.user.uid"]),
        "etime" => Some(&["duration"]),
        "serverprincipalname" => Some(&["actor.user.name", "user.name"]),
        "databaseprincipalname" => Some(&["user.name", "actor.user.name"]),
        "databasename" => Some(&["resources.name", "dst_endpoint.name"]),
        "sqltext" | "statement" => Some(&["message"]),
        "userhost" => Some(&["src_endpoint.hostname", "src_endpoint.ip"]),
        "returncode" => Some(&["status_code"]),
        "objectname" => Some(&["file.path", "resources.name"]),
        "objecttype" => Some(&["file.type", "resources.type"]),
        "nasname" => Some(&["device.hostname", "device.name"]),
        "nasport" => Some(&["device.uid"]),
        "displayname" => Some(&["actor.user.name", "user.name"]),
        "accessor" => Some(&["actor.session.uid"]),
        "clienttoken" => Some(&["actor.user.credential_uid"]),
        "tunnelip" => Some(&["src_endpoint.intermediate_ips", "src_endpoint.ip"]),
        "relay" => Some(&["dst_endpoint.hostname", "dst_endpoint.ip"]),
        "delay" => Some(&["duration"]),
        "icid" => Some(&["connection_info.uid"]),
        "mid" => Some(&["metadata.correlation_uid"]),
        "sub" => Some(&["api.service.name"]),
        "opid" => Some(&["api.request.uid"]),
        "recipientstatus" => Some(&["status_detail"]),
        "connectorid" => Some(&["metadata.log_provider", "service.name"]),
        "sourcecontext" => Some(&["status_detail"]),
        "returnpath" => Some(&["email.reply_to"]),
        "totalbytes" => Some(&["email.size", "traffic.bytes"]),
        "originalclientip" => Some(&["src_endpoint.ip"]),
        "originalserverip" => Some(&["dst_endpoint.ip"]),
        "clienthostname" => Some(&["src_endpoint.hostname"]),
        "serverhostname" => Some(&["dst_endpoint.hostname"]),
        "subjectusername" => Some(&["actor.user.name", "user.name"]),
        "subjectdomainname" => Some(&["actor.user.domain", "user.domain"]),
        "subjectusersid" => Some(&["actor.user.uid", "user.uid"]),
        "accesslist" => Some(&["action", "status_detail"]),
        "framedipaddress" => Some(&["src_endpoint.ip"]),
        "nasipaddress" => Some(&["device.ip"]),
        "callingstationid" => Some(&["src_endpoint.uid"]),
        "networkdevicename" => Some(&["device.hostname"]),
        "destinationipaddress" => Some(&["dst_endpoint.ip"]),
        "destinationport" => Some(&["dst_endpoint.port"]),
        "authenticationmethod" => Some(&["auth_protocol"]),
        "requestlatency" => Some(&["duration"]),
        "selectedaccessservice" => Some(&["service.name"]),
        "nasporttype" => Some(&["connection_info.boundary"]),
        "ipaddress" => Some(&["dst_endpoint.ip", "src_endpoint.ip"]),
        "transactionid" => Some(&["metadata.correlation_uid", "connection_info.uid"]),
        "description" => Some(&["message", "status_detail"]),
        "urlcategory" => Some(&["http_request.url.categories"]),
        "appname" => Some(&["app_name"]),
        "rulename" => Some(&["firewall_rule.name", "policy.name"]),
        "policyname" => Some(&["policy.name", "firewall_rule.name"]),
        "department" => Some(&["actor.user.org.name", "user.org.name"]),
        "location" => Some(&["src_endpoint.location.region", "device.location.region"]),
        "threatscore" => Some(&["risk_score"]),
        "confidencescore" => Some(&["confidence_score"]),
        "queryname" => Some(&["query.hostname"]),
        "querytype" => Some(&["query.type"]),
        "rcode" => Some(&["rcode", "rcode_id"]),
        "mailfrom" => Some(&["email.from"]),
        "rcptto" => Some(&["email.to"]),
        "processname" => Some(&["process.name", "actor.process.name"]),
        "parentprocessname" => Some(&["process.parent_process.name", "actor.process.name"]),
        "commandline" => Some(&["process.cmd_line", "actor.process.cmd_line"]),
        "filepath" => Some(&["file.path", "process.file.path"]),
        "filename" => Some(&["file.name", "process.file.name"]),
        "sha256" | "md5" | "sha1" => Some(&["file.hashes", "process.file.hashes", "evidences.file.hashes"]),
        // Cross-standard EDR / XDR / SASE / DB / Storage / Email vocabulary (MS XDR, SentinelOne,
        // Cortex XDR, Carbon Black, Zscaler ZPA/ZIA, Snowflake, Pure Storage, F5 AFM, Sendmail, Veeam).
        "initiatingprocessfilename" | "actor_process_image_name" => Some(&["actor.process.name", "process.name"]),
        "initiatingprocesscommandline" | "actor_process_command_line" | "process_cmdline" => Some(&["actor.process.cmd_line", "process.cmd_line"]),
        "initiatingprocessid" => Some(&["actor.process.pid", "process.pid"]),
        "initiatingprocessaccountname" | "process_username" | "agentlastloggedinusername" | "author_name" => Some(&["actor.user.name", "user.name"]),
        "initiatingprocessaccountdomain" => Some(&["actor.user.domain", "user.domain"]),
        "initiatingprocesssha256" | "actor_process_image_sha256" | "process_sha256" | "filemod_hash" => Some(&["actor.process.file.hashes", "process.file.hashes", "file.hashes"]),
        "remoteurl" | "urldomain" | "applicationsegment" | "netconn_domain" => Some(&["dst_endpoint.domain", "http_request.url.hostname", "dst_endpoint.hostname"]),
        "action_file_path" | "filemod_name" => Some(&["file.path", "evidences.file.path", "resources.name"]),
        "action_remote_ip" => Some(&["dst_endpoint.ip", "evidences.dst_endpoint.ip"]),
        "action_remote_port" => Some(&["dst_endpoint.port", "evidences.dst_endpoint.port"]),
        "host_ip" | "device_internal_ip" | "bigip_mgmt_ip" | "inet" => Some(&["device.ip", "src_endpoint.ip"]),
        "device_external_ip" | "externalip" => Some(&["device.ip", "src_endpoint.intermediate_ips", "src_endpoint.ip"]),
        "agentcomputername" => Some(&["device.hostname"]),
        "agentosname" | "device_os" => Some(&["device.os.name"]),
        "agentostype" => Some(&["device.os.type"]),
        "agentuuid" => Some(&["device.uid"]),
        "sitename" => Some(&["device.location.desc", "device.org.name", "cloud.zone"]),
        "physical" => Some(&["device.mac", "src_endpoint.mac"]),
        "parent_name" => Some(&["process.parent_process.name", "actor.process.name"]),
        "action_pretty" | "deliveryaction" | "connectionstatus" | "execution_status" | "jobresult" | "reqaction" | "resaction" | "stat" | "auth_result" => Some(&["status", "disposition", "action"]),
        "deliverylocation" | "drop_reason" | "dsn" | "mailer" | "subcommand" => Some(&["status_detail", "action"]),
        "emaildirection" => Some(&["connection_info.direction", "direction"]),
        "senderfromdomain" => Some(&["src_endpoint.domain"]),
        "applicationname" | "nwapp" | "nwsvc" => Some(&["app_name", "service.name"]),
        "acl_policy_name" | "acl_rule_name" | "rulelabel" => Some(&["firewall_rule.name", "policy.name"]),
        "ip_protocol" | "ipproto" => Some(&["connection_info.protocol_name"]),
        "inbytes" | "bytes_scanned" => Some(&["traffic.bytes_in", "traffic.bytes"]),
        "outbytes" => Some(&["traffic.bytes_out"]),
        "query_id" | "workspaceid" => Some(&["metadata.correlation_uid", "api.request.uid"]),
        "query_text" => Some(&["query.query_string", "message"]),
        "query_type" | "sql_command" => Some(&["activity_name", "api.operation"]),
        "schema_name" | "warehouse_name" | "entity_path" => Some(&["resources.name", "datastore.name"]),
        "role_name" => Some(&["actor.user.type", "actor.authorizations.policy.name"]),
        "total_elapsed_time" | "durationms" => Some(&["duration"]),
        "origin" => Some(&["src_endpoint.ip", "device.ip"]),
        "command" => Some(&["api.operation", "process.cmd_line", "activity_name"]),
        "interface" => Some(&["src_endpoint.interface_name", "api.service.name"]),
        "arg1" => Some(&["email.reply_to", "status_detail"]),
        "mitre_tactic_id_and_name" => Some(&["attacks.tactics.name", "finding_info.analytic.category"]),
        "mitre_technique_id_and_name" => Some(&["attacks.technique.name", "finding_info.analytic.name"]),
        "eventname" => Some(&["activity_name", "api.operation"]),
        "result" => Some(&["status", "status_detail"]),
        "ap_name" | "connector" => Some(&["device.hostname", "device.name"]),
        "ap" => Some(&["device.mac", "device.uid"]),
        "site_name" | "customer" => Some(&["device.location.desc", "device.org.name", "actor.user.org.name"]),
        "site_id" | "org_id" => Some(&["device.org.uid", "actor.user.org.uid"]),
        "ssid" | "wlan_id" => Some(&["service.name", "connection_info.boundary"]),
        "author_id" => Some(&["actor.user.uid"]),
        "author_class" => Some(&["actor.user.type"]),
        "entity_id" | "target_id" => Some(&["resources.uid"]),
        "entity_type" | "target_type" | "host_type" => Some(&["resources.type", "device.type", "finding_info.types"]),
        "target_details" => Some(&["resources.name", "status_detail"]),
        "totalbytesrxclient" => Some(&["traffic.bytes_in"]),
        "totalbytestxclient" => Some(&["traffic.bytes_out"]),
        "sessionstatus" => Some(&["status", "status_detail"]),
        "clientprivateip" => Some(&["src_endpoint.intermediate_ips", "src_endpoint.ip"]),
        "audit_event" => Some(&["activity_name", "api.operation"]),
        // Wave-3 SaaS / Cloud / CWPP / Vulnerability / DB / Email / OT cross-standard vocabulary
        "domainname" | "ownerdomain" => Some(&["user.domain", "http_request.url.hostname", "dst_endpoint.domain", "device.domain"]),
        "resourcepath" => Some(&["http_request.url.path", "resources.name"]),
        "resourceid" | "documentkey" | "affected" => Some(&["resources.uid", "resources.name"]),
        "macaddress" => Some(&["device.mac", "src_endpoint.mac"]),
        "admin_name" | "systemaccount" | "sys_created_by" | "event_actor" | "initial_user" | "principal" => Some(&["actor.user.name", "user.name"]),
        "admin_id" => Some(&["actor.user.uid", "user.uid"]),
        "senderipaddress" => Some(&["src_endpoint.ip"]),
        "ipv4" => Some(&["device.ip", "src_endpoint.ip", "resources.ip"]),
        "tablename" | "databases" => Some(&["datastore.name", "resources.name"]),
        "fieldname" | "taskdisplayname" | "activityaction" | "query_kind" => Some(&["api.operation", "activity_name"]),
        "html_url" => Some(&["finding_info.src_url", "http_request.url.url_string"]),
        "secret_type" | "event_model" => Some(&["finding_info.analytic.name", "finding_info.types"]),
        "fromuseremailaddress" => Some(&["email.from"]),
        "useremailaddress" => Some(&["email.to", "actor.user.email_addr"]),
        "processimagepath" => Some(&["process.file.path", "actor.process.file.path"]),
        "senderimagepath" => Some(&["actor.process.file.path", "process.parent_process.file.path"]),
        "eventmessage" | "descr" => Some(&["message", "status_detail"]),
        "protocolidentifier" => Some(&["connection_info.protocol_name"]),
        "sentoctets" => Some(&["traffic.bytes_out"]),
        "recvdoctets" | "read_bytes" => Some(&["traffic.bytes_in", "traffic.bytes"]),
        "search_id" | "queryid" => Some(&["metadata.correlation_uid", "connection_info.uid"]),
        "appliancename" | "serverhost" => Some(&["device.hostname"]),
        "tenantname" | "tenant" => Some(&["cloud.account.name", "device.org.name"]),
        "event_name" => Some(&["activity_name", "finding_info.title", "api.operation"]),
        "device_name" => Some(&["device.hostname", "device.name"]),
        "ip_address" => Some(&["src_endpoint.ip", "device.ip"]),
        "file_name" => Some(&["file.name", "file.path"]),
        // Microsoft Sentinel ASIM, CommonSecurityLog, Corelight/Zeek, SentinelOne, ExtraHop & Netskope vocabulary
        "srcipaddr" | "userip" | "aip" => Some(&["src_endpoint.ip", "device.ip", "evidences.src_endpoint.ip"]),
        "dstipaddr" | "dst_ipaddr" => Some(&["dst_endpoint.ip", "evidences.dst_endpoint.ip"]),
        "dvcipaddr" | "deviceaddress" => Some(&["device.ip", "src_endpoint.ip"]),
        "srcportnumber" => Some(&["src_endpoint.port", "evidences.src_endpoint.port"]),
        "dstportnumber" => Some(&["dst_endpoint.port", "evidences.dst_endpoint.port"]),
        "srchostname" => Some(&["src_endpoint.hostname", "device.hostname"]),
        "dsthostname" | "dst_hostname" => Some(&["dst_endpoint.hostname", "evidences.dst_endpoint.hostname"]),
        "dvchostname" | "system_name" | "computername" => Some(&["device.hostname"]),
        "srcdomain" => Some(&["src_endpoint.domain", "user.domain"]),
        "dstdomain" | "salesforcedomain" => Some(&["dst_endpoint.domain", "http_request.url.hostname", "device.domain"]),
        "dst_device_macaddr" => Some(&["dst_endpoint.mac", "evidences.dst_endpoint.mac"]),
        "networkprotocol" => Some(&["connection_info.protocol_name", "app_name"]),
        "networkdirection" => Some(&["connection_info.direction"]),
        "httprequestmethod" => Some(&["http_request.http_method"]),
        "urloriginal" | "deeplink" | "threaturl" => Some(&["http_request.url.url_string", "finding_info.src_url"]),
        "httpstatuscode" => Some(&["http_response.code", "status_code"]),
        "httpuseragent" => Some(&["http_request.user_agent"]),
        "dnsquery" => Some(&["query.hostname"]),
        "dnsquerytypename" => Some(&["query.type"]),
        "dnsresponsecodename" => Some(&["rcode"]),
        "actorusername" | "assignee" | "usernamedetail" | "createdbyid" | "ur_normalized" | "userkey" | "dst_username" => Some(&["actor.user.name", "user.name", "evidences.actor.user.name", "src_endpoint.owner.name", "device.owner.name"]),
        "targetusername" => Some(&["user.name", "actor.user.name"]),
        "actingprocessname" | "targetprocessname" => Some(&["process.name", "actor.process.name", "evidences.process.name"]),
        "actingprocesscommandline" | "targetprocesscommandline" | "sourceprocessinfo_commandline" | "sourceparentprocessinfo_commandline" => Some(&["process.cmd_line", "actor.process.cmd_line", "evidences.process.cmd_line"]),
        "sourceprocessinfo_filepath" | "sourceparentprocessinfo_filepath" => Some(&["process.file.path", "actor.process.file.path", "evidences.process.file.path"]),
        "sourceprocessinfo_filehashsha256" | "sourceparentprocessinfo_filehashsha256" => Some(&["file.hashes", "process.file.hashes", "evidences.file.hashes"]),
        "sourceprocessinfo_user" | "sourceparentprocessinfo_user" => Some(&["actor.user.name", "evidences.actor.user.name"]),
        "agentdetectioninfo_accountid" | "tenantid" => Some(&["cloud.account.uid"]),
        "first_seen" | "start_date" | "starttime" | "start_time" => Some(&["start_time"]),
        "last_seen" | "end_date" | "endtime" | "end_time" => Some(&["end_time"]),
        "event_count" | "eventcount" => Some(&["count"]),
        "deviceaction" | "simplifieddeviceaction" | "dvcaction" | "operationstatus" | "eventresult" => Some(&["disposition", "status", "action"]),
        "eventresultdetails" | "additionalfields" => Some(&["status_detail", "message"]),
        "activity" => Some(&["activity_name", "finding_info.title", "api.operation", "message"]),
        "category" => Some(&["finding_info.types", "api.group.name", "metadata.product.feature.name"]),
        "access_method" => Some(&["auth_protocol", "connection_info.protocol_name", "status_detail"]),
        "alert_type" | "alert" | "classification" | "risk_name" => Some(&["finding_info.types", "finding_info.title", "status_detail"]),
        "threatstatus" | "acked" => Some(&["status", "status_detail"]),
        "appcategory" => Some(&["metadata.product.feature.name", "category_name"]),
        "devicedetails_deviceipaddress" | "devicedetails_deviceipv4address" => Some(&["device.ip", "src_endpoint.ip"]),
        "browser" => Some(&["http_request.user_agent", "app_name"]),
        "parent_path" => Some(&["process.parent_process.file.path", "file.parent_folder"]),
        "orig_subnet" => Some(&["src_endpoint.subnet_uid"]),
        "resp_subnet" => Some(&["dst_endpoint.subnet_uid"]),
        "error_code" | "errorcode" => Some(&["status_code", "status_detail"]),
        "packet_num" => Some(&["traffic.packets"]),
        "num_conns" => Some(&["count"]),
        "host_vlan" | "id_vlan" => Some(&["src_endpoint.vlan_uid"]),
        "host_inner_vlan" => Some(&["dst_endpoint.vlan_uid"]),
        "status_msg" => Some(&["status_detail", "message"]),
        "server_dns_computer_name" | "server_nb_computer_name" => Some(&["dst_endpoint.hostname", "device.hostname"]),
        "app_session_id" => Some(&["session.uid", "connection_info.uid"]),
        "dst_location" => Some(&["dst_endpoint.location.city", "dst_endpoint.location.country"]),
        "src_location" => Some(&["src_endpoint.location.city", "src_endpoint.location.country"]),
        "site" => Some(&["dst_endpoint.hostname", "device.location.desc", "app_name"]),
        "computeruuid" | "computerid" => Some(&["device.uid"]),
        "account_type" => Some(&["user.type", "actor.user.type"]),
        "attack_rating" | "importance" => Some(&["risk_score", "confidence_score"]),
        "src_country" => Some(&["src_endpoint.location.country", "evidences.src_endpoint.location.country"]),
        "dst_country" => Some(&["dst_endpoint.location.country", "evidences.dst_endpoint.location.country"]),
        "src_region" => Some(&["src_endpoint.location.region", "evidences.src_endpoint.location.region"]),
        "dst_region" => Some(&["dst_endpoint.location.region", "evidences.dst_endpoint.location.region"]),
        "src_zipcode" | "src_postal_code" => Some(&["src_endpoint.location.postal_code"]),
        "dst_zipcode" | "dst_postal_code" => Some(&["dst_endpoint.location.postal_code"]),
        "connection_id" => Some(&["connection_info.uid"]),
        "traffic_type" => Some(&["connection_info.protocol_name", "category_name"]),
        "ccl" | "ns_reputation_label" => Some(&["risk_level", "status_detail"]),
        "cci" | "ns_reputation_score" | "raw_score" | "es_score" => Some(&["risk_score", "confidence_score"]),
        "ip_range" | "range" | "network" | "route" => Some(&["src_endpoint.subnet_uid"]),
        "as_name" | "isp" | "carrier" => Some(&["src_endpoint.autonomous_system.name"]),
        "whois_id" => Some(&["metadata.uid", "finding_info.uid"]),
        "client_bytes" => Some(&["traffic.bytes_out"]),
        "server_bytes" => Some(&["traffic.bytes_in"]),
        "numbytes" => Some(&["traffic.bytes"]),
        "req_cnt" => Some(&["traffic.packets_out", "count"]),
        "resp_cnt" => Some(&["traffic.packets_in"]),
        "conn_duration" => Some(&["duration"]),
        "conn_starttime" => Some(&["start_time"]),
        "conn_endtime" => Some(&["end_time"]),
        "browser_session_id" => Some(&["session.uid", "connection_info.uid"]),
        "incident_id" => Some(&["finding_info.uid", "metadata.correlation_uid"]),
        "request_id" => Some(&["api.request.uid", "metadata.correlation_uid", "connection_info.uid"]),
        "tags" => Some(&["metadata.labels"]),
        "os" => Some(&["device.os.name", "src_endpoint.os.name"]),
        "os_version" => Some(&["device.os.version", "src_endpoint.os.version"]),
        "policy" => Some(&["policy.name", "firewall_rule.name"]),
        "page" => Some(&["http_request.url.path", "app_name"]),
        "browser_version" => Some(&["http_request.version", "metadata.product.version"]),
        "device" => Some(&["device.name", "device.type", "device.hostname"]),
        "domain" => Some(&["dst_endpoint.domain", "src_endpoint.domain", "device.domain"]),
        "_id" | "id" => Some(&["metadata.uid", "metadata.correlation_uid", "finding_info.uid", "api.request.uid"]),
        "flow_id" => Some(&["connection_info.uid", "metadata.correlation_uid"]),
        "event_type" => Some(&["activity_name", "finding_info.types", "metadata.log_name"]),
        "cname" => Some(&["actor.user.name", "user.name"]),
        "sname" => Some(&["app_name", "dst_endpoint.svc_name"]),
        "realm" => Some(&["actor.user.domain", "dst_endpoint.domain"]),
        "msg_type" => Some(&["status_detail", "activity_name"]),
        "access_device_ip" => Some(&["src_endpoint.ip"]),
        "access_device_os" => Some(&["device.os.name", "src_endpoint.os.name"]),
        "access_device_os_version" => Some(&["device.os.version", "src_endpoint.os.version"]),
        "access_device_browser" => Some(&["http_request.user_agent", "app_name"]),
        "access_device_location_city" => Some(&["src_endpoint.location.city"]),
        "access_device_location_country" => Some(&["src_endpoint.location.country"]),
        "access_device_location_state" => Some(&["src_endpoint.location.region"]),
        "application_name" => Some(&["service.name", "app_name"]),
        "agentid" => Some(&["device.uid"]),
        "agentupdatedversion" => Some(&["metadata.product.version"]),
        "comments" | "notes" => Some(&["comment", "message", "status_detail"]),
        "groupname" => Some(&["device.groups.name", "actor.user.groups.name"]),
        "scopename" => Some(&["resources.name", "cloud.account.name"]),
        "daemon" => Some(&["app_name", "process.name"]),
        "nrcpts" | "conns_opened" => Some(&["count"]),
        "dlp_incident_id" => Some(&["finding_info.uid", "metadata.correlation_uid"]),
        "file_type" => Some(&["evidences.file.type", "file.type"]),
        "cloudproviderurl" => Some(&["finding_info.src_url", "http_request.url.url_string"]),
        "subscriptionname" => Some(&["cloud.account.name"]),
        "subscriptionexternalid" => Some(&["cloud.account.uid"]),
        "nativetype" => Some(&["resources.type", "device.type"]),
        "duration" => Some(&["duration"]),
        "length" => Some(&["traffic.bytes", "http_response.length", "file.size"]),
        "parameter" => Some(&["http_request.url.query_string", "status_detail"]),
        "title" => Some(&["finding_info.title", "finding_info.desc", "message"]),
        "name" => Some(&["resources.name", "finding_info.title", "process.name", "device.name"]),
        // Cross-standard ECS / K8s Audit / EDR / CSPM / UniFi / Corelight / DLP / Email aliases
        "hostipaddress" | "source_info_ip" => Some(&["device.ip", "src_endpoint.ip"]),
        "eventtransactionid" | "aggregateid" | "dlp_parent_id" => Some(&["metadata.correlation_uid"]),
        "processingid" => Some(&["metadata.uid", "metadata.correlation_uid"]),
        "engine" => Some(&["metadata.product.feature.name"]),
        "mac" => Some(&["device.mac", "src_endpoint.mac"]),
        "vendor_mac" => Some(&["device.vendor_name"]),
        "caller_ip_country" => Some(&["src_endpoint.location.country"]),
        "caller_ip_asn" => Some(&["src_endpoint.autonomous_system.number"]),
        "cluster" => Some(&["cloud.region", "device.location.desc"]),
        "original_user_agent" => Some(&["http_request.user_agent"]),
        "resource_namespace" => Some(&["resources.group.name"]),
        "subresource" => Some(&["resources.type"]),
        "subresource_exec_command" => Some(&["process.cmd_line", "api.operation"]),
        "childproc_name" => Some(&["process.name"]),
        "childproc_pid" => Some(&["process.pid"]),
        "childproc_guid" => Some(&["process.uid"]),
        "childproc_hash" => Some(&["process.file.hashes"]),
        "childproc_username" => Some(&["process.user.name"]),
        "devicedetails_deviceid" | "endpoint_id" | "usn" => Some(&["device.uid"]),
        "devicedetails_devicename" | "unifidevicename" | "unifihost" => Some(&["device.hostname"]),
        "unificategory" => Some(&["category_name", "finding_info.types"]),
        "unifideviceip" => Some(&["device.ip", "src_endpoint.ip"]),
        "unifidevicemac" => Some(&["device.mac"]),
        "unifidevicemodel" => Some(&["device.model"]),
        "unifideviceversion" => Some(&["metadata.product.version"]),
        "unifiipssessionid" | "sec_token_sec_channel_id" => Some(&["connection_info.uid"]),
        "unifiipssignature" => Some(&["message", "finding_info.title"]),
        "unifiipssignatureid" => Some(&["metadata.event_code"]),
        "unifirisk" => Some(&["risk_level"]),
        "unifisite" => Some(&["device.location.desc"]),
        "inner_vlan" => Some(&["dst_endpoint.vlan_uid"]),
        "certstatus" => Some(&["status_detail"]),
        "serialnumber" => Some(&["tls.certificate.serial_number", "device.uid"]),
        "server" => Some(&["app_name", "dst_endpoint.hostname"]),
        "operation" => Some(&["api.operation", "activity_name"]),
        "endpoint_type" => Some(&["device.type"]),
        "customer_id" => Some(&["cloud.account.uid", "metadata.tenant_uid"]),
        "datastream" | "logtype" | "dataset" => Some(&["metadata.log_name"]),
        "group" => Some(&["device.groups.name", "actor.user.groups.name"]),
        "analyticeventid" => Some(&["finding_info.uid", "metadata.uid"]),
        "firstseenat" => Some(&["finding_info.first_seen_time", "start_time"]),
        "lastseenat" => Some(&["finding_info.last_seen_time", "end_time"]),
        "matchedruleids" => Some(&["finding_info.analytic.uid"]),
        "content" => Some(&["message", "status_detail"]),
        "policydescription" => Some(&["finding_info.desc", "policy.desc"]),
        "policycategories" => Some(&["finding_info.types"]),
        "remediationsteps" => Some(&["remediation.desc"]),
        "resourcedisplayid" => Some(&["resources.uid"]),
        "resourcetype" => Some(&["resources.type"]),
        "hostplatform" => Some(&["device.os.name"]),
        "issuestatus" => Some(&["status", "status_detail"]),
        "publicname" => Some(&["actor.user.name", "user.name"]),
        "module" => Some(&["metadata.product.name", "metadata.product.feature.name"]),
        "kind" => Some(&["category_name", "finding_info.types"]),
        "ingested" | "collected_time" => Some(&["metadata.logged_time"]),
        "created" => Some(&["metadata.processed_time", "finding_info.created_time"]),
        "senderenvelope" => Some(&["email.from", "actor.user.email_addr"]),
        "dlp_rule_count" => Some(&["count"]),
        "dlp_fingerprint_score" => Some(&["confidence_score", "risk_score"]),
        "target_name" => Some(&["dst_endpoint.name", "resources.name"]),
        "sec_token_id" => Some(&["session.uid"]),
        "client_proto_ver" => Some(&["connection_info.protocol_ver"]),
        // Linux auditd nested `msg='...'` & core record vocabulary
        "acct" => Some(&["user.name", "actor.user.name"]),
        "addr" => Some(&["src_endpoint.ip", "dst_endpoint.ip", "device.ip"]),
        "ses" => Some(&["session.uid", "actor.session.uid"]),
        "terminal" => Some(&["session.terminal", "actor.session.terminal"]),
        "cwd" => Some(&["process.file.parent_folder", "file.parent_folder"]),
        "res" => Some(&["status", "status_detail"]),
        _ => None,
    }
}

/// Normalize hyphens, parentheses, spaces, and punctuation in incoming enterprise field names
/// (e.g. `cs(User-Agent)` -> `cs_user_agent`, `c-ip` -> `c_ip`, `rs(Content-Type)` ->
/// `rs_content_type`, `usrName` -> `usrname`).
fn normalize_cross_standard_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

fn resolve_cross_standard_key(f: &FieldShapeProfile) -> Option<String> {
    // Unwrap Windows EventLog / NetApp ONTAP XML `Event.EventData.Data[@Name=SubjectIP].text`
    // so the semantic `@Name=` key participates in Layer-2 cross-standard auto-binding!
    if f.leaf_name == "text" && f.path_segments.len() >= 2 {
        let prev = &f.path_segments[f.path_segments.len() - 2];
        if let Some(start) = prev.find("[@Name=").or_else(|| prev.find("[@name=")) {
            let after = &prev[start + 7..];
            if let Some(end) = after.find(']') {
                let xml_attr = &after[..end];
                let norm_xml = normalize_cross_standard_key(xml_attr);
                if cross_standard_ocsf_targets(&norm_xml).is_some() {
                    return Some(norm_xml);
                }
                let compact_xml = norm_xml.replace('_', "");
                if cross_standard_ocsf_targets(&compact_xml).is_some() {
                    return Some(compact_xml);
                }
            }
        }
    }
    let norm = normalize_cross_standard_key(&f.leaf_name);
    if matches!(
        norm.as_str(),
        "sev" | "severity" | "logseverity" | "log_severity" | "eventseverity" | "event_severity"
    ) {
        return Some("sev".to_string());
    }
    if cross_standard_ocsf_targets(&norm).is_some() {
        return Some(norm);
    }
    let raw_leaf = f
        .path_segments
        .last()
        .map(String::as_str)
        .unwrap_or(&f.leaf_name);
    let snake = canonical_snake_ident(raw_leaf);
    if snake == "sev" || cross_standard_ocsf_targets(&snake).is_some() {
        return Some(snake);
    }
    // Collapse snake/kebab multi-word identifiers (`bytes_in` -> `bytesin`, `src_post_nat` ->
    // `srcpostnat`, `client_ip` -> `clientip`) while keeping short W3C prefixes (`c_ip`, `s_ip`)
    // intact (already matched above).
    if norm.contains('_') && norm.len() >= 5 {
        let compact = norm.replace('_', "");
        if cross_standard_ocsf_targets(&compact).is_some() {
            return Some(compact);
        }
    }
    None
}

fn is_short_or_generic_cross_standard_key(key: &str) -> bool {
    matches!(
        key,
        "src"
            | "dst"
            | "spt"
            | "dpt"
            | "dvc"
            | "act"
            | "cat"
            | "in"
            | "out"
            | "proto"
            | "app"
            | "request"
            | "msg"
            | "reason"
            | "cnt"
            | "sev"
            | "rule"
            | "url"
            | "dept"
            | "department"
            | "location"
            | "rcode"
            | "fw"
            | "sn"
            | "sent"
            | "rcvd"
            | "spkt"
            | "rpkt"
            | "description"
            | "domain"
            | "os"
            | "device"
            | "policy"
            | "tags"
            | "page"
            | "id"
            | "name"
            | "title"
            | "duration"
            | "length"
            | "notes"
            | "comments"
            | "parameter"
            | "mac"
            | "server"
            | "operation"
            | "group"
            | "content"
            | "module"
            | "kind"
            | "created"
            | "ingested"
            | "dataset"
            | "engine"
            | "cluster"
    )
}

fn is_top_or_shallow_wrapper(f: &FieldShapeProfile) -> bool {
    if f.path_segments.len() <= 1 {
        return true;
    }
    if f.path_segments.len() == 2 {
        return matches!(
            canonical_snake_ident(&f.path_segments[0]).as_str(),
            "event"
                | "events"
                | "log"
                | "entity_snapshot"
                | "sm"
                | "krb5"
                | "author"
                | "affected_object"
                | "logs"
                | "data"
                | "detail"
                | "details"
                | "fields"
                | "ext"
                | "extension"
                | "extensions"
                | "properties"
                | "payload"
                | "record"
                | "attributes"
                | "message"
                | "cef"
                | "leef"
                | "body"
        );
    }
    false
}

/// Three-pass priority order inside Tier A9:
/// - `0`: primary anchors (endpoints, URLs/paths, HTTP status/method, users, devices, files, rules)
/// - `1`: secondary endpoints/fallbacks (`s_ip`, `s_port`, NAT IPs, traffic counters, user agents)
/// - `2`: dependent sub-object attributes (`cs_host`, `cs_categories`, `cat`, `rs_content_type`,
///        `s_supplier_country`, `dept`, `location`, `fsize`, hashes, NAT ports)
fn cross_standard_pass_priority(key: &str) -> u8 {
    match key {
        "s_supplier_ip"
        | "s_supplier_name"
        | "c_ip"
        | "clientip"
        | "sourceip"
        | "srcip"
        | "senderip"
        | "serverip"
        | "destinationip"
        | "dstip"
        | "src"
        | "dst"
        | "shost"
        | "dhost"
        | "dvchost"
        | "dvc"
        | "devname"
        | "deviceexternalid"
        | "duser"
        | "suser"
        | "usrname"
        | "cs_username"
        | "request"
        | "url"
        | "cs_uri_stem"
        | "cs_uri_path"
        | "sc_status"
        | "respcode"
        | "cs_method"
        | "reqmethod"
        | "requestmethod"
        | "rulename"
        | "policyname"
        | "rule"
        | "fname"
        | "fpath"
        | "filename"
        | "filepath"
        | "processname"
        | "parentprocessname"
        | "commandline"
        | "queryname"
        | "mailfrom"
        | "rcptto" => 0,
        "cs_host"
        | "cs_uri_query"
        | "cs_uri_scheme"
        | "cs_uri_port"
        | "cs_categories"
        | "urlcategory"
        | "cat"
        | "rs_content_type"
        | "s_supplier_country"
        | "dept"
        | "department"
        | "location"
        | "fsize"
        | "filehash"
        | "sha256"
        | "md5"
        | "sha1"
        | "srcpostnatport"
        | "dstpostnatport" => 2,
        _ => 1,
    }
}

fn cross_standard_sub_priority(key: &str, class_uid: u32) -> u8 {
    match key {
        // On Authentication (3002), prefer target user (`duser`) for `user.*` over `suser`.
        // On Network/HTTP/Process classes, prefer `suser` for `actor.user.*` over `duser`.
        "duser" if class_uid == 3002 => 0,
        "suser" if class_uid != 3002 => 0,
        "duser" | "suser" => 1,
        "s_supplier_ip" | "s_supplier_name" => 0,
        _ => 1,
    }
}

/// Ensure enclosing parent objects with `at_least_one` / required anchors are already populated
/// before picking a dependent leaf target, so ranked fallbacks (e.g. `cs_host` ->
/// `dst_endpoint.hostname` when no URL path exists) succeed cleanly without being pruned later.
fn cross_standard_parent_anchor_ready(
    target_path: &str,
    existing_targets: &HashSet<String>,
    candidates: &BTreeMap<String, CandidateBinding>,
) -> bool {
    let has = |p: &str| existing_targets.contains(p) || candidates.contains_key(p);
    let has_child_other_than = |prefix: &str, excluded_sub: &str| {
        existing_targets
            .iter()
            .any(|t| t.starts_with(prefix) && !t.starts_with(excluded_sub))
            || candidates
                .keys()
                .any(|k| k.starts_with(prefix) && !k.starts_with(excluded_sub))
    };

    if target_path.starts_with("http_request.url.")
        && !matches!(
            target_path,
            "http_request.url.url_string" | "http_request.url.path"
        )
    {
        return has("http_request.url.url_string") || has("http_request.url.path");
    }
    if target_path.starts_with("http_response.") && target_path != "http_response.code" {
        return has("http_response.code");
    }
    if target_path == "firewall_rule.category" {
        return has("firewall_rule.name") || has("firewall_rule.uid");
    }
    if target_path.starts_with("actor.user.org.") {
        return has_child_other_than("actor.user.", "actor.user.org.");
    }
    if target_path.starts_with("user.org.") {
        return has_child_other_than("user.", "user.org.");
    }
    if target_path.starts_with("src_endpoint.location.") {
        return has_child_other_than("src_endpoint.", "src_endpoint.location.");
    }
    if target_path.starts_with("dst_endpoint.location.") {
        return has_child_other_than("dst_endpoint.", "dst_endpoint.location.");
    }
    if target_path.starts_with("device.location.") {
        return has_child_other_than("device.", "device.location.");
    }
    if target_path == "proxy_endpoint.port" {
        return has("proxy_endpoint.ip")
            || has("proxy_endpoint.hostname")
            || has("proxy_endpoint.name")
            || has("proxy_endpoint.uid");
    }
    if target_path == "src_endpoint.proxy_endpoint.port" {
        return has("src_endpoint.proxy_endpoint.ip")
            || has("src_endpoint.proxy_endpoint.hostname");
    }
    if target_path == "dst_endpoint.proxy_endpoint.port" {
        return has("dst_endpoint.proxy_endpoint.ip")
            || has("dst_endpoint.proxy_endpoint.hostname");
    }
    true
}

/// Returns true when a field's profiled values are compatible with VRL `HostnameGuard`
/// (never raw IPs, URLs, X.509 DNs, whitespace, slashes, or pure numbers).
/// Note: callers targeting `device.hostname` MUST additionally enforce `f.public_etld1_count < 2`
/// to prevent `SEM001` external-FQDN-on-device violations.
fn is_hostname_guard_compatible(f: &FieldShapeProfile) -> bool {
    if f.is_array || is_sentinel_only(f) || f.ip_ratio >= 0.5 || f.url_ratio >= 0.5 {
        return false;
    }
    if f.sample_values.is_empty() {
        return false;
    }
    f.sample_values.iter().any(|raw| {
        let t = raw.trim();
        if t.is_empty() || t.len() > 253 || t.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        let host_part = t
            .rsplit_once(':')
            .and_then(|(h, p)| {
                if !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                    Some(h)
                } else {
                    None
                }
            })
            .unwrap_or(t);
        !host_part.is_empty()
            && host_part.parse::<std::net::IpAddr>().is_err()
            && host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            && host_part.bytes().any(|b| b.is_ascii_alphabetic())
    })
}

/// Strict empirical value-shape & type guard for cross-standard concept bindings.
fn cross_standard_shape_compatible(
    target_path: &str,
    leaf: &BindableLeafPath,
    f: &FieldShapeProfile,
) -> bool {
    if f.non_empty_count == 0 || is_sentinel_only(f) || leaf.ancestor_is_array {
        return false;
    }
    if leaf.info.is_ip {
        return has_valid_ip_value(f)
            && !looks_like_version_or_mask_key(&collect_field_raw_tokens(f));
    }
    if leaf.info.is_hostname {
        if !is_hostname_guard_compatible(f) {
            return false;
        }
        if target_path == "device.hostname" && f.public_etld1_count >= 2 {
            return false;
        }
        return true;
    }
    if leaf.info.is_port {
        return f.port_ratio >= 0.5 && f.int_ratio >= 0.5;
    }
    if leaf.info.is_email {
        return f.email_ratio >= 0.5;
    }
    if leaf.info.is_url {
        return f.url_ratio >= 0.5;
    }
    if leaf.info.is_mac {
        return f.sample_values.iter().any(|s| looks_like_mac(s));
    }
    if matches!(target_path, "start_time" | "end_time")
        && !f.sample_values.is_empty()
        && f.sample_values.iter().all(|s| {
            let t = s.trim();
            t.is_empty()
                || t == "0"
                || t.starts_with("1/1/1970")
                || t.starts_with("01/01/1970")
                || t.starts_with("1970-01-01")
        })
    {
        return false;
    }
    if target_path == "http_response.code" {
        return f.http_status_ratio >= 0.5 && f.int_ratio >= 0.5;
    }
    if target_path == "http_request.http_method" {
        return is_http_method_shaped(f);
    }
    if target_path == "http_request.url.path" {
        return f.ip_ratio < 0.5
            && f.int_ratio < 0.5
            && (f.url_path_ratio >= 0.5
                || f.sample_values.iter().any(|s| {
                    let t = s.trim();
                    t.starts_with('/') && !t.contains(char::is_whitespace)
                }));
    }
    if target_path == "http_request.url.scheme" {
        return f.sample_values.iter().any(|s| {
            matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "http" | "https" | "ftp" | "ftps" | "ws" | "wss" | "tcp" | "ssl" | "tls"
            )
        });
    }
    if target_path == "connection_info.protocol_name" {
        return f.int_ratio < 0.5
            && f.ip_ratio < 0.5
            && f.url_ratio < 0.5
            && (f.proto_ratio >= 0.5
                || f.sample_values.iter().any(|s| {
                    let t = s.trim();
                    !t.is_empty() && t.len() <= 24 && !t.contains(char::is_whitespace)
                }));
    }
    if target_path == "query.type" {
        return f.dns_qtype_ratio >= 0.5
            || (f.int_ratio < 0.5
                && f.ip_ratio < 0.5
                && f.url_ratio < 0.5
                && f.sample_values.iter().any(|s| {
                    let t = s.trim();
                    !t.is_empty()
                        && t.len() <= 12
                        && t.bytes().all(|b| b.is_ascii_alphanumeric())
                }));
    }
    if target_path == "rcode" {
        return f.int_ratio < 0.5
            && (f.dns_rcode_ratio >= 0.5
                || f.sample_values.iter().any(|s| {
                    let t = s.trim();
                    !t.is_empty()
                        && t.len() <= 24
                        && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                }));
    }
    if leaf.info.field_type == ContractFieldType::Integer {
        return f.int_ratio >= 0.5;
    }
    if leaf.info.field_type == ContractFieldType::String {
        if matches!(
            target_path,
            "action"
                | "disposition"
                | "app_name"
                | "http_request.user_agent"
                | "http_request.url.categories"
                | "http_response.content_type"
                | "actor.user.org.name"
                | "user.org.name"
                | "src_endpoint.location.region"
                | "device.location.region"
                | "dst_endpoint.location.country"
                | "firewall_rule.category"
                | "message"
                | "status_detail"
        ) && (f.ip_ratio >= 0.5 || f.int_ratio >= 0.5 || f.bool_ratio >= 0.5)
        {
            return false;
        }
        if matches!(
            target_path,
            "action"
                | "disposition"
                | "app_name"
                | "actor.user.org.name"
                | "user.org.name"
                | "src_endpoint.location.region"
                | "device.location.region"
                | "dst_endpoint.location.country"
                | "firewall_rule.name"
                | "firewall_rule.category"
                | "policy.name"
        ) && f.url_ratio >= 0.5
        {
            return false;
        }
        if matches!(target_path, "firewall_rule.name" | "policy.name")
            && (f.ip_ratio >= 0.5 || f.bool_ratio >= 0.5)
        {
            return false;
        }
    }
    true
}

/// Bind `threatname` / `x_virus_id` via `TransformOp::ObjectArray` onto `malware` with required
/// `classification_ids: [0]`, skipping clean/sentinel-only fields so zero invalid scalar-on-array
/// or `SEM006_SILENT_NULL` bindings are emitted.
fn try_insert_malware_binding(
    contract: &OcsfContract,
    class_uid: u32,
    f: &FieldShapeProfile,
    existing_targets: &HashSet<String>,
    candidates: &mut BTreeMap<String, CandidateBinding>,
    claimed: &mut HashSet<String>,
) -> bool {
    if !contract.attribute_exists(class_uid, "malware")
        || existing_targets.contains("malware")
        || candidates.contains_key("malware")
        || existing_targets.iter().any(|t| t.starts_with("malware."))
        || candidates.keys().any(|k| k.starts_with("malware."))
    {
        return false;
    }
    if f.is_array || f.ip_ratio >= 0.5 || f.int_ratio >= 0.5 || f.bool_ratio >= 0.5 || f.url_ratio >= 0.5
    {
        return false;
    }
    let has_real_threat = f.sample_values.iter().any(|v| {
        let t = v.trim();
        !t.is_empty()
            && !matches!(
                t.to_ascii_lowercase().as_str(),
                "-" | "none" | "clean" | "n/a" | "na" | "null" | "unknown" | "0" | "false"
            )
    });
    if !has_real_threat {
        return false;
    }
    let mut mfields = BTreeMap::new();
    mfields.insert("name".to_string(), build_base_op(f));
    mfields.insert(
        "classification_ids".to_string(),
        TransformOp::Constant {
            value: Value::Array(vec![Value::from(0)]),
        },
    );
    candidates.insert(
        "malware".to_string(),
        CandidateBinding {
            target_path: "malware".to_string(),
            transform: TransformOp::ObjectArray { fields: mfields },
            source_path: Some(f.path.clone()),
            source_null_rate: f.null_rate,
            is_synthesized_anchor: false,
        },
    );
    claimed.insert(f.path.to_ascii_lowercase());
    true
}

/// Bind `filehash` / `sha256` / `md5` / `sha1` via `TransformOp::HashEntryArray` onto
/// `file.hashes` / `process.file.hashes` only when the parent file object already has a `name` or
/// `path` anchor and the empirical sample values match a valid cryptographic hash shape.
#[allow(clippy::too_many_arguments)]
fn try_insert_hash_binding(
    contract: &OcsfContract,
    class_uid: u32,
    target_path: &str,
    concept_key: &str,
    f: &FieldShapeProfile,
    existing_targets: &HashSet<String>,
    candidates: &mut BTreeMap<String, CandidateBinding>,
    claimed: &mut HashSet<String>,
) -> bool {
    let pref = format!("{target_path}.");
    if !contract.attribute_exists(class_uid, target_path)
        || existing_targets.contains(target_path)
        || candidates.contains_key(target_path)
        || existing_targets.iter().any(|t| t.starts_with(&pref))
        || candidates.keys().any(|k| k.starts_with(&pref))
    {
        return false;
    }
    let parent_file = target_path.strip_suffix(".hashes").unwrap_or("file");
    let has_file_anchor = ["name", "path"].iter().any(|leaf| {
        let p = format!("{parent_file}.{leaf}");
        existing_targets.contains(&p) || candidates.contains_key(&p)
    });
    if !has_file_anchor {
        return false;
    }
    let has_hex_len = |len: usize| {
        f.sample_values.iter().any(|s| {
            let t = s.trim();
            t.len() == len && t.bytes().all(|b| b.is_ascii_hexdigit())
        })
    };
    let algo = match concept_key {
        "sha256" if f.sha256_ratio >= 0.5 || f.kv_hash_ratio >= 0.5 || has_hex_len(64) => {
            HashAlgo::Sha256
        }
        "md5" if f.kv_hash_ratio >= 0.5 || has_hex_len(32) => HashAlgo::Md5,
        "sha1" if f.kv_hash_ratio >= 0.5 || has_hex_len(40) => HashAlgo::Sha1,
        "filehash" => {
            if f.sha256_ratio >= 0.5 || f.kv_hash_ratio >= 0.5 || has_hex_len(64) {
                HashAlgo::Sha256
            } else if has_hex_len(32) {
                HashAlgo::Md5
            } else if has_hex_len(40) {
                HashAlgo::Sha1
            } else if has_hex_len(128) {
                HashAlgo::Sha512
            } else {
                return false;
            }
        }
        _ => return false,
    };
    let base = build_base_op(f);
    let op = if f.kv_hash_ratio >= 0.5 {
        TransformOp::HashEntryArray {
            input: Box::new(TransformOp::KvHashExtract {
                input: Box::new(base),
                algo: algo.clone(),
            }),
            algo,
        }
    } else {
        TransformOp::HashEntryArray {
            input: Box::new(base),
            algo,
        }
    };
    candidates.insert(
        target_path.to_string(),
        CandidateBinding {
            target_path: target_path.to_string(),
            transform: op,
            source_path: Some(f.path.clone()),
            source_null_rate: f.null_rate,
            is_synthesized_anchor: false,
        },
    );
    claimed.insert(f.path.to_ascii_lowercase());
    true
}

/// Mirror of `contract.rs::expand_domain_synonyms` scoped to parent-object tokens so domain
/// synonyms (`ssl` -> `tls`, `fw`/`waf` -> `firewall_rule`, `k8s`/`docker` -> `container`,
/// `aws`/`azure`/`gcp` -> `cloud`, `alb`/`elb`/`lb` -> `load_balancer`, `smtp`/`mail` -> `email`,
/// `mitre`/`attck` -> `attacks`, `otel` -> `trace`/`span`, `ioc`/`stix` -> `osint`,
/// `rcvdbyte`/`sentbyte` -> `traffic`) boost parent-object alignment in Tier-B `score_leaf_match`
/// without allowing ambiguous bare keys to bind.
fn expand_domain_parent_synonyms(
    raw_tokens: &HashSet<String>,
    norm_path: &str,
) -> HashSet<String> {
    let mut out = HashSet::new();
    let has = |t: &str| raw_tokens.contains(t);
    let has_sub = |sub: &str| norm_path.contains(sub);

    if has("ja4") || has("ja4s") || has("ja4h") || has("ja4x") || has_sub("ja4") {
        for t in ["ja4", "fingerprint", "tls"] {
            out.insert(t.to_string());
        }
    }
    if has("ja3") || has("ja3s") || has("sni") || has("cipher") || has("ssl") || has("tls") {
        out.insert("tls".to_string());
    }
    if has("mitre") || has("attck") || has("tactic") || has("technique") || has("subtechnique") {
        for t in ["attacks", "attack", "technique", "tactic"] {
            out.insert(t.to_string());
        }
    }
    if has("aws")
        || has("azure")
        || has("gcp")
        || has("cloud")
        || has("arn")
        || has("vpc")
        || has_sub("subscription_id")
        || has_sub("account_id")
        || has_sub("accountid")
        || has_sub("project_id")
    {
        out.insert("cloud".to_string());
        if has("account") || has("subscription") {
            out.insert("account".to_string());
        }
    }
    if has("pod")
        || has("k8s")
        || has("kubernetes")
        || has("kube")
        || has("docker")
        || has("containerd")
        || has("container")
    {
        out.insert("container".to_string());
    }
    if has("firewall") || has("fw") || has("waf") || has("acl") {
        out.insert("firewall".to_string());
        out.insert("rule".to_string());
    }
    if has("xff") || has_sub("forwarded_for") || has("proxy") {
        out.insert("proxy".to_string());
        out.insert("endpoint".to_string());
    }
    if has("alb")
        || has("elb")
        || has("nlb")
        || has("loadbalancer")
        || (has("load") && has("balancer"))
        || (has("target") && has("group"))
        || has("lb")
    {
        out.insert("load".to_string());
        out.insert("balancer".to_string());
    }
    if has("llm")
        || has("genai")
        || has_sub("gen_ai")
        || has("mcp")
        || (has("ai") && (has("model") || has("agent") || has("capability") || has("status")))
    {
        out.insert("ai".to_string());
        if has("model") || has("llm") {
            out.insert("model".to_string());
        }
        if has("agent") {
            out.insert("agent".to_string());
        }
        if has("mcp") || has("tool") || has("capability") {
            out.insert("capability".to_string());
        }
    }
    if has("osint") || has("ioc") || has("stix") || has("taxii") || (has("threat") && has("intel"))
    {
        out.insert("osint".to_string());
    }
    if has("dlp") || has("confidentiality") || has("classification") {
        out.insert("data".to_string());
        out.insert("classification".to_string());
    }
    if has("traceid") || has("spanid") || has("traceparent") || has("otel") {
        out.insert("trace".to_string());
        out.insert("span".to_string());
    }
    if has_sub("rcvdbyte")
        || has_sub("bytes_in")
        || has_sub("rx_bytes")
        || has_sub("recv_bytes")
        || has_sub("sentbyte")
        || has_sub("bytes_out")
        || has_sub("tx_bytes")
        || has_sub("send_bytes")
    {
        out.insert("traffic".to_string());
    }
    if has("smtp") || has("mail") || has("email") {
        out.insert("email".to_string());
    }
    out
}

/// Safe leaf-level domain synonym expansions aligned with `contract.rs::expand_domain_synonyms`.
fn expand_domain_leaf_synonyms(
    canon_leaf: &str,
    raw_tokens: &HashSet<String>,
    norm_path: &str,
) -> HashSet<String> {
    let mut out = HashSet::new();
    let has = |t: &str| raw_tokens.contains(t);
    let has_sub = |sub: &str| norm_path.contains(sub);

    if matches!(canon_leaf, "server_name" | "ssl_server_name" | "servername")
        && (has("tls") || has("ssl"))
    {
        out.insert("sni".to_string());
    }
    if canon_leaf == "ssl_cipher" || (canon_leaf == "cipher" && has("ssl")) {
        out.insert("cipher".to_string());
    }
    if canon_leaf == "az" && (has("aws") || has("azure") || has("gcp") || has("cloud")) {
        out.insert("zone".to_string());
    }
    if has_sub("audit_uid") || canon_leaf == "auid" {
        out.insert("auid".to_string());
    }
    if has_sub("effective_uid") || canon_leaf == "euid" {
        out.insert("euid".to_string());
    }
    if has_sub("effective_gid") || canon_leaf == "egid" {
        out.insert("egid".to_string());
    }
    if has_sub("rcvdbyte")
        || matches!(canon_leaf, "rx_bytes" | "recv_bytes" | "received_bytes")
    {
        out.insert("bytes_in".to_string());
    }
    if has_sub("sentbyte")
        || matches!(canon_leaf, "tx_bytes" | "send_bytes" | "sent_bytes")
    {
        out.insert("bytes_out".to_string());
    }
    if matches!(canon_leaf, "sender" | "mail_sender")
        && (has("smtp") || has("mail") || has("email"))
    {
        out.insert("from".to_string());
    }
    if matches!(canon_leaf, "recipient" | "mail_recipient")
        && (has("smtp") || has("mail") || has("email"))
    {
        out.insert("to".to_string());
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn score_leaf_match(
    leaf: &BindableLeafPath,
    norm_raw_path: &str,
    canon_leaf: &str,
    raw_parent_tokens: &HashSet<String>,
    immediate_parent_tokens: &HashSet<String>,
    expanded_parent_tokens: &HashSet<String>,
    expanded_leaf_synonyms: &HashSet<String>,
    existing_targets: &HashSet<String>,
    candidates: &BTreeMap<String, CandidateBinding>,
) -> f64 {
    // 1. Exact dotted canonical path match (`ai_model.name` == `ai_model.name`)
    if norm_raw_path == leaf.path {
        return 12.0;
    }
    // Also match when raw path has a common wrapper prefix (`data.ai_model.name`, `attributes.ai_model.name`)
    if norm_raw_path.ends_with(&format!(".{}", leaf.path)) {
        return 11.5;
    }

    // Check leaf name equivalence (`uid` matches `id` only when parent aligns)
    let exact_leaf = canon_leaf == leaf.leaf_name;
    let uid_id_leaf = leaf.leaf_name == "uid" && canon_leaf == "id";
    let leaf_synonym_hit = expanded_leaf_synonyms.contains(&leaf.leaf_name);

    // 2. Compound `<parent>_<leaf>` flat key (e.g. `ai_model_version` -> `ai_model.version`)
    if !leaf.parent_object_path.is_empty() {
        let parent_last = leaf
            .parent_object_path
            .rsplit('.')
            .next()
            .unwrap_or(&leaf.parent_object_path);
        let compound_flat = format!("{parent_last}_{}", leaf.leaf_name);
        if canon_leaf == compound_flat {
            return 10.0;
        }
        if leaf.leaf_name == "uid" && canon_leaf == format!("{parent_last}_id") {
            return 9.5;
        }
    }

    if !exact_leaf && !uid_id_leaf && !leaf_synonym_hit {
        return 0.0;
    }

    // 3. Parent-object token alignment (`ai_agent.version` with raw parent `ai_agent`)
    //    Enforce strict immediate-parent alignment for generic leaves (so `parent.pod.container.name`
    //    never binds to `actor.process.name`) and full segment coverage for multi-segment parents.
    const GENERIC_LEAVES: &[&str] = &[
        "name", "uid", "id", "pid", "tid", "type", "version", "start_time", "end_time", "path",
        "size", "status", "code", "value", "domain", "ip", "port", "hostname", "url", "uri",
        "label", "labels",
    ];
    let is_generic = GENERIC_LEAVES.contains(&leaf.leaf_name.as_str());

    if (exact_leaf || uid_id_leaf) && !leaf.parent_object_path.is_empty() {
        let parent_segs: Vec<&str> = leaf.parent_object_path.split('.').collect();
        let last_seg = *parent_segs.last().unwrap_or(&"");
        let last_seg_tokens = split_ident_tokens(last_seg);
        let immediate_aligned = !immediate_parent_tokens.is_empty()
            && last_seg_tokens
                .iter()
                .any(|t| immediate_parent_tokens.contains(t));

        if !is_generic || immediate_aligned {
            // For multi-segment OCSF parents (e.g. `actor.process`, `process.parent_process`,
            // `actor.user`, `api.service`), require every OCSF parent segment to be anchored.
            if parent_segs.len() >= 2 {
                let mut all_segs_matched = true;
                for seg in &parent_segs {
                    let seg_tokens = split_ident_tokens(seg);
                    let matched = match *seg {
                        "actor" => {
                            raw_parent_tokens.contains("actor")
                                || raw_parent_tokens.contains("parent")
                                || raw_parent_tokens.contains("initiating")
                        }
                        "parent_process" => {
                            raw_parent_tokens.contains("parent")
                                || raw_parent_tokens.contains("initiating")
                        }
                        _ => seg_tokens.iter().any(|t| raw_parent_tokens.contains(t)),
                    };
                    if !matched {
                        all_segs_matched = false;
                        break;
                    }
                }
                if all_segs_matched {
                    return 9.5 + (parent_segs.len() as f64) * 0.25;
                }
            } else {
                let parent_tokens: Vec<String> = split_ident_tokens(last_seg);
                let hits = parent_tokens
                    .iter()
                    .filter(|t| raw_parent_tokens.contains(*t))
                    .count();
                if hits >= 1 && hits * 2 >= parent_tokens.len() && (!is_generic || immediate_aligned)
                {
                    return 9.0 + (hits as f64) * 0.5;
                }
            }
        }
    }

    // 3b. Domain-synonym boosted parent+leaf alignment (`ssl.cipher` -> `tls.cipher`,
    //     `ssl.server_name` -> `tls.sni`, `rx_bytes` -> `traffic.bytes_in`,
    //     `smtp.sender` -> `email.from`). Requires full parent-segment coverage and never lets
    //     bare ambiguous keys bypass immediate-parent alignment.
    if !leaf.parent_object_path.is_empty() && !expanded_parent_tokens.is_empty() {
        let parent_segs: Vec<&str> = leaf.parent_object_path.split('.').collect();
        let all_segs_covered = parent_segs.iter().all(|seg| {
            let seg_tokens = split_ident_tokens(seg);
            !seg_tokens.is_empty()
                && seg_tokens
                    .iter()
                    .all(|t| raw_parent_tokens.contains(t) || expanded_parent_tokens.contains(t))
        });
        if all_segs_covered {
            let last_seg = *parent_segs.last().unwrap_or(&"");
            let last_seg_tokens = split_ident_tokens(last_seg);
            let imm_syn = if !immediate_parent_tokens.is_empty() {
                expand_domain_parent_synonyms(immediate_parent_tokens, "")
            } else {
                HashSet::new()
            };
            let imm_syn_aligned = !immediate_parent_tokens.is_empty()
                && last_seg_tokens
                    .iter()
                    .all(|t| immediate_parent_tokens.contains(t) || imm_syn.contains(t));
            if !is_generic || imm_syn_aligned {
                return 8.0;
            }
        }
    }

    // 4. Ultra-distinctive bare leaf match (never ambiguous bare keys!)
    if exact_leaf
        && leaf.leaf_name.len() >= 6
        && !AMBIGUOUS_BARE_LEAVES.contains(&leaf.leaf_name.as_str())
    {
        if leaf.parent_object_path.is_empty() {
            return 7.5;
        }
        // For nested objects, allow bare distinctive leaf only if the parent object already has
        // bindings or is a specialized singleton (`ai_model`, `ai_agent`, `ai_capability`, `ai_status`, `tls`).
        let pref_dot = format!("{}.", leaf.parent_object_path);
        let parent_active = existing_targets.iter().any(|t| t.starts_with(&pref_dot))
            || candidates.keys().any(|t| t.starts_with(&pref_dot))
            || matches!(
                leaf.parent_object_path.as_str(),
                "ai_model" | "ai_agent" | "ai_capability" | "ai_status" | "message_context" | "tls"
            );
        if parent_active {
            return 7.5;
        }
    }

    0.0
}

fn has_role_conflict(
    raw_tokens: &HashSet<String>,
    raw_parent_tokens: &HashSet<String>,
    f: &FieldShapeProfile,
    target_path: &str,
) -> bool {
    let raw_is_src = raw_tokens.contains("src")
        || raw_tokens.contains("source")
        || raw_tokens.contains("client")
        || raw_tokens.contains("orig");
    let raw_is_dst = raw_tokens.contains("dst")
        || raw_tokens.contains("dest")
        || raw_tokens.contains("destination")
        || raw_tokens.contains("server")
        || raw_tokens.contains("resp");
    let raw_is_nat_or_proxy = raw_tokens.contains("nat")
        || raw_tokens.contains("postnat")
        || raw_tokens.contains("xlate")
        || raw_tokens.contains("proxy")
        || (raw_tokens.contains("client") && raw_tokens.contains("public"));
    let raw_is_parent = raw_tokens.contains("parent") || raw_tokens.contains("initiating");
    let raw_is_container_or_anc = raw_parent_tokens.contains("container")
        || raw_parent_tokens.contains("pod")
        || raw_parent_tokens.contains("image")
        || raw_parent_tokens.contains("ancestors")
        || raw_parent_tokens.contains("ancestor");

    if raw_is_src
        && !raw_is_dst
        && (target_path.starts_with("dst_")
            || target_path.starts_with("load_balancer.")
            || (target_path.starts_with("proxy_") && !raw_is_nat_or_proxy))
    {
        return true;
    }
    if raw_is_dst && !raw_is_src && target_path.starts_with("src_") {
        return true;
    }
    if raw_is_parent
        && target_path.starts_with("process.")
        && !target_path.starts_with("process.parent_process.")
    {
        return true;
    }
    // Never bind child `process.*` fields (without parent/initiating/actor) into `actor.process.*`
    // or `process.parent_process.*`.
    if raw_parent_tokens.contains("process")
        && !raw_is_parent
        && !raw_parent_tokens.contains("actor")
        && (target_path.starts_with("actor.process.")
            || target_path.starts_with("process.parent_process."))
    {
        return true;
    }
    // Container/pod/image/ancestors subtrees must never bleed into process/actor.process fields
    // (except explicit `*.container.*` targets).
    if raw_is_container_or_anc
        && (target_path.starts_with("actor.process.")
            || target_path.starts_with("process.parent_process.")
            || (target_path.starts_with("process.") && !target_path.starts_with("process.container.")))
    {
        return true;
    }
    // POSIX numeric `uid` (`0`, `1000`, `65534`) belongs in `process.user.uid`/`euid`, NEVER
    // OCSF `process.uid` (which is a unique process GUID/UUID).
    if f.int_ratio >= 0.5
        && matches!(
            target_path,
            "process.uid" | "actor.process.uid" | "process.parent_process.uid"
        )
    {
        return true;
    }
    false
}

/// Strictly check empirical value shapes against the OCSF leaf's contract type and wrap in the
/// appropriate `TransformOp` (plus optional sibling string binding for integer enum IDs).
fn coerce_for_leaf(
    leaf: &BindableLeafPath,
    f: &FieldShapeProfile,
    base_op: TransformOp,
) -> Option<(TransformOp, Option<(String, TransformOp)>)> {
    if f.non_empty_count == 0 || f.sample_values.is_empty() {
        return None;
    }
    if matches!(leaf.type_name.as_str(), "bytestring_t" | "datetime_t") {
        return None;
    }
    if leaf.path == "http_response.code" && f.http_status_ratio < 0.5 {
        return None;
    }
    // NAN-6256: Never auto-bind all-zero / non-positive fields onto `risk_score` (or `*.risk_score`).
    // Leaving all-zero fields unbound preserves zero-data-loss in `.unmapped` without emitting
    // goose-egg `risk_score = 0` or dead bindings.
    if (leaf.path == "risk_score" || leaf.path.ends_with(".risk_score"))
        && !f.sample_values.iter().any(|raw| {
            raw.trim()
                .parse::<f64>()
                .ok()
                .is_some_and(|v| v.is_finite() && (v as i64) > 0)
        })
    {
        return None;
    }
    if leaf.path == "http_request.http_method" {
        if !is_http_method_shaped(f) {
            return None;
        }
        let scalar_op = if f.is_array && !leaf.info.is_array {
            if let TransformOp::Path { mut segments } = base_op {
                segments.push("0".to_string());
                TransformOp::Path { segments }
            } else {
                return None;
            }
        } else {
            base_op
        };
        return Some((
            TransformOp::Uppercase {
                input: Box::new(scalar_op),
            },
            None,
        ));
    }

    // If source is an array and target is scalar, avoid emitting raw array into scalar field.
    let scalar_op = if f.is_array && !leaf.info.is_array {
        if let TransformOp::Path { mut segments } = base_op {
            segments.push("0".to_string());
            TransformOp::Path { segments }
        } else {
            return None;
        }
    } else {
        base_op
    };

    if leaf.info.is_ip {
        if looks_like_version_or_mask_key(&collect_field_raw_tokens(f)) {
            return None;
        }
        if f.ip_ratio > 0.0 || has_bare_ip_sample(f) {
            return Some((
                TransformOp::IpGuard {
                    input: Box::new(scalar_op),
                },
                None,
            ));
        }
        if f.ip_port_ratio > 0.0 || has_ip_port_sample(f) {
            return Some((
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::SplitHostPort {
                        input: Box::new(scalar_op),
                        part: HostPortPart::Host,
                    }),
                },
                None,
            ));
        }
        return None;
    }

    if leaf.info.is_hostname {
        if !is_hostname_guard_compatible(f) {
            return None;
        }
        if leaf.path == "device.hostname" && f.public_etld1_count >= 2 {
            return None;
        }
        return Some((
            TransformOp::HostnameGuard {
                input: Box::new(scalar_op),
            },
            None,
        ));
    }

    if leaf.info.is_port {
        if f.port_ratio > 0.0 {
            return Some((
                TransformOp::ToInt {
                    input: Box::new(scalar_op),
                },
                None,
            ));
        }
        return None;
    }

    if leaf.info.is_timestamp {
        let has_ts = f.rfc3339_ratio > 0.0
            || f.utc_space_ts_ratio > 0.0
            || f.epoch_ms_ratio > 0.0
            || f.epoch_sec_ratio > 0.0
            || f.epoch_ns_ratio > 0.0;
        if !has_ts {
            return None;
        }
        return Some((
            TransformOp::ParseTimestamp {
                input: Box::new(scalar_op),
                format_hint: None,
            },
            None,
        ));
    }

    if leaf.info.is_email {
        if f.email_ratio > 0.0
            || f.sample_values
                .iter()
                .any(|s| s.contains('@') && s.contains('.') && !s.contains(' '))
        {
            return Some((scalar_op, None));
        }
        return None;
    }

    if leaf.info.is_uuid {
        if f.sample_values.iter().any(|s| looks_like_uuid(s)) {
            return Some((scalar_op, None));
        }
        return None;
    }

    if leaf.info.is_mac {
        if f.sample_values.iter().any(|s| looks_like_mac(s)) {
            return Some((scalar_op, None));
        }
        return None;
    }

    if leaf.info.is_url {
        if f.url_ratio > 0.0
            || f.sample_values
                .iter()
                .any(|s| s.contains("://") || s.starts_with('/'))
        {
            return Some((scalar_op, None));
        }
        return None;
    }

    match leaf.info.field_type {
        ContractFieldType::Boolean => {
            if f.bool_ratio >= 0.5
                || f.sample_values.iter().any(|s| {
                    matches!(
                        s.trim().to_ascii_lowercase().as_str(),
                        "true" | "false" | "0" | "1" | "yes" | "no"
                    )
                })
            {
                Some((
                    TransformOp::ToBool {
                        input: Box::new(scalar_op),
                    },
                    None,
                ))
            } else {
                None
            }
        }
        ContractFieldType::Integer => {
            if !leaf.enum_values.is_empty() {
                // Case 1: Source already carries valid integer enum codes
                if f.int_ratio >= 0.5 {
                    let all_valid = f.sample_values.iter().all(|s| {
                        let t = s.trim();
                        t.is_empty() || leaf.enum_values.iter().any(|ev| ev == t)
                    });
                    if all_valid {
                        return Some((
                            TransformOp::ToInt {
                                input: Box::new(scalar_op),
                            },
                            None,
                        ));
                    }
                }
                // Case 2: Source carries string captions mapped via curated `enum_caption_map`
                if let Some(tbl) = leaf.enum_caption_map {
                    let has_caption_hit = f.sample_values.iter().any(|s| {
                        let norm = canonical_snake_ident(s);
                        let low = s.trim().to_ascii_lowercase();
                        tbl.iter().any(|(k, _)| *k == norm || *k == low)
                    });
                    if has_caption_hit {
                        let mut map = BTreeMap::new();
                        for &(k, id) in tbl {
                            map.insert(k.to_string(), Value::from(id));
                            // Also accept space/hyphen variants
                            if k.contains('_') {
                                map.insert(k.replace('_', "-"), Value::from(id));
                                map.insert(k.replace('_', " "), Value::from(id));
                            }
                        }
                        let default_id = if leaf.enum_values.iter().any(|ev| ev == "99") {
                            99_i64
                        } else {
                            0_i64
                        };
                        let enum_op = TransformOp::EnumMap {
                            input: Box::new(scalar_op.clone()),
                            table: map,
                            default: Value::from(default_id),
                        };
                        let sibling = leaf.sibling.as_ref().map(|sib| {
                            let sib_path = if leaf.parent_object_path.is_empty() {
                                sib.clone()
                            } else {
                                format!("{}.{sib}", leaf.parent_object_path)
                            };
                            (
                                sib_path,
                                TransformOp::ToString {
                                    input: Box::new(scalar_op),
                                },
                            )
                        });
                        return Some((enum_op, sibling));
                    }
                }
                return None;
            }
            if f.int_ratio >= 0.5 {
                Some((
                    TransformOp::ToInt {
                        input: Box::new(scalar_op),
                    },
                    None,
                ))
            } else {
                None
            }
        }
        ContractFieldType::Float => {
            if f.float_ratio >= 0.5 || f.int_ratio >= 0.5 {
                Some((
                    TransformOp::ToFloat {
                        input: Box::new(scalar_op),
                    },
                    None,
                ))
            } else {
                None
            }
        }
        ContractFieldType::String => {
            if !leaf.enum_values.is_empty() {
                let all_upper = leaf
                    .enum_values
                    .iter()
                    .all(|ev| ev == &ev.to_ascii_uppercase());
                let hit = f.sample_values.iter().any(|s| {
                    let t = s.trim();
                    leaf.enum_values
                        .iter()
                        .any(|ev| ev == t || (all_upper && ev == &t.to_ascii_uppercase()))
                });
                if !hit {
                    return None;
                }
                if all_upper {
                    return Some((
                        TransformOp::Uppercase {
                            input: Box::new(scalar_op),
                        },
                        None,
                    ));
                }
                return Some((scalar_op, None));
            }
            if leaf.info.is_array {
                Some((scalar_op, None))
            } else {
                Some((
                    TransformOp::ToString {
                        input: Box::new(scalar_op),
                    },
                    None,
                ))
            }
        }
        ContractFieldType::Object | ContractFieldType::Json => None,
    }
}

/// Synthesize deterministic required anchors ONLY when at least one dynamic Layer-2 candidate
/// exists under the object and the anchor is missing.
fn synthesize_safe_anchors(
    contract: &OcsfContract,
    class_uid: u32,
    branch: &BranchSpec,
    leaf_by_path: &HashMap<&str, &BindableLeafPath>,
    existing_targets: &HashSet<String>,
    sorted_fields: &[&FieldShapeProfile],
    candidates: &mut BTreeMap<String, CandidateBinding>,
) {
    let has_any = |pref: &str, cands: &BTreeMap<String, CandidateBinding>| -> bool {
        cands.keys().any(|k| k.starts_with(pref))
    };
    let is_present = |p: &str, cands: &BTreeMap<String, CandidateBinding>| -> bool {
        existing_targets.contains(p) || cands.contains_key(p)
    };

    // 1. `ai_model`: requires BOTH `name` and `ai_provider`.
    if has_any("ai_model.", candidates) {
        if !is_present("ai_model.name", candidates) {
            if let Some(uid_cand) = candidates.get("ai_model.uid").cloned() {
                candidates.insert(
                    "ai_model.name".to_string(),
                    CandidateBinding {
                        target_path: "ai_model.name".to_string(),
                        transform: uid_cand.transform,
                        source_path: uid_cand.source_path,
                        source_null_rate: uid_cand.source_null_rate,
                        is_synthesized_anchor: true,
                    },
                );
            }
        }
        if is_present("ai_model.name", candidates)
            && !is_present("ai_model.ai_provider", candidates)
            && leaf_by_path.contains_key("ai_model.ai_provider")
        {
            // Derive `ai_model.ai_provider` dynamically at VRL runtime from the `ai_model.name`
            // source expression so multi-model gateways (e.g. AWS Bedrock with Anthropic + Amazon
            // Nova + Meta Llama) never freeze sample 0's provider as a static constant!
            let name_op_opt = candidates
                .get("ai_model.name")
                .map(|c| c.transform.clone())
                .or_else(|| {
                    branch
                        .bindings
                        .iter()
                        .find(|b| b.target_path == "ai_model.name")
                        .map(|b| b.transform.clone())
                });
            let prov_transform = if let Some(name_op) = name_op_opt {
                let mut tbl = BTreeMap::new();
                for (k, v) in [
                    ("anthropic", "Anthropic"),
                    ("claude", "Anthropic"),
                    ("openai", "OpenAI"),
                    ("gpt", "OpenAI"),
                    ("o1-", "OpenAI"),
                    ("o3-", "OpenAI"),
                    ("o4-", "OpenAI"),
                    ("amazon", "AWS"),
                    ("titan", "AWS"),
                    ("nova", "AWS"),
                    ("meta", "Meta"),
                    ("llama", "Meta"),
                    ("google", "Google"),
                    ("gemini", "Google"),
                    ("vertex", "Google"),
                    ("mistral", "Mistral"),
                    ("mixtral", "Mistral"),
                    ("deepseek", "DeepSeek"),
                    ("qwen", "Alibaba"),
                    ("cohere", "Cohere"),
                    ("command-", "Cohere"),
                    ("xai", "xAI"),
                    ("grok", "xAI"),
                ] {
                    tbl.insert(k.to_string(), Value::String(v.to_string()));
                }
                TransformOp::EnumMap {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(name_op),
                        pattern: r"(?i)(?P<p>anthropic|claude|openai|gpt|o[134]-|amazon|titan|nova|meta|llama|google|gemini|vertex|mistral|mixtral|deepseek|qwen|cohere|command-|xai|grok)".to_string(),
                        group: "p".to_string(),
                    }),
                    table: tbl,
                    default: Value::String("Unknown".to_string()),
                }
            } else {
                TransformOp::Constant {
                    value: Value::String("Unknown".to_string()),
                }
            };
            candidates.insert(
                "ai_model.ai_provider".to_string(),
                CandidateBinding {
                    target_path: "ai_model.ai_provider".to_string(),
                    transform: prov_transform,
                    source_path: None,
                    source_null_rate: 0.0,
                    is_synthesized_anchor: true,
                },
            );
        }
    }

    // 2. `cloud`: requires `cloud.provider`.
    if has_any("cloud.", candidates)
        && !is_present("cloud.provider", candidates)
        && leaf_by_path.contains_key("cloud.provider")
    {
        let provider = infer_cloud_provider(sorted_fields);
        candidates.insert(
            "cloud.provider".to_string(),
            CandidateBinding {
                target_path: "cloud.provider".to_string(),
                transform: TransformOp::Constant {
                    value: Value::String(provider.to_string()),
                },
                source_path: None,
                source_null_rate: 0.0,
                is_synthesized_anchor: true,
            },
        );
    }

    // 3. `message_context`: requires `at_least_one: [application, service]` (and `service` needs `name|uid`).
    if has_any("message_context.", candidates)
        && !is_present("message_context.service.name", candidates)
        && !is_present("message_context.application.name", candidates)
        && leaf_by_path.contains_key("message_context.service.name")
    {
        let ai_model_src = candidates
            .get("ai_model.name")
            .and_then(|c| c.source_path.as_deref())
            .map(|s| s.to_ascii_lowercase());
        let gateway_op = sorted_fields
            .iter()
            .find(|f| {
                f.non_empty_count > 0
                    && !is_sentinel_only(f)
                    && matches!(
                        f.leaf_name.as_str(),
                        "gateway_id" | "gatewayid" | "api_base" | "service_name" | "servicename"
                    )
            })
            .map(|f| build_base_op(f));
        let api_svc_op = branch
            .bindings
            .iter()
            .find(|b| {
                if b.target_path != "api.service.name" {
                    return false;
                }
                if let Some(ref ms) = ai_model_src {
                    let mut srcs = Vec::new();
                    collect_source_paths(&b.transform, &mut srcs);
                    if srcs.len() == 1 && srcs[0] == *ms {
                        return false;
                    }
                }
                true
            })
            .map(|b| b.transform.clone());
        let svc_op = gateway_op
            .or(api_svc_op)
            .or_else(|| candidates.get("ai_model.ai_provider").map(|c| c.transform.clone()))
            .or_else(|| candidates.get("ai_model.name").map(|c| c.transform.clone()))
            .unwrap_or_else(|| TransformOp::Constant {
                value: Value::String("ai-service".to_string()),
            });
        candidates.insert(
            "message_context.service.name".to_string(),
            CandidateBinding {
                target_path: "message_context.service.name".to_string(),
                transform: svc_op,
                source_path: None,
                source_null_rate: 0.0,
                is_synthesized_anchor: false,
            },
        );
    }

    // 4. `trace.span`: requires `uid`, `start_time`, and `end_time`.
    if has_any("trace.span.", candidates)
        && is_present("trace.uid", candidates)
        && is_present("trace.span.uid", candidates)
    {
        if let Some(ref br_time) = branch.time {
            if !is_present("trace.span.start_time", candidates)
                && contract.attribute_exists(class_uid, "trace.span.start_time")
            {
                candidates.insert(
                    "trace.span.start_time".to_string(),
                    CandidateBinding {
                        target_path: "trace.span.start_time".to_string(),
                        transform: br_time.clone(),
                        source_path: None,
                        source_null_rate: 0.0,
                        is_synthesized_anchor: true,
                    },
                );
            }
            if !is_present("trace.span.end_time", candidates)
                && contract.attribute_exists(class_uid, "trace.span.end_time")
            {
                let end_op = branch
                    .bindings
                    .iter()
                    .find(|b| b.target_path == "end_time")
                    .map(|b| b.transform.clone())
                    .or_else(|| candidates.get("end_time").map(|c| c.transform.clone()))
                    .unwrap_or_else(|| br_time.clone());
                candidates.insert(
                    "trace.span.end_time".to_string(),
                    CandidateBinding {
                        target_path: "trace.span.end_time".to_string(),
                        transform: end_op,
                        source_path: None,
                        source_null_rate: 0.0,
                        is_synthesized_anchor: true,
                    },
                );
            }
        }
    }

    // 5. `*.container.image`: requires `uid`; mirror from `image.name` when absent.
    for prefix in [
        "process.container.image",
        "device.container.image",
        "src_endpoint.container.image",
    ] {
        let name_p = format!("{prefix}.name");
        let uid_p = format!("{prefix}.uid");
        if is_present(&name_p, candidates)
            && !is_present(&uid_p, candidates)
            && leaf_by_path.contains_key(uid_p.as_str())
        {
            if let Some(nc) = candidates.get(&name_p).cloned() {
                candidates.insert(
                    uid_p.clone(),
                    CandidateBinding {
                        target_path: uid_p,
                        transform: nc.transform,
                        source_path: nc.source_path,
                        source_null_rate: nc.source_null_rate,
                        is_synthesized_anchor: true,
                    },
                );
            }
        }
    }
}

/// Bottom-up fixed-point pruning against `OcsfContract::object_rule_at_path`.
/// Drops any Layer-2 candidate subtree whose enclosing OCSF object violates
/// `non_defaultable_required_attrs`, `at_least_one`, or `just_one` — preventing `SEM006_SILENT_NULL`.
fn prune_unsatisfied_objects(
    contract: &OcsfContract,
    class_uid: u32,
    existing_targets: &HashSet<String>,
    candidates: &mut BTreeMap<String, CandidateBinding>,
) {
    loop {
        let mut obj_paths: BTreeSet<String> = BTreeSet::new();
        for target in candidates.keys() {
            let parts: Vec<&str> = target.split('.').collect();
            for depth in 1..parts.len() {
                obj_paths.insert(parts[..depth].join("."));
            }
        }
        let mut sorted_objs: Vec<String> = obj_paths.into_iter().collect();
        // Deepest objects first so pruning a child object cascades upward cleanly.
        sorted_objs.sort_by(|a, b| {
            b.matches('.')
                .count()
                .cmp(&a.matches('.').count())
                .then_with(|| a.cmp(b))
        });

        let mut changed = false;
        for obj_path in sorted_objs {
            let pref = format!("{obj_path}.");
            // Skip if no Layer-2 candidates remain under this object.
            if !candidates.keys().any(|k| k.starts_with(&pref)) {
                continue;
            }
            // Also prune if ONLY synthesized anchors remain under this object (no dynamic data!).
            let has_dynamic_cand = candidates
                .iter()
                .any(|(k, v)| k.starts_with(&pref) && !v.is_synthesized_anchor);
            let has_existing_child = existing_targets.iter().any(|t| t.starts_with(&pref));
            if !has_dynamic_cand && !has_existing_child {
                candidates.retain(|k, _| !k.starts_with(&pref));
                changed = true;
                continue;
            }

            let Some(rule) = contract.object_rule_at_path(class_uid, &obj_path) else {
                continue;
            };

            let mut direct_children: HashSet<String> = HashSet::new();
            let mut reliable_children: HashSet<String> = HashSet::new();
            for t in existing_targets {
                if let Some(rest) = t.strip_prefix(&pref) {
                    if let Some(child) = rest.split('.').next() {
                        direct_children.insert(child.to_string());
                        reliable_children.insert(child.to_string());
                    }
                }
            }
            for (k, v) in candidates.iter() {
                if let Some(rest) = k.strip_prefix(&pref) {
                    if let Some(child) = rest.split('.').next() {
                        direct_children.insert(child.to_string());
                        if v.source_null_rate <= 0.5 {
                            reliable_children.insert(child.to_string());
                        }
                    }
                }
            }

            // Account for deterministic Tier-1 compiler derivations in `vrl_compiler.rs`.
            match rule.object_type.as_str() {
                "metadata" => {
                    // `vrl_compiler.rs` unconditionally emits `metadata.version` & `metadata.product`
                    // on every OCSF branch envelope.
                    direct_children.insert("version".to_string());
                    reliable_children.insert("version".to_string());
                    direct_children.insert("product".to_string());
                    reliable_children.insert("product".to_string());
                }
                "file" if direct_children.contains("path") => {
                    direct_children.insert("name".to_string());
                    if reliable_children.contains("path") {
                        reliable_children.insert("name".to_string());
                    }
                }
                "user" if direct_children.contains("email_addr") => {
                    direct_children.insert("name".to_string());
                    if reliable_children.contains("email_addr") {
                        reliable_children.insert("name".to_string());
                    }
                }
                "finding_info" | "finding" => {
                    direct_children.insert("uid".to_string());
                    reliable_children.insert("uid".to_string());
                }
                "process"
                    if direct_children.contains("name")
                        || direct_children.contains("cmd_line")
                        || direct_children.contains("file") =>
                {
                    direct_children.insert("pid".to_string());
                    reliable_children.insert("pid".to_string());
                }
                "fingerprint" if direct_children.contains("value") => {
                    direct_children.insert("algorithm_id".to_string());
                    if reliable_children.contains("value") {
                        reliable_children.insert("algorithm_id".to_string());
                    }
                }
                "module" => {
                    direct_children.insert("load_type_id".to_string());
                    reliable_children.insert("load_type_id".to_string());
                }
                _ => {}
            }

            let req_ok = rule
                .non_defaultable_required_attrs
                .iter()
                .all(|r| reliable_children.contains(r));
            let alo_ok = rule.at_least_one.is_empty()
                || rule.at_least_one.iter().any(|k| reliable_children.contains(k));
            let jo_ok = rule.just_one.is_empty()
                || rule
                    .just_one
                    .iter()
                    .filter(|k| direct_children.contains(*k))
                    .count()
                    == 1;

            if !req_ok || !alo_ok || !jo_ok {
                candidates.retain(|k, _| k != &obj_path && !k.starts_with(&pref));
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

fn infer_cloud_provider(fields: &[&FieldShapeProfile]) -> &'static str {
    for f in fields {
        let leaf = f.leaf_name.as_str();
        let path_lc = f.path.to_ascii_lowercase();
        if matches!(leaf, "awsregion" | "aws_region" | "aws_account_id" | "recipientaccountid")
            || path_lc.contains("cloud-provider-aws")
            || path_lc.contains("eks.amazonaws.com")
            || path_lc.contains("topology.k8s.aws")
            || f.sample_values
                .iter()
                .any(|v| v.starts_with("arn:aws:") || v.to_ascii_lowercase().contains("amazonaws"))
        {
            return "AWS";
        }
        if matches!(leaf, "gcp_region" | "gcp_project_id")
            || path_lc.contains("gke.io")
            || path_lc.contains("cloud.google.com")
            || f.sample_values
                .iter()
                .any(|v| v.to_ascii_lowercase().contains("googleapis"))
        {
            return "GCP";
        }
        if matches!(leaf, "azure_region" | "subscription_id" | "subscriptionid" | "tenantid")
            || path_lc.contains("kubernetes.azure.com")
            || path_lc.contains("agentpool.azure")
            || f.sample_values
                .iter()
                .any(|v| v.contains("/subscriptions/") || v.contains("/providers/Microsoft."))
        {
            return "Azure";
        }
    }
    "Unknown"
}

fn build_base_op(f: &FieldShapeProfile) -> TransformOp {
    if f.path_segments.len() >= 3 {
        let n = f.path_segments.len();
        let bracket = &f.path_segments[n - 2];
        if let Some(inner) = bracket.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if let Some((key_field, key_value)) = inner.split_once('=') {
                return TransformOp::KvArrayLookup {
                    array_path: f.path_segments[..n - 2].to_vec(),
                    key_field: key_field.to_string(),
                    key_value: key_value.to_string(),
                    value_field: f.path_segments[n - 1].clone(),
                };
            }
        }
    }
    TransformOp::Path {
        segments: f.path_segments.clone(),
    }
}

fn is_sentinel_only(f: &FieldShapeProfile) -> bool {
    if f.non_empty_count == 0 || f.sample_values.is_empty() {
        return true;
    }
    f.sample_values.iter().all(|v| {
        let t = v.trim();
        t.is_empty()
            || matches!(
                t.to_ascii_lowercase().as_str(),
                "-" | "n/a" | "na" | "null" | "none" | "unknown" | "(null)" | "0x0"
            )
    })
}

fn normalize_dotted_path(segments: &[String]) -> String {
    segments
        .iter()
        .map(|s| canonical_snake_ident(s))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(".")
}

fn split_ident_tokens(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect()
}

fn looks_like_uuid(s: &str) -> bool {
    let t = s.trim().trim_start_matches('{').trim_end_matches('}');
    if t.len() != 36 {
        return false;
    }
    let b = t.as_bytes();
    b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn looks_like_mac(s: &str) -> bool {
    let t = s.trim();
    let sep = if t.contains(':') {
        ':'
    } else if t.contains('-') {
        '-'
    } else {
        return false;
    };
    let parts: Vec<&str> = t.split(sep).collect();
    (parts.len() == 6 || parts.len() == 14)
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

// =============================================================================
// General Security-Telemetry Key Stemmer, Abbreviation Expander & Value-Shape
// Disambiguator (shared by Layer-1 `deterministic_synth` and Layer-2 Tier A10/C)
// =============================================================================

/// Directional role extracted from key prefixes or enclosing path segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyDirection {
    None,
    Src,
    Dst,
    Device,
    Parent,
    /// W3C client-to-server (`cs_*`): request / outbound / source context.
    ClientToServer,
    /// W3C server-to-client (`sc_*`): response / inbound / server context.
    ServerToClient,
}

/// Canonicalized & abbreviation-expanded representation of a raw telemetry field key.
#[derive(Debug, Clone)]
pub(crate) struct CanonicalStemmedKey {
    /// Original lowercased tokens across all path segments (after XML `@Name=` unwrap).
    pub raw_tokens: Vec<String>,
    /// Expanded semantic tokens across the leaf (noise stripped, abbreviations expanded).
    pub expanded_tokens: Vec<String>,
    /// Expanded parent segment tokens (noise stripped, abbreviations expanded).
    pub parent_tokens: Vec<String>,
    /// Preserved directional prefix (`src`/`dst`/`device`/`parent`/`cs`/`sc`).
    pub direction: KeyDirection,
    /// Canonical concept string without direction prefix (e.g. `src_adr` -> `"ip"`,
    /// `x_acct_nm` -> `"account_name"`, `cs_uri_qry` -> `"url_query"`).
    pub concept_without_dir: String,
}

/// Collect raw lowercased identifier tokens across all segments of `f` (unwrapping XML `@Name=`).
fn collect_field_raw_tokens(f: &FieldShapeProfile) -> Vec<String> {
    let mut out = Vec::new();
    for seg in &f.path_segments {
        if let Some(attr) = unwrap_xml_name_segment(seg) {
            out.extend(split_ident_tokens(&canonical_snake_ident(attr)));
        } else if seg != "text" {
            out.extend(split_ident_tokens(&canonical_snake_ident(seg)));
        }
    }
    if out.is_empty() {
        out.extend(split_ident_tokens(&canonical_snake_ident(&f.leaf_name)));
    }
    out
}

fn unwrap_xml_name_segment(seg: &str) -> Option<&str> {
    let start = seg.find("[@Name=").or_else(|| seg.find("[@name="))?;
    let after = &seg[start + 7..];
    let end = after.find(']')?;
    Some(&after[..end])
}

/// True when the cluster contains W3C ELFF client-prefixed fields (`c_ip`, `c_port`, `cs_*`)
/// WITHOUT explicit `d_*`/`dst_*` destination endpoint fields — indicating that bare `s_*` means
/// server (`dst`) rather than source (`src`).
pub(crate) fn cluster_has_w3c_client_fields(fields: &BTreeMap<String, FieldShapeProfile>) -> bool {
    let has_explicit_dst = fields.values().any(|f| {
        let toks = split_ident_tokens(&canonical_snake_ident(&f.leaf_name));
        toks.len() >= 2
            && matches!(toks[0].as_str(), "d" | "dst" | "dest" | "destination")
            && matches!(
                toks[1].as_str(),
                "ip" | "adr" | "addr" | "ipaddr" | "ip4" | "ipv4" | "ip6" | "ipv6"
                    | "port" | "prt" | "pt" | "host" | "hst" | "hostname"
            )
    });
    if has_explicit_dst {
        return false;
    }
    fields.values().any(|f| {
        let norm = normalize_cross_standard_key(&f.leaf_name);
        matches!(norm.as_str(), "c_ip" | "c_port" | "c_dns")
            || norm.starts_with("cs_")
            || norm.starts_with("sc_")
    })
}

/// True when the cluster explicitly carries a `src_*`/`source_*` field without an explicit
/// `dst_*`/`dest_*` field, disambiguating `remote_*` as destination only in outbound-src feeds.
/// By default (including `remote_*` + `local_*` pairs), `remote_*` maps to `src_endpoint` and
/// `local_*` maps to `dst_endpoint`, aligned with `prose_inducer.rs`.
pub(crate) fn cluster_has_local_endpoint_fields(
    fields: &BTreeMap<String, FieldShapeProfile>,
) -> bool {
    let mut has_explicit_src = false;
    let mut has_explicit_dst = false;
    for f in fields.values() {
        let toks = split_ident_tokens(&canonical_snake_ident(&f.leaf_name));
        if let Some(first) = toks.first().map(String::as_str) {
            if matches!(first, "src" | "source" | "client" | "clt" | "orig" | "origin") {
                has_explicit_src = true;
            } else if matches!(first, "dst" | "dest" | "destination" | "target" | "tgt" | "server" | "srv" | "local" | "lcl") {
                has_explicit_dst = true;
            }
        }
    }
    has_explicit_src && !has_explicit_dst
}

/// True when the field key refers to a network infrastructure / non-endpoint IP address
/// (`gateway`, `nameserver`, `dns`, `ntp`, `dhcp`, `lease`, `assigned`, `pool`, `relay`, `vip`,
/// `next_hop`, `router`, `proxy_ip`, `lb_ip`, `nat_*`, `subnet`, `broadcast`, etc.) that must
/// NEVER be blindly bound as `src_endpoint.ip` or `dst_endpoint.ip` by Tier C value-shape fallback.
pub(crate) fn looks_like_non_endpoint_infra_ip_key(tokens: &[String]) -> bool {
    let joined = tokens.join("_");
    if matches!(
        joined.as_str(),
        "proxy_ip" | "lb_ip" | "next_hop" | "dns_server" | "ntp_server" | "dhcp_server"
    ) || joined.starts_with("nat_")
        || joined.ends_with("_nat")
        || joined.contains("_nat_")
    {
        return true;
    }
    tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "gateway"
                | "gw"
                | "nameserver"
                | "dns"
                | "ntp"
                | "subnet"
                | "netmask"
                | "mask"
                | "broadcast"
                | "vip"
                | "nexthop"
                | "router"
                | "dhcp"
                | "lease"
                | "assigned"
                | "pool"
                | "relay"
                | "nat"
                | "snat"
                | "dnat"
                | "cidr"
                | "resolver"
                | "backup"
                | "proxy"
                | "standby"
                | "failover"
                | "replica"
                | "mirror"
                | "upstream"
                | "backend"
        )
    })
}

/// True when a neutral (undirected) key carries genuine endpoint/host/IP semantics eligible for
/// Tier C1 fallback binding (rejecting arbitrary unlabelled infrastructure/metadata keys).
fn has_endpoint_ip_key_semantics(tokens: &[String]) -> bool {
    tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "ip" | "ipaddr"
                | "ipaddress"
                | "ipv4"
                | "ipv6"
                | "addr"
                | "address"
                | "adr"
                | "host"
                | "hostname"
                | "rhost"
                | "lhost"
                | "endpoint"
                | "ep"
                | "client"
                | "server"
                | "peer"
                | "caller"
                | "origin"
                | "orig"
                | "remote"
                | "local"
                | "src"
                | "source"
                | "dst"
                | "dest"
                | "destination"
                | "target"
                | "device"
                | "sensor"
                | "agent"
                | "node"
                | "machine"
                | "workstation"
                | "actor"
        )
    })
}

/// True when a `sid` field carries purely numeric IDS/signature IDs (e.g. Suricata/Snort
/// `"sid": 2010935`) rather than Windows SIDs (`S-1-5-...`) or alphanumeric session tokens.
fn is_numeric_ids_sid(f: &FieldShapeProfile) -> bool {
    let leaf = f.leaf_name.to_ascii_lowercase();
    let is_sid_leaf = leaf == "sid"
        || leaf.ends_with("_sid")
        || leaf.ends_with(".sid");
    is_sid_leaf && f.int_ratio >= 0.5
}

/// True when the field key refers to a software version, build number, OID, or netmask —
/// preventing dotted-quad version strings (e.g. `AppVersion = "198.51.100.172"`) from ever
/// binding to an OCSF `.ip` attribute.
pub(crate) fn looks_like_version_or_mask_key(tokens: &[String]) -> bool {
    tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "version"
                | "ver"
                | "vers"
                | "build"
                | "release"
                | "oid"
                | "netmask"
                | "mask"
                | "subnetmask"
                | "schema"
        )
    })
}

/// True when the field carries a valid IPv4, IPv6, IPv4-mapped IPv6 (`::ffff:x.x.x.x`),
/// or `ip:port` address on at least half of non-empty samples (or positive `ip_ratio`/`ip_port_ratio`).
pub(crate) fn has_valid_ip_value(f: &FieldShapeProfile) -> bool {
    if f.non_empty_count == 0 || is_sentinel_only(f) {
        return false;
    }
    if f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5 {
        return true;
    }
    let mut non_empty = 0usize;
    let mut ip_hits = 0usize;
    for v in &f.sample_values {
        let t = v.trim();
        if t.is_empty() || t == "-" {
            continue;
        }
        non_empty += 1;
        if parse_ip_or_ip_port(t).is_some() {
            ip_hits += 1;
        }
    }
    non_empty > 0 && ip_hits * 2 >= non_empty
}

fn has_bare_ip_sample(f: &FieldShapeProfile) -> bool {
    f.sample_values.iter().any(|v| {
        let t = v.trim().trim_matches(|c| matches!(c, '<' | '>' | '[' | ']' | ',' | ';'));
        t.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| !ip.is_unspecified())
    })
}

fn has_ip_port_sample(f: &FieldShapeProfile) -> bool {
    f.sample_values.iter().any(|v| {
        let t = v.trim();
        parse_ip_port_host(t).is_some()
    })
}

fn parse_ip_port_host(t: &str) -> Option<std::net::IpAddr> {
    if let Some(rest) = t.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        if port.parse::<u16>().is_ok() {
            let ip = host.parse::<std::net::IpAddr>().ok()?;
            return (!ip.is_unspecified()).then_some(ip);
        }
        return None;
    }
    let (host, port) = t.rsplit_once(':')?;
    if !port.is_empty() && port.parse::<u16>().is_ok() {
        let ip = host.parse::<std::net::IpAddr>().ok()?;
        return (!ip.is_unspecified()).then_some(ip);
    }
    None
}

fn parse_ip_or_ip_port(t: &str) -> Option<std::net::IpAddr> {
    let clean = t.trim().trim_matches(|c| matches!(c, '<' | '>' | '[' | ']' | ',' | ';'));
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        return (!ip.is_unspecified()).then_some(ip);
    }
    parse_ip_port_host(t.trim())
}

/// True when the field holds integer port numbers in `1..=65535`.
pub(crate) fn is_valid_port_value(f: &FieldShapeProfile) -> bool {
    if f.non_empty_count == 0 || f.is_array || is_sentinel_only(f) {
        return false;
    }
    if f.int_ratio < 0.5 {
        return false;
    }
    let mut non_empty = 0usize;
    let mut valid_ports = 0usize;
    let mut has_positive = false;
    for v in &f.sample_values {
        let t = v.trim();
        if t.is_empty() || t == "-" {
            continue;
        }
        non_empty += 1;
        if let Ok(n) = t.parse::<u32>() {
            if n <= 65535 {
                valid_ports += 1;
                if n >= 1 {
                    has_positive = true;
                }
            }
        }
    }
    has_positive && non_empty > 0 && valid_ports * 2 >= non_empty && (f.port_ratio >= 0.5 || valid_ports == non_empty)
}

/// True when the field carries standard HTTP/1.x, HTTP/2 (`PRI`), WebDAV (`PROPFIND`, `MKCOL`,
/// `PROPPATCH`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`, `REPORT`), or cache/scanner verbs (`PURGE`,
/// `SEARCH`, `MERGE`, `NOTIFY`, `SUBSCRIBE`, `M-SEARCH`).
pub(crate) fn is_http_method_shaped(f: &FieldShapeProfile) -> bool {
    if f.non_empty_count == 0 || f.is_array || is_sentinel_only(f) {
        return false;
    }
    if f.http_method_ratio >= 0.5 {
        return true;
    }
    let mut non_empty = 0usize;
    let mut hits = 0usize;
    for v in &f.sample_values {
        let t = v.trim();
        if t.is_empty() || t == "-" {
            continue;
        }
        non_empty += 1;
        if matches!(
            t.to_ascii_uppercase().as_str(),
            "GET"
                | "POST"
                | "PUT"
                | "DELETE"
                | "HEAD"
                | "OPTIONS"
                | "PATCH"
                | "CONNECT"
                | "TRACE"
                | "PROPFIND"
                | "PROPPATCH"
                | "MKCOL"
                | "COPY"
                | "MOVE"
                | "LOCK"
                | "UNLOCK"
                | "REPORT"
                | "PRI"
                | "PURGE"
                | "SEARCH"
                | "MERGE"
                | "NOTIFY"
                | "SUBSCRIBE"
                | "UNSUBSCRIBE"
                | "CHECKOUT"
                | "M-SEARCH"
        ) {
            hits += 1;
        }
    }
    non_empty > 0 && hits * 2 >= non_empty
}

/// True when the field has a valid non-epoch-zero timestamp value shape.
pub(crate) fn is_valid_timestamp_shaped(f: &FieldShapeProfile) -> bool {
    if f.non_empty_count == 0 || f.is_array || is_sentinel_only(f) {
        return false;
    }
    let ratio = f.rfc3339_ratio
        + f.utc_space_ts_ratio
        + f.epoch_ms_ratio
        + f.epoch_sec_ratio
        + f.epoch_ns_ratio;
    if ratio < 0.5 {
        return false;
    }
    let epoch_zero_only = !f.sample_values.is_empty()
        && f.sample_values.iter().all(|s| {
            let t = s.trim();
            t.is_empty()
                || t == "0"
                || t.starts_with("1/1/1970")
                || t.starts_with("01/01/1970")
                || t.starts_with("1970-01-01")
                || t.parse::<f64>()
                    .is_ok_and(|n| !n.is_finite() || n <= 1_000_000_000.0)
        });
    !epoch_zero_only
}

/// Detect cryptographic hash algorithm strictly from empirical hex length (32/40/64/128) or
/// `kv_hash_ratio`. Requires hex-alpha diversity when `explicit_hash_key` is false so decimal IDs
/// never false-positive.
pub(crate) fn detect_hex_hash_algo(
    f: &FieldShapeProfile,
    explicit_hash_key: bool,
) -> Option<HashAlgo> {
    if f.non_empty_count == 0 || f.is_array || is_sentinel_only(f) {
        return None;
    }
    if f.sha256_ratio >= 0.5 {
        return Some(HashAlgo::Sha256);
    }
    let matches_len = |len: usize| -> bool {
        let mut non_empty = 0usize;
        let mut hits = 0usize;
        for s in &f.sample_values {
            let t = s.trim().strip_prefix("0x").unwrap_or(s.trim());
            if t.is_empty() || t == "-" {
                continue;
            }
            non_empty += 1;
            let all_hex = t.len() == len && t.bytes().all(|b| b.is_ascii_hexdigit());
            let has_alpha = t.bytes().any(|b| b.is_ascii_alphabetic());
            if all_hex && (explicit_hash_key || has_alpha) {
                hits += 1;
            }
        }
        non_empty > 0 && hits * 2 >= non_empty
    };
    if matches_len(64) {
        Some(HashAlgo::Sha256)
    } else if matches_len(40) {
        Some(HashAlgo::Sha1)
    } else if matches_len(32) {
        Some(HashAlgo::Md5)
    } else if matches_len(128) {
        Some(HashAlgo::Sha512)
    } else if f.kv_hash_ratio >= 0.5 {
        Some(HashAlgo::Sha256)
    } else {
        None
    }
}

/// Split unsplit glued lowercase security-telemetry identifiers (e.g. `agentipv4` -> `["agent","ipv4"]`,
/// `srcadr` -> `["src","adr"]`, `usrdom` -> `["usr","dom"]`, `procpth` -> `["proc","pth"]`)
/// cleanly without breaking normal English words.
fn split_glued_security_token(tok: &str) -> Vec<&str> {
    // 1. Direct compact compound abbreviations (unambiguous security vocabulary)
    match tok {
        "ipaddr" | "ipaddress" => return vec!["ip"],
        "macaddr" | "macaddress" | "hwaddr" => return vec!["mac"],
        "cmdline" | "cmdln" => return vec!["command_line"],
        "fname" | "filenm" | "filename" => return vec!["file", "name"],
        "fpath" | "filepth" | "filepath" => return vec!["file", "path"],
        "fsize" | "filesz" | "filesize" => return vec!["file", "size"],
        "fhash" | "filehash" => return vec!["file", "hash"],
        "tstamp" | "ts" | "dttm" => return vec!["timestamp"],
        "rhost" => return vec!["remote", "host"],
        "lhost" => return vec!["local", "host"],
        "rport" => return vec!["remote", "port"],
        "lport" => return vec!["local", "port"],
        "rip" => return vec!["remote", "ip"],
        "lip" => return vec!["local", "ip"],
        "sip" => return vec!["src", "ip"],
        "dip" => return vec!["dst", "ip"],
        "spt" => return vec!["src", "port"],
        "dpt" => return vec!["dst", "port"],
        "shost" => return vec!["src", "host"],
        "dhost" => return vec!["dst", "host"],
        "smac" => return vec!["src", "mac"],
        "dmac" => return vec!["dst", "mac"],
        "suser" => return vec!["src", "user"],
        "duser" => return vec!["dst", "user"],
        "suid" => return vec!["src", "uid"],
        "duid" => return vec!["dst", "uid"],
        "sproc" => return vec!["src", "process"],
        "dproc" => return vec!["dst", "process"],
        "dvchost" => return vec!["device", "host"],
        "dvcmac" => return vec!["device", "mac"],
        "dvcpid" => return vec!["device", "pid"],
        "dvcip" => return vec!["device", "ip"],
        "uagt" | "usragt" | "useragent" => return vec!["user_agent"],
        "hostnm" | "hname" | "hostname" => return vec!["hostname"],
        "usrnm" | "usrname" | "username" => return vec!["user", "name"],
        "acctnm" | "acctname" => return vec!["account", "name"],
        "procnm" | "procname" | "processname" => return vec!["process", "name"],
        "procpth" | "procpath" => return vec!["process", "path"],
        "sessid" | "sessionid" => return vec!["session_uid"],
        "pproc" | "pprc" => return vec!["parent", "process"],
        "qname" | "queryname" => return vec!["query", "hostname"],
        "qtype" | "querytype" => return vec!["query", "type"],
        "reqmethod" | "requestmethod" => return vec!["http", "method"],
        "respcode" => return vec!["response", "code"],
        _ => {}
    }

    // 2. Compositional prefix+suffix decomposition for unsplit tokens (len >= 5)
    if tok.len() >= 5 {
        const PREFIXES: &[&str] = &[
            "source", "client", "remote", "server", "parent", "device", "origin", "target",
            "local", "agent", "proxy", "event", "cloud", "http", "user", "acct", "proc", "file",
            "host", "dest", "orig", "resp", "src", "dst", "dev", "dvc", "clt", "srv", "rmt",
            "lcl", "usr", "prc", "hst", "evt", "log", "req", "res", "act", "net", "dns", "tls",
            "ssl", "app", "svc", "rul", "pol", "sec", "msg", "err", "url", "uri",
        ];
        const SUFFIXES: &[&str] = &[
            "timestamp", "hostname", "commandline", "username", "protocol", "interface", "duration",
            "category", "severity", "location", "response", "referrer", "endpoint", "packets",
            "address", "message", "account", "process", "country", "version", "service", "referer",
            "ipaddr", "sha256", "sha512", "domain", "action", "method", "status", "result",
            "reason", "policy", "digest", "subnet", "source", "target", "bytes", "query", "agent",
            "email", "group", "error", "proto", "iface", "fname", "fpath", "flags", "ipv4",
            "ipv6", "addr", "port", "host", "name", "path", "hash", "sha1", "size", "code",
            "type", "rule", "city", "zone", "user", "acct", "proc", "file", "time", "uuid",
            "guid", "mthd", "rslt", "stat", "actn", "prot", "intf", "pkts", "octs", "adr",
            "prt", "hst", "mac", "dom", "pth", "cmd", "pid", "uid", "gid", "sid", "md5", "url",
            "uri", "qry", "ref", "byt", "pkt", "msg", "err", "sev", "cat", "grp", "org", "svc",
            "ver", "dur", "cnt", "len", "dir", "act", "sts", "res", "ip4", "ip6", "ip", "nm",
            "id", "ts", "tm", "cd", "sz", "ua", "os",
        ];
        for &pref in PREFIXES {
            if let Some(rest) = tok.strip_prefix(pref) {
                if !rest.is_empty() && SUFFIXES.contains(&rest) {
                    return vec![pref, rest];
                }
            }
        }
    }

    vec![tok]
}

/// Expand one security-telemetry abbreviation token into its canonical semantic token(s).
/// Uses lookahead (`next_tok`) so `fn` followed by `sha256`/`size`/`path` expands to `file`,
/// while terminal `fn` expands to `["file", "name"]`.
fn expand_telemetry_token(tok: &str, next_tok: Option<&str>) -> Vec<&'static str> {
    match tok {
        "acct" | "acc" | "account" => vec!["account"],
        "usr" | "user" => vec!["user"],
        "nm" | "nam" | "name" => vec!["name"],
        "adr" | "addr" | "ipaddr" | "ip4" | "ipv4" | "ip6" | "ipv6" | "ip" => vec!["ip"],
        "address" => vec!["address"],
        "prt" | "pt" | "port" => vec!["port"],
        "hst" | "hname" | "hn" | "host" | "hostname" => vec!["hostname"],
        "dev" | "dvc" | "device" => vec!["device"],
        "agent" => vec!["agent"],
        "proc" | "prc" | "process" | "prog" | "exe" => vec!["process"],
        "cmd" | "cmdline" | "cmdln" | "command_line" | "commandline" => vec!["command_line"],
        "act" | "actn" | "action" => vec!["action"],
        "op" | "oper" | "operation" => vec!["operation"],
        "mthd" | "meth" | "method" => vec!["method"],
        "res" | "rslt" | "result" => vec!["result"],
        "stat" | "sts" | "status" => vec!["status"],
        "cd" | "code" => vec!["code"],
        "err" | "error" => vec!["error"],
        "rsn" | "reason" => vec!["reason"],
        "sev" | "severity" | "prio" | "priority" | "lvl" | "level" => vec!["severity"],
        "dom" | "domain" | "realm" => vec!["domain"],
        "proto" | "prot" | "protocol" => vec!["protocol"],
        "iface" | "intf" | "interface" => vec!["interface"],
        "pth" | "path" => vec!["path"],
        "fn" => {
            if matches!(
                next_tok,
                Some(
                    "sha256"
                        | "sha1"
                        | "md5"
                        | "sha512"
                        | "hash"
                        | "hsh"
                        | "dgst"
                        | "digest"
                        | "chksum"
                        | "sz"
                        | "size"
                        | "len"
                        | "pth"
                        | "path"
                        | "typ"
                        | "type"
                        | "ext"
                        | "nm"
                        | "name"
                )
            ) {
                vec!["file"]
            } else {
                vec!["file", "name"]
            }
        }
        "fname" => vec!["file", "name"],
        "fp" | "fpath" => vec!["file", "path"],
        "fl" | "fil" | "file" => vec!["file"],
        "sz" | "size" => vec!["size"],
        "len" | "length" => vec!["length"],
        "dur" | "duration" | "elap" | "elapsed" | "lat" | "latency" => vec!["duration"],
        "ts" | "tm" | "tstamp" | "timestamp" | "dttm" | "datetime" => vec!["timestamp"],
        "time" => vec!["time"],
        "uid" | "id" | "guid" | "uuid" => vec!["uid"],
        "pid" => vec!["pid"],
        "ppid" => vec!["parent", "pid"],
        "grp" | "grps" | "group" | "groups" => vec!["group"],
        "cat" | "categ" | "category" => vec!["category"],
        "msg" | "mesg" | "message" => vec!["message"],
        "desc" | "descr" | "description" => vec!["description"],
        "ua" | "uagt" | "usragt" | "user_agent" => vec!["user_agent"],
        "ref" | "refr" | "referer" | "referrer" => vec!["referrer"],
        "qry" | "qstr" | "query" => vec!["query"],
        "uri" | "url" => vec!["url"],
        "stm" | "stem" => vec!["path"],
        "byt" | "byts" | "bytes" | "oct" | "octets" => vec!["bytes"],
        "pkt" | "pkts" | "packets" => vec!["packets"],
        "sid" | "sess" | "sessid" | "session_uid" => vec!["session_uid"],
        "mac" | "hwaddr" | "macaddr" => vec!["mac"],
        "eml" | "email" | "mail" => vec!["email"],
        "org" | "dept" | "department" => vec!["org"],
        "cnt" | "count" => vec!["count"],
        "ver" | "vers" | "version" => vec!["version"],
        "svc" | "srvc" | "service" => vec!["service"],
        "app" | "application" => vec!["app"],
        "pol" | "policy" => vec!["policy"],
        "rul" | "rl" | "rule" => vec!["rule"],
        "fw" | "firewall" => vec!["firewall"],
        "os" => vec!["os"],
        "reg" | "rgn" | "region" => vec!["region"],
        "ctry" | "cntry" | "country" => vec!["country"],
        "cty" | "city" => vec!["city"],
        "loc" | "location" => vec!["location"],
        "asn" => vec!["asn"],
        "hsh" | "dgst" | "digest" | "chksum" | "hash" => vec!["hash"],
        "sha256" => vec!["sha256"],
        "sha1" => vec!["sha1"],
        "md5" => vec!["md5"],
        "sha512" => vec!["sha512"],
        "disp" | "disposition" => vec!["disposition"],
        "dir" | "direction" => vec!["direction"],
        "auth" => vec!["auth"],
        "cred" | "credential" => vec!["credential"],
        "tok" | "token" => vec!["token"],
        "cert" | "certificate" => vec!["certificate"],
        "sni" => vec!["sni"],
        "ciph" | "cipher" => vec!["cipher"],
        "sndr" | "sender" => vec!["sender"],
        "rcpt" | "recip" | "recipient" => vec!["recipient"],
        "subj" | "subject" => vec!["subject"],
        "http" => vec!["http"],
        "req" | "request" => vec!["request"],
        "resp" | "response" => vec!["response"],
        "dns" => vec!["dns"],
        "rcode" => vec!["rcode"],
        "typ" | "type" => vec!["type"],
        "parent" | "par" => vec!["parent"],
        "in" | "rx" | "rcvd" | "recv" | "ingress" => vec!["in"],
        "out" | "tx" | "sent" | "send" | "egress" => vec!["out"],
        _ => Vec::new(),
    }
}

fn is_noise_prefix(tok: &str, next_tok: Option<&str>) -> bool {
    match tok {
        "x" | "fld" | "field" | "ext" | "custom" | "attr" | "prop" | "raw" | "var" | "val" => {
            next_tok.is_some()
        }
        // Keep `evt_id`/`evt_code`/`evt_type` and `log_name`/`log_version`/`log_provider`/`log_facility`
        // intact while stripping `evt_actn` -> `action`, `log_ts` -> `timestamp`, etc.
        "evt" | "event" => next_tok.is_some_and(|n| {
            !matches!(n, "id" | "uid" | "code" | "cd" | "type" | "typ" | "name" | "nm" | "cnt" | "count")
        }),
        "log" => next_tok.is_some_and(|n| {
            !matches!(
                n,
                "name" | "nm" | "version" | "ver" | "provider" | "facility" | "source" | "level" | "lvl"
            )
        }),
        _ => false,
    }
}

/// Canonicalize a raw field path into directional metadata + abbreviation-expanded security tokens.
pub(crate) fn canonicalize_telemetry_key(
    f: &FieldShapeProfile,
    cluster_has_w3c_client: bool,
    cluster_has_local_endpoint: bool,
) -> CanonicalStemmedKey {
    let raw_tokens = collect_field_raw_tokens(f);

    // Extract leaf tokens (unwrapping XML `@Name=` or slash-scoped keys).
    let leaf_raw_seg = if f.leaf_name == "text" && f.path_segments.len() >= 2 {
        unwrap_xml_name_segment(&f.path_segments[f.path_segments.len() - 2])
            .unwrap_or(f.leaf_name.as_str())
    } else {
        f.path_segments
            .last()
            .map(String::as_str)
            .unwrap_or(f.leaf_name.as_str())
    };
    let leaf_raw_seg = leaf_raw_seg
        .rsplit_once('/')
        .map(|(_, rhs)| rhs)
        .unwrap_or(leaf_raw_seg);

    let mut leaf_parts: Vec<String> = Vec::new();
    for t in split_ident_tokens(&canonical_snake_ident(leaf_raw_seg)) {
        for piece in split_glued_security_token(&t) {
            leaf_parts.push(piece.to_string());
        }
    }

    // Collect parent tokens from enclosing segments (excluding XML wrapper `EventData`/`Data`).
    let mut parent_raw: Vec<String> = Vec::new();
    let parent_end = if f.leaf_name == "text" && f.path_segments.len() >= 2 {
        f.path_segments.len().saturating_sub(2)
    } else {
        f.path_segments.len().saturating_sub(1)
    };
    for seg in f.path_segments.iter().take(parent_end) {
        if unwrap_xml_name_segment(seg).is_some() {
            continue;
        }
        for t in split_ident_tokens(&canonical_snake_ident(seg)) {
            if !matches!(
                t.as_str(),
                "event" | "events" | "data" | "detail" | "details" | "payload" | "record"
                    | "attributes" | "properties" | "fields" | "ext" | "extension" | "body"
                    | "eventdata" | "system"
            ) {
                for piece in split_glued_security_token(&t) {
                    parent_raw.push(piece.to_string());
                }
            }
        }
    }

    // Strip leading non-semantic noise prefixes from leaf tokens (`x_acct_nm` -> `acct_nm`,
    // `evt_actn` -> `actn`, `fld_src_adr` -> `src_adr`, `custom_usr_dom` -> `usr_dom`).
    let mut start_idx = 0usize;
    while start_idx + 1 < leaf_parts.len() {
        let cur = leaf_parts[start_idx].as_str();
        let next = leaf_parts.get(start_idx + 1).map(String::as_str);
        if is_noise_prefix(cur, next) {
            start_idx += 1;
        } else {
            break;
        }
    }
    let trimmed_leaf = &leaf_parts[start_idx..];

    // Detect directional prefix from trimmed leaf first, falling back to parent segments.
    let mut direction = KeyDirection::None;
    let mut dir_consumed = 0usize;
    if trimmed_leaf.len() >= 2 {
        let first = trimmed_leaf[0].as_str();
        let second = trimmed_leaf[1].as_str();
        // `orig_ts` / `orig_tm` = original timestamp, NOT source endpoint direction!
        let second_is_ts = matches!(second, "ts" | "tm" | "tstamp" | "time" | "timestamp" | "dt" | "dttm");
        match first {
            "cs" => {
                direction = KeyDirection::ClientToServer;
                dir_consumed = 1;
            }
            "sc" => {
                direction = KeyDirection::ServerToClient;
                dir_consumed = 1;
            }
            "src" | "source" | "clt" | "client" | "init" | "initiator" | "caller" | "ingress" => {
                direction = KeyDirection::Src;
                dir_consumed = 1;
            }
            "lcl" | "local" => {
                direction = KeyDirection::Dst;
                dir_consumed = 1;
            }
            "loc" if matches!(
                second,
                "ip" | "adr" | "addr" | "ipaddr" | "ip4" | "ipv4" | "ip6" | "ipv6" | "port"
                    | "prt" | "pt" | "host" | "hst" | "hostname" | "mac" | "iface" | "intf"
            ) => {
                direction = KeyDirection::Dst;
                dir_consumed = 1;
            }
            "orig" | "origin" if !second_is_ts => {
                direction = KeyDirection::Src;
                dir_consumed = 1;
            }
            "orig" | "origin" if second_is_ts => {
                // Strip `orig` prefix from `orig_ts` so concept is pure `"timestamp"`.
                dir_consumed = 1;
            }
            "c" if matches!(second, "ip" | "adr" | "addr" | "ipaddr" | "port" | "prt" | "host" | "hst" | "mac" | "dns") => {
                direction = KeyDirection::Src;
                dir_consumed = 1;
            }
            "s" if matches!(
                second,
                "ip" | "adr" | "addr" | "ipaddr" | "ip4" | "ipv4" | "ip6" | "ipv6" | "port"
                    | "prt" | "pt" | "host" | "hst" | "hostname" | "mac" | "usr" | "user"
                    | "dom" | "domain" | "uid" | "id" | "iface" | "intf" | "bytes" | "byt"
                    | "pkts" | "pkt" | "proc" | "prc"
            ) => {
                direction = if cluster_has_w3c_client {
                    KeyDirection::Dst
                } else {
                    KeyDirection::Src
                };
                dir_consumed = 1;
            }
            "dst" | "dest" | "destination" | "srv" | "server" | "resp" | "responder" | "tgt"
            | "target" | "egress" => {
                direction = KeyDirection::Dst;
                dir_consumed = 1;
            }
            "rmt" | "remote" => {
                direction = if cluster_has_local_endpoint {
                    KeyDirection::Dst
                } else {
                    KeyDirection::Src
                };
                dir_consumed = 1;
            }
            "d" if matches!(
                second,
                "ip" | "adr" | "addr" | "ipaddr" | "ip4" | "ipv4" | "ip6" | "ipv6" | "port"
                    | "prt" | "pt" | "host" | "hst" | "hostname" | "mac" | "usr" | "user"
                    | "dom" | "domain" | "uid" | "id" | "iface" | "intf" | "bytes" | "byt"
                    | "pkts" | "pkt" | "proc" | "prc"
            ) => {
                direction = KeyDirection::Dst;
                dir_consumed = 1;
            }
            "dev" | "dvc" | "device" | "agent" | "sensor" | "appliance" => {
                direction = KeyDirection::Device;
                dir_consumed = 1;
            }
            "par" | "parent" | "initiating" => {
                direction = KeyDirection::Parent;
                dir_consumed = 1;
            }
            "in" | "rx" | "rcvd" | "recv" if matches!(second, "iface" | "intf" | "interface") => {
                direction = KeyDirection::Src;
                dir_consumed = 1;
            }
            "out" | "tx" | "sent" | "send" if matches!(second, "iface" | "intf" | "interface") => {
                direction = KeyDirection::Dst;
                dir_consumed = 1;
            }
            _ => {}
        }
    }

    if direction == KeyDirection::None {
        for pt in parent_raw.iter().rev() {
            match pt.as_str() {
                "src" | "source" | "client" | "clt" | "orig" | "origin" | "caller" => {
                    direction = KeyDirection::Src;
                    break;
                }
                "dst" | "dest" | "destination" | "server" | "srv" | "resp" | "target" | "tgt"
                | "lcl" | "local" => {
                    direction = KeyDirection::Dst;
                    break;
                }
                "rmt" | "remote" => {
                    direction = if cluster_has_local_endpoint {
                        KeyDirection::Dst
                    } else {
                        KeyDirection::Src
                    };
                    break;
                }
                "dev" | "dvc" | "device" | "agent" | "sensor" => {
                    direction = KeyDirection::Device;
                    break;
                }
                "par" | "parent" | "initiating" => {
                    direction = KeyDirection::Parent;
                    break;
                }
                _ => {}
            }
        }
    }

    let body = &trimmed_leaf[dir_consumed..];
    let mut expanded_tokens: Vec<String> = Vec::new();
    for i in 0..body.len() {
        let cur = body[i].as_str();
        let next = body.get(i + 1).map(String::as_str);
        let exp = expand_telemetry_token(cur, next);
        if exp.is_empty() {
            expanded_tokens.push(cur.to_string());
        } else {
            for e in exp {
                // Deduplicate adjacent identical tokens (e.g. `hostname` + `name` stays `["hostname", "name"]`
                // while `ip` + `ip` collapses to `["ip"]`).
                if expanded_tokens.last().map(String::as_str) != Some(e) {
                    expanded_tokens.push(e.to_string());
                }
            }
        }
    }

    let mut parent_tokens: Vec<String> = Vec::new();
    for i in 0..parent_raw.len() {
        let cur = parent_raw[i].as_str();
        let next = parent_raw.get(i + 1).map(String::as_str);
        let exp = expand_telemetry_token(cur, next);
        if exp.is_empty() {
            parent_tokens.push(cur.to_string());
        } else {
            for e in exp {
                parent_tokens.push(e.to_string());
            }
        }
    }

    // Collapse redundant pairs: `["hostname", "name"]` -> `"hostname"`, `["ip", "address"]` -> `"ip"`
    let concept_without_dir = match expanded_tokens.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["hostname", "name"] => "hostname".to_string(),
        ["ip", "address"] => "ip".to_string(),
        ["url", "query"] | ["url", "query", "string"] => "url_query".to_string(),
        ["url", "path"] => "url_path".to_string(),
        ["url", "hostname"] | ["url", "hostname", "name"] => "url_hostname".to_string(),
        ["http", "method"] | ["request", "method"] => "http_method".to_string(),
        ["http", "status"] | ["http", "code"] | ["http", "status", "code"]
        | ["response", "code"] | ["response", "status"] | ["response", "status", "code"] => {
            "http_status_code".to_string()
        }
        ["http", "user_agent"] | ["request", "user_agent"] => "user_agent".to_string(),
        ["http", "referrer"] | ["request", "referrer"] => "referrer".to_string(),
        ["user", "agent"] => "user_agent".to_string(),
        ["command_line"] | ["process", "command_line"] => "process_command_line".to_string(),
        ["process", "path"] | ["process", "file", "path"] => "process_path".to_string(),
        ["process", "name"] | ["process", "file", "name"] => "process_name".to_string(),
        ["process", "pid"] => "process_pid".to_string(),
        ["process", "sha256"] | ["process", "file", "sha256"] => "process_sha256".to_string(),
        ["process", "sha1"] | ["process", "file", "sha1"] => "process_sha1".to_string(),
        ["process", "md5"] | ["process", "file", "md5"] => "process_md5".to_string(),
        ["process", "hash"] | ["process", "file", "hash"] => "process_hash".to_string(),
        ["file", "sha256"] => "file_sha256".to_string(),
        ["file", "sha1"] => "file_sha1".to_string(),
        ["file", "md5"] => "file_md5".to_string(),
        ["file", "sha512"] => "file_sha512".to_string(),
        ["file", "hash"] => "file_hash".to_string(),
        ["file", "name"] => "file_name".to_string(),
        ["file", "path"] => "file_path".to_string(),
        ["file", "size"] | ["file", "length"] => "file_size".to_string(),
        ["account", "name"] | ["user", "name"] | ["account"] | ["user"] => {
            if expanded_tokens.len() == 1 && expanded_tokens[0] == "account" {
                "account_name".to_string()
            } else if expanded_tokens.len() == 1 && expanded_tokens[0] == "user" {
                "user_name".to_string()
            } else {
                expanded_tokens.join("_")
            }
        }
        ["account", "uid"] | ["user", "uid"] => "user_uid".to_string(),
        ["account", "domain"] | ["user", "domain"] => "user_domain".to_string(),
        ["account", "email"] | ["user", "email"] => "user_email".to_string(),
        ["account", "group"] | ["user", "group"] => "user_group".to_string(),
        ["result", "code"] | ["status", "code"] | ["error", "code"] => "result_code".to_string(),
        ["result", "message"] | ["status", "message"] | ["error", "message"]
        | ["result", "reason"] | ["status", "reason"] | ["error", "reason"]
        | ["result", "description"] | ["status", "description"] => "status_detail".to_string(),
        ["protocol", "name"] | ["protocol"] => "protocol".to_string(),
        ["interface", "name"] | ["interface"] => "interface".to_string(),
        ["in", "bytes"] | ["bytes", "in"] => "bytes_in".to_string(),
        ["out", "bytes"] | ["bytes", "out"] => "bytes_out".to_string(),
        ["in", "packets"] | ["packets", "in"] => "packets_in".to_string(),
        ["out", "packets"] | ["packets", "out"] => "packets_out".to_string(),
        ["session_uid"] | ["session", "uid"] => "session_uid".to_string(),
        ["firewall", "rule"] | ["firewall", "rule", "name"] | ["rule", "name"] => "firewall_rule_name".to_string(),
        ["firewall", "rule", "uid"] | ["rule", "uid"] => "firewall_rule_uid".to_string(),
        ["policy", "name"] => "policy_name".to_string(),
        ["policy", "uid"] => "policy_uid".to_string(),
        ["query", "hostname"] | ["dns", "query"] => "query_hostname".to_string(),
        ["query", "type"] | ["dns", "type"] => "query_type".to_string(),
        ["event", "code"] | ["event", "uid"] => "event_code".to_string(),
        ["log", "name"] => "log_name".to_string(),
        ["log", "version"] => "log_version".to_string(),
        ["log", "provider"] => "log_provider".to_string(),
        ["log", "facility"] => "log_facility".to_string(),
        ["time"] | ["timestamp"] | ["event", "time"] | ["event", "timestamp"] => "timestamp".to_string(),
        _ => expanded_tokens.join("_"),
    };

    CanonicalStemmedKey {
        raw_tokens,
        expanded_tokens,
        parent_tokens,
        direction,
        concept_without_dir,
    }
}

/// Infer an OCSF class UID purely from canonical stemmed keys + empirical value shapes when
/// Layer-1 / Stage-1 profiler did not recognize cryptic abbreviated vendor field names.
pub(crate) fn infer_stemmed_class_uid(fields: &BTreeMap<String, FieldShapeProfile>) -> u32 {
    if fields.is_empty() {
        return 0;
    }
    let has_w3c = cluster_has_w3c_client_fields(fields);
    let has_local = cluster_has_local_endpoint_fields(fields);

    let mut has_http_method = false;
    let mut has_http_status = false;
    let mut has_url_or_query = false;
    let mut has_user_agent = false;
    let mut has_proc_path_or_cmd = false;
    let mut has_proc_pid = false;
    let mut has_dns_query = false;
    let mut has_dns_meta = false;
    let mut has_src_ip = false;
    let mut has_dst_ip = false;
    let mut has_any_ip = false;
    let mut has_port = false;
    let mut has_proto_or_flow = false;
    let mut has_user_or_acct = false;
    let mut has_auth_signal = false;
    let mut has_file_entity = false;
    let mut has_file_hash_or_size = false;
    let mut has_operation_or_action = false;
    let mut has_email_addrs = false;

    for f in fields.values() {
        if f.non_empty_count == 0 || is_sentinel_only(f) {
            continue;
        }
        let st = canonicalize_telemetry_key(f, has_w3c, has_local);
        let c = st.concept_without_dir.as_str();
        if matches!(c, "http_method" | "method") && is_http_method_shaped(f) {
            has_http_method = true;
        }
        if matches!(c, "http_status_code" | "result_code" | "code" | "status")
            && f.http_status_ratio >= 0.5
            && f.int_ratio >= 0.5
        {
            has_http_status = true;
        }
        if matches!(c, "url" | "url_path" | "url_query" | "query" | "referrer")
            || f.url_ratio >= 0.5
            || f.url_path_ratio >= 0.5
        {
            has_url_or_query = true;
        }
        if c == "user_agent" {
            has_user_agent = true;
        }
        if matches!(c, "process_path" | "process_name" | "process_command_line") {
            has_proc_path_or_cmd = true;
        }
        if matches!(c, "process_pid" | "pid" | "parent_pid") && f.int_ratio >= 0.5 {
            has_proc_pid = true;
        }
        if c == "query_hostname" {
            has_dns_query = true;
        }
        if matches!(c, "query_type" | "rcode") || f.dns_qtype_ratio >= 0.5 || f.dns_rcode_ratio >= 0.5 {
            has_dns_meta = true;
        }
        if (matches!(c, "ip" | "address" | "hostname") || f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
            && has_valid_ip_value(f)
            && !looks_like_version_or_mask_key(&st.raw_tokens)
        {
            has_any_ip = true;
            match st.direction {
                KeyDirection::Src | KeyDirection::ClientToServer => has_src_ip = true,
                KeyDirection::Dst | KeyDirection::ServerToClient => has_dst_ip = true,
                _ => {}
            }
        }
        if c == "port" && is_valid_port_value(f) {
            has_port = true;
        }
        if matches!(c, "protocol" | "bytes" | "bytes_in" | "bytes_out" | "packets" | "packets_in" | "packets_out")
            || f.proto_ratio >= 0.5
        {
            has_proto_or_flow = true;
        }
        if matches!(c, "account_name" | "user_name" | "user_uid" | "user_domain" | "user_email") {
            has_user_or_acct = true;
        }
        if matches!(c, "auth" | "credential")
            || (c == "session_uid" && !is_numeric_ids_sid(f))
            || f.sample_values.iter().any(|v| {
                let l = v.to_ascii_lowercase();
                l.contains("login")
                    || l.contains("logon")
                    || l.contains("auth")
                    || l.contains("sign_in")
                    || l.contains("signin")
                    || l.contains("logoff")
                    || l.contains("logout")
            })
        {
            has_auth_signal = true;
        }
        if matches!(c, "file_name" | "file_path") {
            has_file_entity = true;
        }
        if matches!(c, "file_sha256" | "file_sha1" | "file_md5" | "file_sha512" | "file_hash" | "file_size")
            || detect_hex_hash_algo(f, true).is_some()
        {
            has_file_hash_or_size = true;
        }
        if matches!(c, "operation" | "action") {
            has_operation_or_action = true;
        }
        if matches!(c, "sender" | "recipient" | "subject") && f.email_ratio >= 0.5 {
            has_email_addrs = true;
        }
    }

    if has_dns_query && has_dns_meta {
        return 4003;
    }
    if has_http_method || (has_url_or_query && (has_http_status || has_user_agent)) {
        return 4002;
    }
    if has_proc_path_or_cmd || (has_proc_pid && has_file_entity) {
        return 1007;
    }
    if has_email_addrs {
        return 4009;
    }
    if has_user_or_acct && has_auth_signal && !has_proto_or_flow {
        return 3002;
    }
    if (has_src_ip && has_dst_ip) || (has_any_ip && has_port && has_proto_or_flow) {
        return 4001;
    }
    if has_file_entity && (has_file_hash_or_size || has_operation_or_action) {
        return 1001;
    }
    if has_user_or_acct && (has_any_ip || has_operation_or_action) && !has_proto_or_flow {
        return 3002;
    }
    if has_operation_or_action {
        return 6003;
    }
    if has_any_ip && has_port {
        return 4001;
    }
    0
}

fn stemmed_pass_priority(st: &CanonicalStemmedKey, class_uid: u32) -> (u8, u8) {
    let pass = match st.concept_without_dir.as_str() {
        "timestamp"
        | "ip"
        | "address"
        | "hostname"
        | "account_name"
        | "user_name"
        | "user_email"
        | "process_path"
        | "process_name"
        | "process_command_line"
        | "file_path"
        | "file_name"
        | "url"
        | "url_path"
        | "http_method"
        | "method"
        | "http_status_code"
        | "query_hostname"
        | "firewall_rule_name"
        | "policy_name"
        | "operation" => 0,
        "port"
        | "url_query"
        | "query"
        | "url_hostname"
        | "file_sha256"
        | "file_sha1"
        | "file_md5"
        | "file_sha512"
        | "file_hash"
        | "process_sha256"
        | "process_sha1"
        | "process_md5"
        | "process_hash"
        | "sha256"
        | "sha1"
        | "md5"
        | "hash"
        | "file_size"
        | "user_domain"
        | "user_uid"
        | "user_group"
        | "domain"
        | "mac"
        | "country"
        | "city"
        | "region"
        | "org" => 2,
        _ => 1,
    };
    let sub = match st.direction {
        KeyDirection::Dst if class_uid == 3002 && matches!(st.concept_without_dir.as_str(), "user_name" | "account_name") => 0,
        KeyDirection::Src if class_uid != 3002 && matches!(st.concept_without_dir.as_str(), "user_name" | "account_name") => 0,
        KeyDirection::Src | KeyDirection::ClientToServer => 0,
        KeyDirection::Device => 0,
        _ => 1,
    };
    (pass, sub)
}

fn is_outcome_shaped_values(f: &FieldShapeProfile) -> bool {
    if f.outcome_ratio >= 0.5 {
        return true;
    }
    let mut non_empty = 0usize;
    let mut hits = 0usize;
    for v in &f.sample_values {
        let l = v.trim().to_ascii_lowercase();
        if l.is_empty() || l == "-" {
            continue;
        }
        non_empty += 1;
        if matches!(
            l.as_str(),
            "allow"
                | "allowed"
                | "accept"
                | "accepted"
                | "permit"
                | "permitted"
                | "pass"
                | "passed"
                | "success"
                | "succeeded"
                | "ok"
                | "block"
                | "blocked"
                | "deny"
                | "denied"
                | "drop"
                | "dropped"
                | "reject"
                | "rejected"
                | "fail"
                | "failed"
                | "failure"
                | "error"
                | "refused"
        ) {
            hits += 1;
        }
    }
    non_empty > 0 && hits * 2 >= non_empty
}

fn build_http_method_activity_rule(source: TransformOp) -> ActivityRule {
    let mut cases = BTreeMap::new();
    cases.insert("connect".to_string(), (1, "Connect".to_string()));
    cases.insert("delete".to_string(), (2, "Delete".to_string()));
    cases.insert("get".to_string(), (3, "Get".to_string()));
    cases.insert("head".to_string(), (4, "Head".to_string()));
    cases.insert("options".to_string(), (5, "Options".to_string()));
    cases.insert("post".to_string(), (6, "Post".to_string()));
    cases.insert("put".to_string(), (7, "Put".to_string()));
    cases.insert("trace".to_string(), (8, "Trace".to_string()));
    cases.insert("patch".to_string(), (9, "Patch".to_string()));
    ActivityRule::Mapped {
        source,
        cases,
        default_id: 99,
        default_name: "Other".to_string(),
    }
}

fn build_http_code_status_rule(source: TransformOp) -> StatusRule {
    let mut success_values: Vec<String> = (200..400).map(|c| c.to_string()).collect();
    success_values.push("100".to_string());
    success_values.push("101".to_string());
    let failure_values: Vec<String> = (400..600).map(|c| c.to_string()).collect();
    StatusRule {
        source,
        failure_values,
        success_values,
        emit_disposition: false,
    }
}

fn build_outcome_status_rule(source: TransformOp, emit_disposition: bool) -> StatusRule {
    StatusRule {
        source,
        failure_values: vec![
            "block", "blocked", "deny", "denied", "drop", "dropped", "reject", "rejected",
            "fail", "failed", "failure", "error", "refused", "reset", "false",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        success_values: vec![
            "allow", "allowed", "accept", "accepted", "permit", "permitted", "pass", "passed",
            "success", "succeeded", "ok", "true",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        emit_disposition,
    }
}

/// Bind one stemmed & abbreviation-expanded field candidate against the active OCSF contract,
/// enforcing strict value-shape guards and parent-object alignment.
#[allow(clippy::too_many_arguments)]
fn bind_stemmed_field_candidate(
    contract: &OcsfContract,
    class_uid: u32,
    st: &CanonicalStemmedKey,
    f: &FieldShapeProfile,
    branch: &mut BranchSpec,
    leaf_by_path: &HashMap<&str, &BindableLeafPath>,
    existing_targets: &HashSet<String>,
    source_consumers: &HashMap<String, Vec<String>>,
    candidates: &mut BTreeMap<String, CandidateBinding>,
    claimed: &mut HashSet<String>,
) {
    let key_lc = f.path.to_ascii_lowercase();
    if claimed.contains(&key_lc) {
        return;
    }
    let already_consumed_except = |allowed_consumer: Option<&str>| -> bool {
        match source_consumers.get(&key_lc) {
            None => false,
            Some(consumers) => match allowed_consumer {
                Some(allow) => !consumers.is_empty() && !consumers.iter().all(|c| c == allow),
                None => true,
            },
        }
    };

    let c = st.concept_without_dir.as_str();
    let dir = st.direction;

    // 1. Branch-level timestamp slot (`orig_ts`, `evt_tm`, `x_tstamp`, ...)
    if c == "timestamp" {
        if branch.time.is_none()
            && !already_consumed_except(None)
            && is_valid_timestamp_shaped(f)
        {
            branch.time = Some(TransformOp::ParseTimestamp {
                input: Box::new(build_base_op(f)),
                format_hint: None,
            });
            claimed.insert(key_lc);
        }
        return;
    }

    // 2. Branch-level severity slot (`sev`, `evt_sev`, `x_lvl`, ...)
    if c == "severity" {
        if branch.severity_source.is_none() && !already_consumed_except(None) {
            branch.severity_source = Some(build_base_op(f));
            claimed.insert(key_lc);
        }
        return;
    }

    // 3. Cryptographic hashes (`fn_sha256`, `proc_sha256`, `x_md5`, `fn_hsh`, ...)
    if matches!(
        c,
        "file_sha256"
            | "file_sha1"
            | "file_md5"
            | "file_sha512"
            | "file_hash"
            | "process_sha256"
            | "process_sha1"
            | "process_md5"
            | "process_hash"
            | "sha256"
            | "sha1"
            | "md5"
            | "sha512"
            | "hash"
    ) {
        if already_consumed_except(None) {
            return;
        }
        let Some(algo) = detect_hex_hash_algo(f, true) else {
            return;
        };
        let targets: &[&str] = if c.starts_with("process_") || class_uid == 1007 {
            &["process.file.hashes", "file.hashes"]
        } else {
            &["file.hashes", "process.file.hashes"]
        };
        let concept_tag = match algo {
            HashAlgo::Sha256 => "sha256",
            HashAlgo::Sha1 => "sha1",
            HashAlgo::Md5 => "md5",
            HashAlgo::Sha512 => "filehash",
        };
        for &tp in targets {
            if try_insert_hash_binding(
                contract,
                class_uid,
                tp,
                concept_tag,
                f,
                existing_targets,
                candidates,
                claimed,
            ) {
                return;
            }
        }
        return;
    }

    // 4. Process file path (`proc_pth`, `x_prc_pth`, `par_proc_pth`): bind `process.file.path`
    //    AND synthesize `process.name = Basename(...)` if `process.name` is missing!
    if c == "process_path" {
        if already_consumed_except(None)
            || f.is_array
            || f.ip_ratio >= 0.5
            || f.int_ratio >= 0.5
            || f.bool_ratio >= 0.5
            || f.url_ratio >= 0.5
        {
            return;
        }
        let targets: &[(&str, &str)] = if dir == KeyDirection::Parent {
            &[
                ("process.parent_process.file.path", "process.parent_process.name"),
                ("actor.process.file.path", "actor.process.name"),
            ]
        } else {
            &[
                ("process.file.path", "process.name"),
                ("actor.process.file.path", "actor.process.name"),
            ]
        };
        for &(path_target, name_target) in targets {
            if existing_targets.contains(path_target) || candidates.contains_key(path_target) {
                continue;
            }
            if !contract.attribute_exists(class_uid, path_target) {
                continue;
            }
            let base = build_base_op(f);
            candidates.insert(
                path_target.to_string(),
                CandidateBinding {
                    target_path: path_target.to_string(),
                    transform: TransformOp::ToString {
                        input: Box::new(base.clone()),
                    },
                    source_path: Some(f.path.clone()),
                    source_null_rate: f.null_rate,
                    is_synthesized_anchor: false,
                },
            );
            if !existing_targets.contains(name_target)
                && !candidates.contains_key(name_target)
                && contract.attribute_exists(class_uid, name_target)
            {
                candidates.insert(
                    name_target.to_string(),
                    CandidateBinding {
                        target_path: name_target.to_string(),
                        transform: TransformOp::Basename {
                            input: Box::new(base),
                        },
                        source_path: Some(f.path.clone()),
                        source_null_rate: f.null_rate,
                        is_synthesized_anchor: false,
                    },
                );
            }
            claimed.insert(key_lc);
            return;
        }
        return;
    }

    // 5. Ranked OCSF target list from `(concept, direction, class_uid)` with value-shape checks.
    // Guard against Windows Event XML `<System><Security UserID="S-1-5-18"/>`: that SID is the
    // Windows event logging service account, never the event's user/actor principal.
    let is_win_system_security_sid = f
        .path_segments
        .iter()
        .any(|s| s.eq_ignore_ascii_case("system"))
        && f.path_segments
            .iter()
            .any(|s| s.eq_ignore_ascii_case("security"));
    if is_win_system_security_sid && matches!(c, "user_uid" | "user_name" | "account_name") {
        return;
    }

    let target_list: Vec<&'static str> = stemmed_targets_for(c, dir, class_uid, f, &st.parent_tokens);
    if target_list.is_empty() {
        return;
    }

    let raw_parent_tokens: HashSet<String> = st.parent_tokens.iter().cloned().collect();
    let all_raw_tokens: HashSet<String> = st.raw_tokens.iter().cloned().collect();

    for target_path in target_list {
        let allowed_consumer = match target_path {
            "http_request.http_method" => Some("activity_id"),
            "http_response.code" => Some("status_id"),
            _ => None,
        };
        if already_consumed_except(allowed_consumer) {
            continue;
        }
        if !contract.attribute_exists(class_uid, target_path) {
            continue;
        }
        if existing_targets.contains(target_path) || candidates.contains_key(target_path) {
            continue;
        }
        if has_role_conflict(&all_raw_tokens, &raw_parent_tokens, f, target_path) {
            continue;
        }
        if target_path == "process.parent_process.name" {
            if !f.is_array && f.ip_ratio < 0.5 && f.int_ratio < 0.5 && f.bool_ratio < 0.5 && f.url_ratio < 0.5 {
                candidates.insert(
                    target_path.to_string(),
                    CandidateBinding {
                        target_path: target_path.to_string(),
                        transform: TransformOp::ToString {
                            input: Box::new(build_base_op(f)),
                        },
                        source_path: Some(f.path.clone()),
                        source_null_rate: f.null_rate,
                        is_synthesized_anchor: false,
                    },
                );
                claimed.insert(key_lc);
                return;
            }
            continue;
        }
        let Some(&leaf) = leaf_by_path.get(target_path) else {
            continue;
        };
        if !stemmed_value_shape_valid(target_path, leaf, f, &st.raw_tokens) {
            continue;
        }
        let base_op = build_base_op(f);
        let Some((op, sibling)) = coerce_for_leaf(leaf, f, base_op.clone()) else {
            continue;
        };

        // Side-effect upgrades on branch-level activity / status when bound via stemmed key:
        if target_path == "http_request.http_method"
            && class_uid == 4002
            && matches!(branch.activity, ActivityRule::Constant { .. })
        {
            branch.activity = build_http_method_activity_rule(base_op.clone());
        }
        if target_path == "http_response.code" && class_uid == 4002 && branch.status.is_none() {
            branch.status = Some(build_http_code_status_rule(base_op.clone()));
        }
        if matches!(target_path, "action" | "disposition" | "status")
            && branch.status.is_none()
            && is_outcome_shaped_values(f)
        {
            branch.status = Some(build_outcome_status_rule(
                base_op.clone(),
                matches!(class_uid, 4001 | 4002),
            ));
        }

        // If `src_endpoint.ip` / `dst_endpoint.ip` comes from `ip:port`, also populate `.port`!
        if matches!(target_path, "src_endpoint.ip" | "dst_endpoint.ip")
            && (f.ip_port_ratio > 0.0 || has_ip_port_sample(f))
        {
            let port_target = if target_path == "src_endpoint.ip" {
                "src_endpoint.port"
            } else {
                "dst_endpoint.port"
            };
            if !existing_targets.contains(port_target)
                && !candidates.contains_key(port_target)
                && leaf_by_path.contains_key(port_target)
            {
                candidates.insert(
                    port_target.to_string(),
                    CandidateBinding {
                        target_path: port_target.to_string(),
                        transform: TransformOp::SplitHostPort {
                            input: Box::new(base_op),
                            part: HostPortPart::Port,
                        },
                        source_path: Some(f.path.clone()),
                        source_null_rate: f.null_rate,
                        is_synthesized_anchor: false,
                    },
                );
            }
        }

        candidates.insert(
            target_path.to_string(),
            CandidateBinding {
                target_path: target_path.to_string(),
                transform: op,
                source_path: Some(f.path.clone()),
                source_null_rate: f.null_rate,
                is_synthesized_anchor: false,
            },
        );
        if let Some((sib_path, sib_op)) = sibling {
            if !existing_targets.contains(&sib_path)
                && !candidates.contains_key(&sib_path)
                && leaf_by_path.contains_key(sib_path.as_str())
            {
                candidates.insert(
                    sib_path.clone(),
                    CandidateBinding {
                        target_path: sib_path,
                        transform: sib_op,
                        source_path: Some(f.path.clone()),
                        source_null_rate: f.null_rate,
                        is_synthesized_anchor: false,
                    },
                );
            }
        }
        claimed.insert(key_lc);
        return;
    }
}

fn stemmed_targets_for(
    concept: &str,
    dir: KeyDirection,
    class_uid: u32,
    f: &FieldShapeProfile,
    parent_tokens: &[String],
) -> Vec<&'static str> {
    let is_auth = matches!(class_uid, 3002 | 3003);
    match concept {
        "ip" | "address" => match dir {
            KeyDirection::Src | KeyDirection::ClientToServer => {
                vec!["src_endpoint.ip", "src_endpoint.hostname"]
            }
            KeyDirection::Dst | KeyDirection::ServerToClient => {
                vec!["dst_endpoint.ip", "dst_endpoint.hostname"]
            }
            KeyDirection::Device => vec!["device.ip", "src_endpoint.ip"],
            _ => vec!["src_endpoint.ip", "dst_endpoint.ip", "device.ip"],
        },
        "port" => match dir {
            KeyDirection::Src | KeyDirection::ClientToServer => vec!["src_endpoint.port"],
            KeyDirection::Dst | KeyDirection::ServerToClient => {
                vec!["dst_endpoint.port", "http_request.url.port"]
            }
            _ => vec!["dst_endpoint.port", "src_endpoint.port"],
        },
        "hostname" => {
            let is_non_device_parent = parent_tokens.iter().any(|p| {
                matches!(
                    p.as_str(),
                    "proxy"
                        | "http"
                        | "request"
                        | "response"
                        | "url"
                        | "uri"
                        | "upstream"
                        | "origin"
                        | "page"
                        | "task"
                        | "backend"
                        | "target"
                )
            });
            if is_non_device_parent {
                vec!["dst_endpoint.hostname", "http_request.url.hostname"]
            } else {
                match dir {
                    KeyDirection::Src => vec!["src_endpoint.hostname", "src_endpoint.ip"],
                    KeyDirection::ClientToServer => {
                        vec!["http_request.url.hostname", "dst_endpoint.hostname", "src_endpoint.hostname"]
                    }
                    KeyDirection::Dst | KeyDirection::ServerToClient => {
                        vec!["dst_endpoint.hostname", "http_request.url.hostname", "dst_endpoint.ip"]
                    }
                    KeyDirection::Device => vec!["device.hostname", "device.ip"],
                    _ => vec!["device.hostname", "src_endpoint.hostname", "dst_endpoint.hostname"],
                }
            }
        }
        "mac" => match dir {
            KeyDirection::Src | KeyDirection::ClientToServer => vec!["src_endpoint.mac"],
            KeyDirection::Dst | KeyDirection::ServerToClient => vec!["dst_endpoint.mac"],
            KeyDirection::Device => vec!["device.mac", "src_endpoint.mac"],
            _ => vec!["device.mac", "src_endpoint.mac", "dst_endpoint.mac"],
        },
        "account_name" | "user_name" => {
            if is_auth {
                if dir == KeyDirection::Src {
                    vec![
                        "user.email_addr",
                        "user.name",
                        "actor.user.email_addr",
                        "actor.user.name",
                    ]
                } else {
                    vec![
                        "user.email_addr",
                        "user.name",
                        "actor.user.email_addr",
                        "actor.user.name",
                    ]
                }
            } else if dir == KeyDirection::Dst {
                vec![
                    "user.email_addr",
                    "user.name",
                    "actor.user.email_addr",
                    "actor.user.name",
                ]
            } else {
                vec![
                    "actor.user.email_addr",
                    "actor.user.name",
                    "user.email_addr",
                    "user.name",
                ]
            }
        }
        "user_email" => {
            if is_auth {
                vec!["user.email_addr", "actor.user.email_addr"]
            } else {
                vec!["actor.user.email_addr", "user.email_addr"]
            }
        }
        "user_domain" => {
            if is_auth {
                vec!["user.domain", "actor.user.domain"]
            } else {
                vec!["actor.user.domain", "user.domain"]
            }
        }
        "user_uid" => {
            if is_auth {
                vec!["user.uid", "actor.user.uid"]
            } else {
                vec!["actor.user.uid", "user.uid"]
            }
        }
        "user_group" => {
            if is_auth {
                vec!["user.groups.name", "actor.user.groups.name"]
            } else {
                vec!["actor.user.groups.name", "user.groups.name"]
            }
        }
        "domain" => match dir {
            KeyDirection::Src | KeyDirection::ClientToServer => {
                vec!["src_endpoint.domain", "actor.user.domain", "user.domain"]
            }
            KeyDirection::Dst | KeyDirection::ServerToClient => {
                vec!["dst_endpoint.domain", "http_request.url.hostname"]
            }
            KeyDirection::Device => vec!["device.domain"],
            _ => {
                if is_auth {
                    vec!["user.domain", "dst_endpoint.domain", "device.domain"]
                } else {
                    vec!["dst_endpoint.domain", "src_endpoint.domain", "device.domain"]
                }
            }
        },
        "process_name" => match dir {
            KeyDirection::Parent => vec!["process.parent_process.name", "actor.process.name"],
            KeyDirection::Src => vec!["actor.process.name", "process.name"],
            _ => vec!["process.name", "actor.process.name"],
        },
        "process_command_line" => match dir {
            KeyDirection::Parent => {
                vec!["process.parent_process.cmd_line", "actor.process.cmd_line"]
            }
            _ => vec!["process.cmd_line", "actor.process.cmd_line"],
        },
        "process_pid" | "pid" => match dir {
            KeyDirection::Parent => vec!["process.parent_process.pid", "actor.process.pid"],
            _ => vec!["process.pid", "actor.process.pid"],
        },
        "parent_pid" => vec!["process.parent_process.pid", "actor.process.pid"],
        "file_name" => vec!["file.name", "process.file.name"],
        "file_path" => vec!["file.path", "process.file.path"],
        "file_size" => vec!["file.size", "process.file.size"],
        "http_method" | "method" => vec!["http_request.http_method"],
        "http_status_code" => vec!["http_response.code", "api.response.code", "status_code"],
        "result_code" => {
            if class_uid == 4002 && f.http_status_ratio >= 0.5 && f.int_ratio >= 0.5 {
                vec!["http_response.code", "status_code"]
            } else if class_uid == 6003 && f.int_ratio >= 0.5 {
                vec!["api.response.code", "status_code"]
            } else {
                vec!["status_code", "http_response.code", "status_detail"]
            }
        }
        "url" => vec!["http_request.url.url_string", "http_request.url.path"],
        "url_path" => vec!["http_request.url.path", "http_request.url.url_string"],
        "url_query" | "query" => {
            if class_uid == 4003 {
                vec!["query.hostname"]
            } else {
                vec!["http_request.url.query_string"]
            }
        }
        "url_hostname" => vec!["http_request.url.hostname", "dst_endpoint.hostname"],
        "user_agent" => vec!["http_request.user_agent"],
        "referrer" => vec!["http_request.referrer"],
        "protocol" => vec!["connection_info.protocol_name", "connection_info.protocol_num"],
        "interface" => match dir {
            KeyDirection::Dst | KeyDirection::ServerToClient => vec!["dst_endpoint.interface_name"],
            _ => vec!["src_endpoint.interface_name", "dst_endpoint.interface_name"],
        },
        "bytes_in" => vec!["traffic.bytes_in", "traffic.bytes"],
        "bytes_out" => vec!["traffic.bytes_out", "traffic.bytes"],
        "bytes" => match dir {
            KeyDirection::ClientToServer | KeyDirection::Src => vec!["traffic.bytes_out", "traffic.bytes"],
            KeyDirection::ServerToClient | KeyDirection::Dst => vec!["traffic.bytes_in", "traffic.bytes"],
            _ => vec!["traffic.bytes", "http_response.length", "file.size"],
        },
        "packets_in" => vec!["traffic.packets_in", "traffic.packets"],
        "packets_out" => vec!["traffic.packets_out", "traffic.packets"],
        "packets" => match dir {
            KeyDirection::ClientToServer | KeyDirection::Src => vec!["traffic.packets_out", "traffic.packets"],
            KeyDirection::ServerToClient | KeyDirection::Dst => vec!["traffic.packets_in", "traffic.packets"],
            _ => vec!["traffic.packets"],
        },
        "duration" => vec!["duration", "http_response.latency"],
        "session_uid" => {
            if is_numeric_ids_sid(f) && !is_auth {
                // Purely numeric `sid` on network/IDS/detection events is an IDS signature/rule ID
                // (e.g. Suricata/Snort `sid: 2010935`), NEVER an actor session UID!
                if matches!(class_uid, 2001 | 2004) {
                    vec!["finding_info.analytic.uid", "finding_info.uid"]
                } else {
                    Vec::new()
                }
            } else if is_auth {
                vec!["session.uid", "actor.session.uid", "connection_info.uid"]
            } else {
                vec!["actor.session.uid", "session.uid", "connection_info.uid"]
            }
        }
        "action" => {
            if class_uid == 6003 {
                vec!["api.operation", "action", "activity_name"]
            } else if matches!(class_uid, 4001 | 4002) {
                vec!["action", "disposition", "status_detail"]
            } else {
                vec!["action", "status_detail", "activity_name"]
            }
        }
        "operation" => vec!["api.operation", "activity_name"],
        "result" | "status" => {
            if class_uid == 4002 && f.http_status_ratio >= 0.5 && f.int_ratio >= 0.5 {
                vec!["http_response.code", "status_code"]
            } else {
                vec!["status", "status_detail", "disposition"]
            }
        }
        "status_detail" | "error" | "reason" => vec!["status_detail", "message"],
        "message" | "description" => vec!["message", "status_detail"],
        "category" => vec!["http_request.url.categories", "firewall_rule.category", "finding_info.types"],
        "firewall_rule_name" => vec!["firewall_rule.name", "policy.name"],
        "firewall_rule_uid" => vec!["firewall_rule.uid", "policy.uid"],
        "policy_name" => vec!["policy.name", "firewall_rule.name"],
        "policy_uid" => vec!["policy.uid", "firewall_rule.uid"],
        "service" => vec!["service.name", "api.service.name", "dst_endpoint.svc_name"],
        "app" => vec!["app_name", "service.name"],
        "query_hostname" => vec!["query.hostname"],
        "query_type" => vec!["query.type"],
        "rcode" => vec!["rcode", "rcode_id"],
        "event_code" => vec!["metadata.event_code"],
        "log_name" => vec!["metadata.log_name"],
        "log_version" => vec!["metadata.log_version"],
        "log_provider" => vec!["metadata.log_provider"],
        "log_facility" => vec!["metadata.log_facility"],
        "count" => vec!["count"],
        "country" => match dir {
            KeyDirection::Dst | KeyDirection::ServerToClient => vec!["dst_endpoint.location.country"],
            KeyDirection::Device => vec!["device.location.country"],
            _ => vec!["src_endpoint.location.country", "dst_endpoint.location.country"],
        },
        "city" => match dir {
            KeyDirection::Dst | KeyDirection::ServerToClient => vec!["dst_endpoint.location.city"],
            KeyDirection::Device => vec!["device.location.city"],
            _ => vec!["src_endpoint.location.city", "dst_endpoint.location.city"],
        },
        "region" => match dir {
            KeyDirection::Dst | KeyDirection::ServerToClient => vec!["dst_endpoint.location.region"],
            KeyDirection::Device => vec!["device.location.region"],
            _ => vec!["src_endpoint.location.region", "cloud.region"],
        },
        "sni" => vec!["tls.sni"],
        "cipher" => vec!["tls.cipher"],
        "direction" => vec!["connection_info.direction"],
        "disposition" => vec!["disposition", "action"],
        "org" => {
            if is_auth {
                vec!["user.org.name", "actor.user.org.name"]
            } else {
                vec!["actor.user.org.name", "user.org.name"]
            }
        }
        "email" => {
            if class_uid == 4009 {
                match dir {
                    KeyDirection::Dst => vec!["email.to"],
                    _ => vec!["email.from"],
                }
            } else if is_auth {
                vec!["user.email_addr", "actor.user.email_addr"]
            } else {
                vec!["actor.user.email_addr", "user.email_addr"]
            }
        }
        "sender" => vec!["email.from", "actor.user.email_addr"],
        "recipient" => vec!["email.to", "user.email_addr"],
        "subject" => vec!["email.subject"],
        _ => Vec::new(),
    }
}

/// Strict value-shape verification for Tier A10 stemmed candidates to prevent false-positive collisions.
fn stemmed_value_shape_valid(
    target_path: &str,
    leaf: &BindableLeafPath,
    f: &FieldShapeProfile,
    raw_tokens: &[String],
) -> bool {
    if f.non_empty_count == 0 || is_sentinel_only(f) || leaf.ancestor_is_array {
        return false;
    }
    if leaf.info.is_ip {
        return has_valid_ip_value(f) && !looks_like_version_or_mask_key(raw_tokens);
    }
    if leaf.info.is_port {
        return is_valid_port_value(f);
    }
    if leaf.info.is_mac {
        return f.sample_values.iter().any(|s| looks_like_mac(s));
    }
    if leaf.info.is_email {
        return f.email_ratio >= 0.5;
    }
    if leaf.info.is_hostname {
        if !is_hostname_guard_compatible(f) {
            return false;
        }
        if target_path == "device.hostname" && f.public_etld1_count >= 2 {
            return false;
        }
        return true;
    }
    if leaf.info.is_url {
        return f.url_ratio >= 0.5;
    }
    if target_path == "http_request.http_method" {
        return is_http_method_shaped(f);
    }
    if target_path == "http_response.code" {
        return f.http_status_ratio >= 0.5 && f.int_ratio >= 0.5;
    }
    if matches!(
        target_path,
        "user.name" | "actor.user.name" | "user.domain" | "actor.user.domain"
    ) {
        return !f.is_array
            && f.ip_ratio < 0.5
            && f.int_ratio < 0.5
            && f.bool_ratio < 0.5
            && f.url_ratio < 0.5
            && !is_valid_timestamp_shaped(f);
    }
    if matches!(target_path, "http_request.url.query_string") {
        return !f.is_array
            && f.ip_ratio < 0.5
            && f.int_ratio < 0.5
            && f.bool_ratio < 0.5
            && !is_valid_timestamp_shaped(f);
    }
    if matches!(target_path, "file.path" | "process.file.path" | "actor.process.file.path") {
        return !f.is_array
            && f.ip_ratio < 0.5
            && f.int_ratio < 0.5
            && f.bool_ratio < 0.5
            && (f.file_path_ratio > 0.0
                || f.win_path_ratio > 0.0
                || f.sample_values
                    .iter()
                    .any(|s| s.contains('/') || s.contains('\\') || s.contains('.')));
    }
    cross_standard_shape_compatible(target_path, leaf, f)
}

/// Tier C: Value-shape fallback binding when a feed still has unmapped high-signal IOC/entity
/// shapes (IPs, embedded structured IPs in string fields, emails, MACs, timestamps) after
/// name-based tiers. Strictly rejects version/mask keys and respects role direction.
#[allow(clippy::too_many_arguments)]
fn bind_value_shape_fallbacks(
    contract: &OcsfContract,
    class_uid: u32,
    sorted_fields: &[&FieldShapeProfile],
    has_w3c_client: bool,
    has_local_ep: bool,
    branch: &mut BranchSpec,
    leaf_by_path: &HashMap<&str, &BindableLeafPath>,
    existing_targets: &HashSet<String>,
    source_consumers: &HashMap<String, Vec<String>>,
    candidates: &mut BTreeMap<String, CandidateBinding>,
    claimed: &mut HashSet<String>,
) {
    let is_target_open = |p: &str, cands: &BTreeMap<String, CandidateBinding>| {
        !existing_targets.contains(p) && !cands.contains_key(p) && leaf_by_path.contains_key(p)
    };
    let is_field_open = |f: &FieldShapeProfile, cl: &HashSet<String>| {
        let k = f.path.to_ascii_lowercase();
        f.non_empty_count > 0
            && !is_sentinel_only(f)
            && !f.path_segments.first().is_some_and(|s| s.eq_ignore_ascii_case("_envelope"))
            && !f.path_segments.iter().any(|s| s == "*")
            && !cl.contains(&k)
            && !source_consumers.contains_key(&k)
    };

    // C1. Unmapped IP-shaped fields (strictly excluding version/mask AND non-endpoint infra keys
    //     such as gateway/nameserver/dns/ntp/dhcp/assigned/lease/pool/vip/nat_*, and never spilling
    //     unrelated keys blindly across src/dst/device by iteration order!)
    for &f in sorted_fields {
        if !is_field_open(f, claimed) || !has_valid_ip_value(f) {
            continue;
        }
        let st = canonicalize_telemetry_key(f, has_w3c_client, has_local_ep);
        if looks_like_version_or_mask_key(&st.raw_tokens)
            || looks_like_non_endpoint_infra_ip_key(&st.raw_tokens)
        {
            continue;
        }
        if st.direction == KeyDirection::None && !has_endpoint_ip_key_semantics(&st.raw_tokens) {
            continue;
        }
        let targets: &[&str] = match st.direction {
            KeyDirection::Device => &["device.ip"],
            KeyDirection::Dst | KeyDirection::ServerToClient => &["dst_endpoint.ip"],
            KeyDirection::Src | KeyDirection::ClientToServer => &["src_endpoint.ip"],
            KeyDirection::Parent => continue,
            KeyDirection::None => {
                let is_device_like = st.raw_tokens.iter().any(|t| {
                    matches!(
                        t.as_str(),
                        "device" | "sensor" | "agent" | "host" | "hostname" | "node" | "machine"
                            | "workstation"
                    )
                });
                if is_device_like {
                    &["device.ip", "src_endpoint.ip"]
                } else {
                    &["src_endpoint.ip", "device.ip"]
                }
            }
        };
        for &tp in targets {
            if !is_target_open(tp, candidates) {
                continue;
            }
            let Some(&leaf) = leaf_by_path.get(tp) else {
                continue;
            };
            let base = build_base_op(f);
            if let Some((op, _)) = coerce_for_leaf(leaf, f, base.clone()) {
                candidates.insert(
                    tp.to_string(),
                    CandidateBinding {
                        target_path: tp.to_string(),
                        transform: op,
                        source_path: Some(f.path.clone()),
                        source_null_rate: f.null_rate,
                        is_synthesized_anchor: false,
                    },
                );
                if matches!(tp, "src_endpoint.ip" | "dst_endpoint.ip")
                    && (f.ip_port_ratio > 0.0 || has_ip_port_sample(f))
                {
                    let pt = if tp == "src_endpoint.ip" {
                        "src_endpoint.port"
                    } else {
                        "dst_endpoint.port"
                    };
                    if is_target_open(pt, candidates) {
                        candidates.insert(
                            pt.to_string(),
                            CandidateBinding {
                                target_path: pt.to_string(),
                                transform: TransformOp::SplitHostPort {
                                    input: Box::new(base),
                                    part: HostPortPart::Port,
                                },
                                source_path: Some(f.path.clone()),
                                source_null_rate: f.null_rate,
                                is_synthesized_anchor: false,
                            },
                        );
                    }
                }
                claimed.insert(f.path.to_ascii_lowercase());
                break;
            }
        }
    }

    // C2. Embedded structured IP inside string fields (e.g. JSON-encoded `"client_ip": "192.0.2.149"`
    //     inside `description`, or inline KV `rhost=::ffff:172.21.10.2` / `dst_ip=10.0.0.2` inside
    //     `message`) strictly split by direction so `dst_ip=`/`dest_ip=`/`target_ip=`/`server_ip=`
    //     ALWAYS binds `dst_endpoint.ip` and NEVER hijacks `src_endpoint.ip`!
    let branch_maps_any_ip = existing_targets
        .iter()
        .chain(candidates.keys())
        .any(|t| t.ends_with(".ip") || t == "ip");
    if !branch_maps_any_ip {
        static EMBEDDED_JSON_SRC_IP_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        static EMBEDDED_JSON_DST_IP_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        static EMBEDDED_KV_SRC_IP_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        static EMBEDDED_KV_DST_IP_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        const JSON_DST_IP_PAT: &str = r#"(?i)"(?:dst|dest|destination|target|server|local)[A-Za-z0-9_.-]*(?:ip|addr|adr)?"\s*:\s*"(?P<ip>(?:::ffff:)?(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)""#;
        const JSON_SRC_IP_PAT: &str = r#"(?i)"(?:(?:src|source|client|remote|peer|rhost|caller|origin)[A-Za-z0-9_.-]*(?:ip|addr|adr)?|ip|ip_?addr(?:ess)?|addr(?:ess)?)"\s*:\s*"(?P<ip>(?:::ffff:)?(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)""#;
        // Strict token-start boundary `(?:^|[\s,;\(\[\{])` + hyphen/underscore/space support and
        // NO bare `ip=` / `addr=` in KV_SRC_IP_PAT so `dst-ip=10.0.0.2` and
        // `destination ip=10.0.0.2 from src_ip=198.51.100.2` NEVER bind a destination IP into `src_endpoint.ip`.
        const KV_DST_IP_PAT: &str = r"(?i)(?:^|[\s,;\(\[\{])(?:dst[-_]?ip|dest[-_]?ip|destination(?:[-_]|\s+)ip|dst[-_]?addr(?:ess)?|dest[-_]?addr(?:ess)?|destination(?:[-_]|\s+)addr(?:ess)?|target[-_]?ip|target[-_]?addr(?:ess)?|server[-_]?ip|server[-_]?addr(?:ess)?|local[-_]?ip|local[-_]?addr(?:ess)?|dst|dest)=(?P<ip>(?:::ffff:)?(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)";
        const KV_SRC_IP_PAT: &str = r"(?i)(?:^|[\s,;\(\[\{])(?:rhost|src[-_]?ip|source(?:[-_]|\s+)ip|src[-_]?addr(?:ess)?|source(?:[-_]|\s+)addr(?:ess)?|client[-_]?ip|client[-_]?addr(?:ess)?|peer[-_]?ip|peer[-_]?addr(?:ess)?|remote[-_]?ip|remote[-_]?addr(?:ess)?|src)=(?P<ip>(?:::ffff:)?(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)";
        let json_src_re = EMBEDDED_JSON_SRC_IP_RE
            .get_or_init(|| regex::Regex::new(JSON_SRC_IP_PAT).expect("valid embedded json src ip regex"));
        let json_dst_re = EMBEDDED_JSON_DST_IP_RE
            .get_or_init(|| regex::Regex::new(JSON_DST_IP_PAT).expect("valid embedded json dst ip regex"));
        let kv_src_re = EMBEDDED_KV_SRC_IP_RE
            .get_or_init(|| regex::Regex::new(KV_SRC_IP_PAT).expect("valid embedded kv src ip regex"));
        let kv_dst_re = EMBEDDED_KV_DST_IP_RE
            .get_or_init(|| regex::Regex::new(KV_DST_IP_PAT).expect("valid embedded kv dst ip regex"));

        let matches_valid_ip = |re: &regex::Regex, f: &FieldShapeProfile| {
            f.sample_values.iter().any(|v| {
                re.captures(v).and_then(|c| c.name("ip")).is_some_and(|m| {
                    let s = m.as_str().strip_prefix("::ffff:").unwrap_or(m.as_str());
                    s.parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| !ip.is_unspecified())
                })
            })
        };

        for &f in sorted_fields {
            if f.is_array
                || f.non_empty_count == 0
                || is_sentinel_only(f)
                || f.path_segments.first().is_some_and(|s| s.eq_ignore_ascii_case("_envelope"))
                || f.path_segments.iter().any(|s| s == "*")
            {
                continue;
            }
            let st = canonicalize_telemetry_key(f, has_w3c_client, has_local_ep);
            if looks_like_version_or_mask_key(&st.raw_tokens)
                || looks_like_non_endpoint_infra_ip_key(&st.raw_tokens)
            {
                continue;
            }
            let mut bound_any = false;
            if is_target_open("src_endpoint.ip", candidates) {
                let src_pat = if matches_valid_ip(json_src_re, f) {
                    Some(JSON_SRC_IP_PAT)
                } else if matches_valid_ip(kv_src_re, f) {
                    Some(KV_SRC_IP_PAT)
                } else {
                    None
                };
                if let Some(pat) = src_pat {
                    candidates.insert(
                        "src_endpoint.ip".to_string(),
                        CandidateBinding {
                            target_path: "src_endpoint.ip".to_string(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::RegexExtract {
                                    input: Box::new(build_base_op(f)),
                                    pattern: pat.to_string(),
                                    group: "ip".to_string(),
                                }),
                            },
                            source_path: Some(f.path.clone()),
                            source_null_rate: 0.0,
                            is_synthesized_anchor: false,
                        },
                    );
                    bound_any = true;
                }
            }
            if is_target_open("dst_endpoint.ip", candidates) {
                let dst_pat = if matches_valid_ip(json_dst_re, f) {
                    Some(JSON_DST_IP_PAT)
                } else if matches_valid_ip(kv_dst_re, f) {
                    Some(KV_DST_IP_PAT)
                } else {
                    None
                };
                if let Some(pat) = dst_pat {
                    candidates.insert(
                        "dst_endpoint.ip".to_string(),
                        CandidateBinding {
                            target_path: "dst_endpoint.ip".to_string(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::RegexExtract {
                                    input: Box::new(build_base_op(f)),
                                    pattern: pat.to_string(),
                                    group: "ip".to_string(),
                                }),
                            },
                            source_path: Some(f.path.clone()),
                            source_null_rate: 0.0,
                            is_synthesized_anchor: false,
                        },
                    );
                    bound_any = true;
                }
            }
            if bound_any {
                break;
            }
        }
    }

    // C3. Unmapped Email-shaped field when user/actor email is still unbound
    for &f in sorted_fields {
        if !is_field_open(f, claimed) || f.is_array || f.email_ratio < 0.5 {
            continue;
        }
        let st = canonicalize_telemetry_key(f, has_w3c_client, has_local_ep);
        let targets: &[&str] = if class_uid == 4009 {
            if st.direction == KeyDirection::Dst {
                &["email.to", "email.from"]
            } else {
                &["email.from", "email.to"]
            }
        } else if matches!(class_uid, 3002 | 3003) {
            &["user.email_addr", "actor.user.email_addr"]
        } else {
            &["actor.user.email_addr", "user.email_addr"]
        };
        for &tp in targets {
            if !is_target_open(tp, candidates) {
                continue;
            }
            if let Some(&leaf) = leaf_by_path.get(tp) {
                if let Some((op, _)) = coerce_for_leaf(leaf, f, build_base_op(f)) {
                    candidates.insert(
                        tp.to_string(),
                        CandidateBinding {
                            target_path: tp.to_string(),
                            transform: op,
                            source_path: Some(f.path.clone()),
                            source_null_rate: f.null_rate,
                            is_synthesized_anchor: false,
                        },
                    );
                    claimed.insert(f.path.to_ascii_lowercase());
                    break;
                }
            }
        }
    }

    // C4. Unmapped MAC-shaped field
    for &f in sorted_fields {
        if !is_field_open(f, claimed) || f.is_array {
            continue;
        }
        let non_empty = f.sample_values.iter().filter(|v| !v.trim().is_empty()).count();
        let mac_hits = f.sample_values.iter().filter(|v| looks_like_mac(v)).count();
        if non_empty == 0 || mac_hits * 2 < non_empty {
            continue;
        }
        let st = canonicalize_telemetry_key(f, has_w3c_client, has_local_ep);
        let targets: &[&str] = match st.direction {
            KeyDirection::Src | KeyDirection::ClientToServer => &["src_endpoint.mac", "device.mac"],
            KeyDirection::Dst | KeyDirection::ServerToClient => &["dst_endpoint.mac", "device.mac"],
            _ => &["device.mac", "src_endpoint.mac", "dst_endpoint.mac"],
        };
        for &tp in targets {
            if !is_target_open(tp, candidates) {
                continue;
            }
            if let Some(&leaf) = leaf_by_path.get(tp) {
                if let Some((op, _)) = coerce_for_leaf(leaf, f, build_base_op(f)) {
                    candidates.insert(
                        tp.to_string(),
                        CandidateBinding {
                            target_path: tp.to_string(),
                            transform: op,
                            source_path: Some(f.path.clone()),
                            source_null_rate: f.null_rate,
                            is_synthesized_anchor: false,
                        },
                    );
                    claimed.insert(f.path.to_ascii_lowercase());
                    break;
                }
            }
        }
    }

    // C5. Unmapped cryptographic hash field when file anchor exists and key hints hash/file
    for &f in sorted_fields {
        if !is_field_open(f, claimed) || f.is_array {
            continue;
        }
        let st = canonicalize_telemetry_key(f, has_w3c_client, has_local_ep);
        let hints_hash = st.raw_tokens.iter().any(|t| {
            matches!(
                t.as_str(),
                "hash" | "hsh" | "sha256" | "sha1" | "md5" | "sha512" | "digest" | "dgst" | "chksum"
            )
        });
        let Some(algo) = detect_hex_hash_algo(f, hints_hash) else {
            continue;
        };
        if !hints_hash && f.sha256_ratio < 0.5 {
            continue;
        }
        let concept_tag = match algo {
            HashAlgo::Sha256 => "sha256",
            HashAlgo::Sha1 => "sha1",
            HashAlgo::Md5 => "md5",
            HashAlgo::Sha512 => "filehash",
        };
        let targets: &[&str] = if class_uid == 1007 {
            &["process.file.hashes", "file.hashes"]
        } else {
            &["file.hashes", "process.file.hashes"]
        };
        for &tp in targets {
            if try_insert_hash_binding(
                contract,
                class_uid,
                tp,
                concept_tag,
                f,
                existing_targets,
                candidates,
                claimed,
            ) {
                break;
            }
        }
    }

    // C6. Unmapped timestamp fallback when `branch.time` is still unset
    if branch.time.is_none() {
        if let Some(&ts_f) = sorted_fields
            .iter()
            .find(|f| is_field_open(f, claimed) && is_valid_timestamp_shaped(f))
        {
            branch.time = Some(TransformOp::ParseTimestamp {
                input: Box::new(build_base_op(ts_f)),
                format_hint: None,
            });
            claimed.insert(ts_f.path.to_ascii_lowercase());
        }
    }
}

fn collect_status_sources(st: &StatusRule, out: &mut HashMap<String, Vec<String>>) {
    let mut srcs = Vec::new();
    collect_source_paths(&st.source, &mut srcs);
    for s in srcs {
        out.entry(s).or_default().push("status_id".to_string());
    }
}

fn collect_source_paths(op: &TransformOp, out: &mut Vec<String>) {
    match op {
        TransformOp::Path { segments } => {
            out.push(segments.join(".").to_ascii_lowercase());
            out.push(normalize_field_leaf_name(&segments.join(".")));
        }
        TransformOp::Coalesce { paths } => {
            for segs in paths {
                out.push(segs.join(".").to_ascii_lowercase());
            }
        }
        TransformOp::KvArrayLookup {
            array_path,
            key_field,
            key_value,
            value_field,
        } => {
            let p = format!(
                "{}.[{key_field}={key_value}].{value_field}",
                array_path.join(".")
            )
            .to_ascii_lowercase();
            out.push(p);
        }
        TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::Basename { input }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::WrapArray { input }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::HashEntryArray { input, .. }
        | TransformOp::KvHashExtract { input, .. } => collect_source_paths(input, out),
        TransformOp::Concat { parts, .. } => {
            for p in parts {
                collect_source_paths(p, out);
            }
        }
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            for sub in fields.values() {
                collect_source_paths(sub, out);
            }
        }
        TransformOp::Constant { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use crate::contract::OcsfContract;
    use crate::deterministic_synth::synthesize_ir_deterministic;
    use crate::profiler::profile_samples;
    use crate::verifier::verify_parser;
    use crate::vrl_compiler::compile_ir_to_vrl;

    #[test]
    fn enumerate_bindable_leaf_paths_covers_ai_trace_container_and_excludes_envelope() {
        let c = OcsfContract::global();
        let leaves = c.enumerate_bindable_leaf_paths(6003, 4);
        assert!(leaves.len() > 200, "expected rich OCSF 1.10.0 leaf set, got {}", leaves.len());
        let has = |p: &str| leaves.iter().any(|l| l.path == p);
        assert!(has("ai_model.name"));
        assert!(has("ai_model.ai_provider"));
        assert!(has("ai_agent.name"));
        assert!(has("ai_capability.name"));
        assert!(has("ai_capability.is_destructive"));
        assert!(has("ai_status.stop_reason_id"));
        assert!(has("message_context.prompt_tokens"));
        assert!(has("trace.uid"));
        assert!(has("trace.span.uid"));
        assert!(has("device.container.name"));
        assert!(has("cloud.region"));
        assert!(has("osint.value"));
        assert!(has("metadata.logged_time"));
        assert!(!has("class_uid"));
        assert!(!has("unmapped"));
        assert!(!has("time_dt"));
        assert!(c.enum_caption_map(6003, "ai_status.stop_reason_id").is_some());
        assert!(c.enum_caption_map(6003, "ai_status.permission_result_id").is_some());
    }

    #[test]
    fn layer2_contract_binder_maps_all_four_ocsf_1_10_ai_objects_and_trace_cleanly() {
        let samples = vec![
            r#"{"timestamp":"2026-11-28T15:00:00Z","event_name":"mcp.tools.call","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","src_ip":"192.0.2.10","user":{"email":"carol@corp.example.com"},"ai_agent":{"name":"secops-copilot","uid":"agent-001","version":"2.1.0","type":"autonomous","instance_uid":"inst-99"},"ai_model":{"ai_provider":"Anthropic","name":"claude-sonnet-5-5","version":"20261101","uid":"claude-sonnet-5-5"},"ai_capability":{"name":"query_siem_events","uid":"cap-siem-01","namespace":"nanosiem-mcp","service":"nanosiem","source":"mcp","transport":"streamable_http","uri":"https://mcp.corp.example.net/v1","is_destructive":false,"is_readonly":true,"is_open_world":false,"task_uid":"task-42"},"ai_status":{"permission_result":"Allowed","stop_reason":"tool_use"},"prompt_tokens":1420,"completion_tokens":380,"total_tokens":1800,"status":"success"}"#.to_string(),
            r#"{"timestamp":"2026-11-28T15:01:00Z","event_name":"mcp.tools.call","trace_id":"7cf92f3577b34da6a3ce929d0e0e4799","span_id":"11f067aa0ba902b8","src_ip":"192.0.2.11","user":{"email":"dave@corp.example.com"},"ai_agent":{"name":"secops-copilot","uid":"agent-001","version":"2.1.0","type":"autonomous","instance_uid":"inst-100"},"ai_model":{"ai_provider":"Anthropic","name":"claude-sonnet-5-5","version":"20261101","uid":"claude-sonnet-5-5"},"ai_capability":{"name":"delete_s3_object","uid":"cap-s3-02","namespace":"cloud-mcp","service":"aws-mcp","source":"mcp","transport":"stdio","uri":"https://mcp.corp.example.net/v1","is_destructive":true,"is_readonly":false,"is_open_world":true,"task_uid":"task-43"},"ai_status":{"permission_result":"Denied","stop_reason":"guardrail_intervened"},"prompt_tokens":900,"completion_tokens":45,"total_tokens":945,"status":"failure"}"#.to_string(),
        ];

        let profile = profile_samples(&samples);
        let ir = synthesize_ir_deterministic(&profile, Some("otel_mcp_agent"), None, &[])
            .expect("synthesize AI MCP IR");
        let vrl = compile_ir_to_vrl(&ir).expect("compile AI MCP VRL");
        let report = verify_parser(&profile, &ir, &vrl, &samples);

        assert!(
            report.passed,
            "AI/MCP parser failed 5-gate verification: errors={:?} cov={:.2} unmapped={:.2}",
            report.errors, report.entity_coverage_score, report.unmapped_ratio
        );
        assert!(
            report.entity_coverage_score >= 0.85,
            "expected >= 85% coverage on AI/MCP feed, got {:.2}",
            report.entity_coverage_score
        );
        let out0 = &report.parsed_samples[0];
        assert_eq!(out0["class_uid"], 6003);
        assert_eq!(out0["ai_model"]["name"], "claude-sonnet-5-5");
        assert_eq!(out0["ai_model"]["ai_provider"], "Anthropic");
        assert_eq!(out0["ai_agent"]["name"], "secops-copilot");
        assert_eq!(out0["ai_agent"]["uid"], "agent-001");
        assert_eq!(out0["ai_capability"]["name"], "query_siem_events");
        assert_eq!(out0["ai_capability"]["is_destructive"], false);
        assert_eq!(out0["ai_capability"]["is_readonly"], true);
        assert_eq!(out0["ai_status"]["permission_result_id"], 1);
        assert_eq!(out0["ai_status"]["stop_reason_id"], 3);
        assert_eq!(out0["message_context"]["prompt_tokens"], 1420);
        assert_eq!(out0["trace"]["uid"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(out0["trace"]["span"]["uid"], "00f067aa0ba902b7");
        let profiles = out0["metadata"]["profiles"]
            .as_array()
            .expect("metadata.profiles array");
        assert!(profiles.iter().any(|p| p == "ai_operation"));
        assert!(profiles.iter().any(|p| p == "trace"));
    }

    #[test]
    fn layer2_contract_binder_infers_provider_prunes_orphan_objects_and_rejects_ambiguous_bare_keys() {
        // 1. Multi-model AWS Bedrock log: `modelId` without explicit `ai_provider` ->
        //    provider MUST be derived dynamically per event (Anthropic / AWS / Meta), NEVER frozen!
        let bedrock = vec![
            r#"{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-11-28T15:10:00Z","accountId":"123456789012","region":"us-east-1","requestId":"req-bed-1","operation":"InvokeModel","modelId":"anthropic.claude-sonnet-5-5-v1:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/BedrockApp/copilot"},"sourceIPAddress":"203.0.113.10","input":{"inputTokenCount":500},"output":{"outputTokenCount":250,"outputBodyJson":{"stop_reason":"end_turn"}}}"#.to_string(),
            r#"{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-11-28T15:11:00Z","accountId":"123456789012","region":"us-east-1","requestId":"req-bed-2","operation":"InvokeModel","modelId":"amazon.nova-pro-v1:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/BedrockApp/copilot"},"sourceIPAddress":"203.0.113.11","input":{"inputTokenCount":600},"output":{"outputTokenCount":300,"outputBodyJson":{"stop_reason":"max_tokens"}}}"#.to_string(),
            r#"{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-11-28T15:12:00Z","accountId":"123456789012","region":"us-east-1","requestId":"req-bed-3","operation":"InvokeModel","modelId":"meta.llama4-70b-instruct-v1:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/BedrockApp/copilot"},"sourceIPAddress":"203.0.113.12","input":{"inputTokenCount":700},"output":{"outputTokenCount":350,"outputBodyJson":{"stop_reason":"end_turn"}}}"#.to_string(),
        ];
        let p_bed = profile_samples(&bedrock);
        let ir_bed = synthesize_ir_deterministic(&p_bed, Some("aws_bedrock"), None, &[])
            .expect("bedrock IR");
        let vrl_bed = compile_ir_to_vrl(&ir_bed).expect("bedrock VRL");
        let r_bed = verify_parser(&p_bed, &ir_bed, &vrl_bed, &bedrock);
        assert!(r_bed.passed, "bedrock failed: {:?}", r_bed.errors);
        let b0 = &r_bed.parsed_samples[0];
        let b1 = &r_bed.parsed_samples[1];
        let b2 = &r_bed.parsed_samples[2];
        assert_eq!(b0["ai_model"]["name"], "anthropic.claude-sonnet-5-5-v1:0");
        assert_eq!(b0["ai_model"]["ai_provider"], "Anthropic");
        assert_eq!(b1["ai_model"]["name"], "amazon.nova-pro-v1:0");
        assert_eq!(b1["ai_model"]["ai_provider"], "AWS");
        assert_eq!(b2["ai_model"]["name"], "meta.llama4-70b-instruct-v1:0");
        assert_eq!(b2["ai_model"]["ai_provider"], "Meta");
        assert_eq!(b0["ai_status"]["stop_reason_id"], 1);
        assert_eq!(b0["message_context"]["prompt_tokens"], 500);
        // P0-3: Layer-2 `metadata.log_version` MUST survive `prune_unsatisfied_objects`!
        assert_eq!(b0["metadata"]["log_version"], "1.0");

        // 2. Non-AI audit log carrying bare `"model"` (hardware) and `"id"` must NOT trigger `ai_operation`!
        let non_ai = vec![
            r#"{"timestamp":"2026-11-28T15:12:00Z","eventName":"UpdateDevice","eventSource":"mdm.example.com","sourceIPAddress":"198.51.100.20","userIdentity":{"userName":"admin@corp.example.com"},"model":"MacBookPro18,3","id":"evt-99","status":"Success"}"#.to_string(),
        ];
        let p_non = profile_samples(&non_ai);
        let ir_non = synthesize_ir_deterministic(&p_non, Some("mdm_audit"), None, &[])
            .expect("non-AI IR");
        let vrl_non = compile_ir_to_vrl(&ir_non).expect("non-AI VRL");
        let r_non = verify_parser(&p_non, &ir_non, &vrl_non, &non_ai);
        assert!(r_non.passed, "non-AI audit failed: {:?}", r_non.errors);
        let n0 = &r_non.parsed_samples[0];
        assert!(n0.get("ai_model").is_none(), "hardware `model` must not bind to ai_model: {n0}");
    }

    #[test]
    fn carbon_p0_regression_suite_kv_quotes_win_xml_level_and_kprobe_isolation() {
        // P0-6: Comma-quoted KV (`ipAddress="192.0.2.4", protocol="openid-connect",`) unwraps quotes cleanly
        let kc = vec![
            r#"2026-11-28 15:10:00,123 WARN [org.keycloak.events] type="LOGIN_ERROR", realmId="master", clientId="account", userId="null", ipAddress="192.0.2.4", error="user_not_found", auth_method="openid-connect", username="alice""#.to_string(),
            r#"2026-11-28 15:11:00,456 INFO [org.keycloak.events] type="LOGIN", realmId="master", clientId="account", userId="u-42", ipAddress="192.0.2.5", auth_method="openid-connect", username="bob""#.to_string(),
        ];
        let p_kc = profile_samples(&kc);
        let ir_kc = synthesize_ir_deterministic(&p_kc, Some("keycloak"), None, &[]).expect("kc IR");
        let vrl_kc = compile_ir_to_vrl(&ir_kc).expect("kc VRL");
        let r_kc = verify_parser(&p_kc, &ir_kc, &vrl_kc, &kc);
        assert!(r_kc.passed, "keycloak failed: {:?}", r_kc.errors);
        assert_eq!(r_kc.parsed_samples[0]["src_endpoint"]["ip"], "192.0.2.4");
        assert_eq!(r_kc.parsed_samples[0]["auth_protocol"], "openid-connect");
        assert_eq!(r_kc.parsed_samples[0]["auth_protocol_id"], 4);

        // P0-7: Windows Event XML `<Level>4</Level>` MUST map to Informational (1), NOT High (4)!
        let sysmon = vec![
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/><EventID>1</EventID><Level>4</Level><TimeCreated SystemTime="2026-11-28T15:10:00.000Z"/><EventRecordID>1042</EventRecordID><Execution ProcessID="400" ThreadID="888"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>HOST1.example.local</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="UtcTime">2026-11-28 15:10:00.000</Data><Data Name="ProcessGuid">{aaaa-1111}</Data><Data Name="ProcessId">1234</Data><Data Name="Image">C:\Windows\System32\cmd.exe</Data><Data Name="CommandLine">cmd.exe /c whoami</Data><Data Name="User">CORP\alice</Data><Data Name="ParentImage">C:\Windows\explorer.exe</Data><Data Name="ParentProcessId">999</Data></EventData></Event>"#.to_string(),
        ];
        let p_sys = profile_samples(&sysmon);
        let ir_sys = synthesize_ir_deterministic(&p_sys, Some("sysmon"), None, &[]).expect("sys IR");
        let vrl_sys = compile_ir_to_vrl(&ir_sys).expect("sys VRL");
        let r_sys = verify_parser(&p_sys, &ir_sys, &vrl_sys, &sysmon);
        assert!(r_sys.passed, "sysmon failed: {:?}", r_sys.errors);
        let s0 = &r_sys.parsed_samples[0];
        assert_eq!(s0["severity_id"], 1, "Windows Level=4 must be Informational(1), got: {s0}");
        assert_eq!(s0["metadata"]["log_name"], "Microsoft-Windows-Sysmon/Operational");
        assert_eq!(s0["metadata"]["log_provider"], "Microsoft-Windows-Sysmon");
        assert_eq!(s0["metadata"]["sequence"], 1042);
        assert_ne!(s0["actor"]["user"]["uid"], "S-1-5-18", "Sysmon service SID must not bind to EventData.User actor.user.uid");

        // Blocker 3 (P0-5): Atomic per-element wildcard object-array projection (`email.files` from `msgParts[*]`)
        // MUST pair msgParts[1]'s `Invoice_98234.pdf` strictly with msgParts[1]'s PDF MIME, size, and SHA-256!
        let pp = vec![
            r#"{"guid":"g1","ts":"2026-11-28T10:15:32-0500","connection":{"protocol":"smtp:smtp","ip":"198.51.100.72","host":"mail.example.net","helo":"mail.example.net"},"envelope":{"from":"evil@vendor.example.com","rcpts":["cfo@corp.example.com"]},"msg":{"sizeBytes":48210,"normalizedHeader":{"from":"evil@vendor.example.com","to":"cfo@corp.example.com","subject":"Invoice","message_id":"<1@vendor.example.com>"}},"msgParts":[{"structureId":"1","labeledMime":"text/plain","sizeDecodedBytes":412,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"structureId":"2","labeledMime":"application/pdf","labeledName":"Invoice_98234.pdf","sizeDecodedBytes":34120,"sha256":"cf23df2207d99a74fbe169e3eba035e633b65d9471040e82f0eb3e1b88ba828b"}],"filter":{"disposition":"quarantine","modules":{"phish":{"disposition":"phish"},"spf":{"result":"fail"}}}}"#.to_string(),
            r#"{"guid":"g2","ts":"2026-11-28T10:18:11-0500","connection":{"protocol":"smtp:smtp","ip":"198.51.100.45","host":"relay.example.net","helo":"relay.example.net"},"envelope":{"from":"alice@partner.example.com","rcpts":["bob@corp.example.com"]},"msg":{"sizeBytes":4820,"normalizedHeader":{"from":"alice@partner.example.com","to":"bob@corp.example.com","subject":"Hello","message_id":"<2@partner.example.com>"}},"msgParts":[{"structureId":"1","labeledMime":"text/html","sizeDecodedBytes":1200,"sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}],"filter":{"disposition":"continue","modules":{"spam":{"disposition":"notspam"},"spf":{"result":"pass"}}}}"#.to_string(),
        ];
        let p_pp = profile_samples(&pp);
        let ir_pp = synthesize_ir_deterministic(&p_pp, Some("proofpoint_pod"), None, &[]).expect("pp IR");
        let vrl_pp = compile_ir_to_vrl(&ir_pp).expect("pp VRL");
        let r_pp = verify_parser(&p_pp, &ir_pp, &vrl_pp, &pp);
        assert!(r_pp.passed, "proofpoint failed: {:?}", r_pp.errors);
        let f0 = &r_pp.parsed_samples[0]["email"]["files"][0];
        assert_eq!(f0["name"], "Invoice_98234.pdf", "got: {f0}");
        assert_eq!(f0["mime_type"], "application/pdf", "got: {f0}");
        assert_eq!(f0["size"], 34120, "got: {f0}");
        let hashes = f0["hashes"].as_array().expect("hashes array");
        assert_eq!(hashes.len(), 1, "must not mix msgParts[0] hash into msgParts[1]: {f0}");
        assert_eq!(hashes[0]["value"], "cf23df2207d99a74fbe169e3eba035e633b65d9471040e82f0eb3e1b88ba828b");
        assert!(r_pp.parsed_samples[1]["email"].get("files").is_none(), "body-only email must not emit fake file");

        // Blocker 1 (P0-4): `merge_shard_irs` MUST retain non-Base-Event `fallback_other` alongside explicit branches!
        let mut shard_a = ir_pp.clone();
        shard_a.router.discriminator_path = Some(vec!["kind".to_string()]);
        shard_a.router.branches[0].name = "branch_exec".to_string();
        shard_a.router.branches[0].match_values = vec!["exec".to_string()];
        let mut shard_b = ir_pp.clone();
        shard_b.router.discriminator_path = Some(vec!["kind".to_string()]);
        shard_b.router.branches[0].name = "branch_other".to_string();
        shard_b.router.branches[0].match_values.clear();
        shard_b.router.branches[0].match_conditions.clear();
        let merged = crate::ir::merge_sharded_irs(&[shard_a, shard_b])
            .expect("merge shards");
        assert_eq!(merged.router.branches.len(), 2, "must retain fallback_other alongside explicit branch");
        assert!(!merged.router.branches[1].has_match_criteria(), "last branch must be unguarded catch-all");
    }

    #[test]
    fn layer2_cross_standard_vocabulary_maps_cef_leef_elff_and_guards_shapes() {
        use super::bind_remaining_from_ocsf_contract;
        use crate::ir::{
            ActivityRule, BranchSpec, FieldBinding, FramingSpec, OcsfParserIr, RouterSpec,
            TransformOp,
        };
        use crate::types::{DetectedFormat, EnvelopeKind};
        use std::collections::BTreeMap;

        let contract = OcsfContract::global();
        let make_branch = |class_uid: u32, class_name: &str| BranchSpec {
            name: format!("test_{class_uid}"),
            match_values: Vec::new(),
            match_conditions: Vec::new(),
            class_uid,
            class_name: class_name.to_string(),
            category_uid: 4,
            category_name: "Network Activity".to_string(),
            activity: ActivityRule::Constant {
                activity_id: 99,
                activity_name: "Other".to_string(),
            },
            time: None,
            status: None,
            severity_source: None,
            bindings: Vec::new(),
            explicit_profiles: Vec::new(),
        };
        let has_target = |b: &BranchSpec, target: &str| {
            b.bindings.iter().any(|fb| fb.target_path == target)
        };

        // 1. CEF fields on OCSF 4002 (`dhost`, `suser`, `requestClientApplication`, `in`, `out`)
        //    with an existing Layer-1 `src_endpoint.ip` binding that MUST NOT be overwritten,
        //    plus external domains in `dvchost` that MUST be rejected (`SEM001` guard).
        let cef_samples = vec![
            r#"{"timestamp":"2026-11-28T15:00:00Z","existing_src":"10.24.10.1","src":"10.24.10.42","dhost":"api.github.example.net","suser":"alice","requestClientApplication":"Mozilla/5.0 Chrome/126.0","in":48210,"out":1840,"dvchost":"api.github.com"}"#.to_string(),
            r#"{"timestamp":"2026-11-28T15:01:00Z","existing_src":"10.24.14.1","src":"10.24.14.66","dhost":"login.evil.example.net","suser":"bob","requestClientApplication":"Mozilla/5.0 Edg/126.0","in":1420,"out":920,"dvchost":"evil.attacker.org"}"#.to_string(),
        ];
        let p_cef = profile_samples(&cef_samples);
        let mut cef_branch = make_branch(4002, "HTTP Activity");
        let l1_src_transform = TransformOp::IpGuard {
            input: Box::new(TransformOp::Path {
                segments: vec!["existing_src".to_string()],
            }),
        };
        cef_branch.bindings.push(FieldBinding {
            target_path: "src_endpoint.ip".to_string(),
            transform: l1_src_transform.clone(),
            omit_if_empty: true,
        });
        bind_remaining_from_ocsf_contract(contract, &p_cef.sub_clusters[0], &mut cef_branch);

        let src_bindings: Vec<&FieldBinding> = cef_branch
            .bindings
            .iter()
            .filter(|b| b.target_path == "src_endpoint.ip")
            .collect();
        assert_eq!(src_bindings.len(), 1, "Layer-2 must not duplicate Layer-1 src_endpoint.ip");
        assert_eq!(src_bindings[0].transform, l1_src_transform, "Layer-1 binding must stay intact");
        assert!(has_target(&cef_branch, "dst_endpoint.hostname"), "CEF dhost -> dst_endpoint.hostname");
        assert!(has_target(&cef_branch, "actor.user.name"), "CEF suser -> actor.user.name");
        assert!(
            has_target(&cef_branch, "http_request.user_agent"),
            "CEF requestClientApplication -> http_request.user_agent"
        );
        assert!(has_target(&cef_branch, "traffic.bytes_in"), "CEF in -> traffic.bytes_in");
        assert!(has_target(&cef_branch, "traffic.bytes_out"), "CEF out -> traffic.bytes_out");
        assert!(
            !has_target(&cef_branch, "device.hostname"),
            "external domains in dvchost must NOT bind device.hostname (SEM001 guard)"
        );

        // 2. LEEF fields on OCSF 4002 (`usrName`, `srcPostNAT`, `srcBytes`, `dstBytes`, `reqmethod`, `respcode`)
        let leef_samples = vec![
            r#"{"timestamp":"2026-11-28T15:00:00Z","usrName":"alice@corp.example.com","srcPostNAT":"198.51.100.2","srcBytes":1840,"dstBytes":48210,"reqmethod":"GET","respcode":200}"#.to_string(),
            r#"{"timestamp":"2026-11-28T15:01:00Z","usrName":"bob@corp.example.com","srcPostNAT":"198.51.100.3","srcBytes":920,"dstBytes":1420,"reqmethod":"POST","respcode":403}"#.to_string(),
        ];
        let p_leef = profile_samples(&leef_samples);
        let mut leef_branch = make_branch(4002, "HTTP Activity");
        bind_remaining_from_ocsf_contract(contract, &p_leef.sub_clusters[0], &mut leef_branch);

        assert!(has_target(&leef_branch, "actor.user.email_addr"), "LEEF usrName -> actor.user.email_addr");
        assert!(has_target(&leef_branch, "proxy_endpoint.ip"), "LEEF srcPostNAT -> proxy_endpoint.ip");
        assert!(has_target(&leef_branch, "traffic.bytes_out"), "LEEF srcBytes -> traffic.bytes_out");
        assert!(has_target(&leef_branch, "traffic.bytes_in"), "LEEF dstBytes -> traffic.bytes_in");
        assert!(has_target(&leef_branch, "http_request.http_method"), "LEEF reqmethod -> http_request.http_method");
        assert!(has_target(&leef_branch, "http_response.code"), "LEEF respcode -> http_response.code");
        assert!(leef_branch.explicit_profiles.iter().any(|p| p == "network_proxy"));
        assert!(leef_branch.explicit_profiles.iter().any(|p| p == "host"));

        // 3. W3C ELFF hyphenated & parenthesized keys on OCSF 4002 (`c-ip`, `s-ip`, `cs-method`,
        //    `cs-host`, `cs-uri-stem`, `sc-status`, `cs(User-Agent)`, `time-taken`) verified end-to-end.
        let elff_samples = vec![
            r#"{"timestamp":"2026-11-28T15:00:00Z","c-ip":"10.24.10.42","s-ip":"198.51.100.200","cs-method":"GET","cs-host":"api.github.example.net","cs-uri-stem":"/repos/acme/siem","sc-status":200,"cs(User-Agent)":"Mozilla/5.0 Chrome/126.0","time-taken":142}"#.to_string(),
            r#"{"timestamp":"2026-11-28T15:01:00Z","c-ip":"10.24.14.66","s-ip":"203.0.113.88","cs-method":"POST","cs-host":"login.evil.example.net","cs-uri-stem":"/oauth2/signin","sc-status":403,"cs(User-Agent)":"Mozilla/5.0 Edg/126.0","time-taken":38}"#.to_string(),
        ];
        let p_elff = profile_samples(&elff_samples);
        let mut elff_branch = make_branch(4002, "HTTP Activity");
        let mut method_cases = BTreeMap::new();
        method_cases.insert("get".to_string(), (3, "Get".to_string()));
        method_cases.insert("post".to_string(), (6, "Post".to_string()));
        elff_branch.activity = ActivityRule::Mapped {
            source: TransformOp::Path {
                segments: vec!["cs-method".to_string()],
            },
            cases: method_cases,
            default_id: 99,
            default_name: "Other".to_string(),
        };
        elff_branch.time = Some(TransformOp::ParseTimestamp {
            input: Box::new(TransformOp::Path {
                segments: vec!["timestamp".to_string()],
            }),
            format_hint: None,
        });
        bind_remaining_from_ocsf_contract(contract, &p_elff.sub_clusters[0], &mut elff_branch);

        assert!(has_target(&elff_branch, "src_endpoint.ip"), "ELFF c-ip -> src_endpoint.ip");
        assert!(has_target(&elff_branch, "dst_endpoint.ip"), "ELFF s-ip -> dst_endpoint.ip");
        assert!(has_target(&elff_branch, "http_request.http_method"), "ELFF cs-method -> http_request.http_method");
        assert!(has_target(&elff_branch, "http_request.url.hostname"), "ELFF cs-host -> http_request.url.hostname");
        assert!(has_target(&elff_branch, "http_request.url.path"), "ELFF cs-uri-stem -> http_request.url.path");
        assert!(has_target(&elff_branch, "http_response.code"), "ELFF sc-status -> http_response.code");
        assert!(has_target(&elff_branch, "http_request.user_agent"), "ELFF cs(User-Agent) -> http_request.user_agent");
        assert!(has_target(&elff_branch, "duration"), "ELFF time-taken -> duration");

        let elff_ir = OcsfParserIr {
            parser_name: "w3c_elff_layer2_test".to_string(),
            source_type: "w3c_elff_layer2_test".to_string(),
            vendor_name: "Example".to_string(),
            product_name: "WebProxy".to_string(),
            ocsf_version: contract.version().to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![elff_branch],
            },
            golden_samples: Vec::new(),
        };
        let elff_vrl = compile_ir_to_vrl(&elff_ir).expect("compile W3C ELFF Layer-2 VRL");
        let elff_report = verify_parser(&p_elff, &elff_ir, &elff_vrl, &elff_samples);
        assert!(
            elff_report.passed,
            "W3C ELFF Layer-2 parser failed 5-gate verification: {:?}",
            elff_report.errors
        );
        let e0 = &elff_report.parsed_samples[0];
        assert_eq!(e0["src_endpoint"]["ip"], "10.24.10.42");
        assert_eq!(e0["dst_endpoint"]["ip"], "198.51.100.200");
        assert_eq!(e0["http_request"]["http_method"], "GET");
        assert_eq!(e0["http_request"]["url"]["hostname"], "api.github.example.net");
        assert_eq!(e0["http_request"]["url"]["path"], "/repos/acme/siem");
        assert_eq!(e0["http_request"]["user_agent"], "Mozilla/5.0 Chrome/126.0");
        assert_eq!(e0["http_response"]["code"], 200);
        assert_eq!(e0["duration"], 142);

        // 4. OCSF 4001 Network Activity + domain synonym boost (`ssl.*` -> `tls.*`)
        let net_samples = vec![
            r#"{"timestamp":"2026-11-28T15:00:00Z","c-ip":"10.24.10.42","s-ip":"198.51.100.200","srcPostNAT":"198.51.100.2","in":4096,"out":1024,"ssl":{"version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384","server_name":"api.example.com"}}"#.to_string(),
            r#"{"timestamp":"2026-11-28T15:01:00Z","c-ip":"10.24.14.66","s-ip":"203.0.113.88","srcPostNAT":"198.51.100.3","in":2048,"out":512,"ssl":{"version":"TLSv1.2","cipher":"TLS_CHACHA20_POLY1305_SHA256","server_name":"cdn.example.net"}}"#.to_string(),
        ];
        let p_net = profile_samples(&net_samples);
        let mut net_branch = make_branch(4001, "Network Activity");
        bind_remaining_from_ocsf_contract(contract, &p_net.sub_clusters[0], &mut net_branch);

        assert!(has_target(&net_branch, "src_endpoint.ip"));
        assert!(has_target(&net_branch, "dst_endpoint.ip"));
        assert!(has_target(&net_branch, "proxy_endpoint.ip"));
        assert!(has_target(&net_branch, "traffic.bytes_in"));
        assert!(has_target(&net_branch, "traffic.bytes_out"));
        assert!(has_target(&net_branch, "tls.version"), "domain synonym ssl.version -> tls.version");
        assert!(has_target(&net_branch, "tls.cipher"), "domain synonym ssl.cipher -> tls.cipher");
        assert!(has_target(&net_branch, "tls.sni"), "domain synonym ssl.server_name -> tls.sni");

        // 5. Type & empirical shape mismatch rejections (non-IP in `s_ip`, external domains in
        //    `dvchost`, non-HTTP-status in `respcode`, non-HTTP-method in `cs-method`, non-int
        //    strings in `in`/`out`/`time-taken`).
        let bad_samples = vec![
            r#"{"timestamp":"2026-11-28T15:00:00Z","s_ip":"not-an-ip","dvchost":"api.github.com","respcode":"Allowed","cs-method":"BLOCKED","in":"inbound","out":"outbound","time-taken":"fast"}"#.to_string(),
            r#"{"timestamp":"2026-11-28T15:01:00Z","s_ip":"gateway-east","dvchost":"evil.attacker.org","respcode":"Blocked","cs-method":"ALLOWED","in":"ingress","out":"egress","time-taken":"slow"}"#.to_string(),
        ];
        let p_bad = profile_samples(&bad_samples);
        let mut bad_branch = make_branch(4002, "HTTP Activity");
        bind_remaining_from_ocsf_contract(contract, &p_bad.sub_clusters[0], &mut bad_branch);

        assert!(!has_target(&bad_branch, "dst_endpoint.ip"), "non-IP s_ip must be rejected");
        assert!(!has_target(&bad_branch, "proxy_endpoint.ip"), "non-IP s_ip must be rejected");
        assert!(!has_target(&bad_branch, "device.hostname"), "external domains in dvchost must be rejected");
        assert!(!has_target(&bad_branch, "http_response.code"), "non-HTTP-status respcode must be rejected");
        assert!(!has_target(&bad_branch, "http_request.http_method"), "non-HTTP-method cs-method must be rejected");
        assert!(!has_target(&bad_branch, "traffic.bytes_in"), "non-int in must be rejected");
        assert!(!has_target(&bad_branch, "traffic.bytes_out"), "non-int out must be rejected");
        assert!(!has_target(&bad_branch, "duration"), "non-int time-taken must be rejected");
    }
}

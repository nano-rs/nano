// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tier-0 Real-Time In-Flight Detection Evaluator & 2-Tier Rule Classifier (NAN-6002).
//!
//! - [`DetectionTier`]: classifies any nPL rule (`OptimizedNplPlan` / nPL string + threshold) into:
//!   - [`DetectionTier::Tier0Realtime`]: stateless single-event filters (`threshold <= 1` and no
//!     stateful/aggregation/rarity/join pipe stages) evaluated in-flight on arrival in microseconds,
//!     **100% immune to late-arriving logs** regardless of `event_time_ms` age.
//!   - [`DetectionTier::Tier1Scheduled`]: stateful, threshold (`> 1`), aggregation, windowing,
//!     rarity, prevalence, or join rules evaluated by the scheduled Tier-1 runner (with 72-hour
//!     late-arrival back-checks).
//! - [`Tier0DetectionEngine`]: lock-free [`ArcSwap<CompiledRuleIndex>`] rule index bucketed by
//!   `Option<u32>` (`Some(class_uid)` extracted from `FilterExpr` + wildcard `None`) using
//!   zero-drift [`CompiledFilter::compile`]. Supports `< 1 ms` atomic rule hot-swaps with bad-rule
//!   isolation and atomic evaluation telemetry.

use crate::query::compat::{
    canonical_number_string, extract_array_elems_owned, extract_json_leaf_strings,
    json_value_to_canonical_string, CompatAdapter, ValueTransform,
};
use crate::query::filter_eval::{
    split_array_bracket_path, CompiledFilterNode, CompiledOp,
};
use crate::query::npl::{
    is_ip_field, optimize_plan, parse_and_optimize, parse_ip_cidr, parse_npl, CiCompiledFilter,
    CiFilterNode, CiOp, EvalExpr, NplPlan, OptimizedNplPlan, PipeStage,
};
use crate::types::{CmpOp, FilterExpr, OcsfRecord, OcsfVersion};
use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::{anyhow, Result};
use arc_swap::ArcSwap;
use regex_syntax::hir::{self, literal, Hir, HirKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use xxhash_rust::xxh3::xxh3_64;

/// Zero-allocation (<=128B ASCII) case-insensitive XXH3-64 hash for `BucketPrefilter` exact maps.
#[inline]
fn xxh3_64_ci(val: &str) -> u64 {
    if val.is_ascii() {
        if val.len() <= 128 {
            let mut buf = [0u8; 128];
            for (dst, &b) in buf.iter_mut().zip(val.as_bytes().iter()) {
                *dst = b.to_ascii_lowercase();
            }
            return xxh3_64(&buf[..val.len()]);
        }
        return xxh3_64(val.to_ascii_lowercase().as_bytes());
    }
    xxh3_64(val.to_lowercase().as_bytes())
}

/// OCSF `class_uid` for Detection Findings (never re-evaluated by Tier-0 rules to prevent loops).
pub const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;
/// Default bounded ring buffer capacity for in-flight Tier-0 signals.
pub const DEFAULT_TIER0_SIGNAL_RING_CAPACITY: usize = 16_384;
/// Default page size returned by `GET /internal/detections/tier0/signals`.
pub const DEFAULT_TIER0_DRAIN_LIMIT: usize = 500;
/// Hard ceiling on signals returned in a single drain call.
pub const MAX_TIER0_DRAIN_LIMIT: usize = 2_000;
/// Default per-`(tenant, rule)` Tier-0 signal rate cap per 60-second sliding window (`NAN-6091`).
/// Set env `NANO_TIER0_MAX_SIGNALS_PER_RULE_PER_MIN=0` to disable throttling.
pub const DEFAULT_TIER0_MAX_SIGNALS_PER_RULE_PER_MIN: u64 = 600;
/// Default maximum `(tenant, rule)` pairs tracked simultaneously by [`Tier0RuleFloodBreaker`].
pub const DEFAULT_TIER0_MAX_TRACKED_RULES: usize = 4096;
/// Sliding window duration in seconds for [`Tier0RuleFloodBreaker`].
pub const TIER0_BREAKER_WINDOW_SECS: u64 = 60;
/// Maximum rule identifiers reported in [`Tier0BreakerMetrics::throttled_rules`].
pub const TIER0_BREAKER_MAX_REPORTED_RULES: usize = 20;

/// Execution tier assigned to a detection rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DetectionTier {
    /// Stateless single-event filter evaluated in-flight at ingest (immune to late arrivals).
    Tier0Realtime,
    /// Stateful, threshold, aggregation, windowing, rarity, or join rule evaluated on schedule.
    Tier1Scheduled,
}

/// Classify an already-optimized nPL plan and match threshold into Tier-0 vs Tier-1.
///
/// Stateless single-event filter and piped-transform rules (`| where`, `| eval`, `| risk`,
/// `| rename`, `| table` / `| fields`, with `threshold <= 1` and no `Stats` / `Timechart` /
/// `Eventstats` / `Join` / `AsofJoin` / `Top` / `Rare` / `Prevalence` / `Dedup` / `Sort` /
/// `Head` stages) classify as [`DetectionTier::Tier0Realtime`] (NAN-6073).
/// Everything else classifies as [`DetectionTier::Tier1Scheduled`].
pub fn classify_plan_tier(plan: &OptimizedNplPlan, threshold: u64) -> DetectionTier {
    if threshold > 1 {
        return DetectionTier::Tier1Scheduled;
    }

    let has_stateful_stage = plan.stages.iter().any(|stage| {
        matches!(
            stage,
            PipeStage::Stats { .. }
                | PipeStage::Timechart { .. }
                | PipeStage::Eventstats { .. }
                | PipeStage::Join { .. }
                | PipeStage::AsofJoin { .. }
                | PipeStage::Top { .. }
                | PipeStage::Rare { .. }
                | PipeStage::Prevalence { .. }
                | PipeStage::Dedup { .. }
                | PipeStage::Sort(_)
                | PipeStage::Head(_)
        )
    });

    if has_stateful_stage {
        DetectionTier::Tier1Scheduled
    } else {
        DetectionTier::Tier0Realtime
    }
}

/// Legacy (UDM-style) field name -> OCSF path for real-time rules (R2 parity C10). The API
/// pushes Tier-0 rules as raw text and the scheduled path resolves these names in the search
/// service, so without this a real-time rule written as `src_ip=...` never fired while the same
/// rule scheduled did. Mirrors `map_udm_to_ocsf_field` in nanosiem-search/src/nano_ocsf/fields.rs,
/// except `action` and `time`, which are native OCSF fields and stay as written.
///
/// R3-a4-7: `status_code` is a native OCSF attribute too (the event source's status code, for
/// example a Windows `0xC000006A`), so it is not a plain alias any more: see
/// [`legacy_alias_candidates`], which keeps the real field and adds the HTTP status.
/// Every legacy name [`legacy_alias_to_ocsf`] maps (for the drift test in nanosiem-search).
pub const LEGACY_ALIAS_KEYS: &[&str] = &[
    "src_ip",
    "dest_ip",
    "dst_ip",
    "src_port",
    "dest_port",
    "dst_port",
    "src_host",
    "dvc",
    "host",
    "hostname",
    "dest_host",
    "dst_host",
    "dest_user",
    "target_user",
    "command_line",
    "cmd_line",
    "cmdline",
    "process_name",
    "process_id",
    "pid",
    "process_path",
    "process_guid",
    "parent_process_name",
    "parent_process_id",
    "ppid",
    "parent_command_line",
    "file_path",
    "file_name",
    "url",
    "uri_path",
    "url_path",
    "url_domain",
    "http_host",
    "http_method",
    "http_user_agent",
    "user_agent",
    "http_status",
    "dns_query",
    "protocol",
    "bytes_in",
    "bytes_out",
    "prevalence_dest_ip",
    "prevalence_dest_domain",
    "prevalence_process_hash",
    "sourcetype",
    "_raw",
];

/// Legacy names that resolve to more than one OCSF path, in order (R3-a4-7). Filters match any
/// of them (all of them for a negated comparison); eval reads the first non-empty one. The
/// search adapter resolves the same names through this function, so every path agrees.
///
/// - `user` / `src_user` / `username`: the account is `user.name` on Authentication (3002) and
///   Authorize Session (3003) and the actor elsewhere.
/// - `domain`: DNS `query.hostname` or HTTP `http_request.url.hostname`.
/// - `status_code`: a native OCSF attribute, so the real field is never hidden; the legacy HTTP
///   meaning (`http_response.code`) is matched too.
/// - `prevalence_dest_ip` / `prevalence_dest_domain` / `prevalence_process_hash`: ClickHouse
///   scalar prevalence column aliases mapped to `nano-spool`'s stamped names (`prevalence_dst_ip`,
///   `prevalence_domain`, `prevalence_file_hash`) while still matching records stamped with the
///   ClickHouse column name directly.
pub fn legacy_alias_candidates(field: &str, class_hint: Option<u32>) -> Option<Vec<&'static str>> {
    let trimmed = field.trim();
    let lower_owned;
    let key = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        lower_owned = trimmed.to_ascii_lowercase();
        lower_owned.as_str()
    } else {
        trimmed
    };
    Some(match key {
        // Empirical RC-1: UI rows display `_id` (UUIDv8) as `id`, while cloud/K8s parsers store
        // vendor-native event IDs in `metadata.uid`. Match BOTH on `id` / `_id` filters.
        "id" | "_id" => vec!["_id", "metadata.uid"],
        // Empirical RC-4: OCSF native top-level `action` must NOT be hijacked by UDM `activity_name`;
        // match native `action` first while preserving legacy UDM `action` -> `activity_name`.
        "action" => vec!["action", "activity_name"],
        "user" | "src_user" | "username" => match class_hint {
            Some(3002 | 3003) => vec!["user.name"],
            Some(1007) => vec!["actor.user.name"],
            _ => vec!["actor.user.name", "user.name"],
        },
        "domain" => match class_hint {
            Some(4003) => vec!["query.hostname"],
            Some(4002) => vec!["http_request.url.hostname"],
            _ => vec!["query.hostname", "http_request.url.hostname"],
        },
        // Class-split parent process aliases (12 endpoint/EDR parsers write launcher to
        // `actor.process.*` while canonical OCSF also uses `process.parent_process.*` /
        // `actor.process.parent_process.*`).
        "parent_process_name" => vec![
            "process.parent_process.name",
            "actor.process.name",
            "actor.process.parent_process.name",
        ],
        "parent_command_line" => vec![
            "process.parent_process.cmd_line",
            "actor.process.cmd_line",
            "actor.process.parent_process.cmd_line",
        ],
        "parent_process_id" | "ppid" => vec![
            "process.parent_process.pid",
            "actor.process.pid",
            "actor.process.parent_process.pid",
        ],
        // Class-split process / endpoint / URL aliases across OCSF classes (e.g. File 1001 /
        // Network 4001 put initiating process under `actor.process.*` while Process 1007 uses
        // `process.*`).
        "process_name" => vec!["process.name", "actor.process.name"],
        "command_line" | "cmd_line" | "cmdline" => vec!["process.cmd_line", "actor.process.cmd_line"],
        "process_id" | "pid" => vec!["process.pid", "actor.process.pid"],
        "process_path" => vec!["process.file.path", "actor.process.file.path"],
        "process_guid" => vec!["process.uid", "actor.process.uid"],
        "process_hash" => vec!["process.file.hashes.value", "actor.process.file.hashes.value"],
        "src_host" => vec!["device.hostname", "src_endpoint.hostname"],
        "url" => vec!["http_request.url.url_string", "url.url_string"],
        "status_code" => vec!["status_code", "http_response.code"],
        "prevalence_dest_ip" => vec!["prevalence_dst_ip", "prevalence_dest_ip"],
        "prevalence_dest_domain" => vec!["prevalence_domain", "prevalence_dest_domain"],
        "prevalence_process_hash" => vec!["prevalence_file_hash", "prevalence_process_hash"],
        _ => return None,
    })
}

/// The eval form of a legacy name: one path, or `coalesce(...)` over its candidates.
pub fn legacy_eval_field(field: &str, class_hint: Option<u32>) -> Option<EvalExpr> {
    if let Some(paths) = legacy_alias_candidates(field, class_hint) {
        return Some(if paths.len() == 1 {
            EvalExpr::Field(paths[0].to_string())
        } else {
            EvalExpr::FuncCall {
                name: "coalesce".to_string(),
                args: paths.into_iter().map(|p| EvalExpr::Field(p.to_string())).collect(),
            }
        });
    }
    let t = field.trim();
    if let Some(rest) = t.strip_prefix("ext.") {
        return Some(EvalExpr::Field(format!("unmapped.{rest}")));
    }
    legacy_alias_to_ocsf(t).map(|p| EvalExpr::Field(p.to_string()))
}

pub fn legacy_alias_to_ocsf(field: &str) -> Option<&'static str> {
    let trimmed = field.trim();
    let lower_owned;
    let key = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        lower_owned = trimmed.to_ascii_lowercase();
        lower_owned.as_str()
    } else {
        trimmed
    };
    Some(match key {
        "src_ip" => "src_endpoint.ip",
        "dest_ip" | "dst_ip" => "dst_endpoint.ip",
        "src_port" => "src_endpoint.port",
        "dest_port" | "dst_port" => "dst_endpoint.port",
        "src_host" | "dvc" | "host" | "hostname" => "device.hostname",
        "dest_host" | "dst_host" => "dst_endpoint.hostname",
        "dest_user" | "target_user" => "user.name",
        "command_line" | "cmd_line" | "cmdline" => "process.cmd_line",
        "process_name" => "process.name",
        "process_id" | "pid" => "process.pid",
        "process_path" => "process.file.path",
        "process_guid" => "process.uid",
        "process_hash" => "process.file.hashes.value",
        "parent_process_name" => "process.parent_process.name",
        "parent_process_id" | "ppid" => "process.parent_process.pid",
        "parent_command_line" => "process.parent_process.cmd_line",
        "file_path" => "file.path",
        "file_name" => "file.name",
        "url" => "http_request.url.url_string",
        "uri_path" | "url_path" => "http_request.url.path",
        "url_domain" | "http_host" => "http_request.url.hostname",
        "http_method" => "http_request.http_method",
        "http_user_agent" | "user_agent" => "http_request.user_agent",
        "http_status" => "http_response.code",
        "dns_query" => "query.hostname",
        "protocol" => "connection_info.protocol_name",
        "bytes_in" => "traffic.bytes_in",
        "bytes_out" => "traffic.bytes_out",
        "prevalence_dest_ip" => "prevalence_dst_ip",
        "prevalence_dest_domain" => "prevalence_domain",
        "prevalence_process_hash" => "prevalence_file_hash",
        "sourcetype" => "source_type",
        "_raw" => "raw_data",
        _ => return None,
    })
}

fn resolve_legacy_filter_aliases(
    expr: FilterExpr,
    class_hint: Option<u32>,
    defined: &HashSet<String>,
) -> FilterExpr {
    match expr {
        FilterExpr::Compare { field, op, value } if defined.contains(field.trim()) => {
            FilterExpr::Compare { field, op, value }
        }
        FilterExpr::Compare { field, op, value } => {
            let f = field.trim();
            if let Some(paths) = legacy_alias_candidates(f, class_hint) {
                let mut parts: Vec<FilterExpr> = paths
                    .into_iter()
                    .map(|p| FilterExpr::Compare {
                        field: p.to_string(),
                        op: op.clone(),
                        value: value.clone(),
                    })
                    .collect();
                if parts.len() == 1 {
                    return parts.pop().expect("one part");
                }
                // A negated comparison must hold on every candidate (the search adapter does the
                // same, so `user!=x` agrees in every path).
                return if matches!(op, CmpOp::Neq) {
                    FilterExpr::And(parts)
                } else {
                    FilterExpr::Or(parts)
                };
            }
            if let Some(rest) = f.strip_prefix("ext.") {
                return FilterExpr::Compare { field: format!("unmapped.{rest}"), op, value };
            }
            match legacy_alias_to_ocsf(f) {
                Some(ocsf) => FilterExpr::Compare { field: ocsf.to_string(), op, value },
                None => FilterExpr::Compare { field, op, value },
            }
        }
        FilterExpr::InSet { field, values } if defined.contains(field.trim()) => {
            FilterExpr::InSet { field, values }
        }
        FilterExpr::InSet { field, values } => {
            let f = field.trim();
            if let Some(paths) = legacy_alias_candidates(f, class_hint) {
                let mut parts: Vec<FilterExpr> = paths
                    .into_iter()
                    .map(|p| FilterExpr::InSet {
                        field: p.to_string(),
                        values: std::sync::Arc::clone(&values),
                    })
                    .collect();
                if parts.len() == 1 {
                    return parts.pop().expect("one part");
                }
                return FilterExpr::Or(parts);
            }
            if let Some(rest) = f.strip_prefix("ext.") {
                return FilterExpr::InSet {
                    field: format!("unmapped.{rest}"),
                    values,
                };
            }
            match legacy_alias_to_ocsf(f) {
                Some(ocsf) => FilterExpr::InSet {
                    field: ocsf.to_string(),
                    values,
                },
                None => FilterExpr::InSet { field, values },
            }
        }
        FilterExpr::And(cs) => FilterExpr::And(
            cs.into_iter().map(|c| resolve_legacy_filter_aliases(c, class_hint, defined)).collect(),
        ),
        FilterExpr::Or(cs) => FilterExpr::Or(
            cs.into_iter().map(|c| resolve_legacy_filter_aliases(c, class_hint, defined)).collect(),
        ),
        FilterExpr::Not(inner) => {
            FilterExpr::Not(Box::new(resolve_legacy_filter_aliases(*inner, class_hint, defined)))
        }
        other => other,
    }
}

/// Resolve legacy field names inside an eval expression (R2 review P1-9: function-style
/// `| where` and `| eval` are lowered to Eval stages, which the filter pass never saw).
/// `user` becomes `coalesce(actor.user.name, user.name)` when the rule has no class.
fn resolve_legacy_eval_aliases(
    expr: &mut EvalExpr,
    class_hint: Option<u32>,
    defined: &HashSet<String>,
) {
    match expr {
        EvalExpr::Field(f) if defined.contains(f.trim()) => {}
        EvalExpr::Field(f) => {
            if let Some(resolved) = legacy_eval_field(f, class_hint) {
                *expr = resolved;
            }
        }
        EvalExpr::FuncCall { args, .. } => {
            for a in args {
                resolve_legacy_eval_aliases(a, class_hint, defined);
            }
        }
        EvalExpr::Unary { expr: inner, .. } => resolve_legacy_eval_aliases(inner, class_hint, defined),
        EvalExpr::Binary { left, right, .. } => {
            resolve_legacy_eval_aliases(left, class_hint, defined);
            resolve_legacy_eval_aliases(right, class_hint, defined);
        }
        EvalExpr::StrLit(_) | EvalExpr::NumLit(_) | EvalExpr::BoolLit(_) => {}
    }
}

/// Resolve legacy field names in a real-time rule's search, `where` filters and eval
/// expressions (R2 C10). Eval targets and `__nano_where_*` columns are left alone.
pub fn resolve_legacy_field_aliases(mut plan: NplPlan) -> NplPlan {
    let class_hint = extract_class_uid_hint(&plan.search);
    // Names an earlier stage defined (rename targets, eval outputs, stats outputs) are the
    // query's own columns and are never rewritten: `rename device.hostname as host | where
    // host="x"` means the renamed column, not the legacy alias `host` (round 3 #8).
    let mut defined: HashSet<String> = HashSet::new();
    plan.search = resolve_legacy_filter_aliases(plan.search, class_hint, &defined);
    for st in &mut plan.stages {
        match st {
            PipeStage::Where(expr) => {
                let taken = std::mem::replace(expr, FilterExpr::True);
                *expr = resolve_legacy_filter_aliases(taken, class_hint, &defined);
            }
            PipeStage::Eval { expr, .. } => resolve_legacy_eval_aliases(expr, class_hint, &defined),
            _ => {}
        }
        match st {
            PipeStage::Rename(pairs) => defined.extend(pairs.iter().map(|(_, to)| to.clone())),
            PipeStage::Eval { target, .. } => {
                defined.insert(target.clone());
            }
            PipeStage::Stats { aggs, by }
            | PipeStage::Timechart { aggs, by, .. }
            | PipeStage::Eventstats { aggs, by } => {
                defined.extend(by.iter().cloned());
                defined.extend(aggs.iter().map(|a| a.alias.clone()));
            }
            _ => {}
        }
    }
    plan
}

/// Parse, optimize, and classify an nPL query string + threshold into Tier-0 vs Tier-1.
pub fn classify_npl_tier(npl_query: &str, threshold: u64) -> Result<DetectionTier> {
    let plan = parse_and_optimize(npl_query)?;
    Ok(classify_plan_tier(&plan, threshold))
}

/// Extract a sound `class_uid` equality routing hint from a [`FilterExpr`].
///
/// Returns `Some(uid)` only when every matching record is guaranteed to have `class_uid == uid`;
/// returns `None` (wildcard bucket) when the filter spans multiple classes or does not constrain
/// `class_uid`.
pub fn extract_class_uid_hint(expr: &FilterExpr) -> Option<u32> {
    match expr {
        FilterExpr::Compare {
            field,
            op: CmpOp::Eq,
            value,
        } if field == "class_uid" || field == "_class_uid" => value.trim().parse::<u32>().ok(),
        FilterExpr::And(children) => children.iter().find_map(extract_class_uid_hint),
        FilterExpr::Or(children) => {
            if children.is_empty() {
                return None;
            }
            let first = extract_class_uid_hint(&children[0])?;
            if children[1..]
                .iter()
                .all(|child| extract_class_uid_hint(child) == Some(first))
            {
                Some(first)
            } else {
                None
            }
        }
        FilterExpr::Not(_)
        | FilterExpr::Compare { .. }
        | FilterExpr::InSet { .. }
        | FilterExpr::ArrayElemMatch { .. }
        | FilterExpr::Keyword(_)
        | FilterExpr::True => None,
    }
}

fn default_true() -> bool {
    true
}

/// Declarative specification for a Tier-0 in-flight detection rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier0RuleSpec {
    /// Compact numeric rule ID (matches [`OcsfRecord::matched_rule_ids`]).
    pub rule_id: u32,
    /// Optional external string / UUID identifier (e.g. PostgreSQL `detection_rules.id`).
    #[serde(default)]
    pub rule_uid: String,
    /// Human-readable rule name.
    pub name: String,
    /// Optional tenant scope; `None` matches all tenants.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Stateless nPL filter query string.
    pub npl_query: String,
    /// Optional explicit `class_uid` routing hint (auto-extracted from `FilterExpr` when `None`).
    #[serde(default)]
    pub class_uid_hint: Option<u32>,
    /// Rule severity label (e.g. `"critical"`, `"high"`, `"medium"`, `"low"`, `"informational"`).
    #[serde(default)]
    pub severity: String,
    /// Whether this rule is active (disabled rules are skipped cleanly during load).
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Stateless per-event pipe stage compiled into a [`CompiledTier0Rule`] (NAN-6073).
///
/// Only executed AFTER the fast SIMD `BucketPrefilter` and `scan_filter` match a record, so
/// non-matching events pay zero per-event allocation or expression-evaluation overhead.
#[derive(Debug, Clone)]
pub enum CompiledTier0Stage {
    Eval { target: String, expr: EvalExpr },
    Where(CiCompiledFilter),
    Rename(Vec<(String, String)>),
}

/// Single compiled Tier-0 rule stored inside [`CompiledRuleIndex`].
#[derive(Debug, Clone)]
pub struct CompiledTier0Rule {
    pub rule_id: u32,
    pub rule_uid: String,
    pub name: String,
    pub tenant_id: Option<String>,
    pub class_uid_hint: Option<u32>,
    pub severity: String,
    pub filter: CiCompiledFilter,
    /// Stateless per-event post-filter stages (`| eval`, `| risk`, post-eval `| where`, `| rename`).
    pub post_stages: Vec<CompiledTier0Stage>,
}

impl CompiledTier0Rule {
    /// Evaluate this compiled rule against a single in-flight [`OcsfRecord`].
    ///
    /// Uses zero-drift [`CompiledFilter`] semantics with `ocsf-compat` (`1.8/1.9 <-> 2.0+`)
    /// resolution, dotted array-leaf traversal (`file.hashes.value`, `observables.value`,
    /// `enrichments.value`), and direct [`OcsfRecord`] envelope field fallback (`class_uid`,
    /// `source_type`, `source_type_id`, `event_time_ms`, `ingest_time_ms`, `ocsf_version`).
    /// Never gates on `event_time_ms` age, so late-arriving logs match identically to real-time logs.
    #[inline]
    pub fn matches_record(&self, record: &OcsfRecord) -> bool {
        self.evaluate_record(record).is_some()
    }

    /// Evaluate this compiled rule against `record`, returning `None` on non-match or
    /// `Some(computed_fields)` on match.
    ///
    /// Fast path (`post_stages.is_empty()`): zero allocations and identical latency to a pure filter.
    /// Stateless piped path (`| eval`, `| risk`, post-eval `| where`, `| rename`): evaluates stages
    /// in pipeline order over a per-event overlay map and returns computed fields (including
    /// `raw_risk_score`, `risk_score`, `risk_entity`, `risk_entity_field`, `risk_factors`).
    #[inline]
    pub fn evaluate_record(
        &self,
        record: &OcsfRecord,
    ) -> Option<Option<serde_json::Map<String, Value>>> {
        if !eval_node_on_record(&self.filter.root, record) {
            return None;
        }
        if self.post_stages.is_empty() {
            return Some(None);
        }

        let mut overlay = serde_json::Map::new();
        let mut hidden: HashSet<String> = HashSet::new();
        let mut eval_budget = crate::query::npl::EvalStringBudget::per_row();

        for stage in &self.post_stages {
            match stage {
                CompiledTier0Stage::Eval { target, expr } => {
                    let val = expr.eval_to_json_value_with_budget(
                        &|field| lookup_tier0_scalar(record, &overlay, &hidden, field),
                        &mut eval_budget,
                    );
                    hidden.remove(target);
                    if target == "risk_factors" {
                        merge_risk_factor_value(&mut overlay, val);
                    } else {
                        overlay.insert(target.clone(), val);
                    }
                }
                CompiledTier0Stage::Where(compiled_filter) => {
                    if !eval_node_on_record_with_overlay(
                        &compiled_filter.root,
                        record,
                        &overlay,
                        &hidden,
                    ) {
                        return None;
                    }
                }
                CompiledTier0Stage::Rename(pairs) => {
                    // Snapshot every source value BEFORE mutating `overlay`/`hidden` so swaps
                    // (`rename a as b, b as a`) work cleanly, multi-value arrays are preserved,
                    // and missing sources hide `new_name` instead of retaining stale values
                    // (NAN-6078 F-10).
                    let snapshots: Vec<(&str, &str, Option<Value>)> = pairs
                        .iter()
                        .filter(|(old_name, new_name)| old_name != new_name)
                        .map(|(old_name, new_name)| {
                            let val = snapshot_rename_source(old_name, record, &overlay, &hidden);
                            (old_name.as_str(), new_name.as_str(), val)
                        })
                        .collect();

                    for &(old_name, _, _) in &snapshots {
                        overlay.remove(old_name);
                        hidden.insert(old_name.to_string());
                    }
                    for &(_, new_name, ref moved) in &snapshots {
                        match moved {
                            Some(v) => {
                                hidden.remove(new_name);
                                overlay.insert(new_name.to_string(), v.clone());
                            }
                            None => {
                                overlay.remove(new_name);
                                hidden.insert(new_name.to_string());
                            }
                        }
                    }
                }
            }
        }

        overlay.retain(|k, _| !k.starts_with("__nano_where_"));
        if overlay.is_empty() {
            Some(None)
        } else {
            Some(Some(overlay))
        }
    }

    #[inline]
    fn allows_tenant(&self, tenant_id: Option<&str>) -> bool {
        match (&self.tenant_id, tenant_id) {
            (None, _) => true,
            (Some(rule_tenant), Some(event_tenant)) => {
                rule_tenant.eq_ignore_ascii_case(event_tenant)
            }
            // Carbon-16 P0-1: fail closed — tenant-pinned rules MUST NOT evaluate against
            // unscoped batches (`tenant_id == None`).
            (Some(_), None) => false,
        }
    }
}

/// Summary of how compiled Tier-0 rules are partitioned across prefilter structures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier0PrefilterStats {
    pub exact_indexed_rules: usize,
    pub literal_indexed_rules: usize,
    pub keyword_indexed_rules: usize,
    pub fallback_rules: usize,
}

#[derive(Debug)]
struct ExactFieldIndex {
    field_slot: usize,
    by_hash: HashMap<u64, Vec<usize>>,
}

#[derive(Debug)]
struct LiteralFieldIndex {
    field_slot: usize,
    ac: AhoCorasick,
    pattern_rules: Vec<Vec<usize>>,
    non_ascii_fallback_rules: Vec<usize>,
}

#[derive(Debug)]
struct KeywordPrefilterIndex {
    ac: AhoCorasick,
    pattern_rules: Vec<Vec<usize>>,
    all_keyword_rules: Vec<usize>,
}

#[derive(Debug, Default)]
struct LiteralSlotBuilder {
    pattern_rules: HashMap<String, Vec<usize>>,
    non_ascii_fallback_rules: Vec<usize>,
}

#[derive(Debug, Clone, Copy)]
enum EnvelopeFieldKind {
    ClassUid,
    SourceType,
    SourceTypeId,
    EventTimeMs,
    IngestTimeMs,
    OcsfVersion,
}

impl EnvelopeFieldKind {
    #[inline]
    fn from_field(field: &str) -> Option<Self> {
        match field {
            "class_uid" | "_class_uid" => Some(Self::ClassUid),
            "source_type" => Some(Self::SourceType),
            "source_type_id" | "_source_type_id" => Some(Self::SourceTypeId),
            "event_time_ms" | "_event_time_ms" => Some(Self::EventTimeMs),
            "ingest_time_ms" | "_ingest_time_ms" => Some(Self::IngestTimeMs),
            "ocsf_version" | "_ocsf_version" => Some(Self::OcsfVersion),
            _ => None,
        }
    }

    #[inline]
    fn extract<'a>(self, record: &'a OcsfRecord) -> Option<Cow<'a, str>> {
        match self {
            Self::ClassUid => Some(Cow::Owned(record.class_uid.to_string())),
            Self::SourceType => (!record.source_type.is_empty())
                .then_some(Cow::Borrowed(record.source_type.as_str())),
            Self::SourceTypeId => Some(Cow::Owned(record.source_type_id.to_string())),
            Self::EventTimeMs => Some(Cow::Owned(record.event_time_ms.to_string())),
            Self::IngestTimeMs => Some(Cow::Owned(record.ingest_time_ms.to_string())),
            Self::OcsfVersion => Some(Cow::Borrowed(record.ocsf_version.as_str())),
        }
    }
}

#[derive(Debug, Clone)]
struct PrecomputedCandidate {
    physical_path: String,
    /// Pre-split segments (`physical_path.split('.')`) with trailing `[]` stripped.
    segments: Vec<String>,
    /// Byte offset of each segment inside `physical_path` for zero-alloc flat dotted-key checks.
    segment_offsets: Vec<usize>,
    has_brackets: bool,
    transform: ValueTransform,
}

impl PrecomputedCandidate {
    fn from_resolved(physical_path: String, transform: ValueTransform) -> Self {
        let has_brackets = physical_path.contains("[]");
        let mut segments = Vec::new();
        let mut segment_offsets = Vec::new();
        let mut offset = 0usize;
        for part in physical_path.split('.') {
            segments.push(part.strip_suffix("[]").unwrap_or(part).to_string());
            segment_offsets.push(offset);
            offset += part.len() + 1;
        }
        Self {
            physical_path,
            segments,
            segment_offsets,
            has_brackets,
            transform,
        }
    }
}

#[derive(Debug, Clone)]
struct PrefilterFieldPlan {
    field: String,
    envelope: Option<EnvelopeFieldKind>,
    /// Pre-resolved candidates for OCSF 1.x when independent of dynamic `source_type` / `class_uid`.
    v1_candidates: Option<Vec<PrecomputedCandidate>>,
    /// Pre-resolved candidates for OCSF 2.0 when independent of dynamic `source_type` / `class_uid`.
    v2_candidates: Option<Vec<PrecomputedCandidate>>,
}

impl PrefilterFieldPlan {
    fn build(field: String, bucket_class_uid: Option<u32>) -> Self {
        let envelope = EnvelopeFieldKind::from_field(&field);
        let is_source_dependent = matches!(
            field.as_str(),
            "auth_factor.name" | "auth_factor.type_id" | "kerberos.ticket_encryption_type"
        );
        let is_class_dependent = matches!(
            field.as_str(),
            "url.hostname"
                | "http_request.url.hostname"
                | "http_request.url.url_string"
                | "http_request.url.full_url"
                | "url.url_string"
                | "url.full_url"
        );
        let can_precompute = !is_source_dependent && (bucket_class_uid.is_some() || !is_class_dependent);
        let (v1_candidates, v2_candidates) = if can_precompute {
            let class_uid = bucket_class_uid.unwrap_or(0);
            let build_for = |ver: OcsfVersion| -> Vec<PrecomputedCandidate> {
                CompatAdapter::resolve_field(&field, ver, class_uid, None)
                    .candidates
                    .into_iter()
                    .map(|c| PrecomputedCandidate::from_resolved(c.physical_path, c.transform))
                    .collect()
            };
            (
                Some(build_for(OcsfVersion::V1_10)),
                Some(build_for(OcsfVersion::V2_0)),
            )
        } else {
            (None, None)
        };
        Self {
            field,
            envelope,
            v1_candidates,
            v2_candidates,
        }
    }
}

/// Per-bucket exact-value `(field, value_hash)` + SIMD `AhoCorasick` literal prefilter index.
///
/// Partitioning rules by exact equality / literal tokens vs fallback wildcard rules lets 1,400+
/// Tier-0 rules evaluate in microseconds per event while preserving 100% exact AST match parity.
#[derive(Debug, Default)]
struct BucketPrefilter {
    total_rule_count: usize,
    global_rule_count: usize,
    tenant_rule_counts: HashMap<String, usize>,
    /// Deduplicated scalar field plans referenced by `exact_fields` and/or `literal_fields`.
    fields: Vec<PrefilterFieldPlan>,
    exact_fields: Vec<ExactFieldIndex>,
    literal_fields: Vec<LiteralFieldIndex>,
    keyword_index: Option<KeywordPrefilterIndex>,
    fallback_rules: Vec<usize>,
    stats: Tier0PrefilterStats,
}

impl BucketPrefilter {
    fn build(rules: &[CompiledTier0Rule], bucket_class_uid: Option<u32>) -> Self {
        let skip_class_uid = bucket_class_uid.is_some();
        let mut global_rule_count = 0usize;
        let mut tenant_rule_counts: HashMap<String, usize> = HashMap::new();
        for rule in rules {
            match rule.tenant_id.as_deref() {
                None => global_rule_count += 1,
                Some(tid) => {
                    *tenant_rule_counts
                        .entry(tid.to_ascii_lowercase())
                        .or_insert(0) += 1
                }
            }
        }

        let mut field_to_slot: HashMap<String, usize> = HashMap::new();
        let mut fields: Vec<PrefilterFieldPlan> = Vec::new();
        let mut intern_field = |name: &str| -> usize {
            if let Some(&slot) = field_to_slot.get(name) {
                slot
            } else {
                let slot = fields.len();
                fields.push(PrefilterFieldPlan::build(name.to_string(), bucket_class_uid));
                field_to_slot.insert(name.to_string(), slot);
                slot
            }
        };

        let mut exact_maps: HashMap<usize, HashMap<u64, Vec<usize>>> = HashMap::new();
        let mut literal_maps: HashMap<usize, LiteralSlotBuilder> = HashMap::new();
        let mut keyword_map: HashMap<String, Vec<usize>> = HashMap::new();
        let mut all_keyword_rules: Vec<usize> = Vec::new();
        let mut fallback_rules: Vec<usize> = Vec::new();
        let mut stats = Tier0PrefilterStats::default();

        for (rule_idx, rule) in rules.iter().enumerate() {
            match extract_best_prefilter_clause(&rule.filter.inner.root, skip_class_uid) {
                Some(PrefilterClause::Exact { field, values }) => {
                    let slot = intern_field(&field);
                    let map = exact_maps.entry(slot).or_default();
                    for val in values {
                        let hash = xxh3_64_ci(&val);
                        let list = map.entry(hash).or_default();
                        if list.last().copied() != Some(rule_idx) {
                            list.push(rule_idx);
                        }
                    }
                    stats.exact_indexed_rules += 1;
                }
                Some(PrefilterClause::Literals {
                    field,
                    literals,
                    unicode_fallback,
                }) => {
                    let slot = intern_field(&field);
                    let builder = literal_maps.entry(slot).or_default();
                    for lit in literals {
                        let key = lit.to_ascii_lowercase();
                        let list = builder.pattern_rules.entry(key).or_default();
                        if list.last().copied() != Some(rule_idx) {
                            list.push(rule_idx);
                        }
                    }
                    if unicode_fallback {
                        builder.non_ascii_fallback_rules.push(rule_idx);
                    }
                    stats.literal_indexed_rules += 1;
                }
                Some(PrefilterClause::Keyword { literal }) => {
                    let list = keyword_map.entry(literal).or_default();
                    if list.last().copied() != Some(rule_idx) {
                        list.push(rule_idx);
                    }
                    all_keyword_rules.push(rule_idx);
                    stats.keyword_indexed_rules += 1;
                }
                None => {
                    fallback_rules.push(rule_idx);
                    stats.fallback_rules += 1;
                }
            }
        }

        let mut exact_fields: Vec<ExactFieldIndex> = exact_maps
            .into_iter()
            .map(|(field_slot, by_hash)| ExactFieldIndex {
                field_slot,
                by_hash,
            })
            .collect();
        exact_fields.sort_by_key(|idx| idx.field_slot);

        let mut literal_fields: Vec<LiteralFieldIndex> = Vec::with_capacity(literal_maps.len());
        let mut lit_entries: Vec<_> = literal_maps.into_iter().collect();
        lit_entries.sort_by_key(|(slot, _)| *slot);
        for (field_slot, builder) in lit_entries {
            let pat_map = builder.pattern_rules;
            let non_ascii_fallback_rules = builder.non_ascii_fallback_rules;
            let mut patterns: Vec<String> = Vec::with_capacity(pat_map.len());
            let mut pattern_rules: Vec<Vec<usize>> = Vec::with_capacity(pat_map.len());
            for (pat, r_idxs) in pat_map {
                patterns.push(pat);
                pattern_rules.push(r_idxs);
            }
            match AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&patterns)
            {
                Ok(ac) => literal_fields.push(LiteralFieldIndex {
                    field_slot,
                    ac,
                    pattern_rules,
                    non_ascii_fallback_rules,
                }),
                Err(_) => {
                    // Sound fallback if automaton construction ever fails.
                    let mut seen: Vec<usize> = pattern_rules.into_iter().flatten().collect();
                    seen.sort_unstable();
                    seen.dedup();
                    stats.literal_indexed_rules =
                        stats.literal_indexed_rules.saturating_sub(seen.len());
                    stats.fallback_rules += seen.len();
                    fallback_rules.extend(seen);
                }
            }
        }

        let keyword_index = if !keyword_map.is_empty() {
            let mut patterns: Vec<String> = Vec::with_capacity(keyword_map.len());
            let mut pattern_rules: Vec<Vec<usize>> = Vec::with_capacity(keyword_map.len());
            for (pat, r_idxs) in keyword_map {
                patterns.push(pat);
                pattern_rules.push(r_idxs);
            }
            match AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&patterns)
            {
                Ok(ac) => Some(KeywordPrefilterIndex {
                    ac,
                    pattern_rules,
                    all_keyword_rules,
                }),
                Err(_) => {
                    stats.keyword_indexed_rules = stats
                        .keyword_indexed_rules
                        .saturating_sub(all_keyword_rules.len());
                    stats.fallback_rules += all_keyword_rules.len();
                    fallback_rules.extend(all_keyword_rules);
                    None
                }
            }
        } else {
            None
        };

        fallback_rules.sort_unstable();
        fallback_rules.dedup();

        Self {
            total_rule_count: rules.len(),
            global_rule_count,
            tenant_rule_counts,
            fields,
            exact_fields,
            literal_fields,
            keyword_index,
            fallback_rules,
            stats,
        }
    }

    #[inline]
    fn eligible_rule_count(&self, tenant_id: Option<&str>) -> usize {
        match tenant_id {
            None => self.total_rule_count,
            Some(tid) => {
                let tenant_count = if tid.bytes().any(|b| b.is_ascii_uppercase()) {
                    self.tenant_rule_counts
                        .get(&tid.to_ascii_lowercase())
                        .copied()
                        .unwrap_or(0)
                } else {
                    self.tenant_rule_counts.get(tid).copied().unwrap_or(0)
                };
                self.global_rule_count + tenant_count
            }
        }
    }

    /// Collect deduplicated, sorted candidate rule indices for `record` with zero-alloc
    /// field borrowing for string/bool/missing OCSF leaves (`NAN-6235`).
    fn collect_candidates<'a>(
        &self,
        record: &'a OcsfRecord,
        scratch: &mut PrefilterScratch,
    ) {
        scratch.reset_for_bucket(self.total_rule_count);

        const INLINE_FIELD_SLOTS: usize = 64;
        let mut inline_cache: [Option<BorrowedFieldValues<'a>>; INLINE_FIELD_SLOTS] =
            [const { None }; INLINE_FIELD_SLOTS];
        let mut overflow_cache: Vec<Option<BorrowedFieldValues<'a>>> =
            if self.fields.len() > INLINE_FIELD_SLOTS {
                let mut v = Vec::with_capacity(self.fields.len() - INLINE_FIELD_SLOTS);
                v.resize_with(self.fields.len() - INLINE_FIELD_SLOTS, || None);
                v
            } else {
                Vec::new()
            };

        #[inline]
        fn get_or_extract<'b, 'a>(
            slot: usize,
            fields: &[PrefilterFieldPlan],
            record: &'a OcsfRecord,
            inline: &'b mut [Option<BorrowedFieldValues<'a>>; INLINE_FIELD_SLOTS],
            overflow: &'b mut [Option<BorrowedFieldValues<'a>>],
        ) -> &'b [Cow<'a, str>] {
            let entry = if slot < INLINE_FIELD_SLOTS {
                &mut inline[slot]
            } else {
                &mut overflow[slot - INLINE_FIELD_SLOTS]
            };
            entry
                .get_or_insert_with(|| extract_field_values_with_plan(&fields[slot], record))
                .as_slice()
        }

        // 1. Exact `(field, xxh3_64(value))` hash lookups (O(1) per distinct indexed field,
        //    probing every extracted leaf when the field traverses a JSON array like `file.hashes.value`).
        for exact in &self.exact_fields {
            let vals = get_or_extract(
                exact.field_slot,
                &self.fields,
                record,
                &mut inline_cache,
                &mut overflow_cache,
            );
            if vals.is_empty() {
                let h = xxh3_64(b"");
                if let Some(rule_idxs) = exact.by_hash.get(&h) {
                    mark_candidates_raw(
                        &mut scratch.seen_mark,
                        &mut scratch.candidates,
                        scratch.mark_gen,
                        rule_idxs,
                    );
                }
            } else {
                for val in vals {
                    let h = xxh3_64_ci(val.as_ref());
                    if let Some(rule_idxs) = exact.by_hash.get(&h) {
                        mark_candidates_raw(
                            &mut scratch.seen_mark,
                            &mut scratch.candidates,
                            scratch.mark_gen,
                            rule_idxs,
                        );
                    }
                }
            }
        }

        // 2. SIMD Aho-Corasick literal substring scans (1 scan per extracted leaf value).
        for lit in &self.literal_fields {
            let vals = get_or_extract(
                lit.field_slot,
                &self.fields,
                record,
                &mut inline_cache,
                &mut overflow_cache,
            );
            let mut is_non_ascii = false;
            for val in vals {
                let mut s = val.as_ref();
                if s.is_empty() {
                    continue;
                }
                // The filters compare the lowercased value, where `\u{212A}` (Kelvin) is `k`.
                // Lowercase it once here instead of running every rule of this field.
                let lowered;
                if !s.is_ascii() {
                    is_non_ascii = true;
                    lowered = s.to_lowercase();
                    s = &lowered;
                }
                for m in lit.ac.find_overlapping_iter(s) {
                    let pat_id = m.pattern().as_usize();
                    if let Some(rule_idxs) = lit.pattern_rules.get(pat_id) {
                        mark_candidates_raw(
                            &mut scratch.seen_mark,
                            &mut scratch.candidates,
                            scratch.mark_gen,
                            rule_idxs,
                        );
                    }
                }
            }
            if is_non_ascii && !lit.non_ascii_fallback_rules.is_empty() {
                scratch.mark_candidates(&lit.non_ascii_fallback_rules);
            }
        }

        // 3. Bucket-level ASCII keyword prefilter across JSON leaves (only if keyword rules exist).
        if let Some(ref kw_idx) = self.keyword_index {
            let mut added_non_ascii = false;
            collect_keyword_candidates_in_json(
                &record.payload,
                kw_idx,
                scratch,
                &mut added_non_ascii,
            );
        }

        // 4. Fallback wildcard / range / negated rules that cannot be safely prefiltered.
        if !self.fallback_rules.is_empty() {
            scratch.mark_candidates(&self.fallback_rules);
        }

        if scratch.candidates.len() > 1 {
            scratch.candidates.sort_unstable();
        }
    }
}

enum BorrowedFieldValues<'a> {
    Empty,
    Scalar(Cow<'a, str>),
    Multi(Vec<Cow<'a, str>>),
}

impl<'a> BorrowedFieldValues<'a> {
    #[inline]
    fn as_slice(&self) -> &[Cow<'a, str>] {
        match self {
            Self::Empty => &[],
            Self::Scalar(s) => std::slice::from_ref(s),
            Self::Multi(v) => v.as_slice(),
        }
    }
}

struct PrefilterScratch {
    candidates: Vec<usize>,
    seen_mark: Vec<u32>,
    mark_gen: u32,
}

impl PrefilterScratch {
    fn new() -> Self {
        Self {
            candidates: Vec::new(),
            seen_mark: Vec::new(),
            mark_gen: 0,
        }
    }

    fn reset_for_bucket(&mut self, rule_count: usize) {
        self.candidates.clear();
        if self.seen_mark.len() < rule_count {
            self.seen_mark.resize(rule_count, 0);
        }
        self.mark_gen = self.mark_gen.wrapping_add(1);
        if self.mark_gen == 0 {
            self.seen_mark.fill(0);
            self.mark_gen = 1;
        }
    }

    #[inline]
    fn mark_candidates(&mut self, idxs: &[usize]) {
        mark_candidates_raw(
            &mut self.seen_mark,
            &mut self.candidates,
            self.mark_gen,
            idxs,
        );
    }
}

#[inline]
fn mark_candidates_raw(
    seen_mark: &mut [u32],
    candidates: &mut Vec<usize>,
    gen: u32,
    idxs: &[usize],
) {
    for &idx in idxs {
        if let Some(slot) = seen_mark.get_mut(idx) {
            if *slot != gen {
                *slot = gen;
                candidates.push(idx);
            }
        }
    }
}

fn collect_keyword_candidates_in_json(
    val: &Value,
    kw_idx: &KeywordPrefilterIndex,
    scratch: &mut PrefilterScratch,
    added_non_ascii: &mut bool,
) {
    match val {
        Value::Null => {}
        Value::String(s) => {
            if !s.is_empty() {
                for m in kw_idx.ac.find_overlapping_iter(s) {
                    if let Some(r_idxs) = kw_idx.pattern_rules.get(m.pattern().as_usize()) {
                        scratch.mark_candidates(r_idxs);
                    }
                }
                if !*added_non_ascii && !s.is_ascii() {
                    *added_non_ascii = true;
                    scratch.mark_candidates(&kw_idx.all_keyword_rules);
                }
            }
        }
        Value::Bool(b) => {
            let s = if *b { "true" } else { "false" };
            for m in kw_idx.ac.find_overlapping_iter(s) {
                if let Some(r_idxs) = kw_idx.pattern_rules.get(m.pattern().as_usize()) {
                    scratch.mark_candidates(r_idxs);
                }
            }
        }
        Value::Number(n) => {
            let s = n.to_string();
            for m in kw_idx.ac.find_overlapping_iter(&s) {
                if let Some(r_idxs) = kw_idx.pattern_rules.get(m.pattern().as_usize()) {
                    scratch.mark_candidates(r_idxs);
                }
            }
        }
        Value::Array(arr) => {
            for elem in arr {
                collect_keyword_candidates_in_json(elem, kw_idx, scratch, added_non_ascii);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_keyword_candidates_in_json(v, kw_idx, scratch, added_non_ascii);
            }
        }
    }
}

#[derive(Debug)]
enum PrefilterClause {
    Exact {
        field: String,
        values: Vec<String>,
    },
    Literals {
        field: String,
        literals: Vec<String>,
        /// The rule can match a value with non-ASCII text that holds no literal even once
        /// lowercased: a regex also takes `\u{17F}` (long s) for `s`.
        unicode_fallback: bool,
    },
    Keyword {
        literal: String,
    },
}

fn is_low_cardinality_exact_field(field: &str) -> bool {
    matches!(
        field,
        "class_uid"
            | "_class_uid"
            | "category_uid"
            | "type_uid"
            | "activity_id"
            | "severity_id"
            | "status_id"
            | "disposition_id"
            | "action_id"
            | "logon_type_id"
            | "ocsf_version"
            | "_ocsf_version"
    )
}

fn clause_selectivity_score(clause: &PrefilterClause) -> usize {
    match clause {
        PrefilterClause::Exact { field, values } => {
            let mut score = 10_000usize;
            if values.len() == 1 {
                score += 2_000;
            } else {
                score += 1_500usize.saturating_sub(values.len() * 40);
            }
            if !is_low_cardinality_exact_field(field) {
                score += 1_000;
            }
            let min_len = values.iter().map(String::len).min().unwrap_or(0);
            score + min_len.min(64) * 4
        }
        PrefilterClause::Literals { literals, .. } => {
            let min_len = literals.iter().map(String::len).min().unwrap_or(0);
            5_000usize
                .saturating_add(min_len.min(64) * 20)
                .saturating_sub(literals.len() * 50)
        }
        PrefilterClause::Keyword { literal } => 1_000 + literal.len().min(64) * 10,
    }
}

fn extract_best_prefilter_clause(
    node: &CompiledFilterNode,
    skip_class_uid: bool,
) -> Option<PrefilterClause> {
    let mut candidates = Vec::new();
    collect_conjunctive_prefilter_clauses(node, skip_class_uid, &mut candidates);
    candidates
        .into_iter()
        .max_by_key(clause_selectivity_score)
}

fn collect_conjunctive_prefilter_clauses(
    node: &CompiledFilterNode,
    skip_class_uid: bool,
    out: &mut Vec<PrefilterClause>,
) {
    match node {
        CompiledFilterNode::And(children) => {
            for child in children {
                collect_conjunctive_prefilter_clauses(child, skip_class_uid, out);
            }
        }
        CompiledFilterNode::Compare { field, op } => {
            if let Some(clause) = extract_compare_clause(field, op, skip_class_uid) {
                out.push(clause);
            }
        }
        CompiledFilterNode::Or(children) => {
            if let Some(clause) = extract_or_clause(children, skip_class_uid) {
                out.push(clause);
            }
        }
        CompiledFilterNode::Keyword {
            needle_lower,
            ac: Some(_),
            glob_re: None,
        } => {
            if !needle_lower.is_empty() && needle_lower.is_ascii() {
                out.push(PrefilterClause::Keyword {
                    literal: needle_lower.clone(),
                });
            }
        }
        CompiledFilterNode::Keyword { .. }
        | CompiledFilterNode::ArrayElemMatch { .. }
        | CompiledFilterNode::Not(_)
        | CompiledFilterNode::True => {}
    }
}

fn extract_compare_clause(
    field: &str,
    op: &CompiledOp,
    skip_class_uid: bool,
) -> Option<PrefilterClause> {
    if split_array_bracket_path(field).is_some() {
        return None;
    }
    if skip_class_uid && matches!(field, "class_uid" | "_class_uid") {
        return None;
    }
    let ip_col = is_ip_field(field);
    // Round 3 #8: a numeric literal matches numerically (`5.0` matches `5` and `"005"`), so its
    // text is no exact-value key; such rules are evaluated, not prefiltered.
    let numeric = |v: &str| crate::query::filter_eval::parse_numeric_lit(v).is_some();
    match op {
        CompiledOp::Eq(val)
            if !val.is_empty() && !numeric(val) && !(ip_col && parse_ip_cidr(val).is_some()) =>
        {
            Some(PrefilterClause::Exact {
                field: field.to_string(),
                values: vec![val.clone()],
            })
        }
        CompiledOp::InSet(vals)
            if !vals.is_empty()
                && vals.len() <= 32
                && vals.nums.is_empty()
                && vals.lower.iter().all(|v| {
                    !v.is_empty() && !numeric(v) && !(ip_col && parse_ip_cidr(v).is_some())
                }) =>
        {
            Some(PrefilterClause::Exact {
                field: field.to_string(),
                values: vals.lower.iter().cloned().collect(),
            })
        }
        CompiledOp::Contains { needle, .. } if !needle.is_empty() && needle.is_ascii() => {
            Some(PrefilterClause::Literals {
                field: field.to_string(),
                literals: vec![needle.clone()],
                unicode_fallback: false,
            })
        }
        CompiledOp::ContainsIgnoreCase {
            needle_lower,
            is_ascii: true,
            ..
        } if !needle_lower.is_empty() => Some(PrefilterClause::Literals {
            field: field.to_string(),
            literals: vec![needle_lower.clone()],
            unicode_fallback: false,
        }),
        CompiledOp::Regex(re) => {
            let lits = extract_regex_prefilter_literals(&re.pattern, re.case_insensitive)?;
            Some(PrefilterClause::Literals {
                field: field.to_string(),
                literals: lits,
                unicode_fallback: !crate::query::npl::is_ascii_prefix_or_suffix(re),
            })
        }
        _ => None,
    }
}

fn extract_or_clause(
    children: &[CompiledFilterNode],
    skip_class_uid: bool,
) -> Option<PrefilterClause> {
    if children.is_empty() || children.len() > 32 {
        return None;
    }

    // 1. Same-field exact `IN (...)` disjunction: `f == v1 || f == v2 || ...`
    let mut exact_field: Option<&str> = None;
    let mut exact_vals: Vec<String> = Vec::with_capacity(children.len());
    let mut all_exact = true;
    for child in children {
        if let CompiledFilterNode::Compare {
            field,
            op: CompiledOp::Eq(val),
        } = child
        {
            if val.is_empty()
                || crate::query::filter_eval::parse_numeric_lit(val).is_some()
                || (is_ip_field(field) && parse_ip_cidr(val).is_some())
                || split_array_bracket_path(field).is_some()
                || (skip_class_uid && matches!(field.as_str(), "class_uid" | "_class_uid"))
            {
                all_exact = false;
                break;
            }
            match exact_field {
                None => exact_field = Some(field.as_str()),
                Some(prev) if prev == field.as_str() => {}
                Some(_) => {
                    all_exact = false;
                    break;
                }
            }
            exact_vals.push(val.clone());
        } else {
            all_exact = false;
            break;
        }
    }
    if all_exact {
        if let Some(f) = exact_field {
            return Some(PrefilterClause::Exact {
                field: f.to_string(),
                values: exact_vals,
            });
        }
    }

    // 2. Same-field ASCII literal disjunction (`<= 16` branches).
    if children.len() > 16 {
        return None;
    }
    let mut lit_field: Option<&str> = None;
    let mut lits: Vec<String> = Vec::with_capacity(children.len());
    for child in children {
        let CompiledFilterNode::Compare { field, op } = child else {
            return None;
        };
        if split_array_bracket_path(field).is_some()
            || (skip_class_uid && matches!(field.as_str(), "class_uid" | "_class_uid"))
        {
            return None;
        }
        match lit_field {
            None => lit_field = Some(field.as_str()),
            Some(prev) if prev == field.as_str() => {}
            Some(_) => return None,
        }
        match op {
            CompiledOp::Contains { needle, .. } if !needle.is_empty() && needle.is_ascii() => {
                lits.push(needle.clone());
            }
            CompiledOp::ContainsIgnoreCase {
                needle_lower,
                is_ascii: true,
                ..
            } if !needle_lower.is_empty() => {
                lits.push(needle_lower.clone());
            }
            _ => return None,
        }
    }
    lit_field.map(|f| PrefilterClause::Literals {
        field: f.to_string(),
        literals: lits,
        unicode_fallback: false,
    })
}

fn extract_regex_prefilter_literals(pattern: &str, case_insensitive: bool) -> Option<Vec<String>> {
    let hir = regex_syntax::ParserBuilder::new()
        .case_insensitive(case_insensitive)
        .build()
        .parse(pattern)
        .ok()?;
    let mut groups: Vec<Vec<String>> = Vec::new();
    for kind in [literal::ExtractKind::Prefix, literal::ExtractKind::Suffix] {
        let seq = literal::Extractor::new()
            .kind(kind)
            .limit_total(16)
            .limit_class(8)
            .extract(&hir);
        if let Some(lits) = seq.literals() {
            if !lits.is_empty() && lits.len() <= 16 {
                let mut group = Vec::with_capacity(lits.len());
                let mut valid = true;
                for lit in lits {
                    let bytes = lit.as_bytes();
                    if bytes.len() < 2 {
                        valid = false;
                        break;
                    }
                    match std::str::from_utf8(bytes) {
                        Ok(s) if s.is_ascii() => group.push(s.to_string()),
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
                if valid {
                    groups.push(group);
                }
            }
        }
    }
    collect_hir_ascii_literal_groups(&hir, &mut groups);
    groups
        .into_iter()
        .filter(|g| !g.is_empty() && g.len() <= 16 && g.iter().all(|s| s.len() >= 2 && s.is_ascii()))
        .max_by_key(|g| {
            let min_len = g.iter().map(String::len).min().unwrap_or(0);
            (min_len, usize::MAX - g.len())
        })
}

fn collect_hir_ascii_literal_groups(hir: &Hir, out: &mut Vec<Vec<String>>) {
    match hir.kind() {
        HirKind::Literal(hir::Literal(bytes)) => {
            if bytes.len() >= 2 {
                if let Ok(s) = std::str::from_utf8(bytes) {
                    if s.is_ascii() {
                        out.push(vec![s.to_string()]);
                    }
                }
            }
        }
        HirKind::Capture(cap) => collect_hir_ascii_literal_groups(&cap.sub, out),
        HirKind::Concat(subs) => {
            let mut run = String::new();
            for sub in subs {
                if let Some(piece) = extract_hir_ascii_piece(sub) {
                    run.push_str(&piece);
                } else {
                    if run.len() >= 2 {
                        out.push(vec![run.clone()]);
                    }
                    run.clear();
                    collect_hir_ascii_literal_groups(sub, out);
                }
            }
            if run.len() >= 2 {
                out.push(vec![run]);
            }
        }
        HirKind::Repetition(rep) if rep.min >= 1 => {
            collect_hir_ascii_literal_groups(&rep.sub, out);
        }
        HirKind::Alternation(alts) if !alts.is_empty() && alts.len() <= 16 => {
            let mut union_lits = Vec::new();
            for alt in alts {
                let mut sub_groups = Vec::new();
                collect_hir_ascii_literal_groups(alt, &mut sub_groups);
                let best = sub_groups
                    .into_iter()
                    .filter(|g| !g.is_empty() && g.iter().all(|s| s.len() >= 2 && s.is_ascii()))
                    .max_by_key(|g| g.iter().map(String::len).min().unwrap_or(0));
                match best {
                    Some(g) => union_lits.extend(g),
                    None => return,
                }
            }
            if !union_lits.is_empty() && union_lits.len() <= 16 {
                out.push(union_lits);
            }
        }
        _ => {}
    }
}

fn extract_hir_ascii_piece(hir: &Hir) -> Option<String> {
    match hir.kind() {
        HirKind::Literal(hir::Literal(bytes)) => {
            let s = std::str::from_utf8(bytes).ok()?;
            s.is_ascii().then(|| s.to_string())
        }
        HirKind::Class(hir::Class::Unicode(cls)) => {
            let mut canonical: Option<char> = None;
            for range in cls.iter() {
                if range.start() != range.end() {
                    return None;
                }
                let c = range.start();
                let lc = if c.is_ascii() {
                    c.to_ascii_lowercase()
                } else if c == '\u{017f}' {
                    's'
                } else if c == '\u{212a}' {
                    'k'
                } else {
                    return None;
                };
                match canonical {
                    None => canonical = Some(lc),
                    Some(prev) if prev == lc => {}
                    Some(_) => return None,
                }
            }
            canonical.map(|c| c.to_string())
        }
        HirKind::Class(hir::Class::Bytes(cls)) => {
            let mut canonical: Option<u8> = None;
            for range in cls.iter() {
                if range.start() != range.end() {
                    return None;
                }
                let b = range.start();
                if !b.is_ascii() {
                    return None;
                }
                let lb = b.to_ascii_lowercase();
                match canonical {
                    None => canonical = Some(lb),
                    Some(prev) if prev == lb => {}
                    Some(_) => return None,
                }
            }
            canonical.map(|b| (b as char).to_string())
        }
        HirKind::Capture(cap) => extract_hir_ascii_piece(&cap.sub),
        _ => None,
    }
}

/// Immutable, lock-free compiled rule index swapped atomically via `ArcSwap`.
///
/// Rules are partitioned by `Option<u32>`:
/// - `Some(class_uid)`: evaluated ONLY for records with matching `record.class_uid`.
/// - `None`: wildcard bucket evaluated for every record.
///
/// Each bucket also carries a prebuilt [`BucketPrefilter`] indexing exact `(field, value_hash)`
/// equalities and SIMD `AhoCorasick` literal tokens so large rule packs evaluate in microseconds.
#[derive(Debug, Default)]
pub struct CompiledRuleIndex {
    generation: u64,
    by_class: HashMap<Option<u32>, Vec<CompiledTier0Rule>>,
    prefilters: HashMap<Option<u32>, BucketPrefilter>,
    total_rules: usize,
    prefilter_stats: Tier0PrefilterStats,
}

impl CompiledRuleIndex {
    /// Current hot-swap generation number of this index snapshot.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Total compiled rules across all `class_uid` buckets and the wildcard bucket.
    pub fn total_rules(&self) -> usize {
        self.total_rules
    }

    /// Rules indexed specifically under `Some(class_uid)`.
    pub fn rules_for_class(&self, class_uid: u32) -> &[CompiledTier0Rule] {
        self.by_class
            .get(&Some(class_uid))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Wildcard rules indexed under `None` (no single `class_uid` constraint).
    pub fn wildcard_rules(&self) -> &[CompiledTier0Rule] {
        self.by_class
            .get(&None)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Number of rules stored in bucket `bucket` (`Some(class_uid)` or `None` wildcard).
    pub fn bucket_count(&self, bucket: Option<u32>) -> usize {
        self.by_class.get(&bucket).map_or(0, Vec::len)
    }

    /// Underlying bucket map keyed by `Option<u32>`.
    pub fn buckets(&self) -> &HashMap<Option<u32>, Vec<CompiledTier0Rule>> {
        &self.by_class
    }

    /// Breakdown of rules accelerated by exact-value, literal-substring, keyword, and fallback paths.
    pub fn prefilter_stats(&self) -> Tier0PrefilterStats {
        self.prefilter_stats
    }
}

/// Compilation failure reported for a single malformed rule during [`Tier0DetectionEngine::hot_swap_rules`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleLoadError {
    pub rule_id: u32,
    pub rule_uid: String,
    pub rule_name: String,
    pub error: String,
}

/// Summary report returned by [`Tier0DetectionEngine::hot_swap_rules`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleLoadReport {
    /// Number of valid Tier-0 rules compiled and installed into the live index.
    pub loaded: usize,
    /// Number of disabled rules skipped.
    pub disabled: usize,
    /// Number of valid rules routed to Tier-1 scheduled execution instead of Tier-0.
    pub skipped_tier1: usize,
    /// Malformed rules (parse / regex errors) isolated without breaking valid rules.
    pub errors: Vec<RuleLoadError>,
    /// Monotonic hot-swap generation installed into the engine.
    pub generation: u64,
    /// Time spent swapping the compiled rule index in microseconds.
    pub swap_duration_us: u64,
}

/// Match emitted by [`Tier0DetectionEngine::evaluate_batch`] for one `(record, rule)` hit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tier0Match {
    pub record_index: usize,
    pub event_id: [u8; 16],
    pub event_time_ms: i64,
    pub ingest_time_ms: i64,
    pub class_uid: u32,
    pub rule_id: u32,
    pub rule_uid: String,
    pub rule_name: String,
    pub severity: String,
    /// Per-event fields produced by stateless piped stages (`| eval`, `| risk`, `| rename`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computed_fields: Option<serde_json::Map<String, Value>>,
}

/// Point-in-time snapshot of [`Tier0DetectionEngine`] atomic telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier0TelemetrySnapshot {
    pub events_evaluated: u64,
    pub rules_evaluated: u64,
    pub matches_emitted: u64,
    pub hot_swap_gen: u64,
    /// Full `FilterExpr` AST evaluations executed after exact/literal prefilter pruning.
    #[serde(default)]
    pub ast_evaluations: u64,
    /// Eligible rule evaluations pruned by the exact-value / literal prefilter.
    #[serde(default)]
    pub prefilter_pruned: u64,
}

/// Lock-free, class-indexed Tier-0 real-time detection engine backed by [`ArcSwap<CompiledRuleIndex>`].
pub struct Tier0DetectionEngine {
    index: ArcSwap<CompiledRuleIndex>,
    events_evaluated: AtomicU64,
    rules_evaluated: AtomicU64,
    matches_emitted: AtomicU64,
    hot_swap_gen: AtomicU64,
    ast_evaluations: AtomicU64,
    prefilter_pruned: AtomicU64,
}

impl Default for Tier0DetectionEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Tier0DetectionEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let idx = self.index.load();
        f.debug_struct("Tier0DetectionEngine")
            .field("generation", &idx.generation)
            .field("total_rules", &idx.total_rules)
            .field("prefilter_stats", &idx.prefilter_stats)
            .field("telemetry", &self.telemetry())
            .finish()
    }
}

impl Tier0DetectionEngine {
    /// Create an empty Tier-0 detection engine with zero loaded rules.
    pub fn new() -> Self {
        Self {
            index: ArcSwap::from_pointee(CompiledRuleIndex::default()),
            events_evaluated: AtomicU64::new(0),
            rules_evaluated: AtomicU64::new(0),
            matches_emitted: AtomicU64::new(0),
            hot_swap_gen: AtomicU64::new(0),
            ast_evaluations: AtomicU64::new(0),
            prefilter_pruned: AtomicU64::new(0),
        }
    }

    /// Create a Tier-0 detection engine and immediately load `rules`.
    pub fn with_rules(rules: Vec<Tier0RuleSpec>) -> Result<(Self, RuleLoadReport)> {
        let engine = Self::new();
        let report = engine.hot_swap_rules(rules)?;
        Ok((engine, report))
    }

    /// Compile `rules` off the hot path and atomically swap the live [`CompiledRuleIndex`].
    ///
    /// Malformed rules (invalid nPL syntax or invalid regex) are collected in
    /// [`RuleLoadReport::errors`] without breaking or dropping valid rules. Stateful Tier-1 rules
    /// are counted in [`RuleLoadReport::skipped_tier1`] and excluded from the Tier-0 index.
    pub fn hot_swap_rules(&self, rules: Vec<Tier0RuleSpec>) -> Result<RuleLoadReport> {
        let mut by_class: HashMap<Option<u32>, Vec<CompiledTier0Rule>> = HashMap::new();
        let mut loaded = 0usize;
        let mut disabled = 0usize;
        let mut skipped_tier1 = 0usize;
        let mut errors = Vec::new();

        for spec in rules {
            if !spec.enabled {
                disabled += 1;
                continue;
            }

            let plan = match parse_npl(&spec.npl_query)
                .map(resolve_legacy_field_aliases)
                .map(optimize_plan)
            {
                Ok(p) => p,
                Err(err) => {
                    errors.push(RuleLoadError {
                        rule_id: spec.rule_id,
                        rule_uid: spec.rule_uid,
                        rule_name: spec.name,
                        error: err.to_string(),
                    });
                    continue;
                }
            };

            if classify_plan_tier(&plan, 1) != DetectionTier::Tier0Realtime {
                skipped_tier1 += 1;
                continue;
            }

            if let Err(err) = plan.validate_eval_functions() {
                errors.push(RuleLoadError {
                    rule_id: spec.rule_id,
                    rule_uid: spec.rule_uid,
                    rule_name: spec.name,
                    error: err.to_string(),
                });
                continue;
            }

            let filter = match CiCompiledFilter::compile(&plan.scan_filter) {
                Ok(cf) => cf,
                Err(err) => {
                    errors.push(RuleLoadError {
                        rule_id: spec.rule_id,
                        rule_uid: spec.rule_uid,
                        rule_name: spec.name,
                        error: err.to_string(),
                    });
                    continue;
                }
            };

            let mut post_stages = Vec::new();
            let mut stage_err: Option<String> = None;
            for stage in plan.stages {
                match stage {
                    PipeStage::Eval { target, expr } => {
                        if let Err(err) = expr.validate_native_functions() {
                            stage_err = Some(err.to_string());
                            break;
                        }
                        post_stages.push(CompiledTier0Stage::Eval { target, expr });
                    }
                    PipeStage::Where(expr) => match CiCompiledFilter::compile(&expr) {
                        Ok(cf) => post_stages.push(CompiledTier0Stage::Where(cf)),
                        Err(err) => {
                            stage_err = Some(err.to_string());
                            break;
                        }
                    },
                    PipeStage::Rename(pairs) => {
                        post_stages.push(CompiledTier0Stage::Rename(pairs));
                    }
                    // Display projections (`| table` / `| fields`) do not drop OCSF envelope or
                    // query-derived risk fields on Tier-0 real-time signals.
                    PipeStage::Table(_) => {}
                    _ => {}
                }
            }
            if let Some(err) = stage_err {
                errors.push(RuleLoadError {
                    rule_id: spec.rule_id,
                    rule_uid: spec.rule_uid,
                    rule_name: spec.name,
                    error: err,
                });
                continue;
            }

            let class_uid_hint = spec
                .class_uid_hint
                .or(plan.class_uid_hint)
                .or_else(|| extract_class_uid_hint(&plan.scan_filter));

            by_class
                .entry(class_uid_hint)
                .or_default()
                .push(CompiledTier0Rule {
                    rule_id: spec.rule_id,
                    rule_uid: spec.rule_uid,
                    name: spec.name,
                    tenant_id: spec.tenant_id,
                    class_uid_hint,
                    severity: spec.severity,
                    filter,
                    post_stages,
                });
            loaded += 1;
        }

        // Build per-bucket exact-value + Aho-Corasick literal prefilters off the hot path.
        let mut prefilters: HashMap<Option<u32>, BucketPrefilter> =
            HashMap::with_capacity(by_class.len());
        let mut prefilter_stats = Tier0PrefilterStats::default();
        for (&bucket_key, bucket_rules) in &by_class {
            let pf = BucketPrefilter::build(bucket_rules, bucket_key);
            prefilter_stats.exact_indexed_rules += pf.stats.exact_indexed_rules;
            prefilter_stats.literal_indexed_rules += pf.stats.literal_indexed_rules;
            prefilter_stats.keyword_indexed_rules += pf.stats.keyword_indexed_rules;
            prefilter_stats.fallback_rules += pf.stats.fallback_rules;
            prefilters.insert(bucket_key, pf);
        }

        let swap_started = Instant::now();
        let generation = self.hot_swap_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let new_index = Arc::new(CompiledRuleIndex {
            generation,
            by_class,
            prefilters,
            total_rules: loaded,
            prefilter_stats,
        });
        self.index.store(new_index);
        let swap_duration_us = swap_started.elapsed().as_micros() as u64;

        Ok(RuleLoadReport {
            loaded,
            disabled,
            skipped_tier1,
            errors,
            generation,
            swap_duration_us,
        })
    }

    /// Evaluate a batch of in-flight [`OcsfRecord`]s against ONLY rules matching each record's
    /// `class_uid` plus wildcard (`None`) rules.
    ///
    /// Lock-free (`ArcSwap::load`), runs in microseconds, and is **100% immune to late-arriving
    /// logs** (matches on arrival regardless of `event_time_ms` age).
    pub fn evaluate_batch(&self, records: &[OcsfRecord]) -> Vec<Tier0Match> {
        self.evaluate_batch_inner(None, records, None)
    }

    /// Tenant-scoped variant of [`Self::evaluate_batch`]: evaluates ONLY global rules (`tenant_id:
    /// None`) and rules explicitly scoped to `tenant_id` (fail-closed across tenants).
    pub fn evaluate_batch_for_tenant(
        &self,
        tenant_id: &str,
        records: &[OcsfRecord],
    ) -> Vec<Tier0Match> {
        self.evaluate_batch_inner(Some(tenant_id), records, None)
    }

    /// Evaluate a batch of in-flight records and stamp each matching rule's numeric `rule_id`
    /// onto `record.matched_rule_ids` (deduplicated per record).
    pub fn evaluate_batch_and_stamp(&self, records: &mut [OcsfRecord]) -> Vec<Tier0Match> {
        let matches = self.evaluate_batch(records);
        Self::stamp_matches(records, &matches);
        matches
    }

    /// Tenant-scoped variant of [`Self::evaluate_batch_and_stamp`]: evaluates ONLY global rules
    /// (`tenant_id: None`) and rules scoped to `tenant_id`, stamping matching `rule_id`s onto
    /// `record.matched_rule_ids`.
    pub fn evaluate_batch_and_stamp_for_tenant(
        &self,
        tenant_id: &str,
        records: &mut [OcsfRecord],
    ) -> Vec<Tier0Match> {
        let matches = self.evaluate_batch_for_tenant(tenant_id, records);
        Self::stamp_matches(records, &matches);
        matches
    }

    /// Evaluate a batch for `tenant_id`, soft-throttle noisy `(tenant, rule)` pairs via
    /// `breaker` inline inside the match loop BEFORE allocating `Tier0Match` payloads, and stamp
    /// only the allowed matching `rule_id`s onto `records` (`NAN-6091` / `NAN-6105`).
    pub fn evaluate_batch_with_breaker(
        &self,
        tenant_id: &str,
        records: &mut [OcsfRecord],
        breaker: &Tier0RuleFloodBreaker,
    ) -> Vec<Tier0Match> {
        let allowed = self.evaluate_batch_inner(Some(tenant_id), records, Some(breaker));
        if !allowed.is_empty() {
            Self::stamp_matches(records, &allowed);
        }
        allowed
    }

    /// Public helper to stamp `matches`'s numeric `rule_id`s onto `records`.
    pub fn stamp_matches_on_records(records: &mut [OcsfRecord], matches: &[Tier0Match]) {
        Self::stamp_matches(records, matches);
    }

    fn stamp_matches(records: &mut [OcsfRecord], matches: &[Tier0Match]) {
        for m in matches {
            if let Some(rec) = records.get_mut(m.record_index) {
                if !rec.matched_rule_ids.contains(&m.rule_id) {
                    rec.matched_rule_ids.push(m.rule_id);
                }
            }
        }
    }

    fn evaluate_batch_inner(
        &self,
        tenant_id: Option<&str>,
        records: &[OcsfRecord],
        breaker: Option<&Tier0RuleFloodBreaker>,
    ) -> Vec<Tier0Match> {
        if records.is_empty() {
            return Vec::new();
        }

        let index = self.index.load();
        if index.total_rules == 0 {
            self.events_evaluated
                .fetch_add(records.len() as u64, Ordering::Relaxed);
            return Vec::new();
        }

        let breaker_ctx = breaker.map(|fb| (fb, Instant::now()));
        let wildcard_rules = index.wildcard_rules();
        let wildcard_prefilter = index.prefilters.get(&None);
        let mut matches = Vec::new();
        let mut rules_checked: u64 = 0;
        let mut ast_evals: u64 = 0;
        let mut pruned_total: u64 = 0;
        let mut scratch = PrefilterScratch::new();

        for (record_index, record) in records.iter().enumerate() {
            // Signal-on-signal loop guard (Carbon-08 P0-1): key internal SIEM detection findings
            // on internal `source_type` (`detection_finding`, `signals`, `findings`) rather than
            // blanket `class_uid == 2004`, so Tier-0 detection rules CAN fire on legitimate vendor
            // EDR/IDS/GuardDuty `class_uid = 2004` findings while still preventing infinite loops!
            // Historical replay guard (NEW-P1-4): replayed records stamped `unmapped._nano_replay == true`
            // must never emit real-time Tier-0 alerts or flood the signal ring.
            if record.source_type.eq_ignore_ascii_case("detection_finding")
                || record.source_type.eq_ignore_ascii_case("signals")
                || record.source_type.eq_ignore_ascii_case("findings")
                || is_nano_replay_record(record)
            {
                continue;
            }
            let class_rules = index.rules_for_class(record.class_uid);
            if let Some(pf) = index.prefilters.get(&Some(record.class_uid)) {
                eval_bucket_with_prefilter(
                    class_rules,
                    pf,
                    tenant_id,
                    record_index,
                    record,
                    &mut scratch,
                    &mut rules_checked,
                    &mut ast_evals,
                    &mut pruned_total,
                    breaker_ctx,
                    &mut matches,
                );
            }
            if let Some(pf) = wildcard_prefilter {
                eval_bucket_with_prefilter(
                    wildcard_rules,
                    pf,
                    tenant_id,
                    record_index,
                    record,
                    &mut scratch,
                    &mut rules_checked,
                    &mut ast_evals,
                    &mut pruned_total,
                    breaker_ctx,
                    &mut matches,
                );
            }
        }

        self.events_evaluated
            .fetch_add(records.len() as u64, Ordering::Relaxed);
        self.rules_evaluated
            .fetch_add(rules_checked, Ordering::Relaxed);
        self.matches_emitted
            .fetch_add(matches.len() as u64, Ordering::Relaxed);
        self.ast_evaluations
            .fetch_add(ast_evals, Ordering::Relaxed);
        self.prefilter_pruned
            .fetch_add(pruned_total, Ordering::Relaxed);

        matches
    }

    /// Snapshot current atomic telemetry counters.
    pub fn telemetry(&self) -> Tier0TelemetrySnapshot {
        Tier0TelemetrySnapshot {
            events_evaluated: self.events_evaluated.load(Ordering::Relaxed),
            rules_evaluated: self.rules_evaluated.load(Ordering::Relaxed),
            matches_emitted: self.matches_emitted.load(Ordering::Relaxed),
            hot_swap_gen: self.hot_swap_gen.load(Ordering::Acquire),
            ast_evaluations: self.ast_evaluations.load(Ordering::Relaxed),
            prefilter_pruned: self.prefilter_pruned.load(Ordering::Relaxed),
        }
    }

    /// Load a lock-free `Arc` handle to the current [`CompiledRuleIndex`].
    pub fn index_snapshot(&self) -> Arc<CompiledRuleIndex> {
        self.index.load_full()
    }

    /// Total compiled rules currently loaded.
    pub fn rule_count(&self) -> usize {
        self.index.load().total_rules
    }

    /// Number of rules currently indexed in the given `Option<u32>` bucket.
    pub fn bucket_rule_count(&self, class_uid: Option<u32>) -> usize {
        self.index.load().bucket_count(class_uid)
    }
}

// =============================================================================
// Per-Rule Tier-0 Signal Flood Circuit Breaker (NAN-6091 Part A)
// =============================================================================

/// Lightweight point-in-time telemetry snapshot from [`Tier0RuleFloodBreaker`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier0BreakerMetrics {
    pub signals_suppressed_total: u64,
    pub active_throttled_rules: usize,
    pub max_signals_per_rule_per_min: u64,
    #[serde(default)]
    pub throttled_rules: Vec<String>,
}

impl Tier0BreakerMetrics {
    /// Compact health summary included in `GET /health`.
    pub fn health_summary(&self) -> Tier0BreakerHealthSummary {
        Tier0BreakerHealthSummary {
            active_throttled_rules: self.active_throttled_rules,
            signals_suppressed_total: self.signals_suppressed_total,
            max_signals_per_rule_per_min: self.max_signals_per_rule_per_min,
        }
    }
}

/// Compact Tier-0 flood circuit breaker status reported on `GET /health`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier0BreakerHealthSummary {
    pub active_throttled_rules: usize,
    pub signals_suppressed_total: u64,
    pub max_signals_per_rule_per_min: u64,
}

#[derive(Debug, Clone)]
struct RuleFloodWindowState {
    /// 60 one-second ring buckets covering `[last_sec - 59, last_sec]`.
    buckets: [u64; TIER0_BREAKER_WINDOW_SECS as usize],
    /// Cached sum across active buckets inside the trailing 60-second window.
    window_count: u64,
    /// Last epoch-relative second index that `buckets` were advanced to.
    last_sec: u64,
    /// Last access timestamp for stale/oldest LRU eviction.
    last_seen: Instant,
    /// Timestamp when this `(tenant, rule)` entered soft-throttled state (`None` when healthy).
    throttled_since: Option<Instant>,
    /// Last timestamp a rate-limited `tracing::warn!` was emitted for this entry.
    last_warned: Option<Instant>,
    /// Signals suppressed during the current throttled episode (reset on recovery).
    suppressed_in_window: u64,
    /// Last second in which an over-cap signal was let through (R2 A4.6 trickle).
    last_trickle_sec: Option<u64>,
    /// Second in which the window last reached the cap; the trickle starts after it.
    cap_reached_sec: Option<u64>,
}

impl RuleFloodWindowState {
    fn new(cur_sec: u64, now: Instant) -> Self {
        Self {
            buckets: [0; TIER0_BREAKER_WINDOW_SECS as usize],
            window_count: 0,
            last_sec: cur_sec,
            last_seen: now,
            throttled_since: None,
            last_warned: None,
            suppressed_in_window: 0,
            last_trickle_sec: None,
            cap_reached_sec: None,
        }
    }

    /// Advance the 60-second sliding ring to `cur_sec`, expiring buckets older than 60s
    /// and auto-clearing `throttled_since` as soon as capacity frees up.
    fn advance(&mut self, cur_sec: u64, max_per_min: u64) {
        let win = TIER0_BREAKER_WINDOW_SECS;
        let delta = cur_sec.saturating_sub(self.last_sec);
        if delta >= win {
            self.buckets = [0; TIER0_BREAKER_WINDOW_SECS as usize];
            self.window_count = 0;
            self.last_sec = cur_sec;
        } else if delta > 0 {
            for step in 1..=delta {
                let slot = ((self.last_sec + step) % win) as usize;
                self.window_count = self.window_count.saturating_sub(self.buckets[slot]);
                self.buckets[slot] = 0;
            }
            self.last_sec = cur_sec;
        }
        if self.window_count < max_per_min {
            self.throttled_since = None;
            self.suppressed_in_window = 0;
        }
    }

    /// Compute the effective window count at `cur_sec` without mutating state.
    fn effective_count_at(&self, cur_sec: u64) -> u64 {
        let win = TIER0_BREAKER_WINDOW_SECS;
        let delta = cur_sec.saturating_sub(self.last_sec);
        if delta >= win {
            return 0;
        }
        if delta == 0 {
            return self.window_count;
        }
        let mut expired = 0u64;
        for step in 1..=delta {
            let slot = ((self.last_sec + step) % win) as usize;
            expired = expired.saturating_add(self.buckets[slot]);
        }
        self.window_count.saturating_sub(expired)
    }

    /// Whether this entry is actively throttled at `cur_sec` (self-expiring as buckets roll off).
    fn is_throttled_at(&self, cur_sec: u64, max_per_min: u64) -> bool {
        self.throttled_since.is_some() && self.effective_count_at(cur_sec) >= max_per_min
    }
}

/// Dedicated overflow bucket key used by [`Tier0RuleFloodBreaker`] when all `max_tracked_rules`
/// slots are occupied by actively throttled keys so high-cardinality floods cannot evict an
/// actively throttled rule and reset its quota to zero.
pub const TIER0_BREAKER_OVERFLOW_KEY: &str = "__flood_overflow__";

/// Synthetic `rule_uid` used for Tier-0 flood breaker meta warning signals (`A4.6`).
pub const TIER0_THROTTLE_WARNING_RULE_UID: &str = "__tier0_flood_breaker_warning__";

/// Synthetic numeric `rule_id` used for Tier-0 flood breaker meta warning signals (`A4.6`).
pub const TIER0_THROTTLE_WARNING_RULE_ID: u32 = u32::MAX;

/// Maximum pending [`Tier0ThrottleWarning`] notifications retained inside [`Tier0RuleFloodBreaker`].
const TIER0_BREAKER_MAX_PENDING_WARNINGS: usize = 256;

/// Returns `true` when `sig` is a synthetic meta warning signal emitted by the Tier-0 flood
/// circuit breaker rather than a normal OCSF rule match (`A4.6`).
///
/// Only the reserved `rule_uid` counts: `matched_event` is the sender's event, so a flag
/// inside it proves nothing (NAN-6320 f213).
#[inline]
pub fn is_tier0_throttle_warning_signal(sig: &Tier0Signal) -> bool {
    sig.rule_uid == TIER0_THROTTLE_WARNING_RULE_UID
}

/// Prominent synthetic/meta warning recorded whenever [`Tier0RuleFloodBreaker`] soft-throttles a
/// rule hitting its per-minute signal cap (`A4.6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier0ThrottleWarning {
    pub tenant_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub max_signals_per_rule_per_min: u64,
    pub suppressed_in_window: u64,
    pub overflow: bool,
    pub transitioned: bool,
}

/// Decision returned by [`Tier0RuleFloodBreaker::check_signal_at`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloodBreakerDecision {
    Allow,
    ThrottleSilent,
    ThrottleWithWarning(Tier0ThrottleWarning),
}

struct FloodBreakerTable {
    entries: HashMap<(String, String), RuleFloodWindowState>,
    /// Overflow buckets keyed by tenant (R2 D-9: one shared bucket let tenant A's key spray
    /// suppress tenant B's first signal). Bounded; past the bound tenants share one bucket.
    overflow: HashMap<String, RuleFloodWindowState>,
    warnings: VecDeque<Tier0ThrottleWarning>,
}

/// Most tenants that get their own breaker overflow bucket.
const TIER0_BREAKER_MAX_OVERFLOW_TENANTS: usize = 1024;

/// Self-healing, bounded-memory per-`(tenant_id, rule_id)` Tier-0 signal flood circuit breaker
/// (`NAN-6091 Part A`).
///
/// Tracks emitted signals over a 60-second 1s-granularity sliding window per `(tenant_id, rule_id)`.
/// When a single rule exceeds `max_signals_per_rule_per_min`:
/// - Soft-throttles ONLY that `(tenant_id, rule_id)` — sibling rules and sibling tenants continue
///   emitting signals at 100%.
/// - Increments atomic `signals_suppressed_total`.
/// - Emits a single rate-limited `tracing::warn!` on transition into throttled state (and at most
///   once per 60-second window while still flooding).
/// - Auto-clears cleanly once the sliding window advances below the limit (zero restart required).
/// - Bounds tracked rule cardinality at `max_tracked_rules` (default `4096`), preferring eviction
///   of stale or unthrottled entries and routing excess traffic to [`TIER0_BREAKER_OVERFLOW_KEY`]
///   when all tracked slots are actively throttled so active flood quotas can never be reset.
pub struct Tier0RuleFloodBreaker {
    epoch: Instant,
    max_signals_per_rule_per_min: u64,
    max_tracked_rules: usize,
    window: Duration,
    table: Mutex<FloodBreakerTable>,
    signals_suppressed_total: AtomicU64,
    /// Over-cap signals let through by the one-per-second trickle (R2 A4.6).
    signals_trickled_total: AtomicU64,
    warn_emissions: AtomicU64,
}

impl Default for Tier0RuleFloodBreaker {
    fn default() -> Self {
        Self::new(
            DEFAULT_TIER0_MAX_SIGNALS_PER_RULE_PER_MIN,
            DEFAULT_TIER0_MAX_TRACKED_RULES,
        )
    }
}

impl std::fmt::Debug for Tier0RuleFloodBreaker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tier0RuleFloodBreaker")
            .field(
                "max_signals_per_rule_per_min",
                &self.max_signals_per_rule_per_min,
            )
            .field("max_tracked_rules", &self.max_tracked_rules)
            .field("tracked_rules", &self.tracked_rule_count())
            .field(
                "signals_suppressed_total",
                &self.signals_suppressed_total.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl Tier0RuleFloodBreaker {
    /// Construct a flood breaker from environment variables:
    /// - `NANO_TIER0_MAX_SIGNALS_PER_RULE_PER_MIN` (default `600`, `0` disables throttling)
    /// - `NANO_TIER0_MAX_TRACKED_RULES` (default `4096`)
    pub fn from_env() -> Self {
        let max_per_min = std::env::var("NANO_TIER0_MAX_SIGNALS_PER_RULE_PER_MIN")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_TIER0_MAX_SIGNALS_PER_RULE_PER_MIN);
        let max_tracked = std::env::var("NANO_TIER0_MAX_TRACKED_RULES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_TIER0_MAX_TRACKED_RULES);
        Self::new(max_per_min, max_tracked)
    }

    /// Create a flood breaker with explicit per-minute signal cap (`0` disables throttling)
    /// and bounded rule-table capacity (`>= 1`).
    pub fn new(max_signals_per_rule_per_min: u64, max_tracked_rules: usize) -> Self {
        Self::with_epoch(
            max_signals_per_rule_per_min,
            max_tracked_rules,
            Instant::now(),
        )
    }

    /// Create a flood breaker pinned to a deterministic `epoch` (useful for tests).
    pub fn with_epoch(
        max_signals_per_rule_per_min: u64,
        max_tracked_rules: usize,
        epoch: Instant,
    ) -> Self {
        let cap = max_tracked_rules.max(1);
        Self {
            epoch,
            max_signals_per_rule_per_min,
            max_tracked_rules: cap,
            window: Duration::from_secs(TIER0_BREAKER_WINDOW_SECS),
            table: Mutex::new(FloodBreakerTable {
                entries: HashMap::with_capacity(cap.min(256)),
                overflow: HashMap::new(),
                warnings: VecDeque::new(),
            }),
            signals_suppressed_total: AtomicU64::new(0),
            signals_trickled_total: AtomicU64::new(0),
            warn_emissions: AtomicU64::new(0),
        }
    }

    /// Configured per-`(tenant, rule)` per-minute cap (`0` = throttling disabled).
    pub fn max_signals_per_rule_per_min(&self) -> u64 {
        self.max_signals_per_rule_per_min
    }

    /// Configured maximum number of tracked `(tenant, rule)` entries.
    pub fn max_tracked_rules(&self) -> usize {
        self.max_tracked_rules
    }

    /// Cumulative signals soft-throttled across all rules & tenants.
    pub fn signals_suppressed_total(&self) -> u64 {
        self.signals_suppressed_total.load(Ordering::Relaxed)
    }

    /// Current number of entries retained in the bounded rule table.
    pub fn tracked_rule_count(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    #[cfg(test)]
    pub(crate) fn warn_emissions(&self) -> u64 {
        self.warn_emissions.load(Ordering::Relaxed)
    }

    #[inline]
    fn normalize_tenant(tenant_id: &str) -> String {
        let trimmed = tenant_id.trim();
        if trimmed.is_empty() {
            "default".to_string()
        } else {
            trimmed.to_ascii_lowercase()
        }
    }

    #[inline]
    fn rule_key_for_match(m: &Tier0Match) -> String {
        let uid = m.rule_uid.trim();
        if !uid.is_empty() {
            uid.to_string()
        } else {
            m.rule_id.to_string()
        }
    }

    /// Decide whether a signal from `(tenant_id, rule_id)` may be emitted right now.
    ///
    /// Returns `true` to allow emission, `false` to soft-throttle this `(tenant_id, rule_id)`.
    pub fn allow_signal(&self, tenant_id: &str, rule_id: &str, rule_name: &str) -> bool {
        self.allow_signal_at(tenant_id, rule_id, rule_name, Instant::now())
    }

    /// Deterministic time-parameterized variant of [`Self::allow_signal`].
    pub fn allow_signal_at(
        &self,
        tenant_id: &str,
        rule_id: &str,
        rule_name: &str,
        now: Instant,
    ) -> bool {
        matches!(
            self.check_signal_at(tenant_id, rule_id, rule_name, now),
            FloodBreakerDecision::Allow
        )
    }

    /// Evaluate per-`(tenant, rule)` flood admission and return whether a rate-limited
    /// [`Tier0ThrottleWarning`] should be surfaced to `NanoSignalProcessor` (`A4.6`).
    pub fn check_signal_at(
        &self,
        tenant_id: &str,
        rule_id: &str,
        rule_name: &str,
        now: Instant,
    ) -> FloodBreakerDecision {
        if self.max_signals_per_rule_per_min == 0 {
            return FloodBreakerDecision::Allow;
        }
        let tenant = Self::normalize_tenant(tenant_id);
        let rule_key = rule_id.trim();
        let cur_sec = now.saturating_duration_since(self.epoch).as_secs();

        // Capture warn metadata while holding the mutex, then log after releasing the lock.
        let warn_payload: Option<Tier0ThrottleWarning> = {
            let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let lookup_key = (tenant.clone(), rule_key.to_string());
            let mut use_overflow = false;

            if !table.entries.contains_key(&lookup_key)
                && table.entries.len() >= self.max_tracked_rules
            {
                // 1. Evict stale entries whose 60s sliding window has completely elapsed.
                let window = self.window;
                table
                    .entries
                    .retain(|_, st| now.saturating_duration_since(st.last_seen) < window);

                // 2. If still at capacity under active high-cardinality traffic, evict ONLY an
                //    unthrottled entry (`effective_count < max_per_min`, oldest `last_seen`).
                //    NEVER evict an actively throttled key (which would reset its quota to 0!);
                //    if ALL slots are actively throttled, route to the dedicated overflow bucket.
                if table.entries.len() >= self.max_tracked_rules {
                    let max_per_min = self.max_signals_per_rule_per_min;
                    if let Some(oldest_unthrottled) = table
                        .entries
                        .iter()
                        .filter(|(_, st)| st.effective_count_at(cur_sec) < max_per_min)
                        .min_by_key(|(_, st)| st.last_seen)
                        .map(|(k, _)| k.clone())
                    {
                        table.entries.remove(&oldest_unthrottled);
                    } else {
                        use_overflow = true;
                    }
                }
            }

            let entry = if use_overflow {
                let okey = if table.overflow.contains_key(&tenant)
                    || table.overflow.len() < TIER0_BREAKER_MAX_OVERFLOW_TENANTS
                {
                    tenant.clone()
                } else {
                    String::new()
                };
                table
                    .overflow
                    .entry(okey)
                    .or_insert_with(|| RuleFloodWindowState::new(cur_sec, now))
            } else {
                table
                    .entries
                    .entry(lookup_key)
                    .or_insert_with(|| RuleFloodWindowState::new(cur_sec, now))
            };
            entry.advance(cur_sec, self.max_signals_per_rule_per_min);
            entry.last_seen = now;

            if entry.window_count < self.max_signals_per_rule_per_min {
                let slot = (cur_sec % TIER0_BREAKER_WINDOW_SECS) as usize;
                entry.buckets[slot] = entry.buckets[slot].saturating_add(1);
                entry.window_count = entry.window_count.saturating_add(1);
                entry.throttled_since = None;
                if entry.window_count >= self.max_signals_per_rule_per_min {
                    entry.cap_reached_sec = Some(cur_sec);
                }
                return FloodBreakerDecision::Allow;
            }

            // R2 A4.6: over the cap, still let one signal per second through per rule. A burst
            // of junk then cannot hide a later real hit for the rest of the minute, and the
            // flood stays bounded at cap + 60 per minute. Suppressed signals keep raising the
            // throttle warning, which drives the API's Tier-1 gap sweep.
            if !use_overflow
                && entry.cap_reached_sec.is_some_and(|c| c != cur_sec)
                && entry.last_trickle_sec != Some(cur_sec)
            {
                entry.last_trickle_sec = Some(cur_sec);
                self.signals_trickled_total.fetch_add(1, Ordering::Relaxed);
                return FloodBreakerDecision::Allow;
            }

            self.signals_suppressed_total
                .fetch_add(1, Ordering::Relaxed);
            entry.suppressed_in_window = entry.suppressed_in_window.saturating_add(1);
            let transitioned = entry.throttled_since.is_none();
            if transitioned {
                entry.throttled_since = Some(now);
            }
            let should_warn = transitioned
                || entry
                    .last_warned
                    .is_none_or(|prev| now.saturating_duration_since(prev) >= self.window);
            if should_warn {
                entry.last_warned = Some(now);
                let suppressed_in_window = entry.suppressed_in_window;
                let warn_rule_id = if use_overflow {
                    TIER0_BREAKER_OVERFLOW_KEY.to_string()
                } else {
                    rule_key.to_string()
                };
                let warning = Tier0ThrottleWarning {
                    tenant_id: tenant.clone(),
                    rule_id: warn_rule_id,
                    rule_name: rule_name.to_string(),
                    max_signals_per_rule_per_min: self.max_signals_per_rule_per_min,
                    suppressed_in_window,
                    overflow: use_overflow,
                    transitioned,
                };
                if table.warnings.len() >= TIER0_BREAKER_MAX_PENDING_WARNINGS {
                    table.warnings.pop_front();
                }
                table.warnings.push_back(warning.clone());
                Some(warning)
            } else {
                None
            }
        };

        if let Some(warning) = warn_payload {
            self.warn_emissions.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                tenant_id = %warning.tenant_id,
                rule_id = %warning.rule_id,
                rule_name = %warning.rule_name,
                overflow = warning.overflow,
                max_signals_per_rule_per_min = warning.max_signals_per_rule_per_min,
                suppressed_in_window = warning.suppressed_in_window,
                transitioned = warning.transitioned,
                "Tier-0 rule flood circuit breaker soft-throttling noisy rule; sibling rules and tenants unaffected"
            );
            return FloodBreakerDecision::ThrottleWithWarning(warning);
        }

        FloodBreakerDecision::ThrottleSilent
    }

    /// Over-cap signals let through by the one-per-second trickle (R2 A4.6).
    pub fn signals_trickled_total(&self) -> u64 {
        self.signals_trickled_total.load(Ordering::Relaxed)
    }

    /// Number of queued throttle warnings waiting to be drained (`A4.6`).
    pub fn pending_warning_count(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .warnings
            .len()
    }

    /// Drain all queued [`Tier0ThrottleWarning`] notifications recorded since the last drain (`A4.6`).
    pub fn drain_warnings(&self) -> Vec<Tier0ThrottleWarning> {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        table.warnings.drain(..).collect()
    }

    /// Returns `true` when at least one rule is actively throttled right now (`A4.6`).
    pub fn is_throttled(&self) -> bool {
        self.metrics().active_throttled_rules > 0
    }

    /// Build a prominent synthetic meta [`Tier0Signal`] representing a flood-breaker throttle
    /// event so downstream consumers (`NanoSignalProcessor`) surface an operator alert (`A4.6`).
    pub fn to_synthetic_warning_signal(warn: &Tier0ThrottleWarning, now_ms: i64) -> Tier0Signal {
        let event_id = uuid::Uuid::new_v4().to_string();
        let timestamp = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(now_ms)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_default();
        let matched_event = serde_json::json!({
            "id": event_id,
            "class_uid": 2004,
            "source_type": "nano_tier0_breaker",
            "event_time_ms": now_ms,
            "ingest_time_ms": now_ms,
            "timestamp": timestamp,
            "_nano_tier0_throttle_warning": true,
            "throttled_tenant_id": warn.tenant_id,
            "throttled_rule_id": warn.rule_id,
            "throttled_rule_name": warn.rule_name,
            "max_signals_per_rule_per_min": warn.max_signals_per_rule_per_min,
            "suppressed_in_window": warn.suppressed_in_window,
            "overflow": warn.overflow,
            "transitioned": warn.transitioned,
            "message": format!(
                "Tier-0 flood circuit breaker throttled rule '{}' ({}) in tenant '{}' after reaching {}/min cap ({} suppressed in window)",
                warn.rule_name,
                warn.rule_id,
                warn.tenant_id,
                warn.max_signals_per_rule_per_min,
                warn.suppressed_in_window
            ),
        });
        Tier0Signal {
            seq: 0,
            event_id,
            tenant_id: warn.tenant_id.clone(),
            source_type: "nano_tier0_breaker".to_string(),
            class_uid: 2004,
            ocsf_version: "1.10.0".to_string(),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms,
            rule_id: TIER0_THROTTLE_WARNING_RULE_ID,
            rule_uid: TIER0_THROTTLE_WARNING_RULE_UID.to_string(),
            rule_name: format!("Tier-0 Flood Breaker Throttled: {}", warn.rule_name),
            severity: "high".to_string(),
            matched_event,
        }
    }

    /// Filter a batch of [`Tier0Match`]es for `tenant_id`, retaining every match allowed by the
    /// per-`(tenant, rule)` sliding window and soft-throttling only flooding rules.
    pub fn filter_matches(&self, tenant_id: &str, matches: Vec<Tier0Match>) -> Vec<Tier0Match> {
        self.filter_matches_at(tenant_id, matches, Instant::now())
    }

    /// Deterministic time-parameterized variant of [`Self::filter_matches`].
    pub fn filter_matches_at(
        &self,
        tenant_id: &str,
        matches: Vec<Tier0Match>,
        now: Instant,
    ) -> Vec<Tier0Match> {
        if self.max_signals_per_rule_per_min == 0 || matches.is_empty() {
            return matches;
        }
        let mut allowed = Vec::with_capacity(matches.len());
        for m in matches {
            let rule_key = Self::rule_key_for_match(&m);
            if self.allow_signal_at(tenant_id, &rule_key, &m.rule_name, now) {
                allowed.push(m);
            }
        }
        allowed
    }

    /// Snapshot current breaker telemetry, auto-expiring any rules whose 60s window has recovered.
    pub fn metrics(&self) -> Tier0BreakerMetrics {
        self.metrics_at(Instant::now())
    }

    /// Deterministic time-parameterized variant of [`Self::metrics`].
    pub fn metrics_at(&self, now: Instant) -> Tier0BreakerMetrics {
        let signals_suppressed_total = self.signals_suppressed_total.load(Ordering::Relaxed);
        if self.max_signals_per_rule_per_min == 0 {
            return Tier0BreakerMetrics {
                signals_suppressed_total,
                active_throttled_rules: 0,
                max_signals_per_rule_per_min: 0,
                throttled_rules: Vec::new(),
            };
        }
        let cur_sec = now.saturating_duration_since(self.epoch).as_secs();
        let mut active: Vec<String> = {
            let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let mut list = Vec::new();
            for ((tenant, rule), st) in table.entries.iter_mut() {
                if st.is_throttled_at(cur_sec, self.max_signals_per_rule_per_min) {
                    list.push(format!("{tenant}:{rule}"));
                } else if st.throttled_since.is_some() {
                    // Self-heal expired throttle marker cleanly on scrape.
                    st.advance(cur_sec, self.max_signals_per_rule_per_min);
                }
            }
            for (tenant, overflow) in table.overflow.iter_mut() {
                if overflow.is_throttled_at(cur_sec, self.max_signals_per_rule_per_min) {
                    if tenant.is_empty() {
                        list.push(TIER0_BREAKER_OVERFLOW_KEY.to_string());
                    } else {
                        list.push(format!("{tenant}:{TIER0_BREAKER_OVERFLOW_KEY}"));
                    }
                } else if overflow.throttled_since.is_some() {
                    overflow.advance(cur_sec, self.max_signals_per_rule_per_min);
                }
            }
            list
        };
        active.sort();
        let active_throttled_rules = active.len();
        active.truncate(TIER0_BREAKER_MAX_REPORTED_RULES);
        Tier0BreakerMetrics {
            signals_suppressed_total,
            active_throttled_rules,
            max_signals_per_rule_per_min: self.max_signals_per_rule_per_min,
            throttled_rules: active,
        }
    }
}

// =============================================================================
// Bounded In-Memory Tier-0 Real-Time Signal Ring Buffer & HTTP Client (NAN-6027)
// =============================================================================

/// A real-time Tier-0 signal emitted at ingest and buffered in [`Tier0SignalRingBuffer`].
///
/// Carries the full canonical OCSF `1.10.0` `matched_event` payload alongside monotonic sequence
/// metadata so `NanoSignalProcessor` can score, deduplicate, create PostgreSQL alerts, and emit
/// `class_uid = 2004` (`Detection Finding`) records in `< 50 ms` without any ClickHouse round-trip.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tier0Signal {
    /// Strictly monotonic per-buffer sequence number (starts at 1).
    pub seq: u64,
    /// Canonical UUID string of the matched OCSF record (`OcsfRecord::id`).
    pub event_id: String,
    /// Tenant scope carried by the ingest request (`X-Tenant-Id` or `"default"`).
    pub tenant_id: String,
    /// Normalized source type of the matched record (used for RBAC provenance).
    pub source_type: String,
    /// OCSF `class_uid` of the matched record.
    pub class_uid: u32,
    /// OCSF schema version string (e.g. `"1.10.0"`).
    pub ocsf_version: String,
    /// Event timestamp in epoch milliseconds.
    pub event_time_ms: i64,
    /// Ingest arrival timestamp in epoch milliseconds.
    pub ingest_time_ms: i64,
    /// Compact numeric Tier-0 rule ID.
    pub rule_id: u32,
    /// External rule UUID / string ID (PostgreSQL `detection_rules.id`).
    pub rule_uid: String,
    /// Human-readable detection rule name.
    pub rule_name: String,
    /// Rule severity label (`critical`, `high`, `medium`, `low`, `informational`).
    pub severity: String,
    /// Full matched OCSF record payload (enriched with `id`, `source_type`, `class_uid`,
    /// `event_time_ms`, `ingest_time_ms`, `ocsf_version`, and RFC 3339 `timestamp`).
    pub matched_event: Value,
}

/// Request payload accepted by `PUT /internal/detections/tier0/rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier0RuleSyncRequest {
    pub rules: Vec<Tier0RuleSpec>,
}

/// Page of real-time Tier-0 signals returned by `GET /internal/detections/tier0/signals`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Tier0SignalsResponse {
    /// Process/server startup UUIDv4 minted once per boot so consumers detect restarts & seq resets.
    #[serde(default)]
    pub boot_id: String,
    pub signals: Vec<Tier0Signal>,
    /// Sequence watermark to pass as `since_seq` on the next poll.
    pub next_seq: u64,
    /// Highest sequence number ever pushed into this ring buffer.
    pub latest_seq: u64,
    /// Lowest sequence number still retained in the ring buffer (`None` when empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oldest_seq: Option<u64>,
    /// Cumulative count of oldest signals evicted because consumers fell behind `capacity`.
    pub dropped_total: u64,
    /// R3-a5-2: highest sequence number ever evicted. Fair eviction can drop a signal from the
    /// middle of the ring while an older one stays, so `oldest_seq` alone no longer shows a
    /// gap: a consumer whose cursor is below this value lost undrained signals.
    #[serde(default)]
    pub max_evicted_seq: u64,
    /// Current number of buffered signals.
    pub buffered: usize,
    /// Maximum capacity of the ring buffer.
    pub capacity: usize,
    /// True when the Tier-0 flood circuit breaker throttled one or more rules (`A4.6`).
    #[serde(default)]
    pub signals_throttled: bool,
    /// Cumulative signals suppressed by the Tier-0 flood circuit breaker (`A4.6`).
    #[serde(default)]
    pub signals_suppressed_total: u64,
    /// Currently throttled `tenant:rule` keys reported by the Tier-0 flood circuit breaker (`A4.6`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub throttled_rules: Vec<String>,
}

/// Status & telemetry snapshot returned by `GET /internal/detections/tier0/status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Tier0StatusResponse {
    /// Process/server startup UUIDv4 minted once per boot so consumers detect restarts & seq resets.
    #[serde(default)]
    pub boot_id: String,
    pub rules_loaded: usize,
    pub generation: u64,
    pub telemetry: Tier0TelemetrySnapshot,
    pub ring_buffered: usize,
    pub ring_capacity: usize,
    pub ring_latest_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ring_oldest_seq: Option<u64>,
    pub ring_dropped_total: u64,
    /// Per-rule flood circuit breaker telemetry (`NAN-6091`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaker: Option<Tier0BreakerMetrics>,
}

/// Non-blocking, bounded in-memory ring buffer for Tier-0 real-time detection signals.
///
/// Guarantees O(1) push with drop-oldest backpressure so slow or offline signal consumers
/// can never stall OCSF log ingestion.
pub struct Tier0SignalRingBuffer {
    boot_id: String,
    capacity: usize,
    /// Signals and the per-tenant fairness index, under one lock (R3-a5-6).
    state: Mutex<RingState>,
    latest_seq: AtomicU64,
    dropped_total: AtomicU64,
    /// Highest seq evicted (R3-a5-2).
    max_evicted_seq: AtomicU64,
    pushed_total: AtomicU64,
    signals_throttled: AtomicBool,
    throttled_suppressed_total: AtomicU64,
    throttled_rules: Mutex<BTreeSet<String>>,
}

/// Ring contents plus the indexes that make a fair eviction O(log n) (R3-a5-6, a5-8).
///
/// Eviction when full (round 3 #9, refined): the victim is the oldest signal of the tenant
/// holding the most, so one tenant's flood displaces its own backlog. Tenants holding fewer
/// than `small_threshold` signals count as ONE group for this choice: thousands of tenant ids
/// with a signal or two each can no longer make a large tenant's undrained backlog "the
/// heaviest" and push it out (R3-a5-8). Every structure is updated in O(log n), so a push no
/// longer scans every tenant and the ring under the lock (it was ~11x slower with 16k tenants).
#[derive(Default)]
struct RingState {
    /// Signals by seq (drain order).
    signals: BTreeMap<u64, Tier0Signal>,
    /// Seqs held by each tenant, oldest first.
    per_tenant: HashMap<String, VecDeque<u64>>,
    /// Tenants holding at least `small_threshold` signals, as (count, Reverse(tenant)); the last
    /// entry is the heaviest (ties: the smallest tenant id, as before).
    heavy: BTreeSet<(usize, std::cmp::Reverse<String>)>,
    /// Seqs held by tenants below `small_threshold` (the small-tenant group).
    small: BTreeSet<u64>,
}

impl RingState {
    fn add(&mut self, sig: Tier0Signal, small_threshold: usize) {
        let (seq, tenant) = (sig.seq, sig.tenant_id.clone());
        self.signals.insert(seq, sig);
        let q = self.per_tenant.entry(tenant.clone()).or_default();
        let old = q.len();
        q.push_back(seq);
        let new = old + 1;
        if old >= small_threshold {
            self.heavy.remove(&(old, std::cmp::Reverse(tenant.clone())));
            self.heavy.insert((new, std::cmp::Reverse(tenant)));
        } else if new >= small_threshold {
            for s in q.iter().take(old) {
                self.small.remove(s);
            }
            self.heavy.insert((new, std::cmp::Reverse(tenant)));
        } else {
            self.small.insert(seq);
        }
    }

    /// Remove the oldest signal of `tenant` (always the front of its queue).
    fn pop_oldest_of(&mut self, tenant: &str, small_threshold: usize) -> Option<Tier0Signal> {
        let q = self.per_tenant.get_mut(tenant)?;
        let old = q.len();
        let seq = q.pop_front()?;
        let new = old - 1;
        if old >= small_threshold {
            self.heavy.remove(&(old, std::cmp::Reverse(tenant.to_string())));
            if new >= small_threshold {
                self.heavy.insert((new, std::cmp::Reverse(tenant.to_string())));
            } else {
                self.small.extend(q.iter().copied());
            }
        } else {
            self.small.remove(&seq);
        }
        if q.is_empty() {
            self.per_tenant.remove(tenant);
        }
        self.signals.remove(&seq)
    }

    /// Pick and remove the eviction victim.
    fn evict_one(&mut self, small_threshold: usize) -> Option<Tier0Signal> {
        let heaviest = self.heavy.iter().next_back().map(|(c, t)| (*c, t.0.clone()));
        let group = self.small.len();
        let tenant = match heaviest {
            Some((c, t)) if c >= group => t,
            _ => {
                let seq = *self.small.iter().next()?;
                self.signals.get(&seq)?.tenant_id.clone()
            }
        };
        self.pop_oldest_of(&tenant, small_threshold)
    }
}

impl Default for Tier0SignalRingBuffer {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_TIER0_SIGNAL_RING_CAPACITY)
    }
}

impl std::fmt::Debug for Tier0SignalRingBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let buffered = self.state.lock().unwrap_or_else(|e| e.into_inner()).signals.len();
        f.debug_struct("Tier0SignalRingBuffer")
            .field("boot_id", &self.boot_id)
            .field("capacity", &self.capacity)
            .field("buffered", &buffered)
            .field("latest_seq", &self.latest_seq.load(Ordering::Acquire))
            .field("dropped_total", &self.dropped_total.load(Ordering::Relaxed))
            .finish()
    }
}

impl Tier0SignalRingBuffer {
    /// Rewrite the matched events held in the ring with `scrub(tenant_id, matched_event)`, which
    /// returns true when it changed the event. Signals stay (same seq), only their payload is
    /// scrubbed. Wave 6B (R3-a3-14): a GDPR erasure must not leave the subject in the ring.
    pub fn scrub_matched_events(&self, scrub: &dyn Fn(&str, &mut Value) -> bool) -> usize {
        let Ok(mut st) = self.state.lock() else {
            return 0;
        };
        let mut n = 0usize;
        for sig in st.signals.values_mut() {
            let tenant = sig.tenant_id.clone();
            if scrub(&tenant, &mut sig.matched_event) {
                n += 1;
            }
        }
        n
    }

    /// Create a bounded Tier-0 signal ring buffer retaining at most `capacity.max(1)` signals,
    /// minting a fresh UUIDv4 `boot_id` once for the lifetime of this server/process instance.
    pub fn with_capacity(capacity: usize) -> Self {
        Self::with_capacity_and_boot_id(capacity, uuid::Uuid::new_v4().to_string())
    }

    /// Create a bounded Tier-0 signal ring buffer with an explicit `boot_id` (UUIDv4).
    pub fn with_capacity_and_boot_id(capacity: usize, boot_id: impl Into<String>) -> Self {
        let cap = capacity.max(1);
        let raw_boot_id = boot_id.into();
        let boot_id = if raw_boot_id.trim().is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            raw_boot_id
        };
        Self {
            boot_id,
            capacity: cap,
            state: Mutex::new(RingState::default()),
            latest_seq: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
            max_evicted_seq: AtomicU64::new(0),
            pushed_total: AtomicU64::new(0),
            signals_throttled: AtomicBool::new(false),
            throttled_suppressed_total: AtomicU64::new(0),
            throttled_rules: Mutex::new(BTreeSet::new()),
        }
    }

    /// Unique UUIDv4 minted once at startup for this Tier-0 ring buffer instance.
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).signals.len()
    }

    /// Tenants holding fewer signals than this count as one group for fair eviction.
    fn small_tenant_threshold(&self) -> usize {
        (self.capacity / 64).max(2)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn latest_seq(&self) -> u64 {
        self.latest_seq.load(Ordering::Acquire)
    }

    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    pub fn pushed_total(&self) -> u64 {
        self.pushed_total.load(Ordering::Relaxed)
    }

    /// Push all `matches` produced for a batch of `records` into the ring buffer.
    ///
    /// Strictly monotonic `seq` values are assigned under the short buffer lock so concurrent
    /// ingest worker threads always append in strictly ascending `seq` order.
    pub fn push_matches(
        &self,
        tenant_id: &str,
        records: &[OcsfRecord],
        matches: &[Tier0Match],
    ) -> usize {
        if matches.is_empty() {
            return 0;
        }

        // Pre-build signal envelopes outside the lock to minimize critical section time.
        let mut prepared = Vec::with_capacity(matches.len());
        for m in matches {
            let Some(rec) = records.get(m.record_index) else {
                continue;
            };
            let event_id = uuid::Uuid::from_bytes(rec.id).to_string();
            let mut matched_event = enrich_matched_event_payload(rec, &event_id, tenant_id);
            if let Some(ref computed) = m.computed_fields {
                if let Value::Object(ref mut obj) = matched_event {
                    for (k, v) in computed {
                        obj.insert(k.clone(), v.clone());
                    }
                }
            }
            prepared.push(Tier0Signal {
                seq: 0,
                event_id,
                tenant_id: tenant_id.to_string(),
                source_type: rec.source_type.clone(),
                class_uid: rec.class_uid,
                ocsf_version: rec.ocsf_version.as_str().to_string(),
                event_time_ms: rec.event_time_ms,
                ingest_time_ms: rec.ingest_time_ms,
                rule_id: m.rule_id,
                rule_uid: m.rule_uid.clone(),
                rule_name: m.rule_name.clone(),
                severity: m.severity.clone(),
                matched_event,
            });
        }
        if prepared.is_empty() {
            return 0;
        }

        let count = prepared.len();
        let mut dropped = 0u64;
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for mut sig in prepared {
                let seq = self.latest_seq.fetch_add(1, Ordering::AcqRel) + 1;
                sig.seq = seq;
                dropped += self.push_fair(&mut guard, sig);
            }
        }
        if dropped > 0 {
            self.dropped_total.fetch_add(dropped, Ordering::Relaxed);
        }
        self.pushed_total.fetch_add(count as u64, Ordering::Relaxed);
        count
    }

    /// Append one signal; when full, evict per [`RingState`] (the heaviest tenant's oldest
    /// signal, small tenants grouped). Seq order is kept. Returns signals dropped (0 or 1).
    fn push_fair(&self, state: &mut RingState, sig: Tier0Signal) -> u64 {
        let threshold = self.small_tenant_threshold();
        let mut dropped = 0;
        if state.signals.len() >= self.capacity {
            if let Some(old) = state.evict_one(threshold) {
                self.max_evicted_seq.fetch_max(old.seq, Ordering::AcqRel);
                dropped = 1;
            }
        }
        state.add(sig, threshold);
        dropped
    }

    /// Drain up to `limit` signals with `seq > since_seq` without removing them from the ring
    /// (allowing multiple readers or safe consumer retries).
    pub fn drain_since(&self, since_seq: u64, limit: usize) -> Tier0SignalsResponse {
        let clamped_limit = limit.clamp(1, MAX_TIER0_DRAIN_LIMIT);
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let latest_seq = self.latest_seq.load(Ordering::Acquire);
        let dropped_total = self.dropped_total.load(Ordering::Relaxed);
        let oldest_seq = guard.signals.keys().next().copied();
        let buffered = guard.signals.len();

        let signals: Vec<Tier0Signal> = guard
            .signals
            .range(since_seq.saturating_add(1)..)
            .take(clamped_limit)
            .map(|(_, s)| s.clone())
            .collect();

        let next_seq = signals
            .last()
            .map(|s| s.seq)
            .unwrap_or_else(|| since_seq.min(latest_seq));
        let signals_throttled = self.signals_throttled.load(Ordering::Acquire);
        let signals_suppressed_total = self.throttled_suppressed_total.load(Ordering::Relaxed);
        let throttled_rules: Vec<String> = self
            .throttled_rules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .take(TIER0_BREAKER_MAX_REPORTED_RULES)
            .cloned()
            .collect();

        Tier0SignalsResponse {
            boot_id: self.boot_id.clone(),
            signals,
            next_seq,
            latest_seq,
            oldest_seq,
            dropped_total,
            max_evicted_seq: self.max_evicted_seq.load(Ordering::Acquire),
            buffered,
            capacity: self.capacity,
            signals_throttled,
            signals_suppressed_total,
            throttled_rules,
        }
    }

    /// Push a single synthetic meta warning [`Tier0Signal`] into the ring buffer (`A4.6`).
    pub fn push_throttle_warning_signal(
        &self,
        warn: &Tier0ThrottleWarning,
        now_ms: i64,
    ) -> Tier0Signal {
        let mut sig = Tier0RuleFloodBreaker::to_synthetic_warning_signal(warn, now_ms);
        self.signals_throttled.store(true, Ordering::Release);
        {
            let mut set = self.throttled_rules.lock().unwrap_or_else(|e| e.into_inner());
            if set.len() < TIER0_BREAKER_MAX_REPORTED_RULES {
                set.insert(format!("{}:{}", warn.tenant_id, warn.rule_id));
            }
        }
        let mut dropped = 0u64;
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let seq = self.latest_seq.fetch_add(1, Ordering::AcqRel) + 1;
            sig.seq = seq;
            dropped += self.push_fair(&mut guard, sig.clone());
        }
        if dropped > 0 {
            self.dropped_total.fetch_add(dropped, Ordering::Relaxed);
        }
        self.pushed_total.fetch_add(1, Ordering::Relaxed);
        sig
    }

    /// Drain up to `limit` signals with `seq > since_seq` while surfacing live [`Tier0RuleFloodBreaker`]
    /// throttling telemetry (`signals_throttled`, `signals_suppressed_total`, `throttled_rules`)
    /// and pushing any newly queued synthetic throttle warning signals into the ring (`A4.6`).
    pub fn drain_since_with_breaker(
        &self,
        since_seq: u64,
        limit: usize,
        breaker: &Tier0RuleFloodBreaker,
    ) -> Tier0SignalsResponse {
        let now_ms = chrono::Utc::now().timestamp_millis();
        for warn in breaker.drain_warnings() {
            let _ = self.push_throttle_warning_signal(&warn, now_ms);
        }
        let mut resp = self.drain_since(since_seq, limit);
        let b_metrics = breaker.metrics();
        resp.signals_suppressed_total = resp
            .signals_suppressed_total
            .max(b_metrics.signals_suppressed_total);
        // Carbon-16 P0-3: report LIVE throttling state (`active_throttled_rules > 0`) rather than
        // sticky lifetime `signals_suppressed_total > 0` / `self.signals_throttled`, preventing a
        // permanent 250ms PG write & 15s Tier-1 gap-sweep storm after a single past flood recovers.
        resp.signals_throttled = b_metrics.active_throttled_rules > 0;
        resp.throttled_rules = b_metrics
            .throttled_rules
            .into_iter()
            .take(TIER0_BREAKER_MAX_REPORTED_RULES)
            .collect();
        resp
    }

    /// Push matches filtered through `breaker` so flooding `(tenant, rule)` pairs are
    /// soft-throttled BEFORE allocating signal envelopes or touching the ring buffer (`NAN-6091`),
    /// emitting a prominent synthetic throttle warning signal on transition into throttled state
    /// and setting `signals_throttled` on subsequent drains (`A4.6`).
    pub fn push_matches_with_breaker(
        &self,
        tenant_id: &str,
        records: &[OcsfRecord],
        matches: &[Tier0Match],
        breaker: &Tier0RuleFloodBreaker,
    ) -> usize {
        if matches.is_empty() {
            return 0;
        }
        if breaker.max_signals_per_rule_per_min() == 0 {
            return self.push_matches(tenant_id, records, matches);
        }
        let now = Instant::now();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut allowed = Vec::with_capacity(matches.len());
        let mut warnings = Vec::new();
        let mut suppressed_here = 0u64;
        for m in matches {
            let rule_key = Tier0RuleFloodBreaker::rule_key_for_match(m);
            match breaker.check_signal_at(tenant_id, &rule_key, &m.rule_name, now) {
                FloodBreakerDecision::Allow => allowed.push(m.clone()),
                FloodBreakerDecision::ThrottleSilent => {
                    suppressed_here += 1;
                }
                FloodBreakerDecision::ThrottleWithWarning(warn) => {
                    suppressed_here += 1;
                    warnings.push(warn);
                }
            }
        }
        if suppressed_here > 0 {
            self.signals_throttled.store(true, Ordering::Release);
            self.throttled_suppressed_total
                .fetch_add(suppressed_here, Ordering::Relaxed);
        }
        let mut pushed = if allowed.is_empty() {
            0
        } else {
            self.push_matches(tenant_id, records, &allowed)
        };
        for warn in warnings {
            let _ = self.push_throttle_warning_signal(&warn, now_ms);
            pushed += 1;
        }
        pushed
    }

    /// Build a combined status snapshot of the Tier-0 rule engine and signal ring buffer.
    pub fn status(&self, engine: &Tier0DetectionEngine) -> Tier0StatusResponse {
        self.status_inner(engine, None)
    }

    /// Build a combined status snapshot including per-rule flood circuit breaker telemetry (`NAN-6091`).
    pub fn status_with_breaker(
        &self,
        engine: &Tier0DetectionEngine,
        breaker: &Tier0RuleFloodBreaker,
    ) -> Tier0StatusResponse {
        self.status_inner(engine, Some(breaker.metrics()))
    }

    fn status_inner(
        &self,
        engine: &Tier0DetectionEngine,
        breaker: Option<Tier0BreakerMetrics>,
    ) -> Tier0StatusResponse {
        let idx = engine.index.load();
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Tier0StatusResponse {
            boot_id: self.boot_id.clone(),
            rules_loaded: idx.total_rules,
            generation: idx.generation,
            telemetry: engine.telemetry(),
            ring_buffered: guard.signals.len(),
            ring_capacity: self.capacity,
            ring_latest_seq: self.latest_seq.load(Ordering::Acquire),
            ring_oldest_seq: guard.signals.keys().next().copied(),
            ring_dropped_total: self.dropped_total.load(Ordering::Relaxed),
            breaker,
        }
    }
}

fn enrich_matched_event_payload(rec: &OcsfRecord, event_id: &str, tenant_id: &str) -> Value {
    let mut payload = match &rec.payload {
        Value::Object(map) => Value::Object(map.clone()),
        other => serde_json::json!({ "raw": other }),
    };
    if let Value::Object(ref mut obj) = payload {
        // Carbon-16 P1-7: always set canonical NanoStore UUIDv8 on `id` and `_id` so alert pivots
        // (`fetch_log_by_id`) resolve reliably even if a parsed event carried a top-level vendor `id`.
        if let Some(prev_id) = obj.get("id").and_then(Value::as_str).map(str::to_string) {
            if !prev_id.is_empty() && prev_id != event_id {
                let unmapped = obj
                    .entry("unmapped".to_string())
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                if let Some(u) = unmapped.as_object_mut() {
                    u.entry("_vendor_id".to_string())
                        .or_insert_with(|| Value::String(prev_id));
                }
            }
        }
        obj.insert("id".to_string(), Value::String(event_id.to_string()));
        obj.insert("_id".to_string(), Value::String(event_id.to_string()));
        obj.entry("class_uid".to_string())
            .or_insert_with(|| Value::from(rec.class_uid));
        if !rec.source_type.is_empty() {
            obj.entry("source_type".to_string())
                .or_insert_with(|| Value::String(rec.source_type.clone()));
        }
        obj.entry("event_time_ms".to_string())
            .or_insert_with(|| Value::from(rec.event_time_ms));
        obj.entry("ingest_time_ms".to_string())
            .or_insert_with(|| Value::from(rec.ingest_time_ms));
        obj.entry("ocsf_version".to_string())
            .or_insert_with(|| Value::String(rec.ocsf_version.as_str().to_string()));
        if !obj.contains_key("timestamp") {
            if let Some(dt) = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(rec.event_time_ms)
            {
                obj.insert("timestamp".to_string(), Value::String(dt.to_rfc3339()));
            }
        }
        if !tenant_id.is_empty() && tenant_id != "default" {
            obj.entry("tenant_id".to_string())
                .or_insert_with(|| Value::String(tenant_id.to_string()));
        }
    }
    payload
}

/// Lightweight HTTP client for talking to `nanostore`'s internal Tier-0 detection endpoints
/// (`PUT /internal/detections/tier0/rules`, `GET /internal/detections/tier0/signals`,
/// `GET /internal/detections/tier0/status`) and posting OCSF `1.10.0` `class_uid = 2004`
/// findings back to `POST /ingest`.
#[derive(Clone)]
pub struct Tier0IngestClient {
    base_url: String,
    ingest_url: String,
    client: reqwest::Client,
    ingest_token: Option<String>,
    internal_control_token: Option<String>,
}

impl std::fmt::Debug for Tier0IngestClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tier0IngestClient")
            .field("base_url", &self.base_url)
            .field("ingest_url", &self.ingest_url)
            .field("has_ingest_token", &self.ingest_token.is_some())
            .field(
                "has_internal_control_token",
                &self.internal_control_token.is_some(),
            )
            .finish()
    }
}

impl Tier0IngestClient {
    /// Construct a client from an ingest URL such as `http://127.0.0.1:18080/ingest`
    /// or a bare base URL such as `http://127.0.0.1:18080`.
    pub fn from_ingest_url(ingest_url: &str) -> Result<Self> {
        let trimmed = ingest_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(anyhow!("nanostore ingest URL must not be empty"));
        }
        let (base_url, resolved_ingest_url) = if let Some(prefix) = trimmed.strip_suffix("/ingest") {
            (prefix.trim_end_matches('/').to_string(), trimmed.to_string())
        } else {
            (trimmed.to_string(), format!("{trimmed}/ingest"))
        };
        // Round 3 #6: trust the internal CA and present the mTLS client identity when configured.
        let client = crate::internal_tls::apply_client_tls(reqwest::Client::builder())?
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| anyhow!("failed to build Tier0IngestClient HTTP client: {e}"))?;
        let ingest_token = std::env::var("NANO_INGEST_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .or_else(|| {
                std::env::var("NANO_INGEST_TOKENS")
                    .ok()
                    .and_then(|raw| {
                        raw.split(',')
                            .map(str::trim)
                            .find(|s| !s.is_empty())
                            .map(str::to_string)
                    })
            });
        let internal_control_token = std::env::var("NANO_INTERNAL_CONTROL_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .or_else(|| {
                std::env::var("NANO_OCSF_INTERNAL_TOKEN")
                    .ok()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
            });
        Ok(Self {
            base_url,
            ingest_url: resolved_ingest_url,
            client,
            ingest_token,
            internal_control_token,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn ingest_url(&self) -> &str {
        &self.ingest_url
    }

    pub fn with_ingest_token(mut self, token: Option<String>) -> Self {
        self.ingest_token = token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
        self
    }

    /// Configure the `X-Nano-Internal-Token` sent to `/internal/detections/tier0/*` routes (P0-2).
    pub fn with_internal_control_token(mut self, token: Option<String>) -> Self {
        self.internal_control_token = token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
        self
    }

    /// Atomically hot-swap Tier-0 detection rules on the `nanostore` ingest front door.
    pub async fn sync_rules(&self, rules: &[Tier0RuleSpec]) -> Result<RuleLoadReport> {
        let url = format!("{}/internal/detections/tier0/rules", self.base_url);
        let mut req = self.client.put(&url);
        if let Some(ref token) = self.internal_control_token {
            req = req.header("x-nano-internal-token", token);
        }
        let resp = req
            .json(&Tier0RuleSyncRequest {
                rules: rules.to_vec(),
            })
            .send()
            .await
            .map_err(|e| anyhow!("PUT {url} failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("PUT {url} returned HTTP {status}: {body}"));
        }
        resp.json::<RuleLoadReport>()
            .await
            .map_err(|e| anyhow!("failed to decode RuleLoadReport from {url}: {e}"))
    }

    /// Drain real-time Tier-0 signals with `seq > since_seq` (up to `limit`).
    pub async fn drain_signals(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<Tier0SignalsResponse> {
        let clamped = limit.clamp(1, MAX_TIER0_DRAIN_LIMIT);
        let url = format!(
            "{}/internal/detections/tier0/signals?since_seq={since_seq}&limit={clamped}",
            self.base_url
        );
        let mut req = self.client.get(&url);
        if let Some(ref token) = self.internal_control_token {
            req = req.header("x-nano-internal-token", token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| anyhow!("GET {url} failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("GET {url} returned HTTP {status}: {body}"));
        }
        resp.json::<Tier0SignalsResponse>()
            .await
            .map_err(|e| anyhow!("failed to decode Tier0SignalsResponse from {url}: {e}"))
    }

    /// Query live Tier-0 detection engine & ring buffer status.
    pub async fn status(&self) -> Result<Tier0StatusResponse> {
        let url = format!("{}/internal/detections/tier0/status", self.base_url);
        let mut req = self.client.get(&url);
        if let Some(ref token) = self.internal_control_token {
            req = req.header("x-nano-internal-token", token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| anyhow!("GET {url} failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("GET {url} returned HTTP {status}: {body}"));
        }
        resp.json::<Tier0StatusResponse>()
            .await
            .map_err(|e| anyhow!("failed to decode Tier0StatusResponse from {url}: {e}"))
    }

    /// Emit a batch of OCSF `1.10.0` `class_uid = 2004` (`Detection Finding`) JSON payloads
    /// back into `nanostore` via `POST /ingest` (`x-source-type: detection_finding`).
    pub async fn ingest_ocsf_findings(
        &self,
        tenant_id: Option<&str>,
        findings: &[Value],
    ) -> Result<()> {
        self.ingest_ocsf_events("signals", tenant_id, findings)
            .await
    }

    /// Emit a batch of OCSF JSON payloads into `nanostore` via `POST /ingest` with the given
    /// `x-source-type` and optional `x-tenant-id` headers.
    pub async fn ingest_ocsf_events(
        &self,
        source_type: &str,
        tenant_id: Option<&str>,
        events: &[Value],
    ) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut req = self.client.post(&self.ingest_url);
        if !source_type.trim().is_empty() {
            req = req.header("x-source-type", source_type.trim());
        }
        if let Some(tid) = tenant_id.map(str::trim).filter(|t| !t.is_empty()) {
            req = req.header("x-tenant-id", tid);
        }
        // Carbon-08 P1-1 / Carbon-16 P0-2: attach deterministic `Idempotency-Key` per finding/event
        // batch so retries after client timeouts or concurrent outbox drainers never duplicate rows!
        let idemp_key = {
            let mut buf = Vec::with_capacity(64 + events.len() * 40);
            buf.extend_from_slice(source_type.trim().as_bytes());
            buf.push(b'|');
            buf.extend_from_slice(tenant_id.unwrap_or("default").trim().as_bytes());
            buf.push(b'|');
            for ev in events {
                if let Some(uid) = ev
                    .pointer("/metadata/uid")
                    .or_else(|| ev.pointer("/finding_info/uid"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    buf.extend_from_slice(uid.as_bytes());
                } else if let Ok(s) = serde_json::to_vec(ev) {
                    buf.extend_from_slice(&s);
                }
                buf.push(b'\n');
            }
            format!(
                "tier0-{}",
                crate::storage::hex_encode(&crate::storage::sha256(&buf))
            )
        };
        req = req.header("idempotency-key", idemp_key);
        if let Some(ref token) = self.ingest_token {
            req = req.header("x-nano-ingest-token", token);
        }
        if let Some(ref token) = self.internal_control_token {
            req = req.header("x-nano-internal-token", token);
        }
        let resp = req
            .json(events)
            .send()
            .await
            .map_err(|e| anyhow!("POST {} failed: {e}", self.ingest_url))?;
        let status = resp.status();
        if !status.is_success() {
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let body = resp.text().await.unwrap_or_default();
            if let Some(ra) = retry_after {
                return Err(anyhow!(
                    "POST {} returned HTTP {status} [retry_after={ra}s]: {body}",
                    self.ingest_url
                ));
            }
            return Err(anyhow!(
                "POST {} returned HTTP {status}: {body}",
                self.ingest_url
            ));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_bucket_with_prefilter(
    rules: &[CompiledTier0Rule],
    prefilter: &BucketPrefilter,
    tenant_id: Option<&str>,
    record_index: usize,
    record: &OcsfRecord,
    scratch: &mut PrefilterScratch,
    rules_checked: &mut u64,
    ast_evals: &mut u64,
    pruned_total: &mut u64,
    breaker_ctx: Option<(&Tier0RuleFloodBreaker, Instant)>,
    matches: &mut Vec<Tier0Match>,
) {
    let eligible = prefilter.eligible_rule_count(tenant_id);
    if eligible == 0 {
        return;
    }
    *rules_checked += eligible as u64;

    prefilter.collect_candidates(record, scratch);

    let mut bucket_ast_evals = 0usize;
    for &rule_idx in &scratch.candidates {
        let rule = &rules[rule_idx];
        if !rule.allows_tenant(tenant_id) {
            continue;
        }
        bucket_ast_evals += 1;
        if let Some(computed_fields) = rule.evaluate_record(record) {
            if let Some((breaker, now)) = breaker_ctx {
                let tid = tenant_id.unwrap_or("default");
                let rkey_trimmed = rule.rule_uid.trim();
                let rule_id_fallback;
                let rule_key = if !rkey_trimmed.is_empty() {
                    rkey_trimmed
                } else {
                    rule_id_fallback = rule.rule_id.to_string();
                    rule_id_fallback.as_str()
                };
                if !breaker.allow_signal_at(tid, rule_key, &rule.name, now) {
                    continue;
                }
            }
            matches.push(Tier0Match {
                record_index,
                event_id: record.id,
                event_time_ms: record.event_time_ms,
                ingest_time_ms: record.ingest_time_ms,
                class_uid: record.class_uid,
                rule_id: rule.rule_id,
                rule_uid: rule.rule_uid.clone(),
                rule_name: rule.name.clone(),
                severity: rule.severity.clone(),
                computed_fields,
            });
        }
    }

    *ast_evals += bucket_ast_evals as u64;
    *pruned_total += eligible.saturating_sub(bucket_ast_evals) as u64;
}

#[inline]
pub(crate) fn is_nano_replay_record(record: &OcsfRecord) -> bool {
    record
        .payload
        .get("unmapped")
        .and_then(|u| u.get("_nano_replay"))
        .and_then(Value::as_bool)
        == Some(true)
}

fn push_leaf_values(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Null => {}
        Value::Array(arr) => {
            for elem in arr {
                push_leaf_values(elem, out);
            }
        }
        other => out.push(json_value_to_canonical_string(other)),
    }
}

enum FastLookup<'a> {
    Hit(Cow<'a, str>),
    Missing,
    Fallback,
}

#[inline]
fn leaf_to_fast_lookup<'a>(v: &'a Value, transform: ValueTransform) -> FastLookup<'a> {
    match v {
        Value::Null => FastLookup::Missing,
        Value::String(s) => {
            if s.is_empty() {
                return FastLookup::Missing;
            }
            let st = s.trim();
            if st.starts_with('[') && st.ends_with(']') {
                return FastLookup::Fallback;
            }
            match transform {
                ValueTransform::Identity => FastLookup::Hit(Cow::Borrowed(s.as_str())),
                other => {
                    let transformed = other.apply(s);
                    if transformed.is_empty() {
                        FastLookup::Missing
                    } else {
                        FastLookup::Hit(Cow::Owned(transformed))
                    }
                }
            }
        }
        Value::Bool(b) => {
            let raw = if *b { "true" } else { "false" };
            match transform {
                ValueTransform::Identity => FastLookup::Hit(Cow::Borrowed(raw)),
                other => {
                    let transformed = other.apply(raw);
                    if transformed.is_empty() {
                        FastLookup::Missing
                    } else {
                        FastLookup::Hit(Cow::Owned(transformed))
                    }
                }
            }
        }
        Value::Number(n) => {
            let raw = canonical_number_string(n);
            match transform {
                ValueTransform::Identity => FastLookup::Hit(Cow::Owned(raw)),
                other => {
                    let transformed = other.apply(&raw);
                    if transformed.is_empty() {
                        FastLookup::Missing
                    } else {
                        FastLookup::Hit(Cow::Owned(transformed))
                    }
                }
            }
        }
        Value::Array(_) | Value::Object(_) => FastLookup::Fallback,
    }
}

/// Zero-allocation dotted path lookup for standard JSON objects (`NAN-6235`).
/// Returns `FastLookup::Fallback` for arrays, JSON-string containers, object leaves, or
/// multi-prefix flat dotted keys so `CompatAdapter` semantics stay 100% identical.
#[inline]
fn fast_lookup_precomputed<'a>(
    payload: &'a Value,
    cand: &PrecomputedCandidate,
) -> FastLookup<'a> {
    let path = cand.physical_path.as_str();
    if path.is_empty() {
        return FastLookup::Missing;
    }
    if cand.has_brackets {
        return FastLookup::Fallback;
    }
    if let Some(obj) = payload.as_object() {
        if let Some(v) = obj.get(path) {
            if !v.is_null() && v.as_str() != Some("") {
                return leaf_to_fast_lookup(v, cand.transform);
            }
        }
    }

    const MAX_TRACKED_ANCESTORS: usize = 8;
    let mut ancestors: [Option<&serde_json::Map<String, Value>>; MAX_TRACKED_ANCESTORS] =
        [None; MAX_TRACKED_ANCESTORS];
    let mut ancestor_count = 0usize;
    let mut cur = payload;
    let seg_count = cand.segments.len();
    for (idx, seg) in cand.segments.iter().enumerate() {
        match cur {
            Value::Object(obj) => {
                let remaining = seg_count - idx - 1;
                if let Some(next) = obj.get(seg.as_str()) {
                    if remaining == 0 {
                        return leaf_to_fast_lookup(next, cand.transform);
                    }
                    if matches!(next, Value::Object(_)) {
                        // Track ancestors that could still resolve a flat dotted prefix key
                        // (e.g. `unmapped["a.b"]` when `unmapped["a"]` exists without `"b"`).
                        // For `idx == 0` with `remaining == 1`, `payload.get(path)` already
                        // checked the only possible flat dotted key.
                        if (idx > 0 || remaining >= 2) && ancestor_count < MAX_TRACKED_ANCESTORS {
                            ancestors[ancestor_count] = Some(obj);
                            ancestor_count += 1;
                        } else if idx > 0 || remaining >= 2 {
                            return FastLookup::Fallback;
                        }
                        cur = next;
                        continue;
                    }
                    if matches!(next, Value::Array(_) | Value::String(_)) {
                        return FastLookup::Fallback;
                    }
                    // `next` is Null/Bool/Number with remaining segments: check flat dotted keys
                    // (matching `visit_json_path_values`) before treating as missing.
                    let rest = &path[cand.segment_offsets[idx]..];
                    if let Some(flat) = obj.get(rest) {
                        if !flat.is_null() && flat.as_str() != Some("") {
                            return leaf_to_fast_lookup(flat, cand.transform);
                        }
                    }
                    if (idx > 0 || remaining >= 2) && obj.keys().any(|k| k.contains('.')) {
                        return FastLookup::Fallback;
                    }
                    for anc in ancestors[..ancestor_count].iter().flatten() {
                        if anc.keys().any(|k| k.contains('.')) {
                            return FastLookup::Fallback;
                        }
                    }
                    return FastLookup::Missing;
                } else {
                    if remaining > 0 {
                        let rest = &path[cand.segment_offsets[idx]..];
                        if let Some(flat) = obj.get(rest) {
                            if !flat.is_null() && flat.as_str() != Some("") {
                                return leaf_to_fast_lookup(flat, cand.transform);
                            }
                        }
                        if (idx > 0 || remaining >= 2) && obj.keys().any(|k| k.contains('.')) {
                            return FastLookup::Fallback;
                        }
                    }
                    for anc in ancestors[..ancestor_count].iter().flatten() {
                        if anc.keys().any(|k| k.contains('.')) {
                            return FastLookup::Fallback;
                        }
                    }
                    return FastLookup::Missing;
                }
            }
            Value::Array(_) | Value::String(_) => return FastLookup::Fallback,
            _ => {
                for anc in ancestors[..ancestor_count].iter().flatten() {
                    if anc.keys().any(|k| k.contains('.')) {
                        return FastLookup::Fallback;
                    }
                }
                return FastLookup::Missing;
            }
        }
    }
    leaf_to_fast_lookup(cur, cand.transform)
}

#[inline]
fn fast_lookup_path_str<'a>(
    payload: &'a Value,
    path: &str,
    transform: ValueTransform,
) -> FastLookup<'a> {
    if path.is_empty() {
        return FastLookup::Missing;
    }
    if path.contains("[]") || path.ends_with('.') {
        return FastLookup::Fallback;
    }
    if let Some(obj) = payload.as_object() {
        if let Some(v) = obj.get(path) {
            if !v.is_null() && v.as_str() != Some("") {
                return leaf_to_fast_lookup(v, transform);
            }
        }
    }

    const MAX_TRACKED_ANCESTORS: usize = 8;
    let mut ancestors: [Option<&serde_json::Map<String, Value>>; MAX_TRACKED_ANCESTORS] =
        [None; MAX_TRACKED_ANCESTORS];
    let mut ancestor_count = 0usize;
    let mut cur = payload;
    let mut rest = path;
    let mut depth = 0usize;
    while !rest.is_empty() {
        let (seg, next_rest) = match rest.split_once('.') {
            Some((head, tail)) => (head, tail),
            None => (rest, ""),
        };
        let has_more_dots = next_rest.contains('.');
        match cur {
            Value::Object(obj) => {
                if let Some(next) = obj.get(seg) {
                    if next_rest.is_empty() {
                        return leaf_to_fast_lookup(next, transform);
                    }
                    if matches!(next, Value::Object(_)) {
                        if (depth > 0 || has_more_dots) && ancestor_count < MAX_TRACKED_ANCESTORS {
                            ancestors[ancestor_count] = Some(obj);
                            ancestor_count += 1;
                        } else if depth > 0 || has_more_dots {
                            return FastLookup::Fallback;
                        }
                        cur = next;
                        rest = next_rest;
                        depth += 1;
                        continue;
                    }
                    if matches!(next, Value::Array(_) | Value::String(_)) {
                        return FastLookup::Fallback;
                    }
                    if let Some(flat) = obj.get(rest) {
                        if !flat.is_null() && flat.as_str() != Some("") {
                            return leaf_to_fast_lookup(flat, transform);
                        }
                    }
                    if (depth > 0 || has_more_dots) && obj.keys().any(|k| k.contains('.')) {
                        return FastLookup::Fallback;
                    }
                    for anc in ancestors[..ancestor_count].iter().flatten() {
                        if anc.keys().any(|k| k.contains('.')) {
                            return FastLookup::Fallback;
                        }
                    }
                    return FastLookup::Missing;
                } else {
                    if !next_rest.is_empty() {
                        if let Some(flat) = obj.get(rest) {
                            if !flat.is_null() && flat.as_str() != Some("") {
                                return leaf_to_fast_lookup(flat, transform);
                            }
                        }
                        if (depth > 0 || has_more_dots) && obj.keys().any(|k| k.contains('.')) {
                            return FastLookup::Fallback;
                        }
                    }
                    for anc in ancestors[..ancestor_count].iter().flatten() {
                        if anc.keys().any(|k| k.contains('.')) {
                            return FastLookup::Fallback;
                        }
                    }
                    return FastLookup::Missing;
                }
            }
            Value::Array(_) | Value::String(_) => return FastLookup::Fallback,
            _ => {
                for anc in ancestors[..ancestor_count].iter().flatten() {
                    if anc.keys().any(|k| k.contains('.')) {
                        return FastLookup::Fallback;
                    }
                }
                return FastLookup::Missing;
            }
        }
    }
    leaf_to_fast_lookup(cur, transform)
}

#[inline]
fn extract_field_values_with_plan<'a>(
    plan: &PrefilterFieldPlan,
    record: &'a OcsfRecord,
) -> BorrowedFieldValues<'a> {
    if let Some(kind) = plan.envelope {
        if let Some(val) = kind.extract(record) {
            return BorrowedFieldValues::Scalar(val);
        }
    }
    let precomputed = if CompatAdapter::is_v2(record.ocsf_version) {
        plan.v2_candidates.as_deref()
    } else {
        plan.v1_candidates.as_deref()
    };
    if let Some(cands) = precomputed {
        for cand in cands {
            match fast_lookup_precomputed(&record.payload, cand) {
                FastLookup::Hit(cow) => return BorrowedFieldValues::Scalar(cow),
                FastLookup::Missing => continue,
                FastLookup::Fallback => {
                    return extract_field_values_compat_fallback(&plan.field, record);
                }
            }
        }
        return BorrowedFieldValues::Empty;
    }
    extract_field_values_for_record(&plan.field, record)
}

/// Extract all canonical values for `field` on `record`, combining:
/// 1. Direct [`OcsfRecord`] envelope fields (`class_uid`, `source_type`, etc.),
/// 2. Zero-alloc borrowed `Value::String` / `Value::Bool` JSON leaf lookup (`NAN-6235`),
/// 3. OCSF 1.8/1.9 <-> 2.0 `CompatAdapter` scalar resolution & transforms,
/// 4. Dotted array-leaf traversal (`file.hashes.value`, `observables.value`, `enrichments.value`,
///    and primitive arrays) when intermediate/leaf nodes are JSON arrays (NEW-P1-7a).
#[inline]
fn extract_field_values_for_record<'a>(
    field: &str,
    record: &'a OcsfRecord,
) -> BorrowedFieldValues<'a> {
    if let Some(kind) = EnvelopeFieldKind::from_field(field) {
        if let Some(val) = kind.extract(record) {
            return BorrowedFieldValues::Scalar(val);
        }
    }
    // Fast zero-alloc check for the common 1.x direct field case (no renames/transforms/provenance).
    let src_opt = (!record.source_type.is_empty()).then_some(record.source_type.as_str());
    let resolved = CompatAdapter::resolve_field(
        field,
        record.ocsf_version,
        record.class_uid,
        src_opt,
    );
    let has_source_hints = resolved.candidates.iter().any(|c| c.source_type_hint.is_some());
    if !has_source_hints {
        for cand in &resolved.candidates {
            match fast_lookup_path_str(&record.payload, &cand.physical_path, cand.transform) {
                FastLookup::Hit(cow) => return BorrowedFieldValues::Scalar(cow),
                FastLookup::Missing => continue,
                FastLookup::Fallback => {
                    return extract_field_values_compat_fallback(field, record);
                }
            }
        }
        return BorrowedFieldValues::Empty;
    }
    extract_field_values_compat_fallback(field, record)
}

fn extract_field_values_compat_fallback<'a>(
    field: &str,
    record: &'a OcsfRecord,
) -> BorrowedFieldValues<'a> {
    let src_opt = (!record.source_type.is_empty()).then_some(record.source_type.as_str());
    let scalar = CompatAdapter::extract_value_from_json(
        &record.payload,
        field,
        record.ocsf_version,
        record.class_uid,
        src_opt,
    );
    if !scalar.is_empty() {
        // If the resolved JSON leaf itself is a JSON array (e.g. `tags: ["a", "b"]`), also
        // expose its individual leaf elements so equality/literal checks match elements cleanly.
        if scalar.starts_with('[') && scalar.ends_with(']') {
            let mut vals = collect_compat_array_values(
                &record.payload,
                field,
                record.ocsf_version,
                record.class_uid,
                src_opt,
            );
            if !vals.is_empty() {
                if !vals.iter().any(|v| v == &scalar) {
                    vals.push(scalar);
                }
                return BorrowedFieldValues::Multi(vals.into_iter().map(Cow::Owned).collect());
            }
        }
        return BorrowedFieldValues::Scalar(Cow::Owned(scalar));
    }
    let mut vals = collect_compat_array_values(
        &record.payload,
        field,
        record.ocsf_version,
        record.class_uid,
        src_opt,
    );
    match vals.len() {
        0 => BorrowedFieldValues::Empty,
        1 => BorrowedFieldValues::Scalar(Cow::Owned(vals.pop().unwrap())),
        _ => BorrowedFieldValues::Multi(vals.into_iter().map(Cow::Owned).collect()),
    }
}

fn collect_compat_array_values(
    payload: &Value,
    logical_path: &str,
    version: crate::types::OcsfVersion,
    class_uid: u32,
    source_type: Option<&str>,
) -> Vec<String> {
    CompatAdapter::extract_values_from_json(payload, logical_path, version, class_uid, source_type)
}

#[inline]
fn eval_op_on_values<S: AsRef<str>>(op: &CiOp, slice: &[S]) -> bool {
    if slice.is_empty() {
        return op.eval_str("");
    }
    if op.is_negated_neq() {
        slice.iter().all(|v| op.eval_str(v.as_ref()))
    } else {
        slice.iter().any(|v| op.eval_str(v.as_ref()))
    }
}

pub(crate) fn eval_node_on_record(node: &CiFilterNode, record: &OcsfRecord) -> bool {
    match node {
        CiFilterNode::True => true,
        CiFilterNode::Compare { field, op } => {
            if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                let src_opt =
                    (!record.source_type.is_empty()).then_some(record.source_type.as_str());
                return eval_array_single_field_json(
                    &record.payload,
                    arr_path,
                    sub_path,
                    op,
                    Some((record.ocsf_version, record.class_uid, src_opt)),
                );
            }
            let vals = extract_field_values_for_record(field, record);
            eval_op_on_values(op, vals.as_slice())
        }
        CiFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            // Round 3 #8: `a[].b` paths flatten nested arrays (`elem(attacks[].tactics, ...)`);
            // also descends into bare `unmapped.*` and JSON-encoded array strings.
            let src_opt = (!record.source_type.is_empty()).then_some(record.source_type.as_str());
            let elems = extract_array_elems_owned(
                &record.payload,
                array_path,
                Some((record.ocsf_version, record.class_uid, src_opt)),
            );
            if elems.is_empty() {
                return false;
            }
            elems.iter().any(|elem| {
                predicates.iter().all(|(sub, op)| {
                    if sub.is_empty() {
                        op.eval_str(&json_value_to_canonical_string(elem))
                    } else {
                        let vals = extract_json_leaf_strings(elem, sub, false);
                        eval_op_on_values(op, &vals)
                    }
                })
            })
        }
        CiFilterNode::Keyword {
            needle_lower,
            ac,
            glob_re,
        } => {
            if needle_lower.is_empty() {
                return true;
            }
            json_any_leaf_matches(&record.payload, &|s| {
                if let Some(re) = glob_re {
                    re.is_match(s)
                } else {
                    match ac {
                        Some(a) if s.is_ascii() => a.is_match(s),
                        _ => s.to_lowercase().contains(needle_lower.as_str()),
                    }
                }
            })
        }
        CiFilterNode::And(children) => {
            children.iter().all(|c| eval_node_on_record(c, record))
        }
        CiFilterNode::Or(children) => children.iter().any(|c| eval_node_on_record(c, record)),
        CiFilterNode::Not(inner) => !eval_node_on_record(inner, record),
    }
}

fn snapshot_rename_source(
    old_name: &str,
    record: &OcsfRecord,
    overlay: &serde_json::Map<String, Value>,
    hidden: &HashSet<String>,
) -> Option<Value> {
    if let Some(v) = overlay.get(old_name) {
        return Some(v.clone());
    }
    if hidden.contains(old_name) {
        return None;
    }
    let vals = extract_field_values_for_record(old_name, record);
    let slice = vals.as_slice();
    match slice.len() {
        0 => None,
        1 => Some(Value::String(slice[0].as_ref().to_owned())),
        _ => {
            // Strip any trailing raw JSON-array string appended by
            // `extract_field_values_for_record` for primitive arrays so the renamed
            // `Value::Array` carries clean elements.
            let elems = if slice.len() >= 2
                && slice
                    .last()
                    .is_some_and(|last| last.starts_with('[') && last.ends_with(']'))
                && serde_json::from_str::<Value>(slice.last().unwrap().as_ref())
                    .ok()
                    .and_then(|v| v.as_array().map(|a| a.len()))
                    == Some(slice.len() - 1)
            {
                &slice[..slice.len() - 1]
            } else {
                slice
            };
            if elems.len() == 1 {
                Some(Value::String(elems[0].as_ref().to_owned()))
            } else {
                Some(Value::Array(
                    elems
                        .iter()
                        .map(|s| Value::String(s.as_ref().to_owned()))
                        .collect(),
                ))
            }
        }
    }
}

fn merge_risk_factor_value(overlay: &mut serde_json::Map<String, Value>, val: Value) {
    let mut incoming: Vec<Value> = match val {
        Value::String(s) => s
            .split('\u{1f}')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| Value::String(p.to_string()))
            .collect(),
        Value::Array(arr) => arr
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .flat_map(|s| {
                s.split('\u{1f}')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(|p| Value::String(p.to_string()))
                    .collect::<Vec<_>>()
            })
            .collect(),
        _ => Vec::new(),
    };
    if let Some(Value::Array(existing)) = overlay.get_mut("risk_factors") {
        if !existing.is_empty() && incoming.starts_with(existing.as_slice()) {
            // Chained `| risk` already accumulated prior factors via `concat(risk_factors, "\u{1f}", factor)`.
            *existing = incoming;
        } else {
            existing.append(&mut incoming);
        }
    } else {
        overlay.insert("risk_factors".to_string(), Value::Array(incoming));
    }
}

#[inline]
fn lookup_tier0_scalar(
    record: &OcsfRecord,
    overlay: &serde_json::Map<String, Value>,
    hidden: &HashSet<String>,
    field: &str,
) -> String {
    if let Some(v) = overlay.get(field) {
        return match v {
            Value::Null => String::new(),
            Value::Array(arr) => {
                let sep = if field == "risk_factors" {
                    "\u{1f}"
                } else {
                    "; "
                };
                arr.iter()
                    .map(json_value_to_canonical_string)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(sep)
            }
            other => json_value_to_canonical_string(other),
        };
    }
    if hidden.contains(field) {
        return String::new();
    }
    let vals = extract_field_values_for_record(field, record);
    vals.as_slice()
        .first()
        .map(|s| s.as_ref().to_owned())
        .unwrap_or_default()
}

fn eval_node_on_record_with_overlay(
    node: &CiFilterNode,
    record: &OcsfRecord,
    overlay: &serde_json::Map<String, Value>,
    hidden: &HashSet<String>,
) -> bool {
    match node {
        CiFilterNode::True => true,
        CiFilterNode::Compare { field, op } => {
            if let Some(v) = overlay.get(field) {
                return match v {
                    Value::Null => op.eval_str(""),
                    Value::Array(arr) => {
                        let mut vals = Vec::with_capacity(arr.len());
                        for elem in arr {
                            push_leaf_values(elem, &mut vals);
                        }
                        eval_op_on_values(op, &vals)
                    }
                    other => op.eval_str(&json_value_to_canonical_string(other)),
                };
            }
            if hidden.contains(field) {
                return op.eval_str("");
            }
            eval_node_on_record(node, record)
        }
        CiFilterNode::And(children) => children
            .iter()
            .all(|c| eval_node_on_record_with_overlay(c, record, overlay, hidden)),
        CiFilterNode::Or(children) => children
            .iter()
            .any(|c| eval_node_on_record_with_overlay(c, record, overlay, hidden)),
        CiFilterNode::Not(inner) => {
            !eval_node_on_record_with_overlay(inner, record, overlay, hidden)
        }
        CiFilterNode::Keyword {
            needle_lower,
            ac,
            glob_re,
        } => {
            if needle_lower.is_empty() {
                return true;
            }
            let matcher = |s: &str| {
                if let Some(re) = glob_re {
                    re.is_match(s)
                } else {
                    match ac {
                        Some(a) if s.is_ascii() => a.is_match(s),
                        _ => s.to_lowercase().contains(needle_lower.as_str()),
                    }
                }
            };
            if overlay.iter().any(|(k, v)| {
                !k.starts_with("__nano_where_")
                    && !hidden.contains(k)
                    && json_any_leaf_matches(v, &matcher)
            }) {
                return true;
            }
            if hidden.is_empty() && overlay.is_empty() {
                json_any_leaf_matches(&record.payload, &matcher)
            } else {
                let check_dotted = hidden.iter().any(|k| k.contains('.'))
                    || overlay.keys().any(|k| k.contains('.'));
                json_any_leaf_matches_excluding(
                    &record.payload,
                    "",
                    check_dotted,
                    hidden,
                    overlay,
                    &matcher,
                )
            }
        }
        CiFilterNode::ArrayElemMatch { .. } => eval_node_on_record(node, record),
    }
}

fn json_any_leaf_matches_excluding(
    val: &Value,
    prefix: &str,
    check_dotted: bool,
    hidden: &HashSet<String>,
    overlay: &serde_json::Map<String, Value>,
    pred: &dyn Fn(&str) -> bool,
) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => pred(s),
        Value::Bool(b) => pred(if *b { "true" } else { "false" }),
        Value::Number(n) => pred(&n.to_string()),
        Value::Array(arr) => arr.iter().any(|e| {
            json_any_leaf_matches_excluding(e, prefix, check_dotted, hidden, overlay, pred)
        }),
        Value::Object(map) => map.iter().any(|(k, v)| {
            if prefix.is_empty() && (hidden.contains(k) || overlay.contains_key(k)) {
                return false;
            }
            if check_dotted {
                let full_path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                if !prefix.is_empty()
                    && (hidden.contains(&full_path) || overlay.contains_key(&full_path))
                {
                    return false;
                }
                json_any_leaf_matches_excluding(v, &full_path, true, hidden, overlay, pred)
            } else {
                json_any_leaf_matches(v, pred)
            }
        }),
    }
}

fn eval_array_single_field_json(
    doc: &Value,
    arr_path: &str,
    sub_path: &str,
    op: &CiOp,
    compat: Option<(crate::types::OcsfVersion, u32, Option<&str>)>,
) -> bool {
    let elems = extract_array_elems_owned(doc, arr_path, compat);
    if elems.is_empty() {
        return op.eval_str("");
    }
    let check = |elem: &Value| {
        if sub_path.is_empty() {
            op.eval_str(&json_value_to_canonical_string(elem))
        } else {
            let vals = extract_json_leaf_strings(elem, sub_path, false);
            eval_op_on_values(op, &vals)
        }
    };
    if op.is_negated_neq() {
        elems.iter().all(check)
    } else {
        elems.iter().any(check)
    }
}

fn json_any_leaf_matches(val: &Value, pred: &dyn Fn(&str) -> bool) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => pred(s),
        Value::Bool(b) => pred(if *b { "true" } else { "false" }),
        Value::Number(n) => pred(&n.to_string()),
        Value::Array(arr) => arr.iter().any(|e| json_any_leaf_matches(e, pred)),
        Value::Object(map) => map.values().any(|v| json_any_leaf_matches(v, pred)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{mint_uuidv8, OcsfVersion};
    use serde_json::json;

    fn make_record(
        event_time_ms: i64,
        ingest_time_ms: i64,
        class_uid: u32,
        ocsf_version: OcsfVersion,
        payload: Value,
    ) -> OcsfRecord {
        OcsfRecord {
            id: mint_uuidv8(event_time_ms, class_uid, 1, 42),
            event_time_ms,
            ingest_time_ms,
            class_uid,
            ocsf_version,
            source_type_id: 7,
            source_type: "sysmon_ocsf".to_string(),
            payload,
            wire_bytes: 256,
            matched_rule_ids: Vec::new(),
        }
    }

    fn rule(id: u32, name: &str, npl_query: &str) -> Tier0RuleSpec {
        Tier0RuleSpec {
            rule_id: id,
            rule_uid: format!("rule-{id}"),
            name: name.to_string(),
            tenant_id: None,
            npl_query: npl_query.to_string(),
            class_uid_hint: None,
            severity: "high".to_string(),
            enabled: true,
        }
    }

    #[test]
    fn classifies_stateless_vs_stateful_npl_rules() {
        // Stateless single-event filter rules (threshold <= 1) -> Tier0Realtime
        assert_eq!(
            classify_npl_tier(r#"class_uid=1007 process.name="mimikatz.exe""#, 1).unwrap(),
            DetectionTier::Tier0Realtime
        );
        assert_eq!(
            classify_npl_tier(
                r#"class_uid=1007 | where process.cmd_line=/-enc/i | table process.name"#,
                1
            )
            .unwrap(),
            DetectionTier::Tier0Realtime
        );
        assert_eq!(
            classify_npl_tier(r#"class_uid=3002 status_id=2"#, 0).unwrap(),
            DetectionTier::Tier0Realtime
        );

        // Threshold > 1 -> Tier1Scheduled even for pure filter
        assert_eq!(
            classify_npl_tier(r#"class_uid=3002 status_id=2"#, 5).unwrap(),
            DetectionTier::Tier1Scheduled
        );

        // Stateful / aggregation / rarity / join / prevalence stages -> Tier1Scheduled
        for q in [
            r#"class_uid=3002 status_id=2 | stats count by src_endpoint.ip"#,
            r#"class_uid=3002 | timechart span=5m count by src_endpoint.ip"#,
            r#"class_uid=1007 | eventstats count by device.hostname"#,
            r#"class_uid=4001 | top 10 dst_endpoint.ip"#,
            r#"class_uid=1007 | rare 10 process.name"#,
            r#"class_uid=1007 | prevalence process.file.hashes.sha256"#,
            r#"class_uid=4001 | join inner assets on src_endpoint.ip = ip"#,
            r#"class_uid=4001 | asof_join identity on src_endpoint.ip = ip, event_time_ms >= lease_start_ms"#,
            r#"class_uid=1007 | dedup process.name"#,
        ] {
            assert_eq!(
                classify_npl_tier(q, 1).unwrap(),
                DetectionTier::Tier1Scheduled,
                "expected Tier1Scheduled for: {q}"
            );
        }
    }

    #[test]
    fn indexes_by_class_uid_and_skips_unrelated_class_buckets() {
        let engine = Tier0DetectionEngine::new();
        let report = engine
            .hot_swap_rules(vec![
                rule(1, "Proc Rule A", r#"class_uid=1007 process.name="powershell.exe""#),
                rule(2, "Proc Rule B", r#"class_uid=1007 process.cmd_line=/-encodedcommand/i"#),
                rule(3, "Auth Rule", r#"class_uid=3002 status_id=2 user.name="root""#),
                rule(4, "Wildcard IOC", r#"src_endpoint.ip="203.0.113.99""#),
            ])
            .unwrap();

        assert_eq!(report.loaded, 4);
        assert!(report.errors.is_empty());
        assert_eq!(engine.bucket_rule_count(Some(1007)), 2);
        assert_eq!(engine.bucket_rule_count(Some(3002)), 1);
        assert_eq!(engine.bucket_rule_count(None), 1);

        let now_ms = 1_760_000_000_000i64;
        // DNS event (4003): MUST evaluate ONLY the 1 wildcard rule, never 1007 or 3002 rules!
        let dns_rec = make_record(
            now_ms,
            now_ms,
            4003,
            OcsfVersion::V1_9,
            json!({
                "class_uid": 4003,
                "query": { "hostname": "example.com" },
                "src_endpoint": { "ip": "10.0.0.5" }
            }),
        );
        let m_dns = engine.evaluate_batch(&[dns_rec]);
        assert!(m_dns.is_empty());
        let t1 = engine.telemetry();
        assert_eq!(t1.events_evaluated, 1);
        assert_eq!(t1.rules_evaluated, 1, "DNS event must only evaluate wildcard bucket");
        assert_eq!(t1.matches_emitted, 0);

        // Process event (1007): evaluates 2 class-1007 rules + 1 wildcard rule = 3 rules!
        let proc_rec = make_record(
            now_ms,
            now_ms,
            1007,
            OcsfVersion::V1_9,
            json!({
                "process": {
                    "name": "powershell.exe",
                    "cmd_line": "powershell.exe -EncodedCommand ZQBjAGgAbwA="
                },
                "src_endpoint": { "ip": "203.0.113.99" }
            }),
        );
        let m_proc = engine.evaluate_batch(&[proc_rec]);
        assert_eq!(m_proc.len(), 3);
        let hit_ids: Vec<u32> = m_proc.iter().map(|m| m.rule_id).collect();
        assert_eq!(hit_ids, vec![1, 2, 4]);

        let t2 = engine.telemetry();
        assert_eq!(t2.events_evaluated, 2);
        assert_eq!(t2.rules_evaluated, 1 + 3);
        assert_eq!(t2.matches_emitted, 3);
    }

    #[test]
    fn r2_c10_legacy_field_names_fire_tier0_rules() {
        let (engine, report) = Tier0DetectionEngine::with_rules(vec![
            rule(201, "Legacy src_ip", r#"src_ip="10.9.8.7""#),
            rule(202, "Legacy user cross-class", r#"user="alice""#),
            rule(203, "Legacy command_line", r#"class_uid=1007 command_line="*whoami*""#),
            rule(204, "Native action stays native", r#"action="Denied""#),
            rule(205, "Legacy name in function-style where", r#"class_uid=1007 | where len(command_line) > 5"#),
        ])
        .unwrap();
        assert_eq!(report.loaded, 5, "{report:?}");
        let t = 1_760_200_000_000i64;
        let net = make_record(t, t, 4001, OcsfVersion::V1_10, json!({"class_uid": 4001, "src_endpoint": {"ip": "10.9.8.7"}}));
        let auth = make_record(t, t, 3002, OcsfVersion::V1_10, json!({"class_uid": 3002, "user": {"name": "alice"}}));
        let proc_ = make_record(t, t, 1007, OcsfVersion::V1_10, json!({"class_uid": 1007, "actor": {"user": {"name": "alice"}}, "process": {"cmd_line": "cmd /c whoami"}}));
        let fw = make_record(t, t, 4001, OcsfVersion::V1_10, json!({"class_uid": 4001, "action": "Denied", "activity_name": "Traffic"}));
        let matches = engine.evaluate_batch(&[net, auth, proc_, fw]);
        let mut hit: Vec<u32> = matches.iter().map(|m| m.rule_id).collect();
        hit.sort_unstable();
        // net -> 201; auth -> 202; proc -> 202 (actor), 203 and 205; fw -> 204 (OCSF `action`).
        assert_eq!(hit, vec![201, 202, 202, 203, 204, 205], "{matches:?}");
    }

    #[test]
    fn late_arriving_48h_old_event_fires_tier0_immediately() {
        let (engine, report) = Tier0DetectionEngine::with_rules(vec![rule(
            101,
            "Mimikatz Exec",
            r#"class_uid=1007 process.name="mimikatz.exe""#,
        )])
        .unwrap();
        assert_eq!(report.loaded, 1);

        let now_ms = 1_760_200_000_000i64;
        let event_time_48h_ago = now_ms - 48 * 3_600_000;
        let mut late_rec = make_record(
            event_time_48h_ago,
            now_ms,
            1007,
            OcsfVersion::V1_9,
            json!({
                "class_uid": 1007,
                "process": { "name": "mimikatz.exe", "cmd_line": "mimikatz.exe sekurlsa::logonpasswords" }
            }),
        );

        let matches = engine.evaluate_batch_and_stamp(std::slice::from_mut(&mut late_rec));
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_id, 101);
        assert_eq!(matches[0].event_time_ms, event_time_48h_ago);
        assert_eq!(matches[0].ingest_time_ms, now_ms);
        assert_eq!(late_rec.matched_rule_ids, vec![101]);
    }

    #[test]
    fn hot_swap_is_sub_millisecond_and_isolates_bad_and_tier1_rules() {
        let engine = Tier0DetectionEngine::new();

        let r1 = engine
            .hot_swap_rules(vec![
                rule(1, "Good Rule", r#"class_uid=1007 process.name="certutil.exe""#),
                rule(2, "Bad Regex", r#"class_uid=1007 process.cmd_line=/[unclosed/"#),
                rule(3, "Bad Syntax", r#"class_uid=1007 (process.name="foo""#),
                rule(
                    4,
                    "Tier1 Stats",
                    r#"class_uid=3002 status_id=2 | stats count by src_endpoint.ip"#,
                ),
                Tier0RuleSpec {
                    enabled: false,
                    ..rule(5, "Disabled Rule", r#"class_uid=1007 process.name="cmd.exe""#)
                },
            ])
            .unwrap();

        assert_eq!(r1.loaded, 1);
        assert_eq!(r1.disabled, 1);
        assert_eq!(r1.skipped_tier1, 1);
        assert_eq!(r1.errors.len(), 2);
        assert_eq!(r1.generation, 1);
        assert!(
            r1.swap_duration_us < 1_000,
            "ArcSwap hot-swap took {} us, expected < 1000 us",
            r1.swap_duration_us
        );

        let now_ms = 1_760_000_000_000i64;
        let rec = make_record(
            now_ms,
            now_ms,
            1007,
            OcsfVersion::V1_9,
            json!({ "class_uid": 1007, "process": { "name": "certutil.exe" } }),
        );
        assert_eq!(engine.evaluate_batch(&[rec.clone()]).len(), 1);

        // Hot-swap to a new rule set (verifying generation advances & old rule replaced atomically)
        let r2 = engine
            .hot_swap_rules(vec![rule(
                20,
                "Updated Rule",
                r#"class_uid=1007 process.name="bitsadmin.exe""#,
            )])
            .unwrap();
        assert_eq!(r2.loaded, 1);
        assert_eq!(r2.generation, 2);
        assert!(r2.swap_duration_us < 1_000);
        assert_eq!(engine.telemetry().hot_swap_gen, 2);
        assert!(engine.evaluate_batch(&[rec]).is_empty());

        let rec2 = make_record(
            now_ms,
            now_ms,
            1007,
            OcsfVersion::V2_0,
            json!({
                "class_uid": 1007,
                "process": { "name": "bitsadmin.exe", "command_line": "bitsadmin /transfer" }
            }),
        );
        let hits = engine.evaluate_batch(&[rec2]);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, 20);
    }

    #[test]
    fn supports_ocsf_compat_and_fail_closed_tenant_isolation() {
        let mut tenant_rule = rule(
            77,
            "Tenant A V1/V2 Cmd",
            r#"class_uid=1007 process.cmd_line icontains "whoami""#,
        );
        tenant_rule.tenant_id = Some("tenant-a".to_string());

        let (engine, report) = Tier0DetectionEngine::with_rules(vec![tenant_rule]).unwrap();
        assert_eq!(report.loaded, 1);

        let now_ms = 1_760_000_000_000i64;
        // OCSF 2.0 record uses `process.command_line`, while rule queries 1.9 `process.cmd_line`!
        let rec_v2 = make_record(
            now_ms,
            now_ms,
            1007,
            OcsfVersion::V2_0,
            json!({
                "class_uid": 1007,
                "process": { "name": "cmd.exe", "command_line": "cmd /c WHOAMI /all" }
            }),
        );

        let hits_a = engine.evaluate_batch_for_tenant("tenant-a", &[rec_v2.clone()]);
        assert_eq!(hits_a.len(), 1);
        assert_eq!(hits_a[0].rule_id, 77);

        let hits_b = engine.evaluate_batch_for_tenant("tenant-b", &[rec_v2]);
        assert!(hits_b.is_empty(), "tenant-b must never match tenant-a rules");
    }

    #[test]
    fn concurrent_hot_swap_never_drops_matching_events() {
        use std::sync::Arc;

        let (engine, _) = Tier0DetectionEngine::with_rules(vec![rule(
            1,
            "Always Match",
            r#"class_uid=1007 process.name="evil.exe""#,
        )])
        .unwrap();
        let engine = Arc::new(engine);
        let now_ms = 1_760_000_000_000i64;

        let writer_engine = Arc::clone(&engine);
        let writer = std::thread::spawn(move || {
            for gen in 2..=25u32 {
                let rep = writer_engine
                    .hot_swap_rules(vec![rule(
                        gen,
                        "Always Match",
                        r#"class_uid=1007 process.name="evil.exe""#,
                    )])
                    .unwrap();
                assert_eq!(rep.loaded, 1);
            }
        });

        let rec = make_record(
            now_ms,
            now_ms,
            1007,
            OcsfVersion::V1_9,
            json!({ "class_uid": 1007, "process": { "name": "evil.exe" } }),
        );
        let mut evaluated = 0usize;
        for _ in 0..200 {
            let hits = engine.evaluate_batch(std::slice::from_ref(&rec));
            assert_eq!(hits.len(), 1, "hot-swap must never drop an in-flight match");
            evaluated += 1;
        }
        writer.join().unwrap();

        let telem = engine.telemetry();
        assert_eq!(telem.events_evaluated, evaluated as u64);
        assert_eq!(telem.matches_emitted, evaluated as u64);
        assert_eq!(telem.hot_swap_gen, 25);
    }

    #[test]
    fn signal_ring_buffer_handles_monotonic_drain_and_bounded_eviction() {
        let (engine, rep) = Tier0DetectionEngine::with_rules(vec![rule(
            42,
            "Proc Hit",
            r#"class_uid=1007 process.name="evil.exe""#,
        )])
        .unwrap();
        assert_eq!(rep.loaded, 1);

        let ring = Tier0SignalRingBuffer::with_capacity(3);
        let now_ms = 1_760_500_000_000i64;
        let mut records: Vec<OcsfRecord> = (0..5)
            .map(|i| {
                make_record(
                    now_ms + i * 1_000,
                    now_ms + i * 1_000,
                    1007,
                    OcsfVersion::V1_9,
                    json!({
                        "class_uid": 1007,
                        "process": { "name": "evil.exe", "pid": 100 + i }
                    }),
                )
            })
            .collect();

        let matches = engine.evaluate_batch_and_stamp_for_tenant("acme", &mut records);
        assert_eq!(matches.len(), 5);
        assert!(records.iter().all(|r| r.matched_rule_ids == vec![42]));

        let pushed = ring.push_matches("acme", &records, &matches);
        assert_eq!(pushed, 5);
        assert_eq!(ring.len(), 3, "ring buffer must stay bounded at capacity 3");
        assert_eq!(ring.latest_seq(), 5);
        assert_eq!(ring.dropped_total(), 2);

        // Drain first 2 remaining (seqs 3, 4)
        let page1 = ring.drain_since(0, 2);
        assert_eq!(page1.signals.len(), 2);
        assert_eq!(page1.signals[0].seq, 3);
        assert_eq!(page1.signals[1].seq, 4);
        assert_eq!(page1.next_seq, 4);
        assert_eq!(page1.latest_seq, 5);
        assert_eq!(page1.oldest_seq, Some(3));
        assert_eq!(page1.dropped_total, 2);
        assert_eq!(page1.signals[0].tenant_id, "acme");
        assert_eq!(page1.signals[0].source_type, "sysmon_ocsf");
        assert_eq!(page1.signals[0].matched_event["process"]["name"], "evil.exe");
        assert!(page1.signals[0].matched_event["timestamp"].is_string());

        // Drain remainder after seq 4 -> only seq 5
        let page2 = ring.drain_since(page1.next_seq, 10);
        assert_eq!(page2.signals.len(), 1);
        assert_eq!(page2.signals[0].seq, 5);
        assert_eq!(page2.next_seq, 5);

        // Drain after latest -> empty, next_seq remains 5
        let page3 = ring.drain_since(page2.next_seq, 10);
        assert!(page3.signals.is_empty());
        assert_eq!(page3.next_seq, 5);

        let status = ring.status(&engine);
        assert_eq!(status.rules_loaded, 1);
        assert_eq!(status.generation, 1);
        assert_eq!(status.ring_buffered, 3);
        assert_eq!(status.ring_capacity, 3);
        assert_eq!(status.ring_latest_seq, 5);
        assert_eq!(status.ring_oldest_seq, Some(3));
        assert_eq!(status.ring_dropped_total, 2);
        assert_eq!(
            page1.boot_id, status.boot_id,
            "boot_id must remain stable across drain_since and status"
        );
        let parsed_boot = uuid::Uuid::parse_str(&status.boot_id).expect("boot_id must be valid UUID");
        assert_eq!(parsed_boot.get_version_num(), 4, "boot_id must be UUIDv4");
    }

    #[test]
    fn detection_finding_2004_records_never_retrigger_tier0_rules() {
        let (engine, rep) = Tier0DetectionEngine::with_rules(vec![
            rule(1, "Wildcard Keyword", r#"mimikatz"#),
            rule(2, "Explicit 2004", r#"class_uid=2004 severity="High""#),
        ])
        .unwrap();
        assert_eq!(rep.loaded, 2);

        let now_ms = 1_760_500_000_000i64;
        let mut finding = make_record(
            now_ms,
            now_ms,
            OCSF_CLASS_DETECTION_FINDING,
            OcsfVersion::V1_9,
            json!({
                "class_uid": 2004,
                "severity": "High",
                "message": "mimikatz detected",
            }),
        );
        finding.source_type = "detection_finding".to_string();

        let hits = engine.evaluate_batch(&[finding]);
        assert!(
            hits.is_empty(),
            "class_uid=2004 detection findings must never re-trigger Tier-0 rules"
        );
    }

    #[test]
    fn tier0_ingest_client_normalizes_base_and_ingest_urls() {
        let c1 = Tier0IngestClient::from_ingest_url("http://127.0.0.1:18080/ingest").unwrap();
        assert_eq!(c1.base_url(), "http://127.0.0.1:18080");
        assert_eq!(c1.ingest_url(), "http://127.0.0.1:18080/ingest");

        let c2 = Tier0IngestClient::from_ingest_url("http://127.0.0.1:18080/").unwrap();
        assert_eq!(c2.base_url(), "http://127.0.0.1:18080");
        assert_eq!(c2.ingest_url(), "http://127.0.0.1:18080/ingest");

        assert!(Tier0IngestClient::from_ingest_url("   ").is_err());
    }

    #[test]
    fn tier0_prefilter_1400_rules_exact_parity_and_microsecond_speed() {
        let mut specs = Vec::with_capacity(1400);

        // 700 exact-value equality rules across class 1007 (process) & 4001 (network)
        for i in 0..700u32 {
            let (cls, q) = if i % 2 == 0 {
                (
                    1007,
                    format!(r#"class_uid=1007 process.name="badproc_{i}.exe""#),
                )
            } else {
                (
                    4001,
                    format!(r#"class_uid=4001 dst_endpoint.ip="198.51.100.{}""#, (i % 250) + 1),
                )
            };
            specs.push(Tier0RuleSpec {
                class_uid_hint: Some(cls),
                ..rule(1000 + i, &format!("Exact {i}"), &q)
            });
        }

        // 350 literal substring (contains / icontains) rules
        for i in 0..350u32 {
            let q = if i % 2 == 0 {
                format!(r#"class_uid=1007 process.cmd_line icontains "evil_token_{i}""#)
            } else {
                format!(r#"class_uid=1007 process.cmd_line contains "ExactFlag_{i}""#)
            };
            specs.push(rule(2000 + i, &format!("Literal {i}"), &q));
        }

        // 250 regex rules with mandatory ASCII inner literals
        for i in 0..250u32 {
            let q = format!(r#"class_uid=1007 process.cmd_line=/--stage{i}_payload[0-9]+/i"#);
            specs.push(rule(3000 + i, &format!("Regex {i}"), &q));
        }

        // 50 IN-list exact disjunction rules
        for i in 0..50u32 {
            let q = format!(
                r#"class_uid=1007 (process.name="in_a_{i}.exe" OR process.name="in_b_{i}.exe")"#
            );
            specs.push(rule(4000 + i, &format!("InList {i}"), &q));
        }

        // 25 wildcard-bucket keyword rules
        for i in 0..25u32 {
            specs.push(rule(5000 + i, &format!("Keyword {i}"), &format!("rare_kw_{i}")));
        }

        // 25 fallback wildcard / numeric range / negated rules (unindexable -> fallback_rules)
        for i in 0..25u32 {
            let q = format!(r#"class_uid=1007 process.pid > {}"#, 90000 + i);
            specs.push(rule(6000 + i, &format!("Fallback {i}"), &q));
        }
        assert_eq!(specs.len(), 1400);

        let (engine, report) = Tier0DetectionEngine::with_rules(specs).unwrap();
        assert_eq!(report.loaded, 1400);
        assert!(report.errors.is_empty());

        let idx = engine.index_snapshot();
        let pf_stats = idx.prefilter_stats();
        assert_eq!(
            pf_stats.exact_indexed_rules
                + pf_stats.literal_indexed_rules
                + pf_stats.keyword_indexed_rules
                + pf_stats.fallback_rules,
            1400
        );
        assert!(
            pf_stats.exact_indexed_rules >= 750 && pf_stats.literal_indexed_rules >= 550,
            "expected >=1300 prefilter-indexed rules, got {pf_stats:?}"
        );

        let now_ms = 1_760_000_000_000i64;
        let test_records = vec![
            // Benign process event: hits 0 indexed rules!
            make_record(
                now_ms,
                now_ms,
                1007,
                OcsfVersion::V1_9,
                json!({
                    "class_uid": 1007,
                    "process": { "name": "chrome.exe", "cmd_line": "chrome.exe --profile-directory=Default", "pid": 420 }
                }),
            ),
            // Multi-hit event: hits exact rule 1042, literal rule 2010, regex rule 3007, keyword rule 5003, fallback rule 6000..=6005
            make_record(
                now_ms,
                now_ms,
                1007,
                OcsfVersion::V1_9,
                json!({
                    "class_uid": 1007,
                    "process": {
                        "name": "badproc_42.exe",
                        "cmd_line": "badproc_42.exe EVIL_TOKEN_10 --STAGE7_PAYLOAD99 rare_kw_3",
                        "pid": 90005
                    }
                }),
            ),
            // IN-list hit (rule 4012)
            make_record(
                now_ms,
                now_ms,
                1007,
                OcsfVersion::V1_9,
                json!({
                    "class_uid": 1007,
                    "process": { "name": "in_b_12.exe", "cmd_line": "in_b_12.exe", "pid": 12 }
                }),
            ),
            // Network exact IP hit (class 4001)
            make_record(
                now_ms,
                now_ms,
                4001,
                OcsfVersion::V1_9,
                json!({
                    "class_uid": 4001,
                    "dst_endpoint": { "ip": "198.51.100.2" }
                }),
            ),
            // Unicode case-folding haystack safety test (Kelvin sign `\u{212A}` folds to `k` in `evil_token_10`)
            make_record(
                now_ms,
                now_ms,
                1007,
                OcsfVersion::V1_9,
                json!({
                    "class_uid": 1007,
                    "process": { "name": "sh", "cmd_line": "evil_to\u{212A}en_10", "pid": 5 }
                }),
            ),
        ];

        // Compute brute-force linear-scan reference matches
        let mut expected_ids: Vec<(usize, u32)> = Vec::new();
        for (ri, rec) in test_records.iter().enumerate() {
            for r in idx
                .rules_for_class(rec.class_uid)
                .iter()
                .chain(idx.wildcard_rules().iter())
            {
                if r.matches_record(rec) {
                    expected_ids.push((ri, r.rule_id));
                }
            }
        }

        let actual = engine.evaluate_batch(&test_records);
        let actual_ids: Vec<(usize, u32)> = actual
            .iter()
            .map(|m| (m.record_index, m.rule_id))
            .collect();
        assert_eq!(
            actual_ids, expected_ids,
            "prefiltered Tier-0 evaluation must have 100% exact parity & ordering with linear scan"
        );

        let telem = engine.telemetry();
        assert!(
            telem.prefilter_pruned > telem.ast_evaluations * 4,
            "prefilter should prune the vast majority of 1400 rules: {telem:?}"
        );

        // Microsecond-per-event throughput check on 200 benign class-1007 events against 1,400 rules
        let benign_batch: Vec<OcsfRecord> = (0..200)
            .map(|_| test_records[0].clone())
            .collect();
        let t0 = Instant::now();
        let benign_hits = engine.evaluate_batch(&benign_batch);
        let elapsed_us = t0.elapsed().as_micros();
        assert!(benign_hits.is_empty());
        let us_per_event = elapsed_us as f64 / benign_batch.len() as f64;
        assert!(
            us_per_event < 2_000.0,
            "1,400-rule Tier-0 prefilter took {us_per_event:.1} us/event (expected sub-ms even in debug build)"
        );
    }

    #[test]
    fn new_p1_7a_tier0_matches_dotted_array_leaf_paths_with_exact_prefilter_parity() {
        let sha256_hit = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let specs = vec![
            rule(
                701,
                "SHA-256 Hash Exact Match",
                &format!(r#"class_uid=1001 file.hashes.value="{sha256_hit}""#),
            ),
            rule(
                702,
                "Observable Exact IOC",
                r#"observables.value="evil-c2.example.invalid""#,
            ),
            rule(
                703,
                "Enrichment Literal Substring",
                r#"class_uid=1001 enrichments.value icontains "ransomware_family""#,
            ),
            rule(
                704,
                "Process Nested Hash Regex",
                r#"class_uid=1007 process.file.hashes.value=/^deadbeef[0-9a-f]{8}$/i"#,
            ),
            rule(
                705,
                "SHA-256 Hash Negated Array Match",
                &format!(r#"class_uid=1001 file.hashes.value!="{sha256_hit}""#),
            ),
        ];

        let (engine, rep) = Tier0DetectionEngine::with_rules(specs).unwrap();
        assert_eq!(rep.loaded, 5);
        assert!(rep.errors.is_empty());
        let idx = engine.index_snapshot();
        // Verify positive rules were accelerated by exact/literal prefilters, while Neq uses fallback.
        let pf = idx.prefilter_stats();
        assert_eq!(pf.exact_indexed_rules, 2);
        assert_eq!(pf.literal_indexed_rules, 2);
        assert_eq!(pf.fallback_rules, 1);

        let now_ms = 1_760_000_000_000i64;
        let records = vec![
            // Record 0: file.hashes has MD5 first and target SHA-256 second + observables + enrichments!
            make_record(
                now_ms,
                now_ms,
                1001,
                OcsfVersion::V1_9,
                json!({
                    "class_uid": 1001,
                    "file": {
                        "name": "dropper.exe",
                        "hashes": [
                            { "algorithm": "MD5", "value": "d41d8cd98f00b204e9800998ecf8427e" },
                            { "algorithm": "SHA-256", "value": sha256_hit }
                        ]
                    },
                    "observables": [
                        { "name": "src_ip", "value": "10.0.0.5" },
                        { "name": "domain", "value": "evil-c2.example.invalid" }
                    ],
                    "enrichments": [
                        { "provider": "ti", "value": "RANSOMWARE_FAMILY_LOCKBIT" }
                    ]
                }),
            ),
            // Record 1: process.file.hashes regex match
            make_record(
                now_ms,
                now_ms,
                1007,
                OcsfVersion::V1_9,
                json!({
                    "class_uid": 1007,
                    "process": {
                        "name": "payload.bin",
                        "file": {
                            "hashes": [
                                { "algorithm": "SHA-1", "value": "DEADBEEF1234abcd" }
                            ]
                        }
                    }
                }),
            ),
            // Record 2: non-matching hashes
            make_record(
                now_ms,
                now_ms,
                1001,
                OcsfVersion::V1_9,
                json!({
                    "class_uid": 1001,
                    "file": {
                        "hashes": [
                            { "algorithm": "SHA-256", "value": "0000000000000000000000000000000000000000000000000000000000000000" }
                        ]
                    }
                }),
            ),
            // Record 3: replayed matching record (`unmapped._nano_replay = true`) -> MUST NOT trigger!
            make_record(
                now_ms,
                now_ms,
                1001,
                OcsfVersion::V1_9,
                json!({
                    "class_uid": 1001,
                    "file": {
                        "hashes": [{ "algorithm": "SHA-256", "value": sha256_hit }]
                    },
                    "unmapped": { "_nano_replay": true }
                }),
            ),
        ];

        let hits = engine.evaluate_batch(&records);
        let hit_pairs: Vec<(usize, u32)> =
            hits.iter().map(|m| (m.record_index, m.rule_id)).collect();
        assert_eq!(
            hit_pairs,
            vec![(0, 701), (0, 703), (0, 702), (1, 704), (2, 705)],
            "dotted array-leaf rules (including !=) must hit with 100% parity and skip _nano_replay records"
        );

        // Linear-scan parity check across non-replay records
        let mut expected_pairs = Vec::new();
        for (ri, rec) in records.iter().enumerate() {
            if is_nano_replay_record(rec) {
                continue;
            }
            for r in idx
                .rules_for_class(rec.class_uid)
                .iter()
                .chain(idx.wildcard_rules().iter())
            {
                if r.matches_record(rec) {
                    expected_pairs.push((ri, r.rule_id));
                }
            }
        }
        assert_eq!(hit_pairs, expected_pairs);
    }

    #[test]
    fn tier0_evaluates_stateless_piped_rba_cobalt_strike_rule_with_prefilter() {
        let cs_query = r#"class_uid=1007
| where metadata.log_source="windows_sysmon" OR metadata.log_source="endpoint_edr"
| where process.cmd_line CONTAINS "\\MSSE-" OR process.cmd_line CONTAINS "\\postex_" OR process.cmd_line CONTAINS "\\status_" OR process.cmd_line CONTAINS "\\msagent_" OR process.cmd_line CONTAINS "\\postex_ssh_"
| eval esc_default_cs_named_pipe=(lower(process.cmd_line) CONTAINS "\\msse-" AND lower(process.cmd_line) CONTAINS "\\pipe\\")
| risk score=min(100, 90 + if(esc_default_cs_named_pipe, 5, 0)) entity=device.hostname factor=concat("Cobalt Strike indicators", if(esc_default_cs_named_pipe, "; Default CS named pipe", ""))
| table time, device.hostname, actor.user.name, process.name, process.cmd_line, risk_score, risk_factors"#;

        assert_eq!(
            classify_npl_tier(cs_query, 1).unwrap(),
            DetectionTier::Tier0Realtime
        );
        // Post-eval `| where` + `| rename` + chained `| risk` are all stateless Tier-0 too.
        let post_eval_where = r#"class_uid=1007
| eval is_encoded=(lower(process.cmd_line) CONTAINS "-enc")
| where is_encoded="true"
| rename device.hostname as host_alias
| risk score=60 entity=host_alias factor="Encoded command"
| risk score=20 factor="Escalated""#;
        assert_eq!(
            classify_npl_tier(post_eval_where, 1).unwrap(),
            DetectionTier::Tier0Realtime
        );

        let engine = Tier0DetectionEngine::new();
        let report = engine
            .hot_swap_rules(vec![
                rule(901, "cobalt_strike_indicators", cs_query),
                rule(902, "encoded_post_where", post_eval_where),
            ])
            .unwrap();
        assert_eq!(report.loaded, 2);
        assert_eq!(report.skipped_tier1, 0);
        assert!(report.errors.is_empty());
        assert_eq!(engine.bucket_rule_count(Some(1007)), 2);

        let now_ms = 1_760_000_000_000i64;
        let records = vec![
            // 0: Benign process -> must NOT match either rule
            make_record(
                now_ms,
                now_ms,
                1007,
                OcsfVersion::V1_10,
                json!({
                    "class_uid": 1007,
                    "metadata": { "log_source": "windows_sysmon" },
                    "device": { "hostname": "WIN-CLEAN-01" },
                    "process": { "name": "notepad.exe", "cmd_line": "notepad.exe notes.txt" }
                }),
            ),
            // 1: Matches Cobalt Strike `\\postex_` WITHOUT `\\pipe\\` -> risk_score=90, esc=false
            make_record(
                now_ms + 1,
                now_ms + 1,
                1007,
                OcsfVersion::V1_10,
                json!({
                    "class_uid": 1007,
                    "metadata": { "log_source": "endpoint_edr" },
                    "device": { "hostname": "WIN-POSTEX-01" },
                    "actor": { "user": { "name": "alice" } },
                    "process": { "name": "rundll32.exe", "cmd_line": "rundll32.exe \\postex_9921" }
                }),
            ),
            // 2: Matches Cobalt Strike default named pipe `\\.\pipe\MSSE-1234` -> risk_score=95, esc=true
            make_record(
                now_ms + 2,
                now_ms + 2,
                1007,
                OcsfVersion::V1_10,
                json!({
                    "class_uid": 1007,
                    "metadata": { "log_source": "windows_sysmon" },
                    "device": { "hostname": "WIN-BEACON-02" },
                    "actor": { "user": { "name": "SYSTEM" } },
                    "process": {
                        "name": "cmd.exe",
                        "cmd_line": "cmd.exe /c echo x > \\\\.\\pipe\\MSSE-1234-server"
                    }
                }),
            ),
            // 3: Wrong log_source -> must NOT match rule 901; matches rule 902 (`-enc`) -> chained risk 80
            make_record(
                now_ms + 3,
                now_ms + 3,
                1007,
                OcsfVersion::V1_10,
                json!({
                    "class_uid": 1007,
                    "metadata": { "log_source": "linux_auditd" },
                    "device": { "hostname": "SRV-ENC-01" },
                    "process": { "name": "pwsh", "cmd_line": "pwsh -Enc \\MSSE-1234" }
                }),
            ),
        ];

        let hits = engine.evaluate_batch(&records);
        assert_eq!(hits.len(), 3);

        // Hit 0: record 1 -> rule 901 (score 90)
        assert_eq!(hits[0].record_index, 1);
        assert_eq!(hits[0].rule_id, 901);
        let cf0 = hits[0].computed_fields.as_ref().unwrap();
        assert_eq!(cf0["esc_default_cs_named_pipe"], json!(false));
        assert_eq!(cf0["raw_risk_score"], json!(90));
        assert_eq!(cf0["risk_score"], json!(90));
        assert_eq!(cf0["risk_entity"], json!("WIN-POSTEX-01"));
        assert_eq!(cf0["risk_entity_field"], json!("device.hostname"));
        assert_eq!(cf0["risk_factors"], json!(["Cobalt Strike indicators"]));

        // Hit 1: record 2 -> rule 901 (score 95 with default CS named pipe escalation)
        assert_eq!(hits[1].record_index, 2);
        assert_eq!(hits[1].rule_id, 901);
        let cf1 = hits[1].computed_fields.as_ref().unwrap();
        assert_eq!(cf1["esc_default_cs_named_pipe"], json!(true));
        assert_eq!(cf1["raw_risk_score"], json!(95));
        assert_eq!(cf1["risk_score"], json!(95));
        assert_eq!(cf1["risk_entity"], json!("WIN-BEACON-02"));
        assert_eq!(
            cf1["risk_factors"],
            json!(["Cobalt Strike indicators; Default CS named pipe"])
        );

        // Hit 2: record 3 -> rule 902 (post-eval where passed, rename applied, chained risk 60+20=80)
        assert_eq!(hits[2].record_index, 3);
        assert_eq!(hits[2].rule_id, 902);
        let cf2 = hits[2].computed_fields.as_ref().unwrap();
        assert_eq!(cf2["is_encoded"], json!(true));
        assert_eq!(cf2["host_alias"], json!("SRV-ENC-01"));
        assert_eq!(cf2["raw_risk_score"], json!(80));
        assert_eq!(cf2["risk_score"], json!(80));
        assert_eq!(cf2["risk_entity"], json!("SRV-ENC-01"));
        assert_eq!(cf2["risk_factors"], json!(["Encoded command", "Escalated"]));

        // Ring buffer must merge computed_fields directly into Tier0Signal::matched_event
        let ring = Tier0SignalRingBuffer::with_capacity(16);
        assert_eq!(ring.push_matches("default", &records, &hits), 3);
        let drained = ring.drain_since(0, 10);
        assert_eq!(drained.signals.len(), 3);
        assert_eq!(drained.signals[1].matched_event["raw_risk_score"], json!(95));
        assert_eq!(
            drained.signals[1].matched_event["risk_factors"],
            json!(["Cobalt Strike indicators; Default CS named pipe"])
        );
    }

    #[test]
    fn f07_f10_tier0_chained_risk_factors_rename_soundness_and_overlay_keyword() {
        let now_ms = 1_760_000_000_000i64;

        // 1. F-07: 3-stage chained `| risk` (including `; ` inside a factor + empty conditional
        //    factor) accumulates cleanly without duplicating prior entries.
        let chained3_q = r#"class_uid=1007
| risk score=40 entity=device.hostname factor="Cobalt Strike; pipe"
| risk score=25 factor="Escalated"
| risk score=10 factor=if(process.name=="nope", "SkipMe", "")
| risk score=15 factor="Third""#;
        // 2. F-10: Rename swap `a as b, b as a` + multi-value array preservation + missing-source hide
        let swap_q = r#"class_uid=1001
| rename alpha as beta, beta as alpha, file.hashes.value as all_hashes, missing_src as stale_target
| where alpha="orig_b" AND beta="orig_a" AND all_hashes="sha256-second" AND stale_target="""#;
        // 3. F-10: Keyword after `eval` + `rename` matches overlay values and ignores hidden fields
        let kw_overlay_hit_q = r#"class_uid=1001
| eval summary="cobalt_overlay_needle"
| where "cobalt_overlay_needle""#;
        let kw_hidden_top_q = r#"class_uid=1001
| rename top_secret as redacted_copy
| eval redacted_copy="clean"
| where "classified_payload_token""#;
        let kw_hidden_nested_q = r#"class_uid=1001
| rename file.name as clean_name
| eval clean_name="harmless.txt"
| where "mimikatz_dropper""#;

        let engine = Tier0DetectionEngine::new();
        let rep = engine
            .hot_swap_rules(vec![
                rule(1001, "chained3", chained3_q),
                rule(1002, "rename_swap_array_hide", swap_q),
                rule(1003, "kw_overlay_hit", kw_overlay_hit_q),
                rule(1004, "kw_hidden_top", kw_hidden_top_q),
                rule(1005, "kw_hidden_nested", kw_hidden_nested_q),
            ])
            .unwrap();
        assert_eq!(rep.loaded, 5);
        assert!(rep.errors.is_empty());

        let rec_1007 = make_record(
            now_ms,
            now_ms,
            1007,
            OcsfVersion::V1_10,
            json!({
                "class_uid": 1007,
                "device": { "hostname": "WIN-CHAIN-01" },
                "process": { "name": "cmd.exe" }
            }),
        );
        let rec_1001 = make_record(
            now_ms + 1,
            now_ms + 1,
            1001,
            OcsfVersion::V1_10,
            json!({
                "class_uid": 1001,
                "alpha": "orig_a",
                "beta": "orig_b",
                "stale_target": "must_not_survive",
                "top_secret": "classified_payload_token",
                "file": {
                    "name": "mimikatz_dropper.exe",
                    "hashes": [
                        { "algorithm": "MD5", "value": "md5-first" },
                        { "algorithm": "SHA-256", "value": "sha256-second" }
                    ]
                }
            }),
        );

        let hits = engine.evaluate_batch(&[rec_1007, rec_1001]);
        let hit_ids: Vec<u32> = hits.iter().map(|m| m.rule_id).collect();
        assert_eq!(
            hit_ids,
            vec![1001, 1002, 1003],
            "hidden top-level & nested fields must NOT match post-rename Keyword rules (1004, 1005)"
        );

        // Verify chained 3-stage `| risk` factors
        let cf0 = hits[0].computed_fields.as_ref().unwrap();
        assert_eq!(cf0["raw_risk_score"], json!(90));
        assert_eq!(
            cf0["risk_factors"],
            json!(["Cobalt Strike; pipe", "Escalated", "Third"])
        );

        // Verify swap + preserved array + hidden missing-source target
        let cf1 = hits[1].computed_fields.as_ref().unwrap();
        assert_eq!(cf1["alpha"], json!("orig_b"));
        assert_eq!(cf1["beta"], json!("orig_a"));
        assert_eq!(cf1["all_hashes"], json!(["md5-first", "sha256-second"]));
        assert!(
            !cf1.contains_key("stale_target"),
            "missing source rename must drop/hide stale target"
        );
    }

    #[test]
    fn wave_a_tier0_ci_prefilter_cidr_wildcards_precedence_and_unknown_eval() {
        let engine = Tier0DetectionEngine::new();
        let now_ms = 1_780_000_000_000i64;
        let mk_rule = |id: u32, name: &str, q: &str| Tier0RuleSpec {
            rule_id: id,
            rule_uid: format!("wave-a-{id}"),
            name: name.to_string(),
            tenant_id: None,
            npl_query: q.to_string(),
            class_uid_hint: None,
            severity: "high".to_string(),
            enabled: true,
        };

        let report = engine
            .hot_swap_rules(vec![
                // 1. Case-insensitive exact match indexed by SIMD BucketPrefilter (WMIC.exe vs wmic.exe)
                mk_rule(2001, "ci_exact", r#"class_uid=1007 AND process.name="wmic.exe""#),
                // 2. Case-insensitive IN list indexed by BucketPrefilter
                mk_rule(2002, "ci_in", r#"class_uid=1007 AND process.name IN ("cmd.exe", "wmic.exe")"#),
                // 3. Implicit IPv4 CIDR filter (must NOT false-negative prune in BucketPrefilter!)
                mk_rule(2003, "cidr_v4", r#"class_uid=4001 AND src_endpoint.ip="10.0.0.0/8""#),
                // 4. Implicit IPv6 CIDR filter
                mk_rule(2004, "cidr_v6", r#"class_uid=4001 AND dst_endpoint.ip="2001:db8::/32""#),
                // 5. Prefix & suffix wildcards
                mk_rule(2005, "wildcards", r#"class_uid=1007 AND device.hostname="web*" AND process.name="*.exe""#),
                // 6. AND binds tighter than OR
                mk_rule(2006, "prec", r#"class_uid=1007 AND (device.hostname="db-01" OR device.hostname="web-01" AND process.name="cmd.exe")"#),
                // 7. Unknown eval function MUST fail into RuleLoadReport::errors (never silently pass through arg[0])
                mk_rule(2007, "bad_eval", r#"class_uid=1007 | eval bad=nonexistent_eval_fn(process.name)"#),
            ])
            .unwrap();
        assert_eq!(report.loaded, 6);
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].rule_id, 2007);

        let proc_rec = make_record(
            now_ms,
            now_ms,
            1007,
            OcsfVersion::V1_10,
            json!({
                "class_uid": 1007,
                "device": { "hostname": "WEB-01" },
                "process": { "name": "WMIC.exe" }
            }),
        );
        let net_rec = make_record(
            now_ms + 1,
            now_ms + 1,
            4001,
            OcsfVersion::V1_10,
            json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": "10.99.8.7" },
                "dst_endpoint": { "ip": "2001:db8:cafe::1" }
            }),
        );
        let hits = engine.evaluate_batch(&[proc_rec, net_rec]);
        let hit_ids: Vec<u32> = hits.iter().map(|m| m.rule_id).collect();
        // Rule 2006 must NOT fire because `device.hostname="web-01" AND process.name="cmd.exe"` is FALSE
        // (would have falsely fired if OR bound tighter than AND!)
        assert_eq!(hit_ids, vec![2001, 2002, 2005, 2003, 2004]);
    }

    // -------------------------------------------------------------------------
    // NAN-6091 Part A: Tier0RuleFloodBreaker unit tests
    // -------------------------------------------------------------------------

    #[test]
    fn tier0_breaker_passes_100_percent_below_limit_and_when_disabled() {
        let t0 = Instant::now();
        let breaker = Tier0RuleFloodBreaker::with_epoch(5, 64, t0);
        for i in 0..5 {
            assert!(
                breaker.allow_signal_at("acme", "rule-alpha", "Alpha Rule", t0 + Duration::from_secs(i)),
                "signal #{i} below cap must pass"
            );
        }
        let m = breaker.metrics_at(t0 + Duration::from_secs(5));
        assert_eq!(m.signals_suppressed_total, 0);
        assert_eq!(m.active_throttled_rules, 0);
        assert_eq!(m.max_signals_per_rule_per_min, 5);
        assert!(m.throttled_rules.is_empty());

        // `0` disables throttling completely.
        let disabled = Tier0RuleFloodBreaker::with_epoch(0, 64, t0);
        for _ in 0..5_000 {
            assert!(disabled.allow_signal_at("acme", "noisy-rule", "Noisy", t0));
        }
        let dm = disabled.metrics_at(t0);
        assert_eq!(dm.signals_suppressed_total, 0);
        assert_eq!(dm.active_throttled_rules, 0);
        assert_eq!(dm.max_signals_per_rule_per_min, 0);
    }

    #[test]
    fn tier0_breaker_soft_throttles_only_flooding_rule_preserving_sibling_rules_and_tenants() {
        let t0 = Instant::now();
        let breaker = Tier0RuleFloodBreaker::with_epoch(3, 64, t0);

        // Tenant A + rule-noisy floods with 10 signals -> first 3 pass, next 7 suppressed.
        let mut noisy_allowed = 0usize;
        for _ in 0..10 {
            if breaker.allow_signal_at("tenant-a", "rule-noisy", "Noisy Rule", t0) {
                noisy_allowed += 1;
            }
        }
        assert_eq!(noisy_allowed, 3);
        assert_eq!(breaker.signals_suppressed_total(), 7);
        // Only ONE tracing::warn! emitted for all 7 suppressed signals in the window!
        assert_eq!(breaker.warn_emissions(), 1);

        // Sibling rule on SAME tenant-a passes 100% (3/3).
        for i in 0..3 {
            assert!(
                breaker.allow_signal_at("tenant-a", "rule-sibling", "Sibling Rule", t0),
                "sibling rule #{i} on same tenant must pass"
            );
        }

        // Sibling tenant-b running the EXACT SAME rule-noisy passes 100% (3/3).
        for i in 0..3 {
            assert!(
                breaker.allow_signal_at("tenant-b", "rule-noisy", "Noisy Rule", t0),
                "sibling tenant #{i} on same rule must pass"
            );
        }

        let snap = breaker.metrics_at(t0);
        assert_eq!(snap.signals_suppressed_total, 7);
        assert_eq!(snap.active_throttled_rules, 1);
        assert_eq!(snap.throttled_rules, vec!["tenant-a:rule-noisy".to_string()]);

        // Verify end-to-end integration with Tier0DetectionEngine::evaluate_batch_with_breaker
        // and Tier0SignalRingBuffer::push_matches_with_breaker.
        let now_ms = 1_760_000_000_000i64;
        let (engine, _) = Tier0DetectionEngine::with_rules(vec![
            Tier0RuleSpec {
                rule_id: 101,
                rule_uid: "rule-flood".into(),
                name: "Flood Rule".into(),
                tenant_id: None,
                npl_query: r#"class_uid=1007 AND process.name="cmd.exe""#.into(),
                class_uid_hint: Some(1007),
                severity: "high".into(),
                enabled: true,
            },
            Tier0RuleSpec {
                rule_id: 102,
                rule_uid: "rule-clean".into(),
                name: "Clean Rule".into(),
                tenant_id: None,
                npl_query: r#"class_uid=1007 AND process.name="powershell.exe""#.into(),
                class_uid_hint: Some(1007),
                severity: "critical".into(),
                enabled: true,
            },
        ])
        .unwrap();

        let live_breaker = Tier0RuleFloodBreaker::new(2, 64);
        let ring = Tier0SignalRingBuffer::with_capacity(64);
        let mut batch_a: Vec<OcsfRecord> = (0..5)
            .map(|i| {
                make_record(
                    now_ms + i,
                    now_ms + i,
                    1007,
                    OcsfVersion::V1_10,
                    json!({ "class_uid": 1007, "process": { "name": "cmd.exe" } }),
                )
            })
            .collect();
        batch_a.push(make_record(
            now_ms + 99,
            now_ms + 99,
            1007,
            OcsfVersion::V1_10,
            json!({ "class_uid": 1007, "process": { "name": "powershell.exe" } }),
        ));

        let allowed_a = engine.evaluate_batch_with_breaker("tenant-a", &mut batch_a, &live_breaker);
        // 2 flood matches + 1 clean sibling match = 3 allowed, 3 suppressed.
        assert_eq!(allowed_a.len(), 3);
        assert_eq!(live_breaker.signals_suppressed_total(), 3);
        assert_eq!(ring.push_matches("tenant-a", &batch_a, &allowed_a), 3);

        // Tenant B still receives its full quota for rule-flood.
        let mut batch_b = vec![
            make_record(
                now_ms + 200,
                now_ms + 200,
                1007,
                OcsfVersion::V1_10,
                json!({ "class_uid": 1007, "process": { "name": "cmd.exe" } }),
            ),
            make_record(
                now_ms + 201,
                now_ms + 201,
                1007,
                OcsfVersion::V1_10,
                json!({ "class_uid": 1007, "process": { "name": "cmd.exe" } }),
            ),
        ];
        let allowed_b = engine.evaluate_batch_with_breaker("tenant-b", &mut batch_b, &live_breaker);
        assert_eq!(allowed_b.len(), 2);
        assert_eq!(live_breaker.signals_suppressed_total(), 3);
    }

    #[test]
    fn tier0_breaker_auto_clears_when_sliding_window_advances() {
        let t0 = Instant::now();
        let breaker = Tier0RuleFloodBreaker::with_epoch(4, 64, t0);

        // Emit 2 signals at t=0s and 2 signals at t=20s (hitting limit=4), then flood at t=20s.
        assert!(breaker.allow_signal_at("acme", "r1", "Rule 1", t0));
        assert!(breaker.allow_signal_at("acme", "r1", "Rule 1", t0));
        let t20 = t0 + Duration::from_secs(20);
        assert!(breaker.allow_signal_at("acme", "r1", "Rule 1", t20));
        assert!(breaker.allow_signal_at("acme", "r1", "Rule 1", t20));
        // Signal #5 and #6 at t=20s are soft-throttled.
        assert!(!breaker.allow_signal_at("acme", "r1", "Rule 1", t20));
        assert!(!breaker.allow_signal_at("acme", "r1", "Rule 1", t20));
        assert_eq!(breaker.metrics_at(t20).active_throttled_rules, 1);
        assert_eq!(breaker.warn_emissions(), 1);

        // Still throttled at t=59s (all 4 signals still inside trailing 60s window).
        let t59 = t0 + Duration::from_secs(59);
        assert_eq!(breaker.metrics_at(t59).active_throttled_rules, 1);
        // R2 A4.6: one signal per later second trickles through; the next one is throttled.
        assert!(breaker.allow_signal_at("acme", "r1", "Rule 1", t59));
        assert!(!breaker.allow_signal_at("acme", "r1", "Rule 1", t59));
        // Still only 1 warn within the same 60s warn cadence.
        assert_eq!(breaker.warn_emissions(), 1);

        // At t=60s, the 2 signals from t=0s roll out of the 60s window -> auto-clears with NO manual reset!
        let t60 = t0 + Duration::from_secs(60);
        let recovered = breaker.metrics_at(t60);
        assert_eq!(recovered.active_throttled_rules, 0);
        assert!(recovered.throttled_rules.is_empty());

        // 2 new signals pass cleanly at t=60s (2 remaining from t=20s + 2 new = 4), 3rd throttles again.
        assert!(breaker.allow_signal_at("acme", "r1", "Rule 1", t60));
        assert!(breaker.allow_signal_at("acme", "r1", "Rule 1", t60));
        assert!(!breaker.allow_signal_at("acme", "r1", "Rule 1", t60));
        assert_eq!(breaker.metrics_at(t60).active_throttled_rules, 1);
        // Transitioned back into throttled state -> emits a new rate-limited warning.
        assert_eq!(breaker.warn_emissions(), 2);

        // At t=120s (full window elapsed), auto-clears completely again.
        let t120 = t0 + Duration::from_secs(120);
        assert_eq!(breaker.metrics_at(t120).active_throttled_rules, 0);
        for _ in 0..4 {
            assert!(breaker.allow_signal_at("acme", "r1", "Rule 1", t120));
        }
    }

    #[test]
    fn tier0_breaker_evicts_stale_and_oldest_entries_under_high_cardinality() {
        let t0 = Instant::now();
        let breaker = Tier0RuleFloodBreaker::with_epoch(2, 8, t0);

        // Insert 8 rules at t=0s (fills table to exact cap=8).
        for i in 0..8 {
            assert!(breaker.allow_signal_at("acme", &format!("old-rule-{i}"), "Old", t0));
        }
        assert_eq!(breaker.tracked_rule_count(), 8);

        // Advance past window (t=65s) and insert 1 new rule -> stale sweep clears old entries.
        let t65 = t0 + Duration::from_secs(65);
        assert!(breaker.allow_signal_at("acme", "fresh-rule-0", "Fresh", t65));
        assert_eq!(
            breaker.tracked_rule_count(),
            1,
            "stale entries older than 60s must be swept on capacity pressure"
        );

        // Now flood 100 distinct rules inside the same active window -> bounded strictly at max_tracked_rules (8).
        for i in 0..100u64 {
            assert!(breaker.allow_signal_at(
                "acme",
                &format!("burst-rule-{i}"),
                "Burst",
                t65 + Duration::from_millis(i),
            ));
            assert!(
                breaker.tracked_rule_count() <= 8,
                "tracked rule table must never exceed max_tracked_rules"
            );
        }
        assert_eq!(breaker.tracked_rule_count(), 8);

        // Also verify `throttled_rules` snapshot is capped at TIER0_BREAKER_MAX_REPORTED_RULES (20).
        let big_breaker = Tier0RuleFloodBreaker::with_epoch(1, 128, t0);
        for i in 0..30 {
            let rid = format!("noisy-{i:02}");
            assert!(big_breaker.allow_signal_at("acme", &rid, "Noisy", t0));
            assert!(!big_breaker.allow_signal_at("acme", &rid, "Noisy", t0));
        }
        let metrics = big_breaker.metrics_at(t0);
        assert_eq!(metrics.active_throttled_rules, 30);
        assert_eq!(metrics.throttled_rules.len(), TIER0_BREAKER_MAX_REPORTED_RULES);
        assert_eq!(metrics.signals_suppressed_total, 30);
    }

    #[test]
    fn tier0_breaker_5000_high_cardinality_keys_cannot_reset_actively_throttled_rule_quota() {
        let t0 = Instant::now();

        // Scenario 1 (mixed cardinality): 1 actively throttled rule (oldest `last_seen`) +
        // 5,000 distinct unthrottled keys within the same 60s window MUST NOT evict the throttled
        // rule or reset its quota to 0!
        let breaker = Tier0RuleFloodBreaker::with_epoch(3, DEFAULT_TIER0_MAX_TRACKED_RULES, t0);
        for _ in 0..3 {
            assert!(breaker.allow_signal_at("tenant-a", "rule-flood", "Flood", t0));
        }
        assert!(!breaker.allow_signal_at("tenant-a", "rule-flood", "Flood", t0));

        for i in 0..5_000u64 {
            let ts = t0 + Duration::from_millis(1 + i);
            assert!(
                breaker.allow_signal_at(
                    &format!("tenant-churn-{i}"),
                    &format!("rule-churn-{i}"),
                    "Churn",
                    ts,
                ),
                "unthrottled high-cardinality key #{i} should pass once"
            );
        }
        assert!(breaker.tracked_rule_count() <= DEFAULT_TIER0_MAX_TRACKED_RULES);
        // Actively throttled rule-flood MUST STILL BE THROTTLED (quota NEVER reset!).
        let t_check = t0 + Duration::from_secs(10);
        // R2 A4.6: the first call in a later second is the one-per-second trickle.
        assert!(breaker.allow_signal_at("tenant-a", "rule-flood", "Flood", t_check));
        assert!(
            !breaker.allow_signal_at("tenant-a", "rule-flood", "Flood", t_check),
            "5,000 high-cardinality keys MUST NOT evict or reset an actively throttled rule"
        );

        // Scenario 2 (all tracked slots actively throttled): when ALL `max_tracked_rules` slots
        // are actively throttled, 5,000 additional flooding keys MUST route to `__flood_overflow__`
        // rather than evicting ANY throttled slot and resetting its quota!
        let cap = 64usize;
        let sat_breaker = Tier0RuleFloodBreaker::with_epoch(2, cap, t0);
        for i in 0..cap {
            let rid = format!("pinned-throttled-{i:03}");
            assert!(sat_breaker.allow_signal_at("tenant-pinned", &rid, "Pinned", t0));
            assert!(sat_breaker.allow_signal_at("tenant-pinned", &rid, "Pinned", t0));
            assert!(!sat_breaker.allow_signal_at("tenant-pinned", &rid, "Pinned", t0));
        }
        assert_eq!(sat_breaker.tracked_rule_count(), cap);

        // Send 5,000 distinct new keys: only the overflow bucket's 2-signal quota may pass;
        // the remaining 4,998 MUST be suppressed by `__flood_overflow__`!
        let mut overflow_allowed = 0usize;
        for i in 0..5_000u64 {
            let ts = t0 + Duration::from_millis(1 + (i % 1_000));
            if sat_breaker.allow_signal_at(
                "tenant-attacker",
                &format!("overflow-key-{i}"),
                "Overflow",
                ts,
            ) {
                overflow_allowed += 1;
            }
        }
        assert_eq!(
            overflow_allowed, 2,
            "overflow bucket must enforce max_per_min across all 5,000 excess keys"
        );
        assert_eq!(sat_breaker.tracked_rule_count(), cap);

        // Every single one of the `cap` originally throttled rules MUST remain actively throttled!
        for i in 0..cap {
            let rid = format!("pinned-throttled-{i:03}");
            // R2 A4.6: first call in a later second is the per-rule trickle.
            let _ = sat_breaker.allow_signal_at("tenant-pinned", &rid, "Pinned", t_check);
            assert!(
                !sat_breaker.allow_signal_at("tenant-pinned", &rid, "Pinned", t_check),
                "throttled rule {rid} quota was unexpectedly reset!"
            );
        }

        let metrics = sat_breaker.metrics_at(t_check);
        assert_eq!(metrics.active_throttled_rules, cap + 1);
        assert!(
            metrics
                .throttled_rules
                .iter()
                // R2 D-9: overflow buckets are per tenant (`tenant:__flood_overflow__`).
                .any(|r| r.ends_with(TIER0_BREAKER_OVERFLOW_KEY)),
            "expected {TIER0_BREAKER_OVERFLOW_KEY} in throttled_rules: {:?}",
            metrics.throttled_rules
        );

        // Verify inline `evaluate_batch_with_breaker` enforces quota during evaluation without
        // stamping suppressed matches onto records.
        let now_ms = 1_767_000_000_000i64;
        let (engine, _) = Tier0DetectionEngine::with_rules(vec![Tier0RuleSpec {
            rule_id: 777,
            rule_uid: "rule-inline-flood".into(),
            name: "Inline Flood".into(),
            tenant_id: None,
            npl_query: r#"class_uid=1007 AND process.name="flood.exe""#.into(),
            class_uid_hint: Some(1007),
            severity: "high".into(),
            enabled: true,
        }])
        .unwrap();
        let inline_breaker = Tier0RuleFloodBreaker::new(3, 64);
        let mut records: Vec<OcsfRecord> = (0..100)
            .map(|i| {
                make_record(
                    now_ms + i,
                    now_ms + i,
                    1007,
                    OcsfVersion::V1_10,
                    json!({ "class_uid": 1007, "process": { "name": "flood.exe" } }),
                )
            })
            .collect();
        let allowed = engine.evaluate_batch_with_breaker("tenant-inline", &mut records, &inline_breaker);
        assert_eq!(allowed.len(), 3);
        assert_eq!(inline_breaker.signals_suppressed_total(), 97);
        let stamped = records
            .iter()
            .filter(|r| r.matched_rule_ids.contains(&777))
            .count();
        assert_eq!(stamped, 3);
    }

    #[test]
    fn a4_6_tier0_flood_breaker_emits_synthetic_warning_signal_and_drain_throttle_flags() {
        let t0 = Instant::now();
        let breaker = Tier0RuleFloodBreaker::with_epoch(2, 64, t0);

        // First 2 signals pass without warnings.
        assert_eq!(
            breaker.check_signal_at("acme", "rule-loud", "Loud Rule", t0),
            FloodBreakerDecision::Allow
        );
        assert_eq!(
            breaker.check_signal_at("acme", "rule-loud", "Loud Rule", t0),
            FloodBreakerDecision::Allow
        );
        assert_eq!(breaker.pending_warning_count(), 0);

        // 3rd signal transitions into throttled state and emits ONE prominent warning.
        let decision3 = breaker.check_signal_at("acme", "rule-loud", "Loud Rule", t0);
        let warn = match decision3 {
            FloodBreakerDecision::ThrottleWithWarning(w) => w,
            other => panic!("expected ThrottleWithWarning, got {other:?}"),
        };
        assert_eq!(warn.tenant_id, "acme");
        assert_eq!(warn.rule_id, "rule-loud");
        assert_eq!(warn.rule_name, "Loud Rule");
        assert_eq!(warn.max_signals_per_rule_per_min, 2);
        assert_eq!(warn.suppressed_in_window, 1);
        assert!(warn.transitioned);
        assert_eq!(breaker.pending_warning_count(), 1);

        // 4th signal inside the same 60s window is throttled silently (no warning spam).
        assert_eq!(
            breaker.check_signal_at("acme", "rule-loud", "Loud Rule", t0),
            FloodBreakerDecision::ThrottleSilent
        );
        assert_eq!(breaker.pending_warning_count(), 1);

        // Synthetic warning signal carries recognizable metadata for NanoSignalProcessor.
        let synthetic = Tier0RuleFloodBreaker::to_synthetic_warning_signal(&warn, 1_767_000_000_000);
        assert!(is_tier0_throttle_warning_signal(&synthetic));
        assert_eq!(synthetic.rule_uid, TIER0_THROTTLE_WARNING_RULE_UID);
        assert_eq!(synthetic.matched_event["throttled_rule_id"], "rule-loud");

        // `drain_since_with_breaker` drains queued synthetic warnings + sets `signals_throttled`.
        let ring = Tier0SignalRingBuffer::with_capacity(64);
        let resp = ring.drain_since_with_breaker(0, 50, &breaker);
        assert!(resp.signals_throttled);
        assert_eq!(resp.signals_suppressed_total, 2);
        assert!(resp.throttled_rules.iter().any(|r| r == "acme:rule-loud"));
        assert_eq!(resp.signals.len(), 1);
        assert!(is_tier0_throttle_warning_signal(&resp.signals[0]));
        assert_eq!(breaker.pending_warning_count(), 0);

        // `push_matches_with_breaker` also surfaces synthetic warning + `signals_throttled` via `drain_since`.
        let now_ms = 1_767_000_001_000i64;
        let (engine, _) = Tier0DetectionEngine::with_rules(vec![Tier0RuleSpec {
            rule_id: 901,
            rule_uid: "rule-burst".into(),
            name: "Burst Rule".into(),
            tenant_id: None,
            npl_query: r#"class_uid=1007 AND process.name="burst.exe""#.into(),
            class_uid_hint: Some(1007),
            severity: "high".into(),
            enabled: true,
        }])
        .unwrap();
        let records: Vec<OcsfRecord> = (0..5)
            .map(|i| {
                make_record(
                    now_ms + i,
                    now_ms + i,
                    1007,
                    OcsfVersion::V1_10,
                    json!({ "class_uid": 1007, "process": { "name": "burst.exe" } }),
                )
            })
            .collect();
        let raw_matches = engine.evaluate_batch_for_tenant("tenant-x", &records);
        assert_eq!(raw_matches.len(), 5);
        let ring2 = Tier0SignalRingBuffer::with_capacity(64);
        let breaker2 = Tier0RuleFloodBreaker::new(2, 64);
        // 2 allowed + 1 synthetic throttle warning = 3 pushed into ring2.
        let pushed = ring2.push_matches_with_breaker("tenant-x", &records, &raw_matches, &breaker2);
        assert_eq!(pushed, 3);
        let drained = ring2.drain_since(0, 50);
        assert!(drained.signals_throttled);
        assert_eq!(drained.signals_suppressed_total, 3);
        assert!(drained.throttled_rules.iter().any(|r| r == "tenant-x:rule-burst"));
        assert_eq!(drained.signals.len(), 3);
        assert!(drained.signals.iter().any(is_tier0_throttle_warning_signal));
    }

    #[tokio::test]
    async fn wave1a_tier0_ingest_client_sends_internal_control_token_on_ingest_ocsf_events() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_srv = Arc::clone(&captured);

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            *captured_srv.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        });

        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest"))
            .unwrap()
            .with_ingest_token(Some("ing-tok-123".to_string()))
            .with_internal_control_token(Some("ctrl-secret-456".to_string()));
        client
            .ingest_ocsf_findings(Some("tenant-a"), &[json!({ "class_uid": 2004 })])
            .await
            .unwrap();
        srv.await.unwrap();

        let req_raw = captured.lock().unwrap().to_ascii_lowercase();
        assert!(
            req_raw.contains("x-nano-internal-token: ctrl-secret-456"),
            "expected x-nano-internal-token header on ingest_ocsf_events, got:\n{req_raw}"
        );
        assert!(
            req_raw.contains("x-nano-ingest-token: ing-tok-123"),
            "expected x-nano-ingest-token header on ingest_ocsf_events, got:\n{req_raw}"
        );
    }

    /// R3-a4-6: `bytes_out > bytes_in` compares two fields (as in the search adapter and the
    /// ClickHouse path); it used to compare `bytes_out` with the text "bytes_in" and never fired.
    #[test]
    fn r3_tier0_field_to_field_comparison_fires() {
        let rules = vec![
            rule(1, "exfil", "class_uid=4001 bytes_out > bytes_in"),
            rule(2, "exfil_where", "class_uid=4001 | where traffic.bytes_out >= traffic.bytes_in"),
            rule(3, "text_literal", r#"class_uid=4001 | where traffic.bytes_out > "bytes_in""#),
        ];
        let (eng, rep) = Tier0DetectionEngine::with_rules(rules).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        let mk = |out: Value, inn: Value| {
            make_record(1_700_000_000_000, 1_700_000_000_001, 4001, OcsfVersion::V1_10, json!({
                "class_uid": 4001, "traffic": { "bytes_out": out, "bytes_in": inn }
            }))
        };
        let recs = vec![
            mk(json!(5000), json!(100)),
            mk(json!(10), json!(100)),
            mk(json!(9_007_199_254_740_993i64), json!(9_007_199_254_740_992i64)),
            mk(json!("abc"), json!(5)),
        ];
        let mut hits: Vec<(usize, u32)> = eng
            .evaluate_batch(&recs)
            .iter()
            .map(|m| (m.record_index, m.rule_id))
            .collect();
        hits.sort();
        assert_eq!(hits, vec![(0, 1), (0, 2), (2, 1), (2, 2)], "{hits:?}");

        // Plain conjuncts (keywords, class) stay in the scan; only the comparison runs after
        // its eval stage.
        let plan = parse_and_optimize("error class_uid=4001 bytes_out > bytes_in").unwrap();
        let scan = format!("{:?}", plan.scan_filter);
        assert!(scan.contains("Keyword(\"error\")") && scan.contains("class_uid"), "{scan}");
        assert!(!scan.contains("__nano_where_"), "{scan}");
    }

    #[test]
    fn f020_tier0_chained_eval_staircasing_is_bounded_per_event() {
        use crate::query::npl::MAX_EVAL_ROW_GROWTH_BYTES;

        // 48 KiB pad: 6 stages grow by 1 + 5*48 KiB = 245,761 B (<= 256 KiB per-row cap);
        // the 7th stage attempts another +48 KiB (> remaining 16,383 B) and must become Null.
        let pad = "p".repeat(48 * 1024);
        let six_stages = format!("class_uid=1007{}", " | eval s = s . pad".repeat(6));
        let seven_stages_plus_copy = format!(
            "class_uid=1007{} | eval raw_copy = pad",
            " | eval s = s . pad".repeat(7)
        );
        let mut twelve_distinct = String::from("class_uid=1007 | eval s1 = s . pad");
        for i in 2..=12 {
            twelve_distinct.push_str(&format!(" | eval s{i} = s{} . pad", i - 1));
        }

        let (engine, rep) = Tier0DetectionEngine::with_rules(vec![
            rule(1, "tier0_six_stages", &six_stages),
            rule(2, "tier0_seven_stages", &seven_stages_plus_copy),
            rule(3, "tier0_twelve_stages", &twelve_distinct),
        ])
        .unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);

        let mk_evt = |ts: i64| {
            make_record(
                ts,
                ts + 1,
                1007,
                OcsfVersion::V1_10,
                json!({
                    "class_uid": 1007,
                    "s": "x",
                    "pad": pad,
                }),
            )
        };
        let records = vec![mk_evt(1_767_000_000_000), mk_evt(1_767_000_000_100)];
        let hits = engine.evaluate_batch(&records);
        assert_eq!(hits.len(), 6);

        let max_allowed_len = pad.len() + MAX_EVAL_ROW_GROWTH_BYTES;
        for rec_idx in 0..2 {
            // Rule 1 (6 stages): within the per-event budget on every event independently.
            let h1 = hits
                .iter()
                .find(|m| m.record_index == rec_idx && m.rule_id == 1)
                .expect("rule 1 matched");
            let cf1 = h1.computed_fields.as_ref().unwrap();
            assert_eq!(
                cf1.get("s").and_then(Value::as_str).map(str::len),
                Some(6 * 48 * 1024 + 1),
                "rec {rec_idx} rule 1 should fit within MAX_EVAL_ROW_GROWTH_BYTES"
            );

            // Rule 2 (7 stages): stage 7 exceeds MAX_EVAL_ROW_GROWTH_BYTES -> Null, while a
            // subsequent 0-growth raw field copy still passes untouched.
            let h2 = hits
                .iter()
                .find(|m| m.record_index == rec_idx && m.rule_id == 2)
                .expect("rule 2 matched");
            let cf2 = h2.computed_fields.as_ref().unwrap();
            assert_eq!(cf2.get("s"), Some(&Value::Null));
            assert_eq!(
                cf2.get("raw_copy").and_then(Value::as_str).map(str::len),
                Some(pad.len())
            );

            // Rule 3 (12 stages): never grows beyond pad.len() + MAX_EVAL_ROW_GROWTH_BYTES
            // and overflows at stage 7.
            let h3 = hits
                .iter()
                .find(|m| m.record_index == rec_idx && m.rule_id == 3)
                .expect("rule 3 matched");
            let cf3 = h3.computed_fields.as_ref().unwrap();
            assert_eq!(cf3.get("s7"), Some(&Value::Null));
            for i in 1..=12 {
                if let Some(val) = cf3.get(&format!("s{i}")).and_then(Value::as_str) {
                    assert!(
                        val.len() <= max_allowed_len,
                        "rec {rec_idx} s{i} len {} exceeded {max_allowed_len}",
                        val.len()
                    );
                }
            }
        }
    }

    #[test]
    fn test_tier0_matches_unmapped_json_encoded_strings_and_arrays() {
        let auth_info = serde_json::json!([
            {
                "granted": true,
                "permission": "compute.firewalls.delete",
                "resourceAttributes": { "service": "compute.googleapis.com" }
            },
            {
                "granted": false,
                "permission": "iam.roles.update"
            }
        ])
        .to_string();
        let waf_match = serde_json::json!({
            "conditionType": "SQL_INJECTION",
            "location": "BODY"
        })
        .to_string();

        let rec = make_record(
            1_750_000_000_000,
            1_750_000_000_010,
            6003,
            OcsfVersion::V1_10,
            serde_json::json!({
                "class_uid": 6003,
                "firewall_rule": { "match_details": [waf_match] },
                "unmapped": {
                    "authorization_info": auth_info,
                    "user_groups": "[\"system:masters\",\"system:authenticated\"]"
                }
            }),
        );

        let (engine, rep) = Tier0DetectionEngine::with_rules(vec![
            rule(
                101,
                "gcp_auth_granted",
                r#"authorization_info.granted = "true" AND authorization_info.permission = "compute.firewalls.delete""#,
            ),
            rule(
                102,
                "gcp_elem_same_element",
                r#"elem(authorization_info, granted="true" AND permission="compute.firewalls.delete")"#,
            ),
            rule(
                103,
                "gcp_elem_cross_element_must_not_match",
                r#"elem(authorization_info, granted="true" AND permission="iam.roles.update")"#,
            ),
            rule(104, "k8s_json_groups", r#"user_groups = "system:masters""#),
            rule(
                105,
                "aws_waf_match_details",
                r#"firewall_rule.match_details.conditionType = "SQL_INJECTION""#,
            ),
        ])
        .unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        let hits = engine.evaluate_batch(&[rec]);
        let hit_ids: Vec<u32> = hits.iter().map(|m| m.rule_id).collect();
        assert!(hit_ids.contains(&101), "expected rule 101 hit, got {hit_ids:?}");
        assert!(hit_ids.contains(&102), "expected rule 102 hit, got {hit_ids:?}");
        assert!(!hit_ids.contains(&103), "cross-element rule 103 must NOT match");
        assert!(hit_ids.contains(&104), "expected rule 104 hit, got {hit_ids:?}");
        assert!(hit_ids.contains(&105), "expected rule 105 hit, got {hit_ids:?}");
    }

    #[test]
    fn rc3_ws3_tier0_allows_tenant_is_case_insensitive_and_fails_closed_when_unscoped() {
        let mut r = rule(201, "acme_proc", r#"process.name = "mimikatz.exe""#);
        r.tenant_id = Some("Acme".to_string());
        let (engine, rep) = Tier0DetectionEngine::with_rules(vec![r]).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);

        let rec = OcsfRecord {
            id: *uuid::Uuid::new_v4().as_bytes(),
            event_time_ms: 1_765_100_000_000,
            ingest_time_ms: 1_765_100_000_010,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 7,
            source_type: "sysmon_ocsf".to_string(),
            payload: serde_json::json!({"class_uid": 1007, "process": {"name": "mimikatz.exe"}}),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        assert_eq!(
            engine.evaluate_batch_for_tenant("acme", std::slice::from_ref(&rec)).len(),
            1,
            "mixed-case rule tenant 'Acme' must match normalized event tenant 'acme'"
        );
        assert_eq!(
            engine.evaluate_batch_for_tenant("ACME", std::slice::from_ref(&rec)).len(),
            1,
            "mixed-case rule tenant 'Acme' must match uppercase event tenant 'ACME'"
        );
        assert!(
            engine.evaluate_batch_for_tenant("globex", std::slice::from_ref(&rec)).is_empty(),
            "foreign tenant must NOT match"
        );
        assert!(
            engine.evaluate_batch(std::slice::from_ref(&rec)).is_empty(),
            "unscoped batch must fail closed for tenant-pinned rule"
        );
    }

    #[test]
    fn nan_6235_bucket_prefilter_borrows_strings_zero_alloc_and_matches_compat_adapter_parity() {
        let rec = make_record(
            1_765_100_000_000,
            1_765_100_000_010,
            1007,
            OcsfVersion::V1_10,
            serde_json::json!({
                "class_uid": 1007,
                "process": {
                    "name": "powershell.exe",
                    "cmd_line": "powershell.exe -enc SQBFAFgA",
                    "pid": 4242.0,
                    "exit_code": -0.0,
                    "is_elevated": true
                },
                "file": {
                    "hashes": [
                        { "algorithm": "SHA-256", "value": "deadbeef1234" }
                    ]
                },
                "unmapped": {
                    "flat.dotted": "hit_flat",
                    "sib": { "other": 1 },
                    "sib.leaf": "hit_sibling_flat",
                    "json_arr_str": "[\"gamma\",\"delta\"]",
                    "tags": ["alpha", "beta"]
                }
            }),
        );

        // Verify `extract_field_values_for_record` borrows directly for Value::String / Value::Bool / envelope.
        let proc_name = extract_field_values_for_record("process.name", &rec);
        assert!(matches!(
            proc_name,
            BorrowedFieldValues::Scalar(Cow::Borrowed("powershell.exe"))
        ));

        let elevated = extract_field_values_for_record("process.is_elevated", &rec);
        assert!(matches!(
            elevated,
            BorrowedFieldValues::Scalar(Cow::Borrowed("true"))
        ));

        let ver = extract_field_values_for_record("ocsf_version", &rec);
        assert!(matches!(
            ver,
            BorrowedFieldValues::Scalar(Cow::Borrowed("1.10.0"))
        ));

        let missing = extract_field_values_for_record("process.parent_process.name", &rec);
        assert!(matches!(missing, BorrowedFieldValues::Empty));

        // P1-1: Whole-float JSON numbers (`4242.0` -> `"4242"`, `-0.0` -> `"0"`) must match
        // `CompatAdapter::extract_value_from_json`'s `canonical_number_string` parity.
        let pid_val = extract_field_values_for_record("process.pid", &rec);
        assert_eq!(pid_val.as_slice().first().map(Cow::as_ref), Some("4242"));
        let exit_val = extract_field_values_for_record("process.exit_code", &rec);
        assert_eq!(exit_val.as_slice().first().map(Cow::as_ref), Some("0"));

        // Verify full prefilter + AST parity across exact, literal, bool, numeric, array, and flat dotted keys.
        let (engine, rep) = Tier0DetectionEngine::with_rules(vec![
            rule(301, "exact_str", r#"class_uid=1007 AND process.name="POWERSHELL.EXE""#),
            rule(302, "lit_cmd", r#"class_uid=1007 AND process.cmd_line="*SQBFAFgA*""#),
            rule(303, "exact_bool", r#"class_uid=1007 AND process.is_elevated="true""#),
            rule(304, "exact_num", r#"class_uid=1007 AND process.pid=4242"#),
            rule(305, "arr_leaf", r#"class_uid=1007 AND file.hashes.value="deadbeef1234""#),
            rule(306, "flat_dot", r#"class_uid=1007 AND unmapped.flat.dotted="hit_flat""#),
            rule(307, "prim_arr", r#"class_uid=1007 AND unmapped.tags="beta""#),
            rule(308, "no_match", r#"class_uid=1007 AND process.name="cmd.exe""#),
            rule(309, "sib_flat", r#"class_uid=1007 AND unmapped.sib.leaf="hit_sibling_flat""#),
            rule(310, "json_arr", r#"class_uid=1007 AND unmapped.json_arr_str="delta""#),
            rule(311, "neg_zero", r#"class_uid=1007 AND process.exit_code=0"#),
        ])
        .unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);

        let hits: Vec<u32> = engine
            .evaluate_batch(&[rec])
            .into_iter()
            .map(|m| m.rule_id)
            .collect();
        for expected in [301, 302, 303, 304, 305, 306, 307, 309, 310, 311] {
            assert!(hits.contains(&expected), "missing rule {expected} in {hits:?}");
        }
        assert!(!hits.contains(&308), "non-matching rule 308 must not match");
    }
}

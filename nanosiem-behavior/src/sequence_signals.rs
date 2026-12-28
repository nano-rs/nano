// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure-Rust bounded behavioral sequence signals (`NAN-6168`, `v2.7.4`):
//!
//! 1. **Probe -> Privileged Success (`access_denied_then_priv_success`)**:
//!    Tracks distinct denied/4xx operations in a rolling 15-minute true-UTC
//!    window per `(tenant, entity)` (capped at 32 distinct ops per entity and
//!    bounded active entities per tenant). Emits a glass-box privileged
//!    deviation when `>= 2` distinct denied operations are followed within 15
//!    minutes by a privileged `Success` / `2xx` operation. Ignores benign
//!    single-op retries and non-privileged successes.
//! 2. **Markov Operation Transition Rarity (`rare_op_transition`)**:
//!    Tracks bounded per-`(tenant, entity)` last-operation state and bounded
//!    `(prev_op, cur_op)` bigram transition counters with strict cardinality
//!    caps, LRU/decay eviction, and burn-in gating. Computes Laplace-smoothed
//!    conditional transition surprise (`-log2 P(cur_op | prev_op)`) alongside
//!    unary novelty (`-log2 P(cur_op)`) to surface rare sequence jumps with
//!    full glass-box counts and exemplars while keeping legitimate enterprise
//!    chains quiet.
//!
//! Zero external ML crates, OCSF paths only, zero `NaN`/`Inf`, panic-free, and
//! strictly tenant-isolated.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::canon::{
    is_privileged_k8s_pod_create, is_privileged_operation, is_privileged_ssm_parameter_read,
    operation_family,
};
use super::episodes::{BaselineMeasurementRecord, DeviationInput};
use super::ocsf_outcome::{
    canonicalize_strict_source_name, classify_ocsf_op_outcome, normalize_op_token_bounded,
    OcsfOpOutcome,
};
use super::scorers::clamp_bits;
use super::BEHAVIOR_BASELINE_VERSION;

/// Short signal name for probe-to-privileged-success deviations.
pub const SIGNAL_ACCESS_DENIED_THEN_PRIV_SUCCESS: &str = "access_denied_then_priv_success";
/// Canonical dotted relation name persisted on `dataset="deviations"` rows.
pub const RELATION_ACCESS_DENIED_THEN_PRIV_SUCCESS: &str =
    "sequence.access_denied_then_priv_success";

/// Short signal name for rare Markov operation transition deviations.
pub const SIGNAL_RARE_OP_TRANSITION: &str = "rare_op_transition";
/// Canonical dotted relation name persisted on `dataset="deviations"` rows.
pub const RELATION_RARE_OP_TRANSITION: &str = "sequence.rare_op_transition";

/// Rolling causal window for probe -> privileged success (15 minutes).
pub const PROBE_WINDOW_MS: i64 = 15 * 60 * 1_000;
/// Minimum distinct denied operations required before a privileged success fires.
pub const DEFAULT_MIN_DISTINCT_DENIED_OPS: usize = 2;
/// Maximum distinct denied operations retained in an entity's 15-minute window.
pub const DEFAULT_MAX_TRACKED_DENIED_OPS_PER_ENTITY: usize = 32;
/// Maximum active entities tracked per tenant partition.
pub const DEFAULT_MAX_ENTITIES_PER_TENANT: usize = 4_096;
/// Maximum distinct tenant partitions tracked concurrently.
pub const DEFAULT_MAX_SEQUENCE_TENANTS: usize = 256;

/// Maximum inter-operation gap for direct Markov `prev_op -> cur_op` transitions (15 minutes).
pub const MARKOV_MAX_TRANSITION_GAP_MS: i64 = 15 * 60 * 1_000;
/// Maximum distinct `(prev_op, cur_op)` bigrams stored per entity.
pub const DEFAULT_MAX_BIGRAMS_PER_ENTITY: usize = 128;
/// Maximum distinct `(prev_op, cur_op)` bigrams stored per tenant.
pub const DEFAULT_MAX_BIGRAMS_PER_TENANT: usize = 8_192;
/// Minimum entity transitions before scoring ordinary entity bigrams.
pub const DEFAULT_MIN_ENTITY_BURN_IN: u64 = 20;
/// Minimum tenant transitions before tenant transition priors activate.
pub const DEFAULT_MIN_TENANT_BURN_IN: u64 = 50;
/// Minimum outgoing transitions from `prev_op` required before scoring `cur_op | prev_op`.
pub const DEFAULT_MIN_PREV_OP_OBSERVATIONS: u64 = 5;
/// Default Laplace smoothing alpha for Markov conditional and unary probabilities.
pub const DEFAULT_MARKOV_LAPLACE_ALPHA: f64 = 0.5;
/// Vocabulary smoothing floor for Markov probability denominators.
pub const DEFAULT_MARKOV_VOCAB_FLOOR: f64 = 32.0;
/// Surprise threshold (bits) for non-privileged rare transitions.
pub const DEFAULT_RARE_TRANSITION_BITS: f64 = 7.5;
/// Surprise threshold (bits) for transitions into a privileged operation.
pub const DEFAULT_PRIV_RARE_TRANSITION_BITS: f64 = 6.0;
/// Maximum exemplar event UIDs attached to a single sequence deviation.
const MAX_SEQUENCE_EXEMPLARS: usize = 16;

fn normalize_token(raw: &str, max_len: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| c.to_ascii_lowercase())
        .take(max_len)
        .collect()
}

/// Normalize an OCSF operation string into a canonical bigram token strictly bounded
/// to 128 UTF-8 bytes (shared 1:1 with `nano-spool`).
pub fn normalize_operation_token(raw: &str) -> String {
    normalize_op_token_bounded(raw)
}

/// Returns `true` if `relation` identifies the probe-to-privileged-success signal.
pub fn is_probe_to_priv_relation(relation: &str) -> bool {
    matches!(
        relation.trim().to_ascii_lowercase().as_str(),
        RELATION_ACCESS_DENIED_THEN_PRIV_SUCCESS | SIGNAL_ACCESS_DENIED_THEN_PRIV_SUCCESS
    )
}

/// Returns `true` if `relation` identifies the rare Markov op-transition signal.
pub fn is_rare_op_transition_relation(relation: &str) -> bool {
    matches!(
        relation.trim().to_ascii_lowercase().as_str(),
        RELATION_RARE_OP_TRANSITION | SIGNAL_RARE_OP_TRANSITION
    )
}

/// Pure-OCSF event input consumed by [`SequenceSignalEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequenceEventInput {
    pub tenant_id: String,
    pub entity: String,
    pub entity_kind: String,
    pub source_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_uid: Option<String>,
    /// True UTC event timestamp in epoch milliseconds.
    pub event_time_ms: i64,
    pub class_uid: u32,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition_id: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_uid: Option<String>,
    #[serde(default)]
    pub with_decryption: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_hostname: Option<String>,
}

fn json_path<'a>(root: &'a serde_json::Value, path: &[&str]) -> Option<&'a serde_json::Value> {
    let mut cur = root;
    for seg in path {
        cur = match cur {
            serde_json::Value::Object(map) => map.get(*seg)?,
            serde_json::Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                arr.get(idx)?
            }
            _ => return None,
        };
    }
    (!cur.is_null()).then_some(cur)
}

fn json_str_path(root: &serde_json::Value, path: &[&str]) -> Option<String> {
    json_path(root, path)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn json_i64_path(root: &serde_json::Value, path: &[&str]) -> Option<i64> {
    json_path(root, path).and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })
}

impl SequenceEventInput {
    /// Parse a canonical OCSF 1.x JSON event using strictly OCSF paths
    /// (`actor.user.name`, `user.name`, `api.operation`, `class_uid`,
    /// `status_id`, `action_id`, `disposition_id`, `status_code`,
    /// `http_response.code`, `process.name`, `process.cmd_line`, `metadata.uid`).
    pub fn from_ocsf_json(
        root: &serde_json::Value,
        tenant_id: &str,
        source_type: &str,
    ) -> Option<Self> {
        let class_uid = json_i64_path(root, &["class_uid"])
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let (entity, entity_kind) = if let Some(u) = json_str_path(root, &["actor", "user", "name"])
            .or_else(|| json_str_path(root, &["actor", "user", "uid"]))
        {
            (u, "principal".to_string())
        } else if let Some(u) = json_str_path(root, &["user", "name"])
            .or_else(|| json_str_path(root, &["user", "uid"]))
        {
            (u, "user".to_string())
        } else if let Some(h) = json_str_path(root, &["device", "hostname"]) {
            (h, "host".to_string())
        } else {
            return None;
        };

        let operation = json_str_path(root, &["api", "operation"])
            .or_else(|| json_str_path(root, &["metadata", "event_code"]))
            .or_else(|| json_str_path(root, &["process", "name"]))
            .or_else(|| json_str_path(root, &["activity_name"]))?;

        // Checked OCSF `time` parsing (no unchecked `.abs()` on `i64::MIN` and NEVER
        // synthesize `Utc::now()` for missing or malformed timestamps!).
        const MIN_VALID_EPOCH_MS: i64 = 0; // 1970-01-01T00:00:00Z
        const MAX_VALID_EPOCH_MS: i64 = 4_102_444_800_000; // 2100-01-01T00:00:00Z
        let event_time_ms = json_i64_path(root, &["time"])
            .and_then(|t| {
                if (0..=10_000_000_000i64).contains(&t) {
                    t.checked_mul(1_000)
                } else {
                    Some(t)
                }
            })
            .or_else(|| {
                json_str_path(root, &["time"])
                    .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
                    .map(|dt| dt.timestamp_millis())
            })
            .filter(|&ms| (MIN_VALID_EPOCH_MS..=MAX_VALID_EPOCH_MS).contains(&ms))?;

        let provider_hint = json_str_path(root, &["cloud", "provider"])
            .or_else(|| json_str_path(root, &["api", "service", "name"]))
            .or_else(|| Some(source_type.to_string()));
        let status_id = json_i64_path(root, &["status_id"]).and_then(|v| i32::try_from(v).ok());
        let action_id = json_i64_path(root, &["action_id"]).and_then(|v| i32::try_from(v).ok());
        let disposition_id =
            json_i64_path(root, &["disposition_id"]).and_then(|v| i32::try_from(v).ok());
        let status_code = json_str_path(root, &["status_code"]);
        let http_status_code = super::ocsf_outcome::normalize_ocsf_http_status(json_i64_path(
            root,
            &["http_response", "code"],
        ));
        let resource_uid = json_str_path(root, &["resources", "0", "uid"])
            .or_else(|| json_str_path(root, &["api", "request", "data", "name"]));
        let with_decryption = json_path(root, &["api", "request", "data", "withDecryption"])
            .or_else(|| json_path(root, &["api", "request", "data", "with_decryption"]))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let request_context = json_str_path(root, &["process", "cmd_line"]).or_else(|| {
            json_path(root, &["api", "request", "data"]).map(|v| {
                let s = v.to_string();
                s.chars().take(1_024).collect()
            })
        });

        Some(Self {
            tenant_id: tenant_id.to_string(),
            entity,
            entity_kind,
            source_type: source_type.to_string(),
            event_uid: json_str_path(root, &["metadata", "uid"]),
            event_time_ms,
            class_uid,
            operation,
            provider_hint,
            status_id,
            action_id,
            disposition_id,
            status_code,
            http_status_code,
            resource_uid,
            with_decryption,
            request_context,
            src_ip: json_str_path(root, &["src_endpoint", "ip"]),
            device_hostname: json_str_path(root, &["device", "hostname"]),
        })
    }
}

/// Classify an OCSF [`SequenceEventInput`] via the single shared canonical
/// [`classify_ocsf_op_outcome`] function used by both `nanosiem-behavior` and `nano-spool`.
pub fn classify_sequence_event_outcome(ev: &SequenceEventInput) -> OcsfOpOutcome {
    classify_ocsf_op_outcome(
        ev.status_id.map(i64::from),
        ev.action_id.map(i64::from),
        ev.disposition_id.map(i64::from),
        ev.http_status_code,
        ev.status_code.as_deref(),
    )
}

/// True when an OCSF event represents an explicit authorization/access denial.
pub fn is_denied_sequence_event(ev: &SequenceEventInput) -> bool {
    classify_sequence_event_outcome(ev).is_authz_denied()
}

/// True when an OCSF event carries ANY negative, error, or blocked outcome.
pub fn is_negative_or_blocked_sequence_event(ev: &SequenceEventInput) -> bool {
    matches!(
        classify_sequence_event_outcome(ev),
        OcsfOpOutcome::AuthzDenied | OcsfOpOutcome::OperationalError
    )
}

/// True ONLY when an OCSF event has explicit positive execution evidence
/// (`status_id == 1` or HTTP `2xx`) and ZERO contradictory negative/block signals.
pub fn is_successful_sequence_event(ev: &SequenceEventInput) -> bool {
    classify_sequence_event_outcome(ev).is_explicit_success()
}

/// True when an operation is privileged (IAM policy/role/key mutation, secret
/// read, admin grant, credential dump / LSASS, K8s cluster-admin/exec, or
/// sudo/root privilege escalation).
pub fn is_privileged_sequence_operation(ev: &SequenceEventInput) -> bool {
    if is_privileged_operation(ev.provider_hint.as_deref(), &ev.operation)
        || is_privileged_ssm_parameter_read(
            &ev.operation,
            ev.with_decryption,
            ev.resource_uid.as_deref(),
        )
        || is_privileged_k8s_pod_create(&ev.operation, ev.request_context.as_deref())
    {
        return true;
    }
    let op = normalize_operation_token(&ev.operation);
    if matches!(
        op.as_str(),
        "sudo"
            | "su"
            | "pkexec"
            | "doas"
            | "runas"
            | "procdump"
            | "procdump64"
            | "mimikatz"
            | "secretsdump"
            | "ntdsutil"
            | "pods/exec"
            | "clusterrolebindings/create"
            | "clusterrolebindings.create"
            | "createclusterrolebinding"
            | "rolebindings/create"
            | "secrets/get"
            | "secrets/list"
            | "getsecretvalue"
    ) {
        return true;
    }
    if op.contains("cluster-admin") || op.contains("clusteradmin") || op.contains("lsass") {
        return true;
    }
    if let Some(ref ctx) = ev.request_context {
        let lower = ctx.to_ascii_lowercase();
        if lower.contains("lsass")
            || lower.contains("sekurlsa")
            || lower.contains("minidump")
            || lower.contains("comsvcs.dll")
            || lower.contains("cluster-admin")
            || (matches!(op.as_str(), "chmod" | "chown") && lower.contains("+s"))
        {
            return true;
        }
    }
    false
}

// =============================================================================
// Signal 1: Probe -> Privileged Success (`access_denied_then_priv_success`)
// =============================================================================

/// Configuration for [`ProbeToPrivSuccessTracker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeToPrivConfig {
    pub window_ms: i64,
    pub min_distinct_denied_ops: usize,
    pub max_tracked_ops_per_entity: usize,
    pub max_entities_per_tenant: usize,
    pub max_tenants: usize,
    pub cooldown_ms: i64,
}

impl Default for ProbeToPrivConfig {
    fn default() -> Self {
        Self {
            window_ms: PROBE_WINDOW_MS,
            min_distinct_denied_ops: DEFAULT_MIN_DISTINCT_DENIED_OPS,
            max_tracked_ops_per_entity: DEFAULT_MAX_TRACKED_DENIED_OPS_PER_ENTITY,
            max_entities_per_tenant: DEFAULT_MAX_ENTITIES_PER_TENANT,
            max_tenants: DEFAULT_MAX_SEQUENCE_TENANTS,
            cooldown_ms: PROBE_WINDOW_MS,
        }
    }
}

impl ProbeToPrivConfig {
    pub fn sanitized(mut self) -> Self {
        self.window_ms = self.window_ms.clamp(60_000, 3_600_000);
        self.min_distinct_denied_ops = self.min_distinct_denied_ops.clamp(2, 32);
        self.max_tracked_ops_per_entity = self.max_tracked_ops_per_entity.clamp(4, 128);
        self.max_entities_per_tenant = self.max_entities_per_tenant.clamp(16, 65_536);
        self.max_tenants = self.max_tenants.clamp(1, 4_096);
        self.cooldown_ms = self.cooldown_ms.clamp(0, 24 * 3_600_000);
        self
    }
}

/// Single distinct denied operation captured inside an entity's 15-minute window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeniedOpEvidence {
    pub operation: String,
    pub event_time_ms: i64,
    pub status_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_uid: Option<String>,
    pub hit_count: u32,
}

/// First-class glass-box deviation emitted for `access_denied_then_priv_success`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeToPrivDeviation {
    pub signal_name: String,
    pub relation: String,
    pub tenant_id: String,
    pub entity: String,
    pub entity_kind: String,
    pub source_type: String,
    #[serde(default)]
    pub contributing_sources: Vec<String>,
    pub privileged_operation: String,
    pub privileged_op_family: String,
    pub privileged_event_time_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileged_event_uid: Option<String>,
    pub distinct_prior_denied_ops: usize,
    pub prior_denied_ops: Vec<DeniedOpEvidence>,
    pub span_secs: i64,
    pub surprise_bits: f64,
    pub exemplar_event_uids: Vec<String>,
    pub explanation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_hostname: Option<String>,
}

impl ProbeToPrivDeviation {
    /// Convert into a first-class [`DeviationInput`] ready for [`EpisodeCorrelator`].
    pub fn to_deviation_input(&self) -> DeviationInput {
        let mut h = Sha256::new();
        h.update(RELATION_ACCESS_DENIED_THEN_PRIV_SUCCESS.as_bytes());
        h.update(b"|");
        h.update(self.tenant_id.as_bytes());
        h.update(b"|");
        h.update(self.entity.as_bytes());
        h.update(b"|");
        h.update(self.privileged_operation.as_bytes());
        h.update(b"|");
        h.update(self.privileged_event_time_ms.to_be_bytes());
        let deviation_uid = hex::encode(&h.finalize()[..16]);

        let event_time = Utc
            .timestamp_millis_opt(self.privileged_event_time_ms)
            .single()
            .unwrap_or_else(Utc::now);
        let mut link_keys = Vec::new();
        if let Some(ref ip) = self.src_ip {
            link_keys.push(("src_endpoint.ip".to_string(), ip.clone()));
        }
        if let Some(ref host) = self.device_hostname {
            link_keys.push(("host".to_string(), host.clone()));
        }

        let denied_list: Vec<&str> = self
            .prior_denied_ops
            .iter()
            .take(4)
            .map(|d| d.operation.as_str())
            .collect();
        let object = format!(
            "probe({})[{}]->{}",
            self.distinct_prior_denied_ops,
            denied_list.join(","),
            self.privileged_operation
        );

        DeviationInput {
            deviation_uid,
            tenant_id: self.tenant_id.clone(),
            relation: RELATION_ACCESS_DENIED_THEN_PRIV_SUCCESS.to_string(),
            family: "cloud_iam".to_string(),
            subject: self.entity.clone(),
            subject_kind: self.entity_kind.clone(),
            object,
            observed: self.distinct_prior_denied_ops as f64,
            expected: 0.05,
            peer_expected: 0.01,
            surprise_bits: self.surprise_bits,
            active_days: 7,
            coverage: "established".to_string(),
            baseline_version: BEHAVIOR_BASELINE_VERSION,
            shadow: false,
            privileged: true,
            origin_source_type: self.source_type.clone(),
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: 0.0,
            privileged_budget_30d: 1,
            event_time,
            ingest_time: Utc::now(),
            exemplar_event_uids: self.exemplar_event_uids.clone(),
            link_keys,
            raw_device_hostname: self.device_hostname.clone(),
            cohort_id: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct EntityProbeWindow {
    denied_ops: HashMap<String, DeniedOpEvidence>,
    max_event_time_ms: i64,
    last_access_seq: u64,
    last_emitted_by_op: HashMap<String, i64>,
}

impl EntityProbeWindow {
    fn prune_expired(&mut self, frontier_ms: i64, window_ms: i64) {
        let cutoff = frontier_ms.saturating_sub(window_ms);
        self.denied_ops.retain(|_, ev| ev.event_time_ms >= cutoff);
    }

    fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.denied_ops.len() * (std::mem::size_of::<DeniedOpEvidence>() + 48)
            + self.last_emitted_by_op.len() * 48
    }
}

#[derive(Debug, Clone, Default)]
struct TenantProbePartition {
    /// Keyed by `(entity, source_type)` so evidence from a denied or quarantined
    /// source can NEVER launder into a probe deviation attributed to another source.
    entities: HashMap<(String, String), EntityProbeWindow>,
    last_access_seq: u64,
}

impl TenantProbePartition {
    fn evict_entities_batch(&mut self, cap: usize) {
        if self.entities.is_empty() {
            return;
        }
        let batch = (cap / 16).max(1).min(self.entities.len());
        let mut ranked: Vec<(u64, (String, String))> = self
            .entities
            .iter()
            .map(|(k, v)| (v.last_access_seq, k.clone()))
            .collect();
        if batch < ranked.len() {
            ranked.select_nth_unstable_by(batch, |(sa, ka), (sb, kb)| {
                sa.cmp(sb).then_with(|| ka.cmp(kb))
            });
            ranked.truncate(batch);
        }
        for (_, victim) in ranked {
            self.entities.remove(&victim);
        }
    }

    fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .entities
                .iter()
                .map(|((e, s), v)| e.capacity() + s.capacity() + v.estimated_bytes())
                .sum::<usize>()
    }
}

/// Bounded per-`(tenant, entity)` rolling 15-minute probe-to-privileged-success detector.
#[derive(Debug, Clone)]
pub struct ProbeToPrivSuccessTracker {
    config: ProbeToPrivConfig,
    tenants: HashMap<String, TenantProbePartition>,
    access_seq: u64,
}

impl Default for ProbeToPrivSuccessTracker {
    fn default() -> Self {
        Self::new(ProbeToPrivConfig::default())
    }
}

impl ProbeToPrivSuccessTracker {
    pub fn new(config: ProbeToPrivConfig) -> Self {
        Self {
            config: config.sanitized(),
            tenants: HashMap::new(),
            access_seq: 0,
        }
    }

    pub fn active_entities_for_tenant(&self, tenant_id: &str) -> usize {
        let t = normalize_token(tenant_id, 128);
        self.tenants.get(&t).map_or(0, |p| p.entities.len())
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .tenants
                .iter()
                .map(|(k, v)| k.capacity() + v.estimated_bytes())
                .sum::<usize>()
    }

    /// Observe one OCSF event in true UTC event time.
    /// Rejects invalid/control-char/overlong source names BEFORE accumulation so
    /// distinct source identities can never collapse onto the same partition (`P0-2`).
    pub fn observe_event(&mut self, ev: &SequenceEventInput) -> Option<ProbeToPrivDeviation> {
        let tenant = normalize_token(&ev.tenant_id, 128);
        let entity = normalize_token(&ev.entity, 160);
        let source = canonicalize_strict_source_name(&ev.source_type)?;
        let op_norm = normalize_operation_token(&ev.operation);
        if tenant.is_empty() || entity.is_empty() || op_norm.is_empty() {
            return None;
        }
        let ent_key = (entity.clone(), source.clone());

        let denied = is_denied_sequence_event(ev);
        let priv_success =
            !denied && is_successful_sequence_event(ev) && is_privileged_sequence_operation(ev);
        if !denied && !priv_success {
            return None;
        }

        self.access_seq = self.access_seq.saturating_add(1);
        let seq = self.access_seq;

        if !self.tenants.contains_key(&tenant) && self.tenants.len() >= self.config.max_tenants {
            if let Some(victim) = self
                .tenants
                .iter()
                .min_by_key(|(_, p)| p.last_access_seq)
                .map(|(k, _)| k.clone())
            {
                self.tenants.remove(&victim);
            }
        }
        let partition = self.tenants.entry(tenant.clone()).or_default();
        partition.last_access_seq = seq;

        if denied {
            if !partition.entities.contains_key(&ent_key)
                && partition.entities.len() >= self.config.max_entities_per_tenant
            {
                partition.evict_entities_batch(self.config.max_entities_per_tenant);
            }
            let st = partition.entities.entry(ent_key).or_default();
            st.last_access_seq = seq;
            if st.max_event_time_ms == 0 || ev.event_time_ms > st.max_event_time_ms {
                st.max_event_time_ms = ev.event_time_ms;
            }
            st.prune_expired(st.max_event_time_ms, self.config.window_ms);
            if ev.event_time_ms < st.max_event_time_ms.saturating_sub(self.config.window_ms) {
                return None;
            }
            let status_label = ev
                .status_code
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| ev.http_status_code.map(|c| c.to_string()))
                .unwrap_or_else(|| "AccessDenied".to_string());
            if !st.denied_ops.contains_key(&op_norm)
                && st.denied_ops.len() >= self.config.max_tracked_ops_per_entity
            {
                if let Some(oldest) = st
                    .denied_ops
                    .iter()
                    .min_by_key(|(_, d)| d.event_time_ms)
                    .map(|(k, _)| k.clone())
                {
                    st.denied_ops.remove(&oldest);
                }
            }
            st.denied_ops
                .entry(op_norm.clone())
                .and_modify(|existing| {
                    existing.hit_count = existing.hit_count.saturating_add(1);
                    if ev.event_time_ms >= existing.event_time_ms {
                        existing.event_time_ms = ev.event_time_ms;
                        existing.status_code = status_label.clone();
                        if ev.event_uid.is_some() {
                            existing.event_uid = ev.event_uid.clone();
                        }
                    }
                })
                .or_insert_with(|| DeniedOpEvidence {
                    operation: op_norm,
                    event_time_ms: ev.event_time_ms,
                    status_code: status_label,
                    event_uid: ev.event_uid.clone(),
                    hit_count: 1,
                });
            return None;
        }

        // Privileged success path: check strictly causal prior denied ops from the SAME source
        // within [t - window, t].
        let st = partition.entities.get_mut(&ent_key)?;
        st.last_access_seq = seq;
        if ev.event_time_ms > st.max_event_time_ms {
            st.max_event_time_ms = ev.event_time_ms;
        }
        st.prune_expired(st.max_event_time_ms, self.config.window_ms);

        let mut causal_prior: Vec<DeniedOpEvidence> = st
            .denied_ops
            .values()
            .filter(|d| {
                let dt = ev.event_time_ms.saturating_sub(d.event_time_ms);
                (0..=self.config.window_ms).contains(&dt)
            })
            .cloned()
            .collect();

        if causal_prior.len() < self.config.min_distinct_denied_ops {
            return None;
        }

        // Per-(entity, privileged_op) cooldown to suppress duplicate burst spam.
        if self.config.cooldown_ms > 0 {
            if let Some(&last_emit) = st.last_emitted_by_op.get(&op_norm) {
                if ev.event_time_ms.saturating_sub(last_emit).abs() < self.config.cooldown_ms {
                    return None;
                }
            }
            if st.last_emitted_by_op.len() >= 16 && !st.last_emitted_by_op.contains_key(&op_norm) {
                if let Some(oldest) = st
                    .last_emitted_by_op
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| k.clone())
                {
                    st.last_emitted_by_op.remove(&oldest);
                }
            }
            st.last_emitted_by_op.insert(op_norm.clone(), ev.event_time_ms);
        }

        causal_prior.sort_by(|a, b| {
            a.event_time_ms
                .cmp(&b.event_time_ms)
                .then_with(|| a.operation.cmp(&b.operation))
        });
        let distinct_count = causal_prior.len();
        let earliest_ms = causal_prior
            .first()
            .map(|d| d.event_time_ms)
            .unwrap_or(ev.event_time_ms);
        let span_secs = ev.event_time_ms.saturating_sub(earliest_ms) / 1_000;

        let mut exemplar_event_uids = Vec::new();
        for d in &causal_prior {
            if let Some(ref uid) = d.event_uid {
                if exemplar_event_uids.len() < MAX_SEQUENCE_EXEMPLARS - 1
                    && !exemplar_event_uids.iter().any(|u| u == uid)
                {
                    exemplar_event_uids.push(uid.clone());
                }
            }
        }
        if let Some(ref uid) = ev.event_uid {
            if !exemplar_event_uids.iter().any(|u| u == uid) {
                exemplar_event_uids.push(uid.clone());
            }
        }

        let op_summary: Vec<String> = causal_prior
            .iter()
            .take(6)
            .map(|d| format!("{} [{}]", d.operation, d.status_code))
            .collect();
        let surprise_bits = clamp_bits(9.0 + (distinct_count as f64).log2() * 2.5);
        let priv_family = operation_family(ev.provider_hint.as_deref(), &ev.operation);
        let explanation = format!(
            "Entity {} had {} distinct denied operations ({}) within {}s before privileged success {}.",
            entity,
            distinct_count,
            op_summary.join(", "),
            span_secs.max(0),
            op_norm
        );

        Some(ProbeToPrivDeviation {
            signal_name: SIGNAL_ACCESS_DENIED_THEN_PRIV_SUCCESS.to_string(),
            relation: RELATION_ACCESS_DENIED_THEN_PRIV_SUCCESS.to_string(),
            tenant_id: tenant,
            entity,
            entity_kind: if ev.entity_kind.trim().is_empty() {
                "principal".to_string()
            } else {
                ev.entity_kind.trim().to_ascii_lowercase()
            },
            source_type: source.clone(),
            contributing_sources: vec![source],
            privileged_operation: op_norm,
            privileged_op_family: priv_family,
            privileged_event_time_ms: ev.event_time_ms,
            privileged_event_uid: ev.event_uid.clone(),
            distinct_prior_denied_ops: distinct_count,
            prior_denied_ops: causal_prior,
            span_secs: span_secs.max(0),
            surprise_bits,
            exemplar_event_uids,
            explanation,
            src_ip: ev.src_ip.clone(),
            device_hostname: ev.device_hostname.clone(),
        })
    }
}

// =============================================================================
// Signal 2: Markov Operation Transition Rarity (`rare_op_transition`)
// =============================================================================

/// Configuration for [`MarkovOpTransitionTracker`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MarkovTransitionConfig {
    pub max_tenants: usize,
    pub max_entities_per_tenant: usize,
    pub max_bigrams_per_entity: usize,
    pub max_bigrams_per_tenant: usize,
    pub max_transition_gap_ms: i64,
    pub min_entity_burn_in_transitions: u64,
    pub min_tenant_burn_in_transitions: u64,
    pub min_prev_op_observations: u64,
    pub laplace_alpha: f64,
    pub vocab_smoothing_floor: f64,
    pub surprise_threshold_bits: f64,
    pub privileged_surprise_threshold_bits: f64,
    pub cooldown_ms: i64,
}

impl Default for MarkovTransitionConfig {
    fn default() -> Self {
        Self {
            max_tenants: DEFAULT_MAX_SEQUENCE_TENANTS,
            max_entities_per_tenant: DEFAULT_MAX_ENTITIES_PER_TENANT,
            max_bigrams_per_entity: DEFAULT_MAX_BIGRAMS_PER_ENTITY,
            max_bigrams_per_tenant: DEFAULT_MAX_BIGRAMS_PER_TENANT,
            max_transition_gap_ms: MARKOV_MAX_TRANSITION_GAP_MS,
            min_entity_burn_in_transitions: DEFAULT_MIN_ENTITY_BURN_IN,
            min_tenant_burn_in_transitions: DEFAULT_MIN_TENANT_BURN_IN,
            min_prev_op_observations: DEFAULT_MIN_PREV_OP_OBSERVATIONS,
            laplace_alpha: DEFAULT_MARKOV_LAPLACE_ALPHA,
            vocab_smoothing_floor: DEFAULT_MARKOV_VOCAB_FLOOR,
            surprise_threshold_bits: DEFAULT_RARE_TRANSITION_BITS,
            privileged_surprise_threshold_bits: DEFAULT_PRIV_RARE_TRANSITION_BITS,
            cooldown_ms: PROBE_WINDOW_MS,
        }
    }
}

impl MarkovTransitionConfig {
    pub fn sanitized(mut self) -> Self {
        self.max_tenants = self.max_tenants.clamp(1, 4_096);
        self.max_entities_per_tenant = self.max_entities_per_tenant.clamp(16, 65_536);
        self.max_bigrams_per_entity = self.max_bigrams_per_entity.clamp(16, 1_024);
        self.max_bigrams_per_tenant = self.max_bigrams_per_tenant.clamp(64, 65_536);
        self.max_transition_gap_ms = self.max_transition_gap_ms.clamp(10_000, 3_600_000);
        self.min_entity_burn_in_transitions = self.min_entity_burn_in_transitions.max(1);
        self.min_tenant_burn_in_transitions = self.min_tenant_burn_in_transitions.max(1);
        self.min_prev_op_observations = self
            .min_prev_op_observations
            .max(DEFAULT_MIN_PREV_OP_OBSERVATIONS);
        if !self.laplace_alpha.is_finite() || self.laplace_alpha <= 0.0 {
            self.laplace_alpha = DEFAULT_MARKOV_LAPLACE_ALPHA;
        }
        if !self.vocab_smoothing_floor.is_finite() || self.vocab_smoothing_floor < 2.0 {
            self.vocab_smoothing_floor = DEFAULT_MARKOV_VOCAB_FLOOR;
        }
        if !self.surprise_threshold_bits.is_finite() || self.surprise_threshold_bits < 1.0 {
            self.surprise_threshold_bits = DEFAULT_RARE_TRANSITION_BITS;
        }
        if !self.privileged_surprise_threshold_bits.is_finite()
            || self.privileged_surprise_threshold_bits < 1.0
        {
            self.privileged_surprise_threshold_bits = DEFAULT_PRIV_RARE_TRANSITION_BITS;
        }
        self.cooldown_ms = self.cooldown_ms.clamp(0, 24 * 3_600_000);
        self
    }
}

/// First-class glass-box deviation emitted for `rare_op_transition`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RareOpTransitionDeviation {
    pub signal_name: String,
    pub relation: String,
    pub tenant_id: String,
    pub entity: String,
    pub entity_kind: String,
    pub source_type: String,
    #[serde(default)]
    pub contributing_sources: Vec<String>,
    pub prev_op: String,
    pub cur_op: String,
    pub prev_op_family: String,
    pub cur_op_family: String,
    pub prev_event_time_ms: i64,
    pub event_time_ms: i64,
    pub observed_transition_count: u64,
    pub expected_transition_count: f64,
    pub transition_probability: f64,
    pub transition_surprise_bits: f64,
    pub unary_probability: f64,
    pub unary_surprise_bits: f64,
    pub entity_burn_in_transitions: u64,
    pub tenant_burn_in_transitions: u64,
    pub privileged: bool,
    pub exemplar_event_uids: Vec<String>,
    pub explanation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_hostname: Option<String>,
}

impl RareOpTransitionDeviation {
    /// Convert into a first-class [`DeviationInput`] ready for [`EpisodeCorrelator`].
    pub fn to_deviation_input(&self) -> DeviationInput {
        let mut h = Sha256::new();
        h.update(RELATION_RARE_OP_TRANSITION.as_bytes());
        h.update(b"|");
        h.update(self.tenant_id.as_bytes());
        h.update(b"|");
        h.update(self.entity.as_bytes());
        h.update(b"|");
        h.update(self.prev_op.as_bytes());
        h.update(b"->");
        h.update(self.cur_op.as_bytes());
        h.update(b"|");
        h.update(self.event_time_ms.to_be_bytes());
        let deviation_uid = hex::encode(&h.finalize()[..16]);

        let event_time = Utc
            .timestamp_millis_opt(self.event_time_ms)
            .single()
            .unwrap_or_else(Utc::now);
        let mut link_keys = Vec::new();
        if let Some(ref ip) = self.src_ip {
            link_keys.push(("src_endpoint.ip".to_string(), ip.clone()));
        }
        if let Some(ref host) = self.device_hostname {
            link_keys.push(("host".to_string(), host.clone()));
        }

        DeviationInput {
            deviation_uid,
            tenant_id: self.tenant_id.clone(),
            relation: RELATION_RARE_OP_TRANSITION.to_string(),
            family: "cloud_iam".to_string(),
            subject: self.entity.clone(),
            subject_kind: self.entity_kind.clone(),
            object: format!("{}->{}", self.prev_op, self.cur_op),
            observed: self.observed_transition_count as f64,
            expected: self.expected_transition_count,
            peer_expected: self.transition_probability,
            surprise_bits: self.transition_surprise_bits,
            active_days: 7,
            coverage: "established".to_string(),
            baseline_version: BEHAVIOR_BASELINE_VERSION,
            shadow: false,
            privileged: self.privileged,
            origin_source_type: self.source_type.clone(),
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: self.unary_surprise_bits,
            privileged_budget_30d: u32::from(self.privileged),
            event_time,
            ingest_time: Utc::now(),
            exemplar_event_uids: self.exemplar_event_uids.clone(),
            link_keys,
            raw_device_hostname: self.device_hostname.clone(),
            cohort_id: None,
        }
    }
}

#[derive(Debug, Clone)]
struct BigramEntry {
    count: u64,
    last_seen_ms: i64,
    last_access_seq: u64,
}

#[derive(Debug, Clone)]
struct LastOpState {
    op: String,
    op_family: String,
    event_time_ms: i64,
    event_uid: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct EntityMarkovState {
    last_op: Option<LastOpState>,
    bigrams: HashMap<(String, String), BigramEntry>,
    from_totals: HashMap<String, u64>,
    unary_counts: HashMap<String, u64>,
    total_transitions: u64,
    total_ops: u64,
    last_access_seq: u64,
    last_emitted_by_pair: HashMap<(String, String), i64>,
}

impl EntityMarkovState {
    fn insert_bigram(
        &mut self,
        prev_op: &str,
        cur_op: &str,
        event_time_ms: i64,
        seq: u64,
        cap: usize,
    ) {
        let key = (prev_op.to_string(), cur_op.to_string());
        if !self.bigrams.contains_key(&key) && self.bigrams.len() >= cap {
            // Amortized LFU + LRU batch eviction: drop least-frequent oldest bigrams.
            let batch = (cap / 16).max(1).min(self.bigrams.len());
            let mut ranked: Vec<((u64, u64), (String, String))> = self
                .bigrams
                .iter()
                .map(|(k, e)| ((e.count.min(16), e.last_access_seq), k.clone()))
                .collect();
            if batch < ranked.len() {
                ranked.select_nth_unstable_by(batch, |(pa, ka), (pb, kb)| {
                    pa.cmp(pb).then_with(|| ka.cmp(kb))
                });
                ranked.truncate(batch);
            }
            for (_, victim) in ranked {
                if let Some(removed) = self.bigrams.remove(&victim) {
                    if let Some(ft) = self.from_totals.get_mut(&victim.0) {
                        *ft = ft.saturating_sub(removed.count);
                        if *ft == 0 {
                            self.from_totals.remove(&victim.0);
                        }
                    }
                }
            }
        }
        self.bigrams
            .entry(key)
            .and_modify(|e| {
                e.count = e.count.saturating_add(1);
                e.last_seen_ms = e.last_seen_ms.max(event_time_ms);
                e.last_access_seq = seq;
            })
            .or_insert_with(|| BigramEntry {
                count: 1,
                last_seen_ms: event_time_ms,
                last_access_seq: seq,
            });
        *self.from_totals.entry(prev_op.to_string()).or_insert(0) += 1;
        self.total_transitions = self.total_transitions.saturating_add(1);
    }

    fn record_unary(&mut self, op: &str, cap: usize) {
        if !self.unary_counts.contains_key(op) && self.unary_counts.len() >= cap {
            let batch = (cap / 16).max(1).min(self.unary_counts.len());
            let mut ranked: Vec<(u64, String)> = self
                .unary_counts
                .iter()
                .map(|(k, &c)| (c, k.clone()))
                .collect();
            if batch < ranked.len() {
                ranked.select_nth_unstable_by(batch, |(ca, ka), (cb, kb)| {
                    ca.cmp(cb).then_with(|| ka.cmp(kb))
                });
                ranked.truncate(batch);
            }
            for (_, victim) in ranked {
                self.unary_counts.remove(&victim);
            }
        }
        *self.unary_counts.entry(op.to_string()).or_insert(0) += 1;
        self.total_ops = self.total_ops.saturating_add(1);
    }

    fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.bigrams.len() * (std::mem::size_of::<BigramEntry>() + 64)
            + self.from_totals.len() * 40
            + self.unary_counts.len() * 40
            + self.last_emitted_by_pair.len() * 64
    }
}

#[derive(Debug, Clone, Default)]
struct TenantMarkovPartition {
    entities: HashMap<String, EntityMarkovState>,
    tenant_bigrams: HashMap<(String, String), BigramEntry>,
    tenant_from_totals: HashMap<String, u64>,
    tenant_unary_counts: HashMap<String, u64>,
    total_transitions: u64,
    total_ops: u64,
    last_access_seq: u64,
}

impl TenantMarkovPartition {
    fn insert_tenant_bigram(
        &mut self,
        prev_op: &str,
        cur_op: &str,
        event_time_ms: i64,
        seq: u64,
        cap: usize,
    ) {
        let key = (prev_op.to_string(), cur_op.to_string());
        if !self.tenant_bigrams.contains_key(&key) && self.tenant_bigrams.len() >= cap {
            let batch = (cap / 16).max(1).min(self.tenant_bigrams.len());
            let mut ranked: Vec<((u64, u64), (String, String))> = self
                .tenant_bigrams
                .iter()
                .map(|(k, e)| ((e.count.min(16), e.last_access_seq), k.clone()))
                .collect();
            if batch < ranked.len() {
                ranked.select_nth_unstable_by(batch, |(pa, ka), (pb, kb)| {
                    pa.cmp(pb).then_with(|| ka.cmp(kb))
                });
                ranked.truncate(batch);
            }
            for (_, victim) in ranked {
                if let Some(removed) = self.tenant_bigrams.remove(&victim) {
                    if let Some(ft) = self.tenant_from_totals.get_mut(&victim.0) {
                        *ft = ft.saturating_sub(removed.count);
                        if *ft == 0 {
                            self.tenant_from_totals.remove(&victim.0);
                        }
                    }
                }
            }
        }
        self.tenant_bigrams
            .entry(key)
            .and_modify(|e| {
                e.count = e.count.saturating_add(1);
                e.last_seen_ms = e.last_seen_ms.max(event_time_ms);
                e.last_access_seq = seq;
            })
            .or_insert_with(|| BigramEntry {
                count: 1,
                last_seen_ms: event_time_ms,
                last_access_seq: seq,
            });
        *self
            .tenant_from_totals
            .entry(prev_op.to_string())
            .or_insert(0) += 1;
        self.total_transitions = self.total_transitions.saturating_add(1);
    }

    fn record_tenant_unary(&mut self, op: &str, cap: usize) {
        if !self.tenant_unary_counts.contains_key(op) && self.tenant_unary_counts.len() >= cap {
            let batch = (cap / 16).max(1).min(self.tenant_unary_counts.len());
            let mut ranked: Vec<(u64, String)> = self
                .tenant_unary_counts
                .iter()
                .map(|(k, &c)| (c, k.clone()))
                .collect();
            if batch < ranked.len() {
                ranked.select_nth_unstable_by(batch, |(ca, ka), (cb, kb)| {
                    ca.cmp(cb).then_with(|| ka.cmp(kb))
                });
                ranked.truncate(batch);
            }
            for (_, victim) in ranked {
                self.tenant_unary_counts.remove(&victim);
            }
        }
        *self.tenant_unary_counts.entry(op.to_string()).or_insert(0) += 1;
        self.total_ops = self.total_ops.saturating_add(1);
    }

    fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .entities
                .iter()
                .map(|(k, v)| k.capacity() + v.estimated_bytes())
                .sum::<usize>()
            + self.tenant_bigrams.len() * (std::mem::size_of::<BigramEntry>() + 64)
            + self.tenant_from_totals.len() * 40
            + self.tenant_unary_counts.len() * 40
    }
}

/// Bounded per-`(tenant, source, entity)` Markov operation bigram transition rarity detector.
#[derive(Debug, Clone)]
pub struct MarkovOpTransitionTracker {
    config: MarkovTransitionConfig,
    /// Partitioned by `(tenant_id, source_type)` so denied/quarantined sources
    /// NEVER launder preceding ops or bigram priors into another source.
    partitions: HashMap<(String, String), TenantMarkovPartition>,
    access_seq: u64,
}

impl Default for MarkovOpTransitionTracker {
    fn default() -> Self {
        Self::new(MarkovTransitionConfig::default())
    }
}

impl MarkovOpTransitionTracker {
    pub fn new(config: MarkovTransitionConfig) -> Self {
        Self {
            config: config.sanitized(),
            partitions: HashMap::new(),
            access_seq: 0,
        }
    }

    pub fn active_entities_for_tenant(&self, tenant_id: &str) -> usize {
        let t = normalize_token(tenant_id, 128);
        self.partitions
            .iter()
            .filter(|((pt, _), _)| pt == &t)
            .map(|(_, p)| p.entities.len())
            .sum()
    }

    pub fn tenant_bigram_count(&self, tenant_id: &str) -> usize {
        let t = normalize_token(tenant_id, 128);
        self.partitions
            .iter()
            .filter(|((pt, _), _)| pt == &t)
            .map(|(_, p)| p.tenant_bigrams.len())
            .sum()
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .partitions
                .iter()
                .map(|((t, s), v)| t.capacity() + s.capacity() + v.estimated_bytes())
                .sum::<usize>()
    }

    /// Observe one OCSF event (score BEFORE learn, strictly in causal UTC order).
    pub fn observe_event(&mut self, ev: &SequenceEventInput) -> Option<RareOpTransitionDeviation> {
        // Model only explicitly successful operations in the Markov transition chain so
        // access-denied, failed, or ambiguous outcomes never pollute normal sequence bigrams.
        if !is_successful_sequence_event(ev) {
            return None;
        }
        let tenant = normalize_token(&ev.tenant_id, 128);
        let source = canonicalize_strict_source_name(&ev.source_type)?;
        let entity = normalize_token(&ev.entity, 160);
        let cur_op = normalize_operation_token(&ev.operation);
        if tenant.is_empty() || entity.is_empty() || cur_op.is_empty() {
            return None;
        }
        let cur_priv = is_privileged_sequence_operation(ev);
        let cur_family = operation_family(ev.provider_hint.as_deref(), &ev.operation);

        self.access_seq = self.access_seq.saturating_add(1);
        let seq = self.access_seq;

        let part_key = (tenant.clone(), source.clone());
        let max_partitions = self.config.max_tenants.saturating_mul(8).max(16);
        if !self.partitions.contains_key(&part_key) && self.partitions.len() >= max_partitions {
            if let Some(victim) = self
                .partitions
                .iter()
                .min_by_key(|(_, p)| p.last_access_seq)
                .map(|(k, _)| k.clone())
            {
                self.partitions.remove(&victim);
            }
        }
        let partition = self.partitions.entry(part_key).or_default();
        partition.last_access_seq = seq;

        if !partition.entities.contains_key(&entity)
            && partition.entities.len() >= self.config.max_entities_per_tenant
        {
            let batch = (self.config.max_entities_per_tenant / 16)
                .max(1)
                .min(partition.entities.len());
            let mut ranked: Vec<(u64, String)> = partition
                .entities
                .iter()
                .map(|(k, st)| (st.last_access_seq, k.clone()))
                .collect();
            if batch < ranked.len() {
                ranked.select_nth_unstable_by(batch, |(sa, ka), (sb, kb)| {
                    sa.cmp(sb).then_with(|| ka.cmp(kb))
                });
                ranked.truncate(batch);
            }
            for (_, victim) in ranked {
                partition.entities.remove(&victim);
            }
        }

        // Snapshot tenant-level stats before borrowing entity mutably.
        let tenant_total_trans = partition.total_transitions;
        let tenant_total_ops = partition.total_ops;
        let tenant_vocab = (partition.tenant_unary_counts.len() as f64)
            .max(self.config.vocab_smoothing_floor);

        let ent = partition.entities.entry(entity.clone()).or_default();
        ent.last_access_seq = seq;

        // Score BEFORE learn when a valid causal prior operation exists within the gap.
        let mut emitted: Option<RareOpTransitionDeviation> = None;
        let mut learned_pair: Option<(String, String)> = None;
        let mut suppress_tenant_learn = false;

        if let Some(prev) = ent.last_op.clone() {
            let dt = ev.event_time_ms.saturating_sub(prev.event_time_ms);
            // Ignore out-of-order older timestamps for last_op progression, ignore self-loops,
            // and require transitions to fall within `max_transition_gap_ms`.
            if dt < 0 {
                return None;
            }
            if prev.op != cur_op && dt <= self.config.max_transition_gap_ms {
                let pair_key = (prev.op.clone(), cur_op.clone());
                let ent_pair_cnt = ent.bigrams.get(&pair_key).map_or(0, |b| b.count);
                let ent_from_total = ent.from_totals.get(&prev.op).copied().unwrap_or(0);
                let ten_pair_cnt = partition
                    .tenant_bigrams
                    .get(&pair_key)
                    .map_or(0, |b| b.count);
                let ten_from_total = partition
                    .tenant_from_totals
                    .get(&prev.op)
                    .copied()
                    .unwrap_or(0);

                let ent_burn_ok =
                    ent.total_transitions >= self.config.min_entity_burn_in_transitions;
                let ten_burn_ok =
                    tenant_total_trans >= self.config.min_tenant_burn_in_transitions;

                let alpha = self.config.laplace_alpha;
                let ent_vocab =
                    (ent.unary_counts.len() as f64).max(self.config.vocab_smoothing_floor);

                let ent_prob = ((ent_pair_cnt as f64) + alpha)
                    / ((ent_from_total as f64) + alpha * ent_vocab);
                let ten_prob = ((ten_pair_cnt as f64) + alpha)
                    / ((ten_from_total as f64) + alpha * tenant_vocab);

                // Require ACTUAL measured predecessor support (`from_total >= min_prev_op_observations`)
                // on either the entity or the source-scoped tenant partition before making a
                // Markov transition rarity claim (never substitute unrelated transition volume!).
                let has_prev_support = ent_from_total >= self.config.min_prev_op_observations
                    || ten_from_total >= self.config.min_prev_op_observations;

                let burn_in_passed = if cur_priv {
                    ent_burn_ok || ten_burn_ok
                } else {
                    ent_burn_ok && ten_burn_ok
                };

                if burn_in_passed && has_prev_support {
                    let (eff_prob, eff_from_total, observed_cnt) = if cur_priv {
                        // For privileged targets, score against the entity's own history first
                        // (another admin running `CreateAccessKey` must not normalize it for
                        // a read-only role).
                        if ent_from_total >= self.config.min_prev_op_observations {
                            (ent_prob, ent_from_total as f64, ent_pair_cnt)
                        } else {
                            (ten_prob, ten_from_total as f64, ten_pair_cnt)
                        }
                    } else {
                        // For non-privileged targets, suppress chains that are habitual for
                        // EITHER this entity OR the tenant as a whole (CI/CD / routine SaaS).
                        let p = ent_prob.max(0.5 * ten_prob);
                        let denom = ent_from_total.max(ten_from_total) as f64;
                        (p, denom, ent_pair_cnt.max(ten_pair_cnt))
                    };

                    // Habitual guard: never alert on pairs already established for the entity
                    // (>= 2 times) or non-privileged pairs habitual tenant-wide (>= 3 times).
                    let habitual = ent_pair_cnt >= 2 || (!cur_priv && ten_pair_cnt >= 3);

                    let trans_prob = eff_prob.clamp(1e-9, 1.0);
                    let trans_surprise = clamp_bits(-trans_prob.log2());

                    // Unary novelty of `cur_op` for the entity (falling back to tenant).
                    let ent_unary_cnt = ent.unary_counts.get(&cur_op).copied().unwrap_or(0);
                    let ten_unary_cnt = partition
                        .tenant_unary_counts
                        .get(&cur_op)
                        .copied()
                        .unwrap_or(0);
                    let unary_prob = if ent.total_ops >= self.config.min_entity_burn_in_transitions
                    {
                        (((ent_unary_cnt as f64) + alpha)
                            / ((ent.total_ops as f64) + alpha * ent_vocab))
                            .clamp(1e-9, 1.0)
                    } else {
                        (((ten_unary_cnt as f64) + alpha)
                            / ((tenant_total_ops as f64) + alpha * tenant_vocab))
                            .clamp(1e-9, 1.0)
                    };
                    let unary_surprise = clamp_bits(-unary_prob.log2());

                    let threshold = if cur_priv {
                        self.config.privileged_surprise_threshold_bits
                    } else {
                        self.config.surprise_threshold_bits
                    };

                    let on_cooldown = self.config.cooldown_ms > 0
                        && ent
                            .last_emitted_by_pair
                            .get(&pair_key)
                            .is_some_and(|&last_ts| {
                                ev.event_time_ms.saturating_sub(last_ts).abs()
                                    < self.config.cooldown_ms
                            });

                    // Combine Markov bigram surprise with unary novelty: if `cur_op` is already
                    // routinely executed by this entity (`ent_unary_cnt >= 3` and low unary
                    // surprise `< 3.5` bits), normal task interleaving (e.g. `GetObject ->
                    // AssumeRole` on an ETL role that calls `AssumeRole` constantly) stays quiet.
                    let cur_is_unary_habitual = ent_unary_cnt >= 3 && unary_surprise < 3.5;

                    if !habitual
                        && !cur_is_unary_habitual
                        && !on_cooldown
                        && trans_surprise >= threshold
                    {
                        if self.config.cooldown_ms > 0 {
                            if ent.last_emitted_by_pair.len() >= 32
                                && !ent.last_emitted_by_pair.contains_key(&pair_key)
                            {
                                if let Some(oldest) = ent
                                    .last_emitted_by_pair
                                    .iter()
                                    .min_by_key(|(_, &ts)| ts)
                                    .map(|(k, _)| k.clone())
                                {
                                    ent.last_emitted_by_pair.remove(&oldest);
                                }
                            }
                            ent.last_emitted_by_pair
                                .insert(pair_key.clone(), ev.event_time_ms);
                        }
                        if cur_priv {
                            // Anti-poisoning: do not let a novel anomalous privileged jump
                            // pollute the tenant-wide bigram baseline.
                            suppress_tenant_learn = true;
                        }

                        let mut exemplars = Vec::new();
                        if let Some(ref puid) = prev.event_uid {
                            exemplars.push(puid.clone());
                        }
                        if let Some(ref cuid) = ev.event_uid {
                            if !exemplars.iter().any(|u| u == cuid) {
                                exemplars.push(cuid.clone());
                            }
                        }

                        let expected_count = ((trans_prob * eff_from_total.max(1.0)) * 1_000.0)
                            .round()
                            / 1_000.0;
                        let explanation = format!(
                            "Rare operation transition {} -> {} for {} (observed {} vs expected {:.3} after {} entity / {} tenant transitions; transition surprise {:.1} bits, unary surprise {:.1} bits).",
                            prev.op,
                            cur_op,
                            entity,
                            observed_cnt,
                            expected_count,
                            ent.total_transitions,
                            tenant_total_trans,
                            trans_surprise,
                            unary_surprise,
                        );

                        emitted = Some(RareOpTransitionDeviation {
                            signal_name: SIGNAL_RARE_OP_TRANSITION.to_string(),
                            relation: RELATION_RARE_OP_TRANSITION.to_string(),
                            tenant_id: tenant.clone(),
                            entity: entity.clone(),
                            entity_kind: if ev.entity_kind.trim().is_empty() {
                                "principal".to_string()
                            } else {
                                ev.entity_kind.trim().to_ascii_lowercase()
                            },
                            source_type: source.clone(),
                            contributing_sources: vec![source.clone()],
                            prev_op: prev.op.clone(),
                            cur_op: cur_op.clone(),
                            prev_op_family: prev.op_family.clone(),
                            cur_op_family: cur_family.clone(),
                            prev_event_time_ms: prev.event_time_ms,
                            event_time_ms: ev.event_time_ms,
                            observed_transition_count: observed_cnt,
                            expected_transition_count: expected_count,
                            transition_probability: trans_prob,
                            transition_surprise_bits: (trans_surprise * 100.0).round() / 100.0,
                            unary_probability: unary_prob,
                            unary_surprise_bits: (unary_surprise * 100.0).round() / 100.0,
                            entity_burn_in_transitions: ent.total_transitions,
                            tenant_burn_in_transitions: tenant_total_trans,
                            privileged: cur_priv,
                            exemplar_event_uids: exemplars,
                            explanation,
                            src_ip: ev.src_ip.clone(),
                            device_hostname: ev.device_hostname.clone(),
                        });
                    }
                }

                learned_pair = Some((prev.op, cur_op.clone()));
            }
        }

        // Learn AFTER scoring!
        if let Some((ref p, ref c)) = learned_pair {
            ent.insert_bigram(
                p,
                c,
                ev.event_time_ms,
                seq,
                self.config.max_bigrams_per_entity,
            );
        }
        ent.record_unary(&cur_op, self.config.max_bigrams_per_entity);
        ent.last_op = Some(LastOpState {
            op: cur_op.clone(),
            op_family: cur_family,
            event_time_ms: ev.event_time_ms,
            event_uid: ev.event_uid.clone(),
        });

        if let Some((ref p, ref c)) = learned_pair {
            if !suppress_tenant_learn {
                partition.insert_tenant_bigram(
                    p,
                    c,
                    ev.event_time_ms,
                    seq,
                    self.config.max_bigrams_per_tenant,
                );
            }
        }
        if !suppress_tenant_learn {
            partition.record_tenant_unary(&cur_op, self.config.max_bigrams_per_tenant);
        }

        emitted
    }
}

// =============================================================================
// Unified Sequence Signal Engine + Glass-Box Episode Explanations
// =============================================================================

/// Combined signal output from a single event processed by [`SequenceSignalEngine`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SequenceSignalsOutput {
    pub probe_to_priv: Option<ProbeToPrivDeviation>,
    pub rare_transition: Option<RareOpTransitionDeviation>,
}

impl SequenceSignalsOutput {
    pub fn is_empty(&self) -> bool {
        self.probe_to_priv.is_none() && self.rare_transition.is_none()
    }

    pub fn into_deviation_inputs(self) -> Vec<DeviationInput> {
        let mut out = Vec::new();
        if let Some(p) = self.probe_to_priv {
            out.push(p.to_deviation_input());
        }
        if let Some(r) = self.rare_transition {
            out.push(r.to_deviation_input());
        }
        out
    }
}

/// Unified pure-Rust engine combining [`ProbeToPrivSuccessTracker`] and
/// [`MarkovOpTransitionTracker`].
#[derive(Debug, Clone, Default)]
pub struct SequenceSignalEngine {
    pub probe_tracker: ProbeToPrivSuccessTracker,
    pub markov_tracker: MarkovOpTransitionTracker,
}

impl SequenceSignalEngine {
    pub fn new(
        probe_cfg: ProbeToPrivConfig,
        markov_cfg: MarkovTransitionConfig,
    ) -> Self {
        Self {
            probe_tracker: ProbeToPrivSuccessTracker::new(probe_cfg),
            markov_tracker: MarkovOpTransitionTracker::new(markov_cfg),
        }
    }

    pub fn observe_event(&mut self, ev: &SequenceEventInput) -> SequenceSignalsOutput {
        SequenceSignalsOutput {
            probe_to_priv: self.probe_tracker.observe_event(ev),
            rare_transition: self.markov_tracker.observe_event(ev),
        }
    }

    /// Deterministically sort a potentially out-of-order batch by true UTC
    /// `event_time_ms` before evaluating both sequence signals.
    pub fn observe_batch(&mut self, events: &[SequenceEventInput]) -> Vec<SequenceSignalsOutput> {
        let mut ordered: Vec<&SequenceEventInput> = events.iter().collect();
        ordered.sort_by(|a, b| {
            a.event_time_ms
                .cmp(&b.event_time_ms)
                .then_with(|| a.event_uid.cmp(&b.event_uid))
                .then_with(|| a.operation.cmp(&b.operation))
        });
        let mut out = Vec::new();
        for ev in ordered {
            let res = self.observe_event(ev);
            if !res.is_empty() {
                out.push(res);
            }
        }
        out
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        self.probe_tracker.estimated_memory_bytes() + self.markov_tracker.estimated_memory_bytes()
    }
}

/// Build a concise, glass-box human-readable explanation string (zero em-dashes)
/// for a persisted sequence signal measurement on an episode.
pub fn format_sequence_deviation_explanation(m: &BaselineMeasurementRecord) -> Option<String> {
    if is_probe_to_priv_relation(&m.relation) {
        let denied_cnt = m.observed.round().max(2.0) as u64;
        let priv_op = m
            .object
            .rsplit_once("->")
            .map(|(_, op)| op.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(m.object.as_str());
        return Some(format!(
            "Principal {} triggered {} distinct denied operations within 15m before privileged success {} (surprise {:.1} bits, {} exemplar events).",
            m.subject,
            denied_cnt,
            priv_op,
            m.surprise_bits,
            m.exemplar_event_uids.len()
        ));
    }
    if is_rare_op_transition_relation(&m.relation) {
        let (prev_op, cur_op) = m
            .object
            .split_once("->")
            .map(|(a, b)| (a.trim(), b.trim()))
            .unwrap_or(("unknown", m.object.as_str()));
        return Some(format!(
            "Rare operation sequence {} -> {} on {} (observed {:.0} vs expected {:.3}; transition surprise {:.1} bits, unary surprise {:.1} bits).",
            prev_op,
            cur_op,
            m.subject,
            m.observed,
            m.expected,
            m.surprise_bits,
            m.lexical_perplexity_bits
        ));
    }
    None
}

/// Summarize all sequence signal measurements present in an episode into
/// deterministic glass-box explanation notes (deduplicated, bounded to 8 notes,
/// zero em-dashes).
pub fn collect_episode_sequence_explanations(
    measurements: &[BaselineMeasurementRecord],
) -> Vec<String> {
    let mut notes = BTreeMap::<String, String>::new();
    for m in measurements {
        if let Some(expl) = format_sequence_deviation_explanation(m) {
            notes.entry(format!("{}::{}", m.relation, m.object)).or_insert(expl);
            if notes.len() >= 8 {
                break;
            }
        }
    }
    notes.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::schema::ocsf_predicates::{action, disposition, status};

    const BASE_TS: i64 = 1_760_000_000_000;
    const MIN_MS: i64 = 60_000;

    fn mk_event(
        tenant: &str,
        entity: &str,
        op: &str,
        ts_ms: i64,
        denied: bool,
        uid: &str,
    ) -> SequenceEventInput {
        SequenceEventInput {
            tenant_id: tenant.to_string(),
            entity: entity.to_string(),
            entity_kind: "principal".to_string(),
            source_type: "aws_cloudtrail".to_string(),
            event_uid: Some(uid.to_string()),
            event_time_ms: ts_ms,
            class_uid: 6003,
            operation: op.to_string(),
            provider_hint: Some("aws".to_string()),
            status_id: Some(if denied { status::FAILURE } else { status::SUCCESS }),
            action_id: Some(if denied { action::DENIED } else { action::ALLOWED }),
            disposition_id: None,
            status_code: denied.then(|| "AccessDenied".to_string()),
            http_status_code: Some(if denied { 403 } else { 200 }),
            resource_uid: None,
            with_decryption: false,
            request_context: None,
            src_ip: Some("198.51.100.42".to_string()),
            device_hostname: None,
        }
    }

    #[test]
    fn probe_to_priv_fires_on_two_distinct_denied_then_priv_success_with_exemplars() {
        let mut tracker = ProbeToPrivSuccessTracker::default();
        assert!(tracker
            .observe_event(&mk_event("acme", "alice", "ListRoles", BASE_TS, true, "ev-d1"))
            .is_none());
        assert!(tracker
            .observe_event(&mk_event(
                "acme",
                "alice",
                "ListSecrets",
                BASE_TS + 2 * MIN_MS,
                true,
                "ev-d2"
            ))
            .is_none());

        let dev = tracker
            .observe_event(&mk_event(
                "acme",
                "alice",
                "PutRolePolicy",
                BASE_TS + 5 * MIN_MS,
                false,
                "ev-p1",
            ))
            .expect("must emit access_denied_then_priv_success");
        assert_eq!(dev.signal_name, SIGNAL_ACCESS_DENIED_THEN_PRIV_SUCCESS);
        assert_eq!(dev.relation, RELATION_ACCESS_DENIED_THEN_PRIV_SUCCESS);
        assert_eq!(dev.distinct_prior_denied_ops, 2);
        assert_eq!(dev.privileged_operation, "putrolepolicy");
        assert!(dev.exemplar_event_uids.contains(&"ev-d1".to_string()));
        assert!(dev.exemplar_event_uids.contains(&"ev-d2".to_string()));
        assert!(dev.exemplar_event_uids.contains(&"ev-p1".to_string()));
        assert!(!dev.explanation.contains('—'));
        assert!(dev.surprise_bits >= 11.0);
    }

    #[test]
    fn probe_to_priv_ignores_single_denied_retry_and_non_priv_success_and_expiry() {
        let mut tracker = ProbeToPrivSuccessTracker::default();

        // 1. Single denied operation retried 5 times + privileged success -> quiet!
        for i in 0..5 {
            assert!(tracker
                .observe_event(&mk_event(
                    "acme",
                    "bob",
                    "GetSecretValue",
                    BASE_TS + i * 10_000,
                    true,
                    &format!("retry-{i}")
                ))
                .is_none());
        }
        assert!(
            tracker
                .observe_event(&mk_event(
                    "acme",
                    "bob",
                    "GetSecretValue",
                    BASE_TS + 60_000,
                    false,
                    "retry-ok"
                ))
                .is_none(),
            "benign single-op retry must NOT fire"
        );

        // 2. Three distinct denied ops followed by NON-privileged success (`GetObject`) -> quiet!
        for (idx, op) in ["ListRoles", "ListUsers", "ListPolicies"].iter().enumerate() {
            tracker.observe_event(&mk_event(
                "acme",
                "carol",
                op,
                BASE_TS + (idx as i64) * 30_000,
                true,
                &format!("c-d-{idx}"),
            ));
        }
        assert!(
            tracker
                .observe_event(&mk_event(
                    "acme",
                    "carol",
                    "GetObject",
                    BASE_TS + 2 * MIN_MS,
                    false,
                    "c-ok"
                ))
                .is_none(),
            "non-privileged success must NOT fire"
        );

        // 3. Window expiry (> 15 minutes later) -> quiet!
        assert!(
            tracker
                .observe_event(&mk_event(
                    "acme",
                    "carol",
                    "CreateAccessKey",
                    BASE_TS + 20 * MIN_MS,
                    false,
                    "c-late"
                ))
                .is_none(),
            "denied ops older than 15m must expire and NOT fire"
        );
    }

    #[test]
    fn probe_to_priv_handles_out_of_order_timestamps_and_cross_tenant_isolation() {
        // Out-of-order: privileged event arrives BEFORE denied events in raw order,
        // but batch sorting puts them in true UTC order!
        let mut engine = SequenceSignalEngine::default();
        let batch = vec![
            mk_event("tenant-a", "svc-app", "CreateAccessKey", BASE_TS + 4 * MIN_MS, false, "u-priv"),
            mk_event("tenant-a", "svc-app", "ListRoles", BASE_TS + MIN_MS, true, "u-d1"),
            mk_event("tenant-a", "svc-app", "ListUsers", BASE_TS + 2 * MIN_MS, true, "u-d2"),
        ];
        let results = engine.observe_batch(&batch);
        assert!(
            results.iter().any(|r| r.probe_to_priv.is_some()),
            "batch UTC sorting must detect causal probe->priv sequence"
        );

        // Strict cross-tenant isolation: tenant-a probes NEVER trigger tenant-b!
        let mut tracker = ProbeToPrivSuccessTracker::default();
        tracker.observe_event(&mk_event("tenant-a", "shared-name", "ListRoles", BASE_TS, true, "a1"));
        tracker.observe_event(&mk_event("tenant-a", "shared-name", "ListUsers", BASE_TS + 1_000, true, "a2"));
        assert!(
            tracker
                .observe_event(&mk_event(
                    "tenant-b",
                    "shared-name",
                    "PutRolePolicy",
                    BASE_TS + 2_000,
                    false,
                    "b-priv"
                ))
                .is_none(),
            "tenant-a denied ops must NEVER trigger tenant-b"
        );
    }

    #[test]
    fn markov_burn_in_gating_and_cardinality_eviction_and_tenant_isolation() {
        let mut tracker = MarkovOpTransitionTracker::new(MarkovTransitionConfig {
            max_entities_per_tenant: 32,
            max_bigrams_per_entity: 16,
            max_bigrams_per_tenant: 64,
            min_entity_burn_in_transitions: 20,
            min_tenant_burn_in_transitions: 40,
            ..MarkovTransitionConfig::default()
        });

        // Before burn-in: even rare privileged transition stays quiet (burn-in gated).
        tracker.observe_event(&mk_event("acme", "cold", "GetCallerIdentity", BASE_TS, false, "c1"));
        assert!(
            tracker
                .observe_event(&mk_event("acme", "cold", "CreateAccessKey", BASE_TS + 5_000, false, "c2"))
                .is_none(),
            "must remain quiet before burn-in completes"
        );

        // Flood 200 entities and 100 distinct operations -> caps strictly enforced!
        for e in 0..200 {
            let ent = format!("flood-entity-{e}");
            for step in 0..4 {
                tracker.observe_event(&mk_event(
                    "acme",
                    &ent,
                    &format!("CustomOp{}", (e + step) % 50),
                    BASE_TS + 100_000 + (e * 10 + step) * 1_000,
                    false,
                    &format!("f-{e}-{step}"),
                ));
            }
        }
        assert!(tracker.active_entities_for_tenant("acme") <= 32);
        assert!(tracker.tenant_bigram_count("acme") <= 64);
        assert!(tracker.estimated_memory_bytes() < 512 * 1024);

        // Tenant-B has zero burn-in even though Tenant-A has hundreds of transitions!
        assert_eq!(tracker.active_entities_for_tenant("tenant-b"), 0);
        assert_eq!(tracker.tenant_bigram_count("tenant-b"), 0);
    }

    /// Offline benign-enterprise soak & adversarial gauntlet verifying:
    /// - Benign enterprise workload (CI/CD deploys, normal admin retries, routine API chains) -> 0 FPs
    /// - Adversarial sequences (probe->priv-success + rare Markov jumps) -> 100% recall with exemplars
    #[test]
    fn offline_adversarial_gauntlet_and_benign_enterprise_soak() {
        let mut engine = SequenceSignalEngine::default();
        let mut t = BASE_TS;
        let mut benign_fp_count = 0usize;

        // -----------------------------------------------------------------
        // Phase 1: Benign enterprise soak (burn-in + steady state)
        // -----------------------------------------------------------------
        // 1a. Routine S3 data pipeline: AssumeRole -> GetObject -> PutObject
        for i in 0..40 {
            for (step, op) in ["AssumeRole", "GetObject", "PutObject"].iter().enumerate() {
                t += 5_000;
                let out = engine.observe_event(&mk_event(
                    "corp",
                    "svc-etl",
                    op,
                    t,
                    false,
                    &format!("etl-{i}-{step}"),
                ));
                if !out.is_empty() {
                    benign_fp_count += 1;
                }
            }
            t += 60_000;
        }

        // 1b. Routine S3 audit: ListBuckets -> GetBucketAcl -> GetBucketVersioning
        for i in 0..30 {
            for (step, op) in ["ListBuckets", "GetBucketAcl", "GetBucketVersioning"]
                .iter()
                .enumerate()
            {
                t += 4_000;
                let out = engine.observe_event(&mk_event(
                    "corp",
                    "svc-audit",
                    op,
                    t,
                    false,
                    &format!("aud-{i}-{step}"),
                ));
                if !out.is_empty() {
                    benign_fp_count += 1;
                }
            }
            t += 60_000;
        }

        // 1c. Routine CI/CD deployer + occasional benign single-op retry
        for i in 0..35 {
            for (step, op) in [
                "GetCallerIdentity",
                "DescribeInstances",
                "ListRoles",
                "GetRole",
                "DescribeTaskDefinition",
                "UpdateService",
            ]
            .iter()
            .enumerate()
            {
                t += 3_000;
                let out = engine.observe_event(&mk_event(
                    "corp",
                    "ci-deployer",
                    op,
                    t,
                    false,
                    &format!("ci-{i}-{step}"),
                ));
                if !out.is_empty() {
                    benign_fp_count += 1;
                }
            }
            // Occasional benign single-op 403 retry followed by success on same op
            if i % 10 == 0 {
                t += 2_000;
                let out1 = engine.observe_event(&mk_event(
                    "corp",
                    "ci-deployer",
                    "AssumeRole",
                    t,
                    true,
                    &format!("ci-retry-fail-{i}"),
                ));
                t += 2_000;
                let out2 = engine.observe_event(&mk_event(
                    "corp",
                    "ci-deployer",
                    "AssumeRole",
                    t,
                    false,
                    &format!("ci-retry-ok-{i}"),
                ));
                // Note: AssumeRole is already learned in corp/ci or retry is single-op.
                if out1.probe_to_priv.is_some() || out2.probe_to_priv.is_some() {
                    benign_fp_count += 1;
                }
            }
            t += 60_000;
        }

        // 1d. Post-burn-in benign replay of legitimate chains MUST yield ZERO false positives!
        let mut post_burnin_fps = 0usize;
        for i in 0..15 {
            for op in ["AssumeRole", "GetObject", "ListBuckets", "GetBucketAcl"] {
                t += 5_000;
                let actor = if op == "AssumeRole" || op == "GetObject" {
                    "svc-etl"
                } else {
                    "svc-audit"
                };
                let out = engine.observe_event(&mk_event(
                    "corp",
                    actor,
                    op,
                    t,
                    false,
                    &format!("benign-post-{i}-{op}"),
                ));
                if !out.is_empty() {
                    post_burnin_fps += 1;
                }
            }
        }
        assert_eq!(benign_fp_count, 0, "benign enterprise workload must have 0 FPs");
        assert_eq!(post_burnin_fps, 0, "post-burn-in benign chains must have 0 FPs");

        // -----------------------------------------------------------------
        // Phase 2: Adversarial Gauntlet (100% recall required!)
        // -----------------------------------------------------------------
        let mut detected_scenarios = Vec::new();

        // Scenario A: AccessDenied enum probe -> PutRolePolicy
        t += 120_000;
        engine.observe_event(&mk_event("corp", "ci-deployer", "ListUsers", t, true, "adv-a1"));
        engine.observe_event(&mk_event("corp", "ci-deployer", "ListSecrets", t + 10_000, true, "adv-a2"));
        let res_a = engine.observe_event(&mk_event(
            "corp",
            "ci-deployer",
            "PutRolePolicy",
            t + 25_000,
            false,
            "adv-a3",
        ));
        if let Some(p) = res_a.probe_to_priv {
            assert!(p.exemplar_event_uids.contains(&"adv-a1".to_string()));
            assert!(p.exemplar_event_uids.contains(&"adv-a3".to_string()));
            detected_scenarios.push("probe_to_put_role_policy");
        }

        // Scenario B: Rare Markov jump GetCallerIdentity -> CreateAccessKey
        t += 20 * MIN_MS;
        engine.observe_event(&mk_event("corp", "ci-deployer", "GetCallerIdentity", t, false, "adv-b1"));
        let res_b = engine.observe_event(&mk_event(
            "corp",
            "ci-deployer",
            "CreateAccessKey",
            t + 15_000,
            false,
            "adv-b2",
        ));
        if let Some(r) = res_b.rare_transition {
            assert_eq!(r.prev_op, "getcalleridentity");
            assert_eq!(r.cur_op, "createaccesskey");
            assert!(r.privileged);
            assert_eq!(r.observed_transition_count, 0);
            assert!(r.entity_burn_in_transitions >= DEFAULT_MIN_ENTITY_BURN_IN);
            assert!(r.exemplar_event_uids.contains(&"adv-b1".to_string()));
            assert!(r.exemplar_event_uids.contains(&"adv-b2".to_string()));
            detected_scenarios.push("markov_caller_id_to_create_access_key");
        }

        // Scenario C: Rare Markov jump ListRoles -> PutRolePolicy (with measured ListRoles support)
        // AND AssumeRole -> PutRolePolicy on svc-etl (with measured AssumeRole support >= 40!).
        t += 20 * MIN_MS;
        engine.observe_event(&mk_event("corp", "ci-deployer", "ListRoles", t, false, "adv-c1"));
        let res_c1 = engine.observe_event(&mk_event(
            "corp",
            "ci-deployer",
            "PutRolePolicy",
            t + 10_000,
            false,
            "adv-c2",
        ));
        // PutRolePolicy has ZERO measured outgoing transitions, so PutRolePolicy -> AssumeRole
        // MUST NOT manufacture a Markov rarity claim (Fable #13).
        let res_c_unmeasured = engine.observe_event(&mk_event(
            "corp",
            "ci-deployer",
            "AssumeRole",
            t + 20_000,
            false,
            "adv-c3",
        ));
        assert!(
            res_c_unmeasured.rare_transition.is_none(),
            "unmeasured predecessor PutRolePolicy (from_total=0) must NOT manufacture Markov rarity"
        );
        // Meanwhile on svc-etl, AssumeRole has >= 40 measured outgoing transitions so AssumeRole -> PutRolePolicy fires!
        engine.observe_event(&mk_event("corp", "svc-etl", "AssumeRole", t + 30_000, false, "adv-c4"));
        let res_c2 = engine.observe_event(&mk_event(
            "corp",
            "svc-etl",
            "PutRolePolicy",
            t + 40_000,
            false,
            "adv-c5",
        ));
        if res_c1.rare_transition.is_some() {
            detected_scenarios.push("markov_list_roles_to_put_role_policy");
        }
        if res_c2.rare_transition.is_some() {
            detected_scenarios.push("markov_assume_role_to_put_role_policy");
        }

        // Scenario D: Rare Markov jump DescribeInstances -> GetSecretValue
        t += 20 * MIN_MS;
        engine.observe_event(&mk_event("corp", "ci-deployer", "DescribeInstances", t, false, "adv-d1"));
        let res_d = engine.observe_event(&mk_event(
            "corp",
            "ci-deployer",
            "GetSecretValue",
            t + 10_000,
            false,
            "adv-d2",
        ));
        if let Some(r) = res_d.rare_transition {
            assert_eq!(r.prev_op, "describeinstances");
            assert_eq!(r.cur_op, "getsecretvalue");
            assert!(r.privileged);
            detected_scenarios.push("markov_describe_instances_to_get_secret_value");
        }

        // Scenario E: Rare Markov jump ListRoles -> AttachRolePolicy
        t += 20 * MIN_MS;
        engine.observe_event(&mk_event("corp", "ci-deployer", "ListRoles", t, false, "adv-e1"));
        let res_e = engine.observe_event(&mk_event(
            "corp",
            "ci-deployer",
            "AttachRolePolicy",
            t + 10_000,
            false,
            "adv-e2",
        ));
        if let Some(r) = res_e.rare_transition {
            assert_eq!(r.prev_op, "listroles");
            assert_eq!(r.cur_op, "attachrolepolicy");
            assert!(r.privileged);
            detected_scenarios.push("markov_list_roles_to_attach_role_policy");
        }

        // Scenario F: AccessDenied enum probe -> GetSecretValue (using OCSF JSON parser!)
        t += 20 * MIN_MS;
        let ocsf_d1 = serde_json::json!({
            "class_uid": 6003,
            "time": t,
            "metadata": { "uid": "adv-f1" },
            "actor": { "user": { "name": "compromised-dev" } },
            "api": { "operation": "DescribeParameters", "service": { "name": "ssm" } },
            "status_id": 2,
            "status_code": "AccessDeniedException"
        });
        let ocsf_d2 = serde_json::json!({
            "class_uid": 6003,
            "time": t + 10_000,
            "metadata": { "uid": "adv-f2" },
            "actor": { "user": { "name": "compromised-dev" } },
            "api": { "operation": "ListSecrets", "service": { "name": "secretsmanager" } },
            "action_id": 2,
            "http_response": { "code": 403 }
        });
        let ocsf_priv = serde_json::json!({
            "class_uid": 6003,
            "time": t + 20_000,
            "metadata": { "uid": "adv-f3" },
            "actor": { "user": { "name": "compromised-dev" } },
            "api": { "operation": "GetSecretValue", "service": { "name": "secretsmanager" } },
            "status_id": 1,
            "http_response": { "code": 200 }
        });
        for raw in [ocsf_d1, ocsf_d2] {
            let ev = SequenceEventInput::from_ocsf_json(&raw, "corp", "aws_cloudtrail").unwrap();
            assert!(engine.observe_event(&ev).probe_to_priv.is_none());
        }
        let ev_priv = SequenceEventInput::from_ocsf_json(&ocsf_priv, "corp", "aws_cloudtrail").unwrap();
        let res_f = engine.observe_event(&ev_priv);
        if let Some(p) = res_f.probe_to_priv {
            assert_eq!(p.distinct_prior_denied_ops, 2);
            assert!(p.exemplar_event_uids.contains(&"adv-f1".to_string()));
            assert!(p.exemplar_event_uids.contains(&"adv-f2".to_string()));
            assert!(p.exemplar_event_uids.contains(&"adv-f3".to_string()));
            detected_scenarios.push("probe_to_get_secret_value_ocsf_json");
        }

        assert_eq!(
            detected_scenarios,
            vec![
                "probe_to_put_role_policy",
                "markov_caller_id_to_create_access_key",
                "markov_list_roles_to_put_role_policy",
                "markov_assume_role_to_put_role_policy",
                "markov_describe_instances_to_get_secret_value",
                "markov_list_roles_to_attach_role_policy",
                "probe_to_get_secret_value_ocsf_json",
            ],
            "adversarial gauntlet must achieve 100% recall across all 7 scenarios"
        );
    }

    #[test]
    fn fable_r1_p0_2_cross_source_evidence_cannot_launder_across_sources() {
        let mut engine = SequenceSignalEngine::default();
        let mut t = BASE_TS;
        // Burn in `allowed_source_b` cleanly.
        for i in 0..30 {
            for op in ["GetCallerIdentity", "ListRoles", "GetRole"] {
                t += 2_000;
                let mut ev = mk_event("corp", "alice", op, t, false, &format!("wb-{i}-{op}"));
                ev.source_type = "allowed_source_b".to_string();
                engine.observe_event(&ev);
            }
        }
        // Denied source A records 2 denied ops; allowed source B records privileged PutRolePolicy!
        t += 30_000;
        let mut d1 = mk_event("corp", "alice", "ListUsers", t, true, "denied-src-a-1");
        d1.source_type = "denied_source_a".to_string();
        let mut d2 = mk_event("corp", "alice", "ListSecrets", t + 2_000, true, "denied-src-a-2");
        d2.source_type = "denied_source_a".to_string();
        let mut p_b = mk_event("corp", "alice", "PutRolePolicy", t + 5_000, false, "allowed-src-b-1");
        p_b.source_type = "allowed_source_b".to_string();

        assert!(engine.observe_event(&d1).probe_to_priv.is_none());
        assert!(engine.observe_event(&d2).probe_to_priv.is_none());
        let out_b = engine.observe_event(&p_b);
        assert!(
            out_b.probe_to_priv.is_none(),
            "denied ops from source A must NEVER launder into a probe deviation on source B"
        );
        // Same-source privileged success on `denied_source_a` fires strictly under `denied_source_a`!
        let mut p_a = mk_event("corp", "alice", "PutRolePolicy", t + 6_000, false, "denied-src-a-3");
        p_a.source_type = "denied_source_a".to_string();
        let out_a = engine.observe_event(&p_a);
        let hit_a = out_a.probe_to_priv.expect("same-source probe must fire on source A");
        assert_eq!(hit_a.source_type, "denied_source_a");
        assert_eq!(hit_a.contributing_sources, vec!["denied_source_a".to_string()]);
        // Verify OCSF link key uses `src_endpoint.ip` (zero UDM `src_ip` key, Fable #25).
        let dev = hit_a.to_deviation_input();
        assert!(dev.link_keys.iter().all(|(k, _)| k != "src_ip"));
        assert!(dev.link_keys.iter().any(|(k, _)| k == "src_endpoint.ip"));

        // Markov cross-source isolation: preceding op on source A must NOT chain into source B.
        t += 20 * MIN_MS;
        let mut prev_a = mk_event("corp", "alice", "GetCallerIdentity", t, false, "ma-1");
        prev_a.source_type = "denied_source_a".to_string();
        let mut cur_b = mk_event("corp", "alice", "CreateAccessKey", t + 5_000, false, "mb-1");
        cur_b.source_type = "allowed_source_b".to_string();
        engine.observe_event(&prev_a);
        let out_m = engine.observe_event(&cur_b);
        assert!(
            out_m.rare_transition.is_none(),
            "Markov transition must NOT cross from source A to source B"
        );
    }

    #[test]
    fn fable_r1_12_and_23_ocsf_outcome_classification_array_path_and_timestamp_guards() {
        // #12: Generic operational failure (status_id=2, ThrottlingException) is NOT an authz denial.
        let mut op_err = mk_event("corp", "alice", "ListUsers", BASE_TS, false, "err1");
        op_err.status_id = Some(status::FAILURE);
        op_err.action_id = None;
        op_err.http_status_code = Some(503);
        op_err.status_code = Some("ThrottlingException".to_string());
        assert!(!is_denied_sequence_event(&op_err));
        assert!(!is_successful_sequence_event(&op_err));

        // #12: Missing all outcome fields MUST NOT be treated as privileged success.
        let mut ambiguous = mk_event("corp", "alice", "PutRolePolicy", BASE_TS, false, "amb1");
        ambiguous.status_id = None;
        ambiguous.action_id = None;
        ambiguous.disposition_id = None;
        ambiguous.http_status_code = None;
        ambiguous.status_code = None;
        assert!(!is_successful_sequence_event(&ambiguous));

        // #12: Block-like OCSF dispositions (Quarantined=3, Isolated=4, Dropped=6, Rejected=25, Unauthorized=26) are denied.
        for disp in [
            disposition::BLOCKED,
            disposition::QUARANTINED,
            disposition::ISOLATED,
            disposition::DROPPED,
            disposition::REJECTED,
            disposition::UNAUTHORIZED,
        ] {
            let mut blk = mk_event("corp", "alice", "PutRolePolicy", BASE_TS, false, "blk");
            blk.status_id = Some(status::SUCCESS);
            blk.disposition_id = Some(disp);
            assert!(is_denied_sequence_event(&blk), "disposition {disp} must be denied");
            assert!(!is_successful_sequence_event(&blk), "disposition {disp} must not be success");
        }

        // #23: `resources[0].uid` resolves inside a real JSON array!
        let ssm_json = serde_json::json!({
            "class_uid": 6003,
            "time": BASE_TS,
            "metadata": { "uid": "ssm-1" },
            "actor": { "user": { "name": "alice" } },
            "api": {
                "operation": "GetParameter",
                "service": { "name": "ssm" },
                "request": { "data": { "withDecryption": true } }
            },
            "resources": [{ "uid": "/prod/db/master_password" }],
            "status_id": 1
        });
        let parsed = SequenceEventInput::from_ocsf_json(&ssm_json, "corp", "aws_cloudtrail")
            .expect("valid OCSF event must parse");
        assert_eq!(parsed.resource_uid.as_deref(), Some("/prod/db/master_password"));
        assert!(is_privileged_sequence_operation(&parsed));

        // #23: `i64::MIN` timestamp must not panic and must be rejected; missing time must be rejected (never Utc::now()).
        let min_ts_json = serde_json::json!({
            "class_uid": 6003,
            "time": i64::MIN,
            "actor": { "user": { "name": "alice" } },
            "api": { "operation": "GetCallerIdentity" },
            "status_id": 1
        });
        assert!(SequenceEventInput::from_ocsf_json(&min_ts_json, "corp", "aws_cloudtrail").is_none());

        let missing_ts_json = serde_json::json!({
            "class_uid": 6003,
            "actor": { "user": { "name": "alice" } },
            "api": { "operation": "GetCallerIdentity" },
            "status_id": 1
        });
        assert!(SequenceEventInput::from_ocsf_json(&missing_ts_json, "corp", "aws_cloudtrail").is_none());
    }

    #[test]
    fn fable_r2_p0_2_source_collision_and_p1_10_12_13_regression() {
        // P0-2: Two source names that previously collapsed under control-char stripping or
        // 128-char truncation MUST NOT collide!
        let mut engine = SequenceSignalEngine::default();
        let mut t = BASE_TS;

        let mut d1 = mk_event("corp", "alice", "ListUsers", t, true, "c1");
        d1.source_type = "aws_cloudtrail\x07".to_string(); // embedded control char -> REJECTED!
        let mut d2 = mk_event("corp", "alice", "ListSecrets", t + 1_000, true, "c2");
        d2.source_type = "aws_cloudtrail\n".to_string(); // trailing control char -> REJECTED BEFORE trim!
        let mut d2b = mk_event("corp", "alice", "ListRoles", t + 1_500, true, "c2b");
        d2b.source_type = "\taws_cloudtrail".to_string(); // leading control char -> REJECTED BEFORE trim!
        let mut priv_clean = mk_event("corp", "alice", "PutRolePolicy", t + 2_000, false, "c3");
        priv_clean.source_type = "aws_cloudtrail".to_string();
        assert!(engine.observe_event(&d1).is_empty());
        assert!(engine.observe_event(&d2).is_empty());
        assert!(engine.observe_event(&d2b).is_empty());
        assert!(
            engine.observe_event(&priv_clean).probe_to_priv.is_none(),
            "control-char source must be rejected, never collapsed onto aws_cloudtrail"
        );

        let prefix = "s".repeat(100);
        let mut long_a1 = mk_event("corp", "alice", "ListUsers", t + 10_000, true, "la1");
        long_a1.source_type = format!("{prefix}_denied_a");
        let mut long_a2 = mk_event("corp", "alice", "ListSecrets", t + 11_000, true, "la2");
        long_a2.source_type = format!("{prefix}_denied_a");
        let mut long_b = mk_event("corp", "alice", "PutRolePolicy", t + 12_000, false, "lb1");
        long_b.source_type = format!("{prefix}_allowed_b");
        assert!(engine.observe_event(&long_a1).is_empty());
        assert!(engine.observe_event(&long_a2).is_empty());
        assert!(
            engine.observe_event(&long_b).probe_to_priv.is_none(),
            "overlong (>100-byte) distinct sources must be rejected, never truncated to collide"
        );

        // P0-2: Unicode uppercase source canonicalizes identically to `source_scopes` (`to_lowercase()`).
        let mut uni1 = mk_event("corp", "alice", "ListUsers", t + 15_000, true, "u1");
        uni1.source_type = "HR_ÜBER".to_string();
        let mut uni2 = mk_event("corp", "alice", "ListSecrets", t + 16_000, true, "u2");
        uni2.source_type = "hr_über".to_string();
        let mut uni3 = mk_event("corp", "alice", "PutRolePolicy", t + 17_000, false, "u3");
        uni3.source_type = "HR_ÜBER".to_string();
        assert!(engine.observe_event(&uni1).is_empty());
        assert!(engine.observe_event(&uni2).is_empty());
        let uni_out = engine.observe_event(&uni3);
        let uni_hit = uni_out.probe_to_priv.expect("same Unicode source correlates");
        assert_eq!(uni_hit.source_type, "hr_über");
        assert_eq!(uni_hit.contributing_sources, vec!["hr_über".to_string()]);

        // P2-12: Out-of-range HTTP status code (`70_000` > u16::MAX) preserves i64 parity with spool!
        let oob_json = serde_json::json!({
            "class_uid": 6003,
            "time": t + 18_000,
            "status_id": 1,
            "http_response": { "code": 70_000 },
            "actor": { "user": { "name": "alice" } },
            "api": { "operation": "PutRolePolicy" }
        });
        let oob_ev = SequenceEventInput::from_ocsf_json(&oob_json, "corp", "aws_cloudtrail").unwrap();
        assert_eq!(oob_ev.http_status_code, Some(70_000));
        assert_eq!(classify_sequence_event_outcome(&oob_ev), OcsfOpOutcome::OperationalError);
        assert!(!is_successful_sequence_event(&oob_ev));

        // P1-12: Contradictory OCSF evidence (`action_id=1` Allowed + `status_code=InternalError`,
        // or `action_id=1` alone without execution status) MUST NOT count as ExplicitSuccess!
        let mut contra = mk_event("corp", "alice", "PutRolePolicy", t + 20_000, false, "contra1");
        contra.status_id = None;
        contra.http_status_code = None;
        contra.action_id = Some(action::ALLOWED);
        contra.status_code = Some("InternalError".to_string());
        assert_eq!(classify_sequence_event_outcome(&contra), OcsfOpOutcome::OperationalError);
        assert!(!is_successful_sequence_event(&contra));

        let mut policy_only = mk_event("corp", "alice", "PutRolePolicy", t + 21_000, false, "pol1");
        policy_only.status_id = None;
        policy_only.http_status_code = None;
        policy_only.action_id = Some(action::ALLOWED);
        policy_only.disposition_id = Some(disposition::ALLOWED);
        policy_only.status_code = None;
        assert_eq!(classify_sequence_event_outcome(&policy_only), OcsfOpOutcome::Unknown);
        assert!(!is_successful_sequence_event(&policy_only));

        // P1-13: Core config sanitizer enforces shared minimum >= 5 predecessor observations.
        let cfg = MarkovTransitionConfig {
            min_prev_op_observations: 1,
            ..MarkovTransitionConfig::default()
        }
        .sanitized();
        assert_eq!(cfg.min_prev_op_observations, DEFAULT_MIN_PREV_OP_OBSERVATIONS);

        // P1-10: Sustained saturated churn with 2,000 unique continually changing operation IDs.
        let mut churn_tracker = MarkovOpTransitionTracker::new(MarkovTransitionConfig {
            max_bigrams_per_entity: 64,
            max_bigrams_per_tenant: 256,
            ..MarkovTransitionConfig::default()
        });
        let start = std::time::Instant::now();
        for i in 0..2_000u64 {
            t += 1_000;
            let ev = mk_event(
                "corp",
                &format!("svc-{}", i % 10),
                &format!("UniqueOp_{i}"),
                t,
                false,
                &format!("ch-{i}"),
            );
            let _ = churn_tracker.observe_event(&ev);
        }
        let elapsed = start.elapsed();
        assert!(churn_tracker.tenant_bigram_count("corp") <= 256);
        assert!(elapsed < std::time::Duration::from_secs(5), "churn too slow: {elapsed:?}");
    }
}

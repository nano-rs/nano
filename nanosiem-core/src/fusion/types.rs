// SPDX-License-Identifier: AGPL-3.0-or-later

//! Core data types, constants, and visibility/lineage invariants for Zero-LLM
//! Cross-Family Entity Fusion Memory (`NAN-6532`).

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Environment variable selecting the entity fusion runtime mode.
/// Accepted values: `active` (default at GA), `shadow`, `off`.
pub const ENV_FUSION_MODE: &str = "NANO_FUSION_MODE";

/// Maximum evidence IDs retained per `(entity, family)` bucket.
pub const MAX_EVIDENCE_IDS_PER_FAMILY: usize = 20;

/// Maximum distinct underlying `origin_id` values remembered per `(entity, family)`
/// bucket for idempotent single-count origin deduplication.
pub const MAX_TRACKED_ORIGINS_PER_FAMILY: usize = 256;

/// Maximum distinct event-time sample points retained per `(entity, family)` bucket
/// so exact sliding event-time windows survive both out-of-order late arrivals (e.g.
/// 4-hour-late Entra sign-in after 20+ routine LOLBin repeats) and slow 7-day chains.
pub const MAX_EVENT_TIME_SAMPLES_PER_FAMILY: usize = 64;

/// Bucket width (15 minutes) used to keep representative historical samples across
/// the full event-time horizon when a single family sees high-frequency repeats.
const SAMPLE_BUCKET_SECS: i64 = 900;

/// Number of freshest exact timestamps always retained verbatim alongside bucketed history.
const FRESH_EXACT_SAMPLE_TAIL: usize = 16;

/// Maximum direct verified session-attested links per entity.
pub const MAX_SESSION_LINKS_PER_ENTITY: usize = 5;

/// Default bounded capacity of `entity_fusion_state` rows per tenant (~50 MB).
pub const DEFAULT_MAX_ENTITIES_PER_TENANT: usize = 50_000;

/// Default global entity cap across all tenants (~64 MiB resident target envelope).
pub const DEFAULT_MAX_GLOBAL_ENTITIES: usize = 65_536;

/// Estimated resident heap footprint per tracked entity in [`FusionEngine`] (~1 KiB).
const ESTIMATED_BYTES_PER_TRACKED_ENTITY: u64 = 1_024;

/// Compute a global cross-tenant entity cap wired to container/host RAM via
/// `nano-budget` so multi-tenant deployments stay inside the `<64 MiB` worker
/// memory envelope even on constrained containers.
pub fn resolve_global_entity_cap_from_budget() -> usize {
    let budget = nano_budget::RuntimeResourceBudget::detect();
    // Allow at most 2% of detected RAM (clamped to [2 MiB, 64 MiB]) for in-memory fusion state.
    let target_bytes = (budget.effective_memory_bytes / 50).clamp(2 * 1024 * 1024, 64 * 1024 * 1024);
    let derived = (target_bytes / ESTIMATED_BYTES_PER_TRACKED_ENTITY) as usize;
    derived.clamp(1_024, DEFAULT_MAX_GLOBAL_ENTITIES)
}

/// Maximum observations ingested in a single 5-second worker transaction.
pub const DEFAULT_MAX_OBSERVATIONS_PER_TX: usize = 500;

/// Default worker tick interval in seconds (runs ONLY while awake; zero keepalive wakeups).
pub const DEFAULT_FUSION_TICK_SECS: u64 = 5;

/// Event-time window for Rule A: `>= 3` distinct families across `>= 2` domains (60 minutes).
pub const THREE_FAMILY_WINDOW_SECS: i64 = 3_600;

/// Event-time window for Rule B: `>= 2` ordered families with CredAbuse or PrivGrant (30 minutes).
pub const TWO_FAMILY_HIGH_RISK_WINDOW_SECS: i64 = 1_800;

/// Event-time window for `InvestigateOnly`: `>= 3` distinct families within 7 days.
pub const INVESTIGATE_ONLY_WINDOW_SECS: i64 = 604_800;

/// Duration of benign family-scoped suppression (24 hours).
pub const BENIGN_SUPPRESSION_DURATION_SECS: i64 = 86_400;

/// Maximum bytes a single stateful 5-minute sensor run may scan (128 MiB).
pub const STATEFUL_SENSOR_MAX_BYTES_PER_RUN: i64 = 128 * 1024 * 1024;

/// Shared daily read-byte ceiling per tenant across all stateful 5-minute sensors (288 GiB/day).
pub const STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES: i64 = 288 * 1024 * 1024 * 1024;

/// Minimum healthy baseline days required before lazy novelty checks award novelty weight.
pub const LAZY_NOVELTY_MIN_BASELINE_DAYS: u32 = 7;

/// Producer lineage tag stamped onto alerts emitted by deterministic entity fusion
/// so the anti-loop guard always rejects fusion's own downstream outputs.
pub const FUSION_PRODUCER_LINEAGE: &str = "fusion";

/// Derived producer lineages forbidden from re-entering entity fusion memory.
pub const FORBIDDEN_DERIVED_LINEAGES: &[&str] = &[
    "fusion",
    "hunt_escalation",
    "shadow_investigation",
    "case_notebook",
    "soar_response",
];

/// Operating mode of the deterministic entity fusion engine.
///
/// Defaults to [`FusionMode::Active`] at GA so deterministic zero-LLM case
/// delivery works out of the box across all tiers; operators may switch to
/// [`FusionMode::Shadow`] (audit-only without mutating cases) or
/// [`FusionMode::Off`] at any time via `NANO_FUSION_MODE` or settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FusionMode {
    /// Live deterministic case delivery via `CaseGroupingHook`.
    #[default]
    Active,
    /// Shadow audit mode: records `entity_fusion_shadow_events` without
    /// creating or mutating alerts/cases.
    Shadow,
    /// Completely disabled; worker ticks are no-ops.
    Off,
}

impl FusionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Shadow => "shadow",
            Self::Off => "off",
        }
    }

    pub fn from_env() -> Self {
        Self::parse_opt(std::env::var(ENV_FUSION_MODE).ok().as_deref())
    }

    /// Returns `Some(mode)` ONLY when `NANO_FUSION_MODE` is explicitly set to a
    /// non-empty environment value; `None` lets per-tenant Postgres settings drive
    /// runtime mode cleanly.
    pub fn from_env_override() -> Option<Self> {
        let raw = std::env::var(ENV_FUSION_MODE).ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(Self::parse_opt(Some(trimmed)))
    }

    pub fn parse_opt(raw: Option<&str>) -> Self {
        let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::Active;
        };
        match val.to_ascii_lowercase().as_str() {
            "active" | "on" | "enabled" | "true" | "1" => Self::Active,
            "shadow" | "dry_run" | "dry-run" | "audit" => Self::Shadow,
            "off" | "disabled" | "false" | "0" => Self::Off,
            _ => Self::Active,
        }
    }
}

impl fmt::Display for FusionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Independent kill-chain evidence families counted by the cross-family fusion engine.
/// Every family casts at most ONE vote per entity regardless of repeat count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceFamily {
    Execution,
    IdentitySession,
    CredentialAbuse,
    PrivilegeGrant,
    LateralFanout,
    ClusterAccess,
    CloudExfil,
    Tampering,
    CriticalTripwire,
}

impl EvidenceFamily {
    pub const ALL: &'static [Self] = &[
        Self::Execution,
        Self::IdentitySession,
        Self::CredentialAbuse,
        Self::PrivilegeGrant,
        Self::LateralFanout,
        Self::ClusterAccess,
        Self::CloudExfil,
        Self::Tampering,
        Self::CriticalTripwire,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Execution => "execution",
            Self::IdentitySession => "identity_session",
            Self::CredentialAbuse => "credential_abuse",
            Self::PrivilegeGrant => "privilege_grant",
            Self::LateralFanout => "lateral_fanout",
            Self::ClusterAccess => "cluster_access",
            Self::CloudExfil => "cloud_exfil",
            Self::Tampering => "tampering",
            Self::CriticalTripwire => "critical_tripwire",
        }
    }

    /// True for high-risk anchor families eligible for the 2-family 30-minute rule.
    pub fn is_high_risk_anchor(self) -> bool {
        matches!(self, Self::CredentialAbuse | Self::PrivilegeGrant)
    }

    /// Relative priority weight for bounded eviction ordering (higher = retained longer).
    pub fn priority_weight(self) -> i32 {
        match self {
            Self::CriticalTripwire => 100,
            Self::CredentialAbuse | Self::PrivilegeGrant | Self::Tampering => 40,
            Self::CloudExfil | Self::ClusterAccess | Self::LateralFanout => 30,
            Self::Execution | Self::IdentitySession => 15,
        }
    }
}

impl fmt::Display for EvidenceFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EvidenceFamily {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "execution" => Ok(Self::Execution),
            "identity_session" => Ok(Self::IdentitySession),
            "credential_abuse" => Ok(Self::CredentialAbuse),
            "privilege_grant" => Ok(Self::PrivilegeGrant),
            "lateral_fanout" => Ok(Self::LateralFanout),
            "cluster_access" => Ok(Self::ClusterAccess),
            "cloud_exfil" => Ok(Self::CloudExfil),
            "tampering" => Ok(Self::Tampering),
            "critical_tripwire" => Ok(Self::CriticalTripwire),
            other => Err(format!("unknown evidence family: {other}")),
        }
    }
}

/// Independent telemetry domains used to prove multi-source corroboration
/// (`>= 2` independent domains for the 3-family 60-minute rule).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryDomain {
    EndpointProcess,
    IdentityAuth,
    CertificatePki,
    NetworkLateral,
    KubernetesCluster,
    CloudControlPlane,
    CloudDataPlane,
    AuditIntegrity,
    EmailWeb,
    Other(String),
}

impl TelemetryDomain {
    pub fn as_str(&self) -> &str {
        match self {
            Self::EndpointProcess => "endpoint_process",
            Self::IdentityAuth => "identity_auth",
            Self::CertificatePki => "certificate_pki",
            Self::NetworkLateral => "network_lateral",
            Self::KubernetesCluster => "kubernetes_cluster",
            Self::CloudControlPlane => "cloud_control_plane",
            Self::CloudDataPlane => "cloud_data_plane",
            Self::AuditIntegrity => "audit_integrity",
            Self::EmailWeb => "email_web",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn from_label(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "endpoint_process" | "endpoint" | "edr" | "sysmon" => Self::EndpointProcess,
            "identity_auth" | "identity" | "auth" | "idp" | "entra" | "okta" => Self::IdentityAuth,
            "certificate_pki" | "pki" | "adcs" | "certificate" => Self::CertificatePki,
            "network_lateral" | "network" | "firewall" | "ndr" | "dns" => Self::NetworkLateral,
            "kubernetes_cluster" | "kubernetes" | "k8s" | "container" => Self::KubernetesCluster,
            "cloud_control_plane" | "cloud_iam" | "cloudtrail" => Self::CloudControlPlane,
            "cloud_data_plane" | "cloud_storage" | "s3" | "gcs" => Self::CloudDataPlane,
            "audit_integrity" | "audit" | "tampering" => Self::AuditIntegrity,
            "email_web" | "email" | "web" | "proxy" => Self::EmailWeb,
            other => Self::Other(other.to_string()),
        }
    }
}

impl fmt::Display for TelemetryDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Entity types tracked by entity fusion memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FusionEntityType {
    Device,
    User,
    Workload,
    Ip,
}

impl FusionEntityType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::User => "user",
            Self::Workload => "workload",
            Self::Ip => "ip",
        }
    }
}

impl fmt::Display for FusionEntityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FusionEntityType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "device" | "host" | "hostname" => Ok(Self::Device),
            "user" | "account" | "principal" => Ok(Self::User),
            "workload" | "pod" | "service" | "container" => Ok(Self::Workload),
            "ip" | "ip_address" => Ok(Self::Ip),
            other => Err(format!("unknown fusion entity type: {other}")),
        }
    }
}

/// Normalize an entity key (trimmed, ASCII-lowercased, rejecting empty placeholders).
pub fn normalize_entity_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "-"
        || trimmed.eq_ignore_ascii_case("null")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("unknown")
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Canonical reference to an entity in fusion memory.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EntityRef {
    pub entity_type: FusionEntityType,
    pub entity_key: String,
}

impl EntityRef {
    pub fn new(entity_type: FusionEntityType, raw_key: impl AsRef<str>) -> Option<Self> {
        let entity_key = normalize_entity_key(raw_key.as_ref())?;
        Some(Self {
            entity_type,
            entity_key,
        })
    }

    pub fn device(key: impl AsRef<str>) -> Option<Self> {
        Self::new(FusionEntityType::Device, key)
    }

    pub fn user(key: impl AsRef<str>) -> Option<Self> {
        Self::new(FusionEntityType::User, key)
    }

    pub fn workload(key: impl AsRef<str>) -> Option<Self> {
        Self::new(FusionEntityType::Workload, key)
    }

    pub fn ip(key: impl AsRef<str>) -> Option<Self> {
        Self::new(FusionEntityType::Ip, key)
    }
}

/// Visibility & source-scope descriptor carried by observations, session links,
/// and entity fusion states so incompatible scopes never merge and cases inherit
/// the most restrictive compatible scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibilityScope {
    /// `"public"` | `"group"` | `"private"`
    pub visibility: String,
    #[serde(default)]
    pub group_ids: BTreeSet<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_owner: Option<String>,
    #[serde(default)]
    pub source_types: BTreeSet<String>,
}

impl Default for VisibilityScope {
    fn default() -> Self {
        Self::public()
    }
}

impl VisibilityScope {
    pub fn public() -> Self {
        Self {
            visibility: "public".to_string(),
            group_ids: BTreeSet::new(),
            private_owner: None,
            source_types: BTreeSet::new(),
        }
    }

    pub fn public_with_sources(sources: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let mut s = Self::public();
        for src in sources {
            let norm = src.as_ref().trim().to_ascii_lowercase();
            if !norm.is_empty() {
                s.source_types.insert(norm);
            }
        }
        s
    }

    pub fn group(group_ids: impl IntoIterator<Item = Uuid>) -> Self {
        Self {
            visibility: "group".to_string(),
            group_ids: group_ids.into_iter().collect(),
            private_owner: None,
            source_types: BTreeSet::new(),
        }
    }

    pub fn private(owner: impl Into<String>) -> Self {
        Self {
            visibility: "private".to_string(),
            group_ids: BTreeSet::new(),
            private_owner: Some(owner.into()),
            source_types: BTreeSet::new(),
        }
    }

    /// Construct a fail-closed [`VisibilityScope`] from a detection rule's
    /// `case_visibility`, `rule_id`, authorized `group_ids`, and real origin
    /// `source_types`.
    ///
    /// Never downgrades `"private"` or `"group"` rules to `"public"`:
    /// - `"private"` stays isolated per `rule_id` (`private_owner = "rule:<uuid>"`).
    /// - `"group"` with non-empty `group_ids` carries the exact group set;
    ///   if `group_ids` is empty (e.g. group lookup unavailable), fails CLOSED
    ///   into a rule-scoped private partition rather than leaking to `"public"`.
    pub fn from_rule_permissions(
        case_visibility: &str,
        rule_id: Option<Uuid>,
        group_ids: &[Uuid],
        source_types: &[String],
    ) -> Self {
        let mut scope = match case_visibility.trim().to_ascii_lowercase().as_str() {
            "private" => {
                let owner = rule_id
                    .map(|id| format!("rule:{id}"))
                    .unwrap_or_else(|| "rule:private".to_string());
                Self::private(owner)
            }
            "group" => {
                if !group_ids.is_empty() {
                    Self::group(group_ids.iter().copied())
                } else {
                    // Fail closed: never downgrade a group-scoped rule to public!
                    let owner = rule_id
                        .map(|id| format!("group_unassigned:{id}"))
                        .unwrap_or_else(|| "group_unassigned".to_string());
                    Self::private(owner)
                }
            }
            _ => Self::public(),
        };
        for st in source_types {
            let norm = st.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                scope.source_types.insert(norm);
            }
        }
        scope
    }

    pub fn normalized_visibility(&self) -> &'static str {
        match self.visibility.trim().to_ascii_lowercase().as_str() {
            "private" => "private",
            "group" => "group",
            _ => "public",
        }
    }

    /// Deterministic compact scope partition key for Postgres primary keys.
    /// Unrestricted public scopes map to `"public"`; group and private scopes
    /// hash their visibility + authorized groups/owner so distinct visibility
    /// boundaries stay strictly isolated at the storage key level.
    pub fn scope_hash(&self) -> String {
        let vis = self.normalized_visibility();
        if vis == "public" {
            return "public".to_string();
        }
        let mut hasher = Sha256::new();
        hasher.update(vis.as_bytes());
        hasher.update(b"\0");
        if let Some(ref owner) = self.private_owner {
            hasher.update(owner.trim().as_bytes());
        }
        hasher.update(b"\0");
        for gid in &self.group_ids {
            hasher.update(gid.as_bytes());
        }
        let digest = hex::encode(hasher.finalize());
        format!("{vis}:{}", &digest[..16])
    }
}

/// Returns `true` when `producer_lineage` identifies derived downstream output
/// (`fusion`, `hunt_escalation`, `shadow_investigation`, `case_notebook`,
/// `soar_response`) that MUST be rejected to prevent self-triggering loops.
pub fn is_derived_producer_lineage(lineage: &str) -> bool {
    let norm = lineage.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    FORBIDDEN_DERIVED_LINEAGES
        .iter()
        .any(|forbidden| norm == *forbidden || norm.starts_with(&format!("{forbidden}:")))
}

/// Parse a JSON integer or stringified integer (e.g. `1` or `"1"`, as returned
/// by piped NanoStore/ClickHouse `SearchService` projections) as `i64`.
pub fn json_value_as_i64(val: &serde_json::Value) -> Option<i64> {
    val.as_i64()
        .or_else(|| val.as_u64().and_then(|u| i64::try_from(u).ok()))
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

/// Collect ALL non-null JSON values matching an OCSF dotted field path across
/// BOTH flat dotted keys (at any object nesting level) AND nested JSON objects /
/// array indices (e.g. `"resources.0.uid"`, `"evidences.0.data.process.name"`).
///
/// Returning every matching candidate prevents an empty flat string (`""`) or
/// empty flat array (`[]`) on a hybrid object from shadowing a populated nested
/// sibling (`NAN-6549` Fable R1 P2).
pub fn json_field_all<'a>(
    val: &'a serde_json::Value,
    dotted_path: &str,
) -> Vec<&'a serde_json::Value> {
    fn walk<'a>(
        cur: &'a serde_json::Value,
        remaining: &str,
        out: &mut Vec<&'a serde_json::Value>,
    ) {
        if let Some((head, tail)) = remaining.split_once('.') {
            match cur {
                serde_json::Value::Object(map) => {
                    if let Some(flat_rest) = map.get(remaining) {
                        if !flat_rest.is_null() {
                            out.push(flat_rest);
                        }
                    }
                    if let Some(next) = map.get(head) {
                        walk(next, tail, out);
                    }
                }
                serde_json::Value::Array(arr) => {
                    if let Some(idx) = head.parse::<usize>().ok() {
                        if let Some(next) = arr.get(idx) {
                            walk(next, tail, out);
                        }
                    }
                }
                _ => {}
            }
        } else {
            let leaf = match cur {
                serde_json::Value::Object(map) => map.get(remaining),
                serde_json::Value::Array(arr) => {
                    remaining.parse::<usize>().ok().and_then(|i| arr.get(i))
                }
                _ => None,
            };
            if let Some(v) = leaf {
                if !v.is_null() {
                    out.push(v);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(2);
    walk(val, dotted_path, &mut out);
    out
}

/// Resolve an OCSF dotted field path against BOTH flat dotted `SearchService`
/// result rows (`row["process.file.path"]`) AND nested OCSF JSON objects
/// (`row["process"]["file"]["path"]`), returning the first non-null match.
pub fn json_field<'a>(
    val: &'a serde_json::Value,
    dotted_path: &str,
) -> Option<&'a serde_json::Value> {
    json_field_all(val, dotted_path).into_iter().next()
}

/// Resolve a trimmed non-empty string field across BOTH flat dotted keys and nested JSON,
/// skipping empty strings so a flat `""` never shadows a populated nested field.
pub fn json_field_str<'a>(val: &'a serde_json::Value, dotted_path: &str) -> Option<&'a str> {
    json_field_all(val, dotted_path)
        .into_iter()
        .filter_map(|v| v.as_str())
        .map(str::trim)
        .find(|s| !s.is_empty())
}

/// Resolve an integer (or stringified integer) field across BOTH flat dotted keys and nested JSON.
pub fn json_field_i64(val: &serde_json::Value, dotted_path: &str) -> Option<i64> {
    json_field_all(val, dotted_path)
        .into_iter()
        .find_map(json_value_as_i64)
}

/// Inspects an observation's producer lineage and OCSF class to enforce the
/// anti-loop guard. Rejects:
/// - Any forbidden derived lineage (`fusion`, `hunt_escalation`,
///   `shadow_investigation`, `case_notebook`, `soar_response`)
/// - Any observation marked `is_self_derived == true`
/// - Any `class_uid == 2004` finding whose lineage is empty, `"alert"`,
///   `"case"`, or a forbidden derived lineage (sensor-originated `2004`
///   findings must explicitly carry a non-derived sensor lineage such as
///   `"tier0_sensor"`, `"scheduled_sensor"`, `"ch_mv_signal"`,
///   `"ch_scheduled_finding"`, or `"stateful_sensor"`).
pub fn check_anti_loop_guard(obs: &FusionObservation) -> Result<(), String> {
    if is_derived_producer_lineage(&obs.producer_lineage) {
        return Err(format!(
            "rejected derived producer_lineage '{}'",
            obs.producer_lineage
        ));
    }
    if obs.is_self_derived {
        return Err("rejected self-derived observation".to_string());
    }
    for lineage_path in [
        "_nano_producer_lineage",
        "unmapped._nano_producer_lineage",
        "evidences.0.data._nano_producer_lineage",
    ] {
        for cand in json_field_all(&obs.metadata, lineage_path) {
            if let Some(meta_lineage) = cand.as_str() {
                if is_derived_producer_lineage(meta_lineage) {
                    return Err(format!(
                        "rejected metadata _nano_producer_lineage '{meta_lineage}'"
                    ));
                }
            }
        }
    }
    if obs.source_class_uid == Some(2004) {
        let lineage = obs.producer_lineage.trim().to_ascii_lowercase();
        let allowed_2004_sensor_lineage = matches!(
            lineage.as_str(),
            "tier0_sensor"
                | "scheduled_sensor"
                | "ch_mv_signal"
                | "ch_scheduled_finding"
                | "nanostore_tier0"
                | "nanostore_tier1"
                | "nanostore_finding"
                | "stateful_sensor"
                | "curated_raw_sensor"
        );
        if !allowed_2004_sensor_lineage {
            return Err(format!(
                "rejected self-derived OCSF 2004 alert/finding with unverified lineage '{}'",
                obs.producer_lineage
            ));
        }
    }
    Ok(())
}

/// A single normalized observation fed into the cross-family entity fusion engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusionObservation {
    pub tenant_id: String,
    pub scope: VisibilityScope,
    pub entity: EntityRef,
    pub family: EvidenceFamily,
    pub domain: TelemetryDomain,
    /// Authoritative event occurrence timestamp (used for ALL correlation windows;
    /// immune to delivery lag and stage pacing).
    pub event_time: DateTime<Utc>,
    /// Pipeline arrival timestamp (used for latency metrics and suppression clocks).
    pub arrival_time: DateTime<Utc>,
    /// Underlying raw event UID; deduplicated per `(origin_id, entity_key)` so
    /// rule match + RBA delta + alert from one event counts ONCE.
    pub origin_id: String,
    /// Evidence record UID (stored capped at 20 strongest per family).
    pub evidence_id: String,
    /// Producer lineage string (e.g. `"tier0_sensor"`, `"ch_mv_signal"`, `"stateful_sensor"`).
    pub producer_lineage: String,
    /// Optional OCSF `class_uid` of the source record (`2004` checked by anti-loop guard).
    #[serde(default)]
    pub source_class_uid: Option<i64>,
    /// Explicit self-derived flag (rejected by anti-loop guard).
    #[serde(default)]
    pub is_self_derived: bool,
    /// Severity level `1..=5` (`1=info`, `2=low`, `3=medium`, `4=high`, `5=critical`).
    pub severity: u8,
    /// Must be `true` for a `CriticalTripwire` observation to trigger immediate alert.
    #[serde(default)]
    pub critical_tripwire_approved: bool,
    /// Identifier of the sensor or rule that emitted this observation.
    pub sensor_id: String,
    /// Normalized log `source_type` values contributing to this observation (for F-34 RBAC).
    #[serde(default)]
    pub source_types: Vec<String>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Lifecycle state of an entity in `entity_fusion_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FusionStatus {
    Cold,
    Warm,
    Armed,
    Alerted,
    Cooldown,
}

impl FusionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cold => "cold",
            Self::Warm => "warm",
            Self::Armed => "armed",
            Self::Alerted => "alerted",
            Self::Cooldown => "cooldown",
        }
    }

    pub fn is_protected_from_eviction(self) -> bool {
        matches!(self, Self::Armed | Self::Alerted)
    }
}

impl FromStr for FusionStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cold" => Ok(Self::Cold),
            "warm" => Ok(Self::Warm),
            "armed" => Ok(Self::Armed),
            "alerted" => Ok(Self::Alerted),
            "cooldown" => Ok(Self::Cooldown),
            other => Err(format!("unknown fusion status: {other}")),
        }
    }
}

/// Per-(entity, family) observation bucket mirroring `entity_fusion_observations`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyObservationBucket {
    pub family: EvidenceFamily,
    pub domain: TelemetryDomain,
    pub first_event_time: DateTime<Utc>,
    pub last_event_time: DateTime<Utc>,
    pub last_arrival_time: DateTime<Utc>,
    /// Bounded strongest evidence IDs (max 20).
    pub evidence_ids: Vec<String>,
    /// Canonical first origin ID.
    pub origin_id: String,
    /// Bounded seen origin IDs for single-count origin deduplication.
    pub seen_origin_ids: Vec<String>,
    /// Bounded representative event times (max 20, always retaining earliest & latest)
    /// for exact sliding event-time window checks.
    pub event_time_samples: Vec<DateTime<Utc>>,
    pub producer_lineage: String,
    pub observation_count: u64,
    pub max_severity: u8,
    pub critical_tripwire_approved: bool,
    pub sensor_id: Option<String>,
    pub source_types: BTreeSet<String>,
    pub metadata: serde_json::Value,
}

impl FamilyObservationBucket {
    pub fn from_observation(obs: &FusionObservation) -> Self {
        let mut source_types = BTreeSet::new();
        for st in &obs.source_types {
            let norm = st.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                source_types.insert(norm);
            }
        }
        let mut evidence_ids = Vec::new();
        if !obs.evidence_id.trim().is_empty() {
            evidence_ids.push(obs.evidence_id.clone());
        }
        let mut seen_origin_ids = Vec::new();
        if !obs.origin_id.trim().is_empty() {
            seen_origin_ids.push(obs.origin_id.clone());
        }
        Self {
            family: obs.family,
            domain: obs.domain.clone(),
            first_event_time: obs.event_time,
            last_event_time: obs.event_time,
            last_arrival_time: obs.arrival_time,
            evidence_ids,
            origin_id: obs.origin_id.clone(),
            seen_origin_ids,
            event_time_samples: vec![obs.event_time],
            producer_lineage: obs.producer_lineage.clone(),
            observation_count: 1,
            max_severity: obs.severity.clamp(1, 5),
            critical_tripwire_approved: obs.critical_tripwire_approved,
            sensor_id: (!obs.sensor_id.trim().is_empty()).then(|| obs.sensor_id.clone()),
            source_types,
            metadata: obs.metadata.clone(),
        }
    }

    pub fn merge_observation(&mut self, obs: &FusionObservation) {
        if obs.event_time < self.first_event_time {
            self.first_event_time = obs.event_time;
        }
        if obs.event_time > self.last_event_time {
            self.last_event_time = obs.event_time;
        }
        if obs.arrival_time > self.last_arrival_time {
            self.last_arrival_time = obs.arrival_time;
        }
        self.observation_count = self.observation_count.saturating_add(1);
        let incoming_sev = obs.severity.clamp(1, 5);
        let stronger = incoming_sev > self.max_severity;
        if stronger {
            self.max_severity = incoming_sev;
            self.domain = obs.domain.clone();
            if !obs.sensor_id.trim().is_empty() {
                self.sensor_id = Some(obs.sensor_id.clone());
            }
        }
        self.critical_tripwire_approved |= obs.critical_tripwire_approved;

        if !obs.origin_id.trim().is_empty()
            && !self.seen_origin_ids.iter().any(|o| o == &obs.origin_id)
        {
            if self.seen_origin_ids.len() >= MAX_TRACKED_ORIGINS_PER_FAMILY {
                self.seen_origin_ids.remove(0);
            }
            self.seen_origin_ids.push(obs.origin_id.clone());
        }

        if !obs.evidence_id.trim().is_empty()
            && !self.evidence_ids.iter().any(|e| e == &obs.evidence_id)
        {
            if self.evidence_ids.len() < MAX_EVIDENCE_IDS_PER_FAMILY {
                self.evidence_ids.push(obs.evidence_id.clone());
            } else if stronger {
                // Keep strongest evidence IDs when capped at 20.
                self.evidence_ids.remove(0);
                self.evidence_ids.push(obs.evidence_id.clone());
            }
        }

        if !self.event_time_samples.contains(&obs.event_time) {
            self.event_time_samples.push(obs.event_time);
            self.event_time_samples.sort();
            if self.event_time_samples.len() > MAX_EVENT_TIME_SAMPLES_PER_FAMILY {
                // Retain 15-minute bucket representatives across the full event-time
                // horizon PLUS the freshest tail verbatim so bursts of routine hits
                // at T+1h..T+4h NEVER evict T+0m before a 4h-late sign-in arrives.
                let total = self.event_time_samples.len();
                let tail_start = total.saturating_sub(FRESH_EXACT_SAMPLE_TAIL);
                let mut bucketed: Vec<DateTime<Utc>> = Vec::with_capacity(MAX_EVENT_TIME_SAMPLES_PER_FAMILY);
                let mut last_bucket: Option<i64> = None;
                for (idx, &ts) in self.event_time_samples[..tail_start].iter().enumerate() {
                    let b = ts.timestamp().div_euclid(SAMPLE_BUCKET_SECS);
                    if idx == 0 || last_bucket != Some(b) {
                        bucketed.push(ts);
                        last_bucket = Some(b);
                    }
                }
                let max_history = MAX_EVENT_TIME_SAMPLES_PER_FAMILY - FRESH_EXACT_SAMPLE_TAIL;
                if bucketed.len() > max_history {
                    // Always keep earliest + evenly strided historical representatives.
                    let mut strided = Vec::with_capacity(max_history);
                    strided.push(bucketed[0]);
                    let rem = max_history - 1;
                    let span = bucketed.len() - 1;
                    for slot in 1..=rem {
                        let pick = (slot * span) / rem;
                        let ts = bucketed[pick.min(bucketed.len() - 1)];
                        if strided.last() != Some(&ts) {
                            strided.push(ts);
                        }
                    }
                    bucketed = strided;
                }
                for &ts in &self.event_time_samples[tail_start..] {
                    if bucketed.last() != Some(&ts) {
                        bucketed.push(ts);
                    }
                }
                self.event_time_samples = bucketed;
            }
        }

        for st in &obs.source_types {
            let norm = st.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                self.source_types.insert(norm);
            }
        }
    }
}

/// Verified direct session-attested link stored on `entity_fusion_state.session_links`
/// (capped at [`MAX_SESSION_LINKS_PER_ENTITY`] = 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLink {
    pub peer: EntityRef,
    pub session_id: String,
    pub class_uid: i64,
    pub attestation_kind: String,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
    pub evidence_id: String,
    pub effective_scope: VisibilityScope,
}

impl SessionLink {
    pub fn is_valid_at(&self, at: DateTime<Utc>) -> bool {
        self.valid_from <= at && at <= self.valid_until
    }
}

/// Compact per-entity state mirroring `entity_fusion_state`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityFusionState {
    pub tenant_id: String,
    pub scope_hash: String,
    pub entity: EntityRef,
    pub families_seen: BTreeSet<EvidenceFamily>,
    pub domains_seen: BTreeSet<String>,
    pub first_event_time: DateTime<Utc>,
    pub last_event_time: DateTime<Utc>,
    pub last_arrival_time: DateTime<Utc>,
    pub status: FusionStatus,
    pub linked_case_id: Option<Uuid>,
    pub revision: i64,
    pub alerted_families: BTreeSet<EvidenceFamily>,
    pub suppressed_families: BTreeSet<EvidenceFamily>,
    pub suppressed_until: Option<DateTime<Utc>>,
    pub wake_count_24h: i32,
    pub last_wake_at: Option<DateTime<Utc>>,
    pub session_links: Vec<SessionLink>,
    pub visibility_scope: VisibilityScope,
    pub priority_score: i32,
}

/// Deterministic rule that fired a fusion decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerRule {
    /// Rule A: `>= 3` distinct families across `>= 2` independent domains in `<= 60m` event time.
    ThreeFamiliesTwoDomains60m,
    /// Rule B: `>= 2` ordered families in `<= 30m` event time with CredAbuse or PrivGrant.
    TwoOrderedHighRisk30m,
    /// Rule C: Any human-approved critical tripwire.
    ApprovedCriticalTripwire,
    /// Slow/paced chain: `>= 3` distinct families within `<= 7d` event time (no page yet).
    ThreeFamiliesWithin7d,
}

impl TriggerRule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ThreeFamiliesTwoDomains60m => "three_families_two_domains_60m",
            Self::TwoOrderedHighRisk30m => "two_ordered_high_risk_30m",
            Self::ApprovedCriticalTripwire => "approved_critical_tripwire",
            Self::ThreeFamiliesWithin7d => "three_families_within_7d",
        }
    }
}

/// Deterministic zero-LLM decision produced by the event-time fusion engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum FusionDecision {
    /// Immediate deterministic alert / case delivery (0 LLM tokens).
    AlertNow {
        trigger: TriggerRule,
        families: Vec<EvidenceFamily>,
        domains: Vec<String>,
        contributing_entities: Vec<EntityRef>,
        effective_scope: VisibilityScope,
        evidence_ids: Vec<String>,
        is_critical_tripwire: bool,
    },
    /// Slow/paced `>= 3`-family chain within 7d; armed for Phase 3 Decision AI /
    /// scoped wake without paging an analyst yet.
    InvestigateOnly {
        trigger: TriggerRule,
        families: Vec<EvidenceFamily>,
        domains: Vec<String>,
        contributing_entities: Vec<EntityRef>,
        effective_scope: VisibilityScope,
        evidence_ids: Vec<String>,
    },
    /// 1–2 weak families below deterministic alert thresholds.
    Warm {
        families: Vec<EvidenceFamily>,
        domains: Vec<String>,
    },
}

/// Case-delivery action produced after applying suppression and open-case dedup rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaseAction {
    /// Open a new grouped case (or attach via `CaseGroupingHook`) and notify once.
    OpenOrAttachCase {
        suppression_broken: bool,
    },
    /// Entity already has an open case and a brand-new unalerted family arrived:
    /// update the existing grouped case and trigger ONE update notification.
    UpdateExistingCase {
        case_id: Uuid,
        new_families: Vec<EvidenceFamily>,
        notify_once: bool,
    },
    /// Repeat of an already-alerted family on an open entity: stay quiet!
    QuietRepeat {
        case_id: Uuid,
    },
    /// Benign dismissal is active and incoming family is within the reviewed benign set.
    SuppressedBenign {
        suppressed_until: DateTime<Utc>,
    },
    /// Armed for Phase 3 investigation only; no analyst page yet.
    InvestigateOnly,
    /// Below threshold (Cold/Warm).
    None,
}

/// Audit event written to `entity_fusion_shadow_events` in `FusionMode::Shadow`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowDecisionEvent {
    pub tenant_id: String,
    pub scope_hash: String,
    pub entity: EntityRef,
    /// `"would_alert"` | `"would_investigate"` | `"would_update_case"`
    pub decision_kind: String,
    pub trigger_rule: String,
    pub families: Vec<EvidenceFamily>,
    pub domains: Vec<String>,
    pub arrival_to_decision_ms: i64,
    pub evidence_ids: Vec<String>,
    pub session_links: Vec<SessionLink>,
    pub source_types: Vec<String>,
    pub event_time: DateTime<Utc>,
    pub arrival_time: DateTime<Utc>,
    pub decided_at: DateTime<Utc>,
}

/// Outcome of a lazy novelty check against CH `ocsf_entity_dimension_day_agg`
/// or `nano-spool` user↔device novelty state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LazyNoveltyOutcome {
    /// Entity had zero existing clues, so no novelty lookup was issued.
    SkippedNoExistingClue,
    /// Baseline has fewer than 7 healthy days (`days 0..=6`): novelty weight is
    /// withheld (`0`) and `baseline_incomplete` is emitted.
    BaselineIncomplete {
        healthy_days: u32,
        required_days: u32,
    },
    /// Mature baseline (`>= 7` healthy days) confirmed this `(entity, dimension, value)`
    /// pair has never been seen prior -> novelty bonus awarded.
    Novel {
        healthy_days: u32,
        novelty_weight: u8,
    },
    /// Mature baseline (`>= 7` healthy days) already observed this pair.
    PreviouslySeen {
        healthy_days: u32,
        prior_count: u64,
    },
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Curated Tier-0 Observation Sensors, Human-Approved Critical Tripwires,
//! Stateful 5-Minute Sensors, and Lazy Novelty Checks (`NAN-6532`).
//!
//! Catalog breakdown:
//! - **12 weak stateless Tier-0 observation sensors** (observation-only,
//!   non-paging, `mode = Live`): emit low-noise clues into entity fusion memory
//!   so multi-stage attacks correlate even when zero standalone alert rules fire.
//! - **3 human-approved critical tripwires**: AD CS ESC1 SAN impersonation
//!   (`4886`/`4887`), LSASS credential dump access, and security audit log
//!   tampering (`class_uid = 1008`).
//! - **6 stateful 5-minute sensors**: wired to `fusion_scan_ledger` enforcing
//!   `<= 128 MiB/run` and `<= 288 GiB/day` per tenant, with ClickHouse `+20m` /
//!   `+4h` late-arrival reconciliation passes and `nano-spool` 72h back-check.
//! - **Lazy novelty hook**: runs ONLY when an entity already has `>= 1` clue,
//!   requires `>= 7` healthy baseline days before awarding novelty weight, and
//!   emits `baseline_incomplete` on days `0..=6`.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::types::{
    json_field_i64, json_field_str, EvidenceFamily, FamilyObservationBucket, FusionEntityType,
    LazyNoveltyOutcome, TelemetryDomain, LAZY_NOVELTY_MIN_BASELINE_DAYS,
    STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES, STATEFUL_SENSOR_MAX_BYTES_PER_RUN,
};

/// High-priority selective pushdown query for the 3 human-approved Critical
/// Tripwires (plus AD CS `4886`/`4887` certificate enrollment), executed FIRST
/// ascending by `timestamp` so routine process/auth/API volume can NEVER crowd
/// out critical tripwires (R3 P0-1).
///
/// Uses wildcard `*kw*` predicates on `process.cmd_line` so both ClickHouse
/// (`lower(col) LIKE '%kw%'`) and `nano-spool` (`ContainsIgnoreCase`) match
/// case-insensitively across all OCSF `class_uid=1007` EDR/OS sources (`NAN-6551`).
pub const CURATED_RAW_CRITICAL_TRIPWIRE_QUERY: &str = r#"(class_uid=1008 activity_id=1) OR (class_uid=3004 metadata.event_code IN ("4886", "4887")) OR (class_uid=1007 ((process.cmd_line="*lsass*" (process.cmd_line="*minidump*" OR process.cmd_line="*procdump*" OR process.cmd_line="*sekurlsa*")) OR (process.cmd_line="*comsvcs*" process.cmd_line="*minidump*"))) | sort timestamp"#;

/// Selective pushdown query #1 for endpoint weak stateless Tier-0 sensors
/// (LOLBins, user-writable path execution, obfuscated scripts, persistence),
/// sorted ascending by `timestamp` (R3 P0-1).
pub const CURATED_RAW_WEAK_ENDPOINT_QUERY: &str = r#"(class_uid=1007 activity_id=1 (process.name IN ("certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "wmic.exe", "powershell.exe", "pwsh.exe", "bitsadmin.exe") OR process.file.path CONTAINS "Temp" OR process.file.path CONTAINS "AppData" OR process.file.path CONTAINS "Downloads" OR process.file.path CONTAINS "/dev/shm")) OR (class_uid=1009 activity_id=1 (message CONTAINS "FromBase64String" OR message CONTAINS "-enc" OR message CONTAINS "DownloadString" OR script.script_content CONTAINS "FromBase64String" OR script.script_content CONTAINS "-enc" OR script.script_content CONTAINS "DownloadString")) OR (class_uid IN (201004, 1006) activity_id=1) | sort timestamp"#;

/// Selective pushdown query #2 for identity/privilege/federation/K8s/cloud
/// weak stateless Tier-0 sensors (plus `3002`/`3003`/`6003` federation
/// attestations), sorted ascending by `timestamp` (R3 P0-1).
pub const CURATED_RAW_WEAK_IDENTITY_CLOUD_QUERY: &str = r#"(class_uid=3002 ((activity_id=1 status_id=1 logon_type_id IN (3, 8, 10)) OR (auth_protocol_id=2 activity_id IN (3, 4)))) OR (class_uid=3003 activity_id=1 status_id=1) OR (class_uid=3006 activity_id=3 status_id=1) OR (class_uid=6003 api.operation IN ("AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "GetFederationToken", "GetSessionToken", "IssueToken", "pods/exec", "create:pods/exec", "secrets/get", "get:secrets", "secrets/list", "list:secrets", "serviceaccounts/token", "create:serviceaccounts/token", "GetObject", "storage.objects.get", "GetBlob", "CreateSnapshot")) | sort timestamp"#;

/// Ordered list of selective weak stateless pushdown queries executed AFTER
/// [`CURATED_RAW_CRITICAL_TRIPWIRE_QUERY`] (R3 P0-1).
pub const CURATED_RAW_WEAK_STATELESS_QUERIES: &[(&str, &str)] = &[
    ("weak_endpoint", CURATED_RAW_WEAK_ENDPOINT_QUERY),
    ("weak_identity_cloud", CURATED_RAW_WEAK_IDENTITY_CLOUD_QUERY),
];

/// Alias retained for compatibility pointing to the high-priority selective
/// critical tripwire pushdown query.
pub const CURATED_RAW_STATELESS_SWEEP_QUERY: &str = CURATED_RAW_CRITICAL_TRIPWIRE_QUERY;

/// Execution tier of a curated fusion sensor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorKind {
    /// Stateless in-flight Tier-0 observation sensor (observation-only, non-paging).
    WeakStatelessTier0,
    /// Human-approved high-confidence immediate tripwire.
    CriticalTripwire,
    /// Stateful 5-minute aggregation sensor gated by `fusion_scan_ledger`.
    Stateful5m,
}

/// Late-arrival reconciliation schedule attached to a stateful 5-minute sensor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LateArrivalSchedule {
    /// ClickHouse late-arrival pass offsets in minutes (`[20, 240]` = `+20m` and `+4h`).
    pub clickhouse_late_passes_mins: &'static [u32],
    /// `nano-spool` late-arrival segment back-check horizon in hours (`72h`).
    pub nanostore_backcheck_hours: u32,
}

pub const DEFAULT_STATEFUL_LATE_SCHEDULE: LateArrivalSchedule = LateArrivalSchedule {
    clickhouse_late_passes_mins: &[20, 240],
    nanostore_backcheck_hours: 72,
};

/// Declarative definition of one curated entity-fusion sensor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuratedFusionSensor {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: SensorKind,
    pub family: EvidenceFamily,
    pub domain: TelemetryDomain,
    /// Non-paging observation-only flag (`true` for all 12 weak Tier-0 sensors).
    pub observation_only: bool,
    /// Explicit human approval gate (ONLY `true` for the 3 critical tripwires).
    pub human_approved_tripwire: bool,
    /// Severity level `1..=5`.
    pub severity: u8,
    /// Canonical OCSF 1.10.0 nPL query.
    pub npl_query: &'static str,
    /// Optional per-run scan byte budget (for stateful 5-minute sensors, `<= 128 MiB`).
    pub max_bytes_per_run: Option<i64>,
    /// Optional late-arrival schedule (for stateful 5-minute sensors).
    pub late_arrival: Option<LateArrivalSchedule>,
}

/// Return the 12 curated weak stateless Tier-0 observation sensors (observation-only, non-paging).
pub fn weak_stateless_tier0_sensors() -> Vec<CuratedFusionSensor> {
    vec![
        CuratedFusionSensor {
            id: "fusion_t0_unusual_lolbin_exec",
            name: "Weak Observation: Unusual LOLBin Process Launch",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::Execution,
            domain: TelemetryDomain::EndpointProcess,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 2,
            npl_query: r#"class_uid=1007 activity_id=1 | where process.name IN ("certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "wmic.exe", "powershell.exe", "pwsh.exe", "bitsadmin.exe")"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_encoded_script_block",
            name: "Weak Observation: Obfuscated or Encoded Script Execution",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::Execution,
            domain: TelemetryDomain::EndpointProcess,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 2,
            npl_query: r#"class_uid=1009 activity_id=1 | where message CONTAINS "FromBase64String" OR message CONTAINS "-enc" OR message CONTAINS "DownloadString""#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_nonstandard_path_exec",
            name: "Weak Observation: Execution from User-Writable Path",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::Execution,
            domain: TelemetryDomain::EndpointProcess,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 2,
            npl_query: r#"class_uid=1007 activity_id=1 | where process.file.path CONTAINS "Temp" OR process.file.path CONTAINS "AppData" OR process.file.path CONTAINS "Downloads" OR process.file.path CONTAINS "/dev/shm""#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_remote_interactive_logon",
            name: "Weak Observation: Remote or Network Logon Session",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::IdentitySession,
            domain: TelemetryDomain::IdentityAuth,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 2,
            npl_query: r#"class_uid=3002 activity_id=1 status_id=1 | where logon_type_id IN (3, 8, 10)"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_kerberos_service_ticket",
            name: "Weak Observation: Kerberos TGT/TGS Ticket Activity",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::IdentitySession,
            domain: TelemetryDomain::IdentityAuth,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 2,
            npl_query: r#"class_uid=3002 auth_protocol_id=2 | where activity_id IN (3, 4)"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_cloud_federation_token",
            name: "Weak Observation: Cloud IdP or Workload Federation Handoff",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::IdentitySession,
            domain: TelemetryDomain::IdentityAuth,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 2,
            npl_query: r#"class_uid=6003 | where api.operation IN ("AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "GetFederationToken", "IssueToken")"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_adcs_cert_enrollment",
            name: "Weak Observation: AD CS Certificate Request or Issuance (4886/4887)",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::CredentialAbuse,
            domain: TelemetryDomain::CertificatePki,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 3,
            npl_query: r#"class_uid=3004 | where metadata.event_code IN ("4886", "4887")"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_privileged_session_grant",
            name: "Weak Observation: Special Privileges Assigned to Session",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::PrivilegeGrant,
            domain: TelemetryDomain::IdentityAuth,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 3,
            npl_query: r#"class_uid=3003 activity_id=1 status_id=1"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_privileged_group_membership",
            name: "Weak Observation: Privileged Group Membership Change",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::PrivilegeGrant,
            domain: TelemetryDomain::IdentityAuth,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 3,
            npl_query: r#"class_uid=3006 activity_id=3 status_id=1"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_persistence_service_or_task",
            name: "Weak Observation: Service or Scheduled Task Creation",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::Execution,
            domain: TelemetryDomain::EndpointProcess,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 2,
            npl_query: r#"class_uid IN (201004, 1006) activity_id=1"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_k8s_secret_or_exec_access",
            name: "Weak Observation: Kubernetes Secret Read or Pod Exec",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::ClusterAccess,
            domain: TelemetryDomain::KubernetesCluster,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 3,
            npl_query: r#"class_uid=6003 | where api.operation IN ("pods/exec", "secrets/get", "secrets/list", "serviceaccounts/token")"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_t0_cloud_bulk_object_read",
            name: "Weak Observation: Cloud Object Store Bulk Read or Archive",
            kind: SensorKind::WeakStatelessTier0,
            family: EvidenceFamily::CloudExfil,
            domain: TelemetryDomain::CloudDataPlane,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 2,
            npl_query: r#"class_uid=6003 | where api.operation IN ("GetObject", "storage.objects.get", "GetBlob", "CreateSnapshot")"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
    ]
}

/// Return the 3 human-approved critical tripwires (immediate deterministic alert).
pub fn critical_tripwire_sensors() -> Vec<CuratedFusionSensor> {
    vec![
        CuratedFusionSensor {
            id: "fusion_tw_adcs_esc1_san_impersonation",
            name: "Critical Tripwire: AD CS ESC1 Certificate SAN Impersonation (4886/4887)",
            kind: SensorKind::CriticalTripwire,
            family: EvidenceFamily::CriticalTripwire,
            domain: TelemetryDomain::CertificatePki,
            observation_only: false,
            human_approved_tripwire: true,
            severity: 5,
            npl_query: r#"class_uid=3004 metadata.event_code IN ("4886", "4887") | where unmapped.adcs_san CONTAINS "upn=" OR message CONTAINS "SAN:upn=""#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_tw_lsass_credential_dump",
            name: "Critical Tripwire: LSASS Process Memory Credential Dump",
            kind: SensorKind::CriticalTripwire,
            family: EvidenceFamily::CriticalTripwire,
            domain: TelemetryDomain::EndpointProcess,
            observation_only: false,
            human_approved_tripwire: true,
            severity: 5,
            npl_query: r#"class_uid=1007 | where (process.cmd_line CONTAINS "lsass" AND (process.cmd_line CONTAINS "MiniDump" OR process.cmd_line CONTAINS "procdump" OR process.cmd_line CONTAINS "sekurlsa")) OR (process.cmd_line CONTAINS "comsvcs" AND process.cmd_line CONTAINS "MiniDump")"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
        CuratedFusionSensor {
            id: "fusion_tw_audit_log_tampering",
            name: "Critical Tripwire: Security Audit Log Cleared or Tampered",
            kind: SensorKind::CriticalTripwire,
            family: EvidenceFamily::CriticalTripwire,
            domain: TelemetryDomain::AuditIntegrity,
            observation_only: false,
            human_approved_tripwire: true,
            severity: 5,
            npl_query: r#"class_uid=1008 activity_id=1"#,
            max_bytes_per_run: None,
            late_arrival: None,
        },
    ]
}

/// Return the 6 stateful 5-minute aggregation sensors wired to `fusion_scan_ledger`
/// (`<= 128 MiB/run`, `<= 288 GiB/day` shared tenant ceiling, CH `+20m`/`+4h`
/// late-arrival passes, `nano-spool` 72h back-check).
///
/// Every query projects `values(source_type) as _nano_source_types` so F-34
/// per-source RBAC is preserved across aggregate rows. Tenant isolation is
/// enforced strictly by the storage execution context (single-tenant CH or
/// per-tenant `with_gdpr_tenant` on NanoStore), NEVER by spoofable
/// `metadata.tenant_uid` payload fields (`NAN-6312`, R3 P1-1).
pub fn stateful_5m_sensors() -> Vec<CuratedFusionSensor> {
    vec![
        CuratedFusionSensor {
            id: "fusion_s5m_kubelet_10250_fanout",
            name: "Stateful 5m: Kubelet Port 10250 Multi-Node Fan-Out",
            kind: SensorKind::Stateful5m,
            family: EvidenceFamily::ClusterAccess,
            domain: TelemetryDomain::KubernetesCluster,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 4,
            npl_query: r#"class_uid=4001 dst_endpoint.port=10250 | stats dc(dst_endpoint.ip) as targets, count() as conns, values(source_type) as _nano_source_types by src_endpoint.ip | where targets >= 3"#,
            max_bytes_per_run: Some(STATEFUL_SENSOR_MAX_BYTES_PER_RUN),
            late_arrival: Some(DEFAULT_STATEFUL_LATE_SCHEDULE),
        },
        CuratedFusionSensor {
            id: "fusion_s5m_east_west_admin_port_burst",
            name: "Stateful 5m: East-West Admin Port Lateral Fan-Out",
            kind: SensorKind::Stateful5m,
            family: EvidenceFamily::LateralFanout,
            domain: TelemetryDomain::NetworkLateral,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 3,
            npl_query: r#"class_uid=4001 dst_endpoint.port IN (22, 445, 3389, 5985, 5986) | stats dc(dst_endpoint.ip) as unique_targets, count() as attempts, values(source_type) as _nano_source_types by src_endpoint.ip | where unique_targets >= 4"#,
            max_bytes_per_run: Some(STATEFUL_SENSOR_MAX_BYTES_PER_RUN),
            late_arrival: Some(DEFAULT_STATEFUL_LATE_SCHEDULE),
        },
        CuratedFusionSensor {
            id: "fusion_s5m_outbound_byte_spike",
            name: "Stateful 5m: Anomalous Outbound Transfer Byte Spike",
            kind: SensorKind::Stateful5m,
            family: EvidenceFamily::CloudExfil,
            domain: TelemetryDomain::CloudDataPlane,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 3,
            npl_query: r#"class_uid=4001 | stats sum(traffic.bytes_out) as total_out, dc(dst_endpoint.ip) as dst_cnt, values(source_type) as _nano_source_types by src_endpoint.ip | where total_out >= 104857600"#,
            max_bytes_per_run: Some(STATEFUL_SENSOR_MAX_BYTES_PER_RUN),
            late_arrival: Some(DEFAULT_STATEFUL_LATE_SCHEDULE),
        },
        CuratedFusionSensor {
            id: "fusion_s5m_kerberos_tgs_spray",
            name: "Stateful 5m: Kerberos Service Ticket Spray (Kerberoasting)",
            kind: SensorKind::Stateful5m,
            family: EvidenceFamily::CredentialAbuse,
            domain: TelemetryDomain::IdentityAuth,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 4,
            npl_query: r#"class_uid=3002 activity_id=4 auth_protocol_id=2 | stats dc(unmapped.service_name) as unique_spns, count() as reqs, values(source_type) as _nano_source_types by user.name | where unique_spns >= 10"#,
            max_bytes_per_run: Some(STATEFUL_SENSOR_MAX_BYTES_PER_RUN),
            late_arrival: Some(DEFAULT_STATEFUL_LATE_SCHEDULE),
        },
        CuratedFusionSensor {
            id: "fusion_s5m_cloud_iam_priv_enum_burst",
            name: "Stateful 5m: Cloud IAM Permission Enumeration Burst",
            kind: SensorKind::Stateful5m,
            family: EvidenceFamily::PrivilegeGrant,
            domain: TelemetryDomain::CloudControlPlane,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 3,
            npl_query: r#"class_uid=6003 | stats dc(api.operation) as distinct_ops, count() as calls, values(source_type) as _nano_source_types by actor.user.name | where distinct_ops >= 15"#,
            max_bytes_per_run: Some(STATEFUL_SENSOR_MAX_BYTES_PER_RUN),
            late_arrival: Some(DEFAULT_STATEFUL_LATE_SCHEDULE),
        },
        CuratedFusionSensor {
            id: "fusion_s5m_dns_high_cardinality_burst",
            name: "Stateful 5m: High-Cardinality Subdomain DNS Tunneling Burst",
            kind: SensorKind::Stateful5m,
            family: EvidenceFamily::CloudExfil,
            domain: TelemetryDomain::NetworkLateral,
            observation_only: true,
            human_approved_tripwire: false,
            severity: 3,
            npl_query: r#"class_uid=4003 | stats dc(query.hostname) as unique_queries, count() as total_queries, values(source_type) as _nano_source_types by src_endpoint.ip | where unique_queries >= 50"#,
            max_bytes_per_run: Some(STATEFUL_SENSOR_MAX_BYTES_PER_RUN),
            late_arrival: Some(DEFAULT_STATEFUL_LATE_SCHEDULE),
        },
    ]
}

/// Complete curated sensor catalog (12 weak Tier-0 + 3 critical tripwires + 6 stateful 5m).
pub fn all_curated_sensors() -> Vec<CuratedFusionSensor> {
    let mut all = weak_stateless_tier0_sensors();
    all.extend(critical_tripwire_sensors());
    all.extend(stateful_5m_sensors());
    all
}

/// Look up a curated sensor by its exact ID.
pub fn find_curated_sensor(sensor_id: &str) -> Option<CuratedFusionSensor> {
    let needle = sensor_id.trim();
    if needle.is_empty() {
        return None;
    }
    all_curated_sensors()
        .into_iter()
        .find(|s| s.id.eq_ignore_ascii_case(needle))
}

/// Look up a curated sensor by exact ID OR exact curated sensor name.
pub fn find_curated_sensor_exact(id_or_name: &str) -> Option<CuratedFusionSensor> {
    let needle = id_or_name.trim();
    if needle.is_empty() {
        return None;
    }
    all_curated_sensors()
        .into_iter()
        .find(|s| s.id.eq_ignore_ascii_case(needle) || s.name.eq_ignore_ascii_case(needle))
}

/// Declarative spec for registering a curated Tier-0 observation sensor or
/// critical tripwire into detection rule catalogs (`Live` observation-only for
/// the 12 weak Tier-0 sensors, `Alerting` for the 3 human-approved tripwires).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CuratedSensorRuleSpec {
    pub sensor_id: &'static str,
    pub name: &'static str,
    pub mode: &'static str,
    pub severity: &'static str,
    pub realtime_enabled: bool,
    pub npl_query: &'static str,
    pub family: EvidenceFamily,
    pub domain: TelemetryDomain,
    pub human_approved_tripwire: bool,
}

/// Build rule-registration specs for all 15 stateless curated sensors
/// (12 weak Tier-0 `live` observation sensors + 3 human-approved critical tripwires).
pub fn curated_stateless_rule_specs() -> Vec<CuratedSensorRuleSpec> {
    let mut specs = Vec::with_capacity(15);
    for s in weak_stateless_tier0_sensors()
        .into_iter()
        .chain(critical_tripwire_sensors())
    {
        let sev = match s.severity {
            5 => "critical",
            4 => "high",
            3 => "medium",
            2 => "low",
            _ => "informational",
        };
        specs.push(CuratedSensorRuleSpec {
            sensor_id: s.id,
            name: s.name,
            mode: if s.observation_only { "live" } else { "alerting" },
            severity: sev,
            realtime_enabled: true,
            npl_query: s.npl_query,
            family: s.family,
            domain: s.domain,
            human_approved_tripwire: s.human_approved_tripwire,
        });
    }
    specs
}

/// Fast runtime evaluator matching an OCSF event JSON against the 3 curated
/// human-approved critical tripwires and 12 curated weak stateless Tier-0
/// sensors. Supports BOTH flat dotted `SearchService` result rows (including
/// stringified enum integers like `"activity_id": "1"`) AND nested OCSF JSON
/// objects. Returns the strongest exact [`CuratedFusionSensor`] match, if any.
pub fn evaluate_curated_stateless_event(event: &serde_json::Value) -> Option<CuratedFusionSensor> {
    let class_uid = json_field_i64(event, "class_uid")?;
    let activity_id = json_field_i64(event, "activity_id");
    let status_id = json_field_i64(event, "status_id");
    let event_code = json_field_str(event, "metadata.event_code").unwrap_or("");
    let message = json_field_str(event, "message").unwrap_or("");
    let msg_l = message.to_ascii_lowercase();

    // 1. Check the 3 human-approved critical tripwires first (highest fidelity).
    if class_uid == 3004 && matches!(event_code, "4886" | "4887") {
        let san = json_field_str(event, "unmapped.adcs_san").unwrap_or("");
        if san.to_ascii_lowercase().contains("upn=") || msg_l.contains("san:upn=") {
            return find_curated_sensor("fusion_tw_adcs_esc1_san_impersonation");
        }
        return find_curated_sensor("fusion_t0_adcs_cert_enrollment");
    }
    if class_uid == 1007 {
        let cmd_l = json_field_str(event, "process.cmd_line")
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_lsass_dump = cmd_l.contains("lsass")
            && (cmd_l.contains("minidump")
                || cmd_l.contains("procdump")
                || cmd_l.contains("sekurlsa"));
        let is_comsvcs_minidump = cmd_l.contains("comsvcs") && cmd_l.contains("minidump");
        if is_lsass_dump || is_comsvcs_minidump {
            return find_curated_sensor("fusion_tw_lsass_credential_dump");
        }
    }
    if class_uid == 1008 && activity_id == Some(1) {
        return find_curated_sensor("fusion_tw_audit_log_tampering");
    }

    // 2. Check the 12 curated weak stateless Tier-0 observation sensors.
    match class_uid {
        1007 if activity_id == Some(1) => {
            let proc_name = json_field_str(event, "process.name")
                .unwrap_or("")
                .to_ascii_lowercase();
            const LOLBINS: &[&str] = &[
                "certutil.exe",
                "mshta.exe",
                "rundll32.exe",
                "regsvr32.exe",
                "wmic.exe",
                "powershell.exe",
                "pwsh.exe",
                "bitsadmin.exe",
            ];
            if LOLBINS.contains(&proc_name.as_str()) {
                return find_curated_sensor("fusion_t0_unusual_lolbin_exec");
            }
            let path = json_field_str(event, "process.file.path")
                .unwrap_or("")
                .to_ascii_lowercase();
            if path.contains("temp")
                || path.contains("appdata")
                || path.contains("downloads")
                || path.contains("/dev/shm")
            {
                return find_curated_sensor("fusion_t0_nonstandard_path_exec");
            }
        }
        1009 if activity_id == Some(1) => {
            let script_l = json_field_str(event, "script.script_content")
                .unwrap_or("")
                .to_ascii_lowercase();
            if msg_l.contains("frombase64string")
                || msg_l.contains("-enc")
                || msg_l.contains("downloadstring")
                || script_l.contains("frombase64string")
                || script_l.contains("-enc")
                || script_l.contains("downloadstring")
            {
                return find_curated_sensor("fusion_t0_encoded_script_block");
            }
        }
        3002 => {
            let auth_proto = json_field_i64(event, "auth_protocol_id");
            let logon_type = json_field_i64(event, "logon_type_id");
            if auth_proto == Some(2) && matches!(activity_id, Some(3 | 4)) {
                return find_curated_sensor("fusion_t0_kerberos_service_ticket");
            }
            if activity_id == Some(1)
                && status_id == Some(1)
                && matches!(logon_type, Some(3 | 8 | 10))
            {
                return find_curated_sensor("fusion_t0_remote_interactive_logon");
            }
        }
        3003 if activity_id == Some(1) && status_id == Some(1) => {
            return find_curated_sensor("fusion_t0_privileged_session_grant");
        }
        3006 if activity_id == Some(3) && status_id == Some(1) => {
            return find_curated_sensor("fusion_t0_privileged_group_membership");
        }
        201004 | 1006 if activity_id == Some(1) => {
            return find_curated_sensor("fusion_t0_persistence_service_or_task");
        }
        6003 => {
            let op_l = json_field_str(event, "api.operation")
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                op_l.as_str(),
                "assumerolewithwebidentity"
                    | "assumerolewithsaml"
                    | "getfederationtoken"
                    | "issuetoken"
            ) {
                return find_curated_sensor("fusion_t0_cloud_federation_token");
            }
            if matches!(
                op_l.as_str(),
                "pods/exec"
                    | "create:pods/exec"
                    | "secrets/get"
                    | "get:secrets"
                    | "secrets/list"
                    | "list:secrets"
                    | "serviceaccounts/token"
                    | "create:serviceaccounts/token"
            ) {
                return find_curated_sensor("fusion_t0_k8s_secret_or_exec_access");
            }
            if matches!(
                op_l.as_str(),
                "getobject" | "storage.objects.get" | "getblob" | "createsnapshot"
            ) {
                return find_curated_sensor("fusion_t0_cloud_bulk_object_read");
            }
        }
        _ => {}
    }

    None
}

/// Compute the concrete ClickHouse late-arrival reconciliation windows (`+20m`
/// and `+4h`) for a 5-minute stateful sensor evaluated at `now`.
pub fn clickhouse_late_arrival_windows(
    now: DateTime<Utc>,
    schedule: LateArrivalSchedule,
) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
    let mut out = Vec::with_capacity(1 + schedule.clickhouse_late_passes_mins.len());
    // Primary NRT 5-minute window.
    out.push((now - Duration::minutes(5), now));
    // Late-arrival reconciliation passes (+20m and +4h).
    for &lag_mins in schedule.clickhouse_late_passes_mins {
        let end = now - Duration::minutes(i64::from(lag_mins));
        let start = end - Duration::minutes(5);
        out.push((start, end));
    }
    out
}

/// Compute the `nano-spool` 72-hour late-arrival back-check horizon cutoff.
pub fn nanostore_backcheck_cutoff(now: DateTime<Utc>, schedule: LateArrivalSchedule) -> DateTime<Utc> {
    now - Duration::hours(i64::from(schedule.nanostore_backcheck_hours))
}

/// Pure scan-budget admissibility check mirroring `fusion_scan_ledger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanBudgetVerdict {
    Admitted {
        remaining_daily_bytes: i64,
    },
    ExceedsPerRunCap {
        requested_bytes: i64,
        max_run_bytes: i64,
    },
    ExceedsDailyCeiling {
        used_today_bytes: i64,
        requested_bytes: i64,
        daily_ceiling_bytes: i64,
    },
}

pub fn check_stateful_scan_budget(
    used_today_bytes: i64,
    requested_bytes: i64,
    max_run_bytes: i64,
    daily_ceiling_bytes: i64,
) -> ScanBudgetVerdict {
    let effective_run_cap = max_run_bytes.min(STATEFUL_SENSOR_MAX_BYTES_PER_RUN).max(1);
    let effective_daily_cap = daily_ceiling_bytes
        .min(STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES)
        .max(1);
    let req = requested_bytes.max(0);
    if req > effective_run_cap {
        return ScanBudgetVerdict::ExceedsPerRunCap {
            requested_bytes: req,
            max_run_bytes: effective_run_cap,
        };
    }
    let used = used_today_bytes.max(0);
    if used.saturating_add(req) > effective_daily_cap {
        return ScanBudgetVerdict::ExceedsDailyCeiling {
            used_today_bytes: used,
            requested_bytes: req,
            daily_ceiling_bytes: effective_daily_cap,
        };
    }
    ScanBudgetVerdict::Admitted {
        remaining_daily_bytes: effective_daily_cap.saturating_sub(used.saturating_add(req)),
    }
}

/// Classify an incoming rule/signal name + optional source_type / OCSF class_uid
/// into `(EvidenceFamily, TelemetryDomain, critical_tripwire_approved, sensor_id)`.
///
/// Security invariant (P2-3): `critical_tripwire_approved` is ONLY `true` when
/// matched by exact curated sensor ID from `critical_tripwire_sensors()` — NEVER
/// from arbitrary user rule-name substrings like `"critical tripwire:"`.
pub fn classify_signal_observation(
    rule_name: &str,
    source_type: &str,
    class_uid: Option<i64>,
    event_code: Option<&str>,
) -> (EvidenceFamily, TelemetryDomain, bool, String) {
    classify_signal_observation_with_sensor(None, rule_name, source_type, class_uid, event_code)
}

/// Classify an incoming signal with an optional explicit trusted `sensor_id`
/// (e.g. from `entity_fusion_inbox.sensor_id`, curated sensor evaluation, or
/// stateful 5m sensor execution).
pub fn classify_signal_observation_with_sensor(
    explicit_sensor_id: Option<&str>,
    rule_name: &str,
    source_type: &str,
    class_uid: Option<i64>,
    event_code: Option<&str>,
) -> (EvidenceFamily, TelemetryDomain, bool, String) {
    // 1. Exact curated sensor ID match first (ONLY trusted path to critical_tripwire_approved=true).
    if let Some(sensor) = explicit_sensor_id
        .and_then(find_curated_sensor)
        .or_else(|| find_curated_sensor(rule_name))
    {
        return (
            sensor.family,
            sensor.domain,
            sensor.human_approved_tripwire,
            sensor.id.to_string(),
        );
    }

    let name_l = rule_name.to_ascii_lowercase();
    let src_l = source_type.to_ascii_lowercase();

    // 2. Heuristic family & domain mapping from rule metadata + OCSF class/event_code.
    //    (Heuristic classification NEVER sets `critical_tripwire_approved = true`!)
    if matches!(event_code, Some("4886" | "4887"))
        || name_l.contains("adcs")
        || name_l.contains("certificate")
        || name_l.contains("esc1")
        || name_l.contains("kerberoast")
        || name_l.contains("lsass")
        || name_l.contains("credential")
        || name_l.contains("dcsync")
        || name_l.contains("ntds")
    {
        let domain = if matches!(event_code, Some("4886" | "4887"))
            || name_l.contains("adcs")
            || name_l.contains("cert")
        {
            TelemetryDomain::CertificatePki
        } else if name_l.contains("lsass") {
            TelemetryDomain::EndpointProcess
        } else {
            TelemetryDomain::IdentityAuth
        };
        return (
            EvidenceFamily::CredentialAbuse,
            domain,
            false,
            slug_sensor_id(&name_l),
        );
    }

    if class_uid == Some(1008)
        || name_l.contains("audit log")
        || name_l.contains("log clear")
        || name_l.contains("tamper")
        || name_l.contains("wevtutil")
    {
        return (
            EvidenceFamily::Tampering,
            TelemetryDomain::AuditIntegrity,
            false,
            slug_sensor_id(&name_l),
        );
    }

    if class_uid == Some(3003)
        || class_uid == Some(3006)
        || name_l.contains("privilege")
        || name_l.contains("priv_grant")
        || name_l.contains("role_binding")
        || name_l.contains("rolebinding")
        || name_l.contains("cluster-admin")
        || name_l.contains("domain admin")
        || name_l.contains("enterprise admin")
        || name_l.contains("attachrolepolicy")
        || name_l.contains("putrolepolicy")
        || name_l.contains("setiampolicy")
        || name_l.contains("iam_policy")
        || name_l.contains("iam policy")
        || name_l.contains("sudoers")
        || name_l.contains("se_debug")
    {
        let domain = if src_l.contains("aws")
            || src_l.contains("gcp")
            || src_l.contains("azure")
            || src_l.contains("cloudtrail")
        {
            TelemetryDomain::CloudControlPlane
        } else {
            TelemetryDomain::IdentityAuth
        };
        return (
            EvidenceFamily::PrivilegeGrant,
            domain,
            false,
            slug_sensor_id(&name_l),
        );
    }

    if name_l.contains("kubelet")
        || name_l.contains("10250")
        || name_l.contains("k8s")
        || name_l.contains("kubernetes")
        || src_l.contains("k8s")
        || src_l.contains("kubernetes")
    {
        return (
            EvidenceFamily::ClusterAccess,
            TelemetryDomain::KubernetesCluster,
            false,
            slug_sensor_id(&name_l),
        );
    }

    if name_l.contains("exfil")
        || name_l.contains("byte spike")
        || name_l.contains("bulk object")
        || name_l.contains("s3")
        || name_l.contains("dns tunnel")
    {
        let domain = if name_l.contains("dns") {
            TelemetryDomain::NetworkLateral
        } else {
            TelemetryDomain::CloudDataPlane
        };
        return (
            EvidenceFamily::CloudExfil,
            domain,
            false,
            slug_sensor_id(&name_l),
        );
    }

    if name_l.contains("lateral")
        || name_l.contains("fanout")
        || name_l.contains("fan-out")
        || name_l.contains("psexec")
        || name_l.contains("wmiexec")
        || name_l.contains("smb")
        || class_uid == Some(4001)
    {
        return (
            EvidenceFamily::LateralFanout,
            TelemetryDomain::NetworkLateral,
            false,
            slug_sensor_id(&name_l),
        );
    }

    if class_uid == Some(3002)
        || name_l.contains("logon")
        || name_l.contains("login")
        || name_l.contains("signin")
        || name_l.contains("sign-in")
        || name_l.contains("auth")
        || name_l.contains("entra")
        || name_l.contains("okta")
        || name_l.contains("kerberos")
    {
        return (
            EvidenceFamily::IdentitySession,
            TelemetryDomain::IdentityAuth,
            false,
            slug_sensor_id(&name_l),
        );
    }

    // Default: Endpoint process execution observation.
    let domain = if src_l.contains("entra") || src_l.contains("okta") || src_l.contains("auth") {
        TelemetryDomain::IdentityAuth
    } else if src_l.contains("cloudtrail") || src_l.contains("gcp") || src_l.contains("azure") {
        TelemetryDomain::CloudControlPlane
    } else {
        TelemetryDomain::EndpointProcess
    };
    (
        EvidenceFamily::Execution,
        domain,
        false,
        slug_sensor_id(&name_l),
    )
}

fn slug_sensor_id(raw: &str) -> String {
    let slug: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() {
        "fusion_generic_sensor".to_string()
    } else {
        trimmed.chars().take(96).collect()
    }
}

// ============================================================================
// Lazy Novelty Check Hook (CH `ocsf_entity_dimension_day_agg` + nano-spool)
// ============================================================================

/// Inputs for a lazy novelty check on an entity dimension pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LazyNoveltyInput {
    /// Number of existing evidence clues already recorded on this entity.
    /// When `0`, the novelty check is skipped completely (strictly lazy).
    pub existing_clue_count: usize,
    /// Number of distinct healthy baseline days available for this entity/tenant.
    /// Days `0..=6` emit `LazyNoveltyOutcome::BaselineIncomplete`.
    pub healthy_baseline_days: u32,
    /// Prior historical count of `(entity, dimension, value)` over the baseline window.
    pub prior_seen_count: u64,
}

/// Evaluate lazy novelty policy:
/// - Skips completely when `existing_clue_count == 0`.
/// - Emits `BaselineIncomplete` on days `0..=6` (never awards novelty weight!).
/// - Awards novelty bonus (`1`) ONLY when `healthy_baseline_days >= 7` and `prior_seen_count == 0`.
pub fn evaluate_lazy_novelty(input: &LazyNoveltyInput) -> LazyNoveltyOutcome {
    if input.existing_clue_count == 0 {
        return LazyNoveltyOutcome::SkippedNoExistingClue;
    }
    if input.healthy_baseline_days < LAZY_NOVELTY_MIN_BASELINE_DAYS {
        return LazyNoveltyOutcome::BaselineIncomplete {
            healthy_days: input.healthy_baseline_days,
            required_days: LAZY_NOVELTY_MIN_BASELINE_DAYS,
        };
    }
    if input.prior_seen_count == 0 {
        LazyNoveltyOutcome::Novel {
            healthy_days: input.healthy_baseline_days,
            novelty_weight: 1,
        }
    } else {
        LazyNoveltyOutcome::PreviouslySeen {
            healthy_days: input.healthy_baseline_days,
            prior_count: input.prior_seen_count,
        }
    }
}

/// Map [`FusionEntityType`] to the exact `entity_type` key stored in ClickHouse
/// `ocsf_entity_dimension_day_agg` (`'host' | 'user' | 'ip'`, see `clickhouse/ocsf/init.sql:1233`).
pub fn ocsf_dimension_agg_entity_type(entity_type: FusionEntityType) -> &'static str {
    match entity_type {
        FusionEntityType::Device | FusionEntityType::Workload => "host",
        FusionEntityType::User => "user",
        FusionEntityType::Ip => "ip",
    }
}

/// Extract a concrete `(dim, val)` dimension pair (matching `ocsf_entity_dimension_day_agg`
/// MVs in `clickhouse/ocsf/init.sql:1275-1335`) from an entity's most recent observation
/// buckets for lazy novelty evaluation. Returns `None` if no concrete dimension value is
/// present (NEVER fabricates a literal `"*"` wildcard!).
pub fn extract_novelty_dim_val(
    entity_type: FusionEntityType,
    buckets: &[FamilyObservationBucket],
) -> Option<(&'static str, String)> {
    let mut ordered: Vec<&FamilyObservationBucket> = buckets.iter().collect();
    ordered.sort_by(|a, b| b.last_arrival_time.cmp(&a.last_arrival_time));

    let candidates: &[(&str, &[&str])] = match entity_type {
        FusionEntityType::Device | FusionEntityType::Workload => &[
            ("process_name", &["process.name", "matched_event.process.name", "evidences.0.data.process.name"]),
            ("dest_ip", &["dst_endpoint.ip", "matched_event.dst_endpoint.ip", "evidences.0.data.dst_endpoint.ip"]),
            ("user", &["user.name", "actor.user.name", "matched_event.user.name", "evidences.0.data.user.name"]),
        ],
        FusionEntityType::User => &[
            ("process_name", &["process.name", "matched_event.process.name", "evidences.0.data.process.name"]),
            ("src_host", &["device.hostname", "src_endpoint.hostname", "matched_event.device.hostname", "evidences.0.data.device.hostname"]),
            ("src_ip", &["src_endpoint.ip", "matched_event.src_endpoint.ip", "evidences.0.data.src_endpoint.ip"]),
        ],
        FusionEntityType::Ip => &[
            ("dest_ip", &["dst_endpoint.ip", "matched_event.dst_endpoint.ip", "evidences.0.data.dst_endpoint.ip"]),
            ("process_name", &["process.name", "matched_event.process.name", "evidences.0.data.process.name"]),
            ("user", &["user.name", "actor.user.name", "matched_event.user.name", "evidences.0.data.user.name"]),
        ],
    };

    for bucket in ordered {
        for &(dim, paths) in candidates {
            for &path in paths {
                if let Some(val) = json_field_str(&bucket.metadata, path).filter(|s| {
                    *s != "-"
                        && *s != "0"
                        && *s != "*"
                        && !s.eq_ignore_ascii_case("null")
                }) {
                    return Some((dim, val.to_string()));
                }
            }
        }
    }
    None
}

/// Parameterized ClickHouse query against a resolved `ocsf_entity_dimension_day_agg`
/// table name (e.g. `dual_pool.table_names().read("ocsf_entity_dimension_day_agg")`)
/// returning `(healthy_days, prior_seen_count)` for a concrete `(entity, dim, val)`
/// over the preceding 30 days (excluding today, R2 P1-3).
pub fn clickhouse_lazy_novelty_sql_for_table(qualified_table: &str) -> String {
    format!(
        "SELECT \
            toUInt32(uniqExact(day)) AS healthy_days, \
            toUInt64(sumIf(event_count, dim = {{dim:String}} AND val = {{val:String}})) AS prior_seen_count \
         FROM {qualified_table} \
         WHERE entity_type = {{entity_type:String}} \
           AND entity_value = {{entity_value:String}} \
           AND day >= today() - 30 \
           AND day < today()"
    )
}

/// Parameterized ClickHouse query against `{db}.ocsf_entity_dimension_day_agg`
/// returning `(healthy_days, prior_seen_count)` for an entity dimension pair
/// over the preceding 30 days (excluding today).
pub fn clickhouse_lazy_novelty_sql(database: &str) -> String {
    let db = crate::sql_hygiene::quote_identifier(database);
    clickhouse_lazy_novelty_sql_for_table(&format!("{db}.ocsf_entity_dimension_day_agg"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_catalog_counts_and_npl_queries_all_parse() {
        let weak = weak_stateless_tier0_sensors();
        let tripwires = critical_tripwire_sensors();
        let stateful = stateful_5m_sensors();

        assert_eq!(weak.len(), 12, "must ship exactly 12 weak stateless Tier-0 sensors");
        assert_eq!(tripwires.len(), 3, "must ship exactly 3 human-approved critical tripwires");
        assert_eq!(stateful.len(), 6, "must ship 6 stateful 5-minute sensors");

        for s in &weak {
            assert!(s.observation_only, "{} must be observation-only", s.id);
            assert!(!s.human_approved_tripwire, "{} must not be a tripwire", s.id);
            crate::query::parse_query(s.npl_query)
                .unwrap_or_else(|e| panic!("weak sensor {} nPL parse failed: {e}", s.id));
        }
        for s in &tripwires {
            assert!(s.human_approved_tripwire, "{} must be human-approved tripwire", s.id);
            assert_eq!(s.family, EvidenceFamily::CriticalTripwire);
            crate::query::parse_query(s.npl_query)
                .unwrap_or_else(|e| panic!("tripwire {} nPL parse failed: {e}", s.id));
        }
        for s in &stateful {
            assert_eq!(s.max_bytes_per_run, Some(STATEFUL_SENSOR_MAX_BYTES_PER_RUN));
            let sched = s.late_arrival.expect("stateful late-arrival schedule");
            assert_eq!(sched.clickhouse_late_passes_mins, &[20, 240]);
            assert_eq!(sched.nanostore_backcheck_hours, 72);
            crate::query::parse_query(s.npl_query)
                .unwrap_or_else(|e| panic!("stateful sensor {} nPL parse failed: {e}", s.id));
        }
        crate::query::parse_query(CURATED_RAW_CRITICAL_TRIPWIRE_QUERY)
            .expect("curated raw critical tripwire pushdown nPL query must parse cleanly");
        for (label, q) in CURATED_RAW_WEAK_STATELESS_QUERIES {
            crate::query::parse_query(q).unwrap_or_else(|e| {
                panic!("curated raw weak stateless pushdown query '{label}' failed to parse: {e}")
            });
        }
    }

    #[test]
    fn lazy_novelty_requires_existing_clue_and_seven_healthy_baseline_days() {
        // Zero existing clues -> skipped (never wastes a query).
        assert_eq!(
            evaluate_lazy_novelty(&LazyNoveltyInput {
                existing_clue_count: 0,
                healthy_baseline_days: 30,
                prior_seen_count: 0,
            }),
            LazyNoveltyOutcome::SkippedNoExistingClue
        );

        // Days 0..=6 -> baseline_incomplete (zero novelty weight awarded!).
        for day in 0..=6 {
            assert_eq!(
                evaluate_lazy_novelty(&LazyNoveltyInput {
                    existing_clue_count: 1,
                    healthy_baseline_days: day,
                    prior_seen_count: 0,
                }),
                LazyNoveltyOutcome::BaselineIncomplete {
                    healthy_days: day,
                    required_days: 7,
                }
            );
        }

        // Day 7+ with prior_seen_count == 0 -> Novel!
        assert_eq!(
            evaluate_lazy_novelty(&LazyNoveltyInput {
                existing_clue_count: 1,
                healthy_baseline_days: 7,
                prior_seen_count: 0,
            }),
            LazyNoveltyOutcome::Novel {
                healthy_days: 7,
                novelty_weight: 1,
            }
        );

        // Day 7+ with prior_seen_count > 0 -> PreviouslySeen.
        assert_eq!(
            evaluate_lazy_novelty(&LazyNoveltyInput {
                existing_clue_count: 2,
                healthy_baseline_days: 14,
                prior_seen_count: 42,
            }),
            LazyNoveltyOutcome::PreviouslySeen {
                healthy_days: 14,
                prior_count: 42,
            }
        );
    }

    #[test]
    fn stateful_scan_budget_enforces_128mib_per_run_and_288gib_per_day() {
        // 128 MiB admitted.
        assert!(matches!(
            check_stateful_scan_budget(
                0,
                STATEFUL_SENSOR_MAX_BYTES_PER_RUN,
                STATEFUL_SENSOR_MAX_BYTES_PER_RUN,
                STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES,
            ),
            ScanBudgetVerdict::Admitted { .. }
        ));
        // 128 MiB + 1 byte rejected at per-run cap.
        assert!(matches!(
            check_stateful_scan_budget(
                0,
                STATEFUL_SENSOR_MAX_BYTES_PER_RUN + 1,
                STATEFUL_SENSOR_MAX_BYTES_PER_RUN,
                STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES,
            ),
            ScanBudgetVerdict::ExceedsPerRunCap { .. }
        ));
        // Exceeding 288 GiB/day rejected at daily ceiling.
        assert!(matches!(
            check_stateful_scan_budget(
                STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES - 1024,
                2048,
                STATEFUL_SENSOR_MAX_BYTES_PER_RUN,
                STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES,
            ),
            ScanBudgetVerdict::ExceedsDailyCeiling { .. }
        ));
    }
}

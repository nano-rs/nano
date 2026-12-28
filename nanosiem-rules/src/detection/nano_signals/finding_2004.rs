// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure OCSF 1.10.0 `class_uid = 2004` (`Detection Finding`) record builder, evidence bounding,
//! risk entity attribution, and origin `source_type` provenance extraction (NAN-6143).
//!
//! Storage-agnostic rule output construction shared by [`super::NanoSignalEvaluator`],
//! `nanosiem-search`'s NanoStore risk/audit layer, and `nanosiem-api`'s risk signal emitters.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

use nanosiem_core::risk::clickhouse_sql::CLOUD_ACCOUNT_ENTITY_TYPE;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::detection::match_payload::json_len;

/// OCSF `class_uid` for Detection Finding events.
pub const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;

/// Maximum number of evidence samples embedded in a single OCSF `2004` finding.
const MAX_FINDING_EVIDENCES: usize = 5;
/// Maximum character length for any string retained inside `evidences[].data` (`512` chars).
const MAX_FINDING_EVIDENCE_STRING_CHARS: usize = 512;
/// Maximum serialized JSON byte size for a single `evidences[]` entry (`2 KiB`).
pub const MAX_FINDING_EVIDENCE_ITEM_BYTES: usize = 2 * 1024;
/// Maximum cumulative serialized JSON byte size for the entire `evidences[]` array (`8 KiB`).
const MAX_FINDING_EVIDENCES_TOTAL_BYTES: usize = 8 * 1024;

fn map_udm_alias_lowercase(lower: &str) -> Option<&'static str> {
    Some(match lower {
        // Engine/system timestamp & identifier aliases:
        // Resolve `id` / `_id` to NanoStore's canonical RFC 9562 UUIDv8 `_id` (`COL_ID`), NOT
        // `metadata.uid` (which holds parser-generated UUIDv4s or vendor strings). Explicit
        // `metadata.uid` passes through untouched, and filter predicates (`udm_filter_candidate_fields`)
        // still match BOTH `_id` and `metadata.uid` (NAN-6241).
        "timestamp" | "_time" | "time" => "event_time_ms",
        "id" | "_id" => "_id",
        "sourcetype" => "source_type",
        "_raw" => "raw_data",

        // Network endpoints & device
        "src_ip" => "src_endpoint.ip",
        "dest_ip" | "dst_ip" => "dst_endpoint.ip",
        "src_port" => "src_endpoint.port",
        "dest_port" | "dst_port" => "dst_endpoint.port",
        "src_host" | "dvc" | "host" | "hostname" => "device.hostname",
        "dest_host" | "dst_host" => "dst_endpoint.hostname",

        // Identity (class-dependent `user.name` on 3002/3003 auth is handled by
        // `map_udm_to_ocsf_field_for_class` and `udm_filter_candidate_fields`).
        "user" | "src_user" | "username" => "actor.user.name",
        "dest_user" | "target_user" => "user.name",

        // Process
        "command_line" | "cmd_line" | "cmdline" => "process.cmd_line",
        "process_name" => "process.name",
        "process_id" | "pid" => "process.pid",
        "process_path" => "process.file.path",
        "process_guid" => "process.uid",
        "process_hash" => "process.file.hashes.value",
        "parent_process_name" => "process.parent_process.name",
        "parent_process_id" | "ppid" => "process.parent_process.pid",
        "parent_command_line" => "process.parent_process.cmd_line",

        // File
        "file_path" => "file.path",
        "file_name" => "file.name",
        "file_hash" => "file.hashes.value",

        // HTTP / Web
        "url" => "http_request.url.url_string",
        "uri_path" | "url_path" => "http_request.url.path",
        "url_domain" | "http_host" => "http_request.url.hostname",
        "http_method" => "http_request.http_method",
        "http_user_agent" | "user_agent" => "http_request.user_agent",
        "http_referrer" | "referrer" => "http_request.referrer",
        // R3-a4-7: `status_code` is a native OCSF attribute and stays as written; filters also
        // match the legacy HTTP meaning (`udm_filter_candidate_fields`).
        "http_status" => "http_response.code",

        // DNS & Traffic
        "domain" | "query" | "dns_query" => "query.hostname",
        "protocol" => "connection_info.protocol_name",
        "bytes_in" => "traffic.bytes_in",
        "bytes_out" => "traffic.bytes_out",

        // GeoIP & ASN enrichments
        "enriched_src_country" => "src_endpoint.location.country",
        "enriched_dest_country" | "enriched_dst_country" => "dst_endpoint.location.country",
        "enriched_src_country_name" => "src_endpoint.location.country_name",
        "enriched_dest_country_name" | "enriched_dst_country_name" => {
            "dst_endpoint.location.country_name"
        }
        "enriched_src_asn" => "src_endpoint.autonomous_system.number",
        "enriched_dest_asn" | "enriched_dst_asn" => "dst_endpoint.autonomous_system.number",
        "enriched_src_as_name" => "src_endpoint.autonomous_system.name",
        "enriched_dest_as_name" | "enriched_dst_as_name" => "dst_endpoint.autonomous_system.name",

        // ClickHouse scalar prevalence column aliases -> nano-spool stamped column names
        "prevalence_dest_ip" => "prevalence_dst_ip",
        "prevalence_dest_domain" => "prevalence_domain",
        "prevalence_process_hash" => "prevalence_file_hash",

        // Taxonomy & Cloud — Empirical RC-4: preserve OCSF's native top-level `action` column
        // instead of rewriting it strictly to `activity_name` (`udm_filter_candidate_fields`
        // expands `action` to `["action", "activity_name"]` for filter predicates).
        "action" => "action",
        "severity" => "severity",
        "status" => "status",
        "cloud_provider" => "cloud.provider",
        "cloud_region" => "cloud.region",
        "cloud_account_id" => "cloud.account.uid",
        "cloud_service" => "api.service.name",
        "api_operation" => "api.operation",
        "event_code" | "event_id" => "metadata.event_code",
        _ => return None,
    })
}

/// Map canonical engine/system column aliases and legacy NanoSIEM UDM field aliases onto
/// canonical OCSF 1.9/2.0+ column paths while passing all native OCSF dotted paths straight
/// through untouched.
pub fn map_udm_to_ocsf_field(field: &str) -> Cow<'_, str> {
    let trimmed = field.trim();
    if let Some(mapped) = map_udm_alias_lowercase(trimmed) {
        return Cow::Borrowed(mapped);
    }
    if let Some(rest) = trimmed.strip_prefix("ext.") {
        return Cow::Owned(format!("unmapped.{rest}"));
    }
    if trimmed.starts_with("unmapped.") {
        return Cow::Borrowed(field);
    }
    // Case-insensitive fallback for known UDM aliases & OCSF paths (`SRC_IP`, `Process.Name`)
    // before falling through to `unmapped.*` (which preserves exact vendor key casing).
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(mapped) = map_udm_alias_lowercase(&lower) {
            return Cow::Borrowed(mapped);
        }
        if let Some(canon) = nanosiem_core::schema::OcsfProfile::canonical_known_ocsf_field(trimmed)
        {
            return Cow::Owned(canon);
        }
    }
    // Bare non-colliding vendor fields (e.g. `gcp_resource_type`,
    // `jsonPayload.backendTargetProjectNumber`) resolve to `unmapped.<field>` for full parity
    // with ClickHouse (`OcsfProfile::resolve`); all native OCSF/operational/colliding paths
    // pass through untouched.
    if !trimmed.is_empty() && !nanosiem_core::schema::OcsfProfile::bare_unmapped_collides(trimmed) {
        Cow::Owned(format!("unmapped.{trimmed}"))
    } else {
        Cow::Borrowed(field)
    }
}

/// Default per-finding risk score (0-100) by rule severity string, mirroring
/// `crate::detection::risk::defaults::default_score_for_severity`.
pub fn default_risk_score_for_severity(severity: &str) -> i32 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => 90,
        "high" => 75,
        "medium" => 50,
        "low" => 25,
        "info" | "informational" => 10,
        _ => 25,
    }
}

/// Map a 0-100 risk score onto OCSF `1.10.0` `risk_level_id` (`0..=4`) and its caption.
///
/// Matches the official OCSF `1.10.0` enum (`0` Info, `1` Low, `2` Medium, `3` High, `4` Critical)
/// and aligns score bands with `nanosiem_core::risk::RiskLevel::from_score`.
pub fn ocsf_risk_level_for_score(score: i32) -> (i64, &'static str) {
    match score {
        ..=0 => (0, "Info"),
        1..=30 => (1, "Low"),
        31..=50 => (2, "Medium"),
        51..=70 => (3, "High"),
        _ => (4, "Critical"),
    }
}

/// Map a nano detection `rule_mode` onto OCSF `1.10.0` `analytic.state_id` and `state`.
///
/// - `alerting` / `active` -> `(1, "Active")`
/// - `paused` / `disabled` / `suppressed` -> `(2, "Suppressed")`
/// - `live` / `staging` / `experimental` -> `(3, "Experimental")`
/// - empty -> `(0, "Unknown")`
/// - anything else -> `(99, other)`
pub fn ocsf_analytic_state_for_rule_mode(rule_mode: &str) -> (i64, String) {
    match rule_mode.trim().to_ascii_lowercase().as_str() {
        "alerting" | "active" => (1, "Active".to_string()),
        "paused" | "disabled" | "suppressed" => (2, "Suppressed".to_string()),
        "live" | "staging" | "experimental" => (3, "Experimental".to_string()),
        "" => (0, "Unknown".to_string()),
        other => (99, other.to_string()),
    }
}

/// Map a resolved entity type onto OCSF `1.10.0` `observable.type_id` and `type`.
pub fn ocsf_observable_type_for_entity(entity_type: &str) -> (i64, &'static str) {
    match entity_type.trim().to_ascii_lowercase().as_str() {
        "hostname" | "host" | "domain" => (1, "Hostname"),
        "ip" => (2, "IP Address"),
        "user" => (4, "User Name"),
        "email" => (5, "Email Address"),
        "hash" => (8, "Hash"),
        "cloud_account" => (10, "Resource UID"),
        _ => (99, "Other"),
    }
}

fn is_valid_ocsf_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') || !domain.contains('.') {
        return false;
    }
    let local_ok = local.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
                    | b'.'
                    | b'-'
            )
    });
    let (dom_head, dom_tail) = match domain.split_once('.') {
        Some((h, t)) if !h.is_empty() && !t.is_empty() => (h, t),
        _ => return false,
    };
    let head_ok = dom_head
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let tail_ok = dom_tail
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    local_ok && head_ok && tail_ok
}

fn build_ocsf_tactic_obj(uid: &str) -> Value {
    let mut obj = Map::new();
    obj.insert("uid".to_string(), json!(uid));
    if let Some(name) = nanosiem_core::mitre::attack_names::tactic_name(uid) {
        obj.insert("name".to_string(), json!(name));
    }
    Value::Object(obj)
}

fn build_ocsf_technique_obj(uid: &str) -> Value {
    let mut obj = Map::new();
    obj.insert("uid".to_string(), json!(uid));
    if let Some(name) = nanosiem_core::mitre::attack_names::technique_name(uid) {
        obj.insert("name".to_string(), json!(name));
    }
    Value::Object(obj)
}

/// Build canonical OCSF `1.10.0` `attacks[]` objects from `mitre_tactics` and `mitre_techniques`.
///
/// - Splits dotted sub-techniques (e.g. `T1546.003` -> `technique: { uid: "T1546" }`,
///   `sub_technique: { uid: "T1546.003" }`).
/// - Pairs techniques with matching rule tactics via the compiled-in ATT&CK catalog, populating
///   BOTH `tactic` (satisfying OCSF `attack` `at_least_one`) and `tactics: [{ uid, name }]`.
/// - Emits any remaining unpaired rule tactics as tactic-only `attack` objects so no tactic
///   mapping is ever dropped.
fn build_ocsf_attacks(mitre_tactics: &[String], mitre_techniques: &[String]) -> Vec<Value> {
    let clean_unique = |items: &[String]| -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for raw in items {
            let norm = raw.trim().to_ascii_uppercase();
            if !norm.is_empty() && seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
        out
    };

    let tactics = clean_unique(mitre_tactics);
    let techniques = clean_unique(mitre_techniques);
    let mut paired_tactics: HashSet<String> = HashSet::new();
    let mut attacks: Vec<Value> = Vec::new();

    for tech_uid in &techniques {
        let catalog_tactics = nanosiem_core::mitre::attack_names::technique_tactics(tech_uid);
        let paired: Vec<&String> = tactics
            .iter()
            .filter(|t| catalog_tactics.iter().any(|known| known.eq_ignore_ascii_case(t)))
            .collect();

        let mut attack = Map::new();
        if let Some((parent, sub)) = tech_uid.split_once('.') {
            if !parent.is_empty() && !sub.is_empty() {
                attack.insert("technique".to_string(), build_ocsf_technique_obj(parent));
                attack.insert("sub_technique".to_string(), build_ocsf_technique_obj(tech_uid));
            } else {
                attack.insert("technique".to_string(), build_ocsf_technique_obj(tech_uid));
            }
        } else {
            attack.insert("technique".to_string(), build_ocsf_technique_obj(tech_uid));
        }

        if let Some(first) = paired.first() {
            attack.insert("tactic".to_string(), build_ocsf_tactic_obj(first));
            let tactics_arr: Vec<Value> = paired
                .iter()
                .map(|t| build_ocsf_tactic_obj(t))
                .collect();
            attack.insert("tactics".to_string(), Value::Array(tactics_arr));
            for t in paired {
                paired_tactics.insert(t.clone());
            }
        }

        attacks.push(Value::Object(attack));
    }

    for tactic_uid in &tactics {
        if !paired_tactics.contains(tactic_uid) {
            let t_obj = build_ocsf_tactic_obj(tactic_uid);
            let mut attack = Map::new();
            attack.insert("tactic".to_string(), t_obj.clone());
            attack.insert("tactics".to_string(), Value::Array(vec![t_obj]));
            attacks.push(Value::Object(attack));
        }
    }

    attacks
}

/// Input payload for [`build_ocsf_detection_finding_2004`].
#[derive(Debug, Clone)]
pub struct DetectionFinding2004Input<'a> {
    pub finding_uid: &'a str,
    pub rule_id: &'a str,
    pub rule_name: &'a str,
    pub severity: &'a str,
    pub risk_score: i32,
    pub risk_entity: &'a str,
    pub risk_entity_type: &'a str,
    pub risk_entity_field: Option<&'a str>,
    pub detection_path: &'a str,
    pub signal_type: &'a str,
    pub rule_mode: &'a str,
    pub is_late_arrival_backcheck: bool,
    pub dedup_hash: &'a str,
    pub match_count: u64,
    pub event_time_ms: i64,
    pub matched_rows: &'a [Value],
    pub origin_source_types: &'a [String],
    pub mitre_tactics: &'a [String],
    pub mitre_techniques: &'a [String],
    pub tenant_id: Option<&'a str>,
}

/// Build a pure canonical **OCSF 1.10.0 `class_uid = 2004` (`Detection Finding`)** JSON event
/// ready for `POST /ingest` into `nanostore` (`source_type = "signals"`).
///
/// Promotes every detection/risk attribute into its official OCSF `1.10.0` `2004` slot
/// (`finding_info.{uid,title,types,data_sources,related_events_count,analytic}`, `attacks[]`,
/// `risk_score`, `risk_level_id`, `risk_level`, `risk_details`, `resources[]`, `observables[]`,
/// `metadata.{version,uid,log_source,log_name,correlation_uid,tenant_uid,labels,profiles,product}`,
/// `evidences[]`, `count`, `is_alert`) and **omits `unmapped` completely** (zero `unmapped.*` keys).
pub fn build_ocsf_detection_finding_2004(input: &DetectionFinding2004Input<'_>) -> Value {
    let (severity_id, severity_title) = match input.severity.trim().to_ascii_lowercase().as_str() {
        "critical" => (5i64, "Critical"),
        "high" => (4i64, "High"),
        "medium" => (3i64, "Medium"),
        "low" => (2i64, "Low"),
        "info" | "informational" => (1i64, "Informational"),
        _ => (0i64, "Unknown"),
    };

    const CLASS_UID: i64 = 2004;
    const ACTIVITY_ID: i64 = 1; // Create

    let entity_trimmed = input.risk_entity.trim();
    let effective_entity = if entity_trimmed.eq_ignore_ascii_case("unknown") {
        ""
    } else {
        entity_trimmed
    };
    let resolved_entity_type = if effective_entity.is_empty() {
        String::new()
    } else if !input.risk_entity_type.trim().is_empty() {
        input.risk_entity_type.trim().to_ascii_lowercase()
    } else {
        infer_risk_entity_type_for_rows(
            effective_entity,
            input.risk_entity_field,
            input.matched_rows,
        )
        .to_string()
    };

    let resources: Vec<Value> = if effective_entity.is_empty() {
        Vec::new()
    } else {
        let mut res = Map::new();
        res.insert("uid".to_string(), json!(effective_entity));
        res.insert("name".to_string(), json!(effective_entity));
        if !resolved_entity_type.is_empty() {
            res.insert("type".to_string(), json!(resolved_entity_type));
        }
        match resolved_entity_type.as_str() {
            "hostname" | "host" => {
                res.insert("hostname".to_string(), json!(effective_entity));
            }
            "ip" => {
                if effective_entity.parse::<IpAddr>().is_ok() {
                    res.insert("ip".to_string(), json!(effective_entity));
                }
            }
            "email" => {
                let mut u = Map::new();
                u.insert("name".to_string(), json!(effective_entity));
                if is_valid_ocsf_email(effective_entity) {
                    u.insert("email_addr".to_string(), json!(effective_entity));
                }
                res.insert("user".to_string(), Value::Object(u));
            }
            "user" => {
                res.insert("user".to_string(), json!({ "name": effective_entity }));
            }
            _ => {}
        }
        vec![Value::Object(res)]
    };

    let observables: Vec<Value> = if effective_entity.is_empty() {
        Vec::new()
    } else {
        let (obs_type_id, obs_type_name) = ocsf_observable_type_for_entity(&resolved_entity_type);
        let obs_name = input
            .risk_entity_field
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .unwrap_or("risk_entity");
        vec![json!({
            "name": obs_name,
            "value": effective_entity,
            "type_id": obs_type_id,
            "type": obs_type_name,
        })]
    };

    let mut evidences: Vec<Value> = Vec::new();
    let mut evidences_bytes: usize = 2; // "[]"
    for row in input.matched_rows.iter().take(MAX_FINDING_EVIDENCES) {
        let item = build_bounded_finding_evidence(row);
        let item_bytes = json_len(&item) + usize::from(!evidences.is_empty());
        if !evidences.is_empty()
            && evidences_bytes.saturating_add(item_bytes) > MAX_FINDING_EVIDENCES_TOTAL_BYTES
        {
            break;
        }
        evidences_bytes = evidences_bytes.saturating_add(item_bytes);
        evidences.push(item);
    }

    let count = input.match_count.max(1);
    let message = if effective_entity.is_empty() {
        format!(
            "{} [{}] - {} event(s)",
            input.rule_name, input.rule_mode, count
        )
    } else {
        format!(
            "{} [{}] - {}={} ({} event(s))",
            input.rule_name,
            input.rule_mode,
            input.risk_entity_field.unwrap_or("entity"),
            effective_entity,
            count
        )
    };

    let origin_normalized: Vec<String> = input
        .origin_source_types
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let extract_row_factors = |row: &Value| -> Option<Vec<String>> {
        row.get("risk_factors").and_then(|v| match v {
            Value::Array(arr) => {
                let out: Vec<String> = arr
                    .iter()
                    .filter_map(|x| x.as_str())
                    .flat_map(|s| s.split('\u{1f}'))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                (!out.is_empty()).then_some(out)
            }
            Value::String(s) => {
                let out: Vec<String> = s
                    .split('\u{1f}')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_string)
                    .collect();
                (!out.is_empty()).then_some(out)
            }
            _ => None,
        })
    };
    let row_query_risk_score = |row: &Value| -> Option<i32> {
        let parse_num = |v: &Value| -> Option<f64> {
            match v {
                Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
                Value::String(s) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
                _ => None,
            }
        };
        let raw = row
            .get("raw_risk_score")
            .and_then(parse_num)?
            .clamp(0.0, 100.0);
        let weight = row
            .get("risk_weight")
            .and_then(parse_num)
            .unwrap_or(1.0)
            .clamp(0.0, 1.0);
        Some((raw * weight).round() as i32)
    };
    // Prefer `risk_factors` from the highest-risk row (matching `compute_risk_and_entity`'s
    // `max_by_key`), falling back to the first row with factors when no query risk scores exist
    // (NAN-6078 F-07).
    let winning_row_by_score = input
        .matched_rows
        .iter()
        .filter_map(|row| row_query_risk_score(row).map(|score| (score, row)))
        .max_by_key(|(score, _)| *score)
        .map(|(_, row)| row);
    let risk_factors: Vec<String> = match winning_row_by_score {
        Some(row) => extract_row_factors(row).unwrap_or_default(),
        None => input
            .matched_rows
            .iter()
            .find_map(extract_row_factors)
            .unwrap_or_default(),
    };

    let (risk_level_id, risk_level) = ocsf_risk_level_for_score(input.risk_score);
    let (analytic_state_id, analytic_state) = ocsf_analytic_state_for_rule_mode(input.rule_mode);
    let attacks = build_ocsf_attacks(input.mitre_tactics, input.mitre_techniques);

    let mut metadata = Map::new();
    metadata.insert("version".to_string(), json!("1.10.0"));
    metadata.insert("uid".to_string(), json!(input.finding_uid));
    metadata.insert("log_source".to_string(), json!("signals"));
    metadata.insert("log_name".to_string(), json!("signals"));
    metadata.insert(
        "product".to_string(),
        json!({
            "name": "nano",
            "vendor_name": "nano",
        }),
    );
    if !input.dedup_hash.trim().is_empty() {
        metadata.insert(
            "correlation_uid".to_string(),
            json!(input.dedup_hash.trim()),
        );
    }
    if let Some(tid) = input
        .tenant_id
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        metadata.insert("tenant_uid".to_string(), json!(tid));
    }
    if input.is_late_arrival_backcheck {
        metadata.insert("labels".to_string(), json!(["late_arrival_backcheck"]));
    }
    if !attacks.is_empty() {
        metadata.insert("profiles".to_string(), json!(["security_control"]));
    }

    let mut analytic = Map::new();
    let rule_id_trimmed = input.rule_id.trim();
    let rule_name_trimmed = input.rule_name.trim();
    if !rule_id_trimmed.is_empty() {
        analytic.insert("uid".to_string(), json!(rule_id_trimmed));
    } else if rule_name_trimmed.is_empty() {
        // Satisfy OCSF `analytic` constraint `at_least_one: [name, uid]`.
        analytic.insert("uid".to_string(), json!(input.finding_uid));
    }
    if !rule_name_trimmed.is_empty() {
        analytic.insert("name".to_string(), json!(rule_name_trimmed));
    }
    analytic.insert("type_id".to_string(), json!(1));
    analytic.insert("type".to_string(), json!("Rule"));
    analytic.insert("state_id".to_string(), json!(analytic_state_id));
    analytic.insert("state".to_string(), json!(analytic_state));
    if !input.detection_path.trim().is_empty() {
        analytic.insert(
            "algorithm".to_string(),
            json!(input.detection_path.trim()),
        );
    }

    let mut finding_info = Map::new();
    finding_info.insert("uid".to_string(), json!(input.finding_uid));
    if !rule_name_trimmed.is_empty() {
        finding_info.insert("title".to_string(), json!(rule_name_trimmed));
    }
    if !input.signal_type.trim().is_empty() {
        finding_info.insert("types".to_string(), json!([input.signal_type.trim()]));
    }
    if !origin_normalized.is_empty() {
        finding_info.insert("data_sources".to_string(), json!(origin_normalized));
    }
    finding_info.insert("related_events_count".to_string(), json!(count));
    finding_info.insert("analytic".to_string(), Value::Object(analytic));

    let mut root = Map::new();
    root.insert("class_uid".to_string(), json!(CLASS_UID));
    root.insert("class_name".to_string(), json!("Detection Finding"));
    root.insert("category_uid".to_string(), json!(2));
    root.insert("category_name".to_string(), json!("Findings"));
    root.insert("activity_id".to_string(), json!(ACTIVITY_ID));
    root.insert("activity_name".to_string(), json!("Create"));
    root.insert("type_uid".to_string(), json!(CLASS_UID * 100 + ACTIVITY_ID));
    root.insert("time".to_string(), json!(input.event_time_ms));
    root.insert("severity_id".to_string(), json!(severity_id));
    root.insert("severity".to_string(), json!(severity_title));
    root.insert("status_id".to_string(), json!(1));
    root.insert("status".to_string(), json!("New"));
    root.insert(
        "is_alert".to_string(),
        json!(input.signal_type.trim().eq_ignore_ascii_case("alert")),
    );
    root.insert("risk_score".to_string(), json!(input.risk_score));
    root.insert("risk_level_id".to_string(), json!(risk_level_id));
    root.insert("risk_level".to_string(), json!(risk_level));
    if !risk_factors.is_empty() {
        root.insert("risk_details".to_string(), json!(risk_factors.join("; ")));
    }
    root.insert("count".to_string(), json!(count));
    root.insert("source_type".to_string(), json!("signals"));
    root.insert("message".to_string(), json!(message));
    root.insert("metadata".to_string(), Value::Object(metadata));
    root.insert("finding_info".to_string(), Value::Object(finding_info));
    if !attacks.is_empty() {
        root.insert("attacks".to_string(), Value::Array(attacks));
    }
    if !resources.is_empty() {
        root.insert("resources".to_string(), Value::Array(resources));
    }
    if !observables.is_empty() {
        root.insert("observables".to_string(), Value::Array(observables));
    }
    if !evidences.is_empty() {
        root.insert("evidences".to_string(), Value::Array(evidences));
    }

    Value::Object(root)
}

/// Infer entity type from field-name tokens first, falling back to value-based inference.
/// Mirrors `FindingLogger::infer_entity_type` in `nanosiem-rules/src/detection/findings.rs`.
pub fn infer_risk_entity_type(entity: &str, field_name: Option<&str>) -> &'static str {
    let entity = entity.trim();
    if entity.contains('@') {
        return "email";
    }
    if let Some(etype) = field_name.and_then(infer_entity_type_from_field_name) {
        return etype;
    }
    infer_entity_type_from_value(entity)
}

/// Infer canonical risk entity type using field-name tokens first, then explicit or
/// relation-derived deviation `subject_kind` metadata on matched `class_uid = 2099` /
/// behavioral rows, before falling back to heuristic value-based inference.
///
/// Prevents dotless hostnames (e.g. `ws-01`) on deviation rows from being guessed as `"user"`,
/// and dotted usernames (e.g. `jane.doe`) with `subject_kind = "user"` from being guessed as
/// `"hostname"`.
pub fn infer_risk_entity_type_for_rows(
    entity: &str,
    field_name: Option<&str>,
    matched_rows: &[Value],
) -> &'static str {
    let entity = entity.trim();
    if entity.contains('@') {
        return "email";
    }
    if let Some(etype) = field_name.and_then(infer_entity_type_from_field_name) {
        return etype;
    }
    if let Some(etype) = matched_rows
        .iter()
        .find_map(|row| infer_deviation_row_entity_type(entity, row))
    {
        return etype;
    }
    infer_entity_type_from_value(entity)
}

/// Map a deviation/baseline `subject_kind` (or `entity_kind`) value onto NanoSIEM's canonical
/// risk entity type vocabulary (`hostname`, `ip`, `user`, `email`, `domain`, `hash`,
/// `cloud_account`), matching `ENTITY_TYPE_PRECEDENCE` and `canonical_risk_entity_type`.
pub fn map_subject_kind_to_risk_entity_type(kind: &str, entity: &str) -> Option<&'static str> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "host" | "hostname" | "device" | "computer" | "endpoint" | "fqdn" | "server" | "node"
        | "workload" | "asset" | "machine" => Some("hostname"),
        "ip" | "src_ip" | "dst_ip" | "dest_ip" | "ip_address" | "ipaddress" | "address" => {
            Some("ip")
        }
        "domain" | "dns_domain" => Some("domain"),
        "email" | "email_addr" | "email_address" => Some("email"),
        "hash" | "file_hash" | "sha256" | "sha1" | "md5" => Some("hash"),
        "cloud_account" | "aws_account" | "gcp_project" | "azure_subscription" => {
            Some(CLOUD_ACCOUNT_ENTITY_TYPE)
        }
        "user" | "username" | "user_name" | "principal" | "account" | "actor" | "identity"
        | "role" | "service" | "service_account" => {
            Some(if entity.trim().contains('@') { "email" } else { "user" })
        }
        _ => None,
    }
}

fn infer_entity_type_from_field_name(field: &str) -> Option<&'static str> {
    if field_has_token(field, "cloud") && field_has_token(field, "account") {
        return Some(CLOUD_ACCOUNT_ENTITY_TYPE);
    }
    if field_has_token(field, "ip") {
        return Some("ip");
    }
    if field_has_token(field, "host") || field_has_token(field, "hostname") {
        return Some("hostname");
    }
    if field_has_token(field, "user") {
        return Some("user");
    }
    if field_has_token(field, "hash") || field_has_token(field, "hashes") {
        return Some("hash");
    }
    if field_has_token(field, "domain") {
        return Some("domain");
    }
    None
}

fn infer_deviation_row_entity_type(entity: &str, row: &Value) -> Option<&'static str> {
    // Ignore unrelated non-deviation OCSF classes (e.g. class_uid = 3002) that carry no
    // `deviation.*` attributes so a stray top-level `subject_kind` never mislabels them.
    let has_deviation_keys = row.get("deviation").is_some()
        || row
            .as_object()
            .is_some_and(|o| o.keys().any(|k| k.starts_with("deviation.")));
    if let Some(cid) = row.get("class_uid").and_then(json_value_to_i64) {
        if cid != nanosiem_core::schema::DEVIATION_CLASS_UID as i64 && !has_deviation_keys {
            return None;
        }
    }

    // Only apply deviation subject metadata when `deviation.subject` is absent or matches `entity`,
    // so a host deviation row's `subject_kind` never overrides an unrelated entity column.
    if let Some(subj) = lookup_json_field_str(row, "deviation.subject") {
        if !subj.eq_ignore_ascii_case(entity) {
            return None;
        }
    }

    for key in [
        "deviation.subject_kind",
        "subject_kind",
        "entity_kind",
        "primary_subject_kind",
    ] {
        if let Some(kind) = lookup_json_field_str(row, key) {
            if let Some(mapped) = map_subject_kind_to_risk_entity_type(&kind, entity) {
                return Some(mapped);
            }
        }
    }

    if let Some(relation) = lookup_json_field_str(row, "deviation.relation") {
        let object = lookup_json_field_str(row, "deviation.object").unwrap_or_default();
        let (_, derived_kind, _) =
            nanosiem_behavior::episodes::classify_deviation_relation(
                &relation, entity, &object,
            );
        if let Some(mapped) = map_subject_kind_to_risk_entity_type(derived_kind, entity) {
            return Some(mapped);
        }
    }

    None
}

fn infer_entity_type_from_value(entity: &str) -> &'static str {
    if entity.contains('@') {
        return "email";
    }
    if entity.parse::<IpAddr>().is_ok() {
        return "ip";
    }
    if entity.len() >= 32 && entity.chars().all(|c| c.is_ascii_hexdigit()) {
        return "hash";
    }
    if entity.contains('.') && !entity.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return "hostname";
    }
    "user"
}

fn field_has_token(field: &str, token: &str) -> bool {
    field
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word.eq_ignore_ascii_case(token))
}

/// Extract `(risk_entity, risk_entity_type, risk_entity_field)` from a fired alert.
///
/// Priority:
/// 1. Explicit `rule_risk_entity_field` looked up in `matched_rows[0]` (direct or OCSF alias)
/// 2. Grouped `alert.entity_key` (`"field=value"` or `"f1=v1|f2=v2"`, ignoring `"__global__"`)
/// 3. First populated OCSF entity column in `matched_rows[0]`
pub fn extract_risk_entity_from_alert(
    rule_risk_entity_field: Option<&str>,
    entity_key: &str,
    matched_rows: &[Value],
) -> (String, String, Option<String>) {
    // 1. Explicit rule.risk_entity_field
    if let Some(raw_field) = rule_risk_entity_field
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mapped = map_udm_to_ocsf_field(raw_field);
        for row in matched_rows {
            if let Some(val) = lookup_json_field_str(row, raw_field)
                .or_else(|| lookup_json_field_str(row, mapped.as_ref()))
            {
                if !val.eq_ignore_ascii_case("unknown") {
                    let etype = infer_risk_entity_type_for_rows(
                        &val,
                        Some(raw_field),
                        std::slice::from_ref(row),
                    )
                    .to_string();
                    return (val, etype, Some(raw_field.to_string()));
                }
            }
        }
    }

    // 2. Grouped entity_key (`"field=value|..."`)
    let ek = entity_key.trim();
    if !ek.is_empty() && ek != "__global__" {
        for segment in ek.split('|') {
            if let Some((field, val)) = segment.split_once('=') {
                let f = field.trim();
                let v = val.trim();
                if !v.is_empty() && !v.eq_ignore_ascii_case("unknown") {
                    let field_opt = (!f.is_empty()).then_some(f);
                    let etype =
                        infer_risk_entity_type_for_rows(v, field_opt, matched_rows).to_string();
                    return (v.to_string(), etype, field_opt.map(str::to_string));
                }
            } else {
                let v = segment.trim();
                if !v.is_empty() && !v.eq_ignore_ascii_case("unknown") {
                    let etype = infer_risk_entity_type_for_rows(v, None, matched_rows).to_string();
                    return (v.to_string(), etype, None);
                }
            }
        }
    }

    // 3. Auto-detect from matched_rows using canonical OCSF entity fields.
    const OCSF_ENTITY_CANDIDATES: &[&str] = &[
        "src_endpoint.ip",
        "actor.user.name",
        "user.name",
        "device.hostname",
        "dst_endpoint.ip",
        "src_endpoint.hostname",
        "dst_endpoint.hostname",
        "actor.user.email_addr",
        "user.email_addr",
        "cloud.account.uid",
        "file.hashes.sha256",
        "process.file.hashes.sha256",
        "deviation.subject",
    ];
    for row in matched_rows {
        for &field in OCSF_ENTITY_CANDIDATES {
            if let Some(val) = lookup_json_field_str(row, field) {
                if !val.eq_ignore_ascii_case("unknown") {
                    let etype = infer_risk_entity_type_for_rows(
                        &val,
                        Some(field),
                        std::slice::from_ref(row),
                    )
                    .to_string();
                    return (val, etype, Some(field.to_string()));
                }
            }
        }
    }

    (String::new(), String::new(), None)
}

/// Extract normalized distinct origin `source_type` values from matched detection rows
/// so downstream risk queries enforce per-source RBAC cleanly.
pub fn extract_origin_source_types(matched_rows: &[Value]) -> Vec<String> {
    let mut origins = BTreeSet::new();
    for row in matched_rows {
        for key in ["source_type", "_source_type", "metadata.log_source"] {
            if let Some(st) = lookup_json_field_str(row, key) {
                let lc = st.trim().to_ascii_lowercase();
                if !lc.is_empty() && !nanosiem_core::auth::is_reserved_source_type(&lc) {
                    origins.insert(lc);
                }
            }
        }
        if let Some(arr) = row.get("_nano_source_types").and_then(Value::as_array) {
            for item in arr {
                if let Some(st) = item.as_str() {
                    let lc = st.trim().to_ascii_lowercase();
                    if !lc.is_empty() {
                        origins.insert(lc);
                    }
                }
            }
        }
    }
    origins.into_iter().collect()
}

/// Loudly mark a `2004` finding whose rule evaluation hit a candidate scan cap (for example an
/// `accumulated_risk_threshold_exceeded` run over `dataset=risk`): the finding is real, but
/// entities past the cap may not have been evaluated this run.
pub fn stamp_scan_truncated(finding_2004: &mut Value, rule_name: &str) {
    tracing::warn!(
        rule_name,
        "Detection finding emitted from a truncated candidate scan; some entities may not have been evaluated"
    );
    metrics::counter!("nanosiem_detection_findings_scan_truncated_total").increment(1);
    let Some(root) = finding_2004.as_object_mut() else {
        return;
    };
    let unmapped = root
        .entry("unmapped".to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if let Some(u) = unmapped.as_object_mut() {
        u.insert("nano_scan_truncated".to_string(), json!(true));
        u.insert(
            "nano_truncation_warning".to_string(),
            json!("This rule's search hit its scan limit, so some entities may not have been checked in this run."),
        );
    }
    if let Some(meta) = root.get_mut("metadata").and_then(Value::as_object_mut) {
        let labels = meta
            .entry("labels".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = labels.as_array_mut() {
            if !arr.iter().any(|l| l == "scan_truncated") {
                arr.push(json!("scan_truncated"));
            }
        }
    }
}

pub(crate) fn sync_finding_query_risk_factors(finding_2004: &mut Value, factors: &[String]) {
    if let Some(root) = finding_2004.as_object_mut() {
        let cleaned: Vec<&str> = factors
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if cleaned.is_empty() {
            root.remove("risk_details");
        } else {
            root.insert("risk_details".to_string(), json!(cleaned.join("; ")));
        }
    }
}

/// Stamp a deterministic string UID onto an OCSF `class_uid = 2004` finding (`metadata.uid` &
/// `finding_info.uid`) so retries after crash compute identical `Idempotency-Key`s (`P1-05`).
pub fn stamp_finding_uid_str(finding: &mut Value, uid: &str) {
    if let Some(obj) = finding.as_object_mut() {
        if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("uid".to_string(), json!(uid));
        }
        if let Some(fi) = obj.get_mut("finding_info").and_then(Value::as_object_mut) {
            fi.insert("uid".to_string(), json!(uid));
        }
    }
}

/// Stamp a PostgreSQL alert UUID onto an OCSF `class_uid = 2004` finding (`metadata.uid` &
/// `finding_info.uid`) for exact cross-linking between alerts and findings.
pub fn stamp_alert_uid_on_finding(finding: &mut Value, alert_id: Uuid) {
    let alert_uid = alert_id.to_string();
    stamp_finding_uid_str(finding, &alert_uid);
}

pub fn json_value_to_i64(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok().or_else(|| {
            s.trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(|f| f as i64)
        }),
        _ => None,
    }
}

pub fn lookup_json_field_str(row: &Value, path: &str) -> Option<String> {
    // 1. Direct flat dotted key (e.g. Gear-1 row map `"src_endpoint.ip": "10.0.0.1"`).
    if let Some(v) = row.as_object().and_then(|o| o.get(path)) {
        if let Some(s) = scalar_json_to_non_empty_str(v) {
            return Some(s);
        }
    }
    // 2. Nested object traversal (e.g. `row["src_endpoint"]["ip"]`).
    let mut cur = row;
    for part in path.split('.') {
        cur = cur.as_object()?.get(part)?;
    }
    scalar_json_to_non_empty_str(cur)
}

fn scalar_json_to_non_empty_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

fn truncate_evidence_str(s: &str, max_chars: usize) -> String {
    if s.len() <= max_chars {
        return s.to_string();
    }
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => s[..idx].to_string(),
        None => s.to_string(),
    }
}

fn is_bloated_evidence_raw_key(k: &str) -> bool {
    matches!(k, "raw_data" | "unmapped_tail" | "_raw" | "raw")
}

fn is_core_evidence_key(k: &str) -> bool {
    matches!(
        k,
        "source_type"
            | "_id"
            | "id"
            | "log_id"
            | "time"
            | "event_time_ms"
            | "timestamp"
            | "class_uid"
            | "activity_id"
            | "severity_id"
    )
}

fn is_essential_evidence_key(k: &str) -> bool {
    if is_core_evidence_key(k) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "entity",
        "process",
        "network",
        "connection_info",
        "src_endpoint",
        "dst_endpoint",
        "user",
        "device",
        "actor",
        "file",
        "http_request",
        "query",
        "api",
        "cloud",
        "risk_entity",
        "raw_risk_score",
        "risk_factors",
        "risk_weight",
    ];
    PREFIXES.iter().any(|p| {
        k == *p || k.strip_prefix(p).is_some_and(|rest| rest.starts_with('.'))
    })
}

fn sanitize_evidence_value(val: &Value, max_str_chars: usize, preserve_full_str: bool) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if is_bloated_evidence_raw_key(k) {
                    continue;
                }
                if k == "message" {
                    if let Value::String(s) = v {
                        if s.is_empty() || s.chars().count() > MAX_FINDING_EVIDENCE_STRING_CHARS {
                            continue;
                        }
                    }
                }
                match v {
                    Value::Null => continue,
                    Value::String(s) if s.is_empty() => continue,
                    Value::Array(a) if a.is_empty() => continue,
                    Value::Object(o) if o.is_empty() => continue,
                    Value::String(s) => {
                        let keep_full = preserve_full_str || k == "source_type";
                        let clean = if keep_full {
                            s.clone()
                        } else {
                            truncate_evidence_str(s, max_str_chars)
                        };
                        out.insert(k.clone(), Value::String(clean));
                    }
                    Value::Array(_) | Value::Object(_) => {
                        let cleaned = sanitize_evidence_value(v, max_str_chars, false);
                        let is_empty = match &cleaned {
                            Value::Array(a) => a.is_empty(),
                            Value::Object(m) => m.is_empty(),
                            Value::Null => true,
                            _ => false,
                        };
                        if !is_empty {
                            out.insert(k.clone(), cleaned);
                        }
                    }
                    _ => {
                        out.insert(k.clone(), v.clone());
                    }
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len().min(16));
            for item in arr.iter().take(16) {
                match item {
                    Value::Null => continue,
                    Value::String(s) if s.is_empty() => continue,
                    Value::String(s) => {
                        out.push(Value::String(truncate_evidence_str(s, max_str_chars)));
                    }
                    Value::Array(_) | Value::Object(_) => {
                        let cleaned = sanitize_evidence_value(item, max_str_chars, false);
                        if !matches!(&cleaned, Value::Null) {
                            out.push(cleaned);
                        }
                    }
                    _ => out.push(item.clone()),
                }
            }
            Value::Array(out)
        }
        Value::String(s) => {
            if preserve_full_str {
                Value::String(s.clone())
            } else {
                Value::String(truncate_evidence_str(s, max_str_chars))
            }
        }
        other => other.clone(),
    }
}

/// Build one OCSF `2004` `evidences[]` entry (`{"uid": ..., "data": ...}`) stripped of raw-text
/// bloat, with strings truncated to `<= 512` chars and total serialized JSON capped at `<= 2 KiB`,
/// populating `uid` from the matched event's `id` / `_id` / `metadata.uid` when non-empty and
/// ALWAYS preserving `data.source_type` for row-level `finding_origin_visible` RBAC.
pub fn build_bounded_finding_evidence(row: &Value) -> Value {
    let evidence_uid = lookup_json_field_str(row, "id")
        .or_else(|| lookup_json_field_str(row, "_id"))
        .or_else(|| lookup_json_field_str(row, "metadata.uid"))
        .map(|s| truncate_evidence_str(&s, MAX_FINDING_EVIDENCE_STRING_CHARS));

    let data = sanitize_evidence_value(row, MAX_FINDING_EVIDENCE_STRING_CHARS, false);
    let mut item_map = Map::new();
    if let Some(ref uid) = evidence_uid {
        item_map.insert("uid".to_string(), Value::String(uid.clone()));
    }
    item_map.insert("data".to_string(), data);
    let mut item = Value::Object(item_map);
    if json_len(&item) <= MAX_FINDING_EVIDENCE_ITEM_BYTES {
        return item;
    }

    if !item.get("data").is_some_and(Value::is_object) {
        let mut fallback = Map::new();
        if let Some(uid) = evidence_uid {
            let bounded_uid = if uid.len() > 256 {
                truncate_evidence_str(&uid, 128)
            } else {
                uid
            };
            fallback.insert("uid".to_string(), Value::String(bounded_uid));
        }
        fallback.insert("data".to_string(), json!({}));
        return Value::Object(fallback);
    }

    // 1. Drop non-essential keys while retaining `source_type`, identity/envelope, and entity/
    //    process/network/user/device/actor/file fields.
    if let Some(obj) = item.get_mut("data").and_then(Value::as_object_mut) {
        obj.retain(|k, _| is_essential_evidence_key(k));
    }
    if json_len(&item) <= MAX_FINDING_EVIDENCE_ITEM_BYTES {
        return item;
    }

    // 2. Tighten remaining string values (except `source_type`) to 128 chars, and bound
    //    oversized multi-byte `uid` strings so the 2 KiB cap is always achievable.
    if let Some(Value::String(uid)) = item.get_mut("uid") {
        if uid.len() > 256 {
            *uid = truncate_evidence_str(uid, 128);
        }
    }
    if let Some(obj) = item.get_mut("data").and_then(Value::as_object_mut) {
        let shrunk = sanitize_evidence_value(&Value::Object(std::mem::take(obj)), 128, false);
        if let Value::Object(new_map) = shrunk {
            *obj = new_map;
        }
    }
    if json_len(&item) <= MAX_FINDING_EVIDENCE_ITEM_BYTES {
        return item;
    }

    // 3. Drop largest non-core keys first, then largest remaining non-`source_type` keys,
    //    ALWAYS preserving `source_type` for row-level `finding_origin_visible` RBAC.
    for drop_core in [false, true] {
        let mut candidates: Vec<(usize, String)> = item
            .get("data")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter(|(k, _)| {
                        k.as_str() != "source_type" && (drop_core || !is_core_evidence_key(k))
                    })
                    .map(|(k, v)| (json_len(v).saturating_add(k.len()), k.clone()))
                    .collect()
            })
            .unwrap_or_default();
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, k) in candidates {
            if json_len(&item) <= MAX_FINDING_EVIDENCE_ITEM_BYTES {
                break;
            }
            if let Some(m) = item.get_mut("data").and_then(Value::as_object_mut) {
                m.remove(&k);
            }
        }
        if json_len(&item) <= MAX_FINDING_EVIDENCE_ITEM_BYTES {
            break;
        }
    }

    item
}

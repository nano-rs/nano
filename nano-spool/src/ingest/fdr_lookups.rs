// SPDX-License-Identifier: AGPL-3.0-or-later

//! CrowdStrike Falcon Data Replicator (FDR) lookup table (`aidmaster`, `managedassets`,
//! `userinfo`) ingestion parser & normalizer into `OCSFIDL1` [`SegmentIdentitySidecar`] deltas.
//!
//! Accepts both:
//! - Bare JSON arrays emitted by Vector's `http` sink (`encoding.codec = "json"`), and
//! - Structured batch envelopes `{ batch_id, tenant_id, table, observed_at_ms, records: [...] }`
//!   emitted by `nano-connector`'s `CrowdstrikeFdrDriver` (or custom shippers).
//!
//! Normalizes records into:
//! - `aidmaster` / `managedassets`: [`IdentitySensorObservation`] (`aid -> ComputerName, FQDN, OS`)
//!   + point-in-time [`IdentityIpIntervalObservation`] (`LocalAddressIP4`/`aip -> ComputerName`)
//!   tagged with canonical source names `"crowdstrike_fdr_aidmaster"` /
//!   `"crowdstrike_fdr_managedassets"` (stamping `FLAG_FDR_AIDMASTER` in `EntityDirectoryBuilder`
//!   with zero `OCSFIDL1` wire format bump!).
//! - `userinfo`: [`IdentitySidObservation`] (`UserSid_readable -> UserName, UserPrincipal`)
//!   tagged with `"crowdstrike_fdr_userinfo"`.

use crate::ingest::fingerprint::DEFAULT_TENANT_ID;
use crate::ingest::registry::deterministic_source_type_id;
use crate::storage::entity_directory::{
    IdentityIpIntervalObservation, IdentitySensorObservation, IdentitySidObservation,
    SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_EDR_DEVICE, FDR_AIDMASTER_SOURCE_NAME,
    FDR_MANAGEDASSETS_SOURCE_NAME, FDR_USERINFO_SOURCE_NAME,
};
use crate::storage::{hex_encode, Sha256Hasher};
use crate::types::canonicalize_ip;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

/// Hard safety cap on decompressed `POST /internal/entity-directory/fdr-lookups` payload bytes (`16 MiB`).
pub const MAX_FDR_LOOKUPS_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// Hard safety cap on records accepted in a single FDR lookups batch (`50,000`).
pub const MAX_FDR_LOOKUPS_RECORDS_PER_BATCH: usize = 50_000;
/// Maximum allowed future clock skew for `observed_at_ms` (`5 minutes`), preventing a far-future
/// timestamp from pinning an entity binding indefinitely.
pub const MAX_FDR_LOOKUPS_FUTURE_SKEW_MS: i64 = 5 * 60 * 1_000;

/// Supported CrowdStrike FDR lookup table kinds folded into the Entity Directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FdrLookupTable {
    AidMaster,
    ManagedAssets,
    UserInfo,
}

impl FdrLookupTable {
    /// Parse a table name or path component (`aidmaster`, `managedassets`, `userinfo`,
    /// `fdrv2-aidmaster`, etc.).
    pub fn parse(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if lower == "aidmaster"
            || lower == FDR_AIDMASTER_SOURCE_NAME
            || lower.contains("aidmaster")
        {
            return Some(Self::AidMaster);
        }
        if lower == "managedassets"
            || lower == FDR_MANAGEDASSETS_SOURCE_NAME
            || lower.contains("managedassets")
        {
            return Some(Self::ManagedAssets);
        }
        if lower == "userinfo" || lower == FDR_USERINFO_SOURCE_NAME || lower.contains("userinfo") {
            return Some(Self::UserInfo);
        }
        None
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AidMaster => "aidmaster",
            Self::ManagedAssets => "managedassets",
            Self::UserInfo => "userinfo",
        }
    }

    #[inline]
    pub const fn source_name(self) -> &'static str {
        match self {
            Self::AidMaster => FDR_AIDMASTER_SOURCE_NAME,
            Self::ManagedAssets => FDR_MANAGEDASSETS_SOURCE_NAME,
            Self::UserInfo => FDR_USERINFO_SOURCE_NAME,
        }
    }
}

/// Structured HTTP envelope for `POST /internal/entity-directory/fdr-lookups`.
#[derive(Debug, Clone, Deserialize)]
pub struct FdrLookupsEnvelope {
    #[serde(default)]
    pub batch_id: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub table: Option<String>,
    #[serde(default)]
    pub observed_at_ms: Option<i64>,
    #[serde(default)]
    pub records: Vec<JsonValue>,
}

/// Normalized, idempotent FDR lookup batch ready for Single-VM builder folding or Multi-VM
/// `OCSFIDL1` fast-lane delta upload.
#[derive(Debug, Clone)]
pub struct ParsedFdrLookupsBatch {
    pub tenant_id: String,
    /// Deterministic 16-char lowercase hex hash for idempotent `fdr_{batch_hash_16}` delta keys.
    pub batch_hash_16: String,
    pub table: Option<String>,
    pub records_received: usize,
    pub records_parsed: usize,
    pub sidecar: SegmentIdentitySidecar,
}

/// HTTP JSON response returned by `POST /internal/entity-directory/fdr-lookups`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FdrLookupsIngestResponse {
    pub status: String,
    pub tenant_id: String,
    pub batch_hash: String,
    pub records_received: usize,
    pub records_parsed: usize,
    pub sensor_bindings: usize,
    pub ip_intervals: usize,
    pub sid_bindings: usize,
    pub applied: bool,
}

/// Async handler callback installed on `IngestServerConfig::fdr_lookups_handler`.
/// Returns `Ok(true)` when the sidecar mutated/uploaded state, `Ok(false)` on idempotent no-op.
pub type FdrLookupsIngestHandler = Arc<
    dyn Fn(ParsedFdrLookupsBatch) -> Pin<Box<dyn Future<Output = Result<bool>> + Send>>
        + Send
        + Sync,
>;

fn first_nonempty_str<'a>(obj: &'a Map<String, JsonValue>, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(s) = obj
            .get(k)
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s);
        }
    }
    None
}

fn parse_timestamp_value_ms(v: &JsonValue) -> Option<i64> {
    match v {
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                normalize_epoch_ms(i)
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f > 0.0 {
                    normalize_epoch_ms(f as i64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(i) = trimmed.parse::<i64>() {
                return normalize_epoch_ms(i);
            }
            if let Ok(f) = trimmed.parse::<f64>() {
                if f.is_finite() && f > 0.0 {
                    return normalize_epoch_ms(f as i64);
                }
            }
            chrono::DateTime::parse_from_rfc3339(trimmed)
                .ok()
                .map(|dt| dt.timestamp_millis())
        }
        _ => None,
    }
}

#[inline]
fn normalize_epoch_ms(raw: i64) -> Option<i64> {
    if raw <= 0 {
        return None;
    }
    // Seconds (~1.7e9) vs milliseconds (~1.7e12) vs microseconds (~1.7e15) vs nanoseconds (~1.7e18)
    if raw < 100_000_000_000 {
        Some(raw.saturating_mul(1_000))
    } else if raw < 100_000_000_000_000 {
        Some(raw)
    } else if raw < 100_000_000_000_000_000 {
        Some(raw / 1_000)
    } else {
        Some(raw / 1_000_000)
    }
}

fn resolve_observed_at_ms(
    obj: &Map<String, JsonValue>,
    envelope_observed_at_ms: Option<i64>,
    fallback_now_ms: i64,
) -> i64 {
    let max_allowed = fallback_now_ms.saturating_add(MAX_FDR_LOOKUPS_FUTURE_SKEW_MS);
    for key in [
        "observed_at_ms",
        "Timestamp",
        "timestamp",
        "Time",
        "time",
        "LastSeen",
        "LastSeenTimestamp",
        "last_seen",
        "FirstSeen",
    ] {
        if let Some(v) = obj.get(key) {
            if let Some(ts) = parse_timestamp_value_ms(v) {
                return ts.min(max_allowed);
            }
        }
    }
    envelope_observed_at_ms
        .and_then(normalize_epoch_ms)
        .unwrap_or(fallback_now_ms)
        .min(max_allowed)
}

fn infer_record_table(
    obj: &Map<String, JsonValue>,
    envelope_table: Option<FdrLookupTable>,
) -> Option<FdrLookupTable> {
    for key in [
        "table",
        "fdr_table",
        "_fdr_table",
        "lookup_table",
        "fdr_lookup_table",
        "path_prefix",
        "path",
        "s3_key",
    ] {
        if let Some(raw) = obj.get(key).and_then(JsonValue::as_str) {
            if let Some(t) = FdrLookupTable::parse(raw) {
                return Some(t);
            }
        }
    }
    if let Some(t) = envelope_table {
        return Some(t);
    }
    if first_nonempty_str(
        obj,
        &["UserSid_readable", "user_sid_readable", "UserSid", "sid", "SID"],
    )
    .is_some()
        && first_nonempty_str(
            obj,
            &[
                "UserName",
                "user_name",
                "username",
                "UserPrincipal",
                "user_principal",
                "UserPrincipalName",
                "upn",
            ],
        )
        .is_some()
    {
        return Some(FdrLookupTable::UserInfo);
    }
    if first_nonempty_str(obj, &["aid", "AgentId", "agent_id", "sensor_id", "device_uid"]).is_some()
        || first_nonempty_str(
            obj,
            &["ComputerName", "computer_name", "hostname", "Hostname", "HostName"],
        )
        .is_some()
    {
        return Some(FdrLookupTable::AidMaster);
    }
    None
}

fn is_usable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified(),
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
    }
}

fn extract_canonical_ips(obj: &Map<String, JsonValue>) -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = Vec::new();
    // P2-13: Bind internal/local interface IPs ONLY (`LocalAddressIP4` / `LocalAddressIP6`).
    // Do NOT ingest public NAT egress IPs (`aip` / `ExternalIP` / `external_ip`), which are
    // routinely shared by hundreds of endpoints behind a single corporate gateway!
    for key in [
        "LocalAddressIP4",
        "local_address_ip4",
        "LocalIP",
        "local_ip",
        "LocalAddressIP6",
        "local_address_ip6",
        "ip",
    ] {
        let Some(raw) = obj.get(key).and_then(JsonValue::as_str) else {
            continue;
        };
        // Some FDR fields carry comma-separated IP lists.
        for tok in raw.split(',') {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(parsed) = trimmed.parse::<IpAddr>() {
                let canon = canonicalize_ip(parsed);
                if is_usable_ip(canon) && !ips.contains(&canon) {
                    ips.push(canon);
                }
            }
        }
    }
    ips
}

fn build_fqdn(hostname: &str, domain: Option<&str>, explicit_fqdn: Option<&str>) -> Option<String> {
    if let Some(f) = explicit_fqdn {
        if !f.is_empty() {
            return Some(f.to_string());
        }
    }
    if hostname.contains('.') {
        return Some(hostname.to_string());
    }
    if let Some(d) = domain {
        let d_clean = d.trim().trim_matches('.');
        if !d_clean.is_empty() && !d_clean.contains(char::is_whitespace) {
            return Some(format!("{hostname}.{d_clean}"));
        }
    }
    None
}

fn build_os_name(obj: &Map<String, JsonValue>) -> Option<String> {
    if let Some(explicit) = first_nonempty_str(obj, &["os_name", "OSVersion", "os_version"]) {
        return Some(explicit.to_string());
    }
    let version = first_nonempty_str(obj, &["Version", "version"]);
    let product = first_nonempty_str(
        obj,
        &["ProductTypeDesc", "product_type_desc", "Platform", "platform"],
    );
    match (product, version) {
        (Some(p), Some(v)) => {
            if v.to_ascii_lowercase().contains(&p.to_ascii_lowercase()) {
                Some(v.to_string())
            } else {
                Some(format!("{p} {v}"))
            }
        }
        (None, Some(v)) => Some(v.to_string()),
        (Some(p), None) => Some(p.to_string()),
        (None, None) => None,
    }
}

fn normalize_tenant_id(raw: Option<&str>) -> String {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_TENANT_ID)
        .to_string()
}

/// Unwrap one record value (supporting either a direct JSON object or a Vector wrapper whose
/// `message` field contains stringified JSON).
fn unwrap_record_object(val: &JsonValue) -> Option<Map<String, JsonValue>> {
    match val {
        JsonValue::Object(map) => {
            if let Some(JsonValue::String(msg)) = map.get("message") {
                if msg.trim_start().starts_with('{') {
                    if let Ok(JsonValue::Object(mut inner)) =
                        serde_json::from_str::<JsonValue>(msg)
                    {
                        // Preserve outer routing metadata (`table`, `fdr_table`, `observed_at_ms`, `tenant_id`).
                        for k in [
                            "table",
                            "fdr_table",
                            "_fdr_table",
                            "lookup_table",
                            "observed_at_ms",
                            "tenant_id",
                            "timestamp",
                        ] {
                            if !inner.contains_key(k) {
                                if let Some(v) = map.get(k) {
                                    inner.insert(k.to_string(), v.clone());
                                }
                            }
                        }
                        return Some(inner);
                    }
                }
            }
            Some(map.clone())
        }
        JsonValue::String(raw) if raw.trim_start().starts_with('{') => {
            match serde_json::from_str::<JsonValue>(raw).ok()? {
                JsonValue::Object(map) => Some(map),
                _ => None,
            }
        }
        _ => None,
    }
}

struct BoundedRecordsVec(Vec<JsonValue>);

impl<'de> serde::Deserialize<'de> for BoundedRecordsVec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct SeqVisitor;
        impl<'de> serde::de::Visitor<'de> for SeqVisitor {
            type Value = BoundedRecordsVec;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(
                    f,
                    "a JSON array of at most {MAX_FDR_LOOKUPS_RECORDS_PER_BATCH} records"
                )
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let hint = seq
                    .size_hint()
                    .unwrap_or(0)
                    .min(MAX_FDR_LOOKUPS_RECORDS_PER_BATCH.min(4_096));
                let mut out = Vec::with_capacity(hint);
                while let Some(elem) = seq.next_element::<JsonValue>()? {
                    if out.len() >= MAX_FDR_LOOKUPS_RECORDS_PER_BATCH {
                        return Err(serde::de::Error::custom(format!(
                            "FDR lookups batch record count exceeds cap {MAX_FDR_LOOKUPS_RECORDS_PER_BATCH}"
                        )));
                    }
                    out.push(elem);
                }
                Ok(BoundedRecordsVec(out))
            }
        }
        deserializer.deserialize_seq(SeqVisitor)
    }
}

struct BoundedFdrLookupsPayload {
    batch_id: Option<String>,
    tenant_id: Option<String>,
    table: Option<String>,
    observed_at_ms: Option<i64>,
    records: Vec<JsonValue>,
}

impl<'de> serde::Deserialize<'de> for BoundedFdrLookupsPayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RootVisitor;
        impl<'de> serde::de::Visitor<'de> for RootVisitor {
            type Value = BoundedFdrLookupsPayload;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON array or envelope/record object")
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let hint = seq
                    .size_hint()
                    .unwrap_or(0)
                    .min(MAX_FDR_LOOKUPS_RECORDS_PER_BATCH.min(4_096));
                let mut records = Vec::with_capacity(hint);
                while let Some(elem) = seq.next_element::<JsonValue>()? {
                    if records.len() >= MAX_FDR_LOOKUPS_RECORDS_PER_BATCH {
                        return Err(serde::de::Error::custom(format!(
                            "FDR lookups batch record count exceeds cap {MAX_FDR_LOOKUPS_RECORDS_PER_BATCH}"
                        )));
                    }
                    records.push(elem);
                }
                Ok(BoundedFdrLookupsPayload {
                    batch_id: None,
                    tenant_id: None,
                    table: None,
                    observed_at_ms: None,
                    records,
                })
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut records: Option<Vec<JsonValue>> = None;
                let mut obj = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if key == "records" {
                        let bounded: BoundedRecordsVec = map.next_value()?;
                        records = Some(bounded.0);
                    } else {
                        let val: JsonValue = map.next_value()?;
                        obj.insert(key, val);
                    }
                }
                if let Some(recs) = records {
                    let batch_id = obj
                        .get("batch_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let tenant_id = obj
                        .get("tenant_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let table = obj
                        .get("table")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let observed_at_ms = obj.get("observed_at_ms").and_then(JsonValue::as_i64);
                    Ok(BoundedFdrLookupsPayload {
                        batch_id,
                        tenant_id,
                        table,
                        observed_at_ms,
                        records: recs,
                    })
                } else {
                    Ok(BoundedFdrLookupsPayload {
                        batch_id: None,
                        tenant_id: None,
                        table: None,
                        observed_at_ms: None,
                        records: vec![JsonValue::Object(obj)],
                    })
                }
            }
        }
        deserializer.deserialize_any(RootVisitor)
    }
}

/// Parse a raw JSON (or NDJSON) FDR lookups HTTP payload into a normalized, content-hashed
/// [`ParsedFdrLookupsBatch`] containing an `OCSFIDL1`-ready [`SegmentIdentitySidecar`].
///
/// Accepts:
/// - Bare JSON array (`[ {...}, ... ]`, Vector `http` sink with `encoding.codec = "json"`),
/// - Envelope JSON object (`{ batch_id, tenant_id, table, observed_at_ms, records: [...] }`), or
/// - Single lookup JSON object (`{ "aid": "...", ... }`).
pub fn parse_fdr_lookups_payload(
    raw_bytes: &[u8],
    header_tenant_id: Option<&str>,
    fallback_now_ms: i64,
) -> Result<ParsedFdrLookupsBatch> {
    if raw_bytes.len() > MAX_FDR_LOOKUPS_DECOMPRESSED_BYTES {
        bail!(
            "FDR lookups payload {} bytes exceeds cap {}",
            raw_bytes.len(),
            MAX_FDR_LOOKUPS_DECOMPRESSED_BYTES
        );
    }
    let trimmed = std::str::from_utf8(raw_bytes)
        .context("FDR lookups payload is not valid UTF-8")?
        .trim();
    if trimmed.is_empty() {
        bail!("FDR lookups payload is empty");
    }

    // P3-17: Enforce MAX_FDR_LOOKUPS_RECORDS_PER_BATCH during streaming deserialization so a
    // dense JSON array cannot allocate an unbounded Vec before the count check runs.
    let parsed_root: BoundedFdrLookupsPayload =
        serde_json::from_str(trimmed).context("parse FDR lookups JSON payload")?;
    let BoundedFdrLookupsPayload {
        batch_id,
        tenant_id: env_tenant,
        table: env_table_raw,
        observed_at_ms: env_observed_at_ms,
        records,
    } = parsed_root;

    let envelope_table = env_table_raw.as_deref().and_then(FdrLookupTable::parse);
    if env_table_raw.as_deref().is_some_and(|t| !t.trim().is_empty()) && envelope_table.is_none() {
        // Unsupported table (e.g. appinfo / sensorversion / osversion / notmanaged) -> safe empty no-op.
        let tenant_id = normalize_tenant_id(header_tenant_id.or(env_tenant.as_deref()));
        let batch_hash_16 = compute_batch_hash_16(
            &tenant_id,
            batch_id.as_deref(),
            &[],
            &[],
            &[],
        );
        return Ok(ParsedFdrLookupsBatch {
            tenant_id: tenant_id.clone(),
            batch_hash_16: batch_hash_16.clone(),
            table: env_table_raw,
            records_received: records.len(),
            records_parsed: 0,
            sidecar: SegmentIdentitySidecar {
                segment_id: format!("fdr_{batch_hash_16}"),
                tenant_id,
                min_event_time_ms: fallback_now_ms,
                max_event_time_ms: fallback_now_ms,
                source_type_names: BTreeMap::new(),
                sid_bindings: Vec::new(),
                sensor_bindings: Vec::new(),
                ip_intervals: Vec::new(),
            },
        });
    }

    // Header tenant overrides body tenant when provided (authenticated control-plane routing).
    let tenant_id = normalize_tenant_id(header_tenant_id.or(env_tenant.as_deref()));

    let mut source_type_names: BTreeMap<u16, String> = BTreeMap::new();
    let mut sid_bindings: Vec<IdentitySidObservation> = Vec::new();
    let mut sensor_bindings: Vec<IdentitySensorObservation> = Vec::new();
    let mut ip_intervals: Vec<IdentityIpIntervalObservation> = Vec::new();
    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;
    let mut records_parsed = 0usize;
    let mut detected_table: Option<FdrLookupTable> = envelope_table;

    for raw_rec in &records {
        let Some(obj) = unwrap_record_object(raw_rec) else {
            continue;
        };
        let Some(table) = infer_record_table(&obj, envelope_table) else {
            continue;
        };
        if detected_table.is_none() {
            detected_table = Some(table);
        }

        let observed_at_ms = resolve_observed_at_ms(&obj, env_observed_at_ms, fallback_now_ms);
        let source_name = table.source_name();
        let source_type_id = deterministic_source_type_id(source_name);
        let mut produced_any = false;

        match table {
            FdrLookupTable::AidMaster | FdrLookupTable::ManagedAssets => {
                let aid = first_nonempty_str(
                    &obj,
                    &["aid", "AgentId", "agent_id", "sensor_id", "device_uid"],
                );
                let hostname = first_nonempty_str(
                    &obj,
                    &[
                        "ComputerName",
                        "computer_name",
                        "hostname",
                        "Hostname",
                        "HostName",
                    ],
                );
                let domain = first_nonempty_str(
                    &obj,
                    &["MachineDomain", "machine_domain", "domain", "Domain"],
                );
                let explicit_fqdn = first_nonempty_str(&obj, &["fqdn", "FQDN"]);
                let os_name = build_os_name(&obj);
                let user = first_nonempty_str(&obj, &["UserName", "user_name", "user"]);

                if let (Some(sensor_id), Some(host)) = (aid, hostname) {
                    let fqdn = build_fqdn(host, domain, explicit_fqdn);
                    sensor_bindings.push(IdentitySensorObservation {
                        sensor_id: sensor_id.to_string(),
                        hostname: host.to_string(),
                        fqdn,
                        os_name,
                        source_type_id,
                        observed_at_ms,
                    });
                    produced_any = true;
                }

                if hostname.is_some() || user.is_some() {
                    let ips = extract_canonical_ips(&obj);
                    for ip in ips {
                        ip_intervals.push(IdentityIpIntervalObservation {
                            ip,
                            hostname: hostname.map(str::to_string),
                            user: user.map(str::to_string),
                            priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                            source_type_id,
                            valid_from_ms: observed_at_ms,
                            valid_to_ms: observed_at_ms,
                        });
                        produced_any = true;
                    }
                }
            }
            FdrLookupTable::UserInfo => {
                let sid = first_nonempty_str(
                    &obj,
                    &["UserSid_readable", "user_sid_readable", "UserSid", "sid", "SID"],
                );
                let upn = first_nonempty_str(
                    &obj,
                    &[
                        "UserPrincipal",
                        "user_principal",
                        "UserPrincipalName",
                        "upn",
                    ],
                );
                let email = first_nonempty_str(&obj, &["Email", "email", "Mail"]);
                let username = first_nonempty_str(
                    &obj,
                    &["UserName", "user_name", "username", "SamAccountName"],
                )
                .or_else(|| upn.and_then(|u| u.split('@').next()).filter(|s| !s.is_empty()));

                if let (Some(sid_str), Some(uname)) = (sid, username) {
                    sid_bindings.push(IdentitySidObservation {
                        sid: sid_str.to_string(),
                        username: uname.to_string(),
                        upn: upn.map(str::to_string),
                        email: email.map(str::to_string),
                        source_type_id,
                        observed_at_ms,
                    });
                    produced_any = true;
                }
            }
        }

        if produced_any {
            source_type_names
                .entry(source_type_id)
                .or_insert_with(|| source_name.to_string());
            min_ts = min_ts.min(observed_at_ms);
            max_ts = max_ts.max(observed_at_ms);
            records_parsed += 1;
        }
    }

    if min_ts == i64::MAX {
        min_ts = fallback_now_ms;
        max_ts = fallback_now_ms;
    }

    let batch_hash_16 = compute_batch_hash_16(
        &tenant_id,
        batch_id.as_deref(),
        &sid_bindings,
        &sensor_bindings,
        &ip_intervals,
    );
    let sidecar = SegmentIdentitySidecar {
        segment_id: format!("fdr_{batch_hash_16}"),
        tenant_id: tenant_id.clone(),
        min_event_time_ms: min_ts,
        max_event_time_ms: max_ts,
        source_type_names,
        sid_bindings,
        sensor_bindings,
        ip_intervals,
    };

    Ok(ParsedFdrLookupsBatch {
        tenant_id,
        batch_hash_16,
        table: detected_table
            .map(|t| t.as_str().to_string())
            .or(env_table_raw),
        records_received: records.len(),
        records_parsed,
        sidecar,
    })
}

fn compute_batch_hash_16(
    tenant_id: &str,
    batch_id: Option<&str>,
    sids: &[IdentitySidObservation],
    sensors: &[IdentitySensorObservation],
    ips: &[IdentityIpIntervalObservation],
) -> String {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"NANO-FDR-LOOKUPS-V1\0");
    hasher.update(&(tenant_id.len() as u32).to_le_bytes());
    hasher.update(tenant_id.as_bytes());

    if let Some(bid) = batch_id.map(str::trim).filter(|s| !s.is_empty()) {
        hasher.update(&[1u8]);
        hasher.update(&(bid.len() as u32).to_le_bytes());
        hasher.update(bid.as_bytes());
    } else {
        hasher.update(&[0u8]);
    }

    // Content-hash all normalized observations in deterministic order for idempotent retries
    // (including `email` on SID observations — P3-17).
    let mut sid_keys: Vec<(&str, &str, Option<&str>, Option<&str>, u16, i64)> = sids
        .iter()
        .map(|s| {
            (
                s.sid.as_str(),
                s.username.as_str(),
                s.upn.as_deref(),
                s.email.as_deref(),
                s.source_type_id,
                s.observed_at_ms,
            )
        })
        .collect();
    sid_keys.sort_unstable();
    hasher.update(&(sid_keys.len() as u64).to_le_bytes());
    for (sid, user, upn, email, src, ts) in sid_keys {
        hasher.update(&(sid.len() as u32).to_le_bytes());
        hasher.update(sid.as_bytes());
        hasher.update(&(user.len() as u32).to_le_bytes());
        hasher.update(user.as_bytes());
        if let Some(u) = upn {
            hasher.update(&[1u8]);
            hasher.update(&(u.len() as u32).to_le_bytes());
            hasher.update(u.as_bytes());
        } else {
            hasher.update(&[0u8]);
        }
        if let Some(em) = email {
            hasher.update(&[1u8]);
            hasher.update(&(em.len() as u32).to_le_bytes());
            hasher.update(em.as_bytes());
        } else {
            hasher.update(&[0u8]);
        }
        hasher.update(&src.to_le_bytes());
        hasher.update(&ts.to_le_bytes());
    }

    let mut sensor_keys: Vec<(&str, &str, Option<&str>, Option<&str>, u16, i64)> = sensors
        .iter()
        .map(|s| {
            (
                s.sensor_id.as_str(),
                s.hostname.as_str(),
                s.fqdn.as_deref(),
                s.os_name.as_deref(),
                s.source_type_id,
                s.observed_at_ms,
            )
        })
        .collect();
    sensor_keys.sort_unstable();
    hasher.update(&(sensor_keys.len() as u64).to_le_bytes());
    for (aid, host, fqdn, os, src, ts) in sensor_keys {
        hasher.update(&(aid.len() as u32).to_le_bytes());
        hasher.update(aid.as_bytes());
        hasher.update(&(host.len() as u32).to_le_bytes());
        hasher.update(host.as_bytes());
        if let Some(f) = fqdn {
            hasher.update(&[1u8]);
            hasher.update(&(f.len() as u32).to_le_bytes());
            hasher.update(f.as_bytes());
        } else {
            hasher.update(&[0u8]);
        }
        if let Some(o) = os {
            hasher.update(&[1u8]);
            hasher.update(&(o.len() as u32).to_le_bytes());
            hasher.update(o.as_bytes());
        } else {
            hasher.update(&[0u8]);
        }
        hasher.update(&src.to_le_bytes());
        hasher.update(&ts.to_le_bytes());
    }

    let mut ip_keys: Vec<(IpAddr, Option<&str>, Option<&str>, u8, u16, i64, i64)> = ips
        .iter()
        .map(|i| {
            (
                i.ip,
                i.hostname.as_deref(),
                i.user.as_deref(),
                i.priority,
                i.source_type_id,
                i.valid_from_ms,
                i.valid_to_ms,
            )
        })
        .collect();
    ip_keys.sort_unstable();
    hasher.update(&(ip_keys.len() as u64).to_le_bytes());
    for (ip, host, user, prio, src, from, to) in ip_keys {
        match ip {
            IpAddr::V4(v4) => {
                hasher.update(&[4u8]);
                hasher.update(&v4.octets());
            }
            IpAddr::V6(v6) => {
                hasher.update(&[6u8]);
                hasher.update(&v6.octets());
            }
        }
        if let Some(h) = host {
            hasher.update(&[1u8]);
            hasher.update(&(h.len() as u32).to_le_bytes());
            hasher.update(h.as_bytes());
        } else {
            hasher.update(&[0u8]);
        }
        if let Some(u) = user {
            hasher.update(&[1u8]);
            hasher.update(&(u.len() as u32).to_le_bytes());
            hasher.update(u.as_bytes());
        } else {
            hasher.update(&[0u8]);
        }
        hasher.update(&[prio]);
        hasher.update(&src.to_le_bytes());
        hasher.update(&from.to_le_bytes());
        hasher.update(&to.to_le_bytes());
    }

    let digest = hasher.finalize();
    hex_encode(&digest[..8])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::entity_directory::{
        decode_identity_sidecar_zstd, encode_identity_sidecar_zstd, EntityDirectoryBuilder,
        EntityIpLookupResult, DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
    };
    use serde_json::json;

    #[test]
    fn parses_envelope_aidmaster_managedassets_and_userinfo_and_folds_idempotently() {
        let now_ms: i64 = 1_797_200_000_000;

        // 1. Envelope batch for `aidmaster`
        let aid_body = serde_json::to_vec(&json!({
            "batch_id": "manifest-001",
            "tenant_id": "tenant-cs",
            "table": "aidmaster",
            "observed_at_ms": now_ms,
            "records": [
                {
                    "aid": "a1b2c3d4e5f60001",
                    "ComputerName": "FIN-LAPTOP-01",
                    "MachineDomain": "corp.example.com",
                    "OU": "OU=Finance,DC=corp,DC=example,DC=com",
                    "ProductTypeDesc": "Workstation",
                    "Version": "Windows 11",
                    "LocalAddressIP4": "10.50.1.25",
                    "aip": "198.51.100.10"
                }
            ]
        }))
        .unwrap();

        let parsed_aid = parse_fdr_lookups_payload(&aid_body, None, now_ms + 999).unwrap();
        assert_eq!(parsed_aid.tenant_id, "tenant-cs");
        assert_eq!(parsed_aid.batch_hash_16.len(), 16);
        assert_eq!(parsed_aid.records_received, 1);
        assert_eq!(parsed_aid.records_parsed, 1);
        assert_eq!(parsed_aid.sidecar.sensor_bindings.len(), 1);
        // P2-13: Only LocalAddressIP4 (10.50.1.25) is bound; public egress `aip` (198.51.100.10) is excluded!
        assert_eq!(parsed_aid.sidecar.ip_intervals.len(), 1);
        assert_eq!(
            parsed_aid.sidecar.ip_intervals[0].ip,
            "10.50.1.25".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parsed_aid.sidecar.sensor_bindings[0].fqdn.as_deref(),
            Some("FIN-LAPTOP-01.corp.example.com")
        );
        assert_eq!(
            parsed_aid.sidecar.sensor_bindings[0].os_name.as_deref(),
            Some("Workstation Windows 11")
        );

        // Deterministic hash across retries
        let parsed_aid_retry = parse_fdr_lookups_payload(&aid_body, None, now_ms + 999).unwrap();
        assert_eq!(parsed_aid.batch_hash_16, parsed_aid_retry.batch_hash_16);

        // Sidecar roundtrips through OCSFIDL1 with zero wire bump!
        let idl_bytes = encode_identity_sidecar_zstd(&parsed_aid.sidecar).unwrap();
        let decoded_idl = decode_identity_sidecar_zstd(&idl_bytes).unwrap();
        assert_eq!(decoded_idl, parsed_aid.sidecar);

        // 2. Bare JSON array from Vector `http` sink (`encoding.codec = "json"`) covering
        //    `managedassets` AND `userinfo`!
        let vector_array = serde_json::to_vec(&json!([
            {
                "table": "managedassets",
                "aid": "ffff000011112222",
                "ComputerName": "DC-01",
                "MachineDomain": "corp.example.com",
                "ProductTypeDesc": "Domain Controller",
                "Version": "Windows Server 2022",
                "LocalAddressIP4": "10.50.0.10",
                "observed_at_ms": now_ms - 60_000
            },
            {
                "table": "userinfo",
                "UserSid_readable": "S-1-5-21-111-222-333-1001",
                "UserName": "jdoe",
                "UserPrincipal": "jdoe@corp.example.com",
                "observed_at_ms": now_ms - 30_000
            }
        ]))
        .unwrap();

        let parsed_vec =
            parse_fdr_lookups_payload(&vector_array, Some("tenant-cs"), now_ms).unwrap();
        assert_eq!(parsed_vec.tenant_id, "tenant-cs");
        assert_eq!(parsed_vec.records_parsed, 2);
        assert_eq!(parsed_vec.sidecar.sensor_bindings.len(), 1);
        assert_eq!(parsed_vec.sidecar.ip_intervals.len(), 1);
        assert_eq!(parsed_vec.sidecar.sid_bindings.len(), 1);

        // Fold both sidecars into EntityDirectoryBuilder -> verify idempotency, sensor, SID, and
        // `identity_source == "fdr_aidmaster"` + gap-capped confidence!
        let mut builder = EntityDirectoryBuilder::new(30);
        builder.fold_sidecar(&parsed_aid.sidecar);
        builder.fold_sidecar(&parsed_vec.sidecar);
        let snap1 = builder.build_snapshot(now_ms + 1_000, 1, "r1".into());
        builder.clear_dirty();

        // Folding exact same sidecars again MUST be idempotent (`!builder.is_dirty()`)!
        builder.fold_sidecar(&parsed_aid.sidecar);
        builder.fold_sidecar(&parsed_vec.sidecar);
        assert!(
            !builder.is_dirty(),
            "re-folding identical FDR lookup sidecars must be idempotent"
        );

        let sensor = snap1
            .lookup_sensor("tenant-cs", "a1b2c3d4e5f60001")
            .expect("aidmaster sensor");
        assert_eq!(sensor.hostname, "FIN-LAPTOP-01");
        assert_eq!(sensor.fqdn.as_deref(), Some("FIN-LAPTOP-01.corp.example.com"));

        let sid = snap1
            .lookup_sid("tenant-cs", "S-1-5-21-111-222-333-1001")
            .expect("userinfo SID");
        assert_eq!(sid.username, "jdoe");
        assert_eq!(sid.upn.as_deref(), Some("jdoe@corp.example.com"));

        match snap1.lookup_ip_at(
            "tenant-cs",
            "10.50.1.25",
            now_ms + 2 * 60_000,
            DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
            None,
        ) {
            EntityIpLookupResult::Hit(lease) => {
                assert_eq!(lease.hostname.as_deref(), Some("FIN-LAPTOP-01"));
                assert_eq!(
                    lease.fqdn.as_deref(),
                    Some("FIN-LAPTOP-01.corp.example.com")
                );
                assert_eq!(lease.identity_source, "fdr_aidmaster");
                assert_eq!(lease.identity_confidence, "high");
                assert!(!lease.reassignment_suspected);
                assert_eq!(lease.identity_gap_secs, Some(120));
            }
            other => panic!("expected fdr_aidmaster Hit, got {other:?}"),
        }

        // Verify managedassets also stamps `FLAG_FDR_AIDMASTER` -> `identity_source == "fdr_aidmaster"`
        match snap1.lookup_ip_at(
            "tenant-cs",
            "10.50.0.10",
            now_ms + 10 * 60_000,
            DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
            None,
        ) {
            EntityIpLookupResult::Hit(lease) => {
                assert_eq!(lease.hostname.as_deref(), Some("DC-01"));
                assert_eq!(lease.identity_source, "fdr_aidmaster");
                assert_eq!(lease.identity_confidence, "medium");
                assert!(!lease.reassignment_suspected);
            }
            other => panic!("expected managedassets Hit, got {other:?}"),
        }
    }

    #[test]
    fn skips_unsupported_lookup_tables_safely() {
        let body = serde_json::to_vec(&json!({
            "table": "appinfo",
            "records": [{"AppName": "Chrome"}]
        }))
        .unwrap();
        let parsed = parse_fdr_lookups_payload(&body, Some("default"), 1_797_200_000_000).unwrap();
        assert_eq!(parsed.records_received, 1);
        assert_eq!(parsed.records_parsed, 0);
        assert!(parsed.sidecar.is_empty());
    }

    #[test]
    fn p2_13_p3_17_excludes_external_ip_clamps_future_skew_hashes_email_and_bounds_records() {
        let now_ms: i64 = 1_797_200_000_000;
        let far_future_ms = now_ms + 365 * 86_400_000i64;

        // 1. P2-13 + P3-17: ExternalIP/aip excluded; far-future timestamp clamped to now + 5m.
        let body = serde_json::to_vec(&json!([
            {
                "table": "aidmaster",
                "aid": "sensor-skew",
                "ComputerName": "WKSTN-SKEW",
                "LocalAddressIP4": "10.10.1.5",
                "aip": "203.0.113.99",
                "ExternalIP": "203.0.113.100",
                "Time": far_future_ms
            }
        ]))
        .unwrap();
        let parsed = parse_fdr_lookups_payload(&body, Some("default"), now_ms).unwrap();
        assert_eq!(parsed.sidecar.ip_intervals.len(), 1);
        assert_eq!(
            parsed.sidecar.ip_intervals[0].ip,
            "10.10.1.5".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parsed.sidecar.sensor_bindings[0].observed_at_ms,
            now_ms + MAX_FDR_LOOKUPS_FUTURE_SKEW_MS
        );
        assert_eq!(
            parsed.sidecar.ip_intervals[0].valid_to_ms,
            now_ms + MAX_FDR_LOOKUPS_FUTURE_SKEW_MS
        );

        // 2. P3-17: Distinct email produces distinct `batch_hash_16`.
        let u1 = serde_json::to_vec(&json!([{
            "table": "userinfo",
            "UserSid_readable": "S-1-5-21-1-2-3-500",
            "UserName": "alice",
            "Email": "alice@a.example",
            "observed_at_ms": now_ms
        }]))
        .unwrap();
        let u2 = serde_json::to_vec(&json!([{
            "table": "userinfo",
            "UserSid_readable": "S-1-5-21-1-2-3-500",
            "UserName": "alice",
            "Email": "alice@b.example",
            "observed_at_ms": now_ms
        }]))
        .unwrap();
        let p1 = parse_fdr_lookups_payload(&u1, Some("default"), now_ms).unwrap();
        let p2 = parse_fdr_lookups_payload(&u2, Some("default"), now_ms).unwrap();
        assert_ne!(
            p1.batch_hash_16, p2.batch_hash_16,
            "email must participate in batch content hash"
        );

        // 3. P3-17: Streaming deserializer rejects > MAX_FDR_LOOKUPS_RECORDS_PER_BATCH records
        //    for BOTH bare JSON arrays and envelope objects without allocating unbounded Vecs.
        let mut oversized_arr = String::with_capacity((MAX_FDR_LOOKUPS_RECORDS_PER_BATCH + 2) * 2 + 2);
        oversized_arr.push('[');
        for i in 0..=MAX_FDR_LOOKUPS_RECORDS_PER_BATCH {
            if i > 0 {
                oversized_arr.push(',');
            }
            oversized_arr.push('0');
        }
        oversized_arr.push(']');
        let err_arr = parse_fdr_lookups_payload(oversized_arr.as_bytes(), Some("default"), now_ms)
            .unwrap_err()
            .to_string();
        assert!(err_arr.contains("exceeds cap") || err_arr.contains("parse FDR lookups"), "{err_arr}");

        let oversized_env = format!("{{\"table\":\"aidmaster\",\"records\":{oversized_arr}}}");
        let err_env = parse_fdr_lookups_payload(oversized_env.as_bytes(), Some("default"), now_ms)
            .unwrap_err()
            .to_string();
        assert!(err_env.contains("exceeds cap") || err_env.contains("parse FDR lookups"), "{err_env}");
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! `ocsf-compat`: Bi-directional `1.8 / 1.9 / 1.10 <-> 2.0+` schema adapter.
//!
//! Resolves logical nPL field paths against `(segment.ocsf_version, segment.class_uid, source_type)`
//! without rewriting historical immutable segments. Supports:
//! - Direct bi-directional field path renames (`1.9 <-> 2.0`)
//! - Parser-provenance `1.9 unmapped.* <-> 2.0 core` promotions (Okta, Duo, Windows Event)
//! - Class-split `COALESCE` resolution (e.g. `4001` vs `4002` URL paths)
//! - Enum value normalization (`auth_factor.name <-> auth_factor.type_id`, status/disposition aliases)

use crate::storage::dremel::UNMAPPED_TAIL_COLUMN;
use crate::storage::MAX_PROMOTED_NON_UNMAPPED_COLS;
use crate::types::OcsfVersion;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Optional value transformation applied when reading a physical column into a logical field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueTransform {
    /// Pass the extracted string value through unchanged.
    Identity,
    /// Map a vendor factor name (e.g. `"OKTA_VERIFY_PUSH"`, `"Duo Push"`, `"totp"`) to an OCSF 2.0
    /// `auth_factor.type_id` string code (`"1"` = Push, `"2"` = SMS/Phone, `"3"` = OTP/TOTP,
    /// `"4"` = FIDO2/WebAuthn/Hardware, `"5"` = Email, `"99"` = Other).
    AuthFactorNameToTypeId,
    /// Map an OCSF 2.0 `auth_factor.type_id` numeric code back to a canonical factor label.
    AuthFactorTypeIdToName,
    /// Virtually derive ISO-3166 English country name from ISO-2 country code (`"US"` -> `"United States"`).
    IsoCountryCodeToName,
    /// Virtually derive ISO-3166 2-letter continent code from ISO-2 country code (`"US"` -> `"NA"`).
    IsoCountryCodeToContinentCode,
    /// Virtually derive continent name from ISO-2 country code (`"US"` -> `"North America"`).
    IsoCountryCodeToContinentName,
    /// Derive 2-letter continent code from full continent name (`"North America"` -> `"NA"`).
    ContinentNameToCode,
}

impl ValueTransform {
    /// Apply this transformation to a non-empty string value (`""` stays `""`).
    pub fn apply(self, raw: &str) -> String {
        if raw.is_empty() {
            return String::new();
        }
        match self {
            Self::Identity => raw.to_string(),
            Self::AuthFactorNameToTypeId => map_auth_factor_name_to_type_id(raw).to_string(),
            Self::AuthFactorTypeIdToName => map_auth_factor_type_id_to_name(raw).to_string(),
            Self::IsoCountryCodeToName => iso3166_country_name(raw).unwrap_or("").to_string(),
            Self::IsoCountryCodeToContinentCode => {
                iso3166_continent_code(raw).unwrap_or("").to_string()
            }
            Self::IsoCountryCodeToContinentName => {
                iso3166_continent_name(raw).unwrap_or("").to_string()
            }
            Self::ContinentNameToCode => map_continent_name_to_code(raw).to_string(),
        }
    }
}

/// One physical column candidate in priority order for `COALESCE` resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCandidate {
    /// Physical dotted path inside the segment (either shredded typed/text column or inside `unmapped_tail`).
    pub physical_path: String,
    /// True if this path starts with `unmapped.` and therefore may live in `unmapped_tail` when
    /// below the segment's shredding threshold (`<1%` and `<64` rows).
    pub may_be_in_unmapped_tail: bool,
    /// Optional value transform (e.g. vendor factor string -> `auth_factor.type_id`).
    pub transform: ValueTransform,
    /// Optional vendor provenance substring guard (lowercased, e.g. `"okta"`, `"duo"`, `"win"`).
    /// When `Some(vendor)` and the row's `source_type` is known, this candidate is prioritized for
    /// matching source types; if `source_type` is unavailable, candidates are coalesced in order.
    pub source_type_hint: Option<&'static str>,
}

/// Resolution plan for a single logical nPL field path against a target segment schema context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedField {
    /// Original logical path requested by the nPL query.
    pub logical_path: String,
    /// Ordered priority list of physical candidates to coalesce (first non-empty value wins).
    pub candidates: Vec<ResolvedCandidate>,
    /// True if the reader may need to inspect `unmapped_tail` when a shredded `unmapped.*` column
    /// is not present in the segment's column directory.
    pub needs_unmapped_tail: bool,
}

impl ResolvedField {
    /// All distinct physical column paths that might satisfy this logical field.
    pub fn physical_paths(&self) -> Vec<&str> {
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(self.candidates.len());
        for c in &self.candidates {
            if seen.insert(c.physical_path.as_str()) {
                out.push(c.physical_path.as_str());
            }
        }
        out
    }

    /// Resolve a value for one row using a lookup function over physical paths.
    ///
    /// First non-empty transformed candidate wins; returns `""` if all candidates are missing/empty.
    pub fn coalesce_with<F>(&self, row_source_type: Option<&str>, mut lookup: F) -> String
    where
        F: FnMut(&str) -> Option<String>,
    {
        let src_lower = row_source_type.map(|s| s.to_ascii_lowercase());

        // Pass 1: try candidates that explicitly match row_source_type first (prevents accidental
        // collision if two provenance paths ever co-existed on one record).
        if let Some(ref src) = src_lower {
            for c in &self.candidates {
                if let Some(hint) = c.source_type_hint {
                    if src.contains(hint) {
                        if let Some(val) = lookup(&c.physical_path) {
                            if !val.is_empty() {
                                let out = c.transform.apply(&val);
                                if !out.is_empty() {
                                    return out;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Pass 2: general priority-order coalesce across all candidates.
        for c in &self.candidates {
            if let (Some(ref src), Some(hint)) = (&src_lower, c.source_type_hint) {
                if !src.contains(hint) {
                    continue;
                }
            }
            if let Some(val) = lookup(&c.physical_path) {
                if !val.is_empty() {
                    let out = c.transform.apply(&val);
                    if !out.is_empty() {
                        return out;
                    }
                }
            }
        }

        // Pass 3: if source_type didn't match any hinted candidate (e.g. generic/unknown source_type
        // tag like "custom_idp"), fall back to checking hinted candidates anyway so data isn't lost.
        if src_lower.is_some() {
            for c in &self.candidates {
                if c.source_type_hint.is_some() {
                    if let Some(val) = lookup(&c.physical_path) {
                        if !val.is_empty() {
                            let out = c.transform.apply(&val);
                            if !out.is_empty() {
                                return out;
                            }
                        }
                    }
                }
            }
        }

        String::new()
    }
}

/// Direct bi-directional path rename table: `(v1_x_path, v2_0_path)`.
pub const DIRECT_RENAMES_1X_TO_20: &[(&str, &str)] = &[
    ("process.cmd_line", "process.command_line"),
    ("actor.process.cmd_line", "actor.process.command_line"),
    (
        "process.parent_process.cmd_line",
        "process.parent_process.command_line",
    ),
    ("http_request.url.url_string", "http_request.url.full_url"),
    ("url.url_string", "url.full_url"),
    ("device.hostname", "endpoint.host.name"),
    ("device.ip", "endpoint.host.ip"),
    ("device.uid", "endpoint.host.uid"),
    ("device.mac", "endpoint.host.mac"),
    ("device.type_id", "endpoint.host.type_id"),
    ("device.os.name", "endpoint.host.os.name"),
    ("device.location.country", "endpoint.host.location.country"),
    ("src_endpoint.ip", "network.src.ip"),
    ("src_endpoint.port", "network.src.port"),
    ("src_endpoint.hostname", "network.src.hostname"),
    ("src_endpoint.domain", "network.src.domain"),
    ("src_endpoint.uid", "network.src.uid"),
    ("src_endpoint.mac", "network.src.mac"),
    ("src_endpoint.svc_name", "network.src.svc_name"),
    ("src_endpoint.location.country", "network.src.location.country"),
    (
        "src_endpoint.autonomous_system.number",
        "network.src.autonomous_system.number",
    ),
    (
        "src_endpoint.autonomous_system.name",
        "network.src.autonomous_system.name",
    ),
    ("dst_endpoint.ip", "network.dst.ip"),
    ("dst_endpoint.port", "network.dst.port"),
    ("dst_endpoint.hostname", "network.dst.hostname"),
    ("dst_endpoint.domain", "network.dst.domain"),
    ("dst_endpoint.uid", "network.dst.uid"),
    ("dst_endpoint.mac", "network.dst.mac"),
    ("dst_endpoint.svc_name", "network.dst.svc_name"),
    ("dst_endpoint.location.country", "network.dst.location.country"),
    (
        "dst_endpoint.autonomous_system.number",
        "network.dst.autonomous_system.number",
    ),
    (
        "dst_endpoint.autonomous_system.name",
        "network.dst.autonomous_system.name",
    ),
    ("connection_info.protocol_name", "network.protocol_name"),
    ("connection_info.protocol_num", "network.protocol_num"),
    ("connection_info.direction_id", "network.direction_id"),
    ("traffic.bytes", "network.bytes"),
    ("traffic.bytes_in", "network.bytes_in"),
    ("traffic.bytes_out", "network.bytes_out"),
    ("traffic.packets", "network.packets"),
];

/// Parser-provenance promotion rules: `(source_type_substring, v1_x_unmapped_path, v2_0_core_path)`.
pub const PROVENANCE_PROMOTIONS: &[(&str, &str, &str)] = &[
    // Bundled OCSF parsers (`okta/parser.yaml`, `duo/parser.yaml`, `windows_event*/parser.yaml`)
    ("okta", "unmapped.factor", "auth_factor.name"),
    (
        "okta",
        "unmapped.debugContext.debugData.factor",
        "auth_factor.name",
    ),
    ("duo", "unmapped.factor", "auth_factor.name"),
    ("duo", "unmapped.auth_device.factor_type", "auth_factor.name"),
    (
        "win",
        "unmapped.ticket_encryption_type",
        "kerberos.ticket_encryption_type",
    ),
    (
        "win",
        "unmapped.TicketEncryptionType",
        "kerberos.ticket_encryption_type",
    ),
    (
        "kerberos",
        "unmapped.ticket_encryption_type",
        "kerberos.ticket_encryption_type",
    ),
    (
        "kerberos",
        "unmapped.TicketEncryptionType",
        "kerberos.ticket_encryption_type",
    ),
];

/// Targeted hunt string paths indexed by the segment's Trigram `BinaryFuse8` filter.
pub const TRIGRAM_INDEXED_PATHS: &[&str] = &[
    "process.cmd_line",
    "process.command_line",
    "actor.process.cmd_line",
    "actor.process.command_line",
    "process.parent_process.cmd_line",
    "process.parent_process.command_line",
    "file.path",
    "process.file.path",
    "http_request.url.url_string",
    "http_request.url.full_url",
    "url.url_string",
    "url.full_url",
    "query.hostname",
];

/// Stateless bi-directional OCSF compatibility adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct CompatAdapter;

impl CompatAdapter {
    /// Returns true if `version` uses OCSF 2.0+ layout.
    #[inline]
    pub fn is_v2(version: OcsfVersion) -> bool {
        matches!(version, OcsfVersion::V2_0)
    }

    /// Returns true if the logical path is a virtual ISO-3166 enrichment field or AS-domain alias
    /// resolved at query time (`0.00 B/ev` extra storage on disk!).
    pub fn is_virtual_enrichment_field(logical_path: &str) -> bool {
        matches!(
            logical_path,
            "enrichments.data.country_name" | "enrichments.data.continent_code"
        ) || logical_path.ends_with(".location.country_name")
            || logical_path.ends_with(".location.continent_code")
            || logical_path.ends_with(".location.continent")
            || logical_path.ends_with(".autonomous_system.as_domain")
            || logical_path.ends_with(".autonomous_system.domain")
    }

    /// Returns true if resolving `logical_path` may apply a non-identity `ValueTransform`
    /// (meaning `BinaryFuse8` token/exact-value pruning on the transformed string would risk false
    /// negatives and MUST fall back to `AlwaysScan`).
    pub fn is_transformed_field(logical_path: &str) -> bool {
        logical_path == "auth_factor.type_id"
            || logical_path == "enrichments.data.country_name"
            || logical_path == "enrichments.data.continent_code"
            || logical_path.ends_with(".location.country_name")
            || logical_path.ends_with(".location.continent_code")
            || logical_path.ends_with(".location.continent")
    }

    /// Returns true if the logical path (or any of its 1.9/2.0 equivalents) is covered by the
    /// segment's targeted trigram `BinaryFuse8` filter.
    pub fn is_trigram_indexed(logical_path: &str) -> bool {
        if TRIGRAM_INDEXED_PATHS.contains(&logical_path) {
            return true;
        }
        for &(v1, v2) in DIRECT_RENAMES_1X_TO_20 {
            if logical_path == v1 && TRIGRAM_INDEXED_PATHS.contains(&v2) {
                return true;
            }
            if logical_path == v2 && TRIGRAM_INDEXED_PATHS.contains(&v1) {
                return true;
            }
        }
        false
    }

    /// Returns `true` when `logical_path` is a bare vendor/unmapped field name that does NOT
    /// collide with any standard OCSF 1.9/1.10/2.0 attribute or object root, system/bookkeeping
    /// column, legacy UDM alias, RBA spill field, retired bare legacy name, virtual enrichment,
    /// prevalence/identity provenance column, or reserved namespace prefix (`unmapped.`, `ext.`,
    /// `event.`, `metadata.`, `metadata_`).
    ///
    /// Eligible bare names (e.g. `gcp_resource_type`, `jsonPayload.backendTargetProjectNumber`)
    /// resolve to `[logical_path, "unmapped." + logical_path]` so queries written without the
    /// `unmapped.` prefix match both shredded `unmapped.*` columns and sparse `unmapped_tail` JSON
    /// while leaving every standard OCSF field on its zero-overhead single-column fast path.
    pub fn is_bare_unmapped_fallback_eligible(logical_path: &str) -> bool {
        let path = logical_path.trim();
        if path.is_empty()
            || path.starts_with('_')
            || path.starts_with('.')
            || path.ends_with('.')
            || path.contains("..")
            || path.contains('[')
            || path.contains(']')
        {
            return false;
        }
        let first = path.as_bytes()[0];
        if !first.is_ascii_alphabetic() {
            return false;
        }
        if !path
            .bytes()
            .skip(1)
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'~')
        {
            return false;
        }

        let lower = path.to_ascii_lowercase();
        let root_lower = lower.split('.').next().unwrap_or(lower.as_str());

        if matches!(root_lower, "unmapped" | "ext" | "event" | "metadata")
            || lower.starts_with("metadata_")
        {
            return false;
        }

        if matches!(
            lower.as_str(),
            "timestamp"
                | "time"
                | "time_dt"
                | "id"
                | "source_type"
                | "source_type_id"
                | "sourcetype"
                | "class_uid"
                | "event_time_ms"
                | "ingest_time_ms"
                | "ocsf_version"
                | "time_bucket"
                | "detection_path"
                | "count"
                | "percent"
                | "first_seen"
                | "last_seen"
                | "risk_score"
                | "raw_risk_score"
                | "risk_entity"
                | "risk_level"
                | "risk_factors"
                | "vendor_risk_score"
                | "vendor_risk_level"
                | "host"
                | "hostname"
                | "src"
                | "dest"
                | "dest_domain"
                | "app"
                | "signature"
                | "source_ip"
                | "activity"
                | "trace_id"
                | "span_id"
                | "identity_source"
                | "identity_confidence"
                | "reassignment_suspected"
                | "identity_gap_secs"
                | "identity_candidates"
        ) || lower.starts_with("prevalence_")
            || lower.starts_with("src_identity_")
            || lower.starts_with("dest_identity_")
            || lower.starts_with("user_identity_")
            || lower.starts_with("host_identity_")
        {
            return false;
        }

        // OCSF 2.0 roots, CompatAdapter prefix pairs, and virtual enrichment fields.
        if matches!(
            root_lower,
            "src_endpoint"
                | "dst_endpoint"
                | "device"
                | "network"
                | "endpoint"
                | "auth_factor"
                | "kerberos"
        ) || Self::is_virtual_enrichment_field(&lower)
            || DIRECT_RENAMES_1X_TO_20
                .iter()
                .any(|&(v1, v2)| lower == v1 || lower == v2)
        {
            return false;
        }

        // Legacy UDM aliases mapped by Tier-0 / nano-ocsf search / ClickHouse OcsfProfile.
        if crate::detection::legacy_alias_to_ocsf(&lower).is_some()
            || crate::detection::legacy_alias_candidates(&lower, None).is_some()
            || matches!(
                lower.as_str(),
                "action"
                    | "answer"
                    | "auth_result"
                    | "auth_type"
                    | "bytes_in"
                    | "bytes_out"
                    | "category"
                    | "change_type"
                    | "cloud_account_id"
                    | "cloud_account_name"
                    | "cloud_provider"
                    | "cloud_region"
                    | "cloud_service"
                    | "command_line"
                    | "cve"
                    | "dest_host"
                    | "dest_hostname"
                    | "dest_ip"
                    | "dest_mac"
                    | "dest_port"
                    | "dest_user"
                    | "dest_address"
                    | "destination"
                    | "destination_ip"
                    | "destination_mac"
                    | "destination_port"
                    | "dns_answer"
                    | "dns_query"
                    | "dns_response"
                    | "domain"
                    | "duration"
                    | "enriched_dest_as_name"
                    | "enriched_dest_asn"
                    | "enriched_dest_continent"
                    | "enriched_dest_country"
                    | "enriched_dest_country_code"
                    | "enriched_dest_country_name"
                    | "enriched_dst_as_name"
                    | "enriched_dst_asn"
                    | "enriched_dst_country"
                    | "enriched_dst_country_name"
                    | "enriched_src_as_name"
                    | "enriched_src_asn"
                    | "enriched_src_continent"
                    | "enriched_src_country"
                    | "enriched_src_country_code"
                    | "enriched_src_country_name"
                    | "event_code"
                    | "event_id"
                    | "event_type"
                    | "eventid"
                    | "file_action"
                    | "file_hash"
                    | "file_name"
                    | "file_path"
                    | "filename"
                    | "filepath"
                    | "http_host"
                    | "http_method"
                    | "http_referrer"
                    | "http_response_code"
                    | "http_status"
                    | "http_status_code"
                    | "http_user_agent"
                    | "ioc_confidence"
                    | "ioc_dest_ip_confidence"
                    | "ioc_dest_ip_malware"
                    | "ioc_dest_ip_threat_type"
                    | "ioc_domain_confidence"
                    | "ioc_domain_malware"
                    | "ioc_domain_threat_type"
                    | "ioc_hash_confidence"
                    | "ioc_hash_malware"
                    | "ioc_hash_threat_type"
                    | "ioc_source"
                    | "ioc_src_ip_confidence"
                    | "ioc_src_ip_malware"
                    | "ioc_src_ip_threat_type"
                    | "ioc_tags"
                    | "ioc_url_confidence"
                    | "ioc_url_malware"
                    | "ioc_url_threat_type"
                    | "custom_dest_ip_tags"
                    | "custom_ioc_dest_ip_confidence"
                    | "custom_ioc_dest_ip_malware"
                    | "custom_ioc_dest_ip_threat_type"
                    | "custom_ioc_domain_confidence"
                    | "custom_ioc_domain_malware"
                    | "custom_ioc_domain_threat_type"
                    | "custom_ioc_hash_confidence"
                    | "custom_ioc_hash_malware"
                    | "custom_ioc_hash_threat_type"
                    | "custom_ioc_src_ip_confidence"
                    | "custom_ioc_src_ip_malware"
                    | "custom_ioc_src_ip_threat_type"
                    | "custom_ioc_url_confidence"
                    | "custom_ioc_url_malware"
                    | "custom_ioc_url_threat_type"
                    | "custom_src_ip_tags"
                    | "message_id"
                    | "method"
                    | "mfa_used"
                    | "outcome"
                    | "packets_in"
                    | "packets_out"
                    | "parent_command_line"
                    | "parent_process"
                    | "parent_process_guid"
                    | "parent_process_name"
                    | "parent_process_path"
                    | "process"
                    | "process_guid"
                    | "process_hash"
                    | "process_id"
                    | "process_name"
                    | "process_path"
                    | "protocol"
                    | "recipient"
                    | "referer"
                    | "referrer"
                    | "registry_key_name"
                    | "registry_path"
                    | "registry_value_data"
                    | "registry_value_name"
                    | "request_method"
                    | "resource_id"
                    | "resource_name"
                    | "resource_type"
                    | "resp_code"
                    | "response_code"
                    | "sender"
                    | "service_name"
                    | "session_id"
                    | "severity"
                    | "source_mac"
                    | "source_port"
                    | "src_address"
                    | "src_host"
                    | "src_hostname"
                    | "src_ip"
                    | "src_mac"
                    | "src_port"
                    | "src_user"
                    | "status"
                    | "status_code"
                    | "subject"
                    | "uri"
                    | "url_domain"
                    | "url_path"
                    | "user_agent"
                    | "user_domain"
                    | "user_id"
                    | "user_type"
                    | "useragent"
                    | "vendor"
                    | "vendor_product"
                    | "api_operation"
            )
        {
            return false;
        }

        // Standard OCSF 1.9 / 1.10 top-level attribute or object root (O(1) HashSet lookup).
        if ocsf_forge::OcsfContract::v1_10_0().has_top_level_attribute(root_lower)
            || ocsf_forge::OcsfContract::v1_9_0().has_top_level_attribute(root_lower)
        {
            return false;
        }

        true
    }

    /// Resolve a logical nPL field path against `(segment.ocsf_version, segment.class_uid, source_type)`.
    pub fn resolve_field(
        logical_path: &str,
        version: OcsfVersion,
        class_uid: u32,
        source_type: Option<&str>,
    ) -> ResolvedField {
        let is_v2 = Self::is_v2(version);
        let src_lower = source_type.map(|s| s.to_ascii_lowercase());
        let mut candidates: Vec<ResolvedCandidate> = Vec::new();

        let push_cand = |list: &mut Vec<ResolvedCandidate>,
                         path: &str,
                         transform: ValueTransform,
                         hint: Option<&'static str>| {
            if !list
                .iter()
                .any(|c| c.physical_path == path && c.transform == transform && c.source_type_hint == hint)
            {
                list.push(ResolvedCandidate {
                    physical_path: path.to_string(),
                    may_be_in_unmapped_tail: path.starts_with("unmapped."),
                    transform,
                    source_type_hint: hint,
                });
            }
        };

        // 1. Parser-provenance 1.9 unmapped.* <-> 2.0 core promotions.
        match logical_path {
            "auth_factor.name" => {
                if is_v2 {
                    push_cand(&mut candidates, "auth_factor.name", ValueTransform::Identity, None);
                    // Fallback in case a 2.0 segment still carried vendor unmapped data
                    Self::push_provenance_for_target(
                        &mut candidates,
                        "auth_factor.name",
                        src_lower.as_deref(),
                        ValueTransform::Identity,
                    );
                } else {
                    Self::push_provenance_for_target(
                        &mut candidates,
                        "auth_factor.name",
                        src_lower.as_deref(),
                        ValueTransform::Identity,
                    );
                    push_cand(&mut candidates, "auth_factor.name", ValueTransform::Identity, None);
                }
            }
            "auth_factor.type_id" => {
                if is_v2 {
                    push_cand(&mut candidates, "auth_factor.type_id", ValueTransform::Identity, None);
                    push_cand(
                        &mut candidates,
                        "auth_factor.name",
                        ValueTransform::AuthFactorNameToTypeId,
                        None,
                    );
                    Self::push_provenance_for_target(
                        &mut candidates,
                        "auth_factor.name",
                        src_lower.as_deref(),
                        ValueTransform::AuthFactorNameToTypeId,
                    );
                } else {
                    push_cand(&mut candidates, "auth_factor.type_id", ValueTransform::Identity, None);
                    Self::push_provenance_for_target(
                        &mut candidates,
                        "auth_factor.name",
                        src_lower.as_deref(),
                        ValueTransform::AuthFactorNameToTypeId,
                    );
                    push_cand(
                        &mut candidates,
                        "auth_factor.name",
                        ValueTransform::AuthFactorNameToTypeId,
                        None,
                    );
                }
            }
            "kerberos.ticket_encryption_type" => {
                if is_v2 {
                    push_cand(
                        &mut candidates,
                        "kerberos.ticket_encryption_type",
                        ValueTransform::Identity,
                        None,
                    );
                    Self::push_provenance_for_target(
                        &mut candidates,
                        "kerberos.ticket_encryption_type",
                        src_lower.as_deref(),
                        ValueTransform::Identity,
                    );
                } else {
                    Self::push_provenance_for_target(
                        &mut candidates,
                        "kerberos.ticket_encryption_type",
                        src_lower.as_deref(),
                        ValueTransform::Identity,
                    );
                    push_cand(
                        &mut candidates,
                        "kerberos.ticket_encryption_type",
                        ValueTransform::Identity,
                        None,
                    );
                }
            }
            // Reverse provenance: user writes 1.9/1.10 unmapped path against a 2.0 segment!
            "unmapped.factor"
            | "unmapped.debugContext.debugData.factor"
            | "unmapped.auth_device.factor_type" => {
                if is_v2 {
                    push_cand(&mut candidates, "auth_factor.name", ValueTransform::Identity, None);
                    push_cand(&mut candidates, logical_path, ValueTransform::Identity, None);
                } else {
                    push_cand(&mut candidates, logical_path, ValueTransform::Identity, None);
                    push_cand(&mut candidates, "auth_factor.name", ValueTransform::Identity, None);
                }
            }
            "unmapped.ticket_encryption_type" | "unmapped.TicketEncryptionType" => {
                if is_v2 {
                    push_cand(
                        &mut candidates,
                        "kerberos.ticket_encryption_type",
                        ValueTransform::Identity,
                        None,
                    );
                    push_cand(&mut candidates, logical_path, ValueTransform::Identity, None);
                } else {
                    push_cand(&mut candidates, logical_path, ValueTransform::Identity, None);
                    push_cand(
                        &mut candidates,
                        "kerberos.ticket_encryption_type",
                        ValueTransform::Identity,
                        None,
                    );
                }
            }
            // 2. Class-split COALESCE rules (4001 Network vs 4002 HTTP vs 4003 DNS).
            "url.hostname" | "http_request.url.hostname" => {
                match class_uid {
                    4002 => {
                        push_cand(&mut candidates, "http_request.url.hostname", ValueTransform::Identity, None);
                        push_cand(&mut candidates, "url.hostname", ValueTransform::Identity, None);
                    }
                    4001 => {
                        push_cand(&mut candidates, "url.hostname", ValueTransform::Identity, None);
                        push_cand(&mut candidates, "http_request.url.hostname", ValueTransform::Identity, None);
                    }
                    4003 => {
                        push_cand(&mut candidates, "query.hostname", ValueTransform::Identity, None);
                        push_cand(&mut candidates, "url.hostname", ValueTransform::Identity, None);
                        push_cand(&mut candidates, "http_request.url.hostname", ValueTransform::Identity, None);
                    }
                    _ => {
                        push_cand(&mut candidates, logical_path, ValueTransform::Identity, None);
                        let alt = if logical_path == "url.hostname" {
                            "http_request.url.hostname"
                        } else {
                            "url.hostname"
                        };
                        push_cand(&mut candidates, alt, ValueTransform::Identity, None);
                    }
                }
            }
            "http_request.url.url_string"
            | "http_request.url.full_url"
            | "url.url_string"
            | "url.full_url" => {
                let (http_primary, http_alt, net_primary, net_alt) = if is_v2 {
                    (
                        "http_request.url.full_url",
                        "http_request.url.url_string",
                        "url.full_url",
                        "url.url_string",
                    )
                } else {
                    (
                        "http_request.url.url_string",
                        "http_request.url.full_url",
                        "url.url_string",
                        "url.full_url",
                    )
                };
                if class_uid == 4001 || (class_uid == 0 && logical_path.starts_with("url.")) {
                    push_cand(&mut candidates, net_primary, ValueTransform::Identity, None);
                    push_cand(&mut candidates, http_primary, ValueTransform::Identity, None);
                    push_cand(&mut candidates, net_alt, ValueTransform::Identity, None);
                    push_cand(&mut candidates, http_alt, ValueTransform::Identity, None);
                } else {
                    push_cand(&mut candidates, http_primary, ValueTransform::Identity, None);
                    push_cand(&mut candidates, net_primary, ValueTransform::Identity, None);
                    push_cand(&mut candidates, http_alt, ValueTransform::Identity, None);
                    push_cand(&mut candidates, net_alt, ValueTransform::Identity, None);
                }
            }
            // 2b. Zero-bloat ISO-3166 virtual enrichment fields (`0.00 B/ev` extra on disk!)
            "enrichments.data.country_name" => {
                push_cand(&mut candidates, "enrichments.data.country_name", ValueTransform::Identity, None);
                push_cand(&mut candidates, "enrichments.data.country", ValueTransform::IsoCountryCodeToName, None);
                push_cand(&mut candidates, "enrichments.data.country_code", ValueTransform::IsoCountryCodeToName, None);
                let eps = if is_v2 {
                    [
                        "network.src.location.country",
                        "network.dst.location.country",
                        "src_endpoint.location.country",
                        "dst_endpoint.location.country",
                        "device.location.country",
                    ]
                } else {
                    [
                        "src_endpoint.location.country",
                        "dst_endpoint.location.country",
                        "device.location.country",
                        "network.src.location.country",
                        "network.dst.location.country",
                    ]
                };
                for ep in eps {
                    push_cand(&mut candidates, ep, ValueTransform::IsoCountryCodeToName, None);
                }
            }
            "enrichments.data.continent_code" => {
                push_cand(&mut candidates, "enrichments.data.continent_code", ValueTransform::Identity, None);
                push_cand(&mut candidates, "enrichments.data.country", ValueTransform::IsoCountryCodeToContinentCode, None);
                push_cand(&mut candidates, "enrichments.data.country_code", ValueTransform::IsoCountryCodeToContinentCode, None);
                push_cand(&mut candidates, "enrichments.data.continent", ValueTransform::ContinentNameToCode, None);
                let eps = if is_v2 {
                    [
                        ("network.src.location.country", "network.src.location.continent"),
                        ("network.dst.location.country", "network.dst.location.continent"),
                        ("src_endpoint.location.country", "src_endpoint.location.continent"),
                        ("dst_endpoint.location.country", "dst_endpoint.location.continent"),
                        ("device.location.country", "device.location.continent"),
                    ]
                } else {
                    [
                        ("src_endpoint.location.country", "src_endpoint.location.continent"),
                        ("dst_endpoint.location.country", "dst_endpoint.location.continent"),
                        ("device.location.country", "device.location.continent"),
                        ("network.src.location.country", "network.src.location.continent"),
                        ("network.dst.location.country", "network.dst.location.continent"),
                    ]
                };
                for (c_path, cont_path) in eps {
                    push_cand(&mut candidates, c_path, ValueTransform::IsoCountryCodeToContinentCode, None);
                    push_cand(&mut candidates, cont_path, ValueTransform::ContinentNameToCode, None);
                }
            }
            // 3. Virtual endpoint location fields, AS-domain aliases, direct 1.9 <-> 2.0 renames, pass-through.
            _ => {
                if let Some(prefix) = logical_path.strip_suffix(".location.country_name") {
                    for p in ordered_endpoint_prefixes(prefix, is_v2) {
                        push_cand(
                            &mut candidates,
                            &format!("{p}.location.country_name"),
                            ValueTransform::Identity,
                            None,
                        );
                        push_cand(
                            &mut candidates,
                            &format!("{p}.location.country"),
                            ValueTransform::IsoCountryCodeToName,
                            None,
                        );
                    }
                } else if let Some(prefix) = logical_path.strip_suffix(".location.continent_code") {
                    for p in ordered_endpoint_prefixes(prefix, is_v2) {
                        push_cand(
                            &mut candidates,
                            &format!("{p}.location.continent_code"),
                            ValueTransform::Identity,
                            None,
                        );
                        push_cand(
                            &mut candidates,
                            &format!("{p}.location.country"),
                            ValueTransform::IsoCountryCodeToContinentCode,
                            None,
                        );
                        push_cand(
                            &mut candidates,
                            &format!("{p}.location.continent"),
                            ValueTransform::ContinentNameToCode,
                            None,
                        );
                    }
                } else if let Some(prefix) = logical_path.strip_suffix(".location.continent") {
                    for p in ordered_endpoint_prefixes(prefix, is_v2) {
                        push_cand(
                            &mut candidates,
                            &format!("{p}.location.continent"),
                            ValueTransform::Identity,
                            None,
                        );
                        push_cand(
                            &mut candidates,
                            &format!("{p}.location.country"),
                            ValueTransform::IsoCountryCodeToContinentName,
                            None,
                        );
                    }
                } else if let Some(prefix) = logical_path.strip_suffix(".autonomous_system.as_domain") {
                    for p in ordered_endpoint_prefixes(prefix, is_v2) {
                        push_cand(
                            &mut candidates,
                            &format!("{p}.autonomous_system.as_domain"),
                            ValueTransform::Identity,
                            None,
                        );
                        push_cand(
                            &mut candidates,
                            &format!("{p}.autonomous_system.domain"),
                            ValueTransform::Identity,
                            None,
                        );
                    }
                } else if let Some(prefix) = logical_path.strip_suffix(".autonomous_system.domain") {
                    for p in ordered_endpoint_prefixes(prefix, is_v2) {
                        push_cand(
                            &mut candidates,
                            &format!("{p}.autonomous_system.domain"),
                            ValueTransform::Identity,
                            None,
                        );
                        push_cand(
                            &mut candidates,
                            &format!("{p}.autonomous_system.as_domain"),
                            ValueTransform::Identity,
                            None,
                        );
                    }
                } else if matches!(
                    logical_path,
                    "device.hostname" | "endpoint.host.name" | "endpoint.host.hostname"
                ) {
                    if is_v2 {
                        push_cand(&mut candidates, "endpoint.host.name", ValueTransform::Identity, None);
                        push_cand(&mut candidates, "endpoint.host.hostname", ValueTransform::Identity, None);
                        push_cand(&mut candidates, "device.hostname", ValueTransform::Identity, None);
                    } else {
                        push_cand(&mut candidates, "device.hostname", ValueTransform::Identity, None);
                        push_cand(&mut candidates, "endpoint.host.name", ValueTransform::Identity, None);
                        push_cand(&mut candidates, "endpoint.host.hostname", ValueTransform::Identity, None);
                    }
                } else {
                    let mut matched_rename = false;
                    for &(v1, v2) in DIRECT_RENAMES_1X_TO_20 {
                        if logical_path == v1 || logical_path == v2 {
                            matched_rename = true;
                            if is_v2 {
                                push_cand(&mut candidates, v2, ValueTransform::Identity, None);
                                push_cand(&mut candidates, v1, ValueTransform::Identity, None);
                            } else {
                                push_cand(&mut candidates, v1, ValueTransform::Identity, None);
                                push_cand(&mut candidates, v2, ValueTransform::Identity, None);
                            }
                            break;
                        }
                    }
                    if !matched_rename {
                        // Mirror `canonical_column_name` prefix rewrites so any normalized
                        // OCSF 2.0 column (`network.src.*`, `network.dst.*`, `endpoint.host.*`)
                        // resolves bidirectionally against both 1.x and 2.0 segments.
                        let prefix_pair = logical_path
                            .strip_prefix("src_endpoint.")
                            .map(|rest| (logical_path.to_string(), format!("network.src.{rest}")))
                            .or_else(|| {
                                logical_path
                                    .strip_prefix("network.src.")
                                    .map(|rest| (format!("src_endpoint.{rest}"), logical_path.to_string()))
                            })
                            .or_else(|| {
                                logical_path
                                    .strip_prefix("dst_endpoint.")
                                    .map(|rest| (logical_path.to_string(), format!("network.dst.{rest}")))
                            })
                            .or_else(|| {
                                logical_path
                                    .strip_prefix("network.dst.")
                                    .map(|rest| (format!("dst_endpoint.{rest}"), logical_path.to_string()))
                            })
                            .or_else(|| {
                                logical_path
                                    .strip_prefix("device.")
                                    .map(|rest| (logical_path.to_string(), format!("endpoint.host.{rest}")))
                            })
                            .or_else(|| {
                                logical_path
                                    .strip_prefix("endpoint.host.")
                                    .map(|rest| (format!("device.{rest}"), logical_path.to_string()))
                            });
                        if let Some((v1_p, v2_p)) = prefix_pair {
                            if is_v2 {
                                push_cand(&mut candidates, &v2_p, ValueTransform::Identity, None);
                                push_cand(&mut candidates, &v1_p, ValueTransform::Identity, None);
                            } else {
                                push_cand(&mut candidates, &v1_p, ValueTransform::Identity, None);
                                push_cand(&mut candidates, &v2_p, ValueTransform::Identity, None);
                            }
                        } else {
                            push_cand(&mut candidates, logical_path, ValueTransform::Identity, None);
                            if Self::is_bare_unmapped_fallback_eligible(logical_path) {
                                let unmapped_path = format!("unmapped.{logical_path}");
                                push_cand(
                                    &mut candidates,
                                    &unmapped_path,
                                    ValueTransform::Identity,
                                    None,
                                );
                            } else if let Some(bare) = logical_path.strip_prefix("unmapped.") {
                                if Self::is_bare_unmapped_fallback_eligible(bare) {
                                    // Preserve parity with segments storing non-OCSF custom JSON
                                    // objects at the top level (e.g. `custom_nested.alpha.beta`)
                                    // after `map_udm_to_ocsf_field` normalizes bare vendor keys to
                                    // `unmapped.<bare>`. Colliding OCSF/UDM keys stay strictly
                                    // scoped to `unmapped.*`.
                                    push_cand(&mut candidates, bare, ValueTransform::Identity, None);
                                }
                            }
                        }
                    }
                }
            }
        }

        let needs_unmapped_tail = candidates.iter().any(|c| c.may_be_in_unmapped_tail);
        ResolvedField {
            logical_path: logical_path.to_string(),
            candidates,
            needs_unmapped_tail,
        }
    }

    fn push_provenance_for_target(
        candidates: &mut Vec<ResolvedCandidate>,
        target_v2_path: &str,
        src_lower: Option<&str>,
        transform: ValueTransform,
    ) {
        // If source_type matches a known vendor, put ONLY matching vendor rule(s) first.
        let mut added_specific = false;
        if let Some(src) = src_lower {
            for &(vendor, v1_unmapped, v2_core) in PROVENANCE_PROMOTIONS {
                if v2_core == target_v2_path && src.contains(vendor) {
                    if !candidates
                        .iter()
                        .any(|c| c.physical_path == v1_unmapped && c.transform == transform)
                    {
                        candidates.push(ResolvedCandidate {
                            physical_path: v1_unmapped.to_string(),
                            may_be_in_unmapped_tail: true,
                            transform,
                            source_type_hint: Some(vendor),
                        });
                    }
                    added_specific = true;
                }
            }
        }
        if !added_specific {
            for &(vendor, v1_unmapped, v2_core) in PROVENANCE_PROMOTIONS {
                if v2_core == target_v2_path
                    && !candidates
                        .iter()
                        .any(|c| c.physical_path == v1_unmapped && c.transform == transform)
                {
                    candidates.push(ResolvedCandidate {
                        physical_path: v1_unmapped.to_string(),
                        may_be_in_unmapped_tail: true,
                        transform,
                        source_type_hint: Some(vendor),
                    });
                }
            }
        }
    }

    /// Conservative promoted non-`unmapped` column count floor (`512 - 32 = 480`) above which a
    /// segment/stripe with `unmapped_tail` may hold spilled `#513+` root columns inside
    /// `unmapped_tail["__spilled_root__"]` (unified across segment, stripe, and slice checks — Fable P2).
    const SPILLED_ROOT_DETECTION_FLOOR: usize = MAX_PROMOTED_NON_UNMAPPED_COLS.saturating_sub(32);

    /// Return `true` when a segment's available schema indicates it reached the
    /// `MAX_PROMOTED_NON_UNMAPPED_COLS` (`512`) promotion cap and therefore may hold spilled
    /// `#513+` non-`unmapped` root columns inside `unmapped_tail["__spilled_root__"]`.
    ///
    /// Uses a conservative floor (`MAX_PROMOTED_NON_UNMAPPED_COLS - 32 = 480`) to account for
    /// writer-elided system columns (`class_uid`, `metadata.uid`, `message`, `raw_data`) while
    /// preserving 0-I/O header-level segment pruning on all normal OCSF segments (< 480 columns).
    pub fn segment_may_have_spilled_root_columns(
        available_columns: &HashSet<String>,
        available_array_count: usize,
    ) -> bool {
        if !available_columns.contains(UNMAPPED_TAIL_COLUMN) {
            return false;
        }
        let promoted_non_unmapped = available_columns
            .iter()
            .filter(|c| {
                !c.starts_with('_')
                    && c.as_str() != UNMAPPED_TAIL_COLUMN
                    && !c.starts_with("unmapped.")
            })
            .count();
        promoted_non_unmapped.saturating_add(available_array_count)
            >= Self::SPILLED_ROOT_DETECTION_FLOOR
    }

    /// Compute the exact minimal set of physical column paths to read from a segment (plus whether
    /// `unmapped_tail` must also be read).
    ///
    /// If `available_columns` is provided (from the segment header's column directory), only columns
    /// that physically exist in the segment are returned — avoiding wasted I/O on non-existent fallback
    /// columns, and setting `needs_unmapped_tail = true` ONLY when an `unmapped.*` candidate is NOT
    /// present as a shredded column (or the segment hit the `512`-column promotion cap and may hold
    /// spilled `#513+` root columns inside `unmapped_tail["__spilled_root__"]`)!
    pub fn physical_columns_for_segment(
        logical_paths: &[String],
        version: OcsfVersion,
        class_uid: u32,
        source_type: Option<&str>,
        available_columns: Option<&HashSet<String>>,
    ) -> (Vec<String>, bool) {
        Self::physical_columns_for_segment_with_arrays(
            logical_paths,
            version,
            class_uid,
            source_type,
            available_columns,
            0,
        )
    }

    /// Like [`Self::physical_columns_for_segment`], also incorporating the segment's Dremel array
    /// column count when checking whether non-`unmapped` columns may have spilled past `#512` into
    /// `unmapped_tail["__spilled_root__"]`.
    pub fn physical_columns_for_segment_with_arrays(
        logical_paths: &[String],
        version: OcsfVersion,
        class_uid: u32,
        source_type: Option<&str>,
        available_columns: Option<&HashSet<String>>,
        available_array_count: usize,
    ) -> (Vec<String>, bool) {
        let mut cols = BTreeSet::new();
        let mut needs_unmapped_tail = false;
        let may_have_spilled_root = available_columns
            .map(|avail| Self::segment_may_have_spilled_root_columns(avail, available_array_count))
            .unwrap_or(false);

        for lp in logical_paths {
            let resolved = Self::resolve_field(lp, version, class_uid, source_type);
            let mut found_in_avail = false;
            for cand in &resolved.candidates {
                match available_columns {
                    Some(avail) => {
                        if avail.contains(&cand.physical_path) {
                            cols.insert(cand.physical_path.clone());
                            found_in_avail = true;
                        }
                        if let Some((parent, _)) =
                            find_json_string_parent_col(&cand.physical_path, |p| {
                                avail.contains(p)
                            })
                        {
                            cols.insert(parent);
                            found_in_avail = true;
                        }
                        if !avail.contains(&cand.physical_path) && cand.may_be_in_unmapped_tail {
                            needs_unmapped_tail = true;
                        }
                    }
                    None => {
                        cols.insert(cand.physical_path.clone());
                        if cand.may_be_in_unmapped_tail {
                            needs_unmapped_tail = true;
                        }
                    }
                }
            }
            // Non-`unmapped` root columns spilled past `MAX_PROMOTED_NON_UNMAPPED_COLS` (#512)
            // live in `unmapped_tail["__spilled_root__"]`: keep `unmapped_tail` in projected
            // columns whenever a referenced column is absent from a spilled segment's promoted
            // schema (while preserving 0-I/O header pruning for normal < 512-column segments!).
            if !found_in_avail && may_have_spilled_root {
                needs_unmapped_tail = true;
            }
        }

        (cols.into_iter().collect(), needs_unmapped_tail)
    }

    /// Zero-allocation variant of [`Self::physical_columns_for_segment_with_arrays`] accepting a
    /// `BTreeMap<String, V>` (such as `StripeDirectory::columns`) directly without cloning every
    /// column key into a temporary `HashSet<String>` (`CP-8`).
    pub fn physical_columns_for_stripe_map<V>(
        logical_paths: &[String],
        version: OcsfVersion,
        class_uid: u32,
        source_type: Option<&str>,
        cols_map: &BTreeMap<String, V>,
        available_array_count: usize,
    ) -> (Vec<String>, bool) {
        let mut cols = BTreeSet::new();
        let mut needs_unmapped_tail = false;
        let non_unmapped_count = cols_map
            .keys()
            .filter(|c| {
                !c.starts_with('_')
                    && c.as_str() != UNMAPPED_TAIL_COLUMN
                    && !c.starts_with("unmapped.")
            })
            .count();
        let may_have_spilled_root = cols_map.contains_key(UNMAPPED_TAIL_COLUMN)
            && non_unmapped_count.saturating_add(available_array_count)
                >= Self::SPILLED_ROOT_DETECTION_FLOOR;

        for lp in logical_paths {
            let resolved = Self::resolve_field(lp, version, class_uid, source_type);
            let mut found_in_avail = false;
            for cand in &resolved.candidates {
                if cols_map.contains_key(&cand.physical_path) {
                    cols.insert(cand.physical_path.clone());
                    found_in_avail = true;
                }
                if let Some((parent, _)) =
                    find_json_string_parent_col(&cand.physical_path, |p| {
                        cols_map.contains_key(p)
                    })
                {
                    cols.insert(parent);
                    found_in_avail = true;
                }
                if !cols_map.contains_key(&cand.physical_path) && cand.may_be_in_unmapped_tail {
                    needs_unmapped_tail = true;
                }
            }
            if !found_in_avail && may_have_spilled_root {
                needs_unmapped_tail = true;
            }
        }
        (cols.into_iter().collect(), needs_unmapped_tail)
    }

    /// Zero-allocation variant accepting a `&[String]` scalar-column slice (`CP-8`).
    pub fn physical_columns_for_slice(
        logical_paths: &[String],
        version: OcsfVersion,
        class_uid: u32,
        source_type: Option<&str>,
        avail_slice: &[String],
        available_array_count: usize,
    ) -> (Vec<String>, bool) {
        let mut cols = BTreeSet::new();
        let mut needs_unmapped_tail = false;
        let has_tail = avail_slice.iter().any(|c| c == UNMAPPED_TAIL_COLUMN);
        let non_unmapped_count = avail_slice
            .iter()
            .filter(|c| {
                !c.starts_with('_')
                    && c.as_str() != UNMAPPED_TAIL_COLUMN
                    && !c.starts_with("unmapped.")
            })
            .count();
        let may_have_spilled_root = has_tail
            && non_unmapped_count.saturating_add(available_array_count)
                >= Self::SPILLED_ROOT_DETECTION_FLOOR;

        for lp in logical_paths {
            let resolved = Self::resolve_field(lp, version, class_uid, source_type);
            let mut found_in_avail = false;
            for cand in &resolved.candidates {
                if avail_slice.iter().any(|c| c == &cand.physical_path) {
                    cols.insert(cand.physical_path.clone());
                    found_in_avail = true;
                }
                if let Some((parent, _)) =
                    find_json_string_parent_col(&cand.physical_path, |p| {
                        avail_slice.iter().any(|c| c == p)
                    })
                {
                    cols.insert(parent);
                    found_in_avail = true;
                }
                if !avail_slice.iter().any(|c| c == &cand.physical_path)
                    && cand.may_be_in_unmapped_tail
                {
                    needs_unmapped_tail = true;
                }
            }
            if !found_in_avail && may_have_spilled_root {
                needs_unmapped_tail = true;
            }
        }
        (cols.into_iter().collect(), needs_unmapped_tail)
    }

    /// Extract all matching leaf values for a logical field path from a nested OCSF JSON payload
    /// using `ocsf-compat` resolution, transparently traversing JSON arrays of objects (e.g.
    /// `file.hashes.value`, `observables.value`, `enrichments.value`).
    pub fn extract_values_from_json(
        payload: &Value,
        logical_path: &str,
        version: OcsfVersion,
        class_uid: u32,
        source_type: Option<&str>,
    ) -> Vec<String> {
        let resolved = Self::resolve_field(logical_path, version, class_uid, source_type);
        let src_lower = source_type.map(|s| s.to_ascii_lowercase());

        let extract_for_cand = |c: &ResolvedCandidate| -> Option<Vec<String>> {
            let expand_prim_arr = c.may_be_in_unmapped_tail
                || c.physical_path == "unmapped"
                || c.physical_path.starts_with("ext.");
            let raw_vals = extract_json_leaf_strings(payload, &c.physical_path, expand_prim_arr);
            if raw_vals.is_empty() {
                return None;
            }
            let mut out = Vec::with_capacity(raw_vals.len());
            for raw in raw_vals {
                let transformed = c.transform.apply(&raw);
                if !transformed.is_empty() {
                    out.push(transformed);
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(out)
            }
        };

        if let Some(ref src) = src_lower {
            for c in &resolved.candidates {
                if let Some(hint) = c.source_type_hint {
                    if src.contains(hint) {
                        if let Some(vals) = extract_for_cand(c) {
                            return vals;
                        }
                    }
                }
            }
        }
        for c in &resolved.candidates {
            if let (Some(ref src), Some(hint)) = (&src_lower, c.source_type_hint) {
                if !src.contains(hint) {
                    continue;
                }
            }
            if let Some(vals) = extract_for_cand(c) {
                return vals;
            }
        }
        if src_lower.is_some() {
            for c in &resolved.candidates {
                if c.source_type_hint.is_some() {
                    if let Some(vals) = extract_for_cand(c) {
                        return vals;
                    }
                }
            }
        }
        Vec::new()
    }

    /// Extract a logical field value from a nested OCSF JSON payload using `ocsf-compat` resolution.
    ///
    /// Follows the canonical `npl-filter` value model: missing fields ALWAYS materialize as `""`.
    /// Dotted paths traversing JSON arrays of objects (e.g. `file.hashes.value`,
    /// `observables.value`, `enrichments.value`) return the single scalar value when 1 leaf
    /// matches, or a canonical JSON array string when multiple leaf elements match.
    pub fn extract_value_from_json(
        payload: &Value,
        logical_path: &str,
        version: OcsfVersion,
        class_uid: u32,
        source_type: Option<&str>,
    ) -> String {
        let resolved = Self::resolve_field(logical_path, version, class_uid, source_type);
        resolved.coalesce_with(source_type, |phys| {
            let mut non_null: Vec<String> = Vec::new();
            let mut saw_any = false;
            visit_json_path_values(payload, phys, &mut |v| {
                saw_any = true;
                if !v.is_null() {
                    let s = json_value_to_canonical_string(v);
                    if !s.is_empty() {
                        non_null.push(s);
                    }
                }
            });
            if !saw_any {
                return None;
            }
            match non_null.len() {
                0 => None,
                1 => Some(non_null.into_iter().next().unwrap()),
                _ => serde_json::to_string(&non_null).ok(),
            }
        })
    }

    /// Map a physical OCSF `2.0` column name back to its canonical `1.x` query-level column name
    /// so `SELECT *` across mixed `1.8/1.9/1.10/2.0` windows always exposes consistent canonical
    /// field names to downstream pipes, detection rules, and UI.
    pub fn canonical_column_name(physical: &str) -> Cow<'_, str> {
        for &(v1, v2) in DIRECT_RENAMES_1X_TO_20 {
            if physical == v2 {
                return Cow::Borrowed(v1);
            }
        }
        if let Some(rest) = physical.strip_prefix("network.src.") {
            return Cow::Owned(format!("src_endpoint.{rest}"));
        }
        if let Some(rest) = physical.strip_prefix("network.dst.") {
            return Cow::Owned(format!("dst_endpoint.{rest}"));
        }
        if let Some(rest) = physical.strip_prefix("endpoint.host.") {
            if rest == "name" {
                return Cow::Borrowed("device.hostname");
            }
            return Cow::Owned(format!("device.{rest}"));
        }
        Cow::Borrowed(physical)
    }

    /// Normalize a dotted alias to its canonical query-level field name for enum comparisons.
    pub fn normalize_enum_value(field: &str, value: &str) -> String {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return value.to_string();
        }
        match field {
            "status_id" => match trimmed.to_ascii_lowercase().as_str() {
                "success" | "succeeded" | "ok" => "1".to_string(),
                "failure" | "failed" | "fail" => "2".to_string(),
                _ => value.to_string(),
            },
            "disposition_id" => match trimmed.to_ascii_lowercase().as_str() {
                "allowed" | "allow" => "1".to_string(),
                "blocked" | "block" | "denied" | "deny" => "2".to_string(),
                _ => value.to_string(),
            },
            "action_id" => match trimmed.to_ascii_lowercase().as_str() {
                "allowed" | "allow" => "1".to_string(),
                "denied" | "deny" | "blocked" | "block" => "2".to_string(),
                _ => value.to_string(),
            },
            "severity_id" => match trimmed.to_ascii_lowercase().as_str() {
                "unknown" => "0".to_string(),
                "informational" | "info" => "1".to_string(),
                "low" => "2".to_string(),
                "medium" | "med" => "3".to_string(),
                "high" => "4".to_string(),
                "critical" | "crit" => "5".to_string(),
                "fatal" => "6".to_string(),
                "other" => "99".to_string(),
                _ => value.to_string(),
            },
            "auth_factor.type_id" => {
                if trimmed.chars().all(|c| c.is_ascii_digit()) {
                    trimmed.to_string()
                } else {
                    map_auth_factor_name_to_type_id(trimmed).to_string()
                }
            }
            _ => value.to_string(),
        }
    }
}

/// Map vendor MFA factor strings (Okta / Duo / generic) to OCSF 2.0 `auth_factor.type_id`.
pub fn map_auth_factor_name_to_type_id(name: &str) -> &'static str {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return "";
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return match trimmed {
            "1" => "1",
            "2" => "2",
            "3" => "3",
            "4" => "4",
            "5" => "5",
            _ => "99",
        };
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("push") {
        "1"
    } else if lower.contains("sms") || lower.contains("phone") || lower.contains("call") {
        "2"
    } else if lower.contains("totp")
        || lower.contains("otp")
        || lower.contains("passcode")
        || lower.contains("software_token")
    {
        "3"
    } else if lower.contains("fido")
        || lower.contains("webauthn")
        || lower.contains("u2f")
        || lower.contains("hardware")
        || lower.contains("security_key")
        || lower.contains("yubikey")
    {
        "4"
    } else if lower.contains("email") {
        "5"
    } else {
        "99"
    }
}

fn ordered_endpoint_prefixes<'a>(prefix: &'a str, is_v2: bool) -> Vec<&'a str> {
    let pair = match prefix {
        "src_endpoint" | "network.src" => Some(("src_endpoint", "network.src")),
        "dst_endpoint" | "network.dst" => Some(("dst_endpoint", "network.dst")),
        "device" | "endpoint.host" => Some(("device", "endpoint.host")),
        _ => None,
    };
    match pair {
        Some((v1, v2)) => {
            if is_v2 {
                vec![v2, v1]
            } else {
                vec![v1, v2]
            }
        }
        None => vec![prefix],
    }
}

/// Compact, zero-allocation static ISO-3166-1 alpha-2 table (`250` sorted entries: all 249 official
/// ISO-3166-1 alpha-2 codes plus user-assigned `XK` Kosovo emitted by IPinfo Lite).
/// Tuple layout: `(iso2_code, country_name, continent_name, continent_code)`.
pub const ISO_3166_ALPHA2: &[(&str, &str, &str, &str)] = &[
    ("AD", "Andorra", "Europe", "EU"),
    ("AE", "United Arab Emirates", "Asia", "AS"),
    ("AF", "Afghanistan", "Asia", "AS"),
    ("AG", "Antigua and Barbuda", "North America", "NA"),
    ("AI", "Anguilla", "North America", "NA"),
    ("AL", "Albania", "Europe", "EU"),
    ("AM", "Armenia", "Asia", "AS"),
    ("AO", "Angola", "Africa", "AF"),
    ("AQ", "Antarctica", "Antarctica", "AN"),
    ("AR", "Argentina", "South America", "SA"),
    ("AS", "American Samoa", "Oceania", "OC"),
    ("AT", "Austria", "Europe", "EU"),
    ("AU", "Australia", "Oceania", "OC"),
    ("AW", "Aruba", "North America", "NA"),
    ("AX", "Aland Islands", "Europe", "EU"),
    ("AZ", "Azerbaijan", "Asia", "AS"),
    ("BA", "Bosnia and Herzegovina", "Europe", "EU"),
    ("BB", "Barbados", "North America", "NA"),
    ("BD", "Bangladesh", "Asia", "AS"),
    ("BE", "Belgium", "Europe", "EU"),
    ("BF", "Burkina Faso", "Africa", "AF"),
    ("BG", "Bulgaria", "Europe", "EU"),
    ("BH", "Bahrain", "Asia", "AS"),
    ("BI", "Burundi", "Africa", "AF"),
    ("BJ", "Benin", "Africa", "AF"),
    ("BL", "Saint Barthelemy", "North America", "NA"),
    ("BM", "Bermuda", "North America", "NA"),
    ("BN", "Brunei", "Asia", "AS"),
    ("BO", "Bolivia", "South America", "SA"),
    ("BQ", "Bonaire, Sint Eustatius and Saba", "North America", "NA"),
    ("BR", "Brazil", "South America", "SA"),
    ("BS", "Bahamas", "North America", "NA"),
    ("BT", "Bhutan", "Asia", "AS"),
    ("BV", "Bouvet Island", "Antarctica", "AN"),
    ("BW", "Botswana", "Africa", "AF"),
    ("BY", "Belarus", "Europe", "EU"),
    ("BZ", "Belize", "North America", "NA"),
    ("CA", "Canada", "North America", "NA"),
    ("CC", "Cocos (Keeling) Islands", "Asia", "AS"),
    ("CD", "Democratic Republic of the Congo", "Africa", "AF"),
    ("CF", "Central African Republic", "Africa", "AF"),
    ("CG", "Republic of the Congo", "Africa", "AF"),
    ("CH", "Switzerland", "Europe", "EU"),
    ("CI", "Ivory Coast", "Africa", "AF"),
    ("CK", "Cook Islands", "Oceania", "OC"),
    ("CL", "Chile", "South America", "SA"),
    ("CM", "Cameroon", "Africa", "AF"),
    ("CN", "China", "Asia", "AS"),
    ("CO", "Colombia", "South America", "SA"),
    ("CR", "Costa Rica", "North America", "NA"),
    ("CU", "Cuba", "North America", "NA"),
    ("CV", "Cabo Verde", "Africa", "AF"),
    ("CW", "Curacao", "North America", "NA"),
    ("CX", "Christmas Island", "Asia", "AS"),
    ("CY", "Cyprus", "Europe", "EU"),
    ("CZ", "Czechia", "Europe", "EU"),
    ("DE", "Germany", "Europe", "EU"),
    ("DJ", "Djibouti", "Africa", "AF"),
    ("DK", "Denmark", "Europe", "EU"),
    ("DM", "Dominica", "North America", "NA"),
    ("DO", "Dominican Republic", "North America", "NA"),
    ("DZ", "Algeria", "Africa", "AF"),
    ("EC", "Ecuador", "South America", "SA"),
    ("EE", "Estonia", "Europe", "EU"),
    ("EG", "Egypt", "Africa", "AF"),
    ("EH", "Western Sahara", "Africa", "AF"),
    ("ER", "Eritrea", "Africa", "AF"),
    ("ES", "Spain", "Europe", "EU"),
    ("ET", "Ethiopia", "Africa", "AF"),
    ("FI", "Finland", "Europe", "EU"),
    ("FJ", "Fiji", "Oceania", "OC"),
    ("FK", "Falkland Islands", "South America", "SA"),
    ("FM", "Micronesia", "Oceania", "OC"),
    ("FO", "Faroe Islands", "Europe", "EU"),
    ("FR", "France", "Europe", "EU"),
    ("GA", "Gabon", "Africa", "AF"),
    ("GB", "United Kingdom", "Europe", "EU"),
    ("GD", "Grenada", "North America", "NA"),
    ("GE", "Georgia", "Asia", "AS"),
    ("GF", "French Guiana", "South America", "SA"),
    ("GG", "Guernsey", "Europe", "EU"),
    ("GH", "Ghana", "Africa", "AF"),
    ("GI", "Gibraltar", "Europe", "EU"),
    ("GL", "Greenland", "North America", "NA"),
    ("GM", "Gambia", "Africa", "AF"),
    ("GN", "Guinea", "Africa", "AF"),
    ("GP", "Guadeloupe", "North America", "NA"),
    ("GQ", "Equatorial Guinea", "Africa", "AF"),
    ("GR", "Greece", "Europe", "EU"),
    ("GS", "South Georgia and the South Sandwich Islands", "Antarctica", "AN"),
    ("GT", "Guatemala", "North America", "NA"),
    ("GU", "Guam", "Oceania", "OC"),
    ("GW", "Guinea-Bissau", "Africa", "AF"),
    ("GY", "Guyana", "South America", "SA"),
    ("HK", "Hong Kong", "Asia", "AS"),
    ("HM", "Heard Island and McDonald Islands", "Antarctica", "AN"),
    ("HN", "Honduras", "North America", "NA"),
    ("HR", "Croatia", "Europe", "EU"),
    ("HT", "Haiti", "North America", "NA"),
    ("HU", "Hungary", "Europe", "EU"),
    ("ID", "Indonesia", "Asia", "AS"),
    ("IE", "Ireland", "Europe", "EU"),
    ("IL", "Israel", "Asia", "AS"),
    ("IM", "Isle of Man", "Europe", "EU"),
    ("IN", "India", "Asia", "AS"),
    ("IO", "British Indian Ocean Territory", "Asia", "AS"),
    ("IQ", "Iraq", "Asia", "AS"),
    ("IR", "Iran", "Asia", "AS"),
    ("IS", "Iceland", "Europe", "EU"),
    ("IT", "Italy", "Europe", "EU"),
    ("JE", "Jersey", "Europe", "EU"),
    ("JM", "Jamaica", "North America", "NA"),
    ("JO", "Jordan", "Asia", "AS"),
    ("JP", "Japan", "Asia", "AS"),
    ("KE", "Kenya", "Africa", "AF"),
    ("KG", "Kyrgyzstan", "Asia", "AS"),
    ("KH", "Cambodia", "Asia", "AS"),
    ("KI", "Kiribati", "Oceania", "OC"),
    ("KM", "Comoros", "Africa", "AF"),
    ("KN", "Saint Kitts and Nevis", "North America", "NA"),
    ("KP", "North Korea", "Asia", "AS"),
    ("KR", "South Korea", "Asia", "AS"),
    ("KW", "Kuwait", "Asia", "AS"),
    ("KY", "Cayman Islands", "North America", "NA"),
    ("KZ", "Kazakhstan", "Asia", "AS"),
    ("LA", "Laos", "Asia", "AS"),
    ("LB", "Lebanon", "Asia", "AS"),
    ("LC", "Saint Lucia", "North America", "NA"),
    ("LI", "Liechtenstein", "Europe", "EU"),
    ("LK", "Sri Lanka", "Asia", "AS"),
    ("LR", "Liberia", "Africa", "AF"),
    ("LS", "Lesotho", "Africa", "AF"),
    ("LT", "Lithuania", "Europe", "EU"),
    ("LU", "Luxembourg", "Europe", "EU"),
    ("LV", "Latvia", "Europe", "EU"),
    ("LY", "Libya", "Africa", "AF"),
    ("MA", "Morocco", "Africa", "AF"),
    ("MC", "Monaco", "Europe", "EU"),
    ("MD", "Moldova", "Europe", "EU"),
    ("ME", "Montenegro", "Europe", "EU"),
    ("MF", "Saint Martin", "North America", "NA"),
    ("MG", "Madagascar", "Africa", "AF"),
    ("MH", "Marshall Islands", "Oceania", "OC"),
    ("MK", "North Macedonia", "Europe", "EU"),
    ("ML", "Mali", "Africa", "AF"),
    ("MM", "Myanmar", "Asia", "AS"),
    ("MN", "Mongolia", "Asia", "AS"),
    ("MO", "Macao", "Asia", "AS"),
    ("MP", "Northern Mariana Islands", "Oceania", "OC"),
    ("MQ", "Martinique", "North America", "NA"),
    ("MR", "Mauritania", "Africa", "AF"),
    ("MS", "Montserrat", "North America", "NA"),
    ("MT", "Malta", "Europe", "EU"),
    ("MU", "Mauritius", "Africa", "AF"),
    ("MV", "Maldives", "Asia", "AS"),
    ("MW", "Malawi", "Africa", "AF"),
    ("MX", "Mexico", "North America", "NA"),
    ("MY", "Malaysia", "Asia", "AS"),
    ("MZ", "Mozambique", "Africa", "AF"),
    ("NA", "Namibia", "Africa", "AF"),
    ("NC", "New Caledonia", "Oceania", "OC"),
    ("NE", "Niger", "Africa", "AF"),
    ("NF", "Norfolk Island", "Oceania", "OC"),
    ("NG", "Nigeria", "Africa", "AF"),
    ("NI", "Nicaragua", "North America", "NA"),
    ("NL", "Netherlands", "Europe", "EU"),
    ("NO", "Norway", "Europe", "EU"),
    ("NP", "Nepal", "Asia", "AS"),
    ("NR", "Nauru", "Oceania", "OC"),
    ("NU", "Niue", "Oceania", "OC"),
    ("NZ", "New Zealand", "Oceania", "OC"),
    ("OM", "Oman", "Asia", "AS"),
    ("PA", "Panama", "North America", "NA"),
    ("PE", "Peru", "South America", "SA"),
    ("PF", "French Polynesia", "Oceania", "OC"),
    ("PG", "Papua New Guinea", "Oceania", "OC"),
    ("PH", "Philippines", "Asia", "AS"),
    ("PK", "Pakistan", "Asia", "AS"),
    ("PL", "Poland", "Europe", "EU"),
    ("PM", "Saint Pierre and Miquelon", "North America", "NA"),
    ("PN", "Pitcairn Islands", "Oceania", "OC"),
    ("PR", "Puerto Rico", "North America", "NA"),
    ("PS", "Palestine", "Asia", "AS"),
    ("PT", "Portugal", "Europe", "EU"),
    ("PW", "Palau", "Oceania", "OC"),
    ("PY", "Paraguay", "South America", "SA"),
    ("QA", "Qatar", "Asia", "AS"),
    ("RE", "Reunion", "Africa", "AF"),
    ("RO", "Romania", "Europe", "EU"),
    ("RS", "Serbia", "Europe", "EU"),
    ("RU", "Russia", "Europe", "EU"),
    ("RW", "Rwanda", "Africa", "AF"),
    ("SA", "Saudi Arabia", "Asia", "AS"),
    ("SB", "Solomon Islands", "Oceania", "OC"),
    ("SC", "Seychelles", "Africa", "AF"),
    ("SD", "Sudan", "Africa", "AF"),
    ("SE", "Sweden", "Europe", "EU"),
    ("SG", "Singapore", "Asia", "AS"),
    ("SH", "Saint Helena", "Africa", "AF"),
    ("SI", "Slovenia", "Europe", "EU"),
    ("SJ", "Svalbard and Jan Mayen", "Europe", "EU"),
    ("SK", "Slovakia", "Europe", "EU"),
    ("SL", "Sierra Leone", "Africa", "AF"),
    ("SM", "San Marino", "Europe", "EU"),
    ("SN", "Senegal", "Africa", "AF"),
    ("SO", "Somalia", "Africa", "AF"),
    ("SR", "Suriname", "South America", "SA"),
    ("SS", "South Sudan", "Africa", "AF"),
    ("ST", "Sao Tome and Principe", "Africa", "AF"),
    ("SV", "El Salvador", "North America", "NA"),
    ("SX", "Sint Maarten", "North America", "NA"),
    ("SY", "Syria", "Asia", "AS"),
    ("SZ", "Eswatini", "Africa", "AF"),
    ("TC", "Turks and Caicos Islands", "North America", "NA"),
    ("TD", "Chad", "Africa", "AF"),
    ("TF", "French Southern Territories", "Antarctica", "AN"),
    ("TG", "Togo", "Africa", "AF"),
    ("TH", "Thailand", "Asia", "AS"),
    ("TJ", "Tajikistan", "Asia", "AS"),
    ("TK", "Tokelau", "Oceania", "OC"),
    ("TL", "Timor-Leste", "Asia", "AS"),
    ("TM", "Turkmenistan", "Asia", "AS"),
    ("TN", "Tunisia", "Africa", "AF"),
    ("TO", "Tonga", "Oceania", "OC"),
    ("TR", "Turkey", "Asia", "AS"),
    ("TT", "Trinidad and Tobago", "North America", "NA"),
    ("TV", "Tuvalu", "Oceania", "OC"),
    ("TW", "Taiwan", "Asia", "AS"),
    ("TZ", "Tanzania", "Africa", "AF"),
    ("UA", "Ukraine", "Europe", "EU"),
    ("UG", "Uganda", "Africa", "AF"),
    ("UM", "United States Minor Outlying Islands", "Oceania", "OC"),
    ("US", "United States", "North America", "NA"),
    ("UY", "Uruguay", "South America", "SA"),
    ("UZ", "Uzbekistan", "Asia", "AS"),
    ("VA", "Vatican City", "Europe", "EU"),
    ("VC", "Saint Vincent and the Grenadines", "North America", "NA"),
    ("VE", "Venezuela", "South America", "SA"),
    ("VG", "British Virgin Islands", "North America", "NA"),
    ("VI", "U.S. Virgin Islands", "North America", "NA"),
    ("VN", "Vietnam", "Asia", "AS"),
    ("VU", "Vanuatu", "Oceania", "OC"),
    ("WF", "Wallis and Futuna", "Oceania", "OC"),
    ("WS", "Samoa", "Oceania", "OC"),
    ("XK", "Kosovo", "Europe", "EU"),
    ("YE", "Yemen", "Asia", "AS"),
    ("YT", "Mayotte", "Africa", "AF"),
    ("ZA", "South Africa", "Africa", "AF"),
    ("ZM", "Zambia", "Africa", "AF"),
    ("ZW", "Zimbabwe", "Africa", "AF"),
];

/// Zero-allocation O(log N) lookup of `(country_name, continent_name, continent_code)` by ISO-3166-1
/// alpha-2 code (case-insensitive, trims ASCII whitespace).
#[inline]
pub fn lookup_iso3166(code: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let b = code.trim().as_bytes();
    if b.len() != 2 || !b[0].is_ascii_alphabetic() || !b[1].is_ascii_alphabetic() {
        return None;
    }
    let key_bytes = [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()];
    let key = std::str::from_utf8(&key_bytes).ok()?;
    let idx = ISO_3166_ALPHA2.binary_search_by_key(&key, |entry| entry.0).ok()?;
    let (_, name, cont, cont_code) = ISO_3166_ALPHA2[idx];
    Some((name, cont, cont_code))
}

#[inline]
pub fn iso3166_country_name(code: &str) -> Option<&'static str> {
    lookup_iso3166(code).map(|(name, _, _)| name)
}

#[inline]
pub fn iso3166_continent_name(code: &str) -> Option<&'static str> {
    lookup_iso3166(code).map(|(_, cont, _)| cont)
}

#[inline]
pub fn iso3166_continent_code(code: &str) -> Option<&'static str> {
    lookup_iso3166(code).map(|(_, _, cc)| cc)
}

/// Map a full continent name (or 2-letter code) to its canonical ISO continent code.
pub fn map_continent_name_to_code(name: &str) -> &'static str {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return "";
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "af" | "africa" => "AF",
        "an" | "antarctica" => "AN",
        "as" | "asia" => "AS",
        "eu" | "europe" => "EU",
        "na" | "north america" => "NA",
        "oc" | "oceania" | "australia" => "OC",
        "sa" | "south america" => "SA",
        _ => "",
    }
}

/// Reverse map OCSF 2.0 `auth_factor.type_id` to canonical factor name.
pub fn map_auth_factor_type_id_to_name(code: &str) -> &'static str {
    match code.trim() {
        "1" => "push",
        "2" => "sms",
        "3" => "totp",
        "4" => "hardware_token",
        "5" => "email",
        "" => "",
        _ => "other",
    }
}

/// Traverse a dotted JSON path (e.g. `"unmapped.debugContext.debugData.factor"`).
/// Also checks flat dotted keys at intermediate objects (e.g. `unmapped["debugContext.debugData.factor"]`).
pub fn json_get_path<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return None;
    }
    // Fast path: flat top-level dotted key
    if let Some(obj) = doc.as_object() {
        if let Some(v) = obj.get(path) {
            return Some(v);
        }
    }
    let mut cur = doc;
    let parts: Vec<&str> = path.split('.').collect();
    for (idx, part) in parts.iter().enumerate() {
        let obj = cur.as_object()?;
        if let Some(next) = obj.get(*part) {
            cur = next;
        } else {
            // Check if the remaining suffix is stored as a single flat dotted key inside `obj`
            let rem = parts[idx..].join(".");
            return obj.get(&rem);
        }
    }
    Some(cur)
}

/// Maximum byte length of an embedded JSON-encoded string we will attempt to parse during
/// path traversal (guards against pathological oversized log blobs).
pub const MAX_NESTED_JSON_STRING_BYTES: usize = 1024 * 1024;

/// Maximum recursive JSON-string parse depth during path traversal (guards against nested
/// double/triple-encoded JSON bombs).
pub const MAX_JSON_STRING_PARSE_DEPTH: u8 = 4;

/// Fast-reject parser for strings that encode a JSON object (`{...}`) or array (`[...]`).
///
/// Used when descending dotted paths through fields serialized with `encode_json(...)` by OCSF
/// parsers (e.g. `unmapped.authorization_info = "[{\"granted\":true,...}]"`,
/// `unmapped.iam_binding_deltas`, `unmapped.conditional_access_policies`,
/// `firewall_rule.match_details = ["{\"conditionType\":...}"]`).
#[inline]
pub fn try_parse_json_container_str(s: &str) -> Option<Value> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_NESTED_JSON_STRING_BYTES {
        return None;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !((first == b'{' && last == b'}') || (first == b'[' && last == b']')) {
        return None;
    }
    serde_json::from_str::<Value>(trimmed)
        .ok()
        .filter(|v| matches!(v, Value::Object(_) | Value::Array(_)))
}

/// Parse a non-empty JSON-encoded array of scalar primitives (strings/numbers/bools) such as
/// `unmapped.user_groups = "[\"system:masters\",\"system:authenticated\"]"` or
/// `unmapped.firewall_rule_ids = "[\"rule-1\",\"rule-2\"]"` into canonical element strings.
#[inline]
pub fn try_parse_json_primitive_array_str(s: &str) -> Option<Vec<String>> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 3 || bytes.len() > MAX_NESTED_JSON_STRING_BYTES {
        return None;
    }
    if bytes[0] != b'[' || bytes[bytes.len() - 1] != b']' {
        return None;
    }
    let Value::Array(items) = serde_json::from_str::<Value>(trimmed).ok()? else {
        return None;
    };
    if items.is_empty() {
        return None;
    }
    if !items
        .iter()
        .all(|v| matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_)))
    {
        return None;
    }
    let out: Vec<String> = items
        .iter()
        .map(json_value_to_canonical_string)
        .filter(|e| !e.is_empty())
        .collect();
    if out.is_empty() { None } else { Some(out) }
}

/// Find the longest dotted parent prefix of `phys_path` that physically exists according to
/// `has_col`, returning `Some((parent_col, child_sub_path))`.
///
/// Used when a query asks for `unmapped.authorization_info.granted` (or
/// `firewall_rule.match_details.conditionType`) on a segment/Parquet file where the producer
/// stored `unmapped.authorization_info` as a JSON-encoded string column rather than shredding
/// its child keys. Never treats `raw_data`, `message`, `unmapped_tail`, or internal `_`-prefixed
/// envelope columns as structured JSON parent columns.
pub fn find_json_string_parent_col<F>(phys_path: &str, mut has_col: F) -> Option<(String, String)>
where
    F: FnMut(&str) -> bool,
{
    let mut search_end = phys_path.len();
    while let Some(dot_idx) = phys_path[..search_end].rfind('.') {
        let parent = &phys_path[..dot_idx];
        let child = &phys_path[dot_idx + 1..];
        if !parent.is_empty()
            && !child.is_empty()
            && !parent.starts_with('_')
            && !matches!(parent, "raw_data" | "message" | "unmapped_tail")
            && has_col(parent)
        {
            return Some((parent.to_string(), child.to_string()));
        }
        search_end = dot_idx;
    }
    None
}

/// Traverse a dotted JSON path while transparently descending through:
/// - nested JSON objects and flat dotted keys (including flat prefix keys holding JSON strings),
/// - intermediate JSON arrays of objects (including multi-level nested arrays and `[]` suffixes),
/// - JSON-encoded string containers (`"{...}"` / `"[...]"`, bounded by
///   [`MAX_NESTED_JSON_STRING_BYTES`] and [`MAX_JSON_STRING_PARSE_DEPTH`]).
///
/// Invokes `f` on every matched leaf `Value` in document order.
pub fn visit_json_path_values(doc: &Value, path: &str, f: &mut impl FnMut(&Value)) {
    if path.is_empty() {
        return;
    }
    if let Some(obj) = doc.as_object() {
        if let Some(v) = obj.get(path) {
            if !v.is_null() && v.as_str() != Some("") {
                f(v);
                return;
            }
        }
    }
    let parts: Vec<&str> = path.split('.').collect();
    fn walk(cur: &Value, parts: &[&str], depth: u8, f: &mut dyn FnMut(&Value)) {
        if parts.is_empty() {
            f(cur);
            return;
        }
        match cur {
            Value::Array(items) => {
                for elem in items {
                    walk(elem, parts, depth, f);
                }
            }
            Value::Object(obj) => {
                let raw_part = parts[0];
                let clean_part = raw_part.strip_suffix("[]").unwrap_or(raw_part);
                let mut found = false;
                if let Some(next) = obj.get(clean_part) {
                    walk(next, &parts[1..], depth, &mut |v| {
                        found = true;
                        f(v);
                    });
                }
                if !found && parts.len() > 1 {
                    // Check flat dotted keys (longest prefix first, starting with the full suffix)
                    // stripping any `[]` suffixes so both flat leaves (`unmapped["a.b"]`) and
                    // flat JSON-string containers (`unmapped["fw.match_details"] = "{...}"`)
                    // resolve cleanly even when an unrelated nested sibling (`unmapped["a"]`) exists
                    // or a mixed-shape flat leaf cell is null/empty alongside a JSON-string parent.
                    let mut fallback_empty: Option<&Value> = None;
                    for split_idx in (1..parts.len()).rev() {
                        let key = parts[..=split_idx]
                            .iter()
                            .map(|seg| seg.strip_suffix("[]").unwrap_or(seg))
                            .collect::<Vec<_>>()
                            .join(".");
                        if let Some(next) = obj.get(&key) {
                            if split_idx + 1 == parts.len()
                                && (next.is_null() || next.as_str() == Some(""))
                            {
                                if fallback_empty.is_none() {
                                    fallback_empty = Some(next);
                                }
                                continue;
                            }
                            let mut flat_found = false;
                            walk(next, &parts[split_idx + 1..], depth, &mut |v| {
                                flat_found = true;
                                f(v);
                            });
                            if flat_found {
                                return;
                            }
                        }
                    }
                    if let Some(empty_val) = fallback_empty {
                        f(empty_val);
                    }
                }
            }
            Value::String(s) if depth < MAX_JSON_STRING_PARSE_DEPTH => {
                if let Some(parsed) = try_parse_json_container_str(s) {
                    walk(&parsed, parts, depth + 1, f);
                }
            }
            _ => {}
        }
    }
    walk(doc, &parts, 0, f);
}

/// Owned counterpart to [`extract_json_values`] that also descends into JSON-encoded strings
/// (`"{...}"` / `"[...]"`).
pub fn extract_json_values_owned(doc: &Value, path: &str) -> Vec<Value> {
    let mut out = Vec::new();
    visit_json_path_values(doc, path, &mut |v| out.push(v.clone()));
    out
}

/// Extract all non-null canonical leaf strings along `path`, transparently descending through
/// nested objects, arrays, flat dotted keys, and JSON-encoded string containers.
///
/// When `expand_primitive_json_array_str` is `true` (used for `unmapped.*` / `ext.*` fields),
/// a leaf JSON string that encodes a non-empty array of scalar primitives (e.g.
/// `unmapped.user_groups = "[\"system:masters\",\"system:authenticated\"]"`) is expanded into
/// its individual canonical elements so equality/membership filters match elements cleanly.
pub fn extract_json_leaf_strings(
    doc: &Value,
    path: &str,
    expand_primitive_json_array_str: bool,
) -> Vec<String> {
    fn push_leaf(val: &Value, expand_prim_arr: bool, out: &mut Vec<String>) {
        match val {
            Value::Null => {}
            Value::Array(items) => {
                for item in items {
                    push_leaf(item, expand_prim_arr, out);
                }
            }
            Value::String(s) if expand_prim_arr => {
                if let Some(elems) = try_parse_json_primitive_array_str(s) {
                    out.extend(elems);
                } else if !s.is_empty() {
                    out.push(s.clone());
                }
            }
            other => {
                let s = json_value_to_canonical_string(other);
                if !s.is_empty() {
                    out.push(s);
                }
            }
        }
    }
    let mut out = Vec::new();
    visit_json_path_values(doc, path, &mut |v| {
        push_leaf(v, expand_primitive_json_array_str, &mut out);
    });
    out
}

/// Resolve an array container path (supporting `[]` flattening steps, bare `unmapped.*` fallback,
/// and JSON-encoded array strings like `unmapped.authorization_info = "[{...},{...}]"`) into its
/// owned element `Value`s.
pub fn extract_array_elems_owned(
    doc: &Value,
    array_path: &str,
    compat: Option<(OcsfVersion, u32, Option<&str>)>,
) -> Vec<Value> {
    fn collect_single(root: &Value, path: &str) -> Vec<Value> {
        let mut cur: Vec<Value> = vec![root.clone()];
        let trimmed_path = path.strip_suffix("[]").unwrap_or(path);
        let steps: Vec<&str> = trimmed_path.split("[]").collect();
        for step in steps {
            let step = step.trim_start_matches('.');
            let mut next = Vec::new();
            for v in cur {
                if step.is_empty() {
                    match v {
                        Value::Array(items) => next.extend(items),
                        Value::String(ref s) => {
                            if let Some(Value::Array(items)) = try_parse_json_container_str(s) {
                                next.extend(items);
                            }
                        }
                        _ => {}
                    }
                } else {
                    visit_json_path_values(&v, step, &mut |got| match got {
                        Value::Array(items) => next.extend(items.iter().cloned()),
                        Value::String(s) => {
                            if let Some(Value::Array(items)) = try_parse_json_container_str(s) {
                                next.extend(items);
                            }
                        }
                        _ => {}
                    });
                }
            }
            cur = next;
            if cur.is_empty() {
                break;
            }
        }
        cur
    }

    let direct = collect_single(doc, array_path);
    if !direct.is_empty() {
        return direct;
    }
    let clean_base = array_path.split("[]").next().unwrap_or(array_path);
    if let Some((ver, cls, src)) = compat {
        let rf = CompatAdapter::resolve_field(clean_base, ver, cls, src);
        for cand in &rf.candidates {
            if cand.physical_path == clean_base {
                continue;
            }
            let rewritten = if array_path.len() > clean_base.len() {
                format!("{}{}", cand.physical_path, &array_path[clean_base.len()..])
            } else {
                cand.physical_path.clone()
            };
            let elems = collect_single(doc, &rewritten);
            if !elems.is_empty() {
                return elems;
            }
        }
    } else if CompatAdapter::is_bare_unmapped_fallback_eligible(clean_base) {
        let unmapped_path = format!("unmapped.{array_path}");
        let elems = collect_single(doc, &unmapped_path);
        if !elems.is_empty() {
            return elems;
        }
    }
    Vec::new()
}

/// Traverse a dotted JSON path (e.g. `"file.hashes.value"`, `"observables.value"`,
/// `"enrichments.value"`, `"attacks.tactics.uid"`, or `"unmapped.debugContext.debugData.factor"`),
/// transparently descending through intermediate JSON arrays of objects (including multi-level
/// nested arrays) and returning all matching leaf values in document order.
/// Also checks flat dotted keys at intermediate objects and tolerates optional `[]` suffixes.
pub fn extract_json_values<'a>(doc: &'a Value, path: &str) -> Vec<&'a Value> {
    if path.is_empty() {
        return Vec::new();
    }
    // Fast path: flat top-level dotted key
    if let Some(obj) = doc.as_object() {
        if let Some(v) = obj.get(path) {
            return vec![v];
        }
    }
    let parts: Vec<&str> = path.split('.').collect();
    let mut out = Vec::new();
    fn walk<'a>(cur: &'a Value, parts: &[&str], out: &mut Vec<&'a Value>) {
        if parts.is_empty() {
            out.push(cur);
            return;
        }
        match cur {
            Value::Array(items) => {
                for elem in items {
                    walk(elem, parts, out);
                }
            }
            Value::Object(obj) => {
                let raw_part = parts[0];
                let clean_part = raw_part.strip_suffix("[]").unwrap_or(raw_part);
                if let Some(next) = obj.get(clean_part) {
                    walk(next, &parts[1..], out);
                } else if parts.len() > 1 {
                    let rem = parts.join(".");
                    if let Some(v) = obj.get(&rem) {
                        out.push(v);
                    }
                }
            }
            _ => {}
        }
    }
    walk(doc, &parts, &mut out);
    out
}

/// Canonical string materialization shared across `compat`, `filter_eval`, Gear-1, and Gear-2.
///
/// Missing / `null` ALWAYS becomes `""` (empty string, never SQL NULL).
pub fn json_value_to_canonical_string(val: &Value) -> String {
    match val {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(n) => canonical_number_string(n),
        Value::Array(_) | Value::Object(_) => val.to_string(),
    }
}

/// Text form of a JSON number shared by every gear (round 3 #8): a whole float renders
/// without `.0` (`5.0` -> `5`, `-0.0` -> `0`) while `|x| < 1e15`; anything else as serde does.
pub fn canonical_number_string(n: &serde_json::Number) -> String {
    if n.is_f64() {
        if let Some(f) = n.as_f64() {
            if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e15 {
                return (f as i64).to_string();
            }
        }
    }
    n.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_direct_bidirectional_renames() {
        let r19 = CompatAdapter::resolve_field("process.command_line", OcsfVersion::V1_9, 1007, None);
        assert_eq!(r19.candidates[0].physical_path, "process.cmd_line");
        assert_eq!(r19.candidates[1].physical_path, "process.command_line");

        let r20 = CompatAdapter::resolve_field("process.cmd_line", OcsfVersion::V2_0, 1007, None);
        assert_eq!(r20.candidates[0].physical_path, "process.command_line");
        assert_eq!(r20.candidates[1].physical_path, "process.cmd_line");

        let host20 = CompatAdapter::resolve_field("device.hostname", OcsfVersion::V2_0, 1007, None);
        assert_eq!(host20.candidates[0].physical_path, "endpoint.host.name");

        let src19 = CompatAdapter::resolve_field("network.src.ip", OcsfVersion::V1_9, 4001, None);
        assert_eq!(src19.candidates[0].physical_path, "src_endpoint.ip");

        let dst20 = CompatAdapter::resolve_field("dst_endpoint.ip", OcsfVersion::V2_0, 4001, None);
        assert_eq!(dst20.candidates[0].physical_path, "network.dst.ip");

        let url20 =
            CompatAdapter::resolve_field("http_request.url.url_string", OcsfVersion::V2_0, 4002, None);
        assert_eq!(url20.candidates[0].physical_path, "http_request.url.full_url");
    }

    #[test]
    fn test_parser_provenance_unmapped_to_20_promotion() {
        let okta_19 = json!({
            "class_uid": 3002,
            "unmapped": {
                "debugContext": { "debugData": { "factor": "OKTA_VERIFY_PUSH" } }
            }
        });
        let duo_19 = json!({
            "class_uid": 3002,
            "unmapped": {
                "auth_device": { "factor_type": "hardware_token" }
            }
        });
        let okta_20 = json!({
            "class_uid": 3002,
            "auth_factor": { "name": "OKTA_VERIFY_PUSH", "type_id": 1 }
        });
        let win_19 = json!({
            "class_uid": 3002,
            "unmapped": { "TicketEncryptionType": "0x17" }
        });
        let win_20 = json!({
            "class_uid": 3002,
            "kerberos": { "ticket_encryption_type": "0x17" }
        });

        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &okta_19,
                "auth_factor.name",
                OcsfVersion::V1_9,
                3002,
                Some("okta_system_log")
            ),
            "OKTA_VERIFY_PUSH"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &okta_19,
                "auth_factor.type_id",
                OcsfVersion::V1_9,
                3002,
                Some("okta_system_log")
            ),
            "1"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &duo_19,
                "auth_factor.name",
                OcsfVersion::V1_9,
                3002,
                Some("duo_auth")
            ),
            "hardware_token"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &duo_19,
                "auth_factor.type_id",
                OcsfVersion::V1_9,
                3002,
                Some("duo_auth")
            ),
            "4"
        );
        // Mixed-source segment (source_type = None) resolves BOTH Okta and Duo cleanly!
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &duo_19,
                "auth_factor.name",
                OcsfVersion::V1_9,
                3002,
                None
            ),
            "hardware_token"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &okta_20,
                "auth_factor.name",
                OcsfVersion::V2_0,
                3002,
                Some("okta")
            ),
            "OKTA_VERIFY_PUSH"
        );
        // Reverse query: 1.9 unmapped path against 2.0 record!
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &okta_20,
                "unmapped.debugContext.debugData.factor",
                OcsfVersion::V2_0,
                3002,
                Some("okta")
            ),
            "OKTA_VERIFY_PUSH"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &win_19,
                "kerberos.ticket_encryption_type",
                OcsfVersion::V1_9,
                3002,
                Some("windows_event")
            ),
            "0x17"
        );
        // Bundled OCSF 1.10 parser shapes (`okta`, `duo`, `windows_event*`) resolve directly!
        let okta_bundled = serde_json::json!({
            "unmapped": { "factor": "OKTA_VERIFY_PUSH" }
        });
        let duo_bundled = serde_json::json!({
            "unmapped": { "factor": "duo_push" }
        });
        let win_bundled = serde_json::json!({
            "unmapped": { "ticket_encryption_type": "0x12" }
        });
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &okta_bundled,
                "auth_factor.name",
                OcsfVersion::V1_10,
                3002,
                Some("okta")
            ),
            "OKTA_VERIFY_PUSH"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &okta_bundled,
                "auth_factor.type_id",
                OcsfVersion::V1_10,
                3002,
                Some("okta")
            ),
            "1"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &duo_bundled,
                "auth_factor.name",
                OcsfVersion::V1_10,
                3002,
                Some("duo")
            ),
            "duo_push"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &win_bundled,
                "kerberos.ticket_encryption_type",
                OcsfVersion::V1_10,
                3002,
                Some("windows_event")
            ),
            "0x12"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &win_20,
                "unmapped.ticket_encryption_type",
                OcsfVersion::V2_0,
                3002,
                Some("windows_event")
            ),
            "0x17"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &okta_20,
                "unmapped.factor",
                OcsfVersion::V2_0,
                3002,
                Some("okta")
            ),
            "OKTA_VERIFY_PUSH"
        );
    }

    #[test]
    fn test_class_split_coalesce_and_physical_column_pruning() {
        let r4001 = CompatAdapter::resolve_field("url.hostname", OcsfVersion::V1_9, 4001, None);
        assert_eq!(r4001.candidates[0].physical_path, "url.hostname");
        assert_eq!(r4001.candidates[1].physical_path, "http_request.url.hostname");

        let r4002 = CompatAdapter::resolve_field("url.hostname", OcsfVersion::V1_9, 4002, None);
        assert_eq!(r4002.candidates[0].physical_path, "http_request.url.hostname");
        assert_eq!(r4002.candidates[1].physical_path, "url.hostname");

        // When all vendor unmapped columns are already shredded into segment, unmapped_tail is NOT needed!
        let mut avail = HashSet::new();
        avail.insert("unmapped.factor".to_string());
        avail.insert("unmapped.debugContext.debugData.factor".to_string());
        let (cols, tail) = CompatAdapter::physical_columns_for_segment(
            &["auth_factor.name".to_string()],
            OcsfVersion::V1_9,
            3002,
            Some("okta"),
            Some(&avail),
        );
        assert_eq!(
            cols,
            vec![
                "unmapped.debugContext.debugData.factor".to_string(),
                "unmapped.factor".to_string(),
            ]
        );
        assert!(!tail);

        // When NOT shredded into segment, needs_unmapped_tail flips true!
        let empty = HashSet::new();
        let (cols2, tail2) = CompatAdapter::physical_columns_for_segment(
            &["auth_factor.name".to_string()],
            OcsfVersion::V1_9,
            3002,
            Some("okta"),
            Some(&empty),
        );
        assert!(cols2.is_empty());
        assert!(tail2);
    }

    #[test]
    fn test_iso3166_virtual_enrichment_fields_and_as_domain_alias() {
        // Static ISO-3166 table must be strictly sorted and cover all 249+ alpha-2 codes!
        assert!(ISO_3166_ALPHA2.len() >= 249);
        for w in ISO_3166_ALPHA2.windows(2) {
            assert!(
                w[0].0 < w[1].0,
                "ISO_3166_ALPHA2 not strictly sorted at {} >= {}",
                w[0].0,
                w[1].0
            );
        }

        assert_eq!(lookup_iso3166("US"), Some(("United States", "North America", "NA")));
        assert_eq!(lookup_iso3166(" us "), Some(("United States", "North America", "NA")));
        assert_eq!(lookup_iso3166("GB"), Some(("United Kingdom", "Europe", "EU")));
        assert_eq!(lookup_iso3166("DE"), Some(("Germany", "Europe", "EU")));
        assert_eq!(lookup_iso3166("JP"), Some(("Japan", "Asia", "AS")));
        assert_eq!(lookup_iso3166("AU"), Some(("Australia", "Oceania", "OC")));
        assert_eq!(lookup_iso3166("BR"), Some(("Brazil", "South America", "SA")));
        assert_eq!(lookup_iso3166("ZA"), Some(("South Africa", "Africa", "AF")));
        assert_eq!(lookup_iso3166("AQ"), Some(("Antarctica", "Antarctica", "AN")));
        assert_eq!(lookup_iso3166("XK"), Some(("Kosovo", "Europe", "EU")));
        assert_eq!(lookup_iso3166("ZZ"), None);

        let doc = json!({
            "src_endpoint": {
                "ip": "8.8.8.8",
                "location": { "country": "US", "continent": "North America" },
                "autonomous_system": { "number": 15169, "name": "Google LLC", "domain": "google.com" }
            },
            "dst_endpoint": {
                "ip": "1.1.1.1",
                "location": { "country": "DE" },
                "autonomous_system": { "as_domain": "cloudflare.com" }
            }
        });

        assert_eq!(
            CompatAdapter::extract_value_from_json(&doc, "src_endpoint.location.country_name", OcsfVersion::V1_9, 4001, None),
            "United States"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(&doc, "src_endpoint.location.continent_code", OcsfVersion::V1_9, 4001, None),
            "NA"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(&doc, "dst_endpoint.location.country_name", OcsfVersion::V1_9, 4001, None),
            "Germany"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(&doc, "dst_endpoint.location.continent_code", OcsfVersion::V1_9, 4001, None),
            "EU"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(&doc, "enrichments.data.country_name", OcsfVersion::V1_9, 4001, None),
            "United States"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(&doc, "enrichments.data.continent_code", OcsfVersion::V1_9, 4001, None),
            "NA"
        );
        // Bi-directional AS domain <-> as_domain aliasing!
        assert_eq!(
            CompatAdapter::extract_value_from_json(&doc, "src_endpoint.autonomous_system.as_domain", OcsfVersion::V1_9, 4001, None),
            "google.com"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(&doc, "dst_endpoint.autonomous_system.domain", OcsfVersion::V1_9, 4001, None),
            "cloudflare.com"
        );
        // Producer precedence: explicit country_name beats derived ISO-2!
        let producer_doc = json!({
            "src_endpoint": { "location": { "country": "US", "country_name": "USA-Custom" } }
        });
        assert_eq!(
            CompatAdapter::extract_value_from_json(&producer_doc, "src_endpoint.location.country_name", OcsfVersion::V1_9, 4001, None),
            "USA-Custom"
        );
    }

    #[test]
    fn test_w9_3_enum_normalization_dst_domain_shim_and_v2_canonical_column_names() {
        // 1. Enum string -> numeric ID normalization
        assert_eq!(CompatAdapter::normalize_enum_value("status_id", "Success"), "1");
        assert_eq!(CompatAdapter::normalize_enum_value("status_id", "  FAILED "), "2");
        assert_eq!(CompatAdapter::normalize_enum_value("status_id", ""), "");
        assert_eq!(CompatAdapter::normalize_enum_value("disposition_id", "Allowed"), "1");
        assert_eq!(CompatAdapter::normalize_enum_value("disposition_id", "Blocked"), "2");
        assert_eq!(CompatAdapter::normalize_enum_value("action_id", "Denied"), "2");
        assert_eq!(CompatAdapter::normalize_enum_value("action_id", "allow"), "1");
        assert_eq!(CompatAdapter::normalize_enum_value("severity_id", "Critical"), "5");

        // 2. `dst_endpoint.domain` <-> `network.dst.domain` bidirectional compat shim
        let v2_doc = json!({
            "network": {
                "src": { "ip": "10.1.2.3", "domain": "corp.local" },
                "dst": { "ip": "198.51.100.7", "domain": "c2.evil.example" }
            },
            "endpoint": { "host": { "hostname": "wkstn-20" } }
        });
        assert_eq!(
            CompatAdapter::extract_value_from_json(&v2_doc, "dst_endpoint.domain", OcsfVersion::V2_0, 4001, None),
            "c2.evil.example"
        );
        assert_eq!(
            CompatAdapter::extract_value_from_json(&v2_doc, "src_endpoint.domain", OcsfVersion::V2_0, 4001, None),
            "corp.local"
        );
        let v1_doc = json!({
            "dst_endpoint": { "domain": "legacy.example" },
            "device": { "hostname": "wkstn-19" }
        });
        assert_eq!(
            CompatAdapter::extract_value_from_json(&v1_doc, "network.dst.domain", OcsfVersion::V1_9, 4001, None),
            "legacy.example"
        );

        // 3. Canonical column names on `SELECT *` for OCSF 2.0 fields
        assert_eq!(CompatAdapter::canonical_column_name("network.dst.domain"), "dst_endpoint.domain");
        assert_eq!(CompatAdapter::canonical_column_name("network.src.ip"), "src_endpoint.ip");
        assert_eq!(CompatAdapter::canonical_column_name("endpoint.host.hostname"), "device.hostname");
        assert_eq!(CompatAdapter::canonical_column_name("endpoint.host.name"), "device.hostname");
        assert_eq!(CompatAdapter::canonical_column_name("network.dst.custom_tag"), "dst_endpoint.custom_tag");
        assert_eq!(CompatAdapter::canonical_column_name("actor.user.name"), "actor.user.name");
    }

    #[test]
    fn test_extract_json_values_traverses_nested_object_arrays_and_preserves_spilled_root_tail() {
        let doc = json!({
            "class_uid": 1001,
            "file": {
                "path": "/tmp/dropper.bin",
                "hashes": [
                    { "algorithm": "MD5", "value": "d41d8cd98f00b204e9800998ecf8427e" },
                    { "algorithm": "SHA-256", "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
                ]
            },
            "observables": [
                { "name": "dst_ip", "type_id": 2, "value": "198.51.100.77" },
                { "name": "domain", "type_id": 1, "value": "c2.evil.example" }
            ],
            "enrichments": [
                { "name": "geo", "value": "DE" },
                { "name": "ioc", "provider": "threatfox", "value": "cobalt-strike" }
            ],
            "attacks": [
                {
                    "technique": { "uid": "T1059" },
                    "tactics": [
                        { "uid": "TA0002", "name": "Execution" },
                        { "uid": "TA0005", "name": "Defense Evasion" }
                    ]
                },
                {
                    "technique": { "uid": "T1071" },
                    "tactics": [
                        { "uid": "TA0011", "name": "Command and Control" }
                    ]
                }
            ]
        });

        let hashes: Vec<&str> = extract_json_values(&doc, "file.hashes.value")
            .into_iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            hashes,
            vec![
                "d41d8cd98f00b204e9800998ecf8427e",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            ]
        );

        let obs = CompatAdapter::extract_values_from_json(
            &doc,
            "observables.value",
            OcsfVersion::V1_9,
            1001,
            None,
        );
        assert_eq!(obs, vec!["198.51.100.77", "c2.evil.example"]);

        let enr = CompatAdapter::extract_values_from_json(
            &doc,
            "enrichments.value",
            OcsfVersion::V1_9,
            1001,
            None,
        );
        assert_eq!(enr, vec!["DE", "cobalt-strike"]);

        let tactics: Vec<&str> = extract_json_values(&doc, "attacks.tactics.uid")
            .into_iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(tactics, vec!["TA0002", "TA0005", "TA0011"]);

        // Single-value helper also surfaces traversed array leaves cleanly (never empty `""`!).
        let combined = CompatAdapter::extract_value_from_json(
            &doc,
            "file.hashes.value",
            OcsfVersion::V1_9,
            1001,
            None,
        );
        assert!(combined.contains("d41d8cd98f00b204e9800998ecf8427e"));
        assert!(combined.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));

        // Normal small segment (< 512 promoted columns) MUST NOT force `unmapped_tail` for
        // absent non-`unmapped` OCSF columns (preserves 0-I/O header-level segment pruning!).
        let mut small_avail = HashSet::new();
        small_avail.insert("device.hostname".to_string());
        small_avail.insert(UNMAPPED_TAIL_COLUMN.to_string());
        let (small_cols, small_tail) = CompatAdapter::physical_columns_for_segment(
            &["process.file.company_name".to_string()],
            OcsfVersion::V1_9,
            1007,
            None,
            Some(&small_avail),
        );
        assert!(small_cols.is_empty());
        assert!(!small_tail, "small segment (<512 cols) must stay prunable at header level");

        // Bare vendor fields (`gcp_resource_type`) DO read `unmapped_tail` when absent from
        // shredded `unmapped.*` columns, and stay 0-tail when shredded as `unmapped.gcp_resource_type`!
        let (bare_cols, bare_tail) = CompatAdapter::physical_columns_for_segment(
            &["gcp_resource_type".to_string()],
            OcsfVersion::V1_9,
            1007,
            None,
            Some(&small_avail),
        );
        assert!(bare_cols.is_empty());
        assert!(bare_tail, "bare vendor field absent as shredded col must check unmapped_tail");

        let mut shredded_avail = small_avail.clone();
        shredded_avail.insert("unmapped.gcp_resource_type".to_string());
        let (shredded_cols, shredded_tail) = CompatAdapter::physical_columns_for_segment(
            &["gcp_resource_type".to_string()],
            OcsfVersion::V1_9,
            1007,
            None,
            Some(&shredded_avail),
        );
        assert_eq!(shredded_cols, vec!["unmapped.gcp_resource_type".to_string()]);
        assert!(!shredded_tail, "shredded unmapped.<bare> avoids unmapped_tail scan");

        // Wide spilled segment (>= 512 promoted columns) MUST keep `unmapped_tail` so
        // non-`unmapped` root columns spilled into `__spilled_root__` are never pruned!
        let mut wide_avail = HashSet::new();
        for idx in 0..512usize {
            wide_avail.insert(format!("zcol_{idx:04}"));
        }
        wide_avail.insert(UNMAPPED_TAIL_COLUMN.to_string());
        let (cols, needs_tail) = CompatAdapter::physical_columns_for_segment(
            &["process.file.company_name".to_string()],
            OcsfVersion::V1_9,
            1007,
            None,
            Some(&wide_avail),
        );
        assert!(cols.is_empty());
        assert!(needs_tail, "missing non-unmapped column on spilled segment must preserve unmapped_tail for __spilled_root__");
    }

    #[test]
    fn fable_p2_spilled_root_threshold_unified_480_across_segment_stripe_and_slice() {
        let query = vec!["process.file.company_name".to_string()];

        // 485 promoted non-unmapped columns + `unmapped_tail` (>= 480 floor, < 512):
        // ALL THREE entrypoints MUST agree that `needs_unmapped_tail == true`!
        let mut set_485: HashSet<String> = (0..485).map(|i| format!("zcol_{i:04}")).collect();
        set_485.insert(UNMAPPED_TAIL_COLUMN.to_string());
        let map_485: BTreeMap<String, ()> = set_485.iter().map(|k| (k.clone(), ())).collect();
        let slice_485: Vec<String> = set_485.iter().cloned().collect();

        let (_, seg_tail) = CompatAdapter::physical_columns_for_segment_with_arrays(
            &query,
            OcsfVersion::V1_9,
            1007,
            None,
            Some(&set_485),
            0,
        );
        let (_, stripe_tail) = CompatAdapter::physical_columns_for_stripe_map(
            &query,
            OcsfVersion::V1_9,
            1007,
            None,
            &map_485,
            0,
        );
        let (_, slice_tail) = CompatAdapter::physical_columns_for_slice(
            &query,
            OcsfVersion::V1_9,
            1007,
            None,
            &slice_485,
            0,
        );
        assert!(seg_tail, "segment check must trigger at 485 >= 480");
        assert!(stripe_tail, "stripe map check must match unified 480 floor");
        assert!(slice_tail, "slice check must match unified 480 floor");

        // 479 promoted non-unmapped columns + `unmapped_tail` (< 480 floor):
        // ALL THREE entrypoints MUST agree that `needs_unmapped_tail == false`!
        let mut set_479: HashSet<String> = (0..479).map(|i| format!("zcol_{i:04}")).collect();
        set_479.insert(UNMAPPED_TAIL_COLUMN.to_string());
        let map_479: BTreeMap<String, ()> = set_479.iter().map(|k| (k.clone(), ())).collect();
        let slice_479: Vec<String> = set_479.iter().cloned().collect();

        let (_, seg_tail_479) = CompatAdapter::physical_columns_for_segment_with_arrays(
            &query,
            OcsfVersion::V1_9,
            1007,
            None,
            Some(&set_479),
            0,
        );
        let (_, stripe_tail_479) = CompatAdapter::physical_columns_for_stripe_map(
            &query,
            OcsfVersion::V1_9,
            1007,
            None,
            &map_479,
            0,
        );
        let (_, slice_tail_479) = CompatAdapter::physical_columns_for_slice(
            &query,
            OcsfVersion::V1_9,
            1007,
            None,
            &slice_479,
            0,
        );
        assert!(!seg_tail_479);
        assert!(!stripe_tail_479);
        assert!(!slice_tail_479);
    }

    #[test]
    fn test_json_encoded_string_traversal_and_parent_column_projection() {
        let gcp_doc = json!({
            "class_uid": 6003,
            "raw_data": "{\"secret\":\"should_not_project\"}",
            "firewall_rule": {
                "match_details": ["{\"conditionType\":\"SQL_INJECTION\",\"location\":\"BODY\"}"]
            },
            "unmapped": {
                "authorization_info": "[{\"granted\":true,\"permission\":\"compute.firewalls.delete\",\"resourceAttributes\":{\"service\":\"compute.googleapis.com\"}},{\"granted\":true,\"permission\":\"compute.networks.updatePolicy\"}]",
                "user_groups": "[\"system:masters\",\"system:authenticated\"]"
            }
        });

        assert_eq!(
            CompatAdapter::extract_values_from_json(
                &gcp_doc,
                "authorization_info.granted",
                OcsfVersion::V1_10,
                6003,
                Some("gcp_audit"),
            ),
            vec!["true", "true"]
        );
        assert_eq!(
            CompatAdapter::extract_values_from_json(
                &gcp_doc,
                "unmapped.authorization_info.permission",
                OcsfVersion::V1_10,
                6003,
                Some("gcp_audit"),
            ),
            vec!["compute.firewalls.delete", "compute.networks.updatePolicy"]
        );
        assert_eq!(
            CompatAdapter::extract_values_from_json(
                &gcp_doc,
                "authorization_info.resourceAttributes.service",
                OcsfVersion::V1_10,
                6003,
                Some("gcp_audit"),
            ),
            vec!["compute.googleapis.com"]
        );
        assert_eq!(
            CompatAdapter::extract_values_from_json(
                &gcp_doc,
                "user_groups",
                OcsfVersion::V1_10,
                6003,
                Some("kubernetes_audit"),
            ),
            vec!["system:masters", "system:authenticated"]
        );
        assert_eq!(
            CompatAdapter::extract_values_from_json(
                &gcp_doc,
                "firewall_rule.match_details.conditionType",
                OcsfVersion::V1_10,
                4002,
                Some("aws_waf"),
            ),
            vec!["SQL_INJECTION"]
        );

        // Parent column projection across segment, stripe map, and slice entrypoints
        let mut avail = HashSet::new();
        avail.insert("unmapped.authorization_info".to_string());
        avail.insert("raw_data".to_string());
        avail.insert("message".to_string());
        let map: BTreeMap<String, ()> = avail.iter().map(|k| (k.clone(), ())).collect();
        let slice: Vec<String> = avail.iter().cloned().collect();

        let (seg_cols, _) = CompatAdapter::physical_columns_for_segment(
            &["authorization_info.granted".to_string()],
            OcsfVersion::V1_10,
            6003,
            Some("gcp_audit"),
            Some(&avail),
        );
        let (stripe_cols, _) = CompatAdapter::physical_columns_for_stripe_map(
            &["authorization_info.granted".to_string()],
            OcsfVersion::V1_10,
            6003,
            Some("gcp_audit"),
            &map,
            0,
        );
        let (slice_cols, _) = CompatAdapter::physical_columns_for_slice(
            &["authorization_info.granted".to_string()],
            OcsfVersion::V1_10,
            6003,
            Some("gcp_audit"),
            &slice,
            0,
        );
        assert_eq!(seg_cols, vec!["unmapped.authorization_info".to_string()]);
        assert_eq!(stripe_cols, vec!["unmapped.authorization_info".to_string()]);
        assert_eq!(slice_cols, vec!["unmapped.authorization_info".to_string()]);

        // Guardrail: never treat `raw_data` or `message` as structured JSON parent columns
        assert!(find_json_string_parent_col("raw_data.secret", |p| avail.contains(p)).is_none());
        assert!(find_json_string_parent_col("message.foo", |p| avail.contains(p)).is_none());
    }

    #[test]
    fn regression_flat_dotted_fallback_with_sibling_brackets_and_mixed_shape_projection() {
        // 1. Flat dotted key fallback MUST still run when an unrelated nested sibling (`a`) exists!
        let doc = serde_json::json!({
            "unmapped": {
                "a": { "x": 1 },
                "a.b": "v",
                "fw.match_details": "[{\"conditionType\":\"SQL_INJECTION\"}]"
            }
        });
        assert_eq!(
            extract_json_values_owned(&doc, "unmapped.a.b"),
            vec![serde_json::json!("v")],
            "flat dotted key unmapped['a.b'] must resolve even when nested unmapped['a'] exists"
        );
        // 2. Bracket suffix `[]` stripped when joining flat dotted prefix keys!
        assert_eq!(
            extract_json_values_owned(&doc, "unmapped.fw.match_details[].conditionType"),
            vec![serde_json::json!("SQL_INJECTION")],
            "bracketed flat dotted key must strip `[]` before joining prefix"
        );
        // 3. Mixed-shape projection (P0-5): when BOTH direct child `unmapped.req.user` AND parent
        //    `unmapped.req` exist in the stripe, ALL 3 projection helpers must project BOTH!
        let mut avail = HashSet::new();
        avail.insert("unmapped.req.user".to_string());
        avail.insert("unmapped.req".to_string());
        let mut map: BTreeMap<String, ()> = BTreeMap::new();
        map.insert("unmapped.req.user".to_string(), ());
        map.insert("unmapped.req".to_string(), ());
        let slice = vec!["unmapped.req.user".to_string(), "unmapped.req".to_string()];

        let (seg_cols, _) = CompatAdapter::physical_columns_for_segment_with_arrays(
            &["unmapped.req.user".to_string()],
            OcsfVersion::V1_10,
            6003,
            None,
            Some(&avail),
            0,
        );
        let (stripe_cols, _) = CompatAdapter::physical_columns_for_stripe_map(
            &["unmapped.req.user".to_string()],
            OcsfVersion::V1_10,
            6003,
            None,
            &map,
            0,
        );
        let (slice_cols, _) = CompatAdapter::physical_columns_for_slice(
            &["unmapped.req.user".to_string()],
            OcsfVersion::V1_10,
            6003,
            None,
            &slice,
            0,
        );
        for (label, cols) in [
            ("seg", seg_cols),
            ("stripe", stripe_cols),
            ("slice", slice_cols),
        ] {
            assert!(
                cols.contains(&"unmapped.req.user".to_string())
                    && cols.contains(&"unmapped.req".to_string()),
                "{label} mixed-shape projection must include both child and parent, got {cols:?}"
            );
        }
    }
}

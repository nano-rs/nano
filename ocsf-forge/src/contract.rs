// SPDX-License-Identifier: AGPL-3.0-or-later

//! Embedded OCSF 1.9.0 schema contract oracle, offline event validator, automatic
//! `metadata.profiles` inference, and compact class grounding card generator.
//! Owned by Worker 1 (`NAN-6003`).

use crate::types::{ClassGroundingCard, Diagnostic, FieldShapeProfile, OcsfValidationResult};
use anyhow::{anyhow, Context, Result};
use flate2::read::GzDecoder;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::sync::{Arc, OnceLock, RwLock};

/// Embedded official compiled OCSF 1.9.0 schema contract (`~30.7 KiB` gzipped).
pub const EMBEDDED_OCSF_1_9_0_CONTRACT_GZ: &[u8] =
    include_bytes!("../assets/ocsf-1.9.0-contract.json.gz");

/// Embedded official compiled OCSF 1.10.0 schema contract (`~35.3 KiB` gzipped — default latest).
pub const EMBEDDED_OCSF_1_10_0_CONTRACT_GZ: &[u8] =
    include_bytes!("../assets/ocsf-1.10.0-contract.json.gz");

const GATE_CONTRACT: &str = "gate3_contract";

/// Maximum object nesting depth before halting recursive validation.
const MAX_OBJECT_DEPTH: usize = 32;

/// Upper bound on decompressed OCSF contract JSON size (16 MiB) to guard against gzip bombs.
const MAX_CONTRACT_JSON_BYTES: u64 = 16 * 1024 * 1024;

/// Secondary enrichment-style attributes omitted from compact grounding cards.
const SECONDARY_OBJECTS: [&str; 2] = ["observables", "enrichments"];

/// High-signal SIEM OCSF paths prioritized when building compact grounding cards.
const CURATED_KEY_PATHS: &[(&str, &str)] = &[
    // Network & endpoints
    ("src_endpoint.ip", "source IPv4/IPv6"),
    ("src_endpoint.port", "source TCP/UDP port"),
    ("src_endpoint.hostname", "source hostname"),
    ("dst_endpoint.ip", "destination IPv4/IPv6"),
    ("dst_endpoint.port", "destination TCP/UDP port"),
    ("dst_endpoint.hostname", "destination hostname/FQDN"),
    ("connection_info.protocol_name", "L4 protocol name (tcp/udp)"),
    ("connection_info.direction_id", "traffic direction enum (0..4,99)"),
    ("traffic.bytes_in", "bytes received"),
    ("traffic.bytes_out", "bytes sent"),
    ("traffic.bytes", "total bytes"),
    // HTTP
    ("http_request.http_method", "HTTP verb (GET/POST/CONNECT)"),
    ("http_request.url.url_string", "full request URL"),
    ("http_request.url.hostname", "request URL host"),
    ("http_request.url.path", "request URL path"),
    ("http_request.user_agent", "client User-Agent"),
    ("http_request.referrer", "HTTP Referer"),
    ("http_response.code", "HTTP status code (int)"),
    ("http_response.length", "HTTP response byte length"),
    ("http_response.message", "HTTP status reason"),
    // DNS
    ("query.hostname", "queried DNS domain"),
    ("query.type", "DNS record type (A/AAAA/TXT)"),
    ("rcode", "DNS response code name"),
    ("rcode_id", "DNS response code enum"),
    ("answers.rdata", "DNS answer record data"),
    ("answers.type", "DNS answer record type"),
    // Process
    ("process.name", "child process basename"),
    ("process.pid", "child process PID"),
    ("process.cmd_line", "child full command line"),
    ("process.file.path", "child executable path"),
    ("process.file.hashes", "child binary hashes[]"),
    ("process.parent_process.name", "parent process basename"),
    ("process.parent_process.pid", "parent process PID"),
    ("process.parent_process.cmd_line", "parent command line"),
    ("process.parent_process.file.path", "parent executable path"),
    ("process.user.name", "process owner username"),
    // Identity / Actor
    ("user.name", "target/authenticated account name"),
    ("user.uid", "target account UID/SID"),
    ("user.domain", "target account domain"),
    ("user.email_addr", "target account email"),
    ("actor.user.name", "initiating/acting username"),
    ("actor.user.uid", "initiating user UID/SID"),
    ("actor.user.domain", "initiating user domain"),
    ("actor.process.name", "initiating/parent process name"),
    ("actor.process.pid", "initiating/parent process PID"),
    ("actor.process.cmd_line", "initiating/parent command line"),
    ("actor.process.file.path", "initiating/parent executable path"),
    ("actor.session.uid", "acting session UID"),
    ("session.uid", "session UID"),
    // Authentication
    ("auth_protocol", "auth protocol name (Kerberos/NTLM/OIDC)"),
    ("auth_protocol_id", "auth protocol enum"),
    ("logon_type", "logon type name"),
    ("logon_type_id", "logon type enum"),
    ("is_mfa", "MFA used (bool)"),
    ("is_remote", "remote logon (bool)"),
    ("service.name", "authenticated service/app name"),
    // File
    ("file.name", "file basename"),
    ("file.path", "full file path"),
    ("file.size", "file size in bytes"),
    ("file.type_id", "file type enum"),
    ("file.hashes", "file cryptographic hashes[]"),
    // Findings & Evidence (un-gated class-native paths prioritized before profile-gated cloud/API paths)
    ("finding_info.uid", "finding unique identifier"),
    ("finding_info.title", "finding title"),
    ("finding_info.desc", "finding description"),
    ("evidences.device.hostname", "evidence endpoint hostname"),
    ("evidences.device.ip", "evidence endpoint IP"),
    ("evidences.device.os.name", "evidence endpoint OS name"),
    ("evidences.file.path", "evidence file path"),
    ("evidences.file.name", "evidence file basename"),
    ("evidences.file.hashes", "evidence file hashes[]"),
    ("evidences.process.name", "evidence process name"),
    ("evidences.process.pid", "evidence process PID"),
    ("evidences.actor.user.name", "evidence actor username"),
    ("evidences.src_endpoint.ip", "evidence source IP"),
    ("evidences.dst_endpoint.ip", "evidence destination IP"),
    ("malware.name", "malware/signature name"),
    ("malware.classification_ids", "malware classification enum[]"),
    // API & Cloud
    ("api.operation", "API operation / action name"),
    ("api.service.name", "API service name"),
    ("api.request.uid", "API request ID"),
    ("api.response.code", "API response code"),
    ("api.response.error", "API error code"),
    ("api.response.message", "API response message"),
    ("cloud.provider", "cloud provider (AWS/Azure/GCP)"),
    ("cloud.region", "cloud region"),
    ("cloud.account.uid", "cloud account/subscription ID"),
    ("resources.uid", "affected resource UID/ARN"),
    ("resources.name", "affected resource name"),
    // Host / Device
    ("device.hostname", "reporting endpoint hostname"),
    ("device.ip", "reporting endpoint IP"),
    ("device.uid", "reporting endpoint UID"),
    ("device.os.name", "endpoint OS name"),
    // Security control
    ("disposition_id", "security control disposition enum"),
    ("disposition", "security control disposition label"),
    ("action_id", "security control action enum (1=Allowed,2=Denied)"),
    ("action", "security control action label"),
    ("firewall_rule.name", "matched firewall/policy rule"),
    ("policy.name", "matched security/DLP policy name"),
    ("policy.uid", "matched security/DLP policy identifier"),
    ("finding_info.analytic.name", "detector or analytic rule name"),
    ("evidences.actor.user.name", "evidence actor username"),
    ("evidences.actor.user.email_addr", "evidence actor email"),
    ("evidences.file.path", "evidence file path"),
    ("evidences.file.hashes", "evidence file hashes[]"),
    // Windows Registry
    ("reg_key.path", "registry key path"),
    ("reg_value.name", "registry value name"),
    ("reg_value.data", "registry value data"),
    // Email
    ("email.from", "sender email address"),
    ("email.to", "recipient email addresses[]"),
    ("email.subject", "email subject"),
    ("email.message_uid", "SMTP Message-ID"),
    ("email.size", "email size in bytes"),
    ("email.files.name", "attached file name"),
    ("email.files.hashes", "attached file hashes[]"),
    ("email.urls.url_string", "extracted URL string"),
    ("email_auth.spf", "SPF verification result"),
    ("email_auth.dkim", "DKIM verification result"),
    ("email_auth.dmarc", "DMARC verification result"),
    ("smtp_hello", "SMTP HELO/EHLO hostname"),
    // Status & metadata
    ("status_id", "outcome status enum (0=Unknown,1=Success,2=Failure)"),
    ("status", "outcome status label"),
    ("status_code", "vendor status/error code"),
    ("status_detail", "status detail reason"),
    ("message", "human-readable event summary"),
    ("metadata.version", "OCSF schema version"),
    ("metadata.product.name", "log source product name"),
    ("metadata.product.vendor_name", "log source vendor name"),
];

#[derive(Debug, Deserialize)]
struct ContractFile {
    version: String,
    classes: BTreeMap<String, SchemaItem>,
    objects: BTreeMap<String, SchemaItem>,
    profiles: Vec<String>,
    types: BTreeMap<String, DataType>,
}

#[derive(Debug, Deserialize)]
struct SchemaItem {
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    attributes: BTreeMap<String, Attribute>,
    #[serde(default)]
    constraints: Constraints,
}

#[derive(Debug, Default, Deserialize)]
struct Constraints {
    #[serde(default)]
    at_least_one: Vec<String>,
    #[serde(default)]
    just_one: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Attribute {
    #[serde(rename = "type")]
    type_name: String,
    #[serde(default)]
    object_type: Option<String>,
    #[serde(default)]
    is_array: bool,
    #[serde(default)]
    requirement: String,
    #[serde(default)]
    profiles: Vec<String>,
    #[serde(default)]
    enum_values: Vec<String>,
    #[serde(default)]
    sibling: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct DataType {
    #[serde(rename = "type")]
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    range: Vec<f64>,
    #[serde(default)]
    max_len: Option<usize>,
    #[serde(default)]
    values: Vec<Value>,
}

/// Primitive leaf type classification for automatic compile-time coercion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractFieldType {
    String,
    Integer,
    Float,
    Boolean,
    Object,
    Json,
}

/// Resolved OCSF contract metadata for a dotted attribute path on a specific class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractPathInfo {
    pub field_type: ContractFieldType,
    pub is_array: bool,
    pub is_port: bool,
    pub is_email: bool,
    pub is_uuid: bool,
    pub is_ip: bool,
    pub is_mac: bool,
    pub is_hostname: bool,
    pub is_timestamp: bool,
    pub is_url: bool,
    pub is_datetime: bool,
}

/// A single bindable primitive leaf attribute reachable on an OCSF class up to `max_depth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindableLeafPath {
    /// Full canonical dotted OCSF path (e.g. `"ai_model.name"`, `"device.container.image.name"`).
    pub path: String,
    /// Immediate parent object dotted path (e.g. `"ai_model"`, `"device.container.image"`), or `""` for top-level.
    pub parent_object_path: String,
    /// Parent OCSF object schema name (e.g. `"ai_model"`, `"image"`), or `None` for top-level class attrs.
    pub parent_object_type: Option<String>,
    /// Final attribute segment name (e.g. `"name"`, `"stop_reason_id"`).
    pub leaf_name: String,
    /// Primitive & semantic type flags.
    pub info: ContractPathInfo,
    /// Raw OCSF data type name (`"string_t"`, `"ip_t"`, `"timestamp_t"`, `"uuid_t"`, etc.).
    pub type_name: String,
    /// `"required" | "recommended" | "optional"`.
    pub requirement: String,
    /// Deduplicated profile names required along the entire path from class root to this leaf.
    pub profiles: Vec<String>,
    /// Allowed enum values from the contract (empty if non-enum).
    pub enum_values: Vec<String>,
    /// Sibling string/id attribute name if defined (e.g. `Some("stop_reason")` for `stop_reason_id`).
    pub sibling: Option<String>,
    /// Optional curated `(lowercased_alias -> enum_int)` map verified against `enum_values`.
    pub enum_caption_map: Option<&'static [(&'static str, i64)]>,
    /// True if any ancestor object segment on the path is an array-of-objects (`is_array == true`).
    pub ancestor_is_array: bool,
    /// Segment count (`1` for top-level, up to `max_depth`).
    pub depth: usize,
}

/// Schema-driven object guard metadata derived directly from the active OCSF contract.
/// Covers all 201+ OCSF objects generically without hand-coded leaf-name tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectContractRule {
    pub object_type: String,
    /// Required direct attributes whose primitive type is `integer_t` and whose enum includes
    /// `"0"` (`Unknown`), represented as `(attr_name, is_array)`.
    pub zero_enum_required_attrs: Vec<(String, bool)>,
    /// Required direct attributes that cannot be generically defaulted (entities/identifiers).
    pub non_defaultable_required_attrs: Vec<String>,
    /// Direct `at_least_one` constraint attribute names.
    pub at_least_one: Vec<String>,
    /// Direct `just_one` constraint attribute names.
    pub just_one: Vec<String>,
}

/// Compiled offline OCSF 1.9.0 schema contract oracle.
pub struct OcsfContract {
    contract: ContractFile,
    class_by_uid: HashMap<u32, String>,
    /// Union of top-level attribute names across every class in this contract
    /// (O(1) collision oracle for bare `unmapped.*` vendor field resolution).
    top_level_attrs: HashSet<String>,
    profiles: HashSet<String>,
    regexes: HashMap<String, Regex>,
    bindable_leaves_cache: RwLock<HashMap<(u32, usize), Arc<Vec<BindableLeafPath>>>>,
}

impl OcsfContract {
    /// Default latest embedded OCSF schema singleton (OCSF `1.10.0`, compiled once per process).
    pub fn global() -> &'static Self {
        Self::v1_10_0()
    }

    /// Embedded OCSF `1.10.0` schema contract singleton (`88` classes, `201` objects, `16` profiles).
    pub fn v1_10_0() -> &'static Self {
        static INSTANCE: OnceLock<OcsfContract> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            Self::from_gzip_bytes(EMBEDDED_OCSF_1_10_0_CONTRACT_GZ)
                .expect("embedded OCSF 1.10.0 contract asset must decompress and parse cleanly")
        })
    }

    /// Embedded OCSF `1.9.0` schema contract singleton for backwards-compatible validation.
    pub fn v1_9_0() -> &'static Self {
        static INSTANCE: OnceLock<OcsfContract> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            Self::from_gzip_bytes(EMBEDDED_OCSF_1_9_0_CONTRACT_GZ)
                .expect("embedded OCSF 1.9.0 contract asset must decompress and parse cleanly")
        })
    }

    /// Load and compile an OCSF schema contract from gzip-compressed JSON bytes
    /// (supports 1.9.0, 2.0.0, or any future OCSF contract JSON export).
    pub fn from_gzip_bytes(bytes: &[u8]) -> Result<Self> {
        let mut decoder = GzDecoder::new(bytes).take(MAX_CONTRACT_JSON_BYTES + 1);
        let mut json = Vec::new();
        decoder
            .read_to_end(&mut json)
            .context("decompressing OCSF schema contract gzip bytes")?;
        if json.len() as u64 > MAX_CONTRACT_JSON_BYTES {
            return Err(anyhow!(
                "decompressed OCSF schema contract exceeds {MAX_CONTRACT_JSON_BYTES} byte limit"
            ));
        }
        Self::from_json_slice(&json)
    }

    /// Load and compile an OCSF schema contract from raw UTF-8 JSON bytes
    /// (supports 1.9.0, 2.0.0, or any future OCSF contract JSON export).
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self> {
        let contract: ContractFile =
            serde_json::from_slice(bytes).context("parsing OCSF schema contract JSON")?;
        if contract.version.trim().is_empty() {
            return Err(anyhow!("OCSF schema contract `version` must not be empty"));
        }
        let class_by_uid = contract
            .classes
            .iter()
            .filter_map(|(name, class)| class.uid.map(|uid| (uid, name.clone())))
            .collect();
        let mut top_level_attrs = HashSet::new();
        for class in contract.classes.values() {
            for attr in class.attributes.keys() {
                top_level_attrs.insert(attr.clone());
            }
        }
        let profiles = contract.profiles.iter().cloned().collect();
        let mut regexes = HashMap::new();
        for (name, data_type) in &contract.types {
            if let Some(pattern) = data_type.regex.as_deref() {
                let compiled = Regex::new(pattern)
                    .with_context(|| format!("compiling OCSF data type regex for {name}"))?;
                regexes.insert(name.clone(), compiled);
            }
        }
        Ok(Self {
            contract,
            class_by_uid,
            top_level_attrs,
            profiles,
            regexes,
            bindable_leaves_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Embedded OCSF schema version string (e.g. `"1.9.0"`).
    pub fn version(&self) -> &str {
        &self.contract.version
    }

    /// Returns `true` when `name` is a defined top-level attribute or object
    /// root on ANY class of this OCSF contract (O(1) lookup).
    pub fn has_top_level_attribute(&self, name: &str) -> bool {
        self.top_level_attrs.contains(name)
    }

    /// Whether `class_uid` is defined in the embedded OCSF 1.9.0 contract.
    pub fn has_class(&self, class_uid: u32) -> bool {
        self.class_by_uid.contains_key(&class_uid)
    }

    /// All defined OCSF `class_uid` values, sorted ascending.
    pub fn class_uids(&self) -> Vec<u32> {
        let mut uids: Vec<u32> = self.class_by_uid.keys().copied().collect();
        uids.sort_unstable();
        uids
    }

    /// All valid OCSF profile names defined in the embedded contract.
    pub fn valid_profiles(&self) -> Vec<&str> {
        self.contract.profiles.iter().map(String::as_str).collect()
    }

    /// Return `(Human Class Name, category_uid, Human Category Name)` for a valid OCSF class.
    pub fn class_metadata(&self, class_uid: u32) -> Option<(String, u32, String)> {
        let key = self.class_by_uid.get(&class_uid)?;
        let class = self.contract.classes.get(key)?;
        let category_uid = class
            .attributes
            .get("category_uid")
            .and_then(|attr| attr.enum_values.first())
            .and_then(|val| val.parse::<u32>().ok())
            .unwrap_or(class_uid / 1000);
        let class_name = human_class_name(class_uid, key);
        let category_name = human_category_name(category_uid).to_string();
        Some((class_name, category_uid, category_name))
    }

    /// All valid `activity_id` integer enum values defined for `class_uid`, sorted ascending.
    pub fn valid_activity_ids(&self, class_uid: u32) -> Vec<u32> {
        let Some(class) = self.class_schema(class_uid) else {
            return Vec::new();
        };
        let Some(attr) = class.attributes.get("activity_id") else {
            return Vec::new();
        };
        let mut ids: Vec<u32> = attr
            .enum_values
            .iter()
            .filter_map(|v| v.parse::<u32>().ok())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Human-readable OCSF `activity_name` caption for `(class_uid, activity_id)`.
    /// Returns `None` if the class or `activity_id` is not valid in OCSF 1.9.0.
    pub fn activity_enum_name(&self, class_uid: u32, activity_id: u32) -> Option<String> {
        let valid_ids = self.valid_activity_ids(class_uid);
        if !valid_ids.contains(&activity_id) {
            return None;
        }
        Some(lookup_activity_caption(class_uid, activity_id))
    }

    /// Check whether a dotted OCSF attribute path exists on `class_uid` (including profile-gated
    /// attributes, nested objects, arrays, and open-ended `unmapped` / `json_t` sub-paths).
    pub fn attribute_exists(&self, class_uid: u32, dotted_path: &str) -> bool {
        if dotted_path.is_empty() {
            return false;
        }
        let Some(mut current_item) = self.class_schema(class_uid) else {
            return false;
        };
        let segments: Vec<&str> = dotted_path.split('.').map(strip_array_index).collect();
        if segments.len() > MAX_OBJECT_DEPTH {
            return false;
        }
        for (idx, seg) in segments.iter().enumerate() {
            if seg.is_empty() {
                return false;
            }
            let Some(attr) = current_item.attributes.get(*seg) else {
                return false;
            };
            if idx + 1 == segments.len() {
                return true;
            }
            if attr.type_name == "json_t" || self.primitive_type(&attr.type_name) == "json_t" {
                return true;
            }
            if attr.type_name == "object_t" {
                match attr.object_type.as_deref() {
                    Some("object") => return true,
                    Some(obj_name) => {
                        let Some(next) = self.contract.objects.get(obj_name) else {
                            return false;
                        };
                        current_item = next;
                    }
                    None => return false,
                }
            } else {
                return false;
            }
        }
        false
    }

    /// Resolve the leaf OCSF data type, array cardinality, and port flag for a dotted attribute
    /// path on `class_uid` (returns `None` for unknown paths or open-ended `unmapped` / `object`).
    pub fn resolve_path_info(&self, class_uid: u32, dotted_path: &str) -> Option<ContractPathInfo> {
        if dotted_path.is_empty() {
            return None;
        }
        let mut current_item = self.class_schema(class_uid)?;
        let segments: Vec<&str> = dotted_path.split('.').map(strip_array_index).collect();
        if segments.len() > MAX_OBJECT_DEPTH {
            return None;
        }
        for (idx, seg) in segments.iter().enumerate() {
            if seg.is_empty() {
                return None;
            }
            let attr = current_item.attributes.get(*seg)?;
            if idx + 1 == segments.len() {
                let field_type = if attr.type_name == "object_t" {
                    if attr.object_type.as_deref() == Some("object") {
                        return None;
                    }
                    ContractFieldType::Object
                } else {
                    match self.primitive_type(&attr.type_name) {
                        "json_t" => ContractFieldType::Json,
                        "boolean_t" => ContractFieldType::Boolean,
                        "integer_t" | "long_t" | "timestamp_t" => ContractFieldType::Integer,
                        "float_t" => ContractFieldType::Float,
                        _ => ContractFieldType::String,
                    }
                };
                return Some(ContractPathInfo {
                    field_type,
                    is_array: attr.is_array,
                    is_port: attr.type_name == "port_t",
                    is_email: attr.type_name == "email_t",
                    is_uuid: attr.type_name == "uuid_t",
                    is_ip: attr.type_name == "ip_t",
                    is_mac: attr.type_name == "mac_t",
                    is_hostname: attr.type_name == "hostname_t",
                    is_timestamp: attr.type_name == "timestamp_t",
                    is_url: attr.type_name == "url_t",
                    is_datetime: attr.type_name == "datetime_t",
                });
            }
            if attr.type_name == "object_t" {
                match attr.object_type.as_deref() {
                    Some("object") | None => return None,
                    Some(obj_name) => {
                        current_item = self.contract.objects.get(obj_name)?;
                    }
                }
            } else {
                return None;
            }
        }
        None
    }

    /// Return the required direct attribute names on the OCSF object schema at `dotted_path`
    /// (e.g. `answers` -> `["rdata"]` for `dns_answer`). Returns empty if not a known object.
    pub fn required_object_attributes(&self, class_uid: u32, dotted_path: &str) -> Vec<&str> {
        if dotted_path.is_empty() {
            return Vec::new();
        }
        let Some(mut current_item) = self.class_schema(class_uid) else {
            return Vec::new();
        };
        let segments: Vec<&str> = dotted_path.split('.').map(strip_array_index).collect();
        if segments.len() > MAX_OBJECT_DEPTH {
            return Vec::new();
        }
        for seg in &segments {
            if seg.is_empty() {
                return Vec::new();
            }
            let Some(attr) = current_item.attributes.get(*seg) else {
                return Vec::new();
            };
            if attr.type_name != "object_t" {
                return Vec::new();
            }
            let Some(obj_name) = attr.object_type.as_deref() else {
                return Vec::new();
            };
            if obj_name == "object" {
                return Vec::new();
            }
            let Some(next) = self.contract.objects.get(obj_name) else {
                return Vec::new();
            };
            current_item = next;
        }
        current_item
            .attributes
            .iter()
            .filter(|(_, a)| a.requirement == "required")
            .map(|(k, _)| k.as_str())
            .collect()
    }

    /// The class's own required top-level attributes, without the base-event bookkeeping ones
    /// (`activity_id`, `class_uid`, `time`, `metadata`, ...). Round 3 a6: the defining fields of
    /// a class that has no hand-listed key fields.
    pub fn required_class_attributes(&self, class_uid: u32) -> Vec<&str> {
        const BASE: &[&str] = &[
            "activity_id", "activity_name", "category_uid", "category_name", "class_uid",
            "class_name", "severity_id", "severity", "time", "type_uid", "type_name", "metadata",
            "status_id", "status", "message", "raw_data", "observables", "unmapped", "timezone_offset",
            "start_time", "end_time", "duration", "count", "osint", "enrichments", "action_id",
            "action", "disposition_id", "disposition",
        ];
        let Some(item) = self.class_schema(class_uid) else {
            return Vec::new();
        };
        let mut out: Vec<&str> = item
            .attributes
            .iter()
            .filter(|(k, a)| a.requirement == "required" && !BASE.contains(&k.as_str()))
            .map(|(k, _)| k.as_str())
            .collect();
        out.sort_unstable();
        out
    }

    /// Return the direct `at_least_one` constraint attribute names on the OCSF object schema at
    /// `dotted_path` (e.g. `resources` -> `["name", "uid"]`, `location` -> `["city", "country", ...]`).
    /// Returns empty if not a known object or if no `at_least_one` constraint is defined.
    pub fn object_at_least_one_constraints(&self, class_uid: u32, dotted_path: &str) -> Vec<&str> {
        if dotted_path.is_empty() {
            return Vec::new();
        }
        let Some(mut current_item) = self.class_schema(class_uid) else {
            return Vec::new();
        };
        let segments: Vec<&str> = dotted_path.split('.').map(strip_array_index).collect();
        if segments.len() > MAX_OBJECT_DEPTH {
            return Vec::new();
        }
        for seg in &segments {
            if seg.is_empty() {
                return Vec::new();
            }
            let Some(attr) = current_item.attributes.get(*seg) else {
                return Vec::new();
            };
            if attr.type_name != "object_t" {
                return Vec::new();
            }
            let Some(obj_name) = attr.object_type.as_deref() else {
                return Vec::new();
            };
            if obj_name == "object" {
                return Vec::new();
            }
            let Some(next) = self.contract.objects.get(obj_name) else {
                return Vec::new();
            };
            current_item = next;
        }
        current_item
            .constraints
            .at_least_one
            .iter()
            .map(String::as_str)
            .collect()
    }

    /// Resolve schema-driven guard rules for the OCSF object at `dotted_path` on `class_uid`.
    /// Splits unconditional required attributes into:
    /// - `zero_enum_required_attrs`: `integer_t` enums containing `"0"` (`Unknown`), safe to auto-default
    ///   when at least one dynamic attribute is populated.
    /// - `non_defaultable_required_attrs`: entity/identifier attributes that must prune the optional
    ///   sub-object when absent instead of fabricating fake placeholder strings/codes.
    pub fn object_rule_at_path(
        &self,
        class_uid: u32,
        dotted_path: &str,
    ) -> Option<ObjectContractRule> {
        if dotted_path.is_empty() || dotted_path.starts_with("unmapped") {
            return None;
        }
        let mut current_item = self.class_schema(class_uid)?;
        let segments: Vec<&str> = dotted_path.split('.').map(strip_array_index).collect();
        if segments.len() > MAX_OBJECT_DEPTH {
            return None;
        }
        let mut resolved_type = String::new();
        for seg in &segments {
            if seg.is_empty() {
                return None;
            }
            let attr = current_item.attributes.get(*seg)?;
            if attr.type_name != "object_t" {
                return None;
            }
            let obj_name = attr.object_type.as_deref()?;
            if obj_name == "object" {
                return None;
            }
            let next = self.contract.objects.get(obj_name)?;
            resolved_type = obj_name.to_string();
            current_item = next;
        }
        if resolved_type.is_empty() {
            return None;
        }

        let mut zero_enum_required_attrs = Vec::new();
        let mut non_defaultable_required_attrs = Vec::new();
        for (name, attr) in &current_item.attributes {
            if attr.requirement != "required" || !attr.profiles.is_empty() {
                continue;
            }
            let is_zero_enum_int = self.primitive_type(&attr.type_name) == "integer_t"
                && attr.enum_values.iter().any(|v| v == "0");
            if is_zero_enum_int {
                zero_enum_required_attrs.push((name.clone(), attr.is_array));
            } else {
                non_defaultable_required_attrs.push(name.clone());
            }
        }

        Some(ObjectContractRule {
            object_type: resolved_type,
            zero_enum_required_attrs,
            non_defaultable_required_attrs,
            at_least_one: current_item.constraints.at_least_one.clone(),
            just_one: current_item.constraints.just_one.clone(),
        })
    }

    /// Return `true` if `dotted_path` is required by the OCSF contract for `class_uid`
    /// (every segment along the path is either `requirement == "required"` or participates in its
    /// parent schema item's `at_least_one`/`just_one` constraint). Used by post-CEGIS pruning to
    /// guarantee required/constrained bindings are never stripped.
    pub fn is_path_required(&self, class_uid: u32, dotted_path: &str) -> bool {
        if dotted_path.is_empty() || dotted_path.starts_with("unmapped.") {
            return false;
        }
        let Some(mut current_item) = self.class_schema(class_uid) else {
            return false;
        };
        let segments: Vec<&str> = dotted_path.split('.').map(strip_array_index).collect();
        if segments.len() > MAX_OBJECT_DEPTH {
            return false;
        }
        for (idx, seg) in segments.iter().enumerate() {
            if seg.is_empty() {
                return false;
            }
            let Some(attr) = current_item.attributes.get(*seg) else {
                return false;
            };
            let seg_required = attr.requirement == "required"
                || current_item
                    .constraints
                    .at_least_one
                    .iter()
                    .any(|c| c == seg)
                || current_item.constraints.just_one.iter().any(|c| c == seg);
            if !seg_required {
                return false;
            }
            if idx + 1 == segments.len() {
                return true;
            }
            if attr.type_name != "object_t" {
                return false;
            }
            let Some(obj_name) = attr.object_type.as_deref() else {
                return false;
            };
            if obj_name == "object" {
                return false;
            }
            let Some(next) = self.contract.objects.get(obj_name) else {
                return false;
            };
            current_item = next;
        }
        false
    }

    /// Walk emitted OCSF attribute paths against class and nested object `profiles` annotations
    /// and return the sorted, deduplicated list of required `metadata.profiles`.
    pub fn infer_required_profiles(
        &self,
        class_uid: u32,
        emitted_paths: &BTreeSet<String>,
    ) -> Vec<String> {
        self.infer_required_profiles_with_declared(class_uid, emitted_paths, &BTreeSet::new())
    }

    /// Walk emitted OCSF attribute paths while honoring already-declared valid profiles
    /// (avoiding duplicate alternative profiles when an explicit profile already satisfies an attribute).
    pub fn infer_required_profiles_with_declared(
        &self,
        class_uid: u32,
        emitted_paths: &BTreeSet<String>,
        declared: &BTreeSet<String>,
    ) -> Vec<String> {
        let Some(class) = self.class_schema(class_uid) else {
            return Vec::new();
        };
        let mut required: BTreeSet<String> = declared
            .iter()
            .filter(|p| self.profiles.contains(*p))
            .cloned()
            .collect();
        for raw_path in emitted_paths {
            if raw_path.is_empty() {
                continue;
            }
            let mut current_item = class;
            for seg in raw_path
                .split('.')
                .map(strip_array_index)
                .take(MAX_OBJECT_DEPTH)
            {
                if seg.is_empty() {
                    break;
                }
                let Some(attr) = current_item.attributes.get(seg) else {
                    break;
                };
                if !attr.profiles.is_empty()
                    && !attr.profiles.iter().any(|p| required.contains(p))
                {
                    if let Some(first_valid) = attr
                        .profiles
                        .iter()
                        .find(|p| self.profiles.contains(*p))
                    {
                        required.insert(first_valid.clone());
                    }
                }
                if attr.type_name == "object_t" {
                    match attr.object_type.as_deref() {
                        Some("object") | None => break,
                        Some(obj_name) => {
                            let Some(next) = self.contract.objects.get(obj_name) else {
                                break;
                            };
                            current_item = next;
                        }
                    }
                } else {
                    break;
                }
            }
        }
        required.into_iter().collect()
    }

    /// Expose profile detection over profiled feed fields so offline Layer-2 auto-binding
    /// shares the exact same profile-activation logic as [`Self::grounding_card_for_profile`].
    pub(crate) fn detect_profiles_for_fields(
        &self,
        class_uid: u32,
        feed_fields: &[FieldShapeProfile],
    ) -> Vec<String> {
        let Some(class) = self.class_schema(class_uid) else {
            return Vec::new();
        };
        let signals = FeedSignalIndex::from_fields(feed_fields);
        self.detect_matching_profiles(class, &signals)
    }

    /// Return a curated `(lowercased_source_token, enum_int_id)` caption map for known OCSF 1.10.0
    /// integer enum attributes, verified against the active contract's `enum_values`.
    pub fn enum_caption_map(
        &self,
        class_uid: u32,
        dotted_path: &str,
    ) -> Option<&'static [(&'static str, i64)]> {
        let class = self.class_schema(class_uid)?;
        let segments: Vec<&str> = dotted_path.split('.').map(strip_array_index).collect();
        if segments.is_empty() || segments.len() > MAX_OBJECT_DEPTH {
            return None;
        }
        let mut current = class;
        let mut parent_obj_type: Option<&str> = None;
        let mut leaf_attr: Option<&Attribute> = None;
        for (idx, seg) in segments.iter().enumerate() {
            let attr = current.attributes.get(*seg)?;
            if idx + 1 == segments.len() {
                leaf_attr = Some(attr);
            } else if attr.type_name == "object_t" {
                let obj_name = attr.object_type.as_deref()?;
                if obj_name == "object" {
                    return None;
                }
                parent_obj_type = Some(obj_name);
                current = self.contract.objects.get(obj_name)?;
            } else {
                return None;
            }
        }
        let attr = leaf_attr?;
        if attr.enum_values.is_empty() {
            return None;
        }
        let leaf = *segments.last()?;
        let table = enum_caption_table_for(parent_obj_type, leaf)?;
        // Verify every mapped ID exists in the active contract version (1.9 / 1.10 / 2.0 safe).
        if table
            .iter()
            .all(|(_, id)| attr.enum_values.iter().any(|ev| ev == &id.to_string()))
        {
            Some(table)
        } else {
            None
        }
    }

    /// Enumerate all bindable primitive leaf paths reachable on `class_uid` up to `max_depth`.
    /// Skips auto-emitted envelope fields, `unmapped`, `raw_data*`, `observables`, nested
    /// `enrichments`, `metadata.{version,uid,log_source,product,profiles}`, `*_dt` mirrors,
    /// open-ended `object` / `json_t`, and cyclic object traversals.
    pub fn enumerate_bindable_leaf_paths_cached(
        &self,
        class_uid: u32,
        max_depth: usize,
    ) -> Arc<Vec<BindableLeafPath>> {
        let clamped = max_depth.clamp(1, 5);
        if let Ok(guard) = self.bindable_leaves_cache.read() {
            if let Some(hit) = guard.get(&(class_uid, clamped)) {
                return Arc::clone(hit);
            }
        }
        let computed = Arc::new(self.enumerate_bindable_leaf_paths(class_uid, clamped));
        if let Ok(mut guard) = self.bindable_leaves_cache.write() {
            guard.insert((class_uid, clamped), Arc::clone(&computed));
        }
        computed
    }

    pub fn enumerate_bindable_leaf_paths(
        &self,
        class_uid: u32,
        max_depth: usize,
    ) -> Vec<BindableLeafPath> {
        let Some(class) = self.class_schema(class_uid) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut visited_objs: Vec<&str> = Vec::new();
        let mut inherited_profiles: Vec<String> = Vec::new();
        self.collect_bindable_leaves(
            class,
            None,
            "",
            0,
            max_depth.clamp(1, 5),
            false,
            &mut visited_objs,
            &mut inherited_profiles,
            &mut out,
        );
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_bindable_leaves<'a>(
        &'a self,
        item: &'a SchemaItem,
        parent_obj_type: Option<&'a str>,
        prefix: &str,
        depth: usize,
        max_depth: usize,
        ancestor_is_array: bool,
        visited_objs: &mut Vec<&'a str>,
        inherited_profiles: &mut Vec<String>,
        out: &mut Vec<BindableLeafPath>,
    ) {
        if depth >= max_depth {
            return;
        }
        for (name, attr) in &item.attributes {
            if depth == 0
                && matches!(
                    name.as_str(),
                    "class_uid"
                        | "class_name"
                        | "category_uid"
                        | "category_name"
                        | "type_uid"
                        | "type_name"
                        | "activity_id"
                        | "activity_name"
                        | "severity_id"
                        | "severity"
                        | "time"
                        | "time_dt"
                        | "timezone_offset"
                        | "unmapped"
                        | "raw_data"
                        | "raw_data_size"
                        | "raw_data_hash"
                        | "observables"
                        | "enrichments"
                        | "evidences"
                )
            {
                continue;
            }
            if name.ends_with("_dt") || matches!(name.as_str(), "unmapped" | "raw_data" | "observables") {
                continue;
            }
            if depth >= 1 && SECONDARY_OBJECTS.contains(&name.as_str()) {
                continue;
            }
            let full_path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            if matches!(
                full_path.as_str(),
                "metadata.version"
                    | "metadata.profiles"
                    | "metadata.product"
                    | "metadata.log_source"
            ) || full_path.starts_with("metadata.product.")
                || full_path.starts_with("metadata.log_source.")
            {
                continue;
            }

            let prev_prof_len = inherited_profiles.len();
            for p in &attr.profiles {
                if self.profiles.contains(p) && !inherited_profiles.contains(p) {
                    inherited_profiles.push(p.clone());
                }
            }

            if attr.type_name == "object_t" {
                if depth + 1 < max_depth {
                    if let Some(obj_name) = attr.object_type.as_deref() {
                        if obj_name != "object" && !visited_objs.contains(&obj_name) {
                            if let Some(obj_schema) = self.contract.objects.get(obj_name) {
                                visited_objs.push(obj_name);
                                self.collect_bindable_leaves(
                                    obj_schema,
                                    Some(obj_name),
                                    &full_path,
                                    depth + 1,
                                    max_depth,
                                    ancestor_is_array || attr.is_array,
                                    visited_objs,
                                    inherited_profiles,
                                    out,
                                );
                                visited_objs.pop();
                            }
                        }
                    }
                }
                inherited_profiles.truncate(prev_prof_len);
                continue;
            }

            let prim = self.primitive_type(&attr.type_name);
            if prim == "json_t" || attr.type_name == "datetime_t" {
                inherited_profiles.truncate(prev_prof_len);
                continue;
            }
            let field_type = match prim {
                "boolean_t" => ContractFieldType::Boolean,
                "integer_t" | "long_t" | "timestamp_t" => ContractFieldType::Integer,
                "float_t" => ContractFieldType::Float,
                _ => ContractFieldType::String,
            };
            let info = ContractPathInfo {
                field_type,
                is_array: attr.is_array,
                is_port: attr.type_name == "port_t",
                is_email: attr.type_name == "email_t",
                is_uuid: attr.type_name == "uuid_t",
                is_ip: attr.type_name == "ip_t",
                is_mac: attr.type_name == "mac_t",
                is_hostname: attr.type_name == "hostname_t",
                is_timestamp: attr.type_name == "timestamp_t",
                is_url: attr.type_name == "url_t",
                is_datetime: attr.type_name == "datetime_t",
            };
            let enum_caption_map = if !attr.enum_values.is_empty() {
                enum_caption_table_for(parent_obj_type, name.as_str()).filter(|tbl| {
                    tbl.iter()
                        .all(|(_, id)| attr.enum_values.iter().any(|ev| ev == &id.to_string()))
                })
            } else {
                None
            };

            out.push(BindableLeafPath {
                path: full_path,
                parent_object_path: prefix.to_string(),
                parent_object_type: parent_obj_type.map(str::to_string),
                leaf_name: name.clone(),
                info,
                type_name: attr.type_name.clone(),
                requirement: attr.requirement.clone(),
                profiles: inherited_profiles.clone(),
                enum_values: attr.enum_values.clone(),
                sibling: attr.sibling.clone(),
                enum_caption_map,
                ancestor_is_array,
                depth: depth + 1,
            });
            inherited_profiles.truncate(prev_prof_len);
        }
    }

    /// Generate a compact (~500 token) per-class OCSF grounding card for synthesis prompts.
    pub fn grounding_card(&self, class_uid: u32) -> Option<ClassGroundingCard> {
        let (class_name, category_uid, category_name) = self.class_metadata(class_uid)?;
        let class = self.class_schema(class_uid)?;

        let required_attributes: Vec<String> = class
            .attributes
            .iter()
            .filter(|(_, attr)| attr.requirement == "required" && attr.profiles.is_empty())
            .map(|(name, _)| name.clone())
            .collect();

        let recommended_attributes: Vec<String> = class
            .attributes
            .iter()
            .filter(|(name, attr)| {
                attr.requirement == "recommended"
                    && attr.profiles.is_empty()
                    && !SECONDARY_OBJECTS.contains(&name.as_str())
            })
            .map(|(name, _)| name.clone())
            .collect();

        let constraints_at_least_one = class.constraints.at_least_one.clone();
        let constraints_just_one = class.constraints.just_one.clone();

        let activity_enums: Vec<(u32, String)> = self
            .valid_activity_ids(class_uid)
            .into_iter()
            .filter_map(|id| self.activity_enum_name(class_uid, id).map(|name| (id, name)))
            .collect();

        let key_object_paths = self.build_key_object_paths(class_uid, class);
        let compact_prompt_text = self.render_compact_prompt(
            class_uid,
            &class_name,
            category_uid,
            &category_name,
            class,
            &activity_enums,
            &key_object_paths,
            &[],
            &[],
        );

        Some(ClassGroundingCard {
            class_uid,
            class_name,
            category_uid,
            category_name,
            required_attributes,
            recommended_attributes,
            constraints_at_least_one,
            constraints_just_one,
            activity_enums,
            key_object_paths,
            compact_prompt_text,
            matched_profiles: Vec::new(),
            dynamic_optional_paths: Vec::new(),
        })
    }

    /// Generate a dynamic, profile- and field-aware OCSF grounding card tailored to `feed_fields`.
    ///
    /// Automatically detects relevant OCSF profiles across all embedded profiles (e.g. `cloud`,
    /// `container`, `security_control`, `network_proxy`, `load_balancer`, `linux/linux_users`,
    /// `ai_operation`, `osint`, `data_classification`, `incident`, `trace`, `datetime`, `host`,
    /// `physical_site`, `record_integrity`, `macos/macos_users`, or custom 2.0 profiles) and walks
    /// all required, recommended, optional, and matched-profile attributes (up to depth 3) to
    /// surface up to ~50 highest-relevance leaf paths (`path:type[enum_summary]`) without bloating
    /// unrelated feeds.
    pub fn grounding_card_for_profile(
        &self,
        class_uid: u32,
        feed_fields: &[FieldShapeProfile],
    ) -> Option<ClassGroundingCard> {
        if feed_fields.is_empty() {
            return self.grounding_card(class_uid);
        }

        let (class_name, category_uid, category_name) = self.class_metadata(class_uid)?;
        let class = self.class_schema(class_uid)?;

        let signals = FeedSignalIndex::from_fields(feed_fields);
        let matched_profiles = self.detect_matching_profiles(class, &signals);
        let matched_profile_set: HashSet<&str> =
            matched_profiles.iter().map(String::as_str).collect();

        let required_attributes: Vec<String> = class
            .attributes
            .iter()
            .filter(|(_, attr)| {
                attr.requirement == "required"
                    && (attr.profiles.is_empty()
                        || attr
                            .profiles
                            .iter()
                            .any(|p| matched_profile_set.contains(p.as_str())))
            })
            .map(|(name, _)| name.clone())
            .collect();

        let recommended_attributes: Vec<String> = class
            .attributes
            .iter()
            .filter(|(name, attr)| {
                attr.requirement == "recommended"
                    && !SECONDARY_OBJECTS.contains(&name.as_str())
                    && (attr.profiles.is_empty()
                        || attr
                            .profiles
                            .iter()
                            .any(|p| matched_profile_set.contains(p.as_str())))
            })
            .map(|(name, _)| name.clone())
            .collect();

        let constraints_at_least_one = class.constraints.at_least_one.clone();
        let constraints_just_one = class.constraints.just_one.clone();

        let activity_enums: Vec<(u32, String)> = self
            .valid_activity_ids(class_uid)
            .into_iter()
            .filter_map(|id| self.activity_enum_name(class_uid, id).map(|name| (id, name)))
            .collect();

        let key_object_paths = self.build_key_object_paths(class_uid, class);
        let dynamic_optional_paths = self.discover_dynamic_optional_paths(
            class,
            &signals,
            &matched_profile_set,
        );

        let compact_prompt_text = self.render_compact_prompt(
            class_uid,
            &class_name,
            category_uid,
            &category_name,
            class,
            &activity_enums,
            &key_object_paths,
            &matched_profiles,
            &dynamic_optional_paths,
        );

        Some(ClassGroundingCard {
            class_uid,
            class_name,
            category_uid,
            category_name,
            required_attributes,
            recommended_attributes,
            constraints_at_least_one,
            constraints_just_one,
            activity_enums,
            key_object_paths,
            compact_prompt_text,
            matched_profiles,
            dynamic_optional_paths,
        })
    }

    /// Offline validation of a single JSON event against this contract's OCSF schema version.
    pub fn validate_event(&self, event: &Value) -> OcsfValidationResult {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        let Some(event_obj) = event.as_object() else {
            errors.push(contract_diag(
                "event_wrong_type",
                "",
                "OCSF event output must be a JSON object",
                Some("Ensure the VRL parser assigns fields onto the root object `.`".to_string()),
            ));
            return self.finish_validation(errors, warnings);
        };

        let profiles = self.extract_and_validate_profiles(event_obj, &mut errors);

        let class_uid_raw = match event_obj.get("class_uid").and_then(Value::as_i64) {
            Some(uid) if uid >= 0 => uid,
            Some(uid) => {
                errors.push(contract_diag(
                    "class_uid_unknown",
                    "class_uid",
                    format!("class_uid {uid} is invalid; OCSF class_uid must be non-negative"),
                    Some(format!(
                        "Set class_uid to a valid OCSF {} class_uid (or 0 for Base Event)",
                        self.version()
                    )),
                ));
                return self.finish_validation(errors, warnings);
            }
            None => {
                errors.push(contract_diag(
                    "class_uid_missing_or_invalid",
                    "class_uid",
                    format!(
                        "class_uid must be an integer identifying an OCSF {} event class",
                        self.version()
                    ),
                    Some("Set integer class_uid (e.g. 4002, 1007, 3002, or 0 for Base Event)".to_string()),
                ));
                return self.finish_validation(errors, warnings);
            }
        };

        let class_uid = match u32::try_from(class_uid_raw) {
            Ok(uid) => uid,
            Err(_) => {
                errors.push(contract_diag(
                    "class_uid_unknown",
                    "class_uid",
                    format!("class_uid {class_uid_raw} is out of range for OCSF {}", self.version()),
                    Some(format!("Use a valid OCSF {} class_uid", self.version())),
                ));
                return self.finish_validation(errors, warnings);
            }
        };

        let Some(class) = self.class_schema(class_uid) else {
            errors.push(contract_diag(
                "class_uid_unknown",
                "class_uid",
                format!(
                    "no OCSF {} event class has class_uid {class_uid}",
                    self.version()
                ),
                Some(format!(
                    "Use a valid OCSF {} class_uid (e.g. 1007, 3002, 4001, 4002, 4003, 6003, or 0)",
                    self.version()
                )),
            ));
            return self.finish_validation(errors, warnings);
        };

        // Base Event (class_uid == 0) fallback with preserved non-empty raw_data is permitted
        // even when minimal fields like severity_id/time/metadata are omitted on unparseable input,
        // while every field that IS present is still validated strictly.
        let base_event_with_raw_data = class_uid == 0
            && event_obj
                .get("raw_data")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());

        self.validate_item(
            event_obj,
            class,
            "",
            &profiles,
            base_event_with_raw_data,
            &mut errors,
            &mut warnings,
        );
        self.validate_version(event_obj, &mut errors);
        self.validate_type_uid(event_obj, &mut errors);

        self.finish_validation(errors, warnings)
    }

    fn class_schema(&self, class_uid: u32) -> Option<&SchemaItem> {
        let key = self.class_by_uid.get(&class_uid)?;
        self.contract.classes.get(key)
    }

    fn finish_validation(
        &self,
        errors: Vec<Diagnostic>,
        warnings: Vec<Diagnostic>,
    ) -> OcsfValidationResult {
        OcsfValidationResult {
            valid: errors.is_empty(),
            schema_version: self.contract.version.clone(),
            errors,
            warnings,
        }
    }

    fn extract_and_validate_profiles(
        &self,
        event: &Map<String, Value>,
        errors: &mut Vec<Diagnostic>,
    ) -> HashSet<String> {
        let mut declared = HashSet::new();
        let Some(profiles_val) = event
            .get("metadata")
            .and_then(Value::as_object)
            .and_then(|meta| meta.get("profiles"))
        else {
            return declared;
        };
        if let Some(arr) = profiles_val.as_array() {
            for item in arr {
                if let Some(profile) = item.as_str() {
                    if self.profiles.contains(profile) {
                        declared.insert(profile.to_string());
                    } else {
                        errors.push(contract_diag(
                            "profile_unknown",
                            "metadata.profiles",
                            format!(
                                "OCSF profile {profile:?} is not defined in schema {}",
                                self.version()
                            ),
                            Some(format!(
                                "Use only valid OCSF {} profiles: {}",
                                self.version(),
                                self.contract.profiles.join(", ")
                            )),
                        ));
                    }
                }
            }
        }
        declared
    }

    fn validate_version(&self, event: &Map<String, Value>, errors: &mut Vec<Diagnostic>) {
        let version = event
            .get("metadata")
            .and_then(Value::as_object)
            .and_then(|meta| meta.get("version"))
            .and_then(Value::as_str);
        if let Some(version) = version {
            if version != self.contract.version {
                errors.push(contract_diag(
                    "version_incompatible",
                    "metadata.version",
                    format!(
                        "event declares OCSF version {version:?}, expected {:?}",
                        self.contract.version
                    ),
                    Some(format!("Set metadata.version to {:?}", self.contract.version)),
                ));
            }
        }
    }

    fn validate_type_uid(&self, event: &Map<String, Value>, errors: &mut Vec<Diagnostic>) {
        let (Some(class_uid), Some(activity_id), Some(type_uid)) = (
            event.get("class_uid").and_then(Value::as_i64),
            event.get("activity_id").and_then(Value::as_i64),
            event.get("type_uid").and_then(Value::as_i64),
        ) else {
            return;
        };
        let expected = class_uid * 100 + activity_id;
        if type_uid != expected {
            errors.push(contract_diag(
                "type_uid_incorrect",
                "type_uid",
                format!(
                    "type_uid must equal class_uid * 100 + activity_id ({expected}), got {type_uid}"
                ),
                Some(format!("Set type_uid to {expected}")),
            ));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_item(
        &self,
        value: &Map<String, Value>,
        item: &SchemaItem,
        path: &str,
        profiles: &HashSet<String>,
        relax_required_here: bool,
        errors: &mut Vec<Diagnostic>,
        warnings: &mut Vec<Diagnostic>,
    ) {
        if path.matches('.').count() >= MAX_OBJECT_DEPTH {
            errors.push(contract_diag(
                "attribute_nesting_too_deep",
                path,
                format!("OCSF objects nest deeper than {MAX_OBJECT_DEPTH} levels"),
                Some("Remove cyclic or overly nested object structures".to_string()),
            ));
            return;
        }

        for (name, attribute) in &item.attributes {
            if !attribute_allowed(attribute, profiles) {
                continue;
            }
            let attribute_path = child_path(path, name);
            match value.get(name) {
                None | Some(Value::Null) if attribute.requirement == "required" => {
                    let suggestion =
                        self.required_missing_suggestion(&attribute_path, attribute, value);
                    let diag = contract_diag(
                        "attribute_required_missing",
                        &attribute_path,
                        format!("required OCSF attribute {attribute_path:?} is missing"),
                        Some(suggestion),
                    );
                    if relax_required_here {
                        warnings.push(diag);
                    } else {
                        errors.push(diag);
                    }
                }
                None | Some(Value::Null) => {}
                Some(child) => {
                    self.validate_attribute(
                        child,
                        attribute,
                        &attribute_path,
                        profiles,
                        errors,
                        warnings,
                    );
                }
            }
        }

        for name in value.keys() {
            match item.attributes.get(name) {
                Some(attribute) if attribute_allowed(attribute, profiles) => {}
                Some(attribute) => {
                    let attribute_path = child_path(path, name);
                    let needed = attribute.profiles.join(" or ");
                    errors.push(contract_diag(
                        "attribute_profile_required",
                        &attribute_path,
                        format!(
                            "attribute {attribute_path:?} requires OCSF profile [{needed}] in metadata.profiles"
                        ),
                        Some(format!(
                            "Add {:?} to metadata.profiles or remove {attribute_path:?}",
                            attribute.profiles[0]
                        )),
                    ));
                }
                None => {
                    let attribute_path = child_path(path, name);
                    let suggestion = unknown_attribute_suggestion(item, name, &attribute_path);
                    errors.push(contract_diag(
                        "attribute_unknown",
                        &attribute_path,
                        format!(
                            "attribute {attribute_path:?} is not defined for this OCSF class/object"
                        ),
                        Some(suggestion),
                    ));
                }
            }
        }

        validate_constraints(value, item, path, errors);
    }

    fn validate_attribute(
        &self,
        value: &Value,
        attribute: &Attribute,
        path: &str,
        profiles: &HashSet<String>,
        errors: &mut Vec<Diagnostic>,
        warnings: &mut Vec<Diagnostic>,
    ) {
        if attribute.is_array {
            let Some(values) = value.as_array() else {
                errors.push(wrong_type(path, "array", value));
                // Unwrap-and-continue when a single object is passed for an object array so Round 1
                // surfaces nested schema constraints in one shot instead of serializing across rounds.
                if attribute.type_name == "object_t" && value.is_object() {
                    self.validate_scalar(
                        value,
                        attribute,
                        &format!("{path}[0]"),
                        profiles,
                        errors,
                        warnings,
                    );
                }
                return;
            };
            for (index, elem) in values.iter().enumerate() {
                self.validate_scalar(
                    elem,
                    attribute,
                    &format!("{path}[{index}]"),
                    profiles,
                    errors,
                    warnings,
                );
            }
        } else {
            self.validate_scalar(value, attribute, path, profiles, errors, warnings);
        }
    }

    fn validate_scalar(
        &self,
        value: &Value,
        attribute: &Attribute,
        path: &str,
        profiles: &HashSet<String>,
        errors: &mut Vec<Diagnostic>,
        warnings: &mut Vec<Diagnostic>,
    ) {
        if attribute.type_name == "object_t" {
            let Some(object) = value.as_object() else {
                errors.push(wrong_type(path, "object", value));
                // Unwrap-and-continue when a single-element `[obj]` array is passed for a scalar
                // object so Round 1 reports nested required/enum diagnostics immediately.
                if let Some(arr) = value.as_array() {
                    if arr.len() == 1 {
                        if let Some(inner) = arr[0].as_object() {
                            if let Some(object_type) = attribute.object_type.as_deref() {
                                if object_type != "object" {
                                    if let Some(schema_object) =
                                        self.contract.objects.get(object_type)
                                    {
                                        self.validate_item(
                                            inner,
                                            schema_object,
                                            path,
                                            profiles,
                                            false,
                                            errors,
                                            warnings,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                return;
            };
            let Some(object_type) = attribute.object_type.as_deref() else {
                errors.push(contract_diag(
                    "schema_contract_invalid",
                    path,
                    "object attribute has no object_type in embedded contract",
                    None,
                ));
                return;
            };
            // Open-ended `object` (notably top-level `unmapped` and `*.xattributes`) accepts
            // arbitrary source-native keys.
            if object_type == "object" {
                return;
            }
            let Some(schema_object) = self.contract.objects.get(object_type) else {
                errors.push(contract_diag(
                    "schema_contract_invalid",
                    path,
                    format!("embedded contract has no object definition for {object_type:?}"),
                    None,
                ));
                return;
            };
            self.validate_item(
                object,
                schema_object,
                path,
                profiles,
                false,
                errors,
                warnings,
            );
            return;
        }

        let primitive = self.primitive_type(&attribute.type_name);
        let type_matches = match primitive {
            // `json_t` (including `enrichments[].data`) allows arbitrary JSON structures.
            "json_t" => true,
            "boolean_t" => value.is_boolean(),
            "integer_t" | "long_t" | "timestamp_t" => value.as_i64().is_some(),
            "float_t" => value.is_number(),
            _ => value.is_string(),
        };
        if !type_matches {
            errors.push(wrong_type(path, primitive, value));
            return;
        }

        // Catch likely epoch-seconds (10 digits) placed into an OCSF epoch-ms `timestamp_t` field.
        if attribute.type_name == "timestamp_t" {
            if let Some(ts) = value.as_i64() {
                if (1_000_000_000..10_000_000_000).contains(&ts) {
                    warnings.push(contract_diag(
                        "timestamp_looks_like_seconds",
                        path,
                        format!(
                            "timestamp {ts} looks like Unix seconds instead of epoch milliseconds"
                        ),
                        Some(format!("Multiply epoch seconds by 1000 (e.g. {})", ts * 1000)),
                    ));
                }
            }
        }

        if !attribute.enum_values.is_empty() {
            let normalized = match value {
                Value::String(v) => Some(v.clone()),
                Value::Number(v) => Some(v.to_string()),
                Value::Bool(v) => Some(v.to_string()),
                _ => None,
            };
            if normalized
                .as_ref()
                .is_some_and(|v| !attribute.enum_values.contains(v))
            {
                let allowed_preview = if attribute.enum_values.len() <= 12 {
                    attribute.enum_values.join(", ")
                } else {
                    format!(
                        "{}, ... ({} total)",
                        attribute.enum_values[..10].join(", "),
                        attribute.enum_values.len()
                    )
                };
                errors.push(contract_diag(
                    "attribute_enum_value_unknown",
                    path,
                    format!("value {value} is not defined by the OCSF enum for {path:?}"),
                    Some(format!("Use one of the valid enum values: [{allowed_preview}]")),
                ));
            }
        }

        self.validate_data_type_constraints(value, &attribute.type_name, path, errors);
    }

    fn primitive_type<'a>(&'a self, type_name: &'a str) -> &'a str {
        let mut current = type_name;
        for _ in 0..8 {
            let Some(parent) = self
                .contract
                .types
                .get(current)
                .and_then(|def| def.parent.as_deref())
            else {
                break;
            };
            current = parent;
        }
        current
    }

    fn validate_data_type_constraints(
        &self,
        value: &Value,
        type_name: &str,
        path: &str,
        errors: &mut Vec<Diagnostic>,
    ) {
        let mut current = Some(type_name);
        for _ in 0..8 {
            let Some(name) = current else { break };
            let Some(def) = self.contract.types.get(name) else {
                break;
            };
            if let (Some(regex), Some(s)) = (self.regexes.get(name), value.as_str()) {
                if !regex.is_match(s) {
                    let suggestion = match name {
                        "ip_t" => format!(
                            "Guard {path:?} with IpGuard so hostnames route to a sibling hostname field"
                        ),
                        "mac_t" => format!("Format {path:?} as XX:XX:XX:XX:XX:XX"),
                        "email_t" => format!("Provide a valid email address for {path:?}"),
                        "datetime_t" => format!("Format {path:?} as RFC3339 (YYYY-MM-DDTHH:MM:SSZ)"),
                        "uuid_t" => format!("Provide a standard UUID string for {path:?}"),
                        _ => format!("Ensure {path:?} matches OCSF type {type_name}"),
                    };
                    errors.push(contract_diag(
                        "attribute_regex_failed",
                        path,
                        format!("value {s:?} does not match OCSF data type {type_name}"),
                        Some(suggestion),
                    ));
                }
            }
            if let (Some(max_len), Some(s)) = (def.max_len, value.as_str()) {
                if s.chars().count() > max_len {
                    errors.push(contract_diag(
                        "attribute_max_len_exceeded",
                        path,
                        format!("value exceeds OCSF maximum length {max_len} for {type_name}"),
                        Some(format!("Truncate or sanitize {path:?} to <= {max_len} chars")),
                    ));
                }
            }
            if def.range.len() == 2 {
                if let Some(num) = value.as_f64() {
                    if num < def.range[0] || num > def.range[1] {
                        errors.push(contract_diag(
                            "attribute_range_failed",
                            path,
                            format!(
                                "value {num} must be between {} and {} for {type_name}",
                                def.range[0], def.range[1]
                            ),
                            Some(format!(
                                "Clamp or validate {path:?} within {}..={}",
                                def.range[0], def.range[1]
                            )),
                        ));
                    }
                }
            }
            if !def.values.is_empty() && !def.values.contains(value) {
                errors.push(contract_diag(
                    "attribute_value_unknown",
                    path,
                    format!("value {value} is not permitted by OCSF data type {type_name}"),
                    Some(format!("Use a valid {type_name} value")),
                ));
            }
            current = def.parent.as_deref();
        }
    }

    fn describe_path_type(&self, class_uid: u32, dotted_path: &str) -> Option<(String, Vec<String>)> {
        let mut current_item = self.class_schema(class_uid)?;
        let mut profiles = Vec::new();
        let segments: Vec<&str> = dotted_path.split('.').collect();
        for (idx, seg) in segments.iter().enumerate() {
            let attr = current_item.attributes.get(*seg)?;
            for p in &attr.profiles {
                if !profiles.contains(p) {
                    profiles.push(p.clone());
                }
            }
            if idx + 1 == segments.len() {
                let t = self.type_label(attr);
                return Some((t, profiles));
            }
            let obj_name = attr.object_type.as_deref()?;
            current_item = self.contract.objects.get(obj_name)?;
        }
        None
    }

    fn build_key_object_paths(
        &self,
        class_uid: u32,
        class: &SchemaItem,
    ) -> Vec<(String, String)> {
        let mut paths = Vec::new();
        let mut seen = HashSet::new();

        for (path, note) in CURATED_KEY_PATHS {
            if let Some((type_lbl, req_profiles)) = self.describe_path_type(class_uid, path) {
                let prof_hint = if req_profiles.is_empty() {
                    String::new()
                } else {
                    format!(" [profile: {}]", req_profiles.join(","))
                };
                paths.push(((*path).to_string(), format!("{type_lbl} - {note}{prof_hint}")));
                seen.insert((*path).to_string());
            }
        }

        // Supplement with required/recommended leaf paths for specialized classes not covered above.
        if paths.len() < 12 {
            for (attr_name, attr) in &class.attributes {
                if paths.len() >= 18 {
                    break;
                }
                if !attr.profiles.is_empty()
                    || attr.requirement == "optional"
                    || SECONDARY_OBJECTS.contains(&attr_name.as_str())
                {
                    continue;
                }
                if attr.type_name == "object_t" {
                    let Some(obj_name) = attr.object_type.as_deref() else {
                        continue;
                    };
                    let Some(obj) = self.contract.objects.get(obj_name) else {
                        continue;
                    };
                    for (sub_name, sub_attr) in &obj.attributes {
                        if paths.len() >= 18 {
                            break;
                        }
                        if sub_attr.type_name == "object_t"
                            || !sub_attr.profiles.is_empty()
                            || sub_attr.requirement == "optional"
                        {
                            continue;
                        }
                        let full = format!("{attr_name}.{sub_name}");
                        if seen.insert(full.clone()) {
                            paths.push((full, self.type_label(sub_attr)));
                        }
                    }
                }
            }
        }

        paths
    }

    #[allow(clippy::too_many_arguments)]
    fn render_compact_prompt(
        &self,
        class_uid: u32,
        class_name: &str,
        category_uid: u32,
        category_name: &str,
        class: &SchemaItem,
        activity_enums: &[(u32, String)],
        key_object_paths: &[(String, String)],
        matched_profiles: &[String],
        dynamic_optional_paths: &[(String, String)],
    ) -> String {
        let mut out = String::with_capacity(if dynamic_optional_paths.is_empty() {
            1800
        } else {
            3400
        });
        out.push_str(&format!(
            "OCSF {} Class: {} (class_uid={}, category_uid={} \"{}\")\n",
            self.version(),
            class_name,
            class_uid,
            category_uid,
            category_name
        ));

        let req_desc: Vec<String> = class
            .attributes
            .iter()
            .filter(|(_, attr)| attr.requirement == "required" && attr.profiles.is_empty())
            .map(|(name, attr)| self.describe_attribute(name, attr))
            .collect();
        out.push_str(&format!("- required: {}\n", req_desc.join("; ")));

        if !class.constraints.at_least_one.is_empty() {
            out.push_str(&format!(
                "- constraint at_least_one: [{}]\n",
                class.constraints.at_least_one.join(", ")
            ));
        }
        if !class.constraints.just_one.is_empty() {
            out.push_str(&format!(
                "- constraint just_one: [{}]\n",
                class.constraints.just_one.join(", ")
            ));
        }

        if !activity_enums.is_empty() {
            let max_display = 16;
            let formatted: Vec<String> = activity_enums
                .iter()
                .take(max_display)
                .map(|(id, name)| format!("{id}={name}"))
                .collect();
            if activity_enums.len() > max_display {
                out.push_str(&format!(
                    "- activity_id: {}, ..., 99=Other ({} total)\n",
                    formatted.join(", "),
                    activity_enums.len()
                ));
            } else {
                out.push_str(&format!("- activity_id: {}\n", formatted.join(", ")));
            }
        }

        // Highlight identity placement when class lacks top-level user/session.
        if let Some(actor_attr) = class.attributes.get("actor") {
            let actor_obj = actor_attr
                .object_type
                .as_deref()
                .and_then(|o| self.contract.objects.get(o));
            let misplaced: Vec<&str> = ["user", "session"]
                .into_iter()
                .filter(|field| {
                    !class.attributes.contains_key(*field)
                        && actor_obj.is_some_and(|obj| obj.attributes.contains_key(*field))
                })
                .collect();
            if !misplaced.is_empty() {
                let prof_note = if actor_attr.profiles.is_empty() {
                    String::new()
                } else {
                    format!(" (requires profile {})", actor_attr.profiles.join("/"))
                };
                out.push_str(&format!(
                    "- identity placement: no top-level {}; use {}{prof_note}\n",
                    misplaced.join("/"),
                    misplaced
                        .iter()
                        .map(|f| format!("actor.{f}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }

        // Compact key nested object paths (cap at 18 to keep baseline card compact).
        if !key_object_paths.is_empty() {
            out.push_str("- key paths:\n");
            for (p, desc) in key_object_paths.iter().take(18) {
                out.push_str(&format!("  * {p} ({desc})\n"));
            }
        }

        if !matched_profiles.is_empty() {
            out.push_str(&format!(
                "- matched OCSF {} profiles (include in explicit_profiles / metadata.profiles when binding their attributes): [{}]\n",
                self.version(),
                matched_profiles.join(", ")
            ));
        }

        if !dynamic_optional_paths.is_empty() {
            let formatted: Vec<String> = dynamic_optional_paths
                .iter()
                .map(|(p, t)| format!("{p}:{t}"))
                .collect();
            out.push_str(&format!(
                "- matched optional/profile leaf paths ({}): {}\n",
                formatted.len(),
                formatted.join("; ")
            ));
        } else {
            // Profile-gated top-level attributes summary (focus on common SIEM profiles for static cards).
            let mut by_profile: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for (name, attr) in &class.attributes {
                for p in &attr.profiles {
                    if matches!(
                        p.as_str(),
                        "host" | "security_control" | "cloud" | "network_proxy" | "datetime"
                    ) {
                        by_profile.entry(p.as_str()).or_default().push(name.as_str());
                    }
                }
            }
            if !by_profile.is_empty() {
                let summary: Vec<String> = by_profile
                    .into_iter()
                    .map(|(p, names)| {
                        let preview: Vec<&str> = names.into_iter().take(5).collect();
                        format!("{p}: [{}]", preview.join(", "))
                    })
                    .collect();
                out.push_str(&format!(
                    "- profile-gated (add to metadata.profiles): {}\n",
                    summary.join("; ")
                ));
            }
        }

        let obj_rules = self.referenced_object_rules(class, matched_profiles);
        if !obj_rules.is_empty() {
            out.push_str(&format!("- object rules: {}\n", obj_rules.join("; ")));
        }

        if class_uid == 0 {
            out.push_str(
                "- Base Event restriction: class_uid=0 has NO src_endpoint, dst_endpoint, user, process, file, http_request, or query; keep only message/status/unmapped.* (or device/actor with host profile).\n",
            );
        }

        out
    }

    fn detect_matching_profiles(
        &self,
        class: &SchemaItem,
        signals: &FeedSignalIndex,
    ) -> Vec<String> {
        let mut available_by_profile: BTreeMap<String, Vec<String>> = BTreeMap::new();
        self.collect_reachable_profile_attrs(
            class,
            "",
            0,
            &mut Vec::new(),
            &mut available_by_profile,
        );

        let mut matched = Vec::new();
        let mut sorted_profiles: Vec<&String> = self.contract.profiles.iter().collect();
        sorted_profiles.sort();
        for profile in sorted_profiles {
            let Some(profile_attr_paths) = available_by_profile.get(profile) else {
                continue;
            };
            if profile_attr_paths.is_empty() {
                continue;
            }
            let is_match = match profile.as_str() {
                "cloud" => signals.has_cloud_signal(),
                "container" => signals.has_container_signal(),
                "security_control" => signals.has_security_control_signal(),
                "network_proxy" => signals.has_network_proxy_signal(),
                "load_balancer" => signals.has_load_balancer_signal(),
                "linux/linux_users" => signals.has_linux_users_signal(),
                "macos/macos_users" => signals.has_macos_users_signal(),
                "host" => signals.has_host_profile_signal(class),
                "datetime" => signals.has_datetime_profile_signal(),
                "osint" => signals.has_osint_signal(),
                "ai_operation" => signals.has_ai_operation_signal(),
                "data_classification" => signals.has_data_classification_signal(),
                "incident" => signals.has_incident_signal(),
                "trace" => signals.has_trace_signal(),
                "physical_site" => signals.has_physical_site_signal(),
                "record_integrity" => signals.has_record_integrity_signal(),
                // Schema-driven fallback for any custom/future OCSF 2.0+ profiles.
                _ => signals.matches_schema_profile_attrs(profile_attr_paths),
            };
            if is_match {
                matched.push(profile.clone());
            }
        }
        matched
    }

    fn collect_reachable_profile_attrs<'a>(
        &'a self,
        item: &'a SchemaItem,
        prefix: &str,
        depth: usize,
        visited_objs: &mut Vec<&'a str>,
        out: &mut BTreeMap<String, Vec<String>>,
    ) {
        const MAX_PROFILE_WALK_DEPTH: usize = 4;
        if depth >= MAX_PROFILE_WALK_DEPTH {
            return;
        }
        for (name, attr) in &item.attributes {
            if matches!(name.as_str(), "unmapped" | "raw_data" | "observables") {
                continue;
            }
            if depth >= 2 && SECONDARY_OBJECTS.contains(&name.as_str()) {
                continue;
            }
            let full = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            for p in &attr.profiles {
                out.entry(p.clone()).or_default().push(full.clone());
            }
            if attr.type_name == "object_t" && depth + 1 < MAX_PROFILE_WALK_DEPTH {
                if let Some(obj_name) = attr.object_type.as_deref() {
                    if obj_name != "object" && !visited_objs.contains(&obj_name) {
                        if let Some(obj) = self.contract.objects.get(obj_name) {
                            visited_objs.push(obj_name);
                            self.collect_reachable_profile_attrs(
                                obj,
                                &full,
                                depth + 1,
                                visited_objs,
                                out,
                            );
                            visited_objs.pop();
                        }
                    }
                }
            }
        }
    }

    fn discover_dynamic_optional_paths(
        &self,
        class: &SchemaItem,
        signals: &FeedSignalIndex,
        matched_profiles: &HashSet<&str>,
    ) -> Vec<(String, String)> {
        const MAX_DYNAMIC_OPTIONAL_PATHS: usize = 20;
        const MAX_WALK_CANDIDATES: usize = 1024;
        const MIN_MATCH_SCORE: f64 = 4.0;
        const GUARANTEED_PER_FEED_FIELD: usize = 2;
        const MAX_PER_FEED_FIELD: usize = 3;
        const MAX_PER_PARENT_ROOT: usize = 5;

        let mut candidates: Vec<DynamicLeafCandidate> = Vec::new();
        let mut visited_objs: Vec<&str> = Vec::new();
        let mut candidate_budget = MAX_WALK_CANDIDATES;
        self.walk_schema_leaves(
            class,
            "",
            0,
            false,
            &[],
            matched_profiles,
            &mut visited_objs,
            signals,
            &mut candidate_budget,
            &mut candidates,
        );

        candidates.retain(|c| c.score >= MIN_MATCH_SCORE);
        candidates.sort_by(|a, b| {
            let sa = (a.score * 1000.0).round() as i64;
            let sb = (b.score * 1000.0).round() as i64;
            sb.cmp(&sa)
                .then_with(|| a.depth.cmp(&b.depth))
                .then_with(|| b.is_profile_gated.cmp(&a.is_profile_gated))
                .then_with(|| a.path.cmp(&b.path))
        });

        let mut selected: Vec<DynamicLeafCandidate> = Vec::with_capacity(MAX_DYNAMIC_OPTIONAL_PATHS);
        let mut seen_paths: HashSet<String> = HashSet::new();
        let mut per_field_count: HashMap<usize, usize> = HashMap::new();
        let mut per_root_count: HashMap<String, usize> = HashMap::new();

        // Pass 1 (Diversity guarantee): pick up to `GUARANTEED_PER_FEED_FIELD` top-scoring
        // OCSF leaves per distinct source field so repetitive sibling objects (e.g. `cumulative_traffic.*`
        // / `proxy_traffic.*`) can never starve unique fields like `ja4`, `lb_name`, or `malware_family`.
        for tier in 0..GUARANTEED_PER_FEED_FIELD {
            let mut by_field: BTreeMap<usize, Vec<&DynamicLeafCandidate>> = BTreeMap::new();
            for cand in &candidates {
                if !seen_paths.contains(&cand.path) {
                    by_field.entry(cand.best_field_idx).or_default().push(cand);
                }
            }
            for (field_idx, field_cands) in by_field {
                if selected.len() >= MAX_DYNAMIC_OPTIONAL_PATHS {
                    break;
                }
                if *per_field_count.get(&field_idx).unwrap_or(&0) > tier {
                    continue;
                }
                if let Some(best) = field_cands.first() {
                    let root = best.path.split('.').next().unwrap_or("").to_string();
                    if *per_root_count.get(&root).unwrap_or(&0) < MAX_PER_PARENT_ROOT
                        && seen_paths.insert(best.path.clone())
                    {
                        *per_field_count.entry(field_idx).or_insert(0) += 1;
                        *per_root_count.entry(root).or_insert(0) += 1;
                        selected.push((*best).clone());
                    }
                }
            }
        }

        // Pass 2: fill remaining budget up to `MAX_DYNAMIC_OPTIONAL_PATHS` by global score
        // subject to per-field and per-parent-root caps.
        for cand in &candidates {
            if selected.len() >= MAX_DYNAMIC_OPTIONAL_PATHS {
                break;
            }
            if seen_paths.contains(&cand.path) {
                continue;
            }
            let root = cand.path.split('.').next().unwrap_or("").to_string();
            if *per_field_count.get(&cand.best_field_idx).unwrap_or(&0) >= MAX_PER_FEED_FIELD
                || *per_root_count.get(&root).unwrap_or(&0) >= MAX_PER_PARENT_ROOT
            {
                continue;
            }
            if seen_paths.insert(cand.path.clone()) {
                *per_field_count.entry(cand.best_field_idx).or_insert(0) += 1;
                *per_root_count.entry(root).or_insert(0) += 1;
                selected.push(cand.clone());
            }
        }

        selected.sort_by(|a, b| {
            let sa = (a.score * 1000.0).round() as i64;
            let sb = (b.score * 1000.0).round() as i64;
            sb.cmp(&sa)
                .then_with(|| a.depth.cmp(&b.depth))
                .then_with(|| a.path.cmp(&b.path))
        });

        selected
            .into_iter()
            .map(|c| (c.path, c.summary))
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_schema_leaves<'a>(
        &'a self,
        item: &'a SchemaItem,
        prefix: &str,
        depth: usize,
        ancestor_array: bool,
        inherited_profiles: &[String],
        matched_profiles: &HashSet<&str>,
        visited_objs: &mut Vec<&'a str>,
        signals: &FeedSignalIndex,
        candidate_budget: &mut usize,
        out: &mut Vec<DynamicLeafCandidate>,
    ) {
        const MAX_LEAF_WALK_DEPTH: usize = 4;
        if depth >= MAX_LEAF_WALK_DEPTH || *candidate_budget == 0 {
            return;
        }
        let allow_datetime = matched_profiles.contains("datetime");
        for (name, attr) in &item.attributes {
            if *candidate_budget == 0 {
                break;
            }
            // Skip auto-emitted envelope boilerplate and open-ended spill buckets.
            if depth == 0
                && matches!(
                    name.as_str(),
                    "class_uid"
                        | "class_name"
                        | "category_uid"
                        | "category_name"
                        | "type_uid"
                        | "type_name"
                        | "activity_id"
                        | "activity_name"
                        | "unmapped"
                        | "raw_data"
                        | "raw_data_hash"
                        | "raw_data_size"
                        | "observables"
                )
            {
                continue;
            }
            if prefix == "metadata"
                && matches!(
                    name.as_str(),
                    "version" | "uid" | "log_source" | "product" | "profiles"
                )
            {
                continue;
            }
            if !allow_datetime && name.ends_with("_dt") {
                continue;
            }
            if depth >= 2 && SECONDARY_OBJECTS.contains(&name.as_str()) {
                continue;
            }
            // Only traverse attributes that are core or unlocked by a matched profile.
            if !attr.profiles.is_empty()
                && !attr
                    .profiles
                    .iter()
                    .any(|p| matched_profiles.contains(p.as_str()))
            {
                continue;
            }

            let full = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };

            let mut eff_profiles: Vec<String> = inherited_profiles.to_vec();
            for p in &attr.profiles {
                if matched_profiles.contains(p.as_str()) && !eff_profiles.contains(p) {
                    eff_profiles.push(p.clone());
                }
            }

            let cur_array = ancestor_array || attr.is_array;
            if attr.type_name == "object_t" {
                let Some(obj_name) = attr.object_type.as_deref() else {
                    continue;
                };
                if obj_name == "object" {
                    continue;
                }
                if depth + 1 < MAX_LEAF_WALK_DEPTH && !visited_objs.contains(&obj_name) {
                    if let Some(obj) = self.contract.objects.get(obj_name) {
                        visited_objs.push(obj_name);
                        self.walk_schema_leaves(
                            obj,
                            &full,
                            depth + 1,
                            cur_array,
                            &eff_profiles,
                            matched_profiles,
                            visited_objs,
                            signals,
                            candidate_budget,
                            out,
                        );
                        visited_objs.pop();
                    }
                }
            } else {
                if let Some((score, best_field_idx)) = score_ocsf_leaf_against_feed(
                    &full,
                    attr,
                    self.primitive_type(&attr.type_name),
                    !eff_profiles.is_empty(),
                    signals,
                ) {
                    if *candidate_budget == 0 {
                        break;
                    }
                    *candidate_budget -= 1;
                    let summary = self.format_dynamic_leaf_summary(
                        attr,
                        ancestor_array,
                        &eff_profiles,
                    );
                    out.push(DynamicLeafCandidate {
                        path: full,
                        summary,
                        score,
                        best_field_idx,
                        is_profile_gated: !eff_profiles.is_empty(),
                        depth: depth + 1,
                    });
                }
            }
        }
    }

    fn format_dynamic_leaf_summary(
        &self,
        attr: &Attribute,
        ancestor_array: bool,
        profiles: &[String],
    ) -> String {
        let mut s = self.type_label(attr);
        if !attr.enum_values.is_empty() {
            if attr.enum_values.len() <= 8 {
                s.push('{');
                s.push_str(&attr.enum_values.join(","));
                s.push('}');
            } else {
                s.push('{');
                s.push_str(&attr.enum_values[..6].join(","));
                s.push_str(&format!(",..({}vals)}}", attr.enum_values.len()));
            }
        }
        if ancestor_array {
            s.push_str("[arr-obj]");
        }
        if !profiles.is_empty() {
            s.push_str(&format!("[profile:{}]", profiles.join(",")));
        }
        s
    }

    fn type_label(&self, attr: &Attribute) -> String {
        if attr.type_name == "object_t" {
            let obj = attr.object_type.as_deref().unwrap_or("object");
            return format!("object<{obj}>{}", if attr.is_array { "[]" } else { "" });
        }
        let label = match (attr.type_name.as_str(), self.primitive_type(&attr.type_name)) {
            ("timestamp_t", _) => "epoch_ms",
            ("ip_t", _) => "ip_t",
            ("port_t", _) => "port_t",
            ("url_t", _) => "url_t",
            ("email_t", _) => "email_t",
            ("mac_t", _) => "mac_t",
            (_, "integer_t" | "long_t") => "int",
            (_, "boolean_t") => "bool",
            (_, "float_t") => "float",
            (_, "json_t") => "json",
            _ => "string",
        };
        format!("{label}{}", if attr.is_array { "[]" } else { "" })
    }

    fn describe_attribute(&self, name: &str, attr: &Attribute) -> String {
        if name == "type_uid" {
            return "type_uid=class_uid*100+activity_id".to_string();
        }
        let mut text = format!("{name}:{}", self.type_label(attr));
        if !attr.enum_values.is_empty() && attr.enum_values.len() <= 10 {
            text.push_str(&format!("{{{}}}", attr.enum_values.join(",")));
        }
        if let Some(sibling) = attr.sibling.as_deref() {
            if matches!(
                name,
                "activity_id" | "severity_id" | "status_id" | "disposition_id" | "action_id"
            ) {
                text.push_str(&format!("(sibling:{sibling})"));
            }
        }
        text
    }

    fn referenced_object_rules(
        &self,
        class: &SchemaItem,
        matched_profiles: &[String],
    ) -> Vec<String> {
        const KEY_SIEM_OBJECT_ATTRS: &[&str] = &[
            "evidences",
            "malware",
            "vulnerabilities",
            "answers",
            "resources",
            "device",
            "file",
            "process",
            "actor",
            "user",
            "src_endpoint",
            "dst_endpoint",
        ];
        let mut queue: std::collections::VecDeque<(String, usize)> = class
            .attributes
            .iter()
            .filter(|(name, attr)| {
                attr.type_name == "object_t"
                    && !SECONDARY_OBJECTS.contains(&name.as_str())
                    && ((attr.requirement != "optional"
                        && (attr.profiles.is_empty()
                            || attr.profiles.iter().any(|p| p == "host")))
                        || class.constraints.at_least_one.contains(name)
                        || class.constraints.just_one.contains(name)
                        || (KEY_SIEM_OBJECT_ATTRS.contains(&name.as_str())
                            && attr.profiles.is_empty())
                        || (!matched_profiles.is_empty()
                            && attr
                                .profiles
                                .iter()
                                .any(|p| matched_profiles.contains(p))))
            })
            .filter_map(|(_, attr)| attr.object_type.clone().map(|o| (o, 0usize)))
            .collect();

        let mut seen = HashSet::new();
        let mut rules = Vec::new();
        while let Some((obj_name, depth)) = queue.pop_front() {
            if obj_name == "object"
                || obj_name == "observable"
                || obj_name == "enrichment"
                || !seen.insert(obj_name.clone())
                || rules.len() >= 26
            {
                continue;
            }
            let Some(obj) = self.contract.objects.get(&obj_name) else {
                continue;
            };
            let mut parts = Vec::new();
            let req: Vec<String> = obj
                .attributes
                .iter()
                .filter(|(_, a)| a.requirement == "required" && a.profiles.is_empty())
                .map(|(n, a)| {
                    if a.type_name == "object_t" && depth < 3 {
                        if let Some(next) = a.object_type.clone() {
                            queue.push_back((next, depth + 1));
                        }
                    }
                    self.describe_attribute(n, a)
                })
                .collect();
            // Also traverse `at_least_one`, `just_one`, and key SIEM nested object attributes
            // (e.g. `evidences.{device,file,process,actor}`, `device.os`, `file.hashes`) up to
            // depth 3 so Round 1 Grounding Cards expose nested object rules up front.
            // Prioritize core SIEM sub-objects ahead of rarer `at_least_one` siblings so
            // `file` -> `fingerprint` and `device` -> `os` are never starved by rule caps.
            if depth < 3 {
                let mut priority_next = Vec::new();
                let mut other_next = Vec::new();
                for (n, a) in &obj.attributes {
                    if a.type_name != "object_t"
                        || SECONDARY_OBJECTS.contains(&n.as_str())
                        || !a.profiles.is_empty()
                    {
                        continue;
                    }
                    let is_core = matches!(
                        n.as_str(),
                        "device"
                            | "os"
                            | "file"
                            | "hashes"
                            | "process"
                            | "actor"
                            | "user"
                            | "src_endpoint"
                            | "dst_endpoint"
                            | "finding_info"
                    );
                    if is_core {
                        if let Some(next) = a.object_type.clone() {
                            priority_next.push((next, depth + 1));
                        }
                    } else if obj.constraints.at_least_one.contains(n)
                        || obj.constraints.just_one.contains(n)
                    {
                        if let Some(next) = a.object_type.clone() {
                            other_next.push((next, depth + 1));
                        }
                    }
                }
                for item in priority_next {
                    queue.push_front(item);
                }
                for item in other_next {
                    queue.push_back(item);
                }
            }
            if !req.is_empty() {
                parts.push(format!("req[{}]", req.join(",")));
            }
            if !obj.constraints.at_least_one.is_empty() {
                parts.push(format!(
                    "any1[{}]",
                    obj.constraints.at_least_one.join(",")
                ));
            }
            if !obj.constraints.just_one.is_empty() {
                parts.push(format!("only1[{}]", obj.constraints.just_one.join(",")));
            }
            if !parts.is_empty() {
                rules.push(format!("{obj_name}({})", parts.join(" ")));
            }
        }
        rules.sort();
        rules
    }
    fn required_missing_suggestion(
        &self,
        attribute_path: &str,
        attribute: &Attribute,
        parent: &Map<String, Value>,
    ) -> String {
        match attribute_path {
            "metadata.version" => format!("Set metadata.version = {:?}", self.version()),
            "metadata.product" => {
                "Populate metadata.product with at least `name` and `vendor_name`".to_string()
            }
            "type_uid" => {
                if let (Some(c), Some(a)) = (
                    parent.get("class_uid").and_then(Value::as_i64),
                    parent.get("activity_id").and_then(Value::as_i64),
                ) {
                    format!(
                        "Set type_uid = {} (class_uid * 100 + activity_id)",
                        c * 100 + a
                    )
                } else {
                    "Compute type_uid = class_uid * 100 + activity_id".to_string()
                }
            }
            "severity_id" => "Set severity_id (e.g. 1 for Informational)".to_string(),
            "time" => "Set time to an epoch-millisecond integer timestamp".to_string(),
            _ => {
                if attribute.type_name == "object_t" {
                    let obj_hint = attribute
                        .object_type
                        .as_deref()
                        .and_then(|name| self.contract.objects.get(name))
                        .map(|obj| {
                            let mut parts = Vec::new();
                            let req: Vec<&str> = obj
                                .attributes
                                .iter()
                                .filter(|(_, a)| a.requirement == "required" && a.profiles.is_empty())
                                .map(|(k, _)| k.as_str())
                                .collect();
                            if !req.is_empty() {
                                parts.push(format!("req [{}]", req.join(", ")));
                            }
                            if !obj.constraints.at_least_one.is_empty() {
                                parts.push(format!(
                                    "any of [{}]",
                                    obj.constraints.at_least_one.join(", ")
                                ));
                            }
                            if parts.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", parts.join("; "))
                            }
                        })
                        .unwrap_or_default();
                    return format!(
                        "Map an available profiled field to `{attribute_path}`{obj_hint}, populate a valid fallback (e.g. Constant/hostname), or switch to a better-matching OCSF class if the log lacks `{attribute_path}`"
                    );
                }
                if !attribute.enum_values.is_empty() && attribute.enum_values.len() <= 8 {
                    format!(
                        "Provide required attribute {attribute_path:?} with one of [{}]",
                        attribute.enum_values.join(", ")
                    )
                } else {
                    format!(
                        "Map an available profiled field to `{attribute_path}` (type {}) or populate a valid fallback (e.g. Constant); if the log lacks this concept, pick a better-matching OCSF class",
                        attribute.type_name
                    )
                }
            }
        }
    }
}

#[derive(Clone)]
struct DynamicLeafCandidate {
    path: String,
    summary: String,
    score: f64,
    best_field_idx: usize,
    is_profile_gated: bool,
    depth: usize,
}

struct IndexedFeedField {
    norm_path: String,
    norm_leaf: String,
    raw_tokens: HashSet<String>,
    expanded_tokens: HashSet<String>,
    ip_ratio: f64,
    port_ratio: f64,
    int_ratio: f64,
    float_ratio: f64,
    bool_ratio: f64,
    email_ratio: f64,
    url_ratio: f64,
    outcome_ratio: f64,
    public_etld1_count: usize,
    sample_values_lc: Vec<String>,
}

struct FeedSignalIndex {
    fields: Vec<IndexedFeedField>,
    all_raw_tokens: HashSet<String>,
    all_expanded_tokens: HashSet<String>,
    all_norm_leaves: HashSet<String>,
    has_outcome_action: bool,
    has_cloud_arn_or_provider_value: bool,
    has_mitre_value: bool,
}

/// Generic leaf tokens that must not by themselves trigger profile or optional-path matches.
fn is_generic_stop_token(tok: &str) -> bool {
    matches!(
        tok,
        "id" | "uid"
            | "name"
            | "type"
            | "value"
            | "values"
            | "data"
            | "desc"
            | "description"
            | "code"
            | "status"
            | "info"
            | "list"
            | "time"
            | "ts"
            | "count"
            | "size"
            | "num"
            | "version"
            | "label"
            | "labels"
            | "tag"
            | "tags"
            | "message"
            | "msg"
            | "category"
            | "event"
            | "log"
            | "raw"
            | "src"
            | "dst"
            | "dest"
            | "source"
            | "target"
            | "in"
            | "out"
            | "is"
            | "has"
            | "get"
            | "set"
            | "key"
            | "str"
            | "string"
            | "detail"
            | "details"
            | "extra"
            | "meta"
            | "metadata"
            | "attr"
            | "field"
            | "item"
            | "entry"
            | "record"
            | "result"
            | "state"
            | "mode"
            | "flag"
            | "flags"
            | "index"
            | "numeric"
            | "text"
            | "body"
            | "header"
            | "headers"
    )
}

/// Split a field path or identifier on `.`, `_`, `-`, `/`, whitespace, and camelCase transitions.
fn split_identifier_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = input.chars().collect();
    for i in 0..chars.len() {
        let ch = chars[i];
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            continue;
        }
        let split_camel = !cur.is_empty()
            && ch.is_ascii_uppercase()
            && (chars[i - 1].is_ascii_lowercase()
                || chars[i - 1].is_ascii_digit()
                || (chars[i - 1].is_ascii_uppercase()
                    && i + 1 < chars.len()
                    && chars[i + 1].is_ascii_lowercase()));
        if split_camel {
            tokens.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        tokens.push(cur.to_ascii_lowercase());
    }
    tokens
}

fn enum_caption_table_for(
    parent_obj_type: Option<&str>,
    leaf_name: &str,
) -> Option<&'static [(&'static str, i64)]> {
    const AI_STOP_REASON: &[(&str, i64)] = &[
        ("end_turn", 1),
        ("stop", 1),
        ("end_of_turn", 1),
        ("complete", 1),
        ("completed", 1),
        ("max_tokens", 2),
        ("length", 2),
        ("token_limit", 2),
        ("max_output_tokens", 2),
        ("tool_use", 3),
        ("tool_calls", 3),
        ("function_call", 3),
        ("session_stop", 4),
        ("cancelled", 4),
        ("canceled", 4),
        ("aborted", 4),
        ("timeout", 4),
        ("content_filter", 5),
        ("safety", 5),
        ("guardrail", 5),
        ("guardrail_intervened", 5),
        ("refusal", 5),
        ("blocked", 5),
        ("sub_agent_stop", 6),
        ("subagent_stop", 6),
    ];
    const AI_PERMISSION_RESULT: &[(&str, i64)] = &[
        ("allow", 1),
        ("allowed", 1),
        ("approve", 1),
        ("approved", 1),
        ("permit", 1),
        ("permitted", 1),
        ("grant", 1),
        ("granted", 1),
        ("pass", 1),
        ("passed", 1),
        ("deny", 2),
        ("denied", 2),
        ("block", 2),
        ("blocked", 2),
        ("reject", 2),
        ("rejected", 2),
        ("refuse", 2),
        ("refused", 2),
        ("forbid", 2),
        ("forbidden", 2),
    ];
    const AI_CAPABILITY_TYPE: &[(&str, i64)] = &[
        ("tool", 1),
        ("function", 1),
        ("mcp_tool", 1),
        ("resource", 2),
        ("mcp_resource", 2),
        ("prompt", 3),
        ("mcp_prompt", 3),
    ];
    const DATA_CONFIDENTIALITY: &[(&str, i64)] = &[
        ("not_confidential", 1),
        ("public", 1),
        ("unclassified", 1),
        ("open", 1),
        ("confidential", 2),
        ("internal", 2),
        ("sensitive", 2),
        ("secret", 3),
        ("pii", 3),
        ("phi", 3),
        ("pci", 3),
        ("top_secret", 4),
        ("highly_confidential", 4),
        ("private", 5),
        ("restricted", 6),
    ];
    const OSINT_CONFIDENCE: &[(&str, i64)] = &[
        ("low", 1),
        ("medium", 2),
        ("moderate", 2),
        ("high", 3),
    ];

    match (parent_obj_type, leaf_name) {
        (Some("ai_status"), "stop_reason_id") => Some(AI_STOP_REASON),
        (Some("ai_status"), "permission_result_id") => Some(AI_PERMISSION_RESULT),
        (Some("ai_capability"), "type_id") => Some(AI_CAPABILITY_TYPE),
        (Some("data_classification"), "confidentiality_id") => Some(DATA_CONFIDENTIALITY),
        (Some("osint"), "confidence_id") => Some(OSINT_CONFIDENCE),
        _ => None,
    }
}

fn expand_domain_synonyms(raw_tokens: &HashSet<String>, norm_path: &str, out: &mut HashSet<String>) {
    let has = |t: &str| raw_tokens.contains(t);
    let has_sub = |sub: &str| norm_path.contains(sub);

    // TLS / JA3 / JA4
    if has("ja4") || has("ja4s") || has("ja4h") || has("ja4x") || has_sub("ja4") {
        for t in ["ja4", "fingerprint", "tls"] {
            out.insert(t.to_string());
        }
    }
    if has("ja3") || has("ja3s") || has("sni") || has("cipher") || has("ssl") || has("tls") {
        out.insert("tls".to_string());
        if has("ja3") {
            out.insert("ja3_hash".to_string());
        }
        if has("ja3s") {
            out.insert("ja3s_hash".to_string());
        }
        if has("ssl") && has("cipher") {
            out.insert("cipher".to_string());
        }
    }
    if has("server") && has("name") && (has("tls") || has("ssl")) {
        out.insert("sni".to_string());
    }

    // MITRE ATT&CK / Threats / Malware
    if has("mitre") || has("attck") || has("tactic") || has("technique") || has("subtechnique") {
        for t in ["attacks", "attack", "technique", "tactic"] {
            out.insert(t.to_string());
        }
    }
    if has("malware")
        || has("trojan")
        || has("ransomware")
        || has("virus")
        || has("worm")
        || (has("threat") && has("family"))
    {
        out.insert("malware".to_string());
        if has("classification") || has("category") || has("type") || has("kind") {
            out.insert("classifications".to_string());
        }
    }

    // Cloud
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
        if has("aws") || has("azure") || has("gcp") {
            out.insert("provider".to_string());
        }
        if has("account") || has("subscription") {
            out.insert("account".to_string());
        }
        if has("az") {
            out.insert("zone".to_string());
        }
    }

    // Container / Kubernetes
    if has("pod")
        || has("k8s")
        || has("kubernetes")
        || has("kube")
        || has("docker")
        || has("containerd")
        || has("container")
    {
        out.insert("container".to_string());
        if has("pod") {
            out.insert("pod_uuid".to_string());
        }
        if has("k8s") || has("kubernetes") || has("kube") {
            out.insert("orchestrator".to_string());
        }
    }

    // Firewall / Security Control / Policy
    if has("firewall")
        || has("fw")
        || has("waf")
        || has("acl")
        || has("rule")
        || has("policy")
        || has("disposition")
        || has("verdict")
    {
        if has("rule") || has("policy") || has("firewall") || has("fw") || has("waf") {
            out.insert("firewall".to_string());
            out.insert("rule".to_string());
        }
        if has("disposition") || has("verdict") {
            out.insert("disposition".to_string());
        }
    }

    // Network Proxy / XFF
    if has("xff") || has_sub("forwarded_for") || has("proxy") {
        out.insert("proxy".to_string());
        if has("xff") || has_sub("forwarded_for") {
            out.insert("endpoint".to_string());
            out.insert("ip".to_string());
        }
    }

    // Load Balancer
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

    // Linux / macOS users
    if has("auid") || has_sub("audit_uid") {
        out.insert("auid".to_string());
    }
    if has("euid") || has_sub("effective_uid") {
        out.insert("euid".to_string());
    }
    if has("egid") || has_sub("effective_gid") {
        out.insert("egid".to_string());
    }

    // AI Operations
    if has("llm")
        || has("prompt")
        || has("completion")
        || has("inference")
        || has("guardrail")
        || has("mcp")
        || has("genai")
        || has_sub("gen_ai")
        || has_sub("stop_reason")
        || has_sub("finish_reason")
        || has_sub("permission_result")
        || has_sub("ai_provider")
        || has_sub("model_name")
        || has_sub("llm_model")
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

    // OSINT / Threat Intel
    if has("osint") || has("ioc") || has("stix") || has("taxii") || (has("threat") && has("intel"))
    {
        out.insert("osint".to_string());
    }

    // Data classification / DLP
    if has("dlp")
        || has("pii")
        || has("phi")
        || has("pci")
        || has("confidentiality")
        || has("classification")
    {
        out.insert("classification".to_string());
        out.insert("confidentiality".to_string());
    }

    // Incident / Case
    if has("incident") || has("ticket") || has("assignee") || has("breach") {
        out.insert("incident".to_string());
        if has("ticket") {
            out.insert("tickets".to_string());
        }
    }

    // Distributed Tracing
    if has("traceid") || has("spanid") || has("traceparent") || has("otel") {
        out.insert("trace".to_string());
        out.insert("span".to_string());
    }

    // Compliance / CIS / SBOM
    if has("cis") || has_sub("cis_csc") {
        out.insert("cis".to_string());
        out.insert("csc".to_string());
    }
    if has("sbom") || has("cyclonedx") || has("spdx") || has("purl") {
        out.insert("sbom".to_string());
    }

    // Traffic bytes
    if has_sub("rcvdbyte") || has_sub("bytes_in") || has_sub("rx_bytes") || has_sub("recv_bytes") {
        out.insert("traffic".to_string());
        out.insert("bytes".to_string());
        out.insert("in".to_string());
        out.insert("bytes_in".to_string());
    }
    if has_sub("sentbyte") || has_sub("bytes_out") || has_sub("tx_bytes") || has_sub("send_bytes") {
        out.insert("traffic".to_string());
        out.insert("bytes".to_string());
        out.insert("out".to_string());
        out.insert("bytes_out".to_string());
    }

    // Email
    if has("smtp") || has("email") || has("mail") || has("subject") || has("sender") || has("recipient") {
        if has("smtp") || has("mail") {
            out.insert("email".to_string());
        }
        if has("sender") {
            out.insert("from".to_string());
        }
        if has("recipient") {
            out.insert("to".to_string());
        }
    }
}

impl FeedSignalIndex {
    fn from_fields(feed_fields: &[FieldShapeProfile]) -> Self {
        let mut fields = Vec::with_capacity(feed_fields.len());
        let mut all_raw_tokens = HashSet::new();
        let mut all_expanded_tokens = HashSet::new();
        let mut all_norm_leaves = HashSet::new();
        let mut has_outcome_action = false;
        let mut has_cloud_arn_or_provider_value = false;
        let mut has_mitre_value = false;

        for f in feed_fields {
            if f.non_empty_count == 0 && f.total_seen > 0 {
                continue;
            }
            let norm_path = f.path.to_ascii_lowercase();
            let norm_leaf = f.leaf_name.to_ascii_lowercase();
            let mut raw_tokens: HashSet<String> =
                split_identifier_tokens(&f.path).into_iter().collect();
            for t in split_identifier_tokens(&f.leaf_name) {
                raw_tokens.insert(t);
            }
            let mut expanded_tokens = raw_tokens.clone();
            expand_domain_synonyms(&raw_tokens, &norm_path, &mut expanded_tokens);

            let sample_values_lc: Vec<String> = f
                .sample_values
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();

            if f.outcome_ratio >= 0.3
                && (raw_tokens.contains("action")
                    || raw_tokens.contains("disposition")
                    || raw_tokens.contains("verdict")
                    || raw_tokens.contains("decision"))
            {
                has_outcome_action = true;
            }
            for sv in &sample_values_lc {
                if sv.starts_with("arn:aws:")
                    || sv.starts_with("arn:aws-")
                    || sv.starts_with("/subscriptions/")
                    || (sv.starts_with("projects/") && sv.contains("/zones/"))
                {
                    has_cloud_arn_or_provider_value = true;
                }
                if let Some(digits) = sv.strip_prefix("ta").or_else(|| sv.strip_prefix('t')) {
                    if digits.len() >= 4
                        && digits.len() <= 8
                        && digits.chars().take(4).all(|c| c.is_ascii_digit())
                        && (raw_tokens.contains("mitre")
                            || raw_tokens.contains("technique")
                            || raw_tokens.contains("tactic")
                            || raw_tokens.contains("attack"))
                    {
                        has_mitre_value = true;
                    }
                }
            }

            all_raw_tokens.extend(raw_tokens.iter().cloned());
            all_expanded_tokens.extend(expanded_tokens.iter().cloned());
            if !norm_leaf.is_empty() {
                all_norm_leaves.insert(norm_leaf.clone());
            }

            fields.push(IndexedFeedField {
                norm_path,
                norm_leaf,
                raw_tokens,
                expanded_tokens,
                ip_ratio: f.ip_ratio,
                port_ratio: f.port_ratio,
                int_ratio: f.int_ratio,
                float_ratio: f.float_ratio,
                bool_ratio: f.bool_ratio,
                email_ratio: f.email_ratio,
                url_ratio: f.url_ratio,
                outcome_ratio: f.outcome_ratio,
                public_etld1_count: f.public_etld1_count,
                sample_values_lc,
            });
        }

        Self {
            fields,
            all_raw_tokens,
            all_expanded_tokens,
            all_norm_leaves,
            has_outcome_action,
            has_cloud_arn_or_provider_value,
            has_mitre_value,
        }
    }

    fn has_any_raw(&self, needles: &[&str]) -> bool {
        needles.iter().any(|n| self.all_raw_tokens.contains(*n))
    }

    fn has_any_leaf(&self, needles: &[&str]) -> bool {
        needles.iter().any(|n| self.all_norm_leaves.contains(*n))
    }

    fn has_cloud_signal(&self) -> bool {
        self.has_cloud_arn_or_provider_value
            || self.has_any_raw(&[
                "cloud",
                "aws",
                "azure",
                "gcp",
                "arn",
                "vpc",
                "cloudtrail",
                "ec2",
                "eks",
                "aks",
                "gke",
                "s3",
                "kms",
                "iam",
            ])
            || self.has_any_leaf(&[
                "region",
                "aws_region",
                "awsregion",
                "cloud_provider",
                "cloud_region",
                "account_id",
                "accountid",
                "aws_account_id",
                "subscription_id",
                "subscriptionid",
                "project_id",
                "project_uid",
                "availability_zone",
                "cloud_partition",
            ])
    }

    fn has_container_signal(&self) -> bool {
        self.has_any_raw(&[
            "container",
            "pod",
            "k8s",
            "kubernetes",
            "kube",
            "docker",
            "containerd",
            "orchestrator",
        ]) || self.has_any_leaf(&[
            "container_id",
            "container_name",
            "container_image",
            "pod_name",
            "pod_uid",
            "pod_uuid",
            "namespace_pid",
            "k8s_namespace",
        ])
    }

    fn has_security_control_signal(&self) -> bool {
        self.has_outcome_action
            || self.has_mitre_value
            || self.has_any_raw(&[
                "firewall",
                "waf",
                "disposition",
                "malware",
                "mitre",
                "tactic",
                "technique",
                "quarantine",
                "ids",
                "ips",
                "edr",
                "antivirus",
            ])
            || self.has_any_leaf(&[
                "rule_id",
                "rule_name",
                "policy_id",
                "policy_name",
                "policyid",
                "policyname",
                "firewall_rule",
                "is_alert",
                "risk_score",
                "waf_score",
                "threat_name",
                "malware_family",
                "verdict",
            ])
    }

    fn has_network_proxy_signal(&self) -> bool {
        self.has_any_raw(&["proxy", "xff"])
            || self
                .fields
                .iter()
                .any(|f| f.norm_path.contains("forwarded_for") || f.norm_path.contains("x-forwarded-for"))
    }

    fn has_load_balancer_signal(&self) -> bool {
        self.has_any_raw(&["loadbalancer", "alb", "elb", "nlb"])
            || (self.all_raw_tokens.contains("load") && self.all_raw_tokens.contains("balancer"))
            || (self.all_raw_tokens.contains("target") && self.all_raw_tokens.contains("group"))
            || self.has_any_leaf(&[
                "lb_name",
                "lb_ip",
                "load_balancer",
                "backend_pool",
                "target_group",
            ])
    }

    fn has_linux_users_signal(&self) -> bool {
        self.has_any_raw(&["auid", "euid", "egid", "fsuid", "selinux"])
            || self
                .fields
                .iter()
                .any(|f| {
                    f.norm_path.contains("audit_uid")
                        || f.norm_path.contains("effective_uid")
                        || f.norm_path.contains("effective_gid")
                })
    }

    fn has_macos_users_signal(&self) -> bool {
        self.has_any_raw(&["macos", "darwin", "launchd", "opendirectory"])
            && self.has_any_raw(&["euid", "egid", "uid", "gid"])
    }

    fn has_host_profile_signal(&self, class: &SchemaItem) -> bool {
        let host_gated = class
            .attributes
            .get("device")
            .is_some_and(|a| a.profiles.iter().any(|p| p == "host"))
            || class
                .attributes
                .get("actor")
                .is_some_and(|a| a.profiles.iter().any(|p| p == "host"));
        if !host_gated {
            return false;
        }
        self.fields.iter().any(|f| {
            // Do not mistake an HTTP destination `host` header carrying multiple external public
            // domains for an internal reporting endpoint `device.hostname`.
            if f.norm_leaf == "host" && f.public_etld1_count >= 2 {
                return false;
            }
            matches!(
                f.norm_leaf.as_str(),
                "device"
                    | "device_name"
                    | "devname"
                    | "devid"
                    | "computer"
                    | "computername"
                    | "hostname"
                    | "host_name"
                    | "sensor_id"
                    | "agent_id"
                    | "aid"
                    | "endpoint_name"
                    | "os_name"
                    | "os_version"
                    | "actor"
                    | "actor_user"
                    | "process_name"
                    | "commandline"
                    | "cmd_line"
            ) || f.raw_tokens.contains("device")
                || f.raw_tokens.contains("computername")
                || f.raw_tokens.contains("devname")
        })
    }

    fn has_datetime_profile_signal(&self) -> bool {
        self.fields.iter().any(|f| {
            f.norm_leaf.ends_with("_dt")
                || matches!(
                    f.norm_leaf.as_str(),
                    "timezone" | "timezone_offset" | "tz_offset" | "time_dt"
                )
        })
    }

    fn has_osint_signal(&self) -> bool {
        self.has_any_raw(&["osint", "ioc", "stix", "taxii"])
            || (self.all_raw_tokens.contains("threat") && self.all_raw_tokens.contains("intel"))
            || self.has_any_leaf(&["indicator_type", "indicator_value", "ioc_value", "ioc_type", "threat_feed"])
    }

    fn has_ai_operation_signal(&self) -> bool {
        self.has_any_raw(&["llm", "guardrail", "inference", "mcp", "genai"])
            || self.has_any_leaf(&[
                "prompt_tokens",
                "completion_tokens",
                "input_tokens",
                "output_tokens",
                "total_tokens",
                "input_token_count",
                "output_token_count",
                "tokens_in",
                "tokens_out",
                "ai_model",
                "ai_provider",
                "ai_agent",
                "ai_capability",
                "ai_status",
                "model_id",
                "modelid",
                "model_name",
                "inputtokencount",
                "outputtokencount",
                "llm_model",
                "custom_llm_provider",
                "stop_reason",
                "finish_reason",
                "permission_result",
            ])
            || (self.all_raw_tokens.contains("gen") && self.all_raw_tokens.contains("ai"))
            || (self.all_raw_tokens.contains("ai")
                && self.has_any_raw(&["model", "agent", "prompt", "token", "tokens", "capability", "provider"]))
            || (self.all_raw_tokens.contains("prompt") && self.has_any_raw(&["token", "tokens", "model"]))
    }

    fn has_data_classification_signal(&self) -> bool {
        self.has_any_raw(&["dlp", "pii", "phi", "pci", "confidentiality"])
            || (self.all_raw_tokens.contains("data") && self.all_raw_tokens.contains("classification"))
            || self.has_any_leaf(&["sensitivity_label", "data_classification", "dlp_policy"])
    }

    fn has_incident_signal(&self) -> bool {
        self.has_any_raw(&["incident", "ticket", "assignee", "breach"])
            || self.has_any_leaf(&[
                "incident_id",
                "ticket_id",
                "case_id",
                "assignee_group",
                "is_declared_incident",
                "impact_score",
            ])
    }

    fn has_trace_signal(&self) -> bool {
        self.has_any_raw(&["traceparent", "otel", "baggage"])
            || self.has_any_leaf(&["trace_id", "traceid", "span_id", "spanid", "parent_span_id"])
            || (self.all_raw_tokens.contains("trace") && self.all_raw_tokens.contains("span"))
    }

    fn has_physical_site_signal(&self) -> bool {
        self.has_any_raw(&["campus", "building", "facility", "turnstile"])
            || (self.all_raw_tokens.contains("physical") && self.all_raw_tokens.contains("site"))
            || self.has_any_leaf(&[
                "physical_site",
                "site_zone",
                "badge_id",
                "door_id",
                "room_id",
                "floor_id",
            ])
    }

    fn has_record_integrity_signal(&self) -> bool {
        self.has_any_raw(&["attestation", "merkle", "tamper"])
            || self.has_any_leaf(&["record_integrity", "attestation_list", "chain_hash", "log_signature"])
    }

    fn matches_schema_profile_attrs(&self, profile_attr_paths: &[String]) -> bool {
        for path in profile_attr_paths {
            let leaf = path.rsplit('.').next().unwrap_or(path.as_str());
            if self.all_norm_leaves.contains(leaf) {
                return true;
            }
            let attr_tokens: Vec<String> = split_identifier_tokens(path)
                .into_iter()
                .filter(|t| t.len() >= 2 && !is_generic_stop_token(t))
                .collect();
            if !attr_tokens.is_empty()
                && attr_tokens
                    .iter()
                    .all(|t| self.all_raw_tokens.contains(t) || self.all_expanded_tokens.contains(t))
            {
                return true;
            }
        }
        false
    }
}

fn score_ocsf_leaf_against_feed(
    ocsf_path: &str,
    attr: &Attribute,
    primitive_type: &str,
    is_profile_gated: bool,
    signals: &FeedSignalIndex,
) -> Option<(f64, usize)> {
    let segs: Vec<&str> = ocsf_path.split('.').collect();
    let leaf_seg = *segs.last().unwrap_or(&ocsf_path);
    let parent_segs = &segs[..segs.len().saturating_sub(1)];

    let mut parent_tokens: Vec<String> = parent_segs
        .iter()
        .flat_map(|s| split_identifier_tokens(s))
        .filter(|t| t.len() >= 2 && !is_generic_stop_token(t))
        .collect();
    parent_tokens.sort();
    parent_tokens.dedup();
    let parent_token_set: HashSet<&str> = parent_tokens.iter().map(String::as_str).collect();
    let leaf_tokens: Vec<String> = split_identifier_tokens(leaf_seg);
    let distinctive_leaf_tokens: Vec<&String> = leaf_tokens
        .iter()
        .filter(|t| t.len() >= 2 && !is_generic_stop_token(t))
        .collect();
    let novel_leaf_tokens: Vec<&String> = distinctive_leaf_tokens
        .iter()
        .copied()
        .filter(|t| !parent_token_set.contains(t.as_str()))
        .collect();

    let mut best: Option<(f64, usize)> = None;

    for (field_idx, field) in signals.fields.iter().enumerate() {
        let mut s = 0.0_f64;

        // 1. Exact full path or exact distinctive leaf match
        if field.norm_path == ocsf_path {
            s += 10.0;
        } else if field.norm_leaf == leaf_seg && !is_generic_stop_token(leaf_seg) {
            s += 6.5;
        }

        // 2. Parent context overlap
        let parent_hits = parent_tokens
            .iter()
            .filter(|pt| field.raw_tokens.contains(*pt) || field.expanded_tokens.contains(*pt))
            .count();
        let parent_raw_hits = parent_tokens
            .iter()
            .filter(|pt| field.raw_tokens.contains(*pt))
            .count();

        // 3. Distinctive leaf token overlap (exclude tokens already repeated from parent segments
        //    so `ai_model.ai_provider` does not falsely score a leaf hit on `ai_model`).
        let leaf_hits = novel_leaf_tokens
            .iter()
            .filter(|lt| {
                field.raw_tokens.contains(lt.as_str())
                    || field.expanded_tokens.contains(lt.as_str())
            })
            .count();
        let leaf_raw_hits = novel_leaf_tokens
            .iter()
            .filter(|lt| field.raw_tokens.contains(lt.as_str()))
            .count();

        // 4. Generic leaf alignment when parent context already matches strongly
        let generic_leaf_align = parent_hits > 0
            && match leaf_seg {
                "uid" => {
                    field.raw_tokens.contains("id")
                        || field.raw_tokens.contains("uid")
                        || field.raw_tokens.contains("arn")
                        || field.raw_tokens.contains("uuid")
                        || field.norm_leaf.ends_with("id")
                }
                "name" => {
                    field.raw_tokens.contains("name")
                        || field.raw_tokens.contains("family")
                        || field.raw_tokens.contains("title")
                        || field.raw_tokens.contains("label")
                        || field.raw_tokens.contains("model")
                        || field.raw_tokens.contains("agent")
                        || (parent_hits >= 1 && field.raw_tokens.len() <= 2)
                }
                "value" => {
                    field.raw_tokens.contains("value")
                        || field.raw_tokens.contains("ja4")
                        || field.raw_tokens.contains("ioc")
                        || field.raw_tokens.contains("indicator")
                }
                "ip" => field.ip_ratio >= 0.5 || field.raw_tokens.contains("ip"),
                "port" => field.port_ratio >= 0.5 || field.raw_tokens.contains("port"),
                "url_string" => field.url_ratio >= 0.5 || field.raw_tokens.contains("url"),
                "version" => field.raw_tokens.contains("version") || field.raw_tokens.contains("ver"),
                "code" => field.raw_tokens.contains("code") || field.raw_tokens.contains("status"),
                "provider" => {
                    field.raw_tokens.contains("provider")
                        || field.expanded_tokens.contains("provider")
                }
                "type" => field.raw_tokens.contains("type") || field.raw_tokens.contains("kind"),
                "category" => field.raw_tokens.contains("category") || field.raw_tokens.contains("class"),
                _ => false,
            };

        if parent_hits > 0 && leaf_hits > 0 {
            s += 5.0
                + (parent_hits as f64 * 1.2)
                + (leaf_hits as f64 * 1.5)
                + (parent_raw_hits as f64 * 0.6)
                + (leaf_raw_hits as f64 * 0.6);
        } else if parent_hits > 0 && generic_leaf_align {
            s += 4.2 + (parent_hits as f64 * 1.1) + (parent_raw_hits as f64 * 0.5);
        } else if leaf_hits > 0 && parent_tokens.is_empty() {
            s += 4.2 + (leaf_hits as f64 * 1.4) + (leaf_raw_hits as f64 * 0.6);
        } else if leaf_raw_hits > 0 && distinctive_leaf_tokens.len() == leaf_raw_hits {
            let ultra_specific = leaf_seg.len() >= 4
                || matches!(leaf_seg, "sni" | "auid" | "euid" | "egid" | "ja3_hash" | "ja3s_hash");
            if ultra_specific {
                s += 4.5 + (leaf_raw_hits as f64 * 0.8);
            }
        }

        if s <= 0.0 {
            continue;
        }

        // Prefer primary objects (`traffic`, `tls`, `firewall_rule`, `malware`) over secondary
        // wrappers (`cumulative_traffic`, `network_observation_point`, `additional_firewall_rules`)
        // unless the source field explicitly names them.
        if let Some(&root) = segs.first() {
            if matches!(
                root,
                "cumulative_traffic" | "network_observation_point" | "additional_firewall_rules"
            ) && !field.raw_tokens.contains("cumulative")
                && !field.raw_tokens.contains("observation")
                && !field.raw_tokens.contains("additional")
            {
                s -= 1.2;
            }
            if root.starts_with("proxy_") && !field.raw_tokens.contains("proxy") && !field.raw_tokens.contains("xff") {
                s -= 1.2;
            }
        }

        // 5. Data-type compatibility adjustment
        match attr.type_name.as_str() {
            "ip_t" => {
                if field.ip_ratio >= 0.5 {
                    s += 1.5;
                } else if !field.raw_tokens.contains("ip")
                    && !field.expanded_tokens.contains("ip")
                {
                    s -= 3.0;
                }
            }
            "port_t" => {
                if field.port_ratio >= 0.5 {
                    s += 1.5;
                } else if !field.raw_tokens.contains("port") {
                    s -= 3.0;
                }
            }
            "email_t" => {
                if field.email_ratio >= 0.5 {
                    s += 1.5;
                } else if !field.raw_tokens.contains("email") && !field.raw_tokens.contains("mail")
                {
                    s -= 2.5;
                }
            }
            "url_t" => {
                if field.url_ratio >= 0.5 {
                    s += 1.5;
                } else if !field.raw_tokens.contains("url") && !field.raw_tokens.contains("uri") {
                    s -= 2.0;
                }
            }
            _ => match primitive_type {
                "integer_t" | "long_t" => {
                    if field.int_ratio >= 0.5 {
                        s += 0.8;
                    } else if leaf_seg.ends_with("_id") && field.outcome_ratio >= 0.3 {
                        s += 0.6;
                    } else if !field.sample_values_lc.is_empty()
                        && field.int_ratio < 0.1
                        && !leaf_seg.ends_with("_id")
                        && !leaf_seg.ends_with("_ids")
                    {
                        s -= 3.5;
                    }
                }
                "float_t" => {
                    if field.float_ratio >= 0.5 || field.int_ratio >= 0.5 {
                        s += 0.8;
                    }
                }
                "boolean_t" => {
                    if field.bool_ratio >= 0.5
                        || field.norm_leaf.starts_with("is_")
                        || field.norm_leaf.starts_with("has_")
                    {
                        s += 0.8;
                    } else {
                        s -= 1.5;
                    }
                }
                _ => {}
            },
        }

        if is_profile_gated {
            s += 0.75;
        }
        if !field.sample_values_lc.is_empty()
            && leaf_seg == "uid"
            && parent_segs.contains(&"technique")
            && field.sample_values_lc.iter().any(|v| v.starts_with('t'))
        {
            s += 1.5;
        }

        if s > 0.0 && best.is_none_or(|(prev, _)| s > prev) {
            best = Some((s, field_idx));
        }
    }

    best
}

fn attribute_allowed(attribute: &Attribute, profiles: &HashSet<String>) -> bool {
    attribute.profiles.is_empty()
        || attribute
            .profiles
            .iter()
            .any(|profile| profiles.contains(profile))
}

fn validate_constraints(
    value: &Map<String, Value>,
    item: &SchemaItem,
    path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    if !item.constraints.at_least_one.is_empty()
        && !item
            .constraints
            .at_least_one
            .iter()
            .any(|name| constraint_attribute_present(value, name))
    {
        let fields = item.constraints.at_least_one.join(", ");
        let suggestion = if path.is_empty() {
            format!(
                "Populate at least one non-null attribute from [{fields}], or switch this branch to a better-matching OCSF class if the log lacks them"
            )
        } else {
            format!(
                "Populate at least one non-null attribute from [{fields}] on `{path}`, or drop all `{path}.*` bindings to omit the incomplete sub-object"
            )
        };
        errors.push(contract_diag(
            "constraint_failed",
            path,
            format!("at least one of [{fields}] is required"),
            Some(suggestion),
        ));
    }
    if !item.constraints.just_one.is_empty() {
        let count = item
            .constraints
            .just_one
            .iter()
            .filter(|name| constraint_attribute_present(value, name))
            .count();
        if count != 1 {
            let fields = item.constraints.just_one.join(", ");
            let suggestion = if path.is_empty() {
                format!("Set exactly one attribute among [{fields}]")
            } else {
                format!(
                    "Set exactly one attribute among [{fields}] on `{path}`, or drop `{path}.*` bindings"
                )
            };
            errors.push(contract_diag(
                "constraint_failed",
                path,
                format!("exactly one of [{fields}] is required; found {count}"),
                Some(suggestion),
            ));
        }
    }
}

fn constraint_attribute_present(value: &Map<String, Value>, name: &str) -> bool {
    match name.split_once('.') {
        None => value.get(name).is_some_and(|v| !v.is_null()),
        Some((first, rest)) => value
            .get(first)
            .is_some_and(|child| nested_attribute_present(child, rest)),
    }
}

fn nested_attribute_present(value: &Value, path: &str) -> bool {
    match value {
        Value::Object(obj) => constraint_attribute_present(obj, path),
        Value::Array(items) => items
            .iter()
            .any(|item| nested_attribute_present(item, path)),
        _ => false,
    }
}

fn unknown_attribute_suggestion(
    item: &SchemaItem,
    unknown_key: &str,
    attribute_path: &str,
) -> String {
    if (unknown_key == "user" || unknown_key == "session") && item.attributes.contains_key("actor")
    {
        return format!(
            "This class has no top-level {unknown_key:?}; move it to \"actor.{unknown_key}\" (and declare profile \"host\" if required)"
        );
    }
    if let Some(exact_ci) = item
        .attributes
        .keys()
        .find(|k| k.eq_ignore_ascii_case(unknown_key))
    {
        return format!("Did you mean {exact_ci:?} instead of {unknown_key:?}?");
    }
    format!(
        "Remove {attribute_path:?} or move vendor-specific fields into \"unmapped.{unknown_key}\""
    )
}

fn wrong_type(path: &str, expected: &str, value: &Value) -> Diagnostic {
    let suggestion = if expected == "array" && value.is_object() {
        format!(
            "Emit {path:?} as an array of objects using TransformOp::ObjectArray (or TransformOp::WrapArray)"
        )
    } else if expected == "array" {
        format!("Emit {path:?} as an array using TransformOp::WrapArray or TransformOp::ObjectArray")
    } else {
        format!("Coerce or emit {path:?} as {expected}")
    };
    contract_diag(
        "attribute_wrong_type",
        path,
        format!("expected {expected}, got {}", json_type(value)),
        Some(suggestion),
    )
}

fn json_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn child_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_string()
    } else {
        format!("{parent}.{child}")
    }
}

fn strip_array_index(seg: &str) -> &str {
    match seg.split_once('[') {
        Some((head, _)) => head,
        None => seg,
    }
}

fn contract_diag(
    code: impl Into<String>,
    attribute_path: impl Into<String>,
    message: impl Into<String>,
    suggestion: Option<String>,
) -> Diagnostic {
    Diagnostic {
        gate: GATE_CONTRACT.to_string(),
        code: code.into(),
        attribute_path: attribute_path.into(),
        message: message.into(),
        suggestion,
    }
}

fn human_category_name(category_uid: u32) -> &'static str {
    match category_uid {
        0 => "Uncategorized",
        1 => "System Activity",
        2 => "Findings",
        3 => "Identity & Access Management",
        4 => "Network Activity",
        5 => "Discovery",
        6 => "Application Activity",
        7 => "Remediation",
        8 => "Unmanned Systems",
        _ => "Other",
    }
}

fn human_class_name(class_uid: u32, contract_key: &str) -> String {
    let known = match class_uid {
        0 => Some("Base Event"),
        1001 => Some("File System Activity"),
        1002 => Some("Kernel Extension Activity"),
        1003 => Some("Kernel Activity"),
        1004 => Some("Memory Activity"),
        1005 => Some("Module Activity"),
        1006 => Some("Scheduled Job Activity"),
        1007 => Some("Process Activity"),
        1008 => Some("Event Log Activity"),
        1009 => Some("Script Activity"),
        1010 => Some("Peripheral Activity"),
        1011 => Some("Device Power State Activity"),
        1012 => Some("Clipboard Activity"),
        2001 => Some("Security Finding"),
        2002 => Some("Vulnerability Finding"),
        2003 => Some("Compliance Finding"),
        2004 => Some("Detection Finding"),
        2005 => Some("Incident Finding"),
        2006 => Some("Data Security Finding"),
        2007 => Some("Application Security Posture Finding"),
        2008 => Some("IAM Analysis Finding"),
        3001 => Some("Account Change"),
        3002 => Some("Authentication"),
        3003 => Some("Authorize Session"),
        3004 => Some("Entity Management"),
        3005 => Some("User Access Management"),
        3006 => Some("Group Management"),
        3007 => Some("User Management"),
        3008 => Some("Role Management"),
        4001 => Some("Network Activity"),
        4002 => Some("HTTP Activity"),
        4003 => Some("DNS Activity"),
        4004 => Some("DHCP Activity"),
        4005 => Some("RDP Activity"),
        4006 => Some("SMB Activity"),
        4007 => Some("SSH Activity"),
        4008 => Some("FTP Activity"),
        4009 => Some("Email Activity"),
        4010 => Some("Network File Activity"),
        4011 => Some("Email File Activity"),
        4012 => Some("Email URL Activity"),
        4013 => Some("NTP Activity"),
        4014 => Some("Tunnel Activity"),
        4015 => Some("DNS Zone Transfer Activity"),
        5001 => Some("Device Inventory Info"),
        5002 => Some("Device Config State"),
        5003 => Some("User Inventory Info"),
        5004 => Some("Patch State"),
        5020 => Some("Software Info"),
        5021 => Some("OSINT Inventory Info"),
        5023 => Some("Cloud Resources Inventory Info"),
        6001 => Some("Web Resources Activity"),
        6002 => Some("Application Lifecycle"),
        6003 => Some("API Activity"),
        6004 => Some("Web Resource Access Activity"),
        6005 => Some("Datastore Activity"),
        6006 => Some("File Hosting Activity"),
        6007 => Some("Scan Activity"),
        6008 => Some("Application Error"),
        7001 => Some("Remediation Activity"),
        7002 => Some("File Remediation Activity"),
        7003 => Some("Process Remediation Activity"),
        7004 => Some("Network Remediation Activity"),
        8001 => Some("Drone Flights Activity"),
        8002 => Some("Airborne Broadcast Activity"),
        201001 => Some("Registry Key Activity"),
        201002 => Some("Registry Value Activity"),
        201003 => Some("Windows Resource Activity"),
        201004 => Some("Windows Service Activity"),
        205004 => Some("Registry Key Query"),
        205005 => Some("Registry Value Query"),
        205019 => Some("Prefetch Query"),
        _ => None,
    };
    if let Some(name) = known {
        return name.to_string();
    }
    title_case_contract_key(contract_key)
}

fn title_case_contract_key(key: &str) -> String {
    let bare = key.rsplit('/').next().unwrap_or(key);
    bare.split('_')
        .filter(|w| !w.is_empty())
        .map(|word| match word {
            "http" => "HTTP".to_string(),
            "dns" => "DNS".to_string(),
            "dhcp" => "DHCP".to_string(),
            "rdp" => "RDP".to_string(),
            "smb" => "SMB".to_string(),
            "ssh" => "SSH".to_string(),
            "ftp" => "FTP".to_string(),
            "ntp" => "NTP".to_string(),
            "url" => "URL".to_string(),
            "api" => "API".to_string(),
            "iam" => "IAM".to_string(),
            "osint" => "OSINT".to_string(),
            "actvity" => "Activity".to_string(),
            other => {
                let mut chars = other.chars();
                match chars.next() {
                    Some(first) => first.to_uppercase().chain(chars).collect(),
                    None => String::new(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn lookup_activity_caption(class_uid: u32, activity_id: u32) -> String {
    if activity_id == 0 {
        return "Unknown".to_string();
    }
    if activity_id == 99 {
        return "Other".to_string();
    }
    let known: Option<&'static str> = match (class_uid, activity_id) {
        // 1001 File System Activity
        (1001, 1) => Some("Create"),
        (1001, 2) => Some("Read"),
        (1001, 3) => Some("Update"),
        (1001, 4) => Some("Delete"),
        (1001, 5) => Some("Rename"),
        (1001, 6) => Some("Set Attributes"),
        (1001, 7) => Some("Set Security"),
        (1001, 8) => Some("Get Attributes"),
        (1001, 9) => Some("Get Security"),
        (1001, 10) => Some("Encrypt"),
        (1001, 11) => Some("Decrypt"),
        (1001, 12) => Some("Mount"),
        (1001, 13) => Some("Unmount"),
        (1001, 14) => Some("Open"),
        // 1005 Module Activity
        (1005, 1) => Some("Load"),
        (1005, 2) => Some("Unload"),
        (1005, 3) => Some("Open"),
        // 1006 Scheduled Job Activity
        (1006, 1) => Some("Create"),
        (1006, 2) => Some("Update"),
        (1006, 3) => Some("Delete"),
        (1006, 4) => Some("Enable"),
        (1006, 5) => Some("Disable"),
        (1006, 6) => Some("Start"),
        // 1007 Process Activity
        (1007, 1) => Some("Launch"),
        (1007, 2) => Some("Terminate"),
        (1007, 3) => Some("Open"),
        (1007, 4) => Some("Inject"),
        (1007, 5) => Some("Set User ID"),
        // 1008 Event Log Activity
        (1008, 1) => Some("Clear"),
        (1008, 2) => Some("Delete"),
        (1008, 3) => Some("Export"),
        (1008, 4) => Some("Archive"),
        (1008, 5) => Some("Enable"),
        (1008, 6) => Some("Disable"),
        (1008, 7) => Some("Start"),
        (1008, 8) => Some("Stop"),
        (1008, 9) => Some("Restart"),
        (1008, 10) => Some("Logging Spec Modified"),
        // 1009 Script Activity
        (1009, 1) => Some("Execute"),
        // 2001..2008 Findings
        (2001..=2008, 1) => Some("Create"),
        (2001..=2008, 2) => Some("Update"),
        (2001..=2008, 3) => Some("Close"),
        // 3001 Account Change
        (3001, 1) => Some("Create"),
        (3001, 2) => Some("Enable"),
        (3001, 3) => Some("Password Change"),
        (3001, 4) => Some("Password Reset"),
        (3001, 5) => Some("Disable"),
        (3001, 6) => Some("Delete"),
        (3001, 7) => Some("Attach Policy"),
        (3001, 8) => Some("Detach Policy"),
        (3001, 9) => Some("Lock"),
        (3001, 10) => Some("MFA Factor Enable"),
        (3001, 11) => Some("MFA Factor Disable"),
        (3001, 12) => Some("Unlock"),
        // 3002 Authentication
        (3002, 1) => Some("Logon"),
        (3002, 2) => Some("Logoff"),
        (3002, 3) => Some("Authentication Ticket"),
        (3002, 4) => Some("Service Ticket Request"),
        (3002, 5) => Some("Service Ticket Renew"),
        (3002, 6) => Some("Preauth"),
        (3002, 7) => Some("Account Switch"),
        // 3003 Authorize Session
        (3003, 1) => Some("Assign Privileges"),
        (3003, 2) => Some("Assign Groups"),
        (3003, 3) => Some("Assign Roles"),
        // 3004 Entity Management
        (3004, 1) => Some("Create"),
        (3004, 2) => Some("Read"),
        (3004, 3) => Some("Update"),
        (3004, 4) => Some("Delete"),
        (3004, 5) => Some("Move"),
        (3004, 6) => Some("Enroll"),
        (3004, 7) => Some("Unenroll"),
        (3004, 8) => Some("Enable"),
        (3004, 9) => Some("Disable"),
        (3004, 10) => Some("Activate"),
        (3004, 11) => Some("Deactivate"),
        (3004, 12) => Some("Suspend"),
        (3004, 13) => Some("Resume"),
        // 3005 User Access Management
        (3005, 1) => Some("Assign Privileges"),
        (3005, 2) => Some("Revoke Privileges"),
        (3005, 3) => Some("Assign Groups"),
        (3005, 4) => Some("Revoke Groups"),
        // 3006 Group Management
        (3006, 1) => Some("Assign Privileges"),
        (3006, 2) => Some("Revoke Privileges"),
        (3006, 3) => Some("Add User"),
        (3006, 4) => Some("Remove User"),
        (3006, 5) => Some("Delete"),
        (3006, 6) => Some("Create"),
        (3006, 7) => Some("Update"),
        (3006, 8) => Some("Add Member"),
        (3006, 9) => Some("Remove Member"),
        (3006, 10) => Some("Assign Role"),
        (3006, 11) => Some("Revoke Role"),
        (3006, 12) => Some("Enable"),
        (3006, 13) => Some("Disable"),
        // 4001 Network Activity & 4007 SSH Activity
        (4001 | 4007, 1) => Some("Open"),
        (4001 | 4007, 2) => Some("Close"),
        (4001 | 4007, 3) => Some("Reset"),
        (4001 | 4007, 4) => Some("Fail"),
        (4001 | 4007, 5) => Some("Refuse"),
        (4001 | 4007, 6) => Some("Traffic"),
        (4001 | 4007, 7) => Some("Listen"),
        // 4002 HTTP Activity
        (4002, 1) => Some("Connect"),
        (4002, 2) => Some("Delete"),
        (4002, 3) => Some("Get"),
        (4002, 4) => Some("Head"),
        (4002, 5) => Some("Options"),
        (4002, 6) => Some("Post"),
        (4002, 7) => Some("Put"),
        (4002, 8) => Some("Trace"),
        (4002, 9) => Some("Patch"),
        (4002, 10) => Some("ACL"),
        (4002, 11) => Some("Baseline-Control"),
        (4002, 12) => Some("Bind"),
        (4002, 13) => Some("Checkin"),
        (4002, 14) => Some("Checkout"),
        (4002, 15) => Some("Copy"),
        (4002, 16) => Some("Label"),
        (4002, 17) => Some("Link"),
        (4002, 18) => Some("Lock"),
        (4002, 19) => Some("Merge"),
        (4002, 20) => Some("Mkactivity"),
        (4002, 21) => Some("Mkcalendar"),
        (4002, 22) => Some("Mkcol"),
        (4002, 23) => Some("Mkredirectref"),
        (4002, 24) => Some("Mkworkspace"),
        (4002, 25) => Some("Move"),
        (4002, 26) => Some("Orderpatch"),
        (4002, 27) => Some("Pri"),
        (4002, 28) => Some("Propfind"),
        (4002, 29) => Some("Proppatch"),
        (4002, 30) => Some("Rebind"),
        (4002, 31) => Some("Report"),
        (4002, 32) => Some("Search"),
        (4002, 33) => Some("Unbind"),
        (4002, 34) => Some("Uncheckout"),
        (4002, 35) => Some("Unlink"),
        (4002, 36) => Some("Unlock"),
        (4002, 37) => Some("Update"),
        (4002, 38) => Some("Updateredirectref"),
        (4002, 39) => Some("Version-Control"),
        (4002, 40) => Some("Purge"),
        // 4003 DNS Activity
        (4003, 1) => Some("Query"),
        (4003, 2) => Some("Response"),
        (4003, 6) => Some("Traffic"),
        // 4004 DHCP Activity
        (4004, 1) => Some("Discover"),
        (4004, 2) => Some("Offer"),
        (4004, 3) => Some("Request"),
        (4004, 4) => Some("Decline"),
        (4004, 5) => Some("Ack"),
        (4004, 6) => Some("Nak"),
        (4004, 7) => Some("Release"),
        (4004, 8) => Some("Inform"),
        (4004, 9) => Some("Expire"),
        // 4005 RDP Activity
        (4005, 1) => Some("Initial Request"),
        (4005, 2) => Some("Initial Response"),
        (4005, 3) => Some("Connect Request"),
        (4005, 4) => Some("Connect Response"),
        (4005, 5) => Some("TLS Handshake"),
        (4005, 6) => Some("Traffic"),
        // 4006 SMB Activity
        (4006, 1) => Some("File Supersede"),
        (4006, 2) => Some("File Open"),
        (4006, 3) => Some("File Create"),
        (4006, 4) => Some("File Open If"),
        (4006, 5) => Some("File Overwrite"),
        (4006, 6) => Some("File Overwrite If"),
        // 4008 FTP Activity
        (4008, 1) => Some("Put"),
        (4008, 2) => Some("Get"),
        (4008, 3) => Some("Poll"),
        (4008, 4) => Some("Delete"),
        (4008, 5) => Some("Rename"),
        (4008, 6) => Some("List"),
        // 4009 Email Activity
        (4009, 1) => Some("Send"),
        (4009, 2) => Some("Receive"),
        (4009, 3) => Some("Scan"),
        (4009, 4) => Some("Trace"),
        (4009, 5) => Some("MTA Relay"),
        // 4010 Network File Activity & 6006 File Hosting Activity
        (4010 | 6006, 1) => Some("Upload"),
        (4010 | 6006, 2) => Some("Download"),
        (4010 | 6006, 3) => Some("Update"),
        (4010 | 6006, 4) => Some("Delete"),
        (4010 | 6006, 5) => Some("Rename"),
        (4010 | 6006, 6) => Some("Copy"),
        (4010 | 6006, 7) => Some("Move"),
        (4010 | 6006, 8) => Some("Restore"),
        (4010 | 6006, 9) => Some("Preview"),
        (4010 | 6006, 10) => Some("Lock"),
        (4010 | 6006, 11) => Some("Unlock"),
        (4010 | 6006, 12) => Some("Share"),
        (4010 | 6006, 13) => Some("Unshare"),
        (4010 | 6006, 14) => Some("Open"),
        (4010 | 6006, 15) => Some("Sync"),
        (4010 | 6006, 16) => Some("Unsync"),
        (6006, 17) => Some("Access Check"),
        // 4014 Tunnel Activity
        (4014, 1) => Some("Open"),
        (4014, 2) => Some("Close"),
        (4014, 3) => Some("Renew"),
        // 4015 DNS Zone Transfer Activity
        (4015, 1) => Some("Full Zone Transfer"),
        (4015, 2) => Some("Incremental Zone Transfer"),
        (4015, 3) => Some("Notify"),
        (4015, 4) => Some("Zone Transfer Request"),
        // 5001..5040 Discovery / Inventory
        (5001..=5004 | 5019..=5023 | 5040, 1) => Some("Log"),
        (5001..=5004 | 5019..=5023 | 5040, 2) => Some("Collect"),
        (5006..=5018 | 205004 | 205005 | 205019, 1) => Some("Query"),
        // 6001 Web Resources Activity
        (6001, 1) => Some("Create"),
        (6001, 2) => Some("Read"),
        (6001, 3) => Some("Update"),
        (6001, 4) => Some("Delete"),
        (6001, 5) => Some("Search"),
        (6001, 6) => Some("Import"),
        (6001, 7) => Some("Export"),
        (6001, 8) => Some("Share"),
        // 6002 Application Lifecycle
        (6002, 1) => Some("Install"),
        (6002, 2) => Some("Remove"),
        (6002, 3) => Some("Start"),
        (6002, 4) => Some("Stop"),
        (6002, 5) => Some("Restart"),
        (6002, 6) => Some("Enable"),
        (6002, 7) => Some("Disable"),
        (6002, 8) => Some("Update"),
        // 6003 API Activity
        (6003, 1) => Some("Create"),
        (6003, 2) => Some("Read"),
        (6003, 3) => Some("Update"),
        (6003, 4) => Some("Delete"),
        // 6004 Web Resource Access Activity
        (6004, 1) => Some("Access Grant"),
        (6004, 2) => Some("Access Deny"),
        (6004, 3) => Some("Access Revoke"),
        (6004, 4) => Some("Access Error"),
        // 6005 Datastore Activity
        (6005, 1) => Some("Read"),
        (6005, 2) => Some("Update"),
        (6005, 3) => Some("Connect"),
        (6005, 4) => Some("Query"),
        (6005, 5) => Some("Write"),
        (6005, 6) => Some("Create"),
        (6005, 7) => Some("Delete"),
        (6005, 8) => Some("List"),
        (6005, 9) => Some("Encrypt"),
        (6005, 10) => Some("Decrypt"),
        // 6007 Scan Activity
        (6007, 1) => Some("Started"),
        (6007, 2) => Some("Completed"),
        (6007, 3) => Some("Cancelled"),
        (6007, 4) => Some("Duration Violation"),
        (6007, 5) => Some("Pause Violation"),
        (6007, 6) => Some("Error"),
        (6007, 7) => Some("Pause"),
        (6007, 8) => Some("Resume"),
        (6007, 9) => Some("Restart"),
        (6007, 10) => Some("Delayed"),
        // 6008 Application Error
        (6008, 1) => Some("General Error"),
        (6008, 2) => Some("Fatal Error"),
        // 7001..7004 Remediation
        (7001..=7004, 1) => Some("Isolate"),
        (7001..=7004, 2) => Some("Restore"),
        (7001..=7004, 3) => Some("Harden"),
        (7001..=7004, 4) => Some("Detect"),
        (7001..=7004, 5) => Some("Evict"),
        (7001..=7004, 6) => Some("Eradicate"),
        // 201001 Registry Key Activity
        (201001, 1) => Some("Create"),
        (201001, 2) => Some("Read"),
        (201001, 3) => Some("Modify"),
        (201001, 4) => Some("Delete"),
        (201001, 5) => Some("Rename"),
        (201001, 6) => Some("Set Security"),
        (201001, 7) => Some("Restore"),
        (201001, 8) => Some("Import"),
        (201001, 9) => Some("Export"),
        // 201002 Registry Value Activity
        (201002, 1) => Some("Get"),
        (201002, 2) => Some("Set"),
        (201002, 3) => Some("Modify"),
        (201002, 4) => Some("Delete"),
        // 201003 Windows Resource Activity
        (201003, 1) => Some("Access"),
        // 201004 Windows Service Activity
        (201004, 1) => Some("Create"),
        (201004, 2) => Some("Read"),
        (201004, 3) => Some("Update"),
        (201004, 4) => Some("Delete"),
        (201004, 5) => Some("Start"),
        (201004, 6) => Some("Stop"),
        (201004, 7) => Some("Restart"),
        _ => None,
    };
    known
        .map(str::to_string)
        .unwrap_or_else(|| format!("Activity {activity_id}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_http_event() -> Value {
        json!({
            "class_uid": 4002,
            "category_uid": 4,
            "activity_id": 3,
            "type_uid": 400203,
            "severity_id": 1,
            "time": 1730000000000_i64,
            "metadata": {
                "version": "1.10.0",
                "product": {"name": "Proxy", "vendor_name": "Acme"}
            },
            "src_endpoint": {"ip": "10.1.2.3", "port": 51234},
            "dst_endpoint": {"hostname": "docs.google.com", "port": 443},
            "http_request": {
                "http_method": "GET",
                "url": {"url_string": "https://docs.google.com/document/d/1", "hostname": "docs.google.com", "path": "/document/d/1"}
            },
            "http_response": {"code": 200}
        })
    }

    #[test]
    fn loads_embedded_contract_and_compiles_all_regexes() {
        let contract = OcsfContract::global();
        assert_eq!(contract.version(), "1.10.0");
        assert_eq!(contract.class_uids().len(), 88);
        assert_eq!(contract.valid_profiles().len(), 16);
        assert!(contract.valid_profiles().contains(&"physical_site"));
        // Backwards-compatible embedded 1.9.0 contract remains available too.
        let v19 = OcsfContract::v1_9_0();
        assert_eq!(v19.version(), "1.9.0");
        assert_eq!(v19.class_uids().len(), 87);
        assert_eq!(v19.valid_profiles().len(), 15);
        for (name, dt) in &contract.contract.types {
            if dt.regex.is_some() {
                assert!(
                    contract.regexes.contains_key(name),
                    "expected compiled regex for type {name}"
                );
            }
        }
    }

    #[test]
    fn class_metadata_covers_major_classes_and_acronyms() {
        let c = OcsfContract::global();
        assert_eq!(
            c.class_metadata(4002),
            Some(("HTTP Activity".into(), 4, "Network Activity".into()))
        );
        assert_eq!(
            c.class_metadata(4003),
            Some(("DNS Activity".into(), 4, "Network Activity".into()))
        );
        assert_eq!(
            c.class_metadata(4001),
            Some(("Network Activity".into(), 4, "Network Activity".into()))
        );
        assert_eq!(
            c.class_metadata(1007),
            Some(("Process Activity".into(), 1, "System Activity".into()))
        );
        assert_eq!(
            c.class_metadata(3002),
            Some((
                "Authentication".into(),
                3,
                "Identity & Access Management".into()
            ))
        );
        assert_eq!(
            c.class_metadata(6003),
            Some(("API Activity".into(), 6, "Application Activity".into()))
        );
        assert_eq!(
            c.class_metadata(0),
            Some(("Base Event".into(), 0, "Uncategorized".into()))
        );
        assert_eq!(
            c.class_metadata(1008),
            Some(("Event Log Activity".into(), 1, "System Activity".into()))
        );
        assert_eq!(
            c.class_metadata(201001),
            Some(("Registry Key Activity".into(), 1, "System Activity".into()))
        );
        assert!(c.class_metadata(999_999).is_none());
    }

    #[test]
    fn activity_enums_and_names_work_across_classes() {
        let c = OcsfContract::global();
        assert_eq!(c.activity_enum_name(4002, 3).as_deref(), Some("Get"));
        assert_eq!(c.activity_enum_name(4002, 6).as_deref(), Some("Post"));
        assert_eq!(c.activity_enum_name(4002, 1).as_deref(), Some("Connect"));
        assert!(c.activity_enum_name(4002, 404).is_none());

        assert_eq!(c.activity_enum_name(1007, 1).as_deref(), Some("Launch"));
        assert_eq!(c.activity_enum_name(1007, 2).as_deref(), Some("Terminate"));
        assert_eq!(c.valid_activity_ids(1007), vec![0, 1, 2, 3, 4, 5, 99]);

        assert_eq!(c.activity_enum_name(3002, 1).as_deref(), Some("Logon"));
        assert_eq!(c.activity_enum_name(3002, 2).as_deref(), Some("Logoff"));
        assert_eq!(c.activity_enum_name(4003, 1).as_deref(), Some("Query"));
        assert_eq!(c.activity_enum_name(6003, 1).as_deref(), Some("Create"));
        assert_eq!(c.activity_enum_name(0, 0).as_deref(), Some("Unknown"));
        assert_eq!(c.activity_enum_name(0, 99).as_deref(), Some("Other"));
    }

    #[test]
    fn infer_required_profiles_handles_class_and_nested_objects() {
        let c = OcsfContract::global();

        let paths: BTreeSet<String> = ["device.hostname", "actor.user.name"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(c.infer_required_profiles(4002, &paths), vec!["host"]);
        // On Process Activity (1007), device and actor are native (no profile needed).
        assert!(c.infer_required_profiles(1007, &paths).is_empty());

        let mixed: BTreeSet<String> = [
            "device.hostname",
            "disposition_id",
            "cloud.account.uid",
            "device.container.name",
            "enrichments.created_time_dt",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            c.infer_required_profiles(4002, &mixed),
            vec!["cloud", "container", "datetime", "host", "security_control"]
        );

        let proc_container: BTreeSet<String> = ["process.container.name", "disposition_id"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            c.infer_required_profiles(1007, &proc_container),
            vec!["container", "security_control"]
        );
    }

    #[test]
    fn attribute_exists_checks_nested_unmapped_and_invalid_paths() {
        let c = OcsfContract::global();
        assert!(c.attribute_exists(4002, "http_request.url.url_string"));
        assert!(c.attribute_exists(4002, "device.hostname"));
        assert!(c.attribute_exists(4002, "actor.user.name"));
        assert!(!c.attribute_exists(4002, "user.name"));
        assert!(c.attribute_exists(3002, "user.name"));
        assert!(c.attribute_exists(1007, "process.parent_process.cmd_line"));
        assert!(c.attribute_exists(4002, "unmapped.vendor.anything"));
        assert!(c.attribute_exists(4002, "enrichments[0].data.threat_score"));
        assert!(!c.attribute_exists(4002, "src_endpoint.ip.extra"));
        assert!(!c.attribute_exists(4002, "totally_fake_field"));
    }

    #[test]
    fn grounding_card_is_compact_and_accurate() {
        let c = OcsfContract::global();
        for uid in [0, 1007, 3002, 4001, 4002, 4003, 6003] {
            let card = c.grounding_card(uid).expect("card exists");
            assert_eq!(card.class_uid, uid);
            assert!(!card.required_attributes.is_empty());
            assert!(!card.activity_enums.is_empty());
            assert!(
                card.compact_prompt_text.len() < 3500,
                "card for {uid} too large: {} chars",
                card.compact_prompt_text.len()
            );
        }
        let http = c.grounding_card(4002).unwrap();
        assert_eq!(http.constraints_at_least_one, vec!["http_request", "http_response"]);
        assert!(http.compact_prompt_text.contains("HTTP Activity"));
        assert!(http.compact_prompt_text.contains("http_request.url.url_string"));
        assert!(http.compact_prompt_text.contains("actor.user"));

        let auth = c.grounding_card(3002).unwrap();
        assert_eq!(auth.constraints_at_least_one, vec!["service", "dst_endpoint"]);
        assert!(auth.required_attributes.contains(&"user".to_string()));
    }

    #[test]
    fn validates_major_ocsf_classes_cleanly() {
        let c = OcsfContract::global();

        // 4002 HTTP Activity
        let http = c.validate_event(&sample_http_event());
        assert!(http.valid, "{:?}", http.errors);

        // 1007 Process Activity
        let proc_ev = json!({
            "class_uid": 1007, "category_uid": 1, "activity_id": 1, "type_uid": 100701,
            "severity_id": 1, "time": 1730000000000_i64,
            "metadata": {"version": "1.10.0", "product": {"name": "Sysmon", "vendor_name": "Microsoft"}},
            "device": {"hostname": "WS-01", "type_id": 1},
            "actor": {"user": {"name": "alice"}, "process": {"name": "cmd.exe", "pid": 400}},
            "process": {"name": "powershell.exe", "pid": 1234, "cmd_line": "powershell -enc AAA"}
        });
        let r = c.validate_event(&proc_ev);
        assert!(r.valid, "{:?}", r.errors);

        // 4001 Network Activity
        let net_ev = json!({
            "class_uid": 4001, "category_uid": 4, "activity_id": 6, "type_uid": 400106,
            "severity_id": 1, "time": 1730000000000_i64,
            "metadata": {"version": "1.10.0", "product": {"name": "FW", "vendor_name": "Acme"}},
            "src_endpoint": {"ip": "10.0.0.5", "port": 54321},
            "dst_endpoint": {"ip": "93.184.216.34", "port": 443}
        });
        let r = c.validate_event(&net_ev);
        assert!(r.valid, "{:?}", r.errors);

        // 4003 DNS Activity
        let dns_ev = json!({
            "class_uid": 4003, "category_uid": 4, "activity_id": 1, "type_uid": 400301,
            "severity_id": 1, "time": 1730000000000_i64,
            "metadata": {"version": "1.10.0", "product": {"name": "DNS", "vendor_name": "Acme"}},
            "src_endpoint": {"ip": "10.0.0.5"},
            "query": {"hostname": "example.com", "type": "A"}
        });
        let r = c.validate_event(&dns_ev);
        assert!(r.valid, "{:?}", r.errors);

        // 3002 Authentication
        let auth_ev = json!({
            "class_uid": 3002, "category_uid": 3, "activity_id": 1, "type_uid": 300201,
            "severity_id": 1, "time": 1730000000000_i64,
            "metadata": {"version": "1.10.0", "product": {"name": "Okta", "vendor_name": "Okta"}},
            "user": {"name": "jdoe"},
            "service": {"name": "SSO"}
        });
        let r = c.validate_event(&auth_ev);
        assert!(r.valid, "{:?}", r.errors);

        // 6003 API Activity
        let api_ev = json!({
            "class_uid": 6003, "category_uid": 6, "activity_id": 1, "type_uid": 600301,
            "severity_id": 1, "time": 1730000000000_i64,
            "metadata": {"version": "1.10.0", "product": {"name": "CloudTrail", "vendor_name": "AWS"}},
            "actor": {"user": {"name": "admin"}},
            "src_endpoint": {"ip": "203.0.113.10"},
            "api": {"operation": "CreateAccessKey"}
        });
        let r = c.validate_event(&api_ev);
        assert!(r.valid, "{:?}", r.errors);

        // 0 Base Event (both minimal raw_data fallback and full)
        let minimal_base = json!({"class_uid": 0, "raw_data": "unparseable garbage <<<>>>"});
        let r = c.validate_event(&minimal_base);
        assert!(r.valid, "{:?}", r.errors);

        let empty_base = json!({"class_uid": 0});
        let r = c.validate_event(&empty_base);
        assert!(!r.valid);
    }

    #[test]
    fn enforces_at_least_one_profiles_types_regex_range_and_unmapped() {
        let c = OcsfContract::global();

        // Missing at_least_one on DNS (4003)
        let dns_missing_ep = json!({
            "class_uid": 4003, "category_uid": 4, "activity_id": 1, "type_uid": 400301,
            "severity_id": 1, "time": 1730000000000_i64,
            "metadata": {"version": "1.9.0", "product": {"name": "DNS"}},
            "query": {"hostname": "example.com"}
        });
        let r = c.validate_event(&dns_missing_ep);
        assert!(!r.valid);
        assert!(r.errors.iter().any(|e| {
            e.gate == "gate3_contract"
                && e.code == "constraint_failed"
                && e.message.contains("dst_endpoint, src_endpoint")
        }));

        // Profile gating + regex (ip_t) + range (port_t) + type_uid + unknown attribute
        let mut bad = sample_http_event();
        bad["type_uid"] = json!(400299);
        bad["disposition_id"] = json!(2); // requires security_control
        bad["src_endpoint"]["ip"] = json!("not-an-ip.example.com");
        bad["src_endpoint"]["port"] = json!(70000);
        bad["bogus_field"] = json!(true);
        let r = c.validate_event(&bad);
        assert!(!r.valid);
        let codes: Vec<&str> = r.errors.iter().map(|e| e.code.as_str()).collect();
        assert!(codes.contains(&"type_uid_incorrect"), "{:?}", r.errors);
        assert!(codes.contains(&"attribute_profile_required"), "{:?}", r.errors);
        assert!(codes.contains(&"attribute_regex_failed"), "{:?}", r.errors);
        assert!(codes.contains(&"attribute_range_failed"), "{:?}", r.errors);
        assert!(codes.contains(&"attribute_unknown"), "{:?}", r.errors);

        // Unknown fields allowed inside `unmapped` and `enrichments[].data`
        let mut with_ext = sample_http_event();
        with_ext["unmapped"] = json!({"vendor_custom": {"nested": [1, 2, 3]}});
        with_ext["enrichments"] = json!([{
            "name": "ioc",
            "value": "docs.google.com",
            "data": {"custom_feed_score": 42, "tags": ["benign"]}
        }]);
        let r = c.validate_event(&with_ext);
        assert!(r.valid, "{:?}", r.errors);
    }

    #[test]
    fn validates_dotted_constraints_depth_limits_and_timestamp_warnings() {
        let c = OcsfContract::global();

        // Class 5004 (Patch State) dotted at_least_one: [device.os.sp_name, device.os.sp_ver, device.os.version]
        let mut patch = json!({
            "class_uid": 5004, "category_uid": 5, "activity_id": 1, "type_uid": 500401,
            "severity_id": 1, "time": 1730000000_i64, // Unix seconds -> warning
            "metadata": {"version": "1.10.0", "product": {"name": "PatchMgr"}},
            "device": {"type_id": 1, "hostname": "srv-1", "os": {"name": "Ubuntu", "type_id": 200}}
        });
        let missing_os_ver = c.validate_event(&patch);
        assert!(!missing_os_ver.valid);
        assert!(missing_os_ver
            .errors
            .iter()
            .any(|e| e.code == "constraint_failed" && e.message.contains("device.os.version")));
        assert!(missing_os_ver
            .warnings
            .iter()
            .any(|w| w.code == "timestamp_looks_like_seconds"));

        patch["device"]["os"]["version"] = json!("24.04");
        patch["time"] = json!(1730000000000_i64);
        let ok = c.validate_event(&patch);
        assert!(ok.valid, "{:?}", ok.errors);
        assert!(ok.warnings.is_empty());

        // Recursion depth limit on self-referential process.parent_process
        let mut proc = json!({"name": "leaf", "pid": 1});
        for _ in 0..40 {
            proc = json!({"name": "p", "pid": 1, "parent_process": proc});
        }
        let deep = json!({
            "class_uid": 1007, "category_uid": 1, "activity_id": 1, "type_uid": 100701,
            "severity_id": 1, "time": 1730000000000_i64,
            "metadata": {"version": "1.10.0", "product": {"name": "Sysmon"}},
            "device": {"type_id": 1, "hostname": "WS-01"},
            "actor": {"user": {"name": "alice"}},
            "process": proc
        });
        let deep_res = c.validate_event(&deep);
        assert!(!deep_res.valid);
        assert!(deep_res
            .errors
            .iter()
            .any(|e| e.code == "attribute_nesting_too_deep"));
    }

    #[test]
    fn loads_custom_ocsf_2_0_contract_dynamically_from_json_and_gzip() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let schema_v2 = json!({
            "version": "2.0.0",
            "profiles": ["quantum_guard"],
            "types": {
                "string_t": {},
                "integer_t": {},
                "long_t": {},
                "timestamp_t": {"type": "long_t"}
            },
            "objects": {
                "metadata": {
                    "attributes": {
                        "version": {"type": "string_t", "requirement": "required"},
                        "profiles": {"type": "string_t", "is_array": true, "requirement": "optional"}
                    }
                }
            },
            "classes": {
                "quantum_tunnel_activity": {
                    "uid": 9001,
                    "attributes": {
                        "class_uid": {"type": "integer_t", "requirement": "required", "enum_values": ["9001"]},
                        "category_uid": {"type": "integer_t", "requirement": "required", "enum_values": ["9"]},
                        "activity_id": {"type": "integer_t", "requirement": "required", "enum_values": ["0", "1", "99"]},
                        "type_uid": {"type": "long_t", "requirement": "required"},
                        "time": {"type": "timestamp_t", "requirement": "required"},
                        "metadata": {"type": "object_t", "object_type": "metadata", "requirement": "required"},
                        "q_token": {"type": "string_t", "requirement": "optional", "profiles": ["quantum_guard"]}
                    }
                }
            }
        });
        let raw_json = serde_json::to_vec(&schema_v2).unwrap();
        let mut gz_encoder = GzEncoder::new(Vec::new(), Compression::default());
        gz_encoder.write_all(&raw_json).unwrap();
        let gz_bytes = gz_encoder.finish().unwrap();

        let from_json = OcsfContract::from_json_slice(&raw_json).expect("json contract");
        let from_gz = OcsfContract::from_gzip_bytes(&gz_bytes).expect("gzip contract");

        for contract in [&from_json, &from_gz] {
            assert_eq!(contract.version(), "2.0.0");
            assert_eq!(
                contract.class_metadata(9001),
                Some(("Quantum Tunnel Activity".into(), 9, "Other".into()))
            );
            assert!(contract.attribute_exists(9001, "q_token"));
            let emitted: BTreeSet<String> = ["q_token".into()].into_iter().collect();
            assert_eq!(
                contract.infer_required_profiles(9001, &emitted),
                vec!["quantum_guard"]
            );

            // Accepts 2.0.0
            let valid_v2 = json!({
                "class_uid": 9001, "category_uid": 9, "activity_id": 1, "type_uid": 900101,
                "time": 1730000000000_i64,
                "metadata": {"version": "2.0.0", "profiles": ["quantum_guard"]},
                "q_token": "qt-123"
            });
            let res_ok = contract.validate_event(&valid_v2);
            assert!(res_ok.valid, "{:?}", res_ok.errors);
            assert_eq!(res_ok.schema_version, "2.0.0");

            // Rejects 1.9.0 dynamically with 2.0.0 suggestion
            let wrong_ver = json!({
                "class_uid": 9001, "category_uid": 9, "activity_id": 1, "type_uid": 900101,
                "time": 1730000000000_i64,
                "metadata": {"version": "1.9.0"}
            });
            let res_bad = contract.validate_event(&wrong_ver);
            assert!(!res_bad.valid);
            let ver_err = res_bad
                .errors
                .iter()
                .find(|e| e.code == "version_incompatible")
                .expect("version_incompatible");
            assert!(ver_err.message.contains("2.0.0"), "{:?}", ver_err);
            assert!(
                ver_err.suggestion.as_deref().unwrap_or("").contains("2.0.0"),
                "{:?}",
                ver_err
            );
        }
    }

    fn make_test_field(path: &str, samples: &[&str]) -> FieldShapeProfile {
        let segments: Vec<String> = path.split('.').map(String::from).collect();
        let leaf = segments.last().cloned().unwrap_or_default().to_ascii_lowercase();
        let sample_values: Vec<String> = samples.iter().map(|s| (*s).to_string()).collect();
        let ip_hits = sample_values
            .iter()
            .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
            .count();
        let int_hits = sample_values
            .iter()
            .filter(|s| s.parse::<i64>().is_ok())
            .count();
        let outcome_hits = sample_values
            .iter()
            .filter(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "allow" | "allowed" | "deny" | "denied" | "block" | "blocked" | "drop" | "quarantine"
                )
            })
            .count();
        let denom = sample_values.len().max(1) as f64;
        FieldShapeProfile {
            path: path.to_string(),
            path_segments: segments,
            leaf_name: leaf,
            total_seen: sample_values.len().max(1),
            non_empty_count: sample_values.len().max(1),
            distinct_count: sample_values.len().max(1),
            sample_values,
            ip_ratio: ip_hits as f64 / denom,
            int_ratio: int_hits as f64 / denom,
            outcome_ratio: outcome_hits as f64 / denom,
            ..Default::default()
        }
    }

    #[test]
    fn grounding_card_for_profile_surfaces_ocsf_1_10_profiles_and_dynamic_optional_leaves() {
        let c = OcsfContract::v1_10_0();

        // 1. Network / Cloud / Container / Security-Control / TLS / Malware feed
        let rich_fields = vec![
            make_test_field("aws_region", &["us-east-1"]),
            make_test_field("aws_account_id", &["123456789012"]),
            make_test_field("pod_name", &["payments-api-7f9b"]),
            make_test_field("container_name", &["payments"]),
            make_test_field("firewall_rule_id", &["fw-rule-442"]),
            make_test_field("disposition", &["blocked", "allowed"]),
            make_test_field("tls_cipher", &["TLS_AES_256_GCM_SHA384"]),
            make_test_field("tls_sni", &["api.acme.example"]),
            make_test_field("ja4", &["t13d1516h2_8daaf6152771_e5627efa2ab1"]),
            make_test_field("malware_family", &["Emotet"]),
            make_test_field("mitre_technique", &["T1059"]),
            make_test_field("bytes_in", &["4096"]),
            make_test_field("bytes_out", &["1024"]),
            make_test_field("x_forwarded_for", &["198.51.100.22"]),
            make_test_field("lb_name", &["prod-edge-alb"]),
        ];

        let card = c
            .grounding_card_for_profile(4001, &rich_fields)
            .expect("4001 profile card");
        for expected_prof in [
            "cloud",
            "container",
            "load_balancer",
            "network_proxy",
            "security_control",
        ] {
            assert!(
                card.matched_profiles.iter().any(|p| p == expected_prof),
                "expected profile {expected_prof:?} in {:?}",
                card.matched_profiles
            );
        }

        let dyn_paths: Vec<&str> = card
            .dynamic_optional_paths
            .iter()
            .map(|(p, _)| p.as_str())
            .collect();
        for expected_leaf in [
            "tls.cipher",
            "tls.sni",
            "ja4_fingerprint_list.value",
            "cloud.region",
            "cloud.account.uid",
            "firewall_rule.uid",
            "malware.name",
            "traffic.bytes_in",
            "traffic.bytes_out",
            "load_balancer.name",
        ] {
            assert!(
                dyn_paths.contains(&expected_leaf),
                "expected dynamic optional leaf {expected_leaf:?} in {dyn_paths:?}"
            );
        }
        assert!(
            card.dynamic_optional_paths.len() <= 60,
            "dynamic_optional_paths must stay bounded (got {})",
            card.dynamic_optional_paths.len()
        );
        assert!(card.compact_prompt_text.contains("matched OCSF 1.10.0 profiles"));
        assert!(card.compact_prompt_text.contains("tls.cipher"));
        assert!(card.compact_prompt_text.contains("cloud.region"));

        // 2. Process Activity (1007) with Linux users + container + AI operation fields
        let linux_ai_fields = vec![
            make_test_field("auid", &["1000"]),
            make_test_field("euid", &["0"]),
            make_test_field("egid", &["0"]),
            make_test_field("container_name", &["worker-01"]),
            make_test_field("ai_model", &["local-model"]),
            make_test_field("prompt_tokens", &["512"]),
        ];
        let proc_card = c
            .grounding_card_for_profile(1007, &linux_ai_fields)
            .expect("1007 profile card");
        assert!(proc_card.matched_profiles.contains(&"linux/linux_users".to_string()));
        assert!(proc_card.matched_profiles.contains(&"container".to_string()));
        assert!(proc_card.matched_profiles.contains(&"ai_operation".to_string()));
        let proc_paths: Vec<&str> = proc_card
            .dynamic_optional_paths
            .iter()
            .map(|(p, _)| p.as_str())
            .collect();
        assert!(proc_paths.contains(&"process.auid"), "got {proc_paths:?}");
        assert!(proc_paths.contains(&"process.euid"), "got {proc_paths:?}");
        assert!(proc_paths.contains(&"process.container.name"), "got {proc_paths:?}");
        assert!(proc_paths.contains(&"ai_model.name"), "got {proc_paths:?}");
    }

    #[test]
    fn grounding_card_for_profile_does_not_bloat_unrelated_simple_feeds() {
        let c = OcsfContract::v1_10_0();
        let mut host_field = make_test_field("host", &["docs.example.org", "cdn.example.net"]);
        host_field.public_etld1_count = 2;
        let simple_http_fields = vec![
            make_test_field("client_ip", &["198.51.100.10"]),
            make_test_field("method", &["GET", "POST"]),
            make_test_field("url_path", &["/index.html"]),
            make_test_field("status_code", &["200", "404"]),
            make_test_field("user_agent", &["curl/8.5"]),
            host_field,
        ];

        let card = c
            .grounding_card_for_profile(4002, &simple_http_fields)
            .expect("4002 simple card");
        assert!(
            card.matched_profiles.is_empty(),
            "simple HTTP feed must NOT get spurious OCSF profiles: {:?}",
            card.matched_profiles
        );
        for irrelevant in [
            "cloud.region",
            "malware.name",
            "load_balancer.name",
            "ai_model.name",
            "osint.value",
            "process.auid",
        ] {
            assert!(
                !card
                    .dynamic_optional_paths
                    .iter()
                    .any(|(p, _)| p == irrelevant),
                "simple HTTP feed must not be bloated with {irrelevant:?}: {:?}",
                card.dynamic_optional_paths
            );
        }
    }

    #[test]
    fn f04_depth4_optional_leaves_cap20_and_dns_zone_transfer_captions() {
        let c = OcsfContract::v1_10_0();

        // 1. Depth-4 leaves: actor.process.file.*, device.container.image.*, device.location.physical_site.*
        let depth4_proc_fields = vec![
            make_test_field("actor_process_file_path", &["/usr/bin/curl"]),
            make_test_field("actor_process_file_name", &["curl"]),
            make_test_field("container_image_name", &["ghcr.io/acme/api:1.2"]),
            make_test_field("container_name", &["api-pod"]),
            make_test_field("physical_site_name", &["us-east-dc1"]),
            make_test_field("device_city", &["Ashburn"]),
        ];
        let proc_card = c
            .grounding_card_for_profile(1007, &depth4_proc_fields)
            .expect("1007 depth-4 card");
        assert!(
            proc_card.dynamic_optional_paths.len() <= 20,
            "dynamic_optional_paths must be capped at 20 (got {})",
            proc_card.dynamic_optional_paths.len()
        );
        let paths: Vec<&str> = proc_card
            .dynamic_optional_paths
            .iter()
            .map(|(p, _)| p.as_str())
            .collect();
        assert!(
            paths.iter().any(|p| p.starts_with("actor.process.file.")),
            "expected depth-4 actor.process.file.* in {paths:?}"
        );
        assert!(
            paths.iter().any(|p| p.starts_with("device.container.image.")),
            "expected depth-4 device.container.image.* in {paths:?}"
        );
        assert!(
            paths
                .iter()
                .any(|p| p.starts_with("device.location.physical_site.")),
            "expected depth-4 device.location.physical_site.* in {paths:?}"
        );

        // 2. Class 4015 (DNS Zone Transfer Activity) activity captions + grounding card
        assert_eq!(lookup_activity_caption(4015, 1), "Full Zone Transfer");
        assert_eq!(lookup_activity_caption(4015, 2), "Incremental Zone Transfer");
        let zt_card = c.grounding_card(4015).expect("4015 grounding card");
        assert_eq!(zt_card.class_uid, 4015);
        assert!(!zt_card.activity_enums.is_empty());

        // 3. object_at_least_one_constraints returns exact OCSF 1.10.0 constraints
        let res_alo = c.object_at_least_one_constraints(6003, "resources");
        assert!(res_alo.contains(&"name") && res_alo.contains(&"uid"), "{res_alo:?}");
        let loc_alo = c.object_at_least_one_constraints(4001, "src_endpoint.location");
        assert!(loc_alo.contains(&"country") && loc_alo.contains(&"city"), "{loc_alo:?}");
        let mal_alo = c.object_at_least_one_constraints(2004, "malware");
        assert!(mal_alo.contains(&"name") && mal_alo.contains(&"uid"), "{mal_alo:?}");
    }

    #[test]
    fn w14_resolve_path_info_mac_t_and_is_path_required() {
        let c = OcsfContract::v1_10_0();
        let mac_info = c
            .resolve_path_info(4001, "src_endpoint.mac")
            .expect("src_endpoint.mac info");
        assert!(mac_info.is_mac, "src_endpoint.mac must set is_mac=true");
        assert!(!mac_info.is_ip);
        let dst_mac = c
            .resolve_path_info(4001, "dst_endpoint.mac")
            .expect("dst_endpoint.mac info");
        assert!(dst_mac.is_mac);
        let dev_mac = c
            .resolve_path_info(1007, "device.mac")
            .expect("device.mac info");
        assert!(dev_mac.is_mac);
        let ip_info = c
            .resolve_path_info(4001, "src_endpoint.ip")
            .expect("src_endpoint.ip info");
        assert!(!ip_info.is_mac && ip_info.is_ip);

        // Required vs optional path checks for post-CEGIS pruning
        assert!(c.is_path_required(6003, "api.operation"));
        assert!(c.is_path_required(3002, "user.name"));
        assert!(c.is_path_required(1007, "device.hostname"));
        assert!(c.is_path_required(4001, "src_endpoint.ip"));
        assert!(!c.is_path_required(4001, "firewall_rule.type"));
        assert!(!c.is_path_required(4001, "firewall_rule.name"));
        assert!(!c.is_path_required(4002, "http_request.user_agent"));
        assert!(!c.is_path_required(4001, "src_endpoint.port"));
        assert!(!c.is_path_required(4001, "unmapped.foo"));
    }
}

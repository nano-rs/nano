// SPDX-License-Identifier: AGPL-3.0-or-later

//! Automatic OCSF post-VRL normalization: `ocsf_derive()` + `ocsf_cast()` + opt-in `unmapped` spill.
//!
//! Lets hand-written custom VRL parsers (and Etch-compiled parsers) stay short and readable —
//! mapping only `class_uid`, `activity_id` (or `activity_name`), `time`, and core security fields —
//! while Rust deterministically fills derived OCSF metadata/captions, coerces scalar types,
//! canonicalizes lowercase bloom-filter fields, infers `metadata.profiles`, and sweeps leftover
//! vendor keys into `unmapped`.

use crate::contract::{ContractFieldType, OcsfContract};
use chrono::{DateTime, NaiveDateTime};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Maximum object nesting depth walked during type coercion and enum derivation.
const MAX_NORMALIZE_DEPTH: usize = 16;

/// Controls which normalization passes run after VRL execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfNormalizeOptions {
    /// Fill `category_uid`, `category_name`, `class_name`, `type_uid`, `type_name`,
    /// `metadata.version`, `metadata.profiles`, and bidirectional enum sibling captions
    /// (`*_id` <-> label).
    #[serde(default = "default_true")]
    pub derive_enums: bool,
    /// Schema-driven scalar coercion (`"443"` -> `443`, `"true"` -> `true`, RFC3339 -> epoch ms),
    /// canonical lowercase for `ip_t` / `hostname_t` / `mac_t` / hash values, and stripping
    /// `""` / `"-"` sentinel strings on optional typed fields.
    #[serde(default = "default_true")]
    pub cast_types: bool,
    /// Move any top-level key not defined on `class_uid` (excluding reserved envelope keys)
    /// into `payload["unmapped"]`, preserving any existing `unmapped` entries.
    #[serde(default = "default_true")]
    pub spill_unmapped: bool,
}

fn default_true() -> bool {
    true
}

impl Default for OcsfNormalizeOptions {
    fn default() -> Self {
        Self::all()
    }
}

impl OcsfNormalizeOptions {
    pub const fn all() -> Self {
        Self {
            derive_enums: true,
            cast_types: true,
            spill_unmapped: true,
        }
    }

    pub const fn none() -> Self {
        Self {
            derive_enums: false,
            cast_types: false,
            spill_unmapped: false,
        }
    }
}

/// Diagnostic summary of changes made by [`normalize_ocsf_event`] (surfaced in Parser Test Lab
/// and Etch Easy Mode live preview).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfNormalizeReport {
    pub derived_fields: Vec<String>,
    pub cast_fields: Vec<String>,
    pub spilled_to_unmapped: Vec<String>,
    pub dropped_sentinels: Vec<String>,
    pub added_profiles: Vec<String>,
}

impl OcsfNormalizeReport {
    pub fn is_empty(&self) -> bool {
        self.derived_fields.is_empty()
            && self.cast_fields.is_empty()
            && self.spilled_to_unmapped.is_empty()
            && self.dropped_sentinels.is_empty()
            && self.added_profiles.is_empty()
    }
}

/// Bidirectional enum definition: canonical `(id, caption)` rows plus optional lowercase aliases.
struct EnumTable {
    canonical: &'static [(i64, &'static str)],
    aliases: &'static [(&'static str, i64)],
}

impl EnumTable {
    fn caption_for_id(&self, id: i64) -> Option<&'static str> {
        self.canonical
            .iter()
            .find_map(|(k, v)| (*k == id).then_some(*v))
    }

    fn id_for_label(&self, raw: &str) -> Option<i64> {
        let norm = normalize_label_key(raw);
        if norm.is_empty() {
            return None;
        }
        if let Some((id, _)) = self
            .canonical
            .iter()
            .find(|(_, cap)| normalize_label_key(cap) == norm)
        {
            return Some(*id);
        }
        self.aliases
            .iter()
            .find_map(|(alias, id)| (*alias == norm).then_some(*id))
    }
}

fn normalize_label_key(s: &str) -> String {
    s.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c == '-' || c == ' ' { '_' } else { c })
        .collect()
}

const SEVERITY_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "Informational"),
        (2, "Low"),
        (3, "Medium"),
        (4, "High"),
        (5, "Critical"),
        (6, "Fatal"),
        (99, "Other"),
    ],
    aliases: &[
        ("info", 1),
        ("informational", 1),
        ("notice", 1),
        ("debug", 1),
        ("low", 2),
        ("minor", 2),
        ("warn", 3),
        ("warning", 3),
        ("med", 3),
        ("moderate", 3),
        ("err", 4),
        ("error", 4),
        ("major", 4),
        ("crit", 5),
        ("alert", 5),
        ("emerg", 6),
        ("emergency", 6),
    ],
};

const STATUS_TABLE: EnumTable = EnumTable {
    canonical: &[(0, "Unknown"), (1, "Success"), (2, "Failure"), (99, "Other")],
    aliases: &[
        ("ok", 1),
        ("pass", 1),
        ("passed", 1),
        ("succeeded", 1),
        ("successful", 1),
        ("allow", 1),
        ("allowed", 1),
        ("fail", 2),
        ("failed", 2),
        ("error", 2),
        ("denied", 2),
        ("deny", 2),
        ("rejected", 2),
    ],
};

const ACTION_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "Allowed"),
        (2, "Denied"),
        (3, "Observed"),
        (99, "Other"),
    ],
    aliases: &[
        ("allow", 1),
        ("permit", 1),
        ("permitted", 1),
        ("accept", 1),
        ("accepted", 1),
        ("pass", 1),
        ("deny", 2),
        ("block", 2),
        ("blocked", 2),
        ("drop", 2),
        ("dropped", 2),
        ("reject", 2),
        ("rejected", 2),
        ("observe", 3),
        ("log", 3),
        ("logged", 3),
    ],
};

const DISPOSITION_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "Allowed"),
        (2, "Blocked"),
        (3, "Quarantined"),
        (4, "Isolated"),
        (5, "Deleted"),
        (6, "Dropped"),
        (7, "Custom Action"),
        (8, "Approved"),
        (9, "Restored"),
        (10, "Exonerated"),
        (11, "Corrected"),
        (12, "Partially Corrected"),
        (13, "Uncorrected"),
        (14, "Delayed"),
        (15, "Detected"),
        (16, "No Action"),
        (17, "Logged"),
        (18, "Tagged"),
        (19, "Alert"),
        (20, "Count"),
        (21, "Reset"),
        (22, "Captcha"),
        (23, "Challenge"),
        (24, "Access Revoked"),
        (25, "Rejected"),
        (26, "Unauthorized"),
        (27, "Error"),
        (99, "Other"),
    ],
    aliases: &[
        ("allow", 1),
        ("permit", 1),
        ("accept", 1),
        ("block", 2),
        ("deny", 2),
        ("denied", 2),
        ("quarantine", 3),
        ("isolate", 4),
        ("delete", 5),
        ("drop", 6),
        ("approve", 8),
        ("restore", 9),
        ("detect", 15),
        ("log", 17),
        ("tag", 18),
        ("reject", 25),
    ],
};

const LOGON_TYPE_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "System"),
        (2, "Interactive"),
        (3, "Network"),
        (4, "Batch"),
        (5, "OS Service"),
        (7, "Unlock"),
        (8, "Network Cleartext"),
        (9, "New Credentials"),
        (10, "Remote Interactive"),
        (11, "Cached Interactive"),
        (12, "Cached Remote Interactive"),
        (13, "Cached Unlock"),
        (99, "Other"),
    ],
    aliases: &[("rdp", 10), ("service", 5), ("console", 2)],
};

const AUTH_PROTOCOL_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "NTLMv1"),
        (2, "NTLMv2"),
        (3, "Kerberos"),
        (4, "Digest"),
        (5, "OpenID"),
        (6, "SAML"),
        (7, "OAUTH 2.0"),
        (8, "PAP"),
        (9, "CHAP"),
        (10, "EAP"),
        (11, "RADIUS"),
        (12, "Basic Authentication"),
        (13, "LDAP"),
        (99, "Other"),
    ],
    aliases: &[
        ("oidc", 5),
        ("oauth", 7),
        ("oauth2", 7),
        ("basic", 12),
        ("ntlm", 2),
    ],
};

const DIRECTION_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "Inbound"),
        (2, "Outbound"),
        (3, "Lateral"),
        (99, "Other"),
    ],
    aliases: &[("in", 1), ("ingress", 1), ("out", 2), ("egress", 2)],
};

const CONFIDENCE_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "Low"),
        (2, "Medium"),
        (3, "High"),
        (99, "Other"),
    ],
    aliases: &[("moderate", 2)],
};

const RISK_LEVEL_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Info"),
        (1, "Low"),
        (2, "Medium"),
        (3, "High"),
        (4, "Critical"),
        (99, "Other"),
    ],
    aliases: &[("informational", 0), ("moderate", 2)],
};

const STATE_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "New"),
        (2, "In Progress"),
        (3, "Suppressed"),
        (4, "Resolved"),
        (5, "Archived"),
        (6, "Deleted"),
        (99, "Other"),
    ],
    aliases: &[("open", 1), ("in_progress", 2), ("closed", 4)],
};

const RCODE_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "NoError"),
        (1, "FormError"),
        (2, "ServError"),
        (3, "NXDomain"),
        (4, "NotImp"),
        (5, "Refused"),
        (6, "YXDomain"),
        (7, "YXRRSet"),
        (8, "NXRRSet"),
        (9, "NotAuth"),
        (10, "NotZone"),
        (99, "Other"),
    ],
    aliases: &[
        ("noerror", 0),
        ("formerr", 1),
        ("servfail", 2),
        ("nxdomain", 3),
        ("notimp", 4),
        ("refused", 5),
    ],
};

const HASH_ALGORITHM_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "MD5"),
        (2, "SHA-1"),
        (3, "SHA-256"),
        (4, "SHA-512"),
        (5, "CTPH"),
        (6, "TLSH"),
        (7, "quickXorHash"),
        (8, "SHA-224"),
        (9, "SHA-384"),
        (10, "SHA3-256"),
        (11, "SHA3-512"),
        (12, "XXH3_64"),
        (13, "XXH3_128"),
        (14, "Imphash"),
        (15, "NPF"),
        (99, "Other"),
    ],
    aliases: &[
        ("sha1", 2),
        ("sha256", 3),
        ("sha512", 4),
        ("sha224", 8),
        ("sha384", 9),
        ("sha3_256", 10),
        ("sha3_512", 11),
    ],
};

const FILE_TYPE_TABLE: EnumTable = EnumTable {
    canonical: &[
        (0, "Unknown"),
        (1, "Regular File"),
        (2, "Folder"),
        (3, "Character Device"),
        (4, "Block Device"),
        (5, "Local Socket"),
        (6, "Named Pipe"),
        (7, "Symbolic Link"),
        (8, "Other"),
    ],
    aliases: &[
        ("file", 1),
        ("regular", 1),
        ("dir", 2),
        ("directory", 2),
        ("symlink", 7),
        ("pipe", 6),
        ("socket", 5),
    ],
};

/// Top-level bidirectional `(id_key, label_key, table)` pairs checked against the active class.
const TOP_LEVEL_ENUM_PAIRS: &[(&str, &str, &EnumTable)] = &[
    ("severity_id", "severity", &SEVERITY_TABLE),
    ("status_id", "status", &STATUS_TABLE),
    ("action_id", "action", &ACTION_TABLE),
    ("disposition_id", "disposition", &DISPOSITION_TABLE),
    ("logon_type_id", "logon_type", &LOGON_TYPE_TABLE),
    ("auth_protocol_id", "auth_protocol", &AUTH_PROTOCOL_TABLE),
    ("direction_id", "direction", &DIRECTION_TABLE),
    ("confidence_id", "confidence", &CONFIDENCE_TABLE),
    ("risk_level_id", "risk_level", &RISK_LEVEL_TABLE),
    ("state_id", "state", &STATE_TABLE),
    ("rcode_id", "rcode", &RCODE_TABLE),
];

/// Reserved top-level keys that must never be moved into `unmapped`.
fn is_reserved_top_level_key(key: &str) -> bool {
    matches!(
        key,
        "class_uid"
            | "class_name"
            | "category_uid"
            | "category_name"
            | "activity_id"
            | "activity_name"
            | "type_uid"
            | "type_name"
            | "time"
            | "message"
            | "metadata"
            | "raw_data"
            | "unmapped"
    )
}

/// Optional parser-level metadata hints used to populate `metadata.product` when VRL omits it.
#[derive(Debug, Clone, Copy, Default)]
pub struct OcsfNormalizeHints<'a> {
    pub vendor_name: Option<&'a str>,
    pub product_name: Option<&'a str>,
}

/// Normalize an OCSF JSON event in place and return a detailed report of every field derived,
/// cast, spilled to `unmapped`, or dropped.
pub fn normalize_ocsf_event(
    payload: &mut Value,
    contract: &OcsfContract,
    options: OcsfNormalizeOptions,
) -> OcsfNormalizeReport {
    normalize_ocsf_event_with_hints(payload, contract, options, OcsfNormalizeHints::default())
}

/// Variant of [`normalize_ocsf_event`] that also accepts optional `vendor_name`/`product_name`
/// hints from the parser header.
pub fn normalize_ocsf_event_with_hints(
    payload: &mut Value,
    contract: &OcsfContract,
    options: OcsfNormalizeOptions,
    hints: OcsfNormalizeHints<'_>,
) -> OcsfNormalizeReport {
    let mut report = OcsfNormalizeReport::default();
    normalize_inner(payload, contract, options, hints, Some(&mut report));
    report
}

/// Hot-path variant of [`normalize_ocsf_event`] that skips report allocation (used by `nano-spool`
/// ingest after VRL execution).
pub fn normalize_ocsf_event_in_place(
    payload: &mut Value,
    contract: &OcsfContract,
    options: OcsfNormalizeOptions,
) {
    normalize_inner(
        payload,
        contract,
        options,
        OcsfNormalizeHints::default(),
        None,
    );
}

/// Hot-path variant with optional `vendor_name`/`product_name` hints.
pub fn normalize_ocsf_event_in_place_with_hints(
    payload: &mut Value,
    contract: &OcsfContract,
    options: OcsfNormalizeOptions,
    hints: OcsfNormalizeHints<'_>,
) {
    normalize_inner(payload, contract, options, hints, None);
}

fn normalize_inner(
    payload: &mut Value,
    contract: &OcsfContract,
    options: OcsfNormalizeOptions,
    hints: OcsfNormalizeHints<'_>,
    mut report: Option<&mut OcsfNormalizeReport>,
) {
    if !options.derive_enums && !options.cast_types && !options.spill_unmapped {
        return;
    }
    let Some(obj) = payload.as_object_mut() else {
        return;
    };

    // 1. Coerce string `class_uid` ("3002" -> 3002) when cast_types is enabled.
    let class_uid = match extract_or_coerce_u32(obj, "class_uid", options.cast_types) {
        Some((uid, was_cast)) => {
            if was_cast {
                if let Some(r) = report.as_deref_mut() {
                    r.cast_fields.push("class_uid".to_string());
                }
            }
            uid
        }
        None => return,
    };

    // Base Event (0) or unknown class: leave quarantine/base structures untouched beyond minimal
    // base-event envelope derivation when explicitly requested.
    if class_uid == 0 || !contract.has_class(class_uid) {
        if class_uid == 0 && options.derive_enums {
            if is_missing_or_null(obj.get("category_uid")) {
                obj.insert("category_uid".to_string(), Value::from(0u32));
                if let Some(r) = report.as_deref_mut() {
                    r.derived_fields.push("category_uid".to_string());
                }
            }
            if is_missing_or_empty_str(obj.get("class_name")) {
                obj.insert("class_name".to_string(), Value::from("Base Event"));
                if let Some(r) = report.as_deref_mut() {
                    r.derived_fields.push("class_name".to_string());
                }
            }
            if is_missing_or_empty_str(obj.get("category_name")) {
                obj.insert("category_name".to_string(), Value::from("Uncategorized"));
                if let Some(r) = report.as_deref_mut() {
                    r.derived_fields.push("category_name".to_string());
                }
            }
            let act_id = extract_or_coerce_u32(obj, "activity_id", options.cast_types)
                .map(|(v, _)| v)
                .unwrap_or(0);
            if is_missing_or_null(obj.get("type_uid")) {
                obj.insert("type_uid".to_string(), Value::from(act_id));
                if let Some(r) = report.as_deref_mut() {
                    r.derived_fields.push("type_uid".to_string());
                }
            }
            ensure_metadata_version(
                obj,
                contract.version(),
                hints.vendor_name,
                hints.product_name,
                report.as_deref_mut(),
            );
        }
        if let Some(unmapped_map) = obj.get_mut("unmapped").and_then(Value::as_object_mut) {
            disambiguate_case_colliding_unmapped_object(unmapped_map, 0);
        }
        return;
    }

    // 2. Opt-in automatic `unmapped` spill: sweep any non-OCSF top-level keys into `unmapped`.
    if options.spill_unmapped {
        let unknown_keys: Vec<String> = obj
            .keys()
            .filter(|k| !is_reserved_top_level_key(k) && !contract.attribute_exists(class_uid, k))
            .cloned()
            .collect();
        if !unknown_keys.is_empty() {
            let mut spilled: Vec<(String, Value)> = Vec::with_capacity(unknown_keys.len());
            for k in unknown_keys {
                if let Some(v) = obj.remove(&k) {
                    if !v.is_null() {
                        spilled.push((k, v));
                    }
                }
            }
            if !spilled.is_empty() {
                let unmapped_entry = obj
                    .entry("unmapped".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(unmapped_map) = unmapped_entry.as_object_mut() {
                    for (k, v) in spilled {
                        if !unmapped_map.contains_key(&k) {
                            if let Some(r) = report.as_deref_mut() {
                                r.spilled_to_unmapped.push(k.clone());
                            }
                            unmapped_map.insert(k, v);
                        }
                    }
                } else {
                    // Preserve any non-object user `unmapped` untouched by putting spilled keys back?
                    // Never lose data: keep spilled keys under a new object preserving `_raw_unmapped`.
                    let prior = std::mem::replace(unmapped_entry, Value::Object(Map::new()));
                    if let Some(unmapped_map) = unmapped_entry.as_object_mut() {
                        if !prior.is_null() {
                            unmapped_map.insert("_raw_unmapped".to_string(), prior);
                        }
                        for (k, v) in spilled {
                            if let Some(r) = report.as_deref_mut() {
                                r.spilled_to_unmapped.push(k.clone());
                            }
                            unmapped_map.insert(k, v);
                        }
                    }
                }
            }
        }
    }

    // 2b. Avoid emitting ASCII case-colliding sibling keys in `unmapped` (e.g. Linux `auditd`
    //     `auid=1000` + `AUID="opsadmin"`), which collide under DuckDB's ASCII case-insensitive
    //     identifier rules. Preserves canonical lowercase key and deterministically suffixes
    //     colliding siblings (`AUID` -> `AUID_2`) with zero value loss.
    if let Some(unmapped_map) = obj.get_mut("unmapped").and_then(Value::as_object_mut) {
        disambiguate_case_colliding_unmapped_object(unmapped_map, 0);
    }

    // 3. Schema-driven type casting, sentinel stripping, and canonical lowercase.
    if options.cast_types {
        cast_object_recursive(obj, class_uid, "", contract, 0, report.as_deref_mut());
    }

    // 4. Bidirectional enum derivation, class/category/type_uid envelope, metadata & profiles.
    if options.derive_enums {
        derive_envelope_and_enums(obj, class_uid, contract, hints, report.as_deref_mut());
    }
}

fn disambiguate_case_colliding_unmapped_value(val: &mut Value, depth: usize) {
    if depth > MAX_NORMALIZE_DEPTH {
        return;
    }
    match val {
        Value::Object(child) => disambiguate_case_colliding_unmapped_object(child, depth),
        Value::Array(items) => {
            for item in items.iter_mut() {
                disambiguate_case_colliding_unmapped_value(item, depth + 1);
            }
        }
        _ => {}
    }
}

/// Recursively disambiguate ASCII case-colliding sibling keys inside `unmapped` objects (e.g.
/// Linux `auditd` `auid=1000` + `AUID="opsadmin"` -> `auid="1000"` + `AUID_2="opsadmin"`).
///
/// Fast-path: when no two sibling keys share `.to_ascii_lowercase()`, leaves every key untouched
/// (including camelCase vendor keys like `deploymentId` or `projectId`).
fn disambiguate_case_colliding_unmapped_object(map: &mut Map<String, Value>, depth: usize) {
    if depth > MAX_NORMALIZE_DEPTH {
        return;
    }
    for v in map.values_mut() {
        disambiguate_case_colliding_unmapped_value(v, depth + 1);
    }
    if map.len() <= 1 {
        return;
    }
    let mut quick_seen: HashSet<String> = HashSet::with_capacity(map.len());
    let mut has_collision = false;
    for k in map.keys() {
        if !quick_seen.insert(k.to_ascii_lowercase()) {
            has_collision = true;
            break;
        }
    }
    if !has_collision {
        return;
    }

    let entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
    let folded_keys: Vec<String> = entries
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();

    // Pass 1: select one canonical winner per ASCII-folded key (prefer exact all-lowercase, else
    // earliest/lexicographically smallest entry).
    let mut winner_by_lower: HashMap<String, usize> = HashMap::with_capacity(entries.len());
    for (idx, ((raw_k, _), folded)) in entries.iter().zip(&folded_keys).enumerate() {
        match winner_by_lower.get_mut(folded) {
            None => {
                winner_by_lower.insert(folded.clone(), idx);
            }
            Some(cur_idx) => {
                let cur_k = &entries[*cur_idx].0;
                let cur_is_lower = cur_k == folded;
                let new_is_lower = raw_k == folded;
                if new_is_lower && !cur_is_lower {
                    *cur_idx = idx;
                }
            }
        }
    }

    // Pass 2: reserve every winner's folded name before assigning `_2`, `_3`, ... suffixes to
    // colliding siblings so generated suffixes can never collide with later keys.
    let mut used_lower: HashSet<String> = HashSet::with_capacity(entries.len());
    for folded in winner_by_lower.keys() {
        used_lower.insert(folded.clone());
    }

    // The next suffix to try per folded key. A name is never released from `used_lower`, so every
    // suffix below it is taken for good: a later sibling continues there and gets the same name a
    // search from `_2` would find. Starting over each time made an event with thousands of
    // case variants of one key quadratic (NAN-6314).
    let mut next_suffix: HashMap<String, usize> = HashMap::new();
    for (idx, ((k, v), folded)) in entries.into_iter().zip(folded_keys).enumerate() {
        if winner_by_lower.get(&folded).copied() == Some(idx) {
            map.insert(k, v);
            continue;
        }
        let suffix = next_suffix.entry(folded).or_insert(2);
        let disambig = loop {
            let candidate = format!("{k}_{suffix}");
            *suffix += 1;
            if used_lower.insert(candidate.to_ascii_lowercase()) {
                break candidate;
            }
        };
        map.insert(disambig, v);
    }
}

fn is_missing_or_null(v: Option<&Value>) -> bool {
    matches!(v, None | Some(Value::Null))
}

fn is_missing_or_empty_str(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

fn extract_or_coerce_u32(obj: &mut Map<String, Value>, key: &str, cast: bool) -> Option<(u32, bool)> {
    match obj.get(key) {
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64().and_then(|u| u32::try_from(u).ok()) {
                return Some((u, false));
            }
            if cast {
                if let Some(f) = n.as_f64() {
                    if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= f64::from(u32::MAX) {
                        let u = f as u32;
                        obj.insert(key.to_string(), Value::from(u));
                        return Some((u, true));
                    }
                }
            }
            None
        }
        Some(Value::String(s)) if cast => {
            let trimmed = s.trim();
            let u = trimmed.parse::<u32>().ok()?;
            obj.insert(key.to_string(), Value::from(u));
            Some((u, true))
        }
        _ => None,
    }
}

fn extract_i64(val: Option<&Value>) -> Option<i64> {
    match val {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok())),
        _ => None,
    }
}

fn ensure_metadata_version(
    obj: &mut Map<String, Value>,
    version: &str,
    default_vendor: Option<&str>,
    default_product: Option<&str>,
    mut report: Option<&mut OcsfNormalizeReport>,
) {
    let md_val = obj
        .entry("metadata".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !md_val.is_object() {
        return;
    }
    if let Some(md) = md_val.as_object_mut() {
        if is_missing_or_empty_str(md.get("version")) {
            md.insert("version".to_string(), Value::from(version));
            if let Some(r) = report.as_deref_mut() {
                r.derived_fields.push("metadata.version".to_string());
            }
        }
        // Populate required `metadata.product` when missing using parser/source hints or safe
        // fallback labels so minimal custom VRL parsers satisfy OCSF Gate 3 cleanly.
        let need_product = !md.get("product").is_some_and(Value::is_object);
        if need_product {
            let log_source_fallback = md
                .get("log_source")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let prod_name = default_product
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or(log_source_fallback)
                .unwrap_or_else(|| "Custom".to_string());
            let vend_name = default_vendor
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Unknown")
                .to_string();
            let mut prod = Map::new();
            prod.insert("name".to_string(), Value::String(prod_name));
            prod.insert("vendor_name".to_string(), Value::String(vend_name));
            md.insert("product".to_string(), Value::Object(prod));
            if let Some(r) = report.as_deref_mut() {
                r.derived_fields.push("metadata.product".to_string());
            }
        }
    }
}

fn derive_envelope_and_enums(
    obj: &mut Map<String, Value>,
    class_uid: u32,
    contract: &OcsfContract,
    hints: OcsfNormalizeHints<'_>,
    mut report: Option<&mut OcsfNormalizeReport>,
) {
    // 4a. Class / category metadata
    let class_meta = contract.class_metadata(class_uid);
    let mut resolved_class_name = obj
        .get("class_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some((class_name, category_uid, category_name)) = class_meta {
        let missing_cat_uid = match obj.get("category_uid") {
            None | Some(Value::Null) => true,
            Some(Value::Number(n)) => n.as_u64() == Some(0) && category_uid != 0,
            _ => false,
        };
        if missing_cat_uid {
            obj.insert("category_uid".to_string(), Value::from(category_uid));
            if let Some(r) = report.as_deref_mut() {
                r.derived_fields.push("category_uid".to_string());
            }
        }
        if is_missing_or_empty_str(obj.get("category_name")) {
            obj.insert("category_name".to_string(), Value::from(category_name));
            if let Some(r) = report.as_deref_mut() {
                r.derived_fields.push("category_name".to_string());
            }
        }
        if resolved_class_name.is_none() {
            obj.insert("class_name".to_string(), Value::from(class_name.clone()));
            if let Some(r) = report.as_deref_mut() {
                r.derived_fields.push("class_name".to_string());
            }
            resolved_class_name = Some(class_name);
        }
    }

    // 4b. Bidirectional `activity_id` <-> `activity_name`, plus `type_uid` / `type_name`.
    let mut activity_id = extract_i64(obj.get("activity_id")).and_then(|v| u32::try_from(v).ok());
    let mut activity_name = obj
        .get("activity_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if activity_id.is_none() {
        if let Some(ref raw_name) = activity_name {
            let needle = normalize_label_key(raw_name);
            for cand_id in contract.valid_activity_ids(class_uid) {
                if let Some(cap) = contract.activity_enum_name(class_uid, cand_id) {
                    if normalize_label_key(&cap) == needle {
                        obj.insert("activity_id".to_string(), Value::from(cand_id));
                        if let Some(r) = report.as_deref_mut() {
                            r.derived_fields.push("activity_id".to_string());
                        }
                        activity_id = Some(cand_id);
                        break;
                    }
                }
            }
        }
    }

    if let Some(aid) = activity_id {
        if activity_name.is_none() {
            if let Some(cap) = contract.activity_enum_name(class_uid, aid) {
                obj.insert("activity_name".to_string(), Value::from(cap.clone()));
                if let Some(r) = report.as_deref_mut() {
                    r.derived_fields.push("activity_name".to_string());
                }
                activity_name = Some(cap);
            }
        }
        let missing_type_uid = match obj.get("type_uid") {
            None | Some(Value::Null) => true,
            Some(Value::Number(n)) => n.as_u64() == Some(0),
            _ => false,
        };
        if missing_type_uid {
            let type_uid = u64::from(class_uid) * 100 + u64::from(aid);
            obj.insert("type_uid".to_string(), Value::from(type_uid));
            if let Some(r) = report.as_deref_mut() {
                r.derived_fields.push("type_uid".to_string());
            }
        }
        if is_missing_or_empty_str(obj.get("type_name")) {
            if let (Some(cn), Some(an)) = (resolved_class_name.as_deref(), activity_name.as_deref()) {
                obj.insert("type_name".to_string(), Value::from(format!("{cn}: {an}")));
                if let Some(r) = report.as_deref_mut() {
                    r.derived_fields.push("type_name".to_string());
                }
            }
        }
    }

    // 4c. Standard top-level bidirectional enum pairs (only for attributes defined on this class).
    for (id_key, label_key, table) in TOP_LEVEL_ENUM_PAIRS {
        if !contract.attribute_exists(class_uid, id_key) {
            continue;
        }
        derive_enum_pair(
            obj,
            "",
            id_key,
            label_key,
            table,
            contract.attribute_exists(class_uid, label_key),
            report.as_deref_mut(),
        );
    }

    // 4d. Default `severity_id` = 1 ("Informational") only when `severity_id` is required on this
    //     class and totally absent? Keep existing value if set; if missing and required on class,
    //     set `severity_id = 1` + `severity = "Informational"` so minimal 6-line parsers pass Gate 3!
    if is_missing_or_null(obj.get("severity_id")) && contract.is_path_required(class_uid, "severity_id") {
        obj.insert("severity_id".to_string(), Value::from(1u32));
        if let Some(r) = report.as_deref_mut() {
            r.derived_fields.push("severity_id".to_string());
        }
        if is_missing_or_empty_str(obj.get("severity")) && contract.attribute_exists(class_uid, "severity") {
            obj.insert("severity".to_string(), Value::from("Informational"));
            if let Some(r) = report.as_deref_mut() {
                r.derived_fields.push("severity".to_string());
            }
        }
    }

    // 4e. Nested object enum derivation (`connection_info`, `file`, `hashes[]`, etc.).
    derive_nested_enums(obj, "", 0, report.as_deref_mut());

    // 4f. Metadata version + product + automatic `metadata.profiles` inference.
    ensure_metadata_version(
        obj,
        contract.version(),
        hints.vendor_name,
        hints.product_name,
        report.as_deref_mut(),
    );
    infer_and_attach_profiles(obj, class_uid, contract, report.as_deref_mut());
}

fn derive_enum_pair(
    obj: &mut Map<String, Value>,
    prefix: &str,
    id_key: &str,
    label_key: &str,
    table: &EnumTable,
    allow_label: bool,
    mut report: Option<&mut OcsfNormalizeReport>,
) {
    let cur_id = extract_i64(obj.get(id_key));
    let cur_label = obj
        .get(label_key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    match (cur_id, cur_label) {
        (Some(id), None) if allow_label => {
            if let Some(cap) = table.caption_for_id(id) {
                obj.insert(label_key.to_string(), Value::from(cap));
                if let Some(r) = report.as_deref_mut() {
                    r.derived_fields.push(join_path(prefix, label_key));
                }
            }
        }
        (None, Some(label)) => {
            if let Some(id) = table.id_for_label(&label) {
                obj.insert(id_key.to_string(), Value::from(id));
                if let Some(r) = report.as_deref_mut() {
                    r.derived_fields.push(join_path(prefix, id_key));
                }
                // Canonicalize alias label (e.g., `"ok"` -> `"Success"`) only if it wasn't already
                // the canonical caption.
                if let Some(cap) = table.caption_for_id(id) {
                    if allow_label && label != cap {
                        obj.insert(label_key.to_string(), Value::from(cap));
                    }
                }
            }
        }
        _ => {}
    }
}

fn derive_nested_enums(
    obj: &mut Map<String, Value>,
    prefix: &str,
    depth: usize,
    mut report: Option<&mut OcsfNormalizeReport>,
) {
    if depth >= MAX_NORMALIZE_DEPTH {
        return;
    }

    let keys: Vec<String> = obj.keys().cloned().collect();
    for key in keys {
        if depth == 0 && matches!(key.as_str(), "unmapped" | "raw_data" | "metadata") {
            continue;
        }
        let child_path = join_path(prefix, &key);
        let Some(val) = obj.get_mut(&key) else {
            continue;
        };
        match val {
            Value::Object(child) => {
                if key == "connection_info" {
                    derive_enum_pair(
                        child,
                        &child_path,
                        "direction_id",
                        "direction",
                        &DIRECTION_TABLE,
                        true,
                        report.as_deref_mut(),
                    );
                } else if key == "file" {
                    derive_enum_pair(
                        child,
                        &child_path,
                        "type_id",
                        "type",
                        &FILE_TYPE_TABLE,
                        true,
                        report.as_deref_mut(),
                    );
                } else if key == "osint" {
                    derive_enum_pair(
                        child,
                        &child_path,
                        "confidence_id",
                        "confidence",
                        &CONFIDENCE_TABLE,
                        true,
                        report.as_deref_mut(),
                    );
                }
                derive_nested_enums(child, &child_path, depth + 1, report.as_deref_mut());
            }
            Value::Array(items) => {
                if key == "hashes" {
                    for item in items.iter_mut() {
                        if let Some(hobj) = item.as_object_mut() {
                            derive_enum_pair(
                                hobj,
                                &child_path,
                                "algorithm_id",
                                "algorithm",
                                &HASH_ALGORITHM_TABLE,
                                true,
                                report.as_deref_mut(),
                            );
                        }
                    }
                } else {
                    for item in items.iter_mut() {
                        if let Some(item_obj) = item.as_object_mut() {
                            if key == "files" {
                                derive_enum_pair(
                                    item_obj,
                                    &child_path,
                                    "type_id",
                                    "type",
                                    &FILE_TYPE_TABLE,
                                    true,
                                    report.as_deref_mut(),
                                );
                            }
                            derive_nested_enums(
                                item_obj,
                                &child_path,
                                depth + 1,
                                report.as_deref_mut(),
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn infer_and_attach_profiles(
    obj: &mut Map<String, Value>,
    class_uid: u32,
    contract: &OcsfContract,
    mut report: Option<&mut OcsfNormalizeReport>,
) {
    let mut present_paths: BTreeSet<String> = BTreeSet::new();
    collect_present_paths(obj, "", 0, &mut present_paths);

    let declared: BTreeSet<String> = obj
        .get("metadata")
        .and_then(|m| m.get("profiles"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let inferred = contract.infer_required_profiles_with_declared(class_uid, &present_paths, &declared);
    if inferred.is_empty() {
        return;
    }

    let newly_added: Vec<String> = inferred
        .iter()
        .filter(|p| !declared.contains(p.as_str()))
        .cloned()
        .collect();
    if newly_added.is_empty() {
        return;
    }

    let md_val = obj
        .entry("metadata".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(md) = md_val.as_object_mut() {
        md.insert(
            "profiles".to_string(),
            Value::Array(inferred.into_iter().map(Value::String).collect()),
        );
        if let Some(r) = report.as_deref_mut() {
            r.added_profiles.extend(newly_added);
            r.derived_fields.push("metadata.profiles".to_string());
        }
    }
}

fn collect_present_paths(
    obj: &Map<String, Value>,
    prefix: &str,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth >= MAX_NORMALIZE_DEPTH {
        return;
    }
    for (k, v) in obj {
        if depth == 0 && matches!(k.as_str(), "metadata" | "unmapped" | "raw_data") {
            continue;
        }
        if v.is_null() {
            continue;
        }
        let path = join_path(prefix, k);
        out.insert(path.clone());
        match v {
            Value::Object(child) => collect_present_paths(child, &path, depth + 1, out),
            Value::Array(items) => {
                if let Some(Value::Object(first)) = items.first() {
                    collect_present_paths(first, &path, depth + 1, out);
                }
            }
            _ => {}
        }
    }
}

fn cast_object_recursive(
    obj: &mut Map<String, Value>,
    class_uid: u32,
    prefix: &str,
    contract: &OcsfContract,
    depth: usize,
    mut report: Option<&mut OcsfNormalizeReport>,
) {
    if depth >= MAX_NORMALIZE_DEPTH {
        return;
    }
    let keys: Vec<String> = obj.keys().cloned().collect();
    let mut keys_to_remove: Vec<String> = Vec::new();

    for key in keys {
        if depth == 0 && matches!(key.as_str(), "unmapped" | "raw_data") {
            continue;
        }
        let path = join_path(prefix, &key);
        let Some(val) = obj.get_mut(&key) else {
            continue;
        };

        // Lowercase cryptographic hash values inside `hashes[].value` so bloom filters always hit.
        if key == "hashes" {
            if let Value::Array(items) = val {
                for item in items.iter_mut() {
                    if let Some(hobj) = item.as_object_mut() {
                        if let Some(Value::String(s)) = hobj.get_mut("value") {
                            let lc = s.trim().to_ascii_lowercase();
                            if lc != *s {
                                *s = lc;
                                if let Some(r) = report.as_deref_mut() {
                                    r.cast_fields.push(join_path(&path, "value"));
                                }
                            }
                        }
                        if let Some((_, true)) = extract_or_coerce_u32(hobj, "algorithm_id", true) {
                            if let Some(r) = report.as_deref_mut() {
                                r.cast_fields.push(join_path(&path, "algorithm_id"));
                            }
                        }
                    }
                }
                continue;
            }
        }

        match val {
            Value::Object(child) => {
                cast_object_recursive(
                    child,
                    class_uid,
                    &path,
                    contract,
                    depth + 1,
                    report.as_deref_mut(),
                );
                // Prune newly emptied non-root/non-metadata objects (avoid empty `{}` artifacts).
                if child.is_empty() && path != "metadata" && path != "unmapped" {
                    keys_to_remove.push(key);
                }
            }
            Value::Array(items) => {
                let info = contract.resolve_path_info(class_uid, &path);
                let mut kept: Vec<Value> = Vec::with_capacity(items.len());
                for mut item in std::mem::take(items) {
                    if let Value::Object(ref mut child) = item {
                        cast_object_recursive(
                            child,
                            class_uid,
                            &path,
                            contract,
                            depth + 1,
                            report.as_deref_mut(),
                        );
                        if !child.is_empty() {
                            kept.push(item);
                        }
                    } else if let Some(info) = info {
                        match coerce_scalar_value(&mut item, &info) {
                            ScalarAction::Keep => kept.push(item),
                            ScalarAction::Cast => {
                                if let Some(r) = report.as_deref_mut() {
                                    r.cast_fields.push(path.clone());
                                }
                                kept.push(item);
                            }
                            ScalarAction::DropSentinel => {
                                if let Some(r) = report.as_deref_mut() {
                                    r.dropped_sentinels.push(path.clone());
                                }
                            }
                        }
                    } else {
                        kept.push(item);
                    }
                }
                *items = kept;
                if items.is_empty() && !contract.is_path_required(class_uid, &path) {
                    keys_to_remove.push(key);
                }
            }
            _ => {
                if let Some(info) = contract.resolve_path_info(class_uid, &path) {
                    match coerce_scalar_value(val, &info) {
                        ScalarAction::Keep => {}
                        ScalarAction::Cast => {
                            if let Some(r) = report.as_deref_mut() {
                                r.cast_fields.push(path);
                            }
                        }
                        ScalarAction::DropSentinel => {
                            if let Some(r) = report.as_deref_mut() {
                                r.dropped_sentinels.push(path);
                            }
                            keys_to_remove.push(key);
                        }
                    }
                }
            }
        }
    }

    for k in keys_to_remove {
        obj.remove(&k);
    }
}

enum ScalarAction {
    Keep,
    Cast,
    DropSentinel,
}

fn is_sentinel_str(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "-"
}

fn coerce_scalar_value(
    val: &mut Value,
    info: &crate::contract::ContractPathInfo,
) -> ScalarAction {
    // Drop `""` or `"-"` sentinels on strongly-typed fields (IPs, ports, hostnames, emails,
    // UUIDs, MACs, URLs, timestamps, numbers, booleans) — `"-"` is never valid for those OCSF
    // data types and would fail contract regex/type checks. Never strip plain `string_t` fields.
    if let Value::String(s) = val {
        let is_strongly_typed = info.is_ip
            || info.is_port
            || info.is_hostname
            || info.is_email
            || info.is_uuid
            || info.is_mac
            || info.is_url
            || info.is_timestamp
            || info.is_datetime
            || !matches!(info.field_type, ContractFieldType::String | ContractFieldType::Json);
        if is_strongly_typed && is_sentinel_str(s) {
            return ScalarAction::DropSentinel;
        }
    }

    if info.is_timestamp {
        if let Some(ms) = coerce_timestamp_ms(val) {
            let changed = val.as_i64() != Some(ms);
            if changed {
                *val = Value::from(ms);
                return ScalarAction::Cast;
            }
            return ScalarAction::Keep;
        }
        return ScalarAction::Keep;
    }

    match info.field_type {
        ContractFieldType::Integer => match val {
            Value::String(s) => {
                if let Ok(parsed) = s.trim().parse::<i64>() {
                    if !info.is_port || (0..=65535).contains(&parsed) {
                        *val = Value::from(parsed);
                        return ScalarAction::Cast;
                    }
                }
            }
            Value::Number(n) => {
                if n.as_i64().is_none() && n.as_u64().is_none() {
                    if let Some(f) = n.as_f64() {
                        if f.is_finite() && f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
                            let i = f as i64;
                            if !info.is_port || (0..=65535).contains(&i) {
                                *val = Value::from(i);
                                return ScalarAction::Cast;
                            }
                        }
                    }
                }
            }
            _ => {}
        },
        ContractFieldType::Float => {
            if let Value::String(s) = val {
                if let Ok(parsed) = s.trim().parse::<f64>() {
                    if parsed.is_finite() {
                        if let Some(num) = Number::from_f64(parsed) {
                            *val = Value::Number(num);
                            return ScalarAction::Cast;
                        }
                    }
                }
            }
        }
        ContractFieldType::Boolean => {
            if let Value::String(s) = val {
                match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => {
                        *val = Value::Bool(true);
                        return ScalarAction::Cast;
                    }
                    "false" | "0" | "no" => {
                        *val = Value::Bool(false);
                        return ScalarAction::Cast;
                    }
                    _ => {}
                }
            }
        }
        ContractFieldType::String => {
            if info.is_ip || info.is_hostname || info.is_mac {
                if let Value::String(s) = val {
                    let normalized = s.trim().to_ascii_lowercase();
                    if normalized != *s {
                        *s = normalized;
                        return ScalarAction::Cast;
                    }
                }
            }
        }
        ContractFieldType::Object | ContractFieldType::Json => {}
    }

    ScalarAction::Keep
}

fn coerce_timestamp_ms(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => {
            let raw = n.as_i64().or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))?;
            normalize_epoch_to_ms(raw)
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            if let Ok(raw) = t.parse::<i64>() {
                return normalize_epoch_to_ms(raw);
            }
            if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
                return Some(dt.timestamp_millis());
            }
            for fmt in [
                "%Y-%m-%d %H:%M:%S%.f",
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S%.f",
                "%Y-%m-%dT%H:%M:%S",
            ] {
                if let Ok(ndt) = NaiveDateTime::parse_from_str(t, fmt) {
                    return Some(ndt.and_utc().timestamp_millis());
                }
            }
            None
        }
        _ => None,
    }
}

fn normalize_epoch_to_ms(raw: i64) -> Option<i64> {
    if raw <= 0 {
        return None;
    }
    // Seconds (10 digits, e.g. 2001..2286)
    if (1_000_000_000..=9_999_999_999).contains(&raw) {
        return raw.checked_mul(1_000);
    }
    // Milliseconds (13 digits)
    if (1_000_000_000_000..=9_999_999_999_999).contains(&raw) {
        return Some(raw);
    }
    // Microseconds (16 digits)
    if (1_000_000_000_000_000..=9_999_999_999_999_999).contains(&raw) {
        return Some(raw / 1_000);
    }
    // Nanoseconds (19 digits)
    if raw >= 1_000_000_000_000_000_000 {
        return Some(raw / 1_000_000);
    }
    None
}

fn join_path(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_string()
    } else {
        format!("{prefix}.{key}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn minimal_auth_event_derives_casts_and_spills_unmapped() {
        let contract = OcsfContract::v1_10_0();
        let mut ev = json!({
            "class_uid": "3002",
            "activity_id": "1",
            "status": "ok",
            "disposition": "allow",
            "user": { "name": "jdoe" },
            "service": { "name": "acme-vpn" },
            "src_endpoint": { "ip": " 10.1.2.3 ", "port": "51422", "hostname": "VPN-GW-1.LOCAL" },
            "dst_endpoint": { "ip": "-" },
            "is_mfa": "true",
            "time": "2026-12-18T15:00:00Z",
            "tenant_tag": "prod-us",
            "vendor_session": "s-991",
            "null_noise": null
        });

        let report = normalize_ocsf_event(&mut ev, contract, OcsfNormalizeOptions::all());

        assert_eq!(ev["class_uid"], 3002);
        assert_eq!(ev["class_name"], "Authentication");
        assert_eq!(ev["category_uid"], 3);
        assert_eq!(ev["category_name"], "Identity & Access Management");
        assert_eq!(ev["activity_id"], 1);
        assert_eq!(ev["activity_name"], "Logon");
        assert_eq!(ev["type_uid"], 300201);
        assert_eq!(ev["type_name"], "Authentication: Logon");
        assert_eq!(ev["status_id"], 1);
        assert_eq!(ev["status"], "Success");
        assert_eq!(ev["disposition_id"], 1);
        assert_eq!(ev["disposition"], "Allowed");
        assert_eq!(ev["severity_id"], 1);
        assert_eq!(ev["severity"], "Informational");
        assert_eq!(ev["src_endpoint"]["ip"], "10.1.2.3");
        assert_eq!(ev["src_endpoint"]["port"], 51422);
        assert_eq!(ev["src_endpoint"]["hostname"], "vpn-gw-1.local");
        assert!(ev.get("dst_endpoint").is_none(), "sentinel-only object should prune");
        assert_eq!(ev["is_mfa"], true);
        assert_eq!(ev["time"], 1797606000000i64);
        assert_eq!(ev["metadata"]["version"], "1.10.0");
        assert!(ev["metadata"]["profiles"]
            .as_array()
            .unwrap()
            .contains(&json!("security_control")));
        assert_eq!(ev["unmapped"]["tenant_tag"], "prod-us");
        assert_eq!(ev["unmapped"]["vendor_session"], "s-991");
        assert!(ev["unmapped"].get("null_noise").is_none());
        assert!(ev.get("tenant_tag").is_none());
        assert!(!report.spilled_to_unmapped.is_empty());
        assert!(report.added_profiles.contains(&"security_control".to_string()));

        // Verify the normalized minimal event passes strict OCSF 1.10.0 contract validation!
        let validation = contract.validate_event(&ev);
        assert!(
            validation.valid,
            "minimal normalized event failed OCSF validation: {:?}",
            validation.errors
        );
    }

    #[test]
    fn reverse_derives_activity_id_from_activity_name_and_nested_hashes() {
        let contract = OcsfContract::v1_10_0();
        let mut ev = json!({
            "class_uid": 1007,
            "activity_name": "Launch",
            "severity": "High",
            "device": { "hostname": "WKSTN-01" },
            "process": {
                "name": "powershell.exe",
                "pid": "4412",
                "file": {
                    "name": "powershell.exe",
                    "type": "file",
                    "hashes": [
                        { "algorithm": "sha256", "value": "AABBCCDD00112233" }
                    ]
                }
            },
            "time": 1797606000i64
        });

        normalize_ocsf_event(&mut ev, contract, OcsfNormalizeOptions::all());

        assert_eq!(ev["activity_id"], 1);
        assert_eq!(ev["type_uid"], 100701);
        assert_eq!(ev["severity_id"], 4);
        assert_eq!(ev["severity"], "High");
        assert_eq!(ev["device"]["hostname"], "wkstn-01");
        assert_eq!(ev["process"]["pid"], 4412);
        assert_eq!(ev["process"]["file"]["type_id"], 1);
        assert_eq!(ev["process"]["file"]["type"], "Regular File");
        assert_eq!(ev["process"]["file"]["hashes"][0]["algorithm_id"], 3);
        assert_eq!(ev["process"]["file"]["hashes"][0]["algorithm"], "SHA-256");
        assert_eq!(ev["process"]["file"]["hashes"][0]["value"], "aabbccdd00112233");
        assert_eq!(ev["time"], 1797606000000i64);
    }

    #[test]
    fn spill_unmapped_preserves_explicit_unmapped_entries() {
        let contract = OcsfContract::v1_10_0();
        let mut ev = json!({
            "class_uid": 4001,
            "activity_id": 1,
            "foo": "from_top",
            "bar": "extra",
            "unmapped": { "foo": "explicit_wins" }
        });

        normalize_ocsf_event(&mut ev, contract, OcsfNormalizeOptions::all());

        assert_eq!(ev["unmapped"]["foo"], "explicit_wins");
        assert_eq!(ev["unmapped"]["bar"], "extra");
        assert!(ev.get("foo").is_none());
        assert!(ev.get("bar").is_none());
    }

    #[test]
    fn base_event_zero_does_not_spill_unmapped() {
        let contract = OcsfContract::v1_10_0();
        let mut ev = json!({
            "class_uid": 0,
            "activity_id": 0,
            "message": "unparsed line",
            "custom_note": "keep"
        });

        normalize_ocsf_event(&mut ev, contract, OcsfNormalizeOptions::all());

        assert_eq!(ev["class_uid"], 0);
        assert_eq!(ev["category_uid"], 0);
        assert_eq!(ev["type_uid"], 0);
        assert_eq!(ev["custom_note"], "keep");
    }

    /// Every upper/lower spelling of a 14-letter key.
    fn case_variants(count: u32) -> Vec<String> {
        (0..count)
            .map(|bits| {
                (0..14u32)
                    .map(|i| {
                        let c = (b'a' + i as u8) as char;
                        if bits >> i & 1 == 1 { c.to_ascii_uppercase() } else { c }
                    })
                    .collect()
            })
            .collect()
    }

    /// NAN-6314 (f053): suffixes still count up from `_2`, skip names already taken, and lose nothing.
    #[test]
    fn colliding_keys_get_the_first_free_suffix_in_order() {
        let mut map = Map::new();
        for key in ["aB", "AB", "Ab", "ab", "ab_3", "x"] {
            map.insert(key.to_string(), json!(key));
        }
        disambiguate_case_colliding_unmapped_object(&mut map, 0);
        let names: Vec<(&str, &str)> =
            map.iter().map(|(k, v)| (k.as_str(), v.as_str().unwrap())).collect();
        let mut expected = vec![
            ("ab", "ab"), ("ab_3", "ab_3"), ("x", "x"), ("AB_2", "AB"), ("Ab_4", "Ab"), ("aB_5", "aB"),
        ];
        let mut sorted = names.clone();
        sorted.sort();
        expected.sort();
        assert_eq!(sorted, expected);
    }

    /// NAN-6314 (f053): 16,384 spellings of one key took a quadratic search (134 million names).
    #[test]
    fn many_case_variants_of_one_key_stay_linear() {
        let mut map: Map<String, Value> =
            case_variants(1 << 14).into_iter().map(|k| (k, json!(1))).collect();
        let started = std::time::Instant::now();
        disambiguate_case_colliding_unmapped_object(&mut map, 0);
        let took = started.elapsed();
        assert_eq!(map.len(), 1 << 14);
        let folded: HashSet<String> = map.keys().map(|k| k.to_ascii_lowercase()).collect();
        assert_eq!(folded.len(), 1 << 14, "no two names collide any more");
        assert!(took < std::time::Duration::from_secs(3), "took {took:?}");
    }

    #[test]
    fn disambiguates_case_colliding_unmapped_keys_without_data_loss() {
        let contract = OcsfContract::v1_10_0();
        let mut ev = json!({
            "class_uid": 1007,
            "activity_id": 1,
            "device": { "hostname": "prod-linux-01" },
            "process": { "name": "sudo", "pid": 4242 },
            "time": 1797606000000i64,
            "auid": "1000",
            "AUID": "opsadmin",
            "AUID_2": "extra",
            "unmapped": {
                "uid": "0",
                "UID": "root",
                "deploymentId": "dpl_123",
                "nested": {
                    "gid": "0",
                    "GID": "wheel"
                },
                "items": [
                    { "euid": "0", "EUID": "root" }
                ]
            }
        });

        normalize_ocsf_event(&mut ev, contract, OcsfNormalizeOptions::all());

        let unmapped = ev["unmapped"].as_object().expect("unmapped object");
        assert_eq!(unmapped.get("auid"), Some(&json!("1000")));
        assert_eq!(unmapped.get("AUID_2"), Some(&json!("extra")));
        assert_eq!(unmapped.get("AUID_3"), Some(&json!("opsadmin")));
        assert_eq!(unmapped.get("uid"), Some(&json!("0")));
        assert_eq!(unmapped.get("UID_2"), Some(&json!("root")));
        // Non-colliding camelCase vendor keys remain untouched!
        assert_eq!(unmapped.get("deploymentId"), Some(&json!("dpl_123")));
        let nested = unmapped["nested"].as_object().expect("nested unmapped object");
        assert_eq!(nested.get("gid"), Some(&json!("0")));
        assert_eq!(nested.get("GID_2"), Some(&json!("wheel")));
        let item0 = unmapped["items"][0]
            .as_object()
            .expect("array item unmapped object");
        assert_eq!(item0.get("euid"), Some(&json!("0")));
        assert_eq!(item0.get("EUID_2"), Some(&json!("root")));

        // Verify strictly unique ASCII-lowercased keys at every level of `unmapped`.
        let mut top_lower = HashSet::new();
        for k in unmapped.keys() {
            assert!(
                top_lower.insert(k.to_ascii_lowercase()),
                "duplicate case-insensitive unmapped key: {k}"
            );
        }
        let mut nested_lower = HashSet::new();
        for k in nested.keys() {
            assert!(
                nested_lower.insert(k.to_ascii_lowercase()),
                "duplicate case-insensitive nested unmapped key: {k}"
            );
        }
    }
}

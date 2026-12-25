// SPDX-License-Identifier: AGPL-3.0-or-later

//! `nano-migrate` — Standalone SIEM Migration Hub engine (open core).
//!
//! Provides:
//! - [`pullers`]: SSRF-hardened read-only vendor rule pullers for 8 live SIEM
//!   APIs (Splunk/ES, Microsoft Sentinel, Google SecOps/Chronicle, Elastic
//!   Security, Wazuh, Datadog Cloud SIEM, Sumo Logic Cloud SIEM, IBM QRadar)
//!   plus 9 offline paste/upload parsers including Sigma YAML.
//! - [`skill`]: Embedded, versioned `nano` Detection Engineering Skill &
//!   OCSF 1.10 field crosswalks, hot-overlayable via the signed
//!   `nano-rs/migrations` (`migrations.main`) content channel.
//! - [`proof_engine`]: Skill-grounded rule converter & deterministic 4-Gate
//!   Synthetic Proof Engine (Gate 1 real nPL parse + OCSF 1.10 schema oracle,
//!   Gate 2 live in-process positive attack proof, Gate 3 live in-process
//!   near-miss benign proof with 0 false positives, Gate 4 CEGIS auto-repair).

pub use nanosiem_core::siem_migration::{
    ConversionClassification, IngestMethod, MigrationSession, RuleFormat, StoredRuleConversion,
    SyntheticRuleFixture, VendorCatalogEntry, VendorKind, VendorRule,
};

pub mod proof_engine;
pub mod pullers;
pub mod skill;
mod translators;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

/// Map a vendor MITRE ATT&CK tactic ID, name, or Sigma `attack.*` slug to its
/// canonical ATT&CK Enterprise tactic ID (`TA0001`..`TA0043`).
pub fn canonicalize_mitre_tactic(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("attack.")
        .or_else(|| trimmed.strip_prefix("ATTACK."))
        .unwrap_or(trimmed)
        .trim();
    let upper = stripped.to_ascii_uppercase();
    if upper.len() == 6
        && upper.starts_with("TA")
        && upper[2..].bytes().all(|b| b.is_ascii_digit())
    {
        return Some(upper);
    }
    let key: String = stripped
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mapped = match key.as_str() {
        "reconnaissance" | "recon" => "TA0043",
        "resourcedevelopment" => "TA0042",
        "initialaccess" => "TA0001",
        "execution" => "TA0002",
        "persistence" => "TA0003",
        "privilegeescalation" | "privesc" => "TA0004",
        "defenseevasion" => "TA0005",
        "credentialaccess" => "TA0006",
        "discovery" => "TA0007",
        "lateralmovement" => "TA0008",
        "collection" => "TA0009",
        "exfiltration" => "TA0010",
        "commandandcontrol" | "c2" | "cnc" => "TA0011",
        "impact" => "TA0040",
        _ => return None,
    };
    Some(mapped.to_string())
}

/// Canonicalize a MITRE ATT&CK technique or sub-technique string (e.g.
/// `attack.t1059.001` or `t1059`) to `T\d{4}` or `T\d{4}\.\d{3}`.
pub fn canonicalize_mitre_technique(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("attack.")
        .or_else(|| trimmed.strip_prefix("ATTACK."))
        .unwrap_or(trimmed)
        .trim();
    let upper = stripped.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    let valid = (bytes.len() == 5
        && bytes[0] == b'T'
        && bytes[1..].iter().all(u8::is_ascii_digit))
        || (bytes.len() == 9
            && bytes[0] == b'T'
            && bytes[1..5].iter().all(u8::is_ascii_digit)
            && bytes[5] == b'.'
            && bytes[6..].iter().all(u8::is_ascii_digit));
    valid.then_some(upper)
}

/// Normalize vendor MITRE tactics and techniques into deduplicated, sorted
/// canonical ATT&CK IDs (`TAxxxx` and `Txxxx[.xxx]`), dropping non-ATT&CK tags.
pub fn normalize_mitre_mappings(
    tactics: &[String],
    techniques: &[String],
) -> (Vec<String>, Vec<String>) {
    let norm_tactics: Vec<String> = tactics
        .iter()
        .filter_map(|t| canonicalize_mitre_tactic(t))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let norm_techniques: Vec<String> = techniques
        .iter()
        .filter_map(|t| canonicalize_mitre_technique(t))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (norm_tactics, norm_techniques)
}

/// Normalize MITRE mappings for `detection_rules` writes, enforcing the
/// `detection_rules_mitre_mapping_check` invariant that tactics and techniques
/// must either both be populated or both be empty.
pub fn normalize_mitre_mappings_for_rule_write(
    tactics: &[String],
    techniques: &[String],
) -> (Vec<String>, Vec<String>) {
    let (norm_tactics, norm_techniques) = normalize_mitre_mappings(tactics, techniques);
    if norm_tactics.is_empty() || norm_techniques.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        (norm_tactics, norm_techniques)
    }
}

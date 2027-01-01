// SPDX-License-Identifier: AGPL-3.0-or-later

//! Serialize a detection rule to the nano nPL file format (`---\n<yaml>\n---\n<query>`).
//!
//! Two paths, chosen by the push service:
//! - [`splice_query`] — the common case: the file already exists in the
//!   customer's repo, so we preserve their frontmatter **verbatim** and swap
//!   only the query body. This keeps tuning PR diffs to the single line that
//!   actually changed and never drops fields nano doesn't model.
//! - [`serialize_rule_to_npl`] — first-time creation: generate a full file from
//!   the DB rule.
//!
//! The `rule_format` seam on the target means a Sigma serializer can be added
//! here later without touching the push flow.

use chrono::{DateTime, Utc};
use serde::Serialize;
use thiserror::Error;

use nanosiem_core::models::detection_rule::{
    AiTriageHints, CanaryEventFixture, DetectionMode, DetectionRule, Severity,
};

#[derive(Debug, Error)]
pub enum SerializeError {
    #[error("YAML serialization failed: {0}")]
    Yaml(#[from] serde_yaml::Error),
}

/// Frontmatter emitted for first-time file creation. Field set mirrors
/// `npl_parser::RawNplFrontmatter` so the file round-trips through pull-sync.
/// Owned rather than borrowed so `skip_serializing_if = "Vec::is_empty"` matches
/// (serde needs `Vec`, not a slice ref); serialization is once-per-PR so the
/// clones are cheap.
#[derive(Serialize)]
struct NplFrontmatterOut {
    /// Stable nano rule id (raw UUID). Emitted first so the file carries a
    /// machine link back to the rule even before provenance is recorded: a later
    /// push with no `source_path` can locate this file by searching the repo for
    /// the id, and it survives file moves/renames (NAN-1764). `RawNplFrontmatter`
    /// ignores unknown keys, so this round-trips cleanly through pull-sync.
    id: String,
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    author: Option<String>,
    severity: &'static str,
    mode: String,
    detection_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    schedule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lookback: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mitre_tactics: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mitre_techniques: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ai_triage_hints: Option<AiTriageHints>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    canary_events: Vec<CanaryEventFixture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<String>,
    /// Optional RFC3339 expiration timestamp for a time-bounded rule exception
    /// (NAN-6447) so Git/DaC sync preserves exception TTLs across round-trips.
    #[serde(skip_serializing_if = "Option::is_none")]
    exception_expires_at: Option<String>,
}

fn severity_str(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Informational => "informational",
    }
}

fn detection_mode_str(m: DetectionMode) -> &'static str {
    match m {
        DetectionMode::RealTime => "real-time",
        DetectionMode::Scheduled => "scheduled",
    }
}

fn hints_are_empty(h: &AiTriageHints) -> bool {
    h.ignore_when.is_empty() && h.suspicious_when.is_empty() && h.context.is_none()
}

/// Generate a complete nPL file from a detection rule, using `query` as the
/// body (the *proposed* tuned query — not `rule.query`, which is the current
/// DB value). Used when the target file doesn't exist yet.
pub fn serialize_rule_to_npl(rule: &DetectionRule, query: &str) -> Result<String, SerializeError> {
    serialize_rule_to_npl_with_exception_expires(rule, query, None)
}

/// Generate a complete nPL file from a detection rule, optionally embedding
/// `exception_expires_at` in the YAML frontmatter so Git sync preserves
/// time-bounded rule exception TTLs (NAN-6447).
pub fn serialize_rule_to_npl_with_exception_expires(
    rule: &DetectionRule,
    query: &str,
    exception_expires_at: Option<DateTime<Utc>>,
) -> Result<String, SerializeError> {
    let hints = &rule.ai_triage_hints.0;
    let fm = NplFrontmatterOut {
        id: rule.id.to_string(),
        title: rule.name.clone(),
        description: rule.description.clone(),
        author: rule.author.clone(),
        severity: severity_str(rule.severity),
        mode: rule.mode.to_string(),
        detection_mode: detection_mode_str(rule.detection_mode),
        schedule: rule.schedule_cron.clone(),
        lookback: rule.lookback_minutes.map(|m| format!("{m}m")),
        mitre_tactics: rule.mitre_tactics.clone(),
        mitre_techniques: rule.mitre_techniques.clone(),
        tags: rule.tags.clone(),
        ai_triage_hints: if hints_are_empty(hints) {
            None
        } else {
            Some(hints.clone())
        },
        canary_events: rule.canary_events.0.clone(),
        folder: rule.folder.clone(),
        exception_expires_at: exception_expires_at.map(|ts| ts.to_rfc3339()),
    };
    let yaml = serde_yaml::to_string(&fm)?;
    // serde_yaml emits a trailing newline and no leading `---`.
    Ok(format!("---\n{}---\n{}\n", yaml, query.trim()))
}

/// Replace just the query body of an existing nPL file, keeping its frontmatter
/// byte-for-byte. Returns `None` if `existing` isn't in `---\n<yaml>\n---\n<body>`
/// form (caller then falls back to [`serialize_rule_to_npl`]).
// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
pub fn splice_query(existing: &str, new_query: &str) -> Option<String> {
    splice_query_with_exception_expires(existing, new_query, None)
}

/// Replace the query body of an existing nPL file while preserving existing
/// frontmatter fields verbatim and optionally stamping or updating
/// `exception_expires_at` in YAML frontmatter (NAN-6447).
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
pub fn splice_query_with_exception_expires(
    existing: &str,
    new_query: &str,
    exception_expires_at: Option<DateTime<Utc>>,
) -> Option<String> {
    let trimmed = existing.trim_start();
    let after_open = trimmed.strip_prefix("---")?;
    let after_open = after_open.strip_prefix('\n').unwrap_or(after_open);
    let end_idx = after_open.find("\n---")?;
    let frontmatter = &after_open[..end_idx];

    let updated_frontmatter = match exception_expires_at {
        Some(ts) => {
            let line_value = format!("exception_expires_at: '{}'", ts.to_rfc3339());
            let mut replaced = false;
            let mut lines: Vec<String> = frontmatter
                .lines()
                .map(|line| {
                    let clean = line.trim_end_matches('\r');
                    if !clean.starts_with(char::is_whitespace)
                        && clean.starts_with("exception_expires_at:")
                    {
                        replaced = true;
                        line_value.clone()
                    } else {
                        clean.to_string()
                    }
                })
                .collect();
            if !replaced {
                lines.push(line_value);
            }
            lines.join("\n")
        }
        None => frontmatter.to_string(),
    };

    Some(format!(
        "---\n{}\n---\n{}\n",
        updated_frontmatter,
        new_query.trim()
    ))
}

#[cfg(test)]
mod tests;

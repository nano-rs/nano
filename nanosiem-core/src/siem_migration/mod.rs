// SPDX-License-Identifier: AGPL-3.0-or-later

//! SIEM Migration Hub shared persistence DTOs and PostgreSQL repository.
//!
//! The pure migration engine (SSRF-hardened read-only vendor rule pullers,
//! versioned OCSF 1.10 Detection Engineering Skill, and deterministic 4-Gate
//! Synthetic Proof Engine with CEGIS auto-repair) lives in the standalone
//! top-level workspace crate `nano-migrate`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub mod repository;

/// Supported source SIEM vendors and rule interchange formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VendorKind {
    Splunk,
    Sentinel,
    Chronicle,
    Elastic,
    Wazuh,
    Datadog,
    SumoLogic,
    Qradar,
    Sigma,
}

impl VendorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Splunk => "splunk",
            Self::Sentinel => "sentinel",
            Self::Chronicle => "chronicle",
            Self::Elastic => "elastic",
            Self::Wazuh => "wazuh",
            Self::Datadog => "datadog",
            Self::SumoLogic => "sumo_logic",
            Self::Qradar => "qradar",
            Self::Sigma => "sigma",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Splunk => "Splunk / Splunk Enterprise Security",
            Self::Sentinel => "Microsoft Sentinel",
            Self::Chronicle => "Google SecOps (Chronicle)",
            Self::Elastic => "Elastic Security",
            Self::Wazuh => "Wazuh",
            Self::Datadog => "Datadog Cloud SIEM",
            Self::SumoLogic => "Sumo Logic Cloud SIEM",
            Self::Qradar => "IBM QRadar",
            Self::Sigma => "Sigma YAML",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "splunk" | "splunk_es" => Some(Self::Splunk),
            "sentinel" | "microsoft_sentinel" | "azure_sentinel" => Some(Self::Sentinel),
            "chronicle" | "google_secops" | "secops" => Some(Self::Chronicle),
            "elastic" | "elastic_security" | "kibana" => Some(Self::Elastic),
            "wazuh" => Some(Self::Wazuh),
            "datadog" | "datadog_siem" => Some(Self::Datadog),
            "sumo_logic" | "sumologic" | "sumo" => Some(Self::SumoLogic),
            "qradar" | "ibm_qradar" => Some(Self::Qradar),
            "sigma" | "sigma_yaml" => Some(Self::Sigma),
            _ => None,
        }
    }

    pub fn default_format(self) -> RuleFormat {
        match self {
            Self::Splunk => RuleFormat::Spl,
            Self::Sentinel => RuleFormat::Kql,
            Self::Chronicle => RuleFormat::Yaral,
            Self::Elastic => RuleFormat::ElasticJson,
            Self::Wazuh => RuleFormat::WazuhXml,
            Self::Datadog => RuleFormat::DatadogJson,
            Self::SumoLogic => RuleFormat::SumoJson,
            Self::Qradar => RuleFormat::QradarAql,
            Self::Sigma => RuleFormat::SigmaYaml,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Splunk,
            Self::Sentinel,
            Self::Chronicle,
            Self::Elastic,
            Self::Wazuh,
            Self::Datadog,
            Self::SumoLogic,
            Self::Qradar,
            Self::Sigma,
        ]
    }

    /// Whether this SIEM vendor is typically self-managed / on-prem
    /// (Splunk, Elastic/Kibana, Wazuh, IBM QRadar), where management ports
    /// commonly live on RFC 1918 private networks and/or use private corporate
    /// CAs or self-signed TLS certificates.
    pub fn is_self_managed(self) -> bool {
        matches!(
            self,
            Self::Splunk | Self::Elastic | Self::Wazuh | Self::Qradar
        )
    }

    /// Whether this SIEM vendor is a public cloud SaaS API whose endpoints
    /// must always use publicly trusted TLS and public internet routing.
    pub fn is_cloud_saas(self) -> bool {
        matches!(
            self,
            Self::Sentinel | Self::Chronicle | Self::Datadog | Self::SumoLogic
        )
    }
}

/// Supported manual paste / file upload rule formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleFormat {
    Spl,
    Kql,
    Yaral,
    ElasticJson,
    WazuhXml,
    DatadogJson,
    SumoJson,
    QradarAql,
    SigmaYaml,
}

impl RuleFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Spl => "spl",
            Self::Kql => "kql",
            Self::Yaral => "yaral",
            Self::ElasticJson => "elastic_json",
            Self::WazuhXml => "wazuh_xml",
            Self::DatadogJson => "datadog_json",
            Self::SumoJson => "sumo_json",
            Self::QradarAql => "qradar_aql",
            Self::SigmaYaml => "sigma_yaml",
        }
    }

    pub fn vendor(self) -> VendorKind {
        match self {
            Self::Spl => VendorKind::Splunk,
            Self::Kql => VendorKind::Sentinel,
            Self::Yaral => VendorKind::Chronicle,
            Self::ElasticJson => VendorKind::Elastic,
            Self::WazuhXml => VendorKind::Wazuh,
            Self::DatadogJson => VendorKind::Datadog,
            Self::SumoJson => VendorKind::SumoLogic,
            Self::QradarAql => VendorKind::Qradar,
            Self::SigmaYaml => VendorKind::Sigma,
        }
    }
}

/// How vendor rules entered the migration hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IngestMethod {
    ApiPull,
    ManualPaste,
    FileUpload,
}

impl IngestMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiPull => "api_pull",
            Self::ManualPaste => "manual_paste",
            Self::FileUpload => "file_upload",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "api_pull" => Some(Self::ApiPull),
            "manual_paste" => Some(Self::ManualPaste),
            "file_upload" => Some(Self::FileUpload),
            _ => None,
        }
    }
}

/// Honest outcome classification produced by Gate 4 of the Synthetic Proof Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConversionClassification {
    Pending,
    /// Passed Gates 1-3 cleanly with zero semantic fidelity degradation.
    VerifiedExact,
    /// Passed Gates 1-3 cleanly after documented platform adaptations (e.g.
    /// lookup stub, tstats-to-OCSF rewrite, composite rule flattening).
    AdaptedWithNotes,
    /// Did not pass all synthetic proof gates within 3 CEGIS rounds, or relies
    /// on proprietary vendor features requiring manual analyst authoring.
    NeedsReview,
}

impl ConversionClassification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::VerifiedExact => "verified_exact",
            Self::AdaptedWithNotes => "adapted_with_notes",
            Self::NeedsReview => "needs_review",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "verified_exact" => Some(Self::VerifiedExact),
            "adapted_with_notes" => Some(Self::AdaptedWithNotes),
            "needs_review" => Some(Self::NeedsReview),
            _ => None,
        }
    }
}

/// Canonical normalized representation of a single pulled or pasted vendor rule.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorRule {
    pub vendor: VendorKind,
    pub format: RuleFormat,
    pub vendor_rule_id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Raw query / rule text (SPL, KQL, YARA-L, Sigma YAML, Wazuh XML, AQL, etc.).
    pub raw_rule: String,
    /// Optional structured rule body / vendor-specific metadata (never secrets).
    #[serde(default)]
    pub metadata: Value,
    #[serde(default)]
    pub mitre_tactics: Vec<String>,
    #[serde(default)]
    pub mitre_techniques: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_true() -> bool {
    true
}

/// Vendor descriptor returned by `GET /api/siem-migration/vendors`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorCatalogEntry {
    pub vendor: VendorKind,
    pub display_name: String,
    pub supports_api_pull: bool,
    pub read_only_endpoint: Option<String>,
    pub auth_modes: Vec<String>,
    pub pagination_mode: String,
    pub supported_formats: Vec<RuleFormat>,
    pub default_format: RuleFormat,
    pub rule_languages: Vec<String>,
    pub required_fields: Vec<String>,
    pub docs_notes: String,
}

/// A saved SIEM Migration Hub session (`siem_migration_sessions`).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationSession {
    pub id: Uuid,
    pub name: String,
    pub vendor: VendorKind,
    pub ingest_method: IngestMethod,
    pub source_endpoint_redacted: Option<String>,
    pub skill_version: String,
    pub status: String,
    pub total_rules: i32,
    pub verified_exact_count: i32,
    pub adapted_count: i32,
    pub needs_review_count: i32,
    pub imported_count: i32,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A persisted rule conversion + proof bundle (`siem_migration_rule_conversions`).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StoredRuleConversion {
    pub id: Uuid,
    pub session_id: Uuid,
    pub vendor: VendorKind,
    pub vendor_rule_id: String,
    pub vendor_rule_name: String,
    pub vendor_rule_raw: String,
    pub vendor_metadata: Value,
    pub converted_npl: Option<String>,
    pub converted_title: Option<String>,
    pub converted_description: Option<String>,
    pub converted_severity: Option<String>,
    pub converted_detection_mode: Option<String>,
    pub converted_schedule_cron: Option<String>,
    pub converted_lookback_minutes: Option<i32>,
    pub converted_mitre_tactics: Vec<String>,
    pub converted_mitre_techniques: Vec<String>,
    pub classification: ConversionClassification,
    pub confidence: f64,
    pub adaptation_notes: Vec<String>,
    pub required_ocsf_classes: Vec<u32>,
    pub required_log_sources: Vec<String>,
    pub proof_bundle: Value,
    pub imported_rule_id: Option<Uuid>,
    pub imported_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A single permanent synthetic test fixture stored on an imported detection rule.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SyntheticRuleFixture {
    pub id: Uuid,
    pub rule_id: Uuid,
    pub fixture_kind: String,
    pub label: String,
    pub rationale: String,
    pub events: Vec<Value>,
    pub expected_match: bool,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub last_verified_passed: Option<bool>,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_kind_and_rule_format_roundtrip() {
        assert_eq!(VendorKind::all().len(), 9);
        for vendor in VendorKind::all() {
            assert_eq!(VendorKind::parse(vendor.as_str()), Some(*vendor));
            let fmt = vendor.default_format();
            assert_eq!(fmt.vendor(), *vendor);
            assert!(!fmt.as_str().is_empty());
        }
        assert_eq!(VendorKind::parse("splunk_es"), Some(VendorKind::Splunk));
        assert_eq!(VendorKind::parse("google_secops"), Some(VendorKind::Chronicle));
        assert_eq!(VendorKind::parse("unknown_siem"), None);

        for v in [
            VendorKind::Splunk,
            VendorKind::Elastic,
            VendorKind::Wazuh,
            VendorKind::Qradar,
        ] {
            assert!(v.is_self_managed(), "{v:?} should be self-managed");
            assert!(!v.is_cloud_saas(), "{v:?} should not be cloud SaaS");
        }
        for v in [
            VendorKind::Sentinel,
            VendorKind::Chronicle,
            VendorKind::Datadog,
            VendorKind::SumoLogic,
        ] {
            assert!(!v.is_self_managed(), "{v:?} should not be self-managed");
            assert!(v.is_cloud_saas(), "{v:?} should be cloud SaaS");
        }
        assert!(!VendorKind::Sigma.is_self_managed());
        assert!(!VendorKind::Sigma.is_cloud_saas());
    }

    #[test]
    fn classification_and_ingest_method_roundtrip() {
        for c in [
            ConversionClassification::Pending,
            ConversionClassification::VerifiedExact,
            ConversionClassification::AdaptedWithNotes,
            ConversionClassification::NeedsReview,
        ] {
            assert_eq!(ConversionClassification::parse(c.as_str()), Some(c));
        }
        for m in [
            IngestMethod::ApiPull,
            IngestMethod::ManualPaste,
            IngestMethod::FileUpload,
        ] {
            assert_eq!(IngestMethod::parse(m.as_str()), Some(m));
        }
    }
}

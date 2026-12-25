// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`DeviationsSchemaProfile`] — the [`SchemaProfile`] implementation for the
//! native `nano/spool` behavioral deviations dataset (`dataset="deviations"`,
//! `class_uid = 2099`, `2.7.3-rc.1`).
//!
//! Describes WS-B's materialized single-source `deviation.*` OCSF 1.10 rows
//! written by `nano-spool/src/storage/behavior_ledger.rs`. Each row carries
//! reproducible statistical measurements (`observed`, `expected`,
//! `peer_expected`, `surprise_bits`, `active_days`, `coverage`,
//! `baseline_version`, `shadow`, `origin_source_type`, `parser_quarantined`,
//! `fast_lane_ewma`, `lexical_perplexity_bits`, `privileged_budget_30d`) and
//! NEVER exposes relative queue `rank` or `priority_score`.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::OnceLock;

use super::profile::SchemaProfile;
use super::types::{
    EnrichmentKind, EnrichmentMode, EntityRole, EntityType, FieldCategory, FieldDef,
    FieldResolution, FieldType, SchemaId,
};

/// OCSF class UID for materialized continuous baseline deviations (`nano/spool`).
pub const DEVIATION_CLASS_UID: u32 = 2099;

/// Canonical field list for `dataset="deviations"` (`class_uid = 2099`).
pub const DEVIATIONS_COLUMNS: &[&str] = &[
    "time",
    "timestamp",
    "class_uid",
    "category_uid",
    "activity_id",
    "type_uid",
    "source_type",
    "metadata.uid",
    "metadata.version",
    "metadata.log_source",
    "metadata.product.name",
    "metadata.product.vendor_name",
    "metadata.product.version",
    "deviation.relation",
    "deviation.subject",
    "deviation.object",
    "deviation.observed",
    "deviation.expected",
    "deviation.peer_expected",
    "deviation.surprise_bits",
    "deviation.active_days",
    "deviation.coverage",
    "deviation.baseline_version",
    "deviation.shadow",
    "deviation.origin_source_type",
    "deviation.parser_quarantined",
    "deviation.fast_lane_ewma",
    "deviation.lexical_perplexity_bits",
    "deviation.privileged_budget_30d",
    "deviation.exemplar_event_uids",
    "deviation.definition_id",
    "deviation.definition_version",
    "deviation.family",
    "deviation.privileged",
    "deviation.tenant_id",
];

/// Numeric fields in `dataset="deviations"`.
pub const DEVIATIONS_NUMERIC_COLUMNS: &[&str] = &[
    "time",
    "class_uid",
    "category_uid",
    "activity_id",
    "type_uid",
    "deviation.observed",
    "deviation.expected",
    "deviation.peer_expected",
    "deviation.surprise_bits",
    "deviation.active_days",
    "deviation.baseline_version",
    "deviation.fast_lane_ewma",
    "deviation.lexical_perplexity_bits",
    "deviation.privileged_budget_30d",
    "deviation.definition_version",
];

/// Float fields in `dataset="deviations"`.
const DEVIATIONS_FLOAT_COLUMNS: &[&str] = &[
    "deviation.observed",
    "deviation.expected",
    "deviation.peer_expected",
    "deviation.surprise_bits",
    "deviation.fast_lane_ewma",
    "deviation.lexical_perplexity_bits",
];

/// Boolean fields in `dataset="deviations"`.
const DEVIATIONS_BOOL_COLUMNS: &[&str] = &[
    "deviation.shadow",
    "deviation.parser_quarantined",
    "deviation.privileged",
];

/// Lowercased-at-ingest string columns in `dataset="deviations"`.
const DEVIATIONS_LOWERCASED_COLUMNS: &[&str] = &[
    "source_type",
    "metadata.log_source",
    "deviation.origin_source_type",
    "deviation.relation",
    "deviation.coverage",
];

/// Default table-view columns when browsing `dataset="deviations"`.
const DEVIATIONS_DEFAULT_TABLE_FIELDS: &[&str] = &[
    "time",
    "deviation.relation",
    "deviation.subject",
    "deviation.object",
    "deviation.surprise_bits",
    "deviation.observed",
    "deviation.expected",
    "deviation.peer_expected",
    "deviation.active_days",
    "deviation.coverage",
    "deviation.shadow",
    "deviation.origin_source_type",
    "deviation.baseline_version",
];

const DEVIATIONS_TABLE_NAME: &str = "nanosiem.ocsf_logs";
const DEVIATIONS_TIMESTAMP_EXPR: &str = "time";
const DEVIATIONS_KEYWORD_COLUMN: &str = "deviation.subject";

/// Fields explicitly banned in behavioral detection rules on `dataset="deviations"`
/// because relative ranks / composite queue scores shift when unrelated hosts have
/// a noisy day. Rules MUST consume reproducible statistical measurements only.
pub const DEVIATIONS_BANNED_RULE_FIELDS: &[&str] = &[
    "rank",
    "priority_score",
    "deviation.rank",
    "deviation.priority_score",
];

fn promoted() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| DEVIATIONS_COLUMNS.iter().copied().collect())
}

fn numeric() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| DEVIATIONS_NUMERIC_COLUMNS.iter().copied().collect())
}

fn fields() -> &'static [FieldDef] {
    static FIELDS: OnceLock<Vec<FieldDef>> = OnceLock::new();
    FIELDS.get_or_init(|| {
        DEVIATIONS_COLUMNS
            .iter()
            .map(|&name| FieldDef {
                name,
                field_type: deviations_field_type(name),
                category: deviations_category(name),
                entity_type: None,
            })
            .collect()
    })
}

fn deviations_field_type(field: &str) -> FieldType {
    match field {
        "time" | "timestamp" => FieldType::Timestamp,
        "deviation.exemplar_event_uids" => FieldType::Array,
        f if DEVIATIONS_BOOL_COLUMNS.contains(&f) => FieldType::Boolean,
        f if DEVIATIONS_FLOAT_COLUMNS.contains(&f) => FieldType::Float,
        f if numeric().contains(f) => FieldType::Long,
        _ => FieldType::String,
    }
}

fn deviations_category(field: &str) -> FieldCategory {
    if field.starts_with("deviation.") {
        FieldCategory::Prevalence
    } else {
        FieldCategory::System
    }
}

/// The `dataset="deviations"` schema profile (`class_uid = 2099`, `nano/spool`-only).
#[derive(Debug, Default, Clone, Copy)]
pub struct DeviationsSchemaProfile;

impl DeviationsSchemaProfile {
    pub fn new() -> Self {
        DeviationsSchemaProfile
    }
}

impl SchemaProfile for DeviationsSchemaProfile {
    fn id(&self) -> SchemaId {
        SchemaId::Deviations
    }

    fn fields(&self) -> &[FieldDef] {
        fields()
    }

    fn resolve(&self, npl_field: &str) -> FieldResolution {
        if promoted().contains(npl_field) {
            FieldResolution::ExplicitColumn(npl_field.to_string())
        } else {
            FieldResolution::Unknown
        }
    }

    fn canonicalize<'a>(&self, npl_field: &'a str) -> Cow<'a, str> {
        Cow::Borrowed(npl_field)
    }

    fn is_known_field(&self, name: &str) -> bool {
        promoted().contains(name)
    }

    fn field_type(&self, field: &str) -> Option<FieldType> {
        promoted().contains(field).then(|| deviations_field_type(field))
    }

    fn is_lowercased_at_ingest(&self, field: &str) -> bool {
        DEVIATIONS_LOWERCASED_COLUMNS.contains(&field)
    }

    fn is_numeric_field(&self, field: &str) -> bool {
        numeric().contains(field)
    }

    fn is_uuid_field(&self, _field: &str) -> bool {
        false
    }

    fn prewhere_fields(&self) -> &[&str] {
        &[]
    }

    fn materialized_columns(&self) -> &[&str] {
        &[]
    }

    fn category(&self, field: &str) -> FieldCategory {
        deviations_category(field)
    }

    fn entity_type(&self, _field: &str) -> Option<EntityType> {
        // `deviation.subject` is polymorphic across actors, hosts, routes, and
        // workloads, so callers derive entity type from `deviation.relation`.
        None
    }

    fn default_table_fields(&self) -> &[&str] {
        DEVIATIONS_DEFAULT_TABLE_FIELDS
    }

    fn priority_fields(&self) -> &[&str] {
        DEVIATIONS_DEFAULT_TABLE_FIELDS
    }

    fn keyword_search_column(&self) -> &'static str {
        DEVIATIONS_KEYWORD_COLUMN
    }

    fn core_fields(&self) -> &[&str] {
        DEVIATIONS_COLUMNS
    }

    fn entity_extraction_order(&self) -> &[(EntityRole, &str)] {
        &[]
    }

    fn risk_entity_default(&self) -> Option<&str> {
        Some("deviation.subject")
    }

    fn enrichment_mode(&self) -> EnrichmentMode {
        EnrichmentMode::Read
    }

    fn enrichment_field(&self, _semantic: EnrichmentKind) -> Option<FieldResolution> {
        None
    }

    fn table_name(&self) -> &str {
        DEVIATIONS_TABLE_NAME
    }

    fn timestamp_expr(&self) -> &str {
        DEVIATIONS_TIMESTAMP_EXPR
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deviations_profile_exposes_all_ws_b_fields_and_rejects_rank_fields() {
        let profile = DeviationsSchemaProfile::new();
        assert_eq!(profile.id(), SchemaId::Deviations);
        assert_eq!(profile.risk_entity_default(), Some("deviation.subject"));

        for required in [
            "deviation.relation",
            "deviation.subject",
            "deviation.object",
            "deviation.observed",
            "deviation.expected",
            "deviation.peer_expected",
            "deviation.surprise_bits",
            "deviation.active_days",
            "deviation.coverage",
            "deviation.baseline_version",
            "deviation.shadow",
            "deviation.origin_source_type",
            "deviation.parser_quarantined",
            "deviation.fast_lane_ewma",
            "deviation.lexical_perplexity_bits",
            "deviation.privileged_budget_30d",
            "deviation.definition_id",
            "deviation.definition_version",
            "deviation.family",
            "deviation.privileged",
            "deviation.tenant_id",
            "metadata.log_source",
            "class_uid",
            "time",
        ] {
            assert!(
                profile.is_known_field(required),
                "missing expected deviations field: {required}"
            );
            assert!(matches!(
                profile.resolve(required),
                FieldResolution::ExplicitColumn(_)
            ));
        }

        assert!(profile.is_numeric_field("deviation.surprise_bits"));
        assert!(profile.is_numeric_field("deviation.active_days"));
        assert!(profile.is_numeric_field("deviation.baseline_version"));
        assert!(profile.is_numeric_field("deviation.definition_version"));
        assert!(!profile.is_numeric_field("deviation.relation"));
        assert_eq!(
            profile.field_type("deviation.shadow"),
            Some(FieldType::Boolean)
        );
        assert_eq!(
            profile.field_type("deviation.privileged"),
            Some(FieldType::Boolean)
        );
        assert_eq!(
            profile.field_type("deviation.definition_version"),
            Some(FieldType::Long)
        );
        assert_eq!(
            profile.field_type("deviation.definition_id"),
            Some(FieldType::String)
        );
        assert_eq!(
            profile.field_type("deviation.family"),
            Some(FieldType::String)
        );
        assert_eq!(
            profile.field_type("deviation.tenant_id"),
            Some(FieldType::String)
        );
        assert_eq!(
            profile.field_type("deviation.surprise_bits"),
            Some(FieldType::Float)
        );

        for banned in DEVIATIONS_BANNED_RULE_FIELDS {
            assert!(
                !profile.is_known_field(banned),
                "banned field {banned} must not exist on DeviationsSchemaProfile"
            );
            assert_eq!(profile.resolve(banned), FieldResolution::Unknown);
        }
    }
}

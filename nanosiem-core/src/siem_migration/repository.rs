// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL persistence for SIEM Migration Hub sessions, converted rule proof
//! bundles, and permanent Detection-as-Code synthetic rule test fixtures.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use super::{
    ConversionClassification, IngestMethod, MigrationSession, StoredRuleConversion,
    SyntheticRuleFixture, VendorKind, VendorRule,
};

#[derive(Debug, thiserror::Error)]
pub enum SiemMigrationRepoError {
    #[error("migration session or rule conversion not found")]
    NotFound,
    #[error("invalid migration input: {0}")]
    Invalid(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, FromRow)]
struct SessionRow {
    id: Uuid,
    name: String,
    vendor: String,
    ingest_method: String,
    source_endpoint_redacted: Option<String>,
    skill_version: String,
    status: String,
    total_rules: i32,
    verified_exact_count: i32,
    adapted_count: i32,
    needs_review_count: i32,
    imported_count: i32,
    created_by: Option<Uuid>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<SessionRow> for MigrationSession {
    fn from(r: SessionRow) -> Self {
        Self {
            id: r.id,
            name: r.name,
            vendor: VendorKind::parse(&r.vendor).unwrap_or(VendorKind::Sigma),
            ingest_method: IngestMethod::parse(&r.ingest_method).unwrap_or(IngestMethod::ManualPaste),
            source_endpoint_redacted: r.source_endpoint_redacted,
            skill_version: r.skill_version,
            status: r.status,
            total_rules: r.total_rules,
            verified_exact_count: r.verified_exact_count,
            adapted_count: r.adapted_count,
            needs_review_count: r.needs_review_count,
            imported_count: r.imported_count,
            created_by: r.created_by,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct ConversionRow {
    id: Uuid,
    session_id: Uuid,
    vendor: String,
    vendor_rule_id: String,
    vendor_rule_name: String,
    vendor_rule_raw: String,
    vendor_metadata_json: Value,
    converted_npl: Option<String>,
    converted_title: Option<String>,
    converted_description: Option<String>,
    converted_severity: Option<String>,
    converted_detection_mode: Option<String>,
    converted_schedule_cron: Option<String>,
    converted_lookback_minutes: Option<i32>,
    converted_mitre_tactics: Vec<String>,
    converted_mitre_techniques: Vec<String>,
    classification: String,
    confidence: f64,
    adaptation_notes: Value,
    required_ocsf_classes: Vec<i32>,
    required_log_sources: Vec<String>,
    proof_bundle_json: Value,
    imported_rule_id: Option<Uuid>,
    imported_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<ConversionRow> for StoredRuleConversion {
    fn from(r: ConversionRow) -> Self {
        let adaptation_notes = r
            .adaptation_notes
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        Self {
            id: r.id,
            session_id: r.session_id,
            vendor: VendorKind::parse(&r.vendor).unwrap_or(VendorKind::Sigma),
            vendor_rule_id: r.vendor_rule_id,
            vendor_rule_name: r.vendor_rule_name,
            vendor_rule_raw: r.vendor_rule_raw,
            vendor_metadata: r.vendor_metadata_json,
            converted_npl: r.converted_npl,
            converted_title: r.converted_title,
            converted_description: r.converted_description,
            converted_severity: r.converted_severity,
            converted_detection_mode: r.converted_detection_mode,
            converted_schedule_cron: r.converted_schedule_cron,
            converted_lookback_minutes: r.converted_lookback_minutes,
            converted_mitre_tactics: r.converted_mitre_tactics,
            converted_mitre_techniques: r.converted_mitre_techniques,
            classification: ConversionClassification::parse(&r.classification)
                .unwrap_or(ConversionClassification::Pending),
            confidence: r.confidence,
            adaptation_notes,
            required_ocsf_classes: r
                .required_ocsf_classes
                .into_iter()
                .filter_map(|c| u32::try_from(c).ok())
                .collect(),
            required_log_sources: r.required_log_sources,
            proof_bundle: r.proof_bundle_json,
            imported_rule_id: r.imported_rule_id,
            imported_at: r.imported_at,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct FixtureRow {
    id: Uuid,
    rule_id: Uuid,
    fixture_kind: String,
    label: String,
    rationale: String,
    events_json: Value,
    expected_match: bool,
    last_verified_at: Option<DateTime<Utc>>,
    last_verified_passed: Option<bool>,
    created_at: DateTime<Utc>,
}

impl From<FixtureRow> for SyntheticRuleFixture {
    fn from(r: FixtureRow) -> Self {
        let events = r.events_json.as_array().cloned().unwrap_or_default();
        Self {
            id: r.id,
            rule_id: r.rule_id,
            fixture_kind: r.fixture_kind,
            label: r.label,
            rationale: r.rationale,
            events,
            expected_match: r.expected_match,
            last_verified_at: r.last_verified_at,
            last_verified_passed: r.last_verified_passed,
            created_at: r.created_at,
        }
    }
}

/// Update fields persisted onto a `siem_migration_rule_conversions` row after
/// running the 4-Gate Synthetic Proof Engine.
pub struct SaveConversionProofInput<'a> {
    pub conversion_id: Uuid,
    pub tenant_id: &'a str,
    pub converted_npl: &'a str,
    pub converted_title: &'a str,
    pub converted_description: Option<&'a str>,
    pub converted_severity: &'a str,
    pub converted_detection_mode: &'a str,
    pub converted_schedule_cron: Option<&'a str>,
    pub converted_lookback_minutes: Option<i32>,
    pub converted_mitre_tactics: &'a [String],
    pub converted_mitre_techniques: &'a [String],
    pub classification: ConversionClassification,
    pub confidence: f64,
    pub adaptation_notes: &'a [String],
    pub required_ocsf_classes: &'a [u32],
    pub required_log_sources: &'a [String],
    pub proof_bundle_json: &'a Value,
}

/// Input for persisting a permanent positive/negative synthetic fixture on an
/// imported detection rule.
pub struct SaveSyntheticFixtureInput<'a> {
    pub tenant_id: &'a str,
    pub rule_id: Uuid,
    pub fixture_kind: &'a str,
    pub label: &'a str,
    pub rationale: &'a str,
    pub events: &'a [Value],
    pub expected_match: bool,
    pub verified_passed: bool,
    pub source_migration_conversion_id: Option<Uuid>,
    pub created_by: Option<Uuid>,
}

/// Repository for migration sessions, rule conversions, and DaC synthetic fixtures.
#[derive(Clone)]
pub struct SiemMigrationRepository {
    pool: PgPool,
}

impl SiemMigrationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_session_with_rules(
        &self,
        tenant_id: &str,
        name: &str,
        vendor: VendorKind,
        ingest_method: IngestMethod,
        source_endpoint_redacted: Option<&str>,
        skill_version: &str,
        created_by: Option<Uuid>,
        rules: &[VendorRule],
    ) -> Result<(MigrationSession, Vec<StoredRuleConversion>), SiemMigrationRepoError> {
        let trimmed_name: String = name.trim().chars().take(200).collect();
        if trimmed_name.is_empty() {
            return Err(SiemMigrationRepoError::Invalid(
                "session name must not be empty".into(),
            ));
        }
        let mut tx = self.pool.begin().await?;
        let session_row: SessionRow = sqlx::query_as(
            "INSERT INTO siem_migration_sessions ( \
                tenant_id, name, vendor, ingest_method, source_endpoint_redacted, \
                skill_version, status, total_rules, created_by \
             ) VALUES ($1, $2, $3, $4, $5, $6, 'pulled', $7, $8) \
             RETURNING id, name, vendor, ingest_method, source_endpoint_redacted, \
                       skill_version, status, total_rules, verified_exact_count, \
                       adapted_count, needs_review_count, imported_count, \
                       created_by, created_at, updated_at",
        )
        .bind(tenant_id)
        .bind(&trimmed_name)
        .bind(vendor.as_str())
        .bind(ingest_method.as_str())
        .bind(source_endpoint_redacted)
        .bind(skill_version)
        .bind(rules.len() as i32)
        .bind(created_by)
        .fetch_one(&mut *tx)
        .await?;

        let mut conversions = Vec::with_capacity(rules.len());
        for rule in rules {
            let v_id: String = rule.vendor_rule_id.trim().chars().take(256).collect();
            let v_name: String = rule.name.trim().chars().take(300).collect();
            let row: ConversionRow = sqlx::query_as(
                "INSERT INTO siem_migration_rule_conversions ( \
                    session_id, tenant_id, vendor, vendor_rule_id, vendor_rule_name, \
                    vendor_rule_raw, vendor_metadata_json, converted_mitre_tactics, \
                    converted_mitre_techniques \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
                 RETURNING id, session_id, vendor, vendor_rule_id, vendor_rule_name, \
                           vendor_rule_raw, vendor_metadata_json, converted_npl, \
                           converted_title, converted_description, converted_severity, \
                           converted_detection_mode, converted_schedule_cron, \
                           converted_lookback_minutes, converted_mitre_tactics, \
                           converted_mitre_techniques, classification, confidence, \
                           adaptation_notes, required_ocsf_classes, required_log_sources, \
                           proof_bundle_json, imported_rule_id, imported_at, \
                           created_at, updated_at",
            )
            .bind(session_row.id)
            .bind(tenant_id)
            .bind(rule.vendor.as_str())
            .bind(if v_id.is_empty() { "rule" } else { &v_id })
            .bind(if v_name.is_empty() { "Unnamed Rule" } else { &v_name })
            .bind(&rule.raw_rule)
            .bind(&rule.metadata)
            .bind(&rule.mitre_tactics)
            .bind(&rule.mitre_techniques)
            .fetch_one(&mut *tx)
            .await?;
            conversions.push(row.into());
        }

        tx.commit().await?;
        Ok((session_row.into(), conversions))
    }

    pub async fn list_sessions(
        &self,
        tenant_id: &str,
        limit: i64,
    ) -> Result<Vec<MigrationSession>, SiemMigrationRepoError> {
        let rows: Vec<SessionRow> = sqlx::query_as(
            "SELECT id, name, vendor, ingest_method, source_endpoint_redacted, \
                    skill_version, status, total_rules, verified_exact_count, \
                    adapted_count, needs_review_count, imported_count, \
                    created_by, created_at, updated_at \
               FROM siem_migration_sessions \
              WHERE tenant_id = $1 \
              ORDER BY created_at DESC \
              LIMIT $2",
        )
        .bind(tenant_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn get_session(
        &self,
        tenant_id: &str,
        session_id: Uuid,
    ) -> Result<MigrationSession, SiemMigrationRepoError> {
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT id, name, vendor, ingest_method, source_endpoint_redacted, \
                    skill_version, status, total_rules, verified_exact_count, \
                    adapted_count, needs_review_count, imported_count, \
                    created_by, created_at, updated_at \
               FROM siem_migration_sessions \
              WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(Into::into).ok_or(SiemMigrationRepoError::NotFound)
    }

    pub async fn list_conversions_for_session(
        &self,
        tenant_id: &str,
        session_id: Uuid,
    ) -> Result<Vec<StoredRuleConversion>, SiemMigrationRepoError> {
        let rows: Vec<ConversionRow> = sqlx::query_as(
            "SELECT id, session_id, vendor, vendor_rule_id, vendor_rule_name, \
                    vendor_rule_raw, vendor_metadata_json, converted_npl, \
                    converted_title, converted_description, converted_severity, \
                    converted_detection_mode, converted_schedule_cron, \
                    converted_lookback_minutes, converted_mitre_tactics, \
                    converted_mitre_techniques, classification, confidence, \
                    adaptation_notes, required_ocsf_classes, required_log_sources, \
                    proof_bundle_json, imported_rule_id, imported_at, \
                    created_at, updated_at \
               FROM siem_migration_rule_conversions \
              WHERE tenant_id = $1 AND session_id = $2 \
              ORDER BY created_at ASC",
        )
        .bind(tenant_id)
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn save_conversion_proof(
        &self,
        input: &SaveConversionProofInput<'_>,
    ) -> Result<StoredRuleConversion, SiemMigrationRepoError> {
        let classes_i32: Vec<i32> = input
            .required_ocsf_classes
            .iter()
            .filter_map(|c| i32::try_from(*c).ok())
            .collect();
        let notes_json = serde_json::to_value(input.adaptation_notes).unwrap_or(Value::Array(vec![]));

        let row: Option<ConversionRow> = sqlx::query_as(
            "UPDATE siem_migration_rule_conversions SET \
                converted_npl = $3, \
                converted_title = $4, \
                converted_description = $5, \
                converted_severity = $6, \
                converted_detection_mode = $7, \
                converted_schedule_cron = $8, \
                converted_lookback_minutes = $9, \
                converted_mitre_tactics = $10, \
                converted_mitre_techniques = $11, \
                classification = $12, \
                confidence = $13, \
                adaptation_notes = $14, \
                required_ocsf_classes = $15, \
                required_log_sources = $16, \
                proof_bundle_json = $17, \
                updated_at = NOW() \
              WHERE tenant_id = $1 AND id = $2 \
             RETURNING id, session_id, vendor, vendor_rule_id, vendor_rule_name, \
                       vendor_rule_raw, vendor_metadata_json, converted_npl, \
                       converted_title, converted_description, converted_severity, \
                       converted_detection_mode, converted_schedule_cron, \
                       converted_lookback_minutes, converted_mitre_tactics, \
                       converted_mitre_techniques, classification, confidence, \
                       adaptation_notes, required_ocsf_classes, required_log_sources, \
                       proof_bundle_json, imported_rule_id, imported_at, \
                       created_at, updated_at",
        )
        .bind(input.tenant_id)
        .bind(input.conversion_id)
        .bind(input.converted_npl)
        .bind(input.converted_title)
        .bind(input.converted_description)
        .bind(input.converted_severity)
        .bind(input.converted_detection_mode)
        .bind(input.converted_schedule_cron)
        .bind(input.converted_lookback_minutes)
        .bind(input.converted_mitre_tactics)
        .bind(input.converted_mitre_techniques)
        .bind(input.classification.as_str())
        .bind(input.confidence.clamp(0.0, 1.0))
        .bind(&notes_json)
        .bind(&classes_i32)
        .bind(input.required_log_sources)
        .bind(input.proof_bundle_json)
        .fetch_optional(&self.pool)
        .await?;

        row.map(Into::into).ok_or(SiemMigrationRepoError::NotFound)
    }

    pub async fn mark_conversion_imported(
        &self,
        tenant_id: &str,
        conversion_id: Uuid,
        rule_id: Uuid,
    ) -> Result<(), SiemMigrationRepoError> {
        sqlx::query(
            "UPDATE siem_migration_rule_conversions \
                SET imported_rule_id = $3, imported_at = NOW(), updated_at = NOW() \
              WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(conversion_id)
        .bind(rule_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Recompute rollup counters & status on `siem_migration_sessions` from
    /// its child `siem_migration_rule_conversions` rows.
    pub async fn refresh_session_rollup(
        &self,
        tenant_id: &str,
        session_id: Uuid,
    ) -> Result<MigrationSession, SiemMigrationRepoError> {
        let row: Option<SessionRow> = sqlx::query_as(
            "WITH agg AS ( \
                SELECT \
                    COUNT(*)::int AS total, \
                    COUNT(*) FILTER (WHERE classification = 'verified_exact')::int AS verified_exact, \
                    COUNT(*) FILTER (WHERE classification = 'adapted_with_notes')::int AS adapted, \
                    COUNT(*) FILTER (WHERE classification = 'needs_review')::int AS needs_review, \
                    COUNT(*) FILTER (WHERE imported_rule_id IS NOT NULL)::int AS imported \
                FROM siem_migration_rule_conversions \
                WHERE tenant_id = $1 AND session_id = $2 \
             ) \
             UPDATE siem_migration_sessions s \
                SET total_rules = agg.total, \
                    verified_exact_count = agg.verified_exact, \
                    adapted_count = agg.adapted, \
                    needs_review_count = agg.needs_review, \
                    imported_count = agg.imported, \
                    status = CASE \
                        WHEN agg.total > 0 AND agg.imported >= agg.total THEN 'completed' \
                        WHEN agg.imported > 0 THEN 'partially_imported' \
                        WHEN (agg.verified_exact + agg.adapted + agg.needs_review) > 0 THEN 'reviewed' \
                        ELSE 'pulled' \
                    END, \
                    updated_at = NOW() \
               FROM agg \
              WHERE s.tenant_id = $1 AND s.id = $2 \
             RETURNING s.id, s.name, s.vendor, s.ingest_method, s.source_endpoint_redacted, \
                       s.skill_version, s.status, s.total_rules, s.verified_exact_count, \
                       s.adapted_count, s.needs_review_count, s.imported_count, \
                       s.created_by, s.created_at, s.updated_at",
        )
        .bind(tenant_id)
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(Into::into).ok_or(SiemMigrationRepoError::NotFound)
    }

    /// Persist a permanent Detection-as-Code positive or negative synthetic
    /// regression fixture attached to an imported `detection_rule`.
    pub async fn save_synthetic_fixture(
        &self,
        input: &SaveSyntheticFixtureInput<'_>,
    ) -> Result<SyntheticRuleFixture, SiemMigrationRepoError> {
        let label: String = input.label.trim().chars().take(200).collect();
        let rationale: String = input.rationale.trim().chars().take(2000).collect();
        let events_json = Value::Array(input.events.to_vec());
        let row: FixtureRow = sqlx::query_as(
            "INSERT INTO detection_rule_synthetic_fixtures ( \
                tenant_id, rule_id, fixture_kind, label, rationale, events_json, \
                expected_match, last_verified_at, last_verified_passed, \
                source_migration_conversion_id, created_by \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), $8, $9, $10) \
             RETURNING id, rule_id, fixture_kind, label, rationale, events_json, \
                       expected_match, last_verified_at, last_verified_passed, created_at",
        )
        .bind(input.tenant_id)
        .bind(input.rule_id)
        .bind(input.fixture_kind)
        .bind(if label.is_empty() { "Synthetic Fixture" } else { &label })
        .bind(&rationale)
        .bind(&events_json)
        .bind(input.expected_match)
        .bind(input.verified_passed)
        .bind(input.source_migration_conversion_id)
        .bind(input.created_by)
        .fetch_one(&self.pool)
        .await?;

        Ok(row.into())
    }

    pub async fn list_synthetic_fixtures_for_rule(
        &self,
        tenant_id: &str,
        rule_id: Uuid,
    ) -> Result<Vec<SyntheticRuleFixture>, SiemMigrationRepoError> {
        let rows: Vec<FixtureRow> = sqlx::query_as(
            "SELECT id, rule_id, fixture_kind, label, rationale, events_json, \
                    expected_match, last_verified_at, last_verified_passed, created_at \
               FROM detection_rule_synthetic_fixtures \
              WHERE tenant_id = $1 AND rule_id = $2 \
              ORDER BY fixture_kind ASC, created_at ASC",
        )
        .bind(tenant_id)
        .bind(rule_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}

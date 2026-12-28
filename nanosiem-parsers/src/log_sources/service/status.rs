// SPDX-License-Identifier: AGPL-3.0-or-later

//! Status operations for log sources (enable/disable/toggle)

use std::collections::HashSet;

use uuid::Uuid;

use super::LogSourceService;
use super::LogSourceServiceError;
use crate::log_sources::types::LogSource;

impl LogSourceService {
    /// Enable a log source (must be validated first)
    pub async fn enable(&self, id: Uuid) -> Result<LogSource, LogSourceServiceError> {
        let log_source = self.repository().find_by_id(id).await?;

        if !log_source.validated {
            return Err(LogSourceServiceError::NotValidated);
        }
        // NAN-5789: a fetch source goes live only with a deployed source
        // configuration of its own type; otherwise the render leaves it out
        // and it would read as enabled while ingesting nothing.
        crate::log_sources::source_binding::ensure_binding(
            &self.pool,
            &log_source.kind,
            &log_source.source_type,
            log_source.dispatch_source_config_id,
            true,
        )
        .await
        .map_err(crate::log_sources::LogSourceRepositoryError::from)?
        .map_err(|e| LogSourceServiceError::MissingSourceConfiguration { field: e.field, message: e.message })?;

        Ok(self.repository().enable(id).await?)
    }

    /// Disable a log source
    pub async fn disable(&self, id: Uuid) -> Result<LogSource, LogSourceServiceError> {
        Ok(self.repository().disable(id).await?)
    }

    /// Toggle a log source's enabled status
    pub async fn toggle(
        &self,
        id: Uuid,
        enabled: bool,
    ) -> Result<LogSource, LogSourceServiceError> {
        if enabled {
            self.enable(id).await
        } else {
            self.disable(id).await
        }
    }

    /// Returns `true` when `id` has ever been deployed (current flags, timestamp
    /// anchors, or successful `deploy`/`undeploy` row in `log_source_deployments`).
    pub async fn has_ever_been_deployed(&self, id: Uuid) -> Result<bool, LogSourceServiceError> {
        Ok(self.repository().has_ever_been_deployed(id).await?)
    }

    /// Returns all `log_sources.id` values that have ever been deployed, for
    /// single-query cycle-level pre-migration-399 B9 guards (`NAN-6240`).
    pub async fn list_ever_deployed_source_ids(
        &self,
    ) -> Result<HashSet<Uuid>, LogSourceServiceError> {
        Ok(self.repository().list_ever_deployed_source_ids().await?)
    }

    /// Activate a draft or legacy never-deployed unfinished log source directly
    /// in PostgreSQL after a live `ocsf-forge` promotion (zero Vector): flips
    /// `lifecycle_status = 'active'`, `deployed = true`, `enabled = true`,
    /// `deployed_at = NOW()`, marks it validated, and stores the promoted
    /// VRL/parser code in `parser_vrl`.
    ///
    /// Refuses enrichment sources and any previously-deployed / already-active
    /// source (including pre-migration-399 rows with `log_source_deployments`
    /// history, preserving B9 so operator-paused/undeployed sources are never
    /// silently re-enabled), and enforces the data-source tier cap when
    /// transitioning a `draft` source to `active`.
    pub async fn activate_forged(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
    ) -> Result<LogSource, LogSourceServiceError> {
        self.activate_forged_with_actor(id, parser_vrl, None, &[])
            .await
    }

    /// Like [`Self::activate_forged`], additionally recording `created_by` on
    /// the inserted active `log_source_versions` row and stamping the OCSF
    /// sample-validation attestation receipt from Etch's 5-Gate-verified
    /// `validated_samples` when sound (`NAN-6201`).
    pub async fn activate_forged_with_actor(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
        validated_samples: &[String],
    ) -> Result<LogSource, LogSourceServiceError> {
        self.activate_forged_with_actor_and_route_key(id, parser_vrl, created_by, validated_samples, None)
            .await
    }

    /// Like [`Self::activate_forged_with_actor`], additionally backfilling
    /// `match_values` with `[backfill_route_key]` when activating a `routed`
    /// source whose `match_values` is NULL or empty (`NAN-6240`).
    pub async fn activate_forged_with_actor_and_route_key(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
        validated_samples: &[String],
        backfill_route_key: Option<&str>,
    ) -> Result<LogSource, LogSourceServiceError> {
        let current = self.repository().find_by_id(id).await?;
        let ever_deployed = if current.lifecycle_status == "draft" {
            false
        } else {
            self.repository().has_ever_been_deployed(id).await?
        };
        ensure_can_activate_forged(&current, ever_deployed)?;
        if current.lifecycle_status == "draft" {
            if let Err(err) = self.enforce_data_source_limit().await {
                return Err(LogSourceServiceError::DeploymentFailed(err.to_string()));
            }
        }
        let prepared = super::ocsf_attestation::prepare_forged_ocsf_attestation(
            &current,
            parser_vrl,
            validated_samples,
        );
        let attestation = prepared.as_ref().map(|receipt| {
            nanosiem_core::log_sources::ForgedOcsfAttestation {
                schema_version: receipt.schema_version,
                parser_sha256: &receipt.parser_sha256,
                sample_sha256: &receipt.sample_sha256,
                sample_count: receipt.sample_count,
                expected_extension_enabled: current.extension_enabled,
                expected_extension_vrl: current.extension_vrl.as_deref(),
            }
        });
        let activated = self
            .repository()
            .activate_forged_with_actor_and_attestation_and_route_key(
                id,
                parser_vrl,
                created_by,
                attestation.as_ref(),
                backfill_route_key,
            )
            .await?;
        Ok(activated)
    }

    /// Publish a promoted `ocsf-forge` parser directly onto an explicitly
    /// targeted, ALREADY active and enabled non-enrichment log source
    /// (`NAN-6201`): updates `parser_vrl`, inserts a new active
    /// `log_source_versions` row, and atomically stamps the OCSF attestation
    /// receipt inside the same statement / transaction when sound (fail-closed
    /// if an untested `extension_vrl` is enabled, `NAN-6239`).
    ///
    /// Strictly refuses draft, disabled (`!enabled`), or enrichment sources so
    /// intentionally paused sources can NEVER be silently re-enabled (B9).
    pub async fn publish_forged_active_with_actor(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
        validated_samples: &[String],
    ) -> Result<LogSource, LogSourceServiceError> {
        let current = self.repository().find_by_id(id).await?;
        if current.kind == "enrichment" {
            return Err(LogSourceServiceError::InvalidSourceType(
                "enrichment log sources cannot be published by Parser Forge".to_string(),
            ));
        }
        if current.lifecycle_status != "active" || !current.enabled {
            return Err(LogSourceServiceError::InvalidSourceType(format!(
                "log source `{id}` must be active and enabled to publish via Parser Forge (status={}, enabled={})",
                current.lifecycle_status, current.enabled
            )));
        }
        let prepared = super::ocsf_attestation::prepare_forged_ocsf_attestation(
            &current,
            parser_vrl,
            validated_samples,
        );
        let attestation = prepared.as_ref().map(|receipt| {
            nanosiem_core::log_sources::ForgedOcsfAttestation {
                schema_version: receipt.schema_version,
                parser_sha256: &receipt.parser_sha256,
                sample_sha256: &receipt.sample_sha256,
                sample_count: receipt.sample_count,
                expected_extension_enabled: current.extension_enabled,
                expected_extension_vrl: current.extension_vrl.as_deref(),
            }
        });
        let published = self
            .repository()
            .publish_forged_active_with_actor_and_attestation(
                id,
                parser_vrl,
                created_by,
                attestation.as_ref(),
            )
            .await?;
        Ok(published)
    }
}

/// Fail-closed service-layer eligibility guard for [`LogSourceService::activate_forged_with_actor`]
/// (`NAN-6240`): permits only non-enrichment `draft` or legacy never-deployed unfinished rows
/// (`lifecycle_status == "active" && !enabled && !deployed && deployed_at.is_none() &&
/// first_deployed_at.is_none() && !ever_deployed`), strictly refusing previously-deployed
/// paused/undeployed sources including pre-migration-399 rows (B9).
fn ensure_can_activate_forged(
    current: &LogSource,
    ever_deployed: bool,
) -> Result<(), LogSourceServiceError> {
    if current.kind == "enrichment" {
        return Err(LogSourceServiceError::InvalidSourceType(
            "enrichment log sources cannot be auto-activated by Parser Forge".to_string(),
        ));
    }
    if !current.is_never_deployed_unfinished()
        || (current.lifecycle_status != "draft" && ever_deployed)
    {
        return Err(LogSourceServiceError::InvalidSourceType(format!(
            "log source `{}` must be a draft or never-deployed unfinished source to activate via Parser Forge (status={}, enabled={}, deployed={}, ever_deployed={})",
            current.id, current.lifecycle_status, current.enabled, current.deployed, ever_deployed
        )));
    }
    Ok(())
}

#[cfg(test)]
mod forged_attestation_guard_tests {
    use super::ensure_can_activate_forged;
    use super::super::ocsf_attestation::{
        prepare_forged_ocsf_attestation, source_parser_sha256,
    };
    use crate::log_sources::types::LogSource;
    use chrono::{Duration, Utc};
    use uuid::Uuid;

    fn sample_source() -> LogSource {
        let now = Utc::now();
        LogSource {
            id: Uuid::now_v7(),
            name: "GCP Logging".into(),
            description: None,
            namespace: "default".into(),
            timezone: "UTC".into(),
            source_type: "gcp_logging".into(),
            dispatch_source_config_id: None,
            dispatch_source_config_type: None,
            parser_vrl: ". = .".into(),
            output_fields: None,
            extension_vrl: None,
            extension_enabled: false,
            category: None,
            vendor: None,
            product: None,
            icon: None,
            color: None,
            match_field: None,
            match_pattern: None,
            match_values: Some(vec!["gcp_logging".into()]),
            validated: true,
            validation_error: None,
            deployed: false,
            deployed_at: None,
            first_deployed_at: None,
            enabled: false,
            auto_heal_enabled: true,
            lifecycle_status: "draft".into(),
            stale_alert_enabled: false,
            stale_threshold_minutes: 60,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            kind: "log".into(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            source_parser_repository_id: None,
            source_parser_path: None,
            source_parser_linked: false,
            created_at: now - Duration::hours(1),
            updated_at: now,
            pipeline_updated_at: Some(now),
        }
    }

    fn fixture_log_source(
        kind: &str,
        lifecycle_status: &str,
        enabled: bool,
        deployed: bool,
        first_deployed_at: Option<chrono::DateTime<Utc>>,
    ) -> LogSource {
        let now = Utc::now();
        LogSource {
            name: "ops_nano_mssp_cp".to_string(),
            source_type: "routed".to_string(),
            parser_vrl: String::new(),
            match_values: None,
            validated: false,
            deployed,
            deployed_at: deployed.then_some(now),
            first_deployed_at,
            enabled,
            lifecycle_status: lifecycle_status.to_string(),
            kind: kind.to_string(),
            ..sample_source()
        }
    }

    #[test]
    fn activate_forged_guard_allows_draft_and_never_deployed_legacy_but_refuses_paused_sources() {
        let now = Utc::now();
        assert!(ensure_can_activate_forged(&fixture_log_source("log", "draft", false, false, None), false).is_ok());
        assert!(ensure_can_activate_forged(&fixture_log_source("log", "active", false, false, None), false).is_ok());

        // Refuses enrichment, pre-399 ever-deployed undeployed rows, previously-deployed paused rows, and already-enabled rows.
        assert!(ensure_can_activate_forged(&fixture_log_source("enrichment", "draft", false, false, None), false).is_err());
        assert!(ensure_can_activate_forged(&fixture_log_source("log", "active", false, false, None), true).is_err());
        assert!(ensure_can_activate_forged(&fixture_log_source("log", "active", false, true, Some(now)), true).is_err());
        assert!(ensure_can_activate_forged(&fixture_log_source("log", "active", false, false, Some(now)), true).is_err());
        assert!(ensure_can_activate_forged(&fixture_log_source("log", "active", true, true, Some(now)), true).is_err());
    }

    #[test]
    fn refuses_attestation_when_vrl_omitted_blank_or_samples_empty() {
        let current = sample_source();
        let samples = vec![r#"{"msg":"ok"}"#.to_string()];
        assert!(prepare_forged_ocsf_attestation(&current, None, &samples).is_none());
        assert!(prepare_forged_ocsf_attestation(&current, Some("   "), &samples).is_none());
        assert!(prepare_forged_ocsf_attestation(&current, Some(".class_uid = 6003"), &[]).is_none());

        // Active extension fails closed because Etch only verified parser_vrl.
        let mut with_ext = sample_source();
        with_ext.extension_enabled = true;
        with_ext.extension_vrl = Some(".tag = 1".into());
        assert!(
            prepare_forged_ocsf_attestation(&with_ext, Some(".class_uid = 6003"), &samples)
                .is_none()
        );

        // Eligible log source with promoted VRL & samples computes the exact projected receipt.
        let mut projected = current.clone();
        projected.parser_vrl = ".class_uid = 6003".into();
        if let Some(receipt) =
            prepare_forged_ocsf_attestation(&current, Some(".class_uid = 6003"), &samples)
        {
            assert_eq!(receipt.parser_sha256, source_parser_sha256(&projected));
            assert_eq!(receipt.sample_count, 1);
        }
    }
}

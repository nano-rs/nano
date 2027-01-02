// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL Repository for Entity Fusion Memory (`NAN-6532`).
//!
//! Operates exclusively on open-core tables created by migration
//! `466_entity_fusion_and_storm_breaker.sql`:
//! - `entity_fusion_observations`
//! - `entity_fusion_state`
//! - `entity_fusion_shadow_events`
//! - `fusion_scan_ledger`
//! - `fusion_worker_watermarks`
//!
//! Never writes to `cases` directly (all case creation/grouping flows through
//! `CaseGroupingHook`).

use std::collections::BTreeSet;
use std::str::FromStr;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::db::repository::DetectionRuleRepository;
use crate::nanostore_control_plane::is_undefined_table_error;

use super::sensors::{check_stateful_scan_budget, ScanBudgetVerdict};
use super::settings::{NrtDeterministicDailyStats, NrtFusionSettings};
use super::types::{
    EntityFusionState, EntityRef, EvidenceFamily, FamilyObservationBucket, FusionEntityType,
    FusionMode, FusionStatus, SessionLink, ShadowDecisionEvent, TelemetryDomain, VisibilityScope,
    BENIGN_SUPPRESSION_DURATION_SECS, DEFAULT_MAX_ENTITIES_PER_TENANT, MAX_EVIDENCE_IDS_PER_FAMILY,
    STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES, STATEFUL_SENSOR_MAX_BYTES_PER_RUN,
};

#[derive(Debug, FromRow)]
struct ObservationRow {
    family: String,
    domain: String,
    first_event_time: DateTime<Utc>,
    last_event_time: DateTime<Utc>,
    last_arrival_time: DateTime<Utc>,
    evidence_ids: serde_json::Value,
    origin_id: String,
    seen_origin_ids: serde_json::Value,
    event_time_samples: serde_json::Value,
    producer_lineage: String,
    observation_count: i64,
    max_severity: i16,
    critical_tripwire_approved: bool,
    sensor_id: Option<String>,
    source_types: Vec<String>,
    metadata: serde_json::Value,
}

#[derive(Debug, FromRow)]
struct StateRow {
    tenant_id: String,
    scope_hash: String,
    entity_type: String,
    entity_key: String,
    families_seen: Vec<String>,
    domains_seen: Vec<String>,
    first_event_time: DateTime<Utc>,
    last_event_time: DateTime<Utc>,
    last_arrival_time: DateTime<Utc>,
    status: String,
    linked_case_id: Option<Uuid>,
    revision: i64,
    alerted_families: Vec<String>,
    suppressed_families: Vec<String>,
    suppressed_until: Option<DateTime<Utc>>,
    wake_count_24h: i32,
    last_wake_at: Option<DateTime<Utc>>,
    session_links: serde_json::Value,
    visibility_scope: serde_json::Value,
    priority_score: i32,
}

/// Durable watermark snapshot from `fusion_worker_watermarks`.
#[derive(Debug, Clone, FromRow)]
pub struct FusionWatermark {
    pub stream_key: String,
    pub cursor_ts: Option<DateTime<Utc>>,
    pub cursor_seq: i64,
    pub cursor_id: String,
    pub updated_at: DateTime<Utc>,
}

/// Append-only inbox record written via best-effort fan-out from
/// `NanoSignalEngine` (Single-VM HTTP ring + Multi-VM PG Tier-0 + Tier-1) and
/// ClickHouse `SignalProcessor` / `FindingLogger` into `entity_fusion_inbox`.
#[derive(Debug, Clone)]
pub struct FusionInboxInsert {
    pub tenant_id: String,
    pub rule_id: Option<Uuid>,
    pub rule_name: String,
    pub sensor_id: Option<String>,
    pub producer_lineage: String,
    pub event_time: DateTime<Utc>,
    pub arrival_time: DateTime<Utc>,
    pub origin_id: String,
    pub evidence_id: String,
    pub class_uid: Option<i64>,
    pub event_code: Option<String>,
    pub severity: i16,
    pub entity_type: Option<String>,
    pub entity_key: Option<String>,
    pub case_visibility: String,
    pub case_group_ids: Vec<Uuid>,
    pub origin_source_types: Vec<String>,
    pub payload_json: serde_json::Value,
}

/// Stored row read from `entity_fusion_inbox` by `EntityFusionWorker`.
#[derive(Debug, Clone, FromRow)]
pub struct FusionInboxRow {
    pub id: i64,
    pub tenant_id: String,
    pub rule_id: Option<Uuid>,
    pub rule_name: String,
    pub sensor_id: Option<String>,
    pub producer_lineage: String,
    pub event_time: DateTime<Utc>,
    pub arrival_time: DateTime<Utc>,
    pub origin_id: String,
    pub evidence_id: String,
    pub class_uid: Option<i64>,
    pub event_code: Option<String>,
    pub severity: i16,
    pub entity_type: Option<String>,
    pub entity_key: Option<String>,
    pub case_visibility: String,
    pub case_group_ids: Vec<Uuid>,
    pub origin_source_types: Vec<String>,
    pub payload_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Row counts removed by [`EntityFusionRepository::prune_retention`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FusionRetentionPruneStats {
    pub inbox_deleted: u64,
    pub shadow_deleted: u64,
    pub storm_buckets_deleted: u64,
    pub fleet_hits_deleted: u64,
}

/// PostgreSQL persistence layer for Zero-LLM Entity Fusion Memory.
#[derive(Debug, Clone)]
pub struct EntityFusionRepository {
    pool: PgPool,
}

impl EntityFusionRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Upsert one `(tenant, scope, entity, family)` bucket into `entity_fusion_observations`.
    /// Retains earliest `first_event_time`, latest `last_event_time`, latest
    /// `last_arrival_time`, and strongest evidence IDs capped at 20.
    pub async fn upsert_observation_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
        bucket: &FamilyObservationBucket,
    ) -> Result<(), sqlx::Error> {
        let mut capped_evidence = bucket.evidence_ids.clone();
        capped_evidence.truncate(MAX_EVIDENCE_IDS_PER_FAMILY);
        let evidence_json = serde_json::to_value(&capped_evidence).unwrap_or_default();
        let origins_json = serde_json::to_value(&bucket.seen_origin_ids).unwrap_or_default();
        let samples_json = serde_json::to_value(&bucket.event_time_samples).unwrap_or_default();
        let source_types: Vec<String> = bucket.source_types.iter().cloned().collect();
        let obs_count = i64::try_from(bucket.observation_count).unwrap_or(i64::MAX);

        sqlx::query(
            r#"
            INSERT INTO entity_fusion_observations (
                tenant_id, scope_hash, entity_type, entity_key, family, domain,
                first_event_time, last_event_time, last_arrival_time,
                evidence_ids, origin_id, seen_origin_ids, event_time_samples,
                producer_lineage, observation_count, max_severity,
                critical_tripwire_approved, sensor_id, source_types, metadata, updated_at
            )
            VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9,
                $10, $11, $12, $13,
                $14, $15, $16,
                $17, $18, $19, $20, NOW()
            )
            ON CONFLICT (tenant_id, scope_hash, entity_type, entity_key, family)
            DO UPDATE SET
                domain = CASE
                    WHEN EXCLUDED.max_severity >= entity_fusion_observations.max_severity
                    THEN EXCLUDED.domain
                    ELSE entity_fusion_observations.domain
                END,
                first_event_time = LEAST(entity_fusion_observations.first_event_time, EXCLUDED.first_event_time),
                last_event_time = GREATEST(entity_fusion_observations.last_event_time, EXCLUDED.last_event_time),
                last_arrival_time = GREATEST(entity_fusion_observations.last_arrival_time, EXCLUDED.last_arrival_time),
                evidence_ids = EXCLUDED.evidence_ids,
                seen_origin_ids = EXCLUDED.seen_origin_ids,
                event_time_samples = EXCLUDED.event_time_samples,
                observation_count = GREATEST(entity_fusion_observations.observation_count, EXCLUDED.observation_count),
                max_severity = GREATEST(entity_fusion_observations.max_severity, EXCLUDED.max_severity),
                critical_tripwire_approved = entity_fusion_observations.critical_tripwire_approved OR EXCLUDED.critical_tripwire_approved,
                sensor_id = COALESCE(EXCLUDED.sensor_id, entity_fusion_observations.sensor_id),
                source_types = EXCLUDED.source_types,
                metadata = EXCLUDED.metadata,
                updated_at = NOW()
            "#,
        )
        .bind(tenant_id)
        .bind(scope_hash)
        .bind(entity.entity_type.as_str())
        .bind(&entity.entity_key)
        .bind(bucket.family.as_str())
        .bind(bucket.domain.as_str())
        .bind(bucket.first_event_time)
        .bind(bucket.last_event_time)
        .bind(bucket.last_arrival_time)
        .bind(evidence_json)
        .bind(&bucket.origin_id)
        .bind(origins_json)
        .bind(samples_json)
        .bind(&bucket.producer_lineage)
        .bind(obs_count)
        .bind(i16::from(bucket.max_severity))
        .bind(bucket.critical_tripwire_approved)
        .bind(bucket.sensor_id.as_deref())
        .bind(&source_types)
        .bind(&bucket.metadata)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Upsert one entity summary into `entity_fusion_state`.
    pub async fn upsert_state_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        state: &EntityFusionState,
    ) -> Result<(), sqlx::Error> {
        let families_seen: Vec<String> = state
            .families_seen
            .iter()
            .map(|f| f.as_str().to_string())
            .collect();
        let domains_seen: Vec<String> = state.domains_seen.iter().cloned().collect();
        let alerted_families: Vec<String> = state
            .alerted_families
            .iter()
            .map(|f| f.as_str().to_string())
            .collect();
        let suppressed_families: Vec<String> = state
            .suppressed_families
            .iter()
            .map(|f| f.as_str().to_string())
            .collect();
        let session_links_json = serde_json::to_value(&state.session_links).unwrap_or_default();
        let vis_json = serde_json::to_value(&state.visibility_scope).unwrap_or_default();

        sqlx::query(
            r#"
            INSERT INTO entity_fusion_state (
                tenant_id, scope_hash, entity_type, entity_key,
                families_seen, domains_seen,
                first_event_time, last_event_time, last_arrival_time,
                status, linked_case_id, revision,
                alerted_families, suppressed_families, suppressed_until,
                wake_count_24h, last_wake_at, session_links,
                visibility_scope, priority_score, updated_at
            )
            VALUES (
                $1, $2, $3, $4,
                $5, $6,
                $7, $8, $9,
                $10, $11, $12,
                $13, $14, $15,
                $16, $17, $18,
                $19, $20, NOW()
            )
            ON CONFLICT (tenant_id, scope_hash, entity_type, entity_key)
            DO UPDATE SET
                families_seen = EXCLUDED.families_seen,
                domains_seen = EXCLUDED.domains_seen,
                first_event_time = LEAST(entity_fusion_state.first_event_time, EXCLUDED.first_event_time),
                last_event_time = GREATEST(entity_fusion_state.last_event_time, EXCLUDED.last_event_time),
                last_arrival_time = GREATEST(entity_fusion_state.last_arrival_time, EXCLUDED.last_arrival_time),
                status = EXCLUDED.status,
                linked_case_id = EXCLUDED.linked_case_id,
                revision = GREATEST(entity_fusion_state.revision + 1, EXCLUDED.revision),
                alerted_families = EXCLUDED.alerted_families,
                suppressed_families = EXCLUDED.suppressed_families,
                suppressed_until = EXCLUDED.suppressed_until,
                wake_count_24h = EXCLUDED.wake_count_24h,
                last_wake_at = COALESCE(EXCLUDED.last_wake_at, entity_fusion_state.last_wake_at),
                session_links = EXCLUDED.session_links,
                visibility_scope = EXCLUDED.visibility_scope,
                priority_score = EXCLUDED.priority_score,
                updated_at = NOW()
            "#,
        )
        .bind(&state.tenant_id)
        .bind(&state.scope_hash)
        .bind(state.entity.entity_type.as_str())
        .bind(&state.entity.entity_key)
        .bind(&families_seen)
        .bind(&domains_seen)
        .bind(state.first_event_time)
        .bind(state.last_event_time)
        .bind(state.last_arrival_time)
        .bind(state.status.as_str())
        .bind(state.linked_case_id)
        .bind(state.revision)
        .bind(&alerted_families)
        .bind(&suppressed_families)
        .bind(state.suppressed_until)
        .bind(state.wake_count_24h)
        .bind(state.last_wake_at)
        .bind(session_links_json)
        .bind(vis_json)
        .bind(state.priority_score)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Record a shadow-mode decision event into `entity_fusion_shadow_events`.
    pub async fn insert_shadow_event(
        &self,
        event: &ShadowDecisionEvent,
    ) -> Result<(), sqlx::Error> {
        let families: Vec<String> = event
            .families
            .iter()
            .map(|f| f.as_str().to_string())
            .collect();
        let evidence_json = serde_json::to_value(&event.evidence_ids).unwrap_or_default();
        let links_json = serde_json::to_value(&event.session_links).unwrap_or_default();

        sqlx::query(
            r#"
            INSERT INTO entity_fusion_shadow_events (
                tenant_id, scope_hash, entity_type, entity_key,
                decision_kind, trigger_rule, families, domains,
                arrival_to_decision_ms, evidence_ids, session_links,
                source_types, event_time, arrival_time, decided_at
            )
            VALUES (
                $1, $2, $3, $4,
                $5, $6, $7, $8,
                $9, $10, $11,
                $12, $13, $14, $15
            )
            "#,
        )
        .bind(&event.tenant_id)
        .bind(&event.scope_hash)
        .bind(event.entity.entity_type.as_str())
        .bind(&event.entity.entity_key)
        .bind(&event.decision_kind)
        .bind(&event.trigger_rule)
        .bind(&families)
        .bind(&event.domains)
        .bind(event.arrival_to_decision_ms)
        .bind(evidence_json)
        .bind(links_json)
        .bind(&event.source_types)
        .bind(event.event_time)
        .bind(event.arrival_time)
        .bind(event.decided_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Load an entity's persisted state and all of its family observation buckets.
    pub async fn load_entity(
        &self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
    ) -> Result<Option<(EntityFusionState, Vec<FamilyObservationBucket>)>, sqlx::Error> {
        let state_row: Option<StateRow> = sqlx::query_as(
            r#"
            SELECT tenant_id, scope_hash, entity_type, entity_key,
                   families_seen, domains_seen,
                   first_event_time, last_event_time, last_arrival_time,
                   status, linked_case_id, revision,
                   alerted_families, suppressed_families, suppressed_until,
                   wake_count_24h, last_wake_at, session_links,
                   visibility_scope, priority_score
            FROM entity_fusion_state
            WHERE tenant_id = $1
              AND scope_hash = $2
              AND entity_type = $3
              AND entity_key = $4
            "#,
        )
        .bind(tenant_id)
        .bind(scope_hash)
        .bind(entity.entity_type.as_str())
        .bind(&entity.entity_key)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = state_row else {
            return Ok(None);
        };

        let obs_rows: Vec<ObservationRow> = sqlx::query_as(
            r#"
            SELECT family, domain, first_event_time, last_event_time, last_arrival_time,
                   evidence_ids, origin_id, seen_origin_ids, event_time_samples,
                   producer_lineage, observation_count, max_severity,
                   critical_tripwire_approved, sensor_id, source_types, metadata
            FROM entity_fusion_observations
            WHERE tenant_id = $1
              AND scope_hash = $2
              AND entity_type = $3
              AND entity_key = $4
            "#,
        )
        .bind(tenant_id)
        .bind(scope_hash)
        .bind(entity.entity_type.as_str())
        .bind(&entity.entity_key)
        .fetch_all(&self.pool)
        .await?;

        let state = decode_state_row(row);
        let buckets = obs_rows.into_iter().filter_map(decode_obs_row).collect();
        Ok(Some((state, buckets)))
    }

    /// Lightweight primary-key lookup of the current persisted `revision` in
    /// `entity_fusion_state` so `EntityFusionWorker` detects cross-process
    /// mutations (such as `CaseService::update_status` clearing `linked_case_id`
    /// and setting 24h benign suppression via `on_case_closed_or_dismissed`)
    /// before reducing an already-cached entity (R2 P1-1).
    pub async fn load_entity_revision(
        &self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
    ) -> Result<Option<i64>, sqlx::Error> {
        sqlx::query_scalar(
            r#"
            SELECT revision
            FROM entity_fusion_state
            WHERE tenant_id = $1
              AND scope_hash = $2
              AND entity_type = $3
              AND entity_key = $4
            "#,
        )
        .bind(tenant_id)
        .bind(scope_hash)
        .bind(entity.entity_type.as_str())
        .bind(&entity.entity_key)
        .fetch_optional(&self.pool)
        .await
    }

    /// List distinct active tenant IDs tracked in `entity_fusion_state` (for
    /// per-tenant stateful scan-budget accounting and multi-tenant sweeps, R2 P1-2).
    pub async fn list_active_tenants(&self, limit: i64) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar(
            r#"
            SELECT DISTINCT tenant_id
            FROM entity_fusion_state
            ORDER BY tenant_id ASC
            LIMIT $1
            "#,
        )
        .bind(limit.max(1))
        .fetch_all(&self.pool)
        .await
    }

    /// List bounded recent `status = 'armed'` entities awaiting alert/case delivery
    /// retry (ordered highest-priority & freshest first within the last 2 hours so
    /// stale or low-priority rows can NEVER starve a stranded `CriticalTripwire` or
    /// Rule A/B chain, R2 P2-2 + R3 P2-1).
    pub async fn list_pending_armed_entities(
        &self,
        limit: i64,
    ) -> Result<Vec<(String, String, EntityRef)>, sqlx::Error> {
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            r#"
            SELECT tenant_id, scope_hash, entity_type, entity_key
            FROM entity_fusion_state
            WHERE status = 'armed'
              AND last_arrival_time >= NOW() - INTERVAL '2 hours'
            ORDER BY priority_score DESC, last_arrival_time DESC
            LIMIT $1
            "#,
        )
        .bind(limit.max(1))
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .filter_map(|(tenant_id, scope_hash, et, ek)| {
                let entity_type = FusionEntityType::from_str(&et).ok()?;
                Some((
                    tenant_id,
                    scope_hash,
                    EntityRef {
                        entity_type,
                        entity_key: ek,
                    },
                ))
            })
            .collect())
    }

    /// Enforce bounded capacity (`max_rows_per_tenant`, default `50_000`) by
    /// evicting lowest-priority non-armed (`cold`, `warm`, `cooldown`) rows first,
    /// along with their matching observation rows.
    pub async fn evict_excess_tenant_rows(
        &self,
        tenant_id: &str,
        max_rows_per_tenant: Option<i64>,
    ) -> Result<u64, sqlx::Error> {
        let cap = max_rows_per_tenant
            .unwrap_or(DEFAULT_MAX_ENTITIES_PER_TENANT as i64)
            .max(1);
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM entity_fusion_state WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(&self.pool)
        .await?;

        if total <= cap {
            return Ok(0);
        }
        let excess = total - cap;

        let mut tx = self.pool.begin().await?;
        let evicted_keys: Vec<(String, String, String)> = sqlx::query_as(
            r#"
            WITH victims AS (
                SELECT tenant_id, scope_hash, entity_type, entity_key
                FROM entity_fusion_state
                WHERE tenant_id = $1
                  AND status IN ('cold', 'warm', 'cooldown')
                ORDER BY priority_score ASC, last_arrival_time ASC
                LIMIT $2
            ),
            deleted_obs AS (
                DELETE FROM entity_fusion_observations o
                USING victims v
                WHERE o.tenant_id = v.tenant_id
                  AND o.scope_hash = v.scope_hash
                  AND o.entity_type = v.entity_type
                  AND o.entity_key = v.entity_key
            ),
            deleted_state AS (
                DELETE FROM entity_fusion_state s
                USING victims v
                WHERE s.tenant_id = v.tenant_id
                  AND s.scope_hash = v.scope_hash
                  AND s.entity_type = v.entity_type
                  AND s.entity_key = v.entity_key
                RETURNING s.scope_hash, s.entity_type, s.entity_key
            )
            SELECT scope_hash, entity_type, entity_key FROM deleted_state
            "#,
        )
        .bind(tenant_id)
        .bind(excess)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(evicted_keys.len() as u64)
    }

    /// Atomically reserve scan bytes against `fusion_scan_ledger` for `(tenant_id, utc_day)`.
    /// Enforces `<= 128 MiB/run` and shared `<= 288 GiB/day` ceiling across all stateful
    /// 5-minute sensors combined!
    pub async fn try_reserve_stateful_scan_bytes(
        &self,
        tenant_id: &str,
        utc_day: NaiveDate,
        sensor_id: &str,
        requested_bytes: i64,
        max_run_bytes: Option<i64>,
        daily_ceiling_bytes: Option<i64>,
    ) -> Result<ScanBudgetVerdict, sqlx::Error> {
        let run_cap = max_run_bytes
            .unwrap_or(STATEFUL_SENSOR_MAX_BYTES_PER_RUN)
            .min(STATEFUL_SENSOR_MAX_BYTES_PER_RUN)
            .max(1);
        let daily_cap = daily_ceiling_bytes
            .unwrap_or(STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES)
            .min(STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES)
            .max(1);

        if requested_bytes > run_cap {
            return Ok(ScanBudgetVerdict::ExceedsPerRunCap {
                requested_bytes,
                max_run_bytes: run_cap,
            });
        }

        let mut tx = self.pool.begin().await?;
        // Ensure the row exists and acquire row lock for atomic daily ceiling accounting.
        sqlx::query(
            r#"
            INSERT INTO fusion_scan_ledger (tenant_id, utc_day, bytes_scanned, run_count, throttled_runs, last_sensor_id, updated_at)
            VALUES ($1, $2, 0, 0, 0, $3, NOW())
            ON CONFLICT (tenant_id, utc_day) DO NOTHING
            "#,
        )
        .bind(tenant_id)
        .bind(utc_day)
        .bind(sensor_id)
        .execute(&mut *tx)
        .await?;

        let current_bytes: i64 = sqlx::query_scalar(
            "SELECT bytes_scanned FROM fusion_scan_ledger WHERE tenant_id = $1 AND utc_day = $2 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(utc_day)
        .fetch_one(&mut *tx)
        .await?;

        let verdict = check_stateful_scan_budget(current_bytes, requested_bytes, run_cap, daily_cap);
        match verdict {
            ScanBudgetVerdict::Admitted { .. } => {
                sqlx::query(
                    r#"
                    UPDATE fusion_scan_ledger
                    SET bytes_scanned = bytes_scanned + $3,
                        run_count = run_count + 1,
                        last_sensor_id = $4,
                        updated_at = NOW()
                    WHERE tenant_id = $1 AND utc_day = $2
                    "#,
                )
                .bind(tenant_id)
                .bind(utc_day)
                .bind(requested_bytes.max(0))
                .bind(sensor_id)
                .execute(&mut *tx)
                .await?;
            }
            ScanBudgetVerdict::ExceedsDailyCeiling { .. }
            | ScanBudgetVerdict::ExceedsPerRunCap { .. } => {
                sqlx::query(
                    r#"
                    UPDATE fusion_scan_ledger
                    SET throttled_runs = throttled_runs + 1,
                        last_sensor_id = $3,
                        updated_at = NOW()
                    WHERE tenant_id = $1 AND utc_day = $2
                    "#,
                )
                .bind(tenant_id)
                .bind(utc_day)
                .bind(sensor_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(verdict)
    }

    /// Read a durable stream cursor from `fusion_worker_watermarks`.
    pub async fn get_watermark(
        &self,
        stream_key: &str,
    ) -> Result<Option<FusionWatermark>, sqlx::Error> {
        sqlx::query_as(
            "SELECT stream_key, cursor_ts, cursor_seq, cursor_id, updated_at \
             FROM fusion_worker_watermarks WHERE stream_key = $1",
        )
        .bind(stream_key)
        .fetch_optional(&self.pool)
        .await
    }

    /// Advance a durable stream cursor in `fusion_worker_watermarks`.
    pub async fn set_watermark(
        &self,
        stream_key: &str,
        cursor_ts: Option<DateTime<Utc>>,
        cursor_seq: i64,
    ) -> Result<(), sqlx::Error> {
        self.set_watermark_with_id(stream_key, cursor_ts, cursor_seq, "")
            .await
    }

    /// Advance a durable stream cursor with exact `(cursor_ts, cursor_id)` tie-breaker
    /// for ClickHouse polls or monotonic `cursor_seq` for `entity_fusion_inbox` (P1-2).
    pub async fn set_watermark_with_id(
        &self,
        stream_key: &str,
        cursor_ts: Option<DateTime<Utc>>,
        cursor_seq: i64,
        cursor_id: &str,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            INSERT INTO fusion_worker_watermarks (stream_key, cursor_ts, cursor_seq, cursor_id, updated_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (stream_key)
            DO UPDATE SET
                cursor_ts = COALESCE(
                    GREATEST(fusion_worker_watermarks.cursor_ts, EXCLUDED.cursor_ts),
                    EXCLUDED.cursor_ts,
                    fusion_worker_watermarks.cursor_ts
                ),
                cursor_seq = GREATEST(fusion_worker_watermarks.cursor_seq, EXCLUDED.cursor_seq),
                cursor_id = CASE
                    WHEN EXCLUDED.cursor_ts IS NOT NULL
                         AND (fusion_worker_watermarks.cursor_ts IS NULL OR EXCLUDED.cursor_ts > fusion_worker_watermarks.cursor_ts)
                    THEN EXCLUDED.cursor_id
                    WHEN EXCLUDED.cursor_ts IS NOT NULL
                         AND EXCLUDED.cursor_ts = fusion_worker_watermarks.cursor_ts
                         AND EXCLUDED.cursor_id > fusion_worker_watermarks.cursor_id
                    THEN EXCLUDED.cursor_id
                    ELSE fusion_worker_watermarks.cursor_id
                END,
                updated_at = NOW()
            "#,
        )
        .bind(stream_key)
        .bind(cursor_ts)
        .bind(cursor_seq)
        .bind(cursor_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Best-effort append of one normalized signal/finding into `entity_fusion_inbox`.
    pub async fn enqueue_inbox_entry(
        &self,
        entry: &FusionInboxInsert,
    ) -> Result<i64, sqlx::Error> {
        let tenant = if entry.tenant_id.trim().is_empty() {
            "default"
        } else {
            entry.tenant_id.trim()
        };
        sqlx::query_scalar(
            r#"
            INSERT INTO entity_fusion_inbox (
                tenant_id, rule_id, rule_name, sensor_id, producer_lineage,
                event_time, arrival_time, origin_id, evidence_id,
                class_uid, event_code, severity, entity_type, entity_key,
                case_visibility, case_group_ids, origin_source_types, payload_json
            )
            VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9,
                $10, $11, $12, $13, $14,
                $15, $16, $17, $18
            )
            RETURNING id
            "#,
        )
        .bind(tenant)
        .bind(entry.rule_id)
        .bind(&entry.rule_name)
        .bind(entry.sensor_id.as_deref())
        .bind(&entry.producer_lineage)
        .bind(entry.event_time)
        .bind(entry.arrival_time)
        .bind(&entry.origin_id)
        .bind(&entry.evidence_id)
        .bind(entry.class_uid)
        .bind(entry.event_code.as_deref())
        .bind(entry.severity)
        .bind(entry.entity_type.as_deref())
        .bind(entry.entity_key.as_deref())
        .bind(&entry.case_visibility)
        .bind(&entry.case_group_ids)
        .bind(&entry.origin_source_types)
        .bind(&entry.payload_json)
        .fetch_one(&self.pool)
        .await
    }

    /// Best-effort batch append into `entity_fusion_inbox` within one transaction.
    pub async fn enqueue_inbox_batch(
        &self,
        entries: &[FusionInboxInsert],
    ) -> Result<usize, sqlx::Error> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        for entry in entries {
            let tenant = if entry.tenant_id.trim().is_empty() {
                "default"
            } else {
                entry.tenant_id.trim()
            };
            sqlx::query(
                r#"
                INSERT INTO entity_fusion_inbox (
                    tenant_id, rule_id, rule_name, sensor_id, producer_lineage,
                    event_time, arrival_time, origin_id, evidence_id,
                    class_uid, event_code, severity, entity_type, entity_key,
                    case_visibility, case_group_ids, origin_source_types, payload_json
                )
                VALUES (
                    $1, $2, $3, $4, $5,
                    $6, $7, $8, $9,
                    $10, $11, $12, $13, $14,
                    $15, $16, $17, $18
                )
                "#,
            )
            .bind(tenant)
            .bind(entry.rule_id)
            .bind(&entry.rule_name)
            .bind(entry.sensor_id.as_deref())
            .bind(&entry.producer_lineage)
            .bind(entry.event_time)
            .bind(entry.arrival_time)
            .bind(&entry.origin_id)
            .bind(&entry.evidence_id)
            .bind(entry.class_uid)
            .bind(entry.event_code.as_deref())
            .bind(entry.severity)
            .bind(entry.entity_type.as_deref())
            .bind(entry.entity_key.as_deref())
            .bind(&entry.case_visibility)
            .bind(&entry.case_group_ids)
            .bind(&entry.origin_source_types)
            .bind(&entry.payload_json)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(entries.len())
    }

    /// Fetch the next ordered batch of rows from `entity_fusion_inbox` strictly
    /// after monotonic `after_id` (zero timestamp tie-breaker loss, P1-2).
    pub async fn fetch_inbox_after(
        &self,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<FusionInboxRow>, sqlx::Error> {
        sqlx::query_as(
            r#"
            SELECT id, tenant_id, rule_id, rule_name, sensor_id, producer_lineage,
                   event_time, arrival_time, origin_id, evidence_id,
                   class_uid, event_code, severity, entity_type, entity_key,
                   case_visibility, case_group_ids, origin_source_types, payload_json, created_at
            FROM entity_fusion_inbox
            WHERE id > $1
            ORDER BY id ASC
            LIMIT $2
            "#,
        )
        .bind(after_id)
        .bind(limit.max(1))
        .fetch_all(&self.pool)
        .await
    }

    /// Resolve the authoritative [`VisibilityScope`] for `rule_id` by querying
    /// `detection_rules.case_visibility` + `detection_rule_case_groups` (via
    /// open-core-safe `DetectionRuleRepository`), failing CLOSED so a `private`
    /// or `group` rule NEVER downgrades to `public` (P0-4).
    pub async fn resolve_rule_visibility_scope(
        &self,
        rule_id: Uuid,
        source_types: &[String],
    ) -> VisibilityScope {
        let rule_repo = DetectionRuleRepository::new(self.pool.clone());
        let Ok(rule) = rule_repo.find_by_id(rule_id).await else {
            // Fail closed if rule metadata lookup fails: never downgrade to public!
            return VisibilityScope::from_rule_permissions(
                "private",
                Some(rule_id),
                &[],
                source_types,
            );
        };
        let vis = rule.case_visibility.trim().to_ascii_lowercase();
        let group_ids = if vis == "group" {
            match rule_repo.get_case_groups(rule_id).await {
                Ok(groups) => groups.into_iter().map(|g| g.id).collect(),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };
        VisibilityScope::from_rule_permissions(&vis, Some(rule_id), &group_ids, source_types)
    }

    /// Update `entity_fusion_state` when a fusion-linked case is resolved or closed:
    /// - Always clears `linked_case_id = NULL` so future attacks open a fresh case.
    /// - When `is_benign_or_fp == true`, activates 24h family-scoped suppression over
    ///   `alerted_families` (ANY new unreviewed family breaks suppression immediately, P2-2).
    pub async fn on_case_closed_or_dismissed(
        &self,
        case_id: Uuid,
        is_benign_or_fp: bool,
        at: DateTime<Utc>,
    ) -> Result<u64, sqlx::Error> {
        let res = if is_benign_or_fp {
            let until = at + Duration::seconds(BENIGN_SUPPRESSION_DURATION_SECS);
            sqlx::query(
                r#"
                UPDATE entity_fusion_state
                SET linked_case_id = NULL,
                    suppressed_families = alerted_families,
                    suppressed_until = $2,
                    status = 'cooldown',
                    revision = revision + 1,
                    updated_at = NOW()
                WHERE linked_case_id = $1
                "#,
            )
            .bind(case_id)
            .bind(until)
            .execute(&self.pool)
            .await?
        } else {
            sqlx::query(
                r#"
                UPDATE entity_fusion_state
                SET linked_case_id = NULL,
                    status = CASE WHEN status = 'alerted' THEN 'cooldown' ELSE status END,
                    revision = revision + 1,
                    updated_at = NOW()
                WHERE linked_case_id = $1
                "#,
            )
            .bind(case_id)
            .execute(&self.pool)
            .await?
        };
        Ok(res.rows_affected())
    }

    /// List entities across ALL tenants that already have at least 1 evidence clue
    /// (for strictly lazy novelty evaluation — never queries cold entities, R2 P1-3).
    pub async fn list_entities_with_clues(
        &self,
        limit: i64,
    ) -> Result<Vec<(String, String, EntityRef, usize)>, sqlx::Error> {
        let rows: Vec<(String, String, String, String, i32)> = sqlx::query_as(
            r#"
            SELECT tenant_id, scope_hash, entity_type, entity_key,
                   COALESCE(array_length(families_seen, 1), 0) AS clue_count
            FROM entity_fusion_state
            WHERE COALESCE(array_length(families_seen, 1), 0) >= 1
            ORDER BY last_arrival_time DESC
            LIMIT $1
            "#,
        )
        .bind(limit.max(1))
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .filter_map(|(tenant_id, scope_hash, et, ek, cnt)| {
                let entity_type = FusionEntityType::from_str(&et).ok()?;
                Some((
                    tenant_id,
                    scope_hash,
                    EntityRef {
                        entity_type,
                        entity_key: ek,
                    },
                    cnt.max(0) as usize,
                ))
            })
            .collect())
    }

    /// Persist a [`LazyNoveltyOutcome`] onto the most recent observation bucket's
    /// JSONB metadata for `(tenant_id, scope_hash, entity)` so novelty evidence is
    /// durably preserved and attached to downstream fusion cases (R2 P1-3).
    pub async fn persist_entity_novelty_metadata(
        &self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
        family: EvidenceFamily,
        novelty_payload: &serde_json::Value,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            UPDATE entity_fusion_observations
            SET metadata = jsonb_set(
                    COALESCE(metadata, '{}'::jsonb),
                    '{_nano_lazy_novelty}',
                    $6::jsonb,
                    true
                ),
                updated_at = NOW()
            WHERE tenant_id = $1
              AND scope_hash = $2
              AND entity_type = $3
              AND entity_key = $4
              AND family = $5
            "#,
        )
        .bind(tenant_id)
        .bind(scope_hash)
        .bind(entity.entity_type.as_str())
        .bind(&entity.entity_key)
        .bind(family.as_str())
        .bind(novelty_payload)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Bounded retention pruning across auxiliary fusion & storm breaker tables (P2-1):
    /// - `entity_fusion_inbox`: rows older than 24h (and already consumed or older than 48h)
    /// - `entity_fusion_shadow_events`: rows older than 30 days
    /// - `case_storm_breaker_buckets`: rows older than 24h
    /// - `fusion_fleet_sensor_hits`: rows older than 24h
    pub async fn prune_retention(
        &self,
        now: DateTime<Utc>,
    ) -> Result<FusionRetentionPruneStats, sqlx::Error> {
        let inbox_consumed_seq = self
            .get_watermark("entity_fusion_inbox")
            .await
            .ok()
            .flatten()
            .map(|w| w.cursor_seq)
            .unwrap_or(0);
        let cutoff_24h = now - Duration::hours(24);
        let cutoff_48h = now - Duration::hours(48);
        let cutoff_30d = now - Duration::days(30);

        let inbox_deleted = sqlx::query(
            "DELETE FROM entity_fusion_inbox \
             WHERE (id <= $1 AND created_at < $2) OR created_at < $3",
        )
        .bind(inbox_consumed_seq)
        .bind(cutoff_24h)
        .bind(cutoff_48h)
        .execute(&self.pool)
        .await?
        .rows_affected();

        let shadow_deleted = sqlx::query(
            "DELETE FROM entity_fusion_shadow_events WHERE decided_at < $1",
        )
        .bind(cutoff_30d)
        .execute(&self.pool)
        .await?
        .rows_affected();

        let storm_buckets_deleted = sqlx::query(
            "DELETE FROM case_storm_breaker_buckets WHERE updated_at < $1",
        )
        .bind(cutoff_24h)
        .execute(&self.pool)
        .await?
        .rows_affected();

        let fleet_hits_deleted = sqlx::query(
            "DELETE FROM fusion_fleet_sensor_hits WHERE last_hit_at < $1",
        )
        .bind(cutoff_24h)
        .execute(&self.pool)
        .await?
        .rows_affected();

        Ok(FusionRetentionPruneStats {
            inbox_deleted,
            shadow_deleted,
            storm_buckets_deleted,
            fleet_hits_deleted,
        })
    }

    // =========================================================================
    // NAN-6533: Per-Tenant NRT Fusion Settings, Case Timeline, & Candidate Queries
    // =========================================================================

    /// Load per-tenant NRT Entity Fusion & AI Wake settings (`nrt_fusion_settings`).
    /// Falls back cleanly to defaults when the tenant row has not been customized
    /// yet or during rolling N-1 upgrades before migration 467 runs.
    pub async fn get_nrt_settings(
        &self,
        tenant_id: &str,
    ) -> Result<NrtFusionSettings, sqlx::Error> {
        let tenant = normalize_settings_tenant(tenant_id);
        let row_res: Result<Option<NrtSettingsRow>, sqlx::Error> = sqlx::query_as(
            r#"
            SELECT tenant_id, fusion_mode, nrt_ai_enabled, nrt_ai_daily_budget_cents,
                   max_gate_calls_per_day, max_wakes_per_day, max_wakes_per_entity_24h,
                   critical_reserve_pct, blind_audit_sample_pct, updated_at
            FROM nrt_fusion_settings
            WHERE tenant_id = $1
            "#,
        )
        .bind(&tenant)
        .fetch_optional(&self.pool)
        .await;

        match row_res {
            Ok(Some(row)) => Ok(decode_nrt_settings_row(row)),
            // P1-3 (NAN-6312): NEVER fall back to tenant `'default'`'s mutable
            // DB row for another tenant — return immutable GA defaults instead.
            Ok(None) => Ok(NrtFusionSettings::default_for_tenant(&tenant)),
            Err(err) if is_undefined_table_error(&err) => {
                Ok(NrtFusionSettings::default_for_tenant(&tenant))
            }
            Err(err) => Err(err),
        }
    }

    /// Lightweight per-tenant `fusion_mode` lookup for `EntityFusionWorker`'s
    /// short TTL cache. Queries strictly `WHERE tenant_id = $1` (NEVER falling
    /// back to `'default'`'s DB row for another tenant, `NAN-6312`) and returns
    /// `Ok(None)` when the tenant has no customized row yet so the worker uses
    /// immutable GA defaults (`Active`).
    pub async fn get_nrt_fusion_mode(
        &self,
        tenant_id: &str,
    ) -> Result<Option<FusionMode>, sqlx::Error> {
        let tenant = normalize_settings_tenant(tenant_id);
        let mode_res: Result<Option<String>, sqlx::Error> = sqlx::query_scalar(
            r#"
            SELECT fusion_mode
            FROM nrt_fusion_settings
            WHERE tenant_id = $1
            LIMIT 1
            "#,
        )
        .bind(&tenant)
        .fetch_optional(&self.pool)
        .await;

        match mode_res {
            Ok(Some(raw)) => Ok(Some(FusionMode::parse_opt(Some(&raw)))),
            Ok(None) => Ok(None),
            Err(err) if is_undefined_table_error(&err) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Persist updated per-tenant NRT Entity Fusion & AI Wake settings atomically.
    pub async fn upsert_nrt_settings(
        &self,
        settings: &NrtFusionSettings,
        updated_by: Option<Uuid>,
    ) -> Result<NrtFusionSettings, sqlx::Error> {
        let tenant = normalize_settings_tenant(&settings.tenant_id);
        let row: NrtSettingsRow = sqlx::query_as(
            r#"
            INSERT INTO nrt_fusion_settings (
                tenant_id, fusion_mode, nrt_ai_enabled, nrt_ai_daily_budget_cents,
                max_gate_calls_per_day, max_wakes_per_day, max_wakes_per_entity_24h,
                critical_reserve_pct, blind_audit_sample_pct, updated_by, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
            ON CONFLICT (tenant_id) DO UPDATE SET
                fusion_mode = EXCLUDED.fusion_mode,
                nrt_ai_enabled = EXCLUDED.nrt_ai_enabled,
                nrt_ai_daily_budget_cents = EXCLUDED.nrt_ai_daily_budget_cents,
                max_gate_calls_per_day = EXCLUDED.max_gate_calls_per_day,
                max_wakes_per_day = EXCLUDED.max_wakes_per_day,
                max_wakes_per_entity_24h = EXCLUDED.max_wakes_per_entity_24h,
                critical_reserve_pct = EXCLUDED.critical_reserve_pct,
                blind_audit_sample_pct = EXCLUDED.blind_audit_sample_pct,
                updated_by = EXCLUDED.updated_by,
                updated_at = NOW()
            RETURNING tenant_id, fusion_mode, nrt_ai_enabled, nrt_ai_daily_budget_cents,
                      max_gate_calls_per_day, max_wakes_per_day, max_wakes_per_entity_24h,
                      critical_reserve_pct, blind_audit_sample_pct, updated_at
            "#,
        )
        .bind(&tenant)
        .bind(settings.fusion_mode.as_str())
        .bind(settings.nrt_ai_enabled)
        .bind(settings.nrt_ai_daily_budget_cents)
        .bind(settings.max_gate_calls_per_day)
        .bind(settings.max_wakes_per_day)
        .bind(settings.max_wakes_per_entity_24h)
        .bind(settings.critical_reserve_pct)
        .bind(settings.blind_audit_sample_pct)
        .bind(updated_by)
        .fetch_one(&self.pool)
        .await?;
        Ok(decode_nrt_settings_row(row))
    }

    /// Count today's deterministic zero-LLM NRT alerts and shadow-mode `would_alert`
    /// decisions for `(tenant_id, utc_day)` from open-core tables.
    pub async fn get_today_deterministic_stats(
        &self,
        tenant_id: &str,
        utc_day: NaiveDate,
    ) -> Result<NrtDeterministicDailyStats, sqlx::Error> {
        let tenant = normalize_settings_tenant(tenant_id);
        let day_start = utc_day
            .and_hms_opt(0, 0, 0)
            .expect("valid midnight")
            .and_utc();
        let day_end = day_start + Duration::days(1);

        let deterministic_alerts_today: i64 = match sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM entity_fusion_state
            WHERE tenant_id = $1
              AND status = 'alerted'
              AND COALESCE(array_length(alerted_families, 1), 0) > 0
              AND updated_at >= $2
              AND updated_at < $3
            "#,
        )
        .bind(&tenant)
        .bind(day_start)
        .bind(day_end)
        .fetch_one(&self.pool)
        .await
        {
            Ok(c) => c,
            Err(err) if is_undefined_table_error(&err) => 0,
            Err(err) => return Err(err),
        };

        let shadow_would_alerts_today: i64 = match sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM entity_fusion_shadow_events
            WHERE tenant_id = $1
              AND decision_kind = 'would_alert'
              AND decided_at >= $2
              AND decided_at < $3
            "#,
        )
        .bind(&tenant)
        .bind(day_start)
        .bind(day_end)
        .fetch_one(&self.pool)
        .await
        {
            Ok(c) => c,
            Err(err) if is_undefined_table_error(&err) => 0,
            Err(err) => return Err(err),
        };

        Ok(NrtDeterministicDailyStats {
            deterministic_alerts_today,
            shadow_would_alerts_today,
        })
    }

    /// Load all entity fusion states and family observation buckets linked to
    /// `case_id` for the Case Wall Entity Fusion Chain strip (`NAN-6533`).
    pub async fn load_states_for_case(
        &self,
        tenant_id: &str,
        case_id: Uuid,
    ) -> Result<Vec<(EntityFusionState, Vec<FamilyObservationBucket>)>, sqlx::Error> {
        let tenant = normalize_settings_tenant(tenant_id);
        let state_rows: Vec<StateRow> = match sqlx::query_as(
            r#"
            SELECT tenant_id, scope_hash, entity_type, entity_key,
                   families_seen, domains_seen,
                   first_event_time, last_event_time, last_arrival_time,
                   status, linked_case_id, revision,
                   alerted_families, suppressed_families, suppressed_until,
                   wake_count_24h, last_wake_at, session_links,
                   visibility_scope, priority_score
            FROM entity_fusion_state
            WHERE tenant_id = $1
              AND linked_case_id = $2
            ORDER BY priority_score DESC, last_event_time DESC
            LIMIT 20
            "#,
        )
        .bind(&tenant)
        .bind(case_id)
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => rows,
            Err(err) if is_undefined_table_error(&err) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let mut out = Vec::with_capacity(state_rows.len());
        for row in state_rows {
            let state = decode_state_row(row);
            let obs_rows: Vec<ObservationRow> = sqlx::query_as(
                r#"
                SELECT family, domain, first_event_time, last_event_time, last_arrival_time,
                       evidence_ids, origin_id, seen_origin_ids, event_time_samples,
                       producer_lineage, observation_count, max_severity,
                       critical_tripwire_approved, sensor_id, source_types, metadata
                FROM entity_fusion_observations
                WHERE tenant_id = $1
                  AND scope_hash = $2
                  AND entity_type = $3
                  AND entity_key = $4
                ORDER BY first_event_time ASC
                "#,
            )
            .bind(&state.tenant_id)
            .bind(&state.scope_hash)
            .bind(state.entity.entity_type.as_str())
            .bind(&state.entity.entity_key)
            .fetch_all(&self.pool)
            .await?;
            let buckets = obs_rows.into_iter().filter_map(decode_obs_row).collect();
            out.push((state, buckets));
        }
        Ok(out)
    }

    /// List warm `InvestigateOnly` fusion entities (`>= 3` distinct families within
    /// 7 days, not yet alerted/armed) eligible for Tier-1 Decision AI Gate review.
    pub async fn list_investigate_only_entities(
        &self,
        limit: i64,
    ) -> Result<Vec<(EntityFusionState, Vec<FamilyObservationBucket>)>, sqlx::Error> {
        let state_rows: Vec<StateRow> = match sqlx::query_as(
            r#"
            SELECT tenant_id, scope_hash, entity_type, entity_key,
                   families_seen, domains_seen,
                   first_event_time, last_event_time, last_arrival_time,
                   status, linked_case_id, revision,
                   alerted_families, suppressed_families, suppressed_until,
                   wake_count_24h, last_wake_at, session_links,
                   visibility_scope, priority_score
            FROM entity_fusion_state
            WHERE status = 'warm'
              AND linked_case_id IS NULL
              AND COALESCE(array_length(families_seen, 1), 0) >= 3
              AND last_event_time >= NOW() - INTERVAL '7 days'
              AND (suppressed_until IS NULL OR suppressed_until <= NOW())
            ORDER BY priority_score DESC, last_arrival_time DESC
            LIMIT $1
            "#,
        )
        .bind(limit.max(1))
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => rows,
            Err(err) if is_undefined_table_error(&err) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let mut out = Vec::with_capacity(state_rows.len());
        for row in state_rows {
            let state = decode_state_row(row);
            let obs_rows: Vec<ObservationRow> = sqlx::query_as(
                r#"
                SELECT family, domain, first_event_time, last_event_time, last_arrival_time,
                       evidence_ids, origin_id, seen_origin_ids, event_time_samples,
                       producer_lineage, observation_count, max_severity,
                       critical_tripwire_approved, sensor_id, source_types, metadata
                FROM entity_fusion_observations
                WHERE tenant_id = $1
                  AND scope_hash = $2
                  AND entity_type = $3
                  AND entity_key = $4
                ORDER BY first_event_time ASC
                "#,
            )
            .bind(&state.tenant_id)
            .bind(&state.scope_hash)
            .bind(state.entity.entity_type.as_str())
            .bind(&state.entity.entity_key)
            .fetch_all(&self.pool)
            .await?;
            let buckets = obs_rows.into_iter().filter_map(decode_obs_row).collect();
            out.push((state, buckets));
        }
        Ok(out)
    }

    /// List recently `alerted` entities with an already-open `linked_case_id`
    /// eligible for asynchronous Tier-2 `alert_now_enrichment` wakes (NEVER blocks
    /// deterministic alert delivery).
    pub async fn list_recent_alerted_entities(
        &self,
        limit: i64,
    ) -> Result<Vec<(EntityFusionState, Vec<FamilyObservationBucket>)>, sqlx::Error> {
        let state_rows: Vec<StateRow> = match sqlx::query_as(
            r#"
            SELECT tenant_id, scope_hash, entity_type, entity_key,
                   families_seen, domains_seen,
                   first_event_time, last_event_time, last_arrival_time,
                   status, linked_case_id, revision,
                   alerted_families, suppressed_families, suppressed_until,
                   wake_count_24h, last_wake_at, session_links,
                   visibility_scope, priority_score
            FROM entity_fusion_state
            WHERE status = 'alerted'
              AND linked_case_id IS NOT NULL
              AND COALESCE(array_length(alerted_families, 1), 0) > 0
              AND updated_at >= NOW() - INTERVAL '2 hours'
            ORDER BY priority_score DESC, updated_at DESC
            LIMIT $1
            "#,
        )
        .bind(limit.max(1))
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => rows,
            Err(err) if is_undefined_table_error(&err) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let mut out = Vec::with_capacity(state_rows.len());
        for row in state_rows {
            let state = decode_state_row(row);
            let obs_rows: Vec<ObservationRow> = sqlx::query_as(
                r#"
                SELECT family, domain, first_event_time, last_event_time, last_arrival_time,
                       evidence_ids, origin_id, seen_origin_ids, event_time_samples,
                       producer_lineage, observation_count, max_severity,
                       critical_tripwire_approved, sensor_id, source_types, metadata
                FROM entity_fusion_observations
                WHERE tenant_id = $1
                  AND scope_hash = $2
                  AND entity_type = $3
                  AND entity_key = $4
                ORDER BY first_event_time ASC
                "#,
            )
            .bind(&state.tenant_id)
            .bind(&state.scope_hash)
            .bind(state.entity.entity_type.as_str())
            .bind(&state.entity.entity_key)
            .fetch_all(&self.pool)
            .await?;
            let buckets = obs_rows.into_iter().filter_map(decode_obs_row).collect();
            out.push((state, buckets));
        }
        Ok(out)
    }

    /// Link a newly promoted/grouped case ID onto an `entity_fusion_state` row
    /// (used when a `gate_wake` corroborates an `InvestigateOnly` chain and opens
    /// a case via `CaseGroupingHook`).
    pub async fn link_case_to_entity(
        &self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
        case_id: Uuid,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            UPDATE entity_fusion_state
            SET linked_case_id = COALESCE(linked_case_id, $5),
                status = CASE WHEN status IN ('cold', 'warm', 'armed') THEN 'alerted' ELSE status END,
                revision = revision + 1,
                updated_at = NOW()
            WHERE tenant_id = $1
              AND scope_hash = $2
              AND entity_type = $3
              AND entity_key = $4
            "#,
        )
        .bind(tenant_id)
        .bind(scope_hash)
        .bind(entity.entity_type.as_str())
        .bind(&entity.entity_key)
        .bind(case_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[derive(Debug, FromRow)]
struct NrtSettingsRow {
    tenant_id: String,
    fusion_mode: String,
    nrt_ai_enabled: bool,
    nrt_ai_daily_budget_cents: i32,
    max_gate_calls_per_day: i32,
    max_wakes_per_day: i32,
    max_wakes_per_entity_24h: i32,
    critical_reserve_pct: i16,
    blind_audit_sample_pct: i16,
    updated_at: DateTime<Utc>,
}

fn normalize_settings_tenant(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

fn decode_nrt_settings_row(row: NrtSettingsRow) -> NrtFusionSettings {
    NrtFusionSettings {
        tenant_id: row.tenant_id,
        fusion_mode: FusionMode::parse_opt(Some(&row.fusion_mode)),
        nrt_ai_enabled: row.nrt_ai_enabled,
        nrt_ai_daily_budget_cents: row.nrt_ai_daily_budget_cents,
        max_gate_calls_per_day: row.max_gate_calls_per_day,
        max_wakes_per_day: row.max_wakes_per_day,
        max_wakes_per_entity_24h: row.max_wakes_per_entity_24h,
        critical_reserve_pct: row.critical_reserve_pct,
        blind_audit_sample_pct: row.blind_audit_sample_pct,
        updated_at: Some(row.updated_at),
    }
}

fn decode_state_row(row: StateRow) -> EntityFusionState {
    let entity_type =
        FusionEntityType::from_str(&row.entity_type).unwrap_or(FusionEntityType::Device);
    let status = FusionStatus::from_str(&row.status).unwrap_or(FusionStatus::Warm);
    let families_seen: BTreeSet<EvidenceFamily> = row
        .families_seen
        .iter()
        .filter_map(|s| EvidenceFamily::from_str(s).ok())
        .collect();
    let alerted_families: BTreeSet<EvidenceFamily> = row
        .alerted_families
        .iter()
        .filter_map(|s| EvidenceFamily::from_str(s).ok())
        .collect();
    let suppressed_families: BTreeSet<EvidenceFamily> = row
        .suppressed_families
        .iter()
        .filter_map(|s| EvidenceFamily::from_str(s).ok())
        .collect();
    let session_links: Vec<SessionLink> =
        serde_json::from_value(row.session_links).unwrap_or_default();
    let visibility_scope: VisibilityScope =
        serde_json::from_value(row.visibility_scope).unwrap_or_default();

    EntityFusionState {
        tenant_id: row.tenant_id,
        scope_hash: row.scope_hash,
        entity: EntityRef {
            entity_type,
            entity_key: row.entity_key,
        },
        families_seen,
        domains_seen: row.domains_seen.into_iter().collect(),
        first_event_time: row.first_event_time,
        last_event_time: row.last_event_time,
        last_arrival_time: row.last_arrival_time,
        status,
        linked_case_id: row.linked_case_id,
        revision: row.revision,
        alerted_families,
        suppressed_families,
        suppressed_until: row.suppressed_until,
        wake_count_24h: row.wake_count_24h,
        last_wake_at: row.last_wake_at,
        session_links,
        visibility_scope,
        priority_score: row.priority_score,
    }
}

fn decode_obs_row(row: ObservationRow) -> Option<FamilyObservationBucket> {
    let family = EvidenceFamily::from_str(&row.family).ok()?;
    let evidence_ids: Vec<String> = serde_json::from_value(row.evidence_ids).unwrap_or_default();
    let seen_origin_ids: Vec<String> =
        serde_json::from_value(row.seen_origin_ids).unwrap_or_default();
    let event_time_samples: Vec<DateTime<Utc>> =
        serde_json::from_value(row.event_time_samples).unwrap_or_default();

    Some(FamilyObservationBucket {
        family,
        domain: TelemetryDomain::from_label(&row.domain),
        first_event_time: row.first_event_time,
        last_event_time: row.last_event_time,
        last_arrival_time: row.last_arrival_time,
        evidence_ids,
        origin_id: row.origin_id,
        seen_origin_ids,
        event_time_samples,
        producer_lineage: row.producer_lineage,
        observation_count: row.observation_count.max(1) as u64,
        max_severity: row.max_severity.clamp(1, 5) as u8,
        critical_tripwire_approved: row.critical_tripwire_approved,
        sensor_id: row.sensor_id,
        source_types: row.source_types.into_iter().collect(),
        metadata: row.metadata,
    })
}

#[cfg(test)]
mod nrt_settings_isolation_tests {
    /// P1-3 (NAN-6312) & P2-3 structural guard: verify `get_nrt_settings` and
    /// `get_nrt_fusion_mode` NEVER fall back to `'default'`'s mutable DB row for
    /// another tenant, and `get_today_deterministic_stats` filters strictly to
    /// deterministic alerts (`alerted_families` non-empty).
    #[test]
    fn nrt_settings_queries_never_fallback_to_default_tenant_row() {
        let src = include_str!("repository.rs");
        let get_settings_start = src
            .find("pub async fn get_nrt_settings(")
            .expect("get_nrt_settings present");
        let get_mode_start = src
            .find("pub async fn get_nrt_fusion_mode(")
            .expect("get_nrt_fusion_mode present");
        let upsert_start = src
            .find("pub async fn upsert_nrt_settings(")
            .expect("upsert_nrt_settings present");
        let stats_start = src
            .find("pub async fn get_today_deterministic_stats(")
            .expect("get_today_deterministic_stats present");
        let load_case_start = src
            .find("pub async fn load_states_for_case(")
            .expect("load_states_for_case present");

        let get_settings_body = &src[get_settings_start..get_mode_start];
        assert!(
            !get_settings_body.contains("WHERE tenant_id = 'default'"),
            "get_nrt_settings must never read tenant 'default' row for another tenant"
        );

        let get_mode_body = &src[get_mode_start..upsert_start];
        assert!(
            !get_mode_body.contains("IN ($1, 'default')"),
            "get_nrt_fusion_mode must query strictly WHERE tenant_id = $1"
        );
        assert!(get_mode_body.contains("WHERE tenant_id = $1"));

        let stats_body = &src[stats_start..load_case_start];
        assert!(
            stats_body.contains("COALESCE(array_length(alerted_families, 1), 0) > 0"),
            "get_today_deterministic_stats must exclude gate-escalated cases with empty alerted_families"
        );
    }
}

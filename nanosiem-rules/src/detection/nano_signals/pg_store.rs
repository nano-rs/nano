// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL persistence helpers for alerts, `detection_matches` review rows, findings outbox
//! idempotency, alert-hook obligations, Tier-0 reconciliation gaps, and GDPR batch snapshots
//! (NAN-6143).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::{anyhow, Result};
use nanosiem_core::db::pg_text::{pg_safe_str, sanitize_json_for_pg};
use nanosiem_core::db::repository::alerts::{compute_event_hash_of, distinct_source_types_of};
use nanosiem_core::models::{Alert, AlertMode, DetectionRule, NewAlert};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::detection::match_payload::bound_match_events;

use super::evaluator::NanoDetectionAlert;
use super::hooks::{prepare_review_row, PreparedAlertRow, PreparedReviewRow};
use super::scope::severity_label;

/// Max rows per multi-row `INSERT INTO alerts` statement (100 * 7 = 700 bind params, well below PG's 65,535 limit).
pub(crate) const ALERT_BATCH_CHUNK_SIZE: usize = 100;
/// Max rows per multi-row `INSERT INTO detection_matches` statement.
pub(crate) const REVIEW_ROW_BATCH_CHUNK_SIZE: usize = 100;
/// Max Tier-0 durable alerts combined into one atomic PostgreSQL transaction.
pub(crate) const TIER0_TX_ALERT_BATCH_SIZE: usize = 50;
/// Max Tier-0 durable `LiveMatchReady` / `WindowDeduped` signals combined into one PostgreSQL transaction.
pub(crate) const TIER0_TX_NON_ALERT_BATCH_SIZE: usize = 64;
/// Max rows per batched `INSERT INTO nanostore_findings_outbox` `UNNEST` statement.
pub(crate) const OUTBOX_STORE_BATCH_CHUNK_SIZE: usize = 200;

/// Per-tick GDPR generation & active-rule snapshot cache for Tier-0 signal draining
/// (`nano/spool` Wave 2 #2, preserving `P0-09 Part C` linearizability).
///
/// Generations are loaded strictly BEFORE active GDPR rules so the cached rule set is always at
/// least as fresh as the cached generation. Every durable PG commit still verifies
/// `lock_and_verify_tenant_gdpr_generation_in_tx(&mut tx, tenant, expected_gen)` under `FOR SHARE`
/// inside PostgreSQL, so any concurrent mid-batch erasure aborts the tx, invalidates this cache,
/// and retries cleanly on the next tick.
#[derive(Debug, Default)]
pub(crate) struct GdprBatchCache {
    pub(crate) snapshot_loaded: bool,
    pub(crate) attempted_load: bool,
    pub(crate) gens: HashMap<String, i64>,
    pub(crate) rules_by_tenant:
        HashMap<String, Vec<nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule>>,
}

impl GdprBatchCache {
    pub(crate) async fn ensure_snapshot_loaded(&mut self, pool: &PgPool) {
        if self.attempted_load {
            return;
        }
        self.attempted_load = true;
        // Strict ordering: read generations FIRST, then load active rules SECOND so rules are
        // guaranteed to include every erasure committed at or before the observed generation.
        if let Ok(gens_map) =
            nanosiem_core::gdpr::nanostore_jobs::load_all_tenant_gdpr_generations(pool).await
        {
            if let Ok(rules_vec) =
                nanosiem_core::gdpr::nanostore_jobs::load_active_gdpr_job_rules(pool, None, 900)
                    .await
            {
                self.gens = gens_map;
                self.rules_by_tenant.clear();
                for r in rules_vec {
                    self.rules_by_tenant
                        .entry(r.tenant_id.clone())
                        .or_default()
                        .push(r);
                }
                self.snapshot_loaded = true;
            }
        }
    }

    pub(crate) fn invalidate(&mut self) {
        self.snapshot_loaded = false;
        self.attempted_load = false;
        self.gens.clear();
        self.rules_by_tenant.clear();
    }
}

pub(crate) fn is_pool_or_io_error(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::Io(_)
            | sqlx::Error::WorkerCrashed
    )
}

pub(crate) fn is_anyhow_pool_or_io_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<sqlx::Error>().is_some_and(is_pool_or_io_error))
}

/// Load the global `risk_weight` multiplier from PostgreSQL `system_settings` (default `1.0`).
pub async fn load_global_risk_weight(pool: &PgPool) -> f64 {
    try_load_global_risk_weight(pool).await.unwrap_or(1.0)
}

/// [`load_global_risk_weight`], `None` when it could not be read.
pub(crate) async fn try_load_global_risk_weight(pool: &PgPool) -> Option<f64> {
    match sqlx::query_scalar::<_, f64>(
        "SELECT COALESCE(risk_weight, 1.0)::float8 FROM system_settings WHERE id = 'default'",
    )
    .fetch_optional(pool)
    .await
    {
        Ok(weight) => Some(weight.map_or(1.0, |w| w.clamp(0.0, 1.0))),
        Err(err) => {
            tracing::debug!(error = %err, "Could not load system_settings.risk_weight; keeping the last known or default value");
            None
        }
    }
}

fn build_batch_review_rows_insert(
    rows: &[PreparedReviewRow],
) -> sqlx::QueryBuilder<sqlx::Postgres> {
    let mut qb = sqlx::QueryBuilder::new(
        "INSERT INTO detection_matches \
         (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types) ",
    );
    qb.push_values(rows, |mut b, row| {
        b.push_bind(row.rule_id)
            .push_bind(&row.rule_name)
            .push_bind(row.severity_str)
            .push_bind(&row.matched_events)
            .push_bind(row.event_count)
            .push_bind(&row.event_hash)
            .push_bind(&row.source_types);
    });
    qb.push(" ON CONFLICT (rule_id, event_hash) DO NOTHING");
    qb
}

/// Store each match of a scheduled rule in live mode once, under the key its alert would have, and
/// return the indexes of the new ones (NAN-6345). A live rule has no row in `alerts`, so without
/// this its findings and counts repeat in every run that reads the same window.
pub(crate) async fn claim_live_matches(
    pool: &PgPool,
    matches: &[(usize, &DetectionRule, &NanoDetectionAlert)],
) -> Result<HashSet<usize>, sqlx::Error> {
    let mut rows: Vec<PreparedReviewRow> = Vec::with_capacity(matches.len());
    let mut by_key: HashMap<(Uuid, &str), usize> = HashMap::with_capacity(matches.len());
    let mut new: HashSet<usize> = HashSet::new();
    for (idx, rule, alert) in matches {
        let Value::Array(events) = alert.to_matched_events_json() else { continue };
        let Some(mut row) = prepare_review_row(rule, &events) else {
            // Nothing to store it with: count it as new.
            new.insert(*idx);
            continue;
        };
        row.event_hash = alert.dedup_hash.clone();
        row.event_count = i32::try_from(alert.match_count.max(1)).unwrap_or(i32::MAX);
        if by_key.insert((rule.id, alert.dedup_hash.as_str()), *idx).is_none() {
            rows.push(row);
        }
    }
    for chunk in rows.chunks(REVIEW_ROW_BATCH_CHUNK_SIZE) {
        let mut qb = build_batch_review_rows_insert(chunk);
        qb.push(" RETURNING rule_id, event_hash");
        let stored: Vec<(Uuid, String)> = qb.build_query_as().fetch_all(pool).await?;
        new.extend(stored.iter().filter_map(|(rule, key)| by_key.get(&(*rule, key.as_str()))));
    }
    Ok(new)
}

pub(crate) async fn flush_review_rows(pool: &PgPool, rows: Vec<(DetectionRule, Vec<Value>)>) {
    if rows.is_empty() {
        return;
    }
    let mut prepared: Vec<PreparedReviewRow> = Vec::with_capacity(rows.len());
    let mut seen: HashSet<(Uuid, String)> = HashSet::with_capacity(rows.len());
    for (rule, events) in &rows {
        if let Some(item) = prepare_review_row(rule, events) {
            if seen.insert((item.rule_id, item.event_hash.clone())) {
                prepared.push(item);
            }
        }
    }
    if prepared.is_empty() {
        return;
    }

    for chunk in prepared.chunks(REVIEW_ROW_BATCH_CHUNK_SIZE) {
        let mut qb = build_batch_review_rows_insert(chunk);
        match qb.build().execute(pool).await {
            Ok(_) => {}
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
            {
                tracing::debug!(
                    "detection_matches table absent (42P01); skipping review row batch persistence"
                );
                return;
            }
            Err(err) if is_pool_or_io_error(&err) => {
                tracing::warn!(
                    count = chunk.len(),
                    error = %err,
                    "Transient PostgreSQL error flushing detection_matches review batch"
                );
                return;
            }
            Err(_) => {
                // Fall back to per-row insert so one bad row never drops sibling review rows.
                for item in chunk {
                    if let Err(err) = sqlx::query(
                        r#"
                        INSERT INTO detection_matches
                            (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types)
                        VALUES ($1, $2, $3, $4, $5, $6, $7)
                        ON CONFLICT (rule_id, event_hash) DO NOTHING
                        "#,
                    )
                    .bind(item.rule_id)
                    .bind(&item.rule_name)
                    .bind(item.severity_str)
                    .bind(&item.matched_events)
                    .bind(item.event_count)
                    .bind(&item.event_hash)
                    .bind(&item.source_types)
                    .execute(pool)
                    .await
                    {
                        tracing::warn!(
                            rule_id = %item.rule_id,
                            error = %err,
                            "Failed to persist nanostore detection_matches review row"
                        );
                    }
                }
            }
        }
    }
}

/// Atomically upsert a pending Tier-0 gap inside an active PostgreSQL transaction (`P1-06`),
/// bumping monotonic `generation` and clearing any bounded `gap_end_ms`, with an N-1 SAVEPOINT
/// fallback when pre-migration-427 schemas lack `gap_end_ms` / `generation`.
pub(crate) async fn upsert_tier0_gap_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    gap_start_ms: i64,
    reason: &str,
) -> Result<()> {
    sqlx::query("SAVEPOINT sp_upsert_tier0_gap")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow!("create savepoint for tier0 gap upsert: {e}"))?;
    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_tier0_reconcile_gaps
            (id, gap_start_ms, gap_end_ms, reason, generation, detected_at, reconciled_at)
        VALUES ('default', $1, NULL, $2, 1, NOW(), NULL)
        ON CONFLICT (id) DO UPDATE SET
            gap_start_ms = CASE
                WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL
                THEN LEAST(nanostore_tier0_reconcile_gaps.gap_start_ms, EXCLUDED.gap_start_ms)
                ELSE EXCLUDED.gap_start_ms
            END,
            gap_end_ms = NULL,
            generation = nanostore_tier0_reconcile_gaps.generation + 1,
            reason = CASE
                WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL
                     AND position(EXCLUDED.reason in nanostore_tier0_reconcile_gaps.reason) = 0
                THEN left(nanostore_tier0_reconcile_gaps.reason || ',' || EXCLUDED.reason, 512)
                ELSE EXCLUDED.reason
            END,
            detected_at = NOW(),
            reconciled_at = NULL
        "#,
    )
    .bind(gap_start_ms)
    .bind(reason)
    .execute(&mut **tx)
    .await;
    match res {
        Ok(_) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_upsert_tier0_gap")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
        {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_upsert_tier0_gap")
                .execute(&mut **tx)
                .await
                .map_err(|e| anyhow!("rollback savepoint for legacy tier0 gap upsert: {e}"))?;
            sqlx::query(
                r#"
                INSERT INTO nanostore_tier0_reconcile_gaps
                    (id, gap_start_ms, reason, detected_at, reconciled_at)
                VALUES ('default', $1, $2, NOW(), NULL)
                ON CONFLICT (id) DO UPDATE SET
                    gap_start_ms = CASE
                        WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL
                        THEN LEAST(nanostore_tier0_reconcile_gaps.gap_start_ms, EXCLUDED.gap_start_ms)
                        ELSE EXCLUDED.gap_start_ms
                    END,
                    reason = CASE
                        WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL
                             AND position(EXCLUDED.reason in nanostore_tier0_reconcile_gaps.reason) = 0
                        THEN left(nanostore_tier0_reconcile_gaps.reason || ',' || EXCLUDED.reason, 512)
                        ELSE EXCLUDED.reason
                    END,
                    detected_at = NOW(),
                    reconciled_at = NULL
                "#,
            )
            .bind(gap_start_ms)
            .bind(reason)
            .execute(&mut **tx)
            .await
            .map_err(|e| anyhow!("legacy upsert_tier0_gap_in_tx failed: {e}"))?;
            Ok(())
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_upsert_tier0_gap")
                .execute(&mut **tx)
                .await;
            Err(anyhow!("upsert_tier0_gap_in_tx failed: {err}"))
        }
    }
}

fn build_batch_alerts_insert(
    rows: &[&PreparedAlertRow],
) -> sqlx::QueryBuilder<sqlx::Postgres> {
    let mut qb = sqlx::QueryBuilder::new(
        "INSERT INTO alerts \
         (rule_id, severity, matched_events, event_hash, kind, source_id, matched_event_count, source_types) ",
    );
    qb.push_values(rows, |mut b, row| {
        b.push_bind(row.rule_id)
            .push_bind(row.severity)
            .push_bind(&row.matched_events)
            .push_bind(&row.event_hash)
            .push_bind("detection")
            .push_bind(&row.source_id)
            .push_bind(row.match_count_col)
            .push_bind(&row.source_types);
    });
    qb.push(
        " ON CONFLICT (rule_id, event_hash) WHERE event_hash IS NOT NULL DO NOTHING RETURNING *",
    );
    qb
}

pub(crate) async fn batch_insert_alerts_on_pool(
    pool: &PgPool,
    rows: &[&PreparedAlertRow],
) -> std::result::Result<Vec<Alert>, sqlx::Error> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut qb = build_batch_alerts_insert(rows);
    qb.build_query_as::<Alert>().fetch_all(pool).await
}

pub(crate) async fn batch_insert_alerts_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rows: &[PreparedAlertRow],
) -> std::result::Result<Vec<Alert>, sqlx::Error> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let refs: Vec<&PreparedAlertRow> = rows.iter().collect();
    let mut qb = build_batch_alerts_insert(&refs);
    qb.build_query_as::<Alert>().fetch_all(&mut **tx).await
}

/// Batch-persist `detection_matches` review rows inside an active transaction (tolerating `42P01`
/// via SAVEPOINT just like [`persist_review_row_durable_in_tx`]).
pub(crate) async fn batch_persist_review_rows_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    items: &[(&DetectionRule, &[Value])],
) -> Result<()> {
    let mut prepared: Vec<PreparedReviewRow> = Vec::new();
    let mut seen: HashSet<(Uuid, String)> = HashSet::new();
    for &(rule, events) in items {
        if events.is_empty() {
            continue;
        }
        match rule.alert_mode {
            AlertMode::Grouped => {
                if let Some(row) = prepare_review_row(rule, events) {
                    if seen.insert((row.rule_id, row.event_hash.clone())) {
                        prepared.push(row);
                    }
                }
            }
            AlertMode::PerEvent => {
                for ev in events {
                    if let Some(row) = prepare_review_row(rule, std::slice::from_ref(ev)) {
                        if seen.insert((row.rule_id, row.event_hash.clone())) {
                            prepared.push(row);
                        }
                    }
                }
            }
        }
    }
    if prepared.is_empty() {
        return Ok(());
    }

    for chunk in prepared.chunks(REVIEW_ROW_BATCH_CHUNK_SIZE) {
        sqlx::query("SAVEPOINT sp_review_rows_batch")
            .execute(&mut **tx)
            .await
            .map_err(|e| anyhow::Error::new(e).context("savepoint for review rows batch"))?;
        let mut qb = build_batch_review_rows_insert(chunk);
        match qb.build().execute(&mut **tx).await {
            Ok(_) => {
                let _ = sqlx::query("RELEASE SAVEPOINT sp_review_rows_batch")
                    .execute(&mut **tx)
                    .await;
            }
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
            {
                let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_review_rows_batch")
                    .execute(&mut **tx)
                    .await;
                return Ok(());
            }
            Err(err) => {
                let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_review_rows_batch")
                    .execute(&mut **tx)
                    .await;
                return Err(
                    anyhow::Error::new(err).context("batch_persist_review_rows_in_tx failed")
                );
            }
        }
    }
    Ok(())
}

/// Batch-persist uniquely-keyed class 2004 findings into `nanostore_findings_outbox` inside an
/// active transaction (`NEW-P1-04`, `P1-05`), acquiring sorted `pg_advisory_xact_lock`s in ONE
/// query and checking `nanostore_findings_delivery_receipts` in ONE `UNNEST` insert (falling back
/// to per-item `persist_finding_outbox_idempotent_in_tx` on N-1 pre-migration-427 schemas).
pub(crate) async fn batch_persist_findings_outbox_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    items: &[(Option<String>, Value, String, Option<Uuid>)],
) -> Result<bool> {
    if items.is_empty() {
        return Ok(false);
    }

    let mut deduped: BTreeMap<String, (Option<String>, Value, Option<Uuid>)> = BTreeMap::new();
    for (tenant_hdr, finding, dedup_key, alert_id) in items {
        deduped.entry(dedup_key.clone()).or_insert_with(|| {
            let mut safe = finding.clone();
            sanitize_json_for_pg(&mut safe);
            (tenant_hdr.clone(), safe, *alert_id)
        });
    }

    let mut keys: Vec<String> = Vec::with_capacity(deduped.len());
    let mut tenants: Vec<Option<String>> = Vec::with_capacity(deduped.len());
    let mut findings: Vec<Value> = Vec::with_capacity(deduped.len());
    let mut alert_ids: Vec<Option<Uuid>> = Vec::with_capacity(deduped.len());
    for (k, (t, f, a)) in deduped {
        keys.push(k);
        tenants.push(t);
        findings.push(f);
        alert_ids.push(a);
    }

    // Materialize and sort by the exact `bigint` advisory lock key (matching
    // `delete_findings_outbox_on` lock order) so PostgreSQL evaluates `ORDER BY` strictly BEFORE
    // acquiring `pg_advisory_xact_lock` (`Wave 2 P1 #5`).
    sqlx::query(
        "WITH ordered AS MATERIALIZED ( \
             SELECT DISTINCT hashtextextended(k, 1312902735) AS lock_key \
             FROM UNNEST($1::text[]) AS k \
             ORDER BY lock_key \
         ) \
         SELECT pg_advisory_xact_lock(lock_key) FROM ordered",
    )
    .bind(&keys)
    .execute(&mut **tx)
    .await
    .map_err(|e| anyhow::Error::new(e).context("batch lock dedup_keys for finding outbox insert"))?;

    sqlx::query("SAVEPOINT sp_finding_outbox_batch")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow::Error::new(e).context("savepoint for finding outbox batch"))?;

    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id)
        SELECT v.tenant_hdr, v.finding, v.dedup_key, v.alert_id
        FROM UNNEST($1::text[], $2::jsonb[], $3::text[], $4::uuid[])
             AS v(tenant_hdr, finding, dedup_key, alert_id)
        WHERE NOT EXISTS (
            SELECT 1 FROM nanostore_findings_delivery_receipts r
            WHERE r.dedup_key = v.dedup_key
        )
        ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
        "#,
    )
    .bind(&tenants)
    .bind(&findings)
    .bind(&keys)
    .bind(&alert_ids)
    .execute(&mut **tx)
    .await;

    match res {
        Ok(done) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_finding_outbox_batch")
                .execute(&mut **tx)
                .await;
            Ok(done.rows_affected() > 0)
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err)
                || nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
        {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_batch")
                .execute(&mut **tx)
                .await
                .map_err(|e| {
                    anyhow::Error::new(e).context("rollback savepoint sp_finding_outbox_batch")
                })?;
            let mut any_inserted = false;
            for (((t, f), k), a) in tenants
                .iter()
                .zip(findings.iter())
                .zip(keys.iter())
                .zip(alert_ids.iter())
            {
                if persist_finding_outbox_idempotent_in_tx(tx, t.as_deref(), f, k, *a).await? {
                    any_inserted = true;
                }
            }
            Ok(any_inserted)
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_batch")
                .execute(&mut **tx)
                .await;
            Err(anyhow::Error::new(err).context("batch_persist_findings_outbox_in_tx failed"))
        }
    }
}

/// Batch-record durable post-alert hook obligations inside an active transaction (`NEW-P1-06`),
/// tolerating missing `nanostore_alert_hook_outbox` (`42P01`) via SAVEPOINT.
pub(crate) async fn batch_record_alert_hook_obligations_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    pairs: &[(Uuid, Uuid)],
) -> Result<()> {
    if pairs.is_empty() {
        return Ok(());
    }
    let alert_ids: Vec<Uuid> = pairs.iter().map(|(a, _)| *a).collect();
    let rule_ids: Vec<Uuid> = pairs.iter().map(|(_, r)| *r).collect();

    sqlx::query("SAVEPOINT sp_alert_hook_outbox_batch")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow::Error::new(e).context("savepoint for alert hook outbox batch"))?;
    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_alert_hook_outbox (alert_id, rule_id)
        SELECT v.alert_id, v.rule_id
        FROM UNNEST($1::uuid[], $2::uuid[]) AS v(alert_id, rule_id)
        ON CONFLICT (alert_id) DO NOTHING
        "#,
    )
    .bind(&alert_ids)
    .bind(&rule_ids)
    .execute(&mut **tx)
    .await;
    match res {
        Ok(_) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_alert_hook_outbox_batch")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
        {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_alert_hook_outbox_batch")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_alert_hook_outbox_batch")
                .execute(&mut **tx)
                .await;
            Err(
                anyhow::Error::new(err)
                    .context("batch_record_alert_hook_obligations_in_tx failed"),
            )
        }
    }
}

/// Batch-load detection rules by UUIDs in a single query (`WHERE id = ANY($1)`).
pub(crate) async fn batch_preload_rules(
    pool: &PgPool,
    missing_uuids: &[Uuid],
) -> std::result::Result<HashMap<Uuid, DetectionRule>, sqlx::Error> {
    if missing_uuids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query_as::<_, DetectionRule>(
        "SELECT * FROM detection_rules WHERE id = ANY($1)",
    )
    .bind(missing_uuids)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r)).collect())
}

/// Insert a detection alert atomically inside an active PostgreSQL transaction (`P0-09`, `P1-05`).
/// Returns `Ok(Ok(alert))` on fresh insert, `Ok(Err((rule_id, event_hash)))` on dedup conflict,
/// or `Err` on DB error.
pub(crate) async fn insert_alert_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    alert: &NewAlert,
) -> Result<std::result::Result<Alert, (Uuid, String)>> {
    let mut matched_events = alert.matched_events.clone();
    sanitize_json_for_pg(&mut matched_events);
    let events_slice: Vec<Value> = match &matched_events {
        Value::Array(arr) => arr.clone(),
        other => vec![other.clone()],
    };
    let source_types: Vec<String> = distinct_source_types_of(&events_slice)
        .into_iter()
        .map(|s| pg_safe_str(&s).into_owned())
        .collect();
    let event_hash = alert
        .event_hash
        .clone()
        .unwrap_or_else(|| compute_event_hash_of(&events_slice));
    let match_count_col: Option<i32> = alert
        .match_count
        .map(|c| i32::try_from(c).unwrap_or(i32::MAX));
    let source_id = alert.rule_id.to_string();

    let res = sqlx::query_as::<_, Alert>(
        r#"
        INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind, source_id, matched_event_count, source_types)
        VALUES ($1, $2, $3, $4, 'detection', $5, $6, $7)
        ON CONFLICT (rule_id, event_hash) WHERE event_hash IS NOT NULL DO NOTHING
        RETURNING *
        "#,
    )
    .bind(alert.rule_id)
    .bind(alert.severity)
    .bind(&matched_events)
    .bind(&event_hash)
    .bind(&source_id)
    .bind(match_count_col)
    .bind(&source_types)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| anyhow::Error::new(e).context("insert_alert_in_tx failed"))?;

    match res {
        Some(created) => Ok(Ok(created)),
        None => Ok(Err((alert.rule_id, event_hash))),
    }
}

/// Look up an existing [`Alert`] by `(rule_id, event_hash)` inside an active transaction (`P1-05`,
/// `NEW-P1-06`).
pub(crate) async fn lookup_existing_alert_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rule_id: Uuid,
    event_hash: &str,
) -> Result<Option<Alert>> {
    sqlx::query_as::<_, Alert>(
        "SELECT * FROM alerts WHERE rule_id = $1 AND event_hash = $2 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(rule_id)
    .bind(event_hash)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| anyhow!("lookup_existing_alert_in_tx failed: {e}"))
}

pub(crate) async fn lookup_existing_alert(
    pool: &PgPool,
    rule_id: Uuid,
    event_hash: &str,
) -> Result<Option<Alert>> {
    sqlx::query_as::<_, Alert>(
        "SELECT * FROM alerts WHERE rule_id = $1 AND event_hash = $2 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(rule_id)
    .bind(event_hash)
    .fetch_optional(pool)
    .await
    .map_err(|e| anyhow!("lookup_existing_alert failed: {e}"))
}

/// [`lookup_existing_alert`] for many `(rule_id, event_hash)` pairs in one query (NAN-6181).
pub(crate) async fn lookup_existing_alerts(
    pool: &PgPool,
    keys: &BTreeSet<(Uuid, &str)>,
) -> Result<HashMap<(Uuid, String), Alert>> {
    if keys.is_empty() {
        return Ok(HashMap::new());
    }
    let (rule_ids, hashes): (Vec<Uuid>, Vec<&str>) = keys.iter().copied().unzip();
    let alerts = sqlx::query_as::<_, Alert>(
        "SELECT DISTINCT ON (a.rule_id, a.event_hash) a.* \
         FROM UNNEST($1::uuid[], $2::text[]) AS k(rule_id, event_hash) \
         JOIN alerts a ON a.rule_id = k.rule_id AND a.event_hash = k.event_hash \
         ORDER BY a.rule_id, a.event_hash, a.created_at DESC",
    )
    .bind(&rule_ids)
    .bind(&hashes)
    .fetch_all(pool)
    .await
    .map_err(|e| anyhow!("lookup_existing_alerts failed: {e}"))?;
    Ok(alerts
        .into_iter()
        .filter_map(|a| Some(((a.rule_id?, a.event_hash.clone()?), a)))
        .collect())
}

/// Idempotently enqueue a uniquely-keyed class 2004 finding inside an active transaction
/// (`NEW-P1-04`, `P1-05`), checking BOTH `nanostore_findings_delivery_receipts` and
/// `nanostore_findings_outbox` under a transaction-scoped advisory lock on `dedup_key`!
pub(crate) async fn persist_finding_outbox_idempotent_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_hdr: Option<&str>,
    finding: &Value,
    dedup_key: &str,
    alert_id: Option<Uuid>,
) -> Result<bool> {
    let mut safe_finding = finding.clone();
    sanitize_json_for_pg(&mut safe_finding);

    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1312902735))")
        .bind(dedup_key)
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow!("lock dedup_key for finding outbox insert: {e}"))?;

    sqlx::query("SAVEPOINT sp_finding_outbox_insert")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow!("savepoint for finding outbox insert: {e}"))?;

    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id)
        SELECT $1, $2, $3, $4
        WHERE NOT EXISTS (
            SELECT 1 FROM nanostore_findings_delivery_receipts WHERE dedup_key = $3
        )
        ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
        "#,
    )
    .bind(tenant_hdr)
    .bind(&safe_finding)
    .bind(dedup_key)
    .bind(alert_id)
    .execute(&mut **tx)
    .await;

    match res {
        Ok(done) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_finding_outbox_insert")
                .execute(&mut **tx)
                .await;
            Ok(done.rows_affected() > 0)
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
        {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                .execute(&mut **tx)
                .await
                .map_err(|e| anyhow!("rollback savepoint sp_finding_outbox_insert: {e}"))?;
            let fallback_keyed = sqlx::query(
                r#"
                INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id)
                VALUES ($1, $2, $3, $4)
                ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
                "#,
            )
            .bind(tenant_hdr)
            .bind(&safe_finding)
            .bind(dedup_key)
            .bind(alert_id)
            .execute(&mut **tx)
            .await;
            match fallback_keyed {
                Ok(done) => {
                    let _ = sqlx::query("RELEASE SAVEPOINT sp_finding_outbox_insert")
                        .execute(&mut **tx)
                        .await;
                    Ok(done.rows_affected() > 0)
                }
                Err(col_err)
                    if nanosiem_core::nanostore_control_plane::is_undefined_column_error(
                        &col_err,
                    ) =>
                {
                    sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| anyhow!("rollback savepoint sp_finding_outbox_insert: {e}"))?;
                    sqlx::query(
                        "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding) VALUES ($1, $2)",
                    )
                    .bind(tenant_hdr)
                    .bind(&safe_finding)
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| anyhow!("legacy findings outbox insert failed: {e}"))?;
                    Ok(true)
                }
                Err(other) => {
                    let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                        .execute(&mut **tx)
                        .await;
                    Err(anyhow!(
                        "persist_finding_outbox_idempotent_in_tx fallback failed: {other}"
                    ))
                }
            }
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
        {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                .execute(&mut **tx)
                .await
                .map_err(|e| anyhow!("rollback savepoint sp_finding_outbox_insert: {e}"))?;
            sqlx::query(
                "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding) VALUES ($1, $2)",
            )
            .bind(tenant_hdr)
            .bind(&safe_finding)
            .execute(&mut **tx)
            .await
            .map_err(|e| anyhow!("legacy findings outbox insert failed: {e}"))?;
            Ok(true)
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                .execute(&mut **tx)
                .await;
            Err(anyhow!(
                "persist_finding_outbox_idempotent_in_tx failed: {err}"
            ))
        }
    }
}

/// Record a durable post-alert hook obligation inside the alert transaction (`NEW-P1-06`).
/// Tolerates missing `nanostore_alert_hook_outbox` (`42P01`) on N-1 pre-migration-427 schemas
/// via SAVEPOINT.
pub(crate) async fn record_alert_hook_obligation_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    alert_id: Uuid,
    rule_id: Uuid,
) -> Result<()> {
    sqlx::query("SAVEPOINT sp_alert_hook_outbox")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow!("savepoint for alert hook outbox: {e}"))?;
    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_alert_hook_outbox (alert_id, rule_id)
        VALUES ($1, $2)
        ON CONFLICT (alert_id) DO NOTHING
        "#,
    )
    .bind(alert_id)
    .bind(rule_id)
    .execute(&mut **tx)
    .await;
    match res {
        Ok(_) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_alert_hook_outbox")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
        {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_alert_hook_outbox")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_alert_hook_outbox")
                .execute(&mut **tx)
                .await;
            Err(anyhow!("record_alert_hook_obligation_in_tx failed: {err}"))
        }
    }
}

/// Persist `detection_matches` review row(s) durably inside an active PostgreSQL transaction
/// (`P1-05`, `P0-09`). Uses a SAVEPOINT to tolerate missing `detection_matches` (`42P01`) on
/// minimal schemas while propagating real DB errors so the caller rolls back and retries!
pub(crate) async fn persist_review_row_durable_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rule: &DetectionRule,
    events: &[Value],
) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let chunks: Vec<&[Value]> = match rule.alert_mode {
        AlertMode::Grouped => vec![events],
        AlertMode::PerEvent => events.iter().map(std::slice::from_ref).collect(),
    };
    for slice in chunks {
        sqlx::query("SAVEPOINT sp_review_row")
            .execute(&mut **tx)
            .await
            .map_err(|e| anyhow!("savepoint for review row: {e}"))?;
        let event_count = i32::try_from(slice.len()).unwrap_or(i32::MAX);
        let severity_str = severity_label(rule.severity);
        let bounded = bound_match_events(slice);
        let mut matched_events = Value::Array(bounded.events);
        sanitize_json_for_pg(&mut matched_events);
        let source_types: Vec<String> = distinct_source_types_of(slice)
            .into_iter()
            .map(|st| pg_safe_str(&st).into_owned())
            .collect();
        let event_hash = compute_event_hash_of(slice);

        let res = sqlx::query(
            r#"
            INSERT INTO detection_matches
                (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (rule_id, event_hash) DO NOTHING
            "#,
        )
        .bind(rule.id)
        .bind(&rule.name)
        .bind(severity_str)
        .bind(matched_events)
        .bind(event_count)
        .bind(event_hash)
        .bind(source_types)
        .execute(&mut **tx)
        .await;

        match res {
            Ok(_) => {
                let _ = sqlx::query("RELEASE SAVEPOINT sp_review_row")
                    .execute(&mut **tx)
                    .await;
            }
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
            {
                let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_review_row")
                    .execute(&mut **tx)
                    .await;
                tracing::debug!(
                    rule_id = %rule.id,
                    "detection_matches table absent (42P01); skipping review row persistence"
                );
                return Ok(());
            }
            Err(err) => {
                let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_review_row")
                    .execute(&mut **tx)
                    .await;
                return Err(anyhow!("persist_review_row_durable_in_tx failed: {err}"));
            }
        }
    }
    Ok(())
}

async fn store_nano_detection_match_sqlx(
    pool: &PgPool,
    rule: &DetectionRule,
    events: &[Value],
) -> std::result::Result<(), sqlx::Error> {
    if events.is_empty() {
        return Ok(());
    }
    let event_count = i32::try_from(events.len()).unwrap_or(i32::MAX);
    let severity_str = severity_label(rule.severity);
    let bounded = bound_match_events(events);
    let mut matched_events = Value::Array(bounded.events);
    sanitize_json_for_pg(&mut matched_events);

    let source_types: Vec<String> = distinct_source_types_of(events)
        .into_iter()
        .map(|st| pg_safe_str(&st).into_owned())
        .collect();
    let event_hash = compute_event_hash_of(events);

    sqlx::query(
        r#"
        INSERT INTO detection_matches
            (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (rule_id, event_hash) DO NOTHING
        "#,
    )
    .bind(rule.id)
    .bind(&rule.name)
    .bind(severity_str)
    .bind(matched_events)
    .bind(event_count)
    .bind(event_hash)
    .bind(source_types)
    .execute(pool)
    .await?;
    Ok(())
}

/// Persist a bounded, U+0000-sanitized, RBAC-`source_types`-stamped `detection_matches` row
/// matching `crate::detection::service::helpers::store_detection_match_with_pool`.
pub async fn store_nano_detection_match(
    pool: &PgPool,
    rule: &DetectionRule,
    events: &[Value],
) -> Result<()> {
    store_nano_detection_match_sqlx(pool, rule, events)
        .await
        .map_err(|e| anyhow!("store_nano_detection_match failed: {e}"))
}

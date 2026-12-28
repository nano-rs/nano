// SPDX-License-Identifier: AGPL-3.0-or-later

//! Helpers and Utilities
//!
//! Entity grouping, event deduplication, detection match storage,
//! query/cron validation, and version management.

use chrono::{DateTime, Utc};

use super::run_bound::COVERAGE_INCOMPLETE_MARKER as COVERAGE_INCOMPLETE_FIELD;
use metrics::counter;
use sha2::{Digest, Sha256};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use nanosiem_core::models::{DetectionRule, NewDetectionRule, RuleMode};
use nanosiem_core::query::parse_query;

use super::alerts::ClaimedFinding;
use super::DetectionError;
use super::DetectionService;

/// Rows per `detection_matched_events` INSERT (NAN-5736): 4 binds each, well
/// under PostgreSQL's 65535-parameter limit.
pub(super) const MATCHED_EVENTS_INSERT_BATCH: usize = 1000;

/// Inject `_nano_detected_at` into each matched event so the frontend can always
/// compute detection latency regardless of whether the event has a timestamp field.
pub(crate) fn inject_detected_at(events: &mut [serde_json::Value], detected_at: DateTime<Utc>) {
    let detected_at_str = detected_at.to_rfc3339();
    for event in events.iter_mut() {
        if let Some(obj) = event.as_object_mut() {
            obj.insert(
                "_nano_detected_at".to_string(),
                serde_json::Value::String(detected_at_str.clone()),
            );
        }
    }
}

/// Dedup namespace for `detection_matched_events` (audit D17): Live bake-in
/// records must not suppress the first Alerting alert after promotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MatchedEventKind {
    Live,
    Alert,
}

impl MatchedEventKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Alert => "alert",
        }
    }

    /// The namespace a given execution mode records/filters under. Staging and
    /// Paused never reach execution; treat anything non-Alerting as bake-in.
    pub(super) fn for_mode(mode: RuleMode) -> Self {
        match mode {
            RuleMode::Alerting => Self::Alert,
            _ => Self::Live,
        }
    }
}

/// Stable per-event id for lookback dedup: `log_id` > `id` > SHA-256 of the
/// canonical event JSON. Shared by the filter (read) and record (write) halves
/// so both agree on the key.
///
/// The fallback hash strips the injected `_nano_*` fields first: filtering runs
/// on the raw event but recording now runs *after* `inject_detected_at` stamps
/// `_nano_detected_at`, so hashing the raw JSON would give the two halves
/// different ids and re-alert the event forever (codex/audit D5). Stripping also
/// keeps the hash byte-identical to pre-upgrade rows (which were hashed before
/// injection), so existing dedup rows keep matching.
pub(super) fn matched_event_id(event: &serde_json::Value) -> String {
    if let Some(log_id) = event.get("log_id").and_then(|v| v.as_str()) {
        log_id.to_string()
    } else if let Some(id) = event.get("id").and_then(|v| v.as_str()) {
        id.to_string()
    } else {
        use sha2::{Digest, Sha256};
        let canonical = strip_nano_fields(event);
        let event_str = serde_json::to_string(&canonical).unwrap_or_default();
        hex::encode(Sha256::digest(event_str.as_bytes()))
    }
}

/// Clone `event` with top-level `_nano_*` keys removed (the detection engine
/// only injects `_nano_detected_at` at the top level).
fn strip_nano_fields(event: &serde_json::Value) -> serde_json::Value {
    match event {
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .filter(|(k, _)| !k.starts_with("_nano_"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        other => other.clone(),
    }
}

// ============================================================================
// Real-time finding dedup (audit D13)
// ============================================================================

/// Width of the real-time per-(rule, entity, window) dedup bucket, in seconds.
///
/// The real-time path drains signals one at a time, so a Grouped rule has no
/// execution batch to group by. The window bucket substitutes for it: a fixed
/// 60s bucket aligned to the event's timestamp matches the scheduled path's
/// DEFAULT cadence (`*/1 * * * *` — one execution, hence at most one grouped
/// alert per entity, per minute). It is deliberately NOT derived from
/// `lookback_minutes` (a scheduled-path *query window*, not an alert cadence —
/// scheduled rules still alert once per cron cycle on new events inside the
/// lookback) and it is the conservative choice: a smaller bucket fails toward
/// EMITTING (worst case one alert per entity per minute during a sustained
/// burst — visible, not a storm), never toward suppressing later activity.
pub(crate) const REALTIME_DEDUP_BUCKET_SECS: i64 = 60;

/// Floor an event timestamp to its real-time dedup bucket (epoch-aligned,
/// [`REALTIME_DEDUP_BUCKET_SECS`] wide). Derived from the signal's EVENT time
/// (not processing time), so replayed/backfilled events for an already-alerted
/// historical window still collide with it.
pub(crate) fn realtime_window_bucket(event_ts: DateTime<Utc>) -> DateTime<Utc> {
    let secs = event_ts
        .timestamp()
        .div_euclid(REALTIME_DEDUP_BUCKET_SECS)
        * REALTIME_DEDUP_BUCKET_SECS;
    DateTime::from_timestamp(secs, 0).unwrap_or(event_ts)
}

/// Build the real-time per-(rule, entity, window-bucket) dedup candidate
/// (audit D13).
///
/// Reuses the scheduled path's identity derivation instead of forking it: the
/// bucket is synthesized as the finding's `_first_seen`/`_last_seen` activity
/// window, so [`DetectionService::finding_dedup_identity`]'s aggregate branch
/// produces the hash — `kind + rule + field + entity + bucket`. Two signals for
/// the same entity in the same bucket collide; a later bucket (genuinely later
/// activity) re-keys and re-emits. `kind` namespaces `"live"` (bake-in) vs
/// `"alert"` emissions apart, mirroring audit D17.
///
/// `events` is carried for parity with the scheduled candidates but is NOT part
/// of the identity and is not persisted by the emission store; the real-time
/// caller passes an empty slice.
pub(crate) fn realtime_finding_candidate(
    kind: &str,
    rule_id: Uuid,
    field: &str,
    entity: &str,
    event_ts: DateTime<Utc>,
    events: Vec<serde_json::Value>,
) -> ClaimedFinding {
    let bucket = realtime_window_bucket(event_ts);
    let synthetic_window = serde_json::json!({
        "_first_seen": bucket.to_rfc3339(),
        "_last_seen": bucket.to_rfc3339(),
    });
    let (finding_hash, window_end) = DetectionService::finding_dedup_identity(
        kind,
        rule_id,
        field,
        entity,
        std::slice::from_ref(&synthetic_window),
    );
    ClaimedFinding {
        entity: entity.to_string(),
        field: field.to_string(),
        events,
        window_end,
        finding_hash,
    }
}

/// Pool-parameterized [`DetectionService::store_detection_match`] so the
/// real-time `SignalProcessor` writes `detection_matches` through the SAME
/// insert (event-hash dedup, NAN-1808 source_types stamp) as the scheduled,
/// alert and retro-hunt paths (NAN-5303).
pub(crate) async fn store_detection_match_with_pool(
    pool: &sqlx::PgPool,
    rule: &DetectionRule,
    events: &[serde_json::Value],
) -> Result<(), DetectionError> {
    // `event_count` is the TRUE number of matched events; the stored array is
    // bounded (NAN-5736), so a shorter array reads as truncated.
    let event_count = i32::try_from(events.len()).unwrap_or(i32::MAX);
    let severity_str = format!("{:?}", rule.severity).to_lowercase();
    // NAN-5736: one row stored every matched event; a broad rule wrote
    // multi-MB rows and OOM-killed PostgreSQL. Keep the newest events within
    // the row budget and cut down oversized ones.
    let bounded = crate::detection::match_payload::bound_match_events(events);
    if bounded.truncated() {
        counter!("nanosiem_detection_match_rows_truncated_total").increment(1);
        debug!(
            rule_id = %rule.id,
            matched = events.len(),
            stored = bounded.events.len(),
            shrunk = bounded.shrunk,
            "Bounded the detection_matches payload"
        );
    }
    let mut matched_events = serde_json::Value::Array(bounded.events);
    // NAN-5424: PostgreSQL rejects U+0000 in jsonb (22P05) and text[] (22021);
    // sanitize before deriving the source_types stamp, the hash and the bind.
    nanosiem_core::db::pg_text::sanitize_json_for_pg(&mut matched_events);

    // NAN-1808: stamp the match with the distinct normalized source_type
    // values of its events (per-event `source_type` plus the aggregate
    // `_nano_source_types` annotation) so the read side can enforce
    // per-source RBAC — detection_matches is a sibling of alerts and is
    // NOT covered by alerts.source_types. Callers on the aggregate path
    // run `annotate_source_types_for_scoping` BEFORE this, so aggregate
    // rows never land here as '{}' while the restricted registry is
    // non-empty. An empty stamp means non-source-derived events
    // (retro-hunt indicator summaries) = visible to everyone.
    //
    // NAN-5736: derived from ALL matched events, not the bounded stored
    // array — dropping an event must never drop its source from the stamp
    // (that would show the row to viewers denied that source).
    let source_types: Vec<String> =
        nanosiem_core::db::repository::alerts::distinct_source_types_of(events)
            .into_iter()
            .map(|st| nanosiem_core::db::pg_text::pg_safe_str(&st).into_owned())
            .collect();

    // Compute event hash for deduplication (`compute_event_hash` strips
    // `_nano_*` keys, so annotated and pre-annotation payloads dedup
    // against each other).
    //
    // NAN-5736: over ALL matched events, not the bounded stored array, so
    // two different match sets sharing a bounded prefix never collide and
    // the second is never dropped by `ON CONFLICT DO NOTHING`.
    let event_hash = nanosiem_core::db::repository::alerts::compute_event_hash_of(events);

    // Try to insert, but ignore if duplicate (same rule_id + event_hash)
    // This prevents storing the same match multiple times when a rule runs
    // frequently with a long lookback window
    let result = sqlx::query(
        r#"
        INSERT INTO detection_matches (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (rule_id, event_hash) DO NOTHING
        "#
    )
    .bind(rule.id)
    .bind(&rule.name)
    .bind(severity_str)
    .bind(matched_events)
    .bind(event_count)
    .bind(&event_hash)
    .bind(&source_types)
    .execute(pool)
    .await?;

    if result.rows_affected() == 0 {
        tracing::debug!(
            "Skipped duplicate detection match for rule {} with event_hash {}",
            rule.name,
            event_hash
        );
    }

    Ok(())
}

/// Filter `candidates` down to the findings NOT yet emitted for this rule — a
/// single batched `SELECT ... = ANY($hashes)` against the persistent dedup
/// store (NAN-1305). Fails open: on a query error every candidate is treated as
/// new (emit rather than silently drop).
///
/// Pool-parameterized so both the scheduled path ([`DetectionService`]) and the
/// real-time `SignalProcessor` (audit D13) share ONE dedup mechanism.
pub(crate) async fn retain_unemitted_with_pool(
    pool: &sqlx::PgPool,
    rule_id: Uuid,
    candidates: Vec<ClaimedFinding>,
) -> Vec<ClaimedFinding> {
    if candidates.is_empty() {
        return candidates;
    }

    let hashes: Vec<String> = candidates.iter().map(|c| c.finding_hash.clone()).collect();
    let existing: std::collections::HashSet<String> = match sqlx::query_scalar::<_, String>(
        r#"
        SELECT finding_hash
        FROM detection_finding_emissions
        WHERE rule_id = $1 AND finding_hash = ANY($2)
        "#,
    )
    .bind(rule_id)
    .bind(&hashes)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows.into_iter().collect(),
        Err(e) => {
            warn!(
                "finding-emission dedup read failed for rule {}: {}. Emitting all without dedup.",
                rule_id, e
            );
            std::collections::HashSet::new()
        }
    };

    candidates
        .into_iter()
        .filter(|c| !existing.contains(&c.finding_hash))
        .collect()
}

/// Record `findings` as emitted in the dedup store — a single batched
/// `INSERT ... ON CONFLICT DO NOTHING` (NAN-1305). Best-effort: a failure is
/// logged, not propagated (the finding has been / will be emitted regardless;
/// at worst it can re-emit on a later overlapping run).
///
/// Pool-parameterized so both the scheduled path ([`DetectionService`]) and the
/// real-time `SignalProcessor` (audit D13) share ONE dedup mechanism.
pub(crate) async fn record_finding_emissions_with_pool(
    pool: &sqlx::PgPool,
    rule_id: Uuid,
    findings: &[ClaimedFinding],
) {
    if findings.is_empty() {
        return;
    }

    let mut qb = sqlx::QueryBuilder::new(
        "INSERT INTO detection_finding_emissions (rule_id, entity, finding_hash, window_end) ",
    );
    qb.push_values(findings, |mut b, f| {
        // NAN-5424: entity values are event-derived; PG text rejects U+0000.
        b.push_bind(rule_id)
            .push_bind(nanosiem_core::db::pg_text::pg_safe_str(&f.entity).into_owned())
            .push_bind(&f.finding_hash)
            .push_bind(f.window_end);
    });
    qb.push(" ON CONFLICT (rule_id, finding_hash) DO NOTHING");

    if let Err(e) = qb.build().execute(pool).await {
        warn!(
            "Failed to record {} finding emissions for rule {}: {}. They may re-emit on a later overlapping run.",
            findings.len(),
            rule_id,
            e
        );
    }
}

/// Hysteresis gate for the per-rule alert cooldown (NAN-1805): is `now` still
/// inside the window that opened at the entity's last alert? `None` (no prior
/// alert) always fires.
///
/// TIME-based, not edge-triggered — ported verbatim from the retired
/// `RiskNotableScheduler` (NAN-1792, itself mirroring the SLO / metric-monitor
/// evaluators, NAN-1563): the window is anchored to the persisted last-alert
/// time, so a value dipping below a threshold and re-crossing within the
/// window does NOT reset or re-open it. Anti-flap by construction.
pub(super) fn within_alert_cooldown(
    last_alert_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    cooldown_minutes: i32,
) -> bool {
    match last_alert_at {
        None => false,
        Some(last) => {
            let elapsed = now.signed_duration_since(last);
            elapsed < chrono::Duration::minutes(cooldown_minutes.max(0) as i64)
        }
    }
}

/// Primary-key digest for a cooldown anchor (NAN-5429): sha256 of the
/// entity's UTF-8 bytes. Matches the migration-386 backfill
/// (`sha256(convert_to(entity, 'UTF8'))`), and keeps the btree key at 32
/// bytes so entities of any length can be anchored.
pub(super) fn cooldown_entity_hash(entity: &str) -> Vec<u8> {
    Sha256::digest(entity.as_bytes()).to_vec()
}

impl DetectionService {
    // ========================================================================
    // Entity Grouping Helpers
    // ========================================================================

    /// Return the subset of `events` this rule has NOT already matched in the
    /// given `kind` namespace (audit D5/D17).
    ///
    /// **READ ONLY.** Recording is a separate step (`record_matched_events`) run
    /// *after* the alert/finding is durably created — previously this function
    /// recorded as a side effect *before* the alert existed, so a crash between
    /// match and alert permanently suppressed the detection (audit D5). The
    /// `kind` namespace keeps Live bake-in records from filtering out the first
    /// Alerting alert after promotion (audit D17).
    ///
    /// This prevents re-detection when rules have long lookback windows that
    /// overlap with previous runs (a rule running every 10s with a 15-minute
    /// lookback would otherwise re-detect the same events 90 times).
    ///
    /// Input order is preserved (webhook "primary entity" + content-hash
    /// stability).
    pub(super) async fn filter_already_matched_events(
        &self,
        rule_id: Uuid,
        kind: MatchedEventKind,
        events: &[serde_json::Value],
    ) -> Result<Vec<serde_json::Value>, DetectionError> {
        if events.is_empty() {
            return Ok(Vec::new());
        }

        let event_ids: Vec<String> = events.iter().map(matched_event_id).collect();

        let already_matched: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT event_id
            FROM detection_matched_events
            WHERE rule_id = $1 AND kind = $2 AND event_id = ANY($3)
            "#,
        )
        .bind(rule_id)
        .bind(kind.as_str())
        .bind(&event_ids)
        .fetch_all(&self.pg_pool)
        .await
        .unwrap_or_else(|e| {
            // Fail open: if the query fails (e.g. table missing on a partial
            // upgrade), log and treat nothing as already-matched.
            warn!(
                "Failed to query detection_matched_events: {}. Deduplication disabled.",
                e
            );
            Vec::new()
        });

        let already_matched_set: std::collections::HashSet<String> =
            already_matched.into_iter().collect();

        Ok(events
            .iter()
            .zip(event_ids)
            .filter(|(_, id)| !already_matched_set.contains(id))
            .map(|(event, _)| event.clone())
            .collect())
    }

    /// Record events as matched by a rule to prevent re-detection.
    ///
    /// Call this **after** the alert/finding for these events is durably created
    /// (audit D5), in the namespace matching the execution mode (audit D17).
    /// Idempotent via `ON CONFLICT`.
    pub(super) async fn record_matched_events(
        &self,
        rule_id: Uuid,
        kind: MatchedEventKind,
        events: &[serde_json::Value],
    ) -> Result<(), DetectionError> {
        if events.is_empty() {
            return Ok(());
        }

        // NAN-5736: batched — one statement for every event of a large run
        // exceeded PostgreSQL's 65535 bind parameters (4 per event).
        for chunk in events.chunks(MATCHED_EVENTS_INSERT_BATCH) {
            let mut query_builder = sqlx::QueryBuilder::new(
                "INSERT INTO detection_matched_events (rule_id, kind, event_id, event_timestamp) ",
            );

            query_builder.push_values(chunk, |mut b, event| {
                let event_id = matched_event_id(event);
                // Extract timestamp from event
                let timestamp = event
                    .get("timestamp")
                    .and_then(|v| v.as_str())
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&chrono::Utc))
                    .unwrap_or_else(chrono::Utc::now);

                b.push_bind(rule_id)
                    .push_bind(kind.as_str())
                    // NAN-5424: the id can come from an event field.
                    .push_bind(nanosiem_core::db::pg_text::pg_safe_string(event_id))
                    .push_bind(timestamp);
            });

            query_builder.push(" ON CONFLICT (rule_id, kind, event_id) DO NOTHING");

            query_builder
                .build()
                .execute(&self.pg_pool)
                .await
                .map_err(DetectionError::DatabaseError)?;
        }

        Ok(())
    }

    /// Store a detection match for review (used in both live and alerting modes)
    /// This allows users to see what actually matched when rules were running
    ///
    /// Uses event hash deduplication to prevent storing the same events multiple times
    /// when a rule runs frequently with a long lookback window.
    pub(super) async fn store_detection_match(
        &self,
        rule: &DetectionRule,
        events: &[serde_json::Value],
    ) -> Result<(), DetectionError> {
        store_detection_match_with_pool(&self.pg_pool, rule, events).await
    }

    /// Build one [`ClaimedFinding`] candidate per `(entity, field, events)`
    /// group, computing each one's stable cross-execution identity (NAN-1305).
    /// This does NOT touch the database — callers pass the result to
    /// [`retain_unemitted`] (read) and [`record_finding_emissions`] (write).
    pub(super) fn build_finding_candidates(
        kind: &str,
        rule_id: Uuid,
        groups: impl IntoIterator<Item = (String, String, Vec<serde_json::Value>)>,
    ) -> Vec<ClaimedFinding> {
        groups
            .into_iter()
            .map(|(entity, field, events)| {
                let (finding_hash, window_end) =
                    Self::finding_dedup_identity(kind, rule_id, &field, &entity, &events);
                ClaimedFinding {
                    entity,
                    field,
                    events,
                    window_end,
                    finding_hash,
                }
            })
            .collect()
    }

    /// Filter `candidates` down to the findings NOT yet emitted for this rule —
    /// a single batched `SELECT ... = ANY($hashes)` against the dedup store
    /// (NAN-1305). Fails open: on a query error every candidate is treated as new
    /// (emit rather than silently drop).
    ///
    /// Thin wrapper over [`retain_unemitted_with_pool`], which the real-time
    /// SignalProcessor shares (audit D13).
    pub(super) async fn retain_unemitted(
        &self,
        rule_id: Uuid,
        candidates: Vec<ClaimedFinding>,
    ) -> Vec<ClaimedFinding> {
        retain_unemitted_with_pool(&self.pg_pool, rule_id, candidates).await
    }

    /// Record `findings` as emitted in the dedup store — a single batched
    /// `INSERT ... ON CONFLICT DO NOTHING` (NAN-1305). Best-effort: a failure is
    /// logged, not propagated (the finding has been / will be emitted regardless;
    /// at worst it can re-emit on a later overlapping run).
    ///
    /// Thin wrapper over [`record_finding_emissions_with_pool`], which the
    /// real-time SignalProcessor shares (audit D13).
    pub(super) async fn record_finding_emissions(
        &self,
        rule_id: Uuid,
        findings: &[ClaimedFinding],
    ) {
        record_finding_emissions_with_pool(&self.pg_pool, rule_id, findings).await
    }

    // ========================================================================
    // Per-(rule, entity) alert cooldown (NAN-1805)
    // ========================================================================

    /// Which of `entities` are still inside this rule's alert-cooldown window?
    ///
    /// Reads the durable `detection_alert_entity_cooldowns` anchors (migration
    /// 248) — the persisted per-(rule, entity) last-alert times — and applies
    /// the same TIME-based hysteresis the retired `RiskNotableScheduler` used
    /// (NAN-1792 / NAN-1563): the window is anchored to the last alert, so a
    /// value dipping below a threshold and re-crossing within the window does
    /// NOT re-fire, and a jobs restart / leader failover cannot reset it.
    ///
    /// Errors PROPAGATE (no fail-open, no fail-closed): on a lookup failure the
    /// whole execution errors, so neither an alert nor a terminal suppression
    /// happens and the next cycle re-evaluates the window from scratch.
    ///
    /// CONCURRENCY (deliberate): this is a read-then-act sequence — the anchor
    /// is only advanced AFTER the alert row exists
    /// ([`Self::record_alert_cooldown_anchors`]), mirroring the D5/D20 ordering
    /// of the emissions dedup store (suppression state is never persisted
    /// before the alert it stands for). Two OVERLAPPING executions of the same
    /// rule (a manual `POST /api/rules/{id}/trigger` racing the claimed
    /// scheduled run — scheduled runs themselves are serialized per rule by
    /// SKIP-LOCKED claiming) can therefore both pass this gate and produce one
    /// duplicate alert; that same overlap already double-alerts today through
    /// the emissions-store race, so the cooldown does not widen it. The
    /// alternative — atomically claiming the anchor BEFORE the insert — would
    /// convert that rare duplicate into a silent LOST alert whenever the
    /// insert fails after the claim, which is the worse failure for a SIEM.
    pub(super) async fn entities_in_alert_cooldown(
        &self,
        rule_id: Uuid,
        cooldown_minutes: i32,
        entities: &[String],
    ) -> Result<std::collections::HashSet<String>, DetectionError> {
        if cooldown_minutes <= 0 || entities.is_empty() {
            return Ok(std::collections::HashSet::new());
        }
        // NAN-5424: entities are event-derived and PG text rejects U+0000.
        // Anchors are stored sanitized; map the rows back to the caller's
        // spelling so the membership test below matches what it passed in.
        // NAN-5429: anchors are keyed on a digest of the (sanitized) entity,
        // so an entity of any length can be looked up and stored.
        let safe = nanosiem_core::db::pg_text::pg_safe_strings(entities);
        let hashes: Vec<Vec<u8>> = safe.iter().map(|e| cooldown_entity_hash(e)).collect();
        let rows: Vec<(Vec<u8>, DateTime<Utc>)> = sqlx::query_as(
            r#"
            SELECT entity_hash, last_alert_at
            FROM detection_alert_entity_cooldowns
            WHERE rule_id = $1 AND entity_hash = ANY($2)
            "#,
        )
        .bind(rule_id)
        .bind(&hashes)
        .fetch_all(&self.pg_pool)
        .await?;

        let now = Utc::now();
        let cooled: std::collections::HashSet<Vec<u8>> = rows
            .into_iter()
            .filter(|(_, last)| within_alert_cooldown(Some(*last), now, cooldown_minutes))
            .map(|(hash, _)| hash)
            .collect();
        Ok(entities
            .iter()
            .zip(hashes.iter())
            .filter(|(_, hash)| cooled.contains(*hash))
            .map(|(original, _)| original.clone())
            .collect())
    }

    /// Upsert the durable last-alert anchors for `entities` after an alert
    /// fired for them. Best-effort like [`Self::record_finding_emissions`]: a
    /// failure is logged, not propagated (the alert already exists). Under a
    /// PERSISTENT anchor-write failure (schema/permission damage narrow enough
    /// to spare the alert insert itself) the throttle degrades to the
    /// pre-cooldown window-dedup behavior — noisy, ERROR-logged and counted in
    /// `nanosiem_detection_cooldown_anchor_write_failures_total` every cycle,
    /// never silently lossy.
    ///
    /// Also opportunistically prunes this rule's anchors that have been stale
    /// for > 30 days (well past the 7-day `MAX_ALERT_COOLDOWN_MINUTES`), so the
    /// table stays bounded without a dedicated sweeper.
    pub(super) async fn record_alert_cooldown_anchors(&self, rule_id: Uuid, entities: &[String]) {
        if entities.is_empty() {
            return;
        }
        // NAN-5429: key on the entity digest (the btree key stays 32 bytes no
        // matter how long the entity is); the full value is kept unindexed.
        // Dedup by digest: a duplicate inside one INSERT would trip
        // "ON CONFLICT cannot affect row twice".
        let safe = nanosiem_core::db::pg_text::pg_safe_strings(entities);
        let mut seen = std::collections::HashSet::new();
        let (values, hashes): (Vec<&str>, Vec<Vec<u8>>) = safe
            .iter()
            .map(|e| (e.as_str(), cooldown_entity_hash(e)))
            .filter(|(_, h)| seen.insert(h.clone()))
            .unzip();
        let result = sqlx::query(
            r#"
            INSERT INTO detection_alert_entity_cooldowns (rule_id, entity, entity_hash, last_alert_at)
            SELECT $1, v.entity, v.entity_hash, now()
            FROM unnest($2::text[], $3::bytea[]) AS v(entity, entity_hash)
            ON CONFLICT (rule_id, entity_hash)
                DO UPDATE SET last_alert_at = EXCLUDED.last_alert_at, entity = EXCLUDED.entity
            "#,
        )
        .bind(rule_id)
        .bind(&values)
        .bind(&hashes)
        .execute(&self.pg_pool)
        .await;
        if let Err(e) = result {
            // Surfaced, not just warned: a failed anchor write means the
            // cooldown is NOT applied to these entities, so every further
            // match alerts again until a write succeeds.
            counter!("nanosiem_detection_cooldown_anchor_write_failures_total").increment(1);
            error!(
                rule_id = %rule_id,
                entities = values.len(),
                error = %nanosiem_core::db::pg_text::pg_safe_error_text(&e.to_string()),
                "Failed to record alert-cooldown anchors; the cooldown is not applied to these entities until a write succeeds"
            );
            return;
        }

        let _ = sqlx::query(
            r#"
            DELETE FROM detection_alert_entity_cooldowns
            WHERE rule_id = $1 AND last_alert_at < now() - interval '30 days'
            "#,
        )
        .bind(rule_id)
        .execute(&self.pg_pool)
        .await;
    }

    /// Derive the stable cross-execution identity of a finding:
    /// `(finding_hash, window_end)`.
    ///
    /// The hash is keyed on `kind + rule_id + field + entity + identity payload`,
    /// NEVER the detection execution time:
    /// - **Aggregate** rows (carrying a `_first_seen`/`_last_seen` window) key on
    ///   `_last_seen` ONLY — the entity's newest-activity time. Re-evaluating the
    ///   same entity collides and dedups; a later `_last_seen` (new activity)
    ///   re-emits. `_first_seen` is deliberately NOT in the key: a sliding
    ///   lookback's trailing edge drifts it upward every cycle on static data
    ///   (NAN-1309). Intra-window count drift also does NOT bust dedup.
    /// - **Raw** groups (no window bounds) key on the **content** of the matched
    ///   events (via [`compute_event_hash`], which strips `_nano_*` timing), so
    ///   identical re-matches collide but genuinely new events still emit.
    ///
    /// `window_end` is the source-event time the finding is stamped with
    /// (`_last_seen`, else the latest event `timestamp`, else now()).
    ///
    /// `kind` namespaces live (`"live"`) vs alerting (`"alert"`) emissions so a
    /// bake-in live match does not suppress the first real alert once a rule is
    /// promoted Live → Alerting over an overlapping window.
    pub(super) fn finding_dedup_identity(
        kind: &str,
        rule_id: Uuid,
        field: &str,
        entity: &str,
        events: &[serde_json::Value],
    ) -> (String, DateTime<Utc>) {
        use sha2::{Digest, Sha256};

        // Prefer the canonical, system-injected `_first_seen`/`_last_seen`
        // (query_enrichment guarantees these on every aggregate, NAN-1308). The
        // user-aliased `first_seen`/`last_seen` are a defensive fallback only —
        // we never key dedup on a user-chosen name as the primary signal, since
        // a rule could alias its window to anything (`window_start`, `bucket_end`).
        let first_seen = events
            .iter()
            .filter_map(|e| {
                Self::event_field_time(e, "_first_seen")
                    .or_else(|| Self::event_field_time(e, "first_seen"))
            })
            .min();
        let last_seen = events
            .iter()
            .filter_map(|e| {
                Self::event_field_time(e, "_last_seen")
                    .or_else(|| Self::event_field_time(e, "last_seen"))
            })
            .max();

        let mut hasher = Sha256::new();
        hasher.update(kind.as_bytes());
        hasher.update(b"|");
        hasher.update(rule_id.as_bytes());
        hasher.update(b"|");
        hasher.update(field.as_bytes());
        hasher.update(b"|");
        hasher.update(entity.as_bytes());
        hasher.update(b"|");

        let window_end = match (first_seen, last_seen) {
            // Aggregate (a real activity window — both bounds present, which
            // also distinguishes it from a stray `last_seen` on a raw event):
            // key on `last_seen` ONLY, never `_first_seen` (NAN-1309).
            //
            // A sliding lookback (`lookback_minutes` + cron) re-evaluates an
            // overlapping window every cycle; on static data the newest event
            // (`last_seen`) is fixed but the oldest events age out of the
            // trailing edge, so `_first_seen = min(timestamp)` creeps upward
            // each cycle. Including it re-keyed every cycle → re-emit. Keying on
            // `last_seen` makes the dedup store a per-entity finding watermark:
            // re-emit only when an entity's newest activity actually advances.
            // (We still re-scan the window, so windowed correlation is intact.)
            (Some(_first), Some(l)) => {
                hasher.update(l.timestamp_millis().to_le_bytes());
                l
            }
            // Raw / non-aggregate: identity is the event content (each distinct
            // match matters). compute_event_hash strips `_nano_*` so the
            // execution time doesn't bust dedup.
            _ => {
                let arr = serde_json::Value::Array(events.to_vec());
                hasher.update(nanosiem_core::db::repository::compute_event_hash(&arr).as_bytes());
                events
                    .iter()
                    .filter_map(|e| Self::event_field_time(e, "timestamp"))
                    .max()
                    .unwrap_or_else(Utc::now)
            }
        };

        (hex::encode(hasher.finalize()), window_end)
    }

    /// Parse a ClickHouse / ISO-8601 timestamp string from an event field into
    /// a UTC instant. Handles CH's offset-less `YYYY-MM-DD HH:MM:SS[.fff]`
    /// (assumed UTC) and RFC 3339.
    pub(super) fn event_field_time(event: &serde_json::Value, key: &str) -> Option<DateTime<Utc>> {
        let s = event.get(key)?.as_str()?;
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f") {
            return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
        }
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
            return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
        }
        DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
    }

    /// Group events by entity value for per-entity risk scoring
    ///
    /// When a detection rule matches multiple events, we need to create separate
    /// signals for each unique entity so that each entity gets its own risk score.
    ///
    /// If entity_field is specified, groups by that field only.
    /// If entity_field is None (auto-detect), extracts ALL entities from each event
    /// and creates a group for each unique entity value found.
    ///
    /// Returns: HashMap<(entity_value, field_name), events>
    pub(super) fn group_events_by_entity(
        &self,
        entity_field: Option<&str>,
        events: &[serde_json::Value],
    ) -> std::collections::HashMap<(String, String), Vec<serde_json::Value>> {
        use std::collections::HashMap;

        let mut grouped: HashMap<(String, String), Vec<serde_json::Value>> = HashMap::new();

        // NAN-5751: a coverage-incomplete row (a bounded run that could not
        // evaluate everything) is its own finding, keyed by its per-window
        // id: it never joins the "unknown" bucket of ordinary unattributed
        // rows, so their finding identity (`_last_seen`) and alert cooldown
        // can never absorb or suppress it. The overflow stays loud.
        let is_marker = super::run_bound::is_coverage_incomplete_row;
        for marker in events.iter().filter(|e| is_marker(e)) {
            let key = (matched_event_id(marker), COVERAGE_INCOMPLETE_FIELD.to_string());
            grouped.entry(key).or_default().push(marker.clone());
        }

        match entity_field {
            Some(field) => {
                // Specific field: group by that field only (one group per distinct element when
                // the field resolves to an array such as a primitive JSON array or multi-element
                // array-of-objects leaf).
                for event in events.iter().filter(|e| !is_marker(e)) {
                    let entities = Self::get_string_fields_from_event(event, field);
                    if !entities.is_empty() {
                        for entity in entities {
                            let key = (entity, field.to_string());
                            grouped.entry(key).or_default().push(event.clone());
                        }
                    } else {
                        // NAN-5271 C: a UDM-named field on an OCSF row (or vice
                        // versa) resolves through its entity concept.
                        let entity = nanosiem_core::schema::entities::event_entity(event, Some(field))
                            .map(|(v, _)| v)
                            .unwrap_or_else(|| "unknown".to_string());
                        let key = (entity, field.to_string());
                        grouped.entry(key).or_default().push(event.clone());
                    }
                }
            }
            None => {
                // Auto-detect: Extract ALL entities from each event
                // This ensures every entity in the event gets risk scored.
                // The candidate physical fields come from the active profile's
                // entity-extraction order (NAN-1241 Phase 5): for UDM this is the
                // byte-identical superset list; for OCSF it yields the OCSF
                // physical fields (`src_endpoint.ip`, `user.name`, …).
                let order = self.active_profile.entity_extraction_order();

                for event in events.iter().filter(|e| !is_marker(e)) {
                    let mut found_any = false;

                    // Extract ALL entity values from this event
                    for &(_role, field) in order {
                        if let Some(entity_value) = Self::get_string_field_from_event(event, field)
                        {
                            debug!(
                                "Auto-detect: Found entity '{}' in field '{}'",
                                entity_value, field
                            );
                            let key = (entity_value, field.to_string());
                            grouped.entry(key).or_default().push(event.clone());
                            found_any = true;
                        }
                    }

                    // NAN-5271 C: aggregate rows from `stats … by src_ip` on OCSF
                    // carry UDM output names the OCSF order never lists. Resolve
                    // every entity concept class-aware across both vocabularies.
                    if !found_any {
                        for kind in nanosiem_core::schema::entities::PRIMARY_ORDER {
                            if let Some(obj) = event.as_object() {
                                if let Some((key, value)) =
                                    nanosiem_core::schema::entities::resolve_with_key(obj, kind)
                                {
                                    let key = (value, key.to_string());
                                    grouped.entry(key).or_default().push(event.clone());
                                    found_any = true;
                                }
                            }
                        }
                    }

                    // If no entities found, fall back to the row's time bucket
                    // when it has one (NAN-1711 / audit D15), else "unknown".
                    //
                    // Aggregate rows from an un-split `| timechart` (or
                    // `stats … by time_bucket`) carry NO entity fields. Lumping
                    // them all into one "unknown" group made the group's finding
                    // identity (max `_last_seen` across rows) depend on WHICH
                    // rows survived the already-matched pre-filter that cycle —
                    // a changed old bucket shrank the group to just itself, the
                    // group max regressed, and the finding re-keyed → re-emit.
                    // Keying each bucket as its own finding entity gives every
                    // row a self-contained identity (`bucket + its own
                    // _last_seen`) that no other row's fate can perturb.
                    if !found_any {
                        let key = match Self::get_string_field_from_event(event, "time_bucket") {
                            Some(bucket) => (bucket, "time_bucket".to_string()),
                            None => ("unknown".to_string(), "unknown".to_string()),
                        };
                        grouped.entry(key).or_default().push(event.clone());
                    }
                }
            }
        }

        grouped
    }

    /// Get a string field value from an event.
    ///
    /// ClickHouse `JSONEachRow` rows have FLAT keys that ARE the (possibly
    /// dotted) physical column names: `SELECT *` over `ocsf_logs` returns a key
    /// literally named `src_endpoint.ip`, not a nested object. So we resolve
    /// `field` as a FLAT key first, and only fall back to walking it as a nested
    /// JSON path when no such flat key exists.
    ///
    /// UDM stays byte-for-byte identical: single-segment UDM fields (`src_ip`)
    /// hit the flat lookup; the UDM legacy paths (`metadata.src_ip`,
    /// `metadata.user`, `metadata.hostname`) have no flat key and resolve through
    /// the nested fall-back exactly as before. OCSF promoted dotted columns
    /// (`src_endpoint.ip`, `user.name`, …) now resolve via the flat lookup
    /// instead of collapsing every event into the `unknown` group (NAN-1241).
    fn get_string_field_from_event(event: &serde_json::Value, field: &str) -> Option<String> {
        nanosiem_core::engine_support::resolve_nested_value(event, field)
            .and_then(|v| Self::value_to_string(v.as_ref()))
    }

    fn get_string_fields_from_event(event: &serde_json::Value, field: &str) -> Vec<String> {
        let Some(val) =
            nanosiem_core::engine_support::resolve_nested_value(event, field)
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        match val.as_ref() {
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(s) = Self::value_to_string(item) {
                        if seen.insert(s.clone()) {
                            out.push(s);
                        }
                    }
                }
            }
            other => {
                if let Some(s) = Self::value_to_string(other) {
                    out.push(s);
                }
            }
        }
        out
    }

    /// Coerce a JSON leaf to a non-empty string, treating empty strings as
    /// missing (shared by flat + nested + JSON-string + array resolution above).
    fn value_to_string(current: &serde_json::Value) -> Option<String> {
        match current {
            serde_json::Value::String(s) => {
                // Filter out empty strings - treat them as missing values
                if s.is_empty() {
                    None
                } else {
                    Some(s.clone())
                }
            }
            serde_json::Value::Number(n) => Some(n.to_string()),
            serde_json::Value::Bool(b) => Some(b.to_string()),
            serde_json::Value::Array(items) => items.iter().find_map(Self::value_to_string),
            _ => None,
        }
    }

    // ========================================================================
    // Validation Helpers
    // ========================================================================

    /// Validate a piped query syntax
    pub(super) fn validate_query(&self, query: &str) -> Result<(), DetectionError> {
        parse_query(query).map_err(|e| DetectionError::QueryParseError(e.to_string()))?;
        Ok(())
    }

    /// Save-time check of a rule query (NAN-5348): it parses, and every field
    /// it names passes the search path's field validator for the profile the
    /// rule runs under. A rule naming a refused field (`hostname` on OCSF) is
    /// rejected with the validator's "did you mean" message instead of being
    /// stored and backing off at every scheduled run.
    ///
    /// Only save paths call this; stored rules load unchanged.
    pub fn validate_rule_query(
        &self,
        query: &str,
        dataset: Option<&str>,
    ) -> Result<(), DetectionError> {
        if Self::query_targets_deviations(dataset, query)
            && !self.search_service.supports_deviations_dataset()
        {
            return Err(DetectionError::InvalidQuery(
                "DEVIATIONS_UNSUPPORTED_BACKEND: Continuous baselines and dataset=deviations \
                 require the nano/spool storage engine."
                    .to_string(),
            ));
        }
        Self::validate_rule_query_with_profile(self.active_profile.as_ref(), query, dataset)
    }

    /// [`validate_rule_query`](Self::validate_rule_query) against an explicit
    /// logs profile. The profile is picked the way the search service picks it
    /// (`SearchService::dataset_profile`): the rule's dataset, the active logs
    /// profile for `logs`. A query that selects its dataset inline
    /// (`dataset=…`) is only parsed: the search service resolves that profile
    /// from the query text.
    pub fn validate_rule_query_with_profile(
        logs_profile: &dyn nanosiem_core::schema::SchemaProfile,
        query: &str,
        dataset: Option<&str>,
    ) -> Result<(), DetectionError> {
        let (parseable_query, parsed_dataset, inline_selected) =
            Self::resolve_effective_rule_dataset(dataset, query)?;
        let parsed = parse_query(&parseable_query)
            .map_err(|e| DetectionError::QueryParseError(e.to_string()))?;
        // 2.7.3-rc.1: behavioral rules targeting `Dataset::Deviations` (explicitly,
        // via inline `dataset=deviations` / `dataset=deviation`, or via subsearch)
        // MUST consume reproducible statistical measurements only — NEVER relative
        // `rank` or `priority_score`.
        Self::validate_deviations_rule_query_ast(parsed_dataset, &parsed)?;
        if inline_selected && parsed_dataset != nanosiem_core::query::Dataset::Deviations {
            return Ok(());
        }
        let dataset_profile;
        let profile: &dyn nanosiem_core::schema::SchemaProfile = match parsed_dataset {
            nanosiem_core::query::Dataset::Logs => logs_profile,
            nanosiem_core::query::Dataset::Deviations => {
                dataset_profile =
                    nanosiem_core::schema::profile_for_id(nanosiem_core::schema::SchemaId::Deviations);
                dataset_profile.as_ref()
            }
            nanosiem_core::query::Dataset::Spans => {
                dataset_profile = nanosiem_core::schema::profile_for_id(nanosiem_core::schema::SchemaId::Spans);
                dataset_profile.as_ref()
            }
            nanosiem_core::query::Dataset::Metrics => {
                dataset_profile =
                    nanosiem_core::schema::profile_for_id(nanosiem_core::schema::SchemaId::Metrics);
                dataset_profile.as_ref()
            }
            nanosiem_core::query::Dataset::Risk => {
                dataset_profile = nanosiem_core::schema::profile_for_id(nanosiem_core::schema::SchemaId::Risk);
                dataset_profile.as_ref()
            }
            nanosiem_core::query::Dataset::Signals => {
                dataset_profile = nanosiem_core::schema::profile_for_id(nanosiem_core::schema::SchemaId::Signals);
                dataset_profile.as_ref()
            }
        };
        match nanosiem_core::query::validation::validate_query_fields_with_profile(&parsed, Some(profile))
            .into_iter()
            .next()
        {
            Some(e) => Err(DetectionError::InvalidQuery(e.to_string())),
            None => Ok(()),
        }
    }

    /// Validate that a rule is compatible with real-time execution
    ///
    /// Real-time rules are implemented using ClickHouse materialized views,
    /// which have the following limitations:
    /// - No aggregations (stats, timechart, top, rare, transaction)
    /// - No joins (lookup, append, transaction)
    /// - risk_entity_field is optional (auto-detects from query or defaults to src_ip)
    ///
    /// Requirements: 5.2
    pub fn validate_realtime_rule(&self, rule: &NewDetectionRule) -> Result<(), DetectionError> {
        Self::validate_realtime_rule_static(rule)
    }

    /// Static version of validate_realtime_rule for testing
    pub(super) fn validate_realtime_rule_static(
        rule: &NewDetectionRule,
    ) -> Result<(), DetectionError> {
        // Parse the query
        let query =
            parse_query(&rule.query).map_err(|e| DetectionError::QueryParseError(e.to_string()))?;

        // Check for aggregations
        if nanosiem_core::query::contains_aggregation(&query) {
            return Err(DetectionError::InvalidRealtimeRule(
                "Real-time rules cannot contain aggregations (stats, timechart, top, rare, transaction). \
                 Use scheduled mode for aggregation-based detections.".to_string()
            ));
        }

        // Check for joins
        if nanosiem_core::query::contains_join(&query) {
            return Err(DetectionError::InvalidRealtimeRule(
                "Real-time rules cannot contain joins (lookup, append, transaction). \
                 Use scheduled mode for correlation-based detections."
                    .to_string(),
            ));
        }

        // risk_entity_field is optional - will auto-detect if not specified (defaults to src_ip)

        Ok(())
    }

    /// Validate a cron expression using the cron crate
    pub(super) fn validate_cron(&self, cron: &str) -> Result<(), DetectionError> {
        super::super::scheduler::validate_cron_expression(cron)
    }

    /// Create a version entry for a rule creation or update.
    ///
    /// If version creation fails, it logs a warning but doesn't fail the update.
    pub(super) async fn create_version_entry(
        &self,
        rule: &DetectionRule,
        created_by: Option<Uuid>,
        change_reason: &str,
        tuning_proposal_id: Option<i32>,
    ) {
        self.create_version_entry_with_baseline(None, rule, created_by, change_reason, tuning_proposal_id)
            .await;
    }

    /// Create a version entry for a rule update, snapshotting `baseline` as an
    /// inactive `v1` (`initial_creation`) first if the rule has zero existing
    /// versions so the first edit lands as `v2` and remains revertible.
    pub(super) async fn create_version_entry_with_baseline(
        &self,
        baseline: Option<&DetectionRule>,
        rule: &DetectionRule,
        created_by: Option<Uuid>,
        change_reason: &str,
        tuning_proposal_id: Option<i32>,
    ) {
        use crate::tuning::types::RuleVersion;

        let baseline_version = baseline.map(RuleVersion::baseline_from_rule);
        let version = RuleVersion::from_rule(
            rule,
            created_by,
            change_reason,
            true,
            tuning_proposal_id.map(|id| Uuid::from_u128(id as u128)),
        );

        match self
            .version_manager
            .create_version_with_baseline(baseline_version, version)
            .await
        {
            Ok(version_id) => {
                info!(
                    "Created version {} for rule {} (reason: {})",
                    version_id, rule.name, change_reason
                );
            }
            Err(e) => {
                warn!(
                    "Failed to create version entry for rule {}: {}",
                    rule.name, e
                );
            }
        }
    }
}

#[cfg(test)]
mod finding_dedup_tests {
    use super::*;
    use serde_json::json;

    fn rule_id() -> Uuid {
        Uuid::parse_str("00000000-0000-0000-0000-0000000000aa").unwrap()
    }

    /// NAN-1305: re-evaluating the same entity over the same aggregated window
    /// must yield the same dedup identity — even though each execution stamps a
    /// fresh `_nano_detected_at`. This is the core of the bug: aggregate findings
    /// were keyed on execution time, so they never collided.
    #[test]
    fn same_window_same_identity_regardless_of_execution_time() {
        let run1 = vec![json!({
            "src_ip": "10.1.1.10",
            "count": 7,
            "_first_seen": "2026-06-07 10:00:00.000",
            "_last_seen": "2026-06-07 11:00:00.000",
            "_nano_detected_at": "2026-06-07T23:30:00Z",
        })];
        let run2 = vec![json!({
            "src_ip": "10.1.1.10",
            "count": 7,
            "_first_seen": "2026-06-07 10:00:00.000",
            "_last_seen": "2026-06-07 11:00:00.000",
            // Different execution → different detection stamp, same activity window.
            "_nano_detected_at": "2026-06-08T11:40:00Z",
        })];

        let (h1, end1) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &run1);
        let (h2, end2) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &run2);

        assert_eq!(h1, h2, "same entity + window must collide across executions");
        assert_eq!(end1, end2);
        // window_end is the source event time (_last_seen), not now().
        assert_eq!(end1.to_rfc3339(), "2026-06-07T11:00:00+00:00");
    }

    /// A wider window with a later `_last_seen` (genuinely new activity) must NOT
    /// dedup — it should produce a distinct identity and still emit.
    #[test]
    fn extended_window_produces_new_identity() {
        let earlier = vec![json!({
            "src_ip": "10.1.1.10",
            "_first_seen": "2026-06-07 10:00:00.000",
            "_last_seen": "2026-06-07 11:00:00.000",
        })];
        let later = vec![json!({
            "src_ip": "10.1.1.10",
            "_first_seen": "2026-06-07 10:00:00.000",
            "_last_seen": "2026-06-07 12:30:00.000",
        })];

        let (h1, _) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &earlier);
        let (h2, _) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &later);
        assert_ne!(h1, h2, "a later _last_seen is new activity and must re-emit");
    }

    /// Different entities (same window) must not collide.
    #[test]
    fn distinct_entities_distinct_identity() {
        let mk = |ip: &str| {
            vec![json!({
                "src_ip": ip,
                "_first_seen": "2026-06-07 10:00:00.000",
                "_last_seen": "2026-06-07 11:00:00.000",
            })]
        };
        let (a, _) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &mk("10.1.1.10"));
        let (b, _) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.100", &mk("10.1.1.100"));
        assert_ne!(a, b);
    }

    /// NAN-1711 / audit D15: a `| top`-shaped row (field value + count + percent
    /// + injected bounds) must key on `entity + _last_seen` ONLY — drifting
    /// count/percent and a creeping `_first_seen` (sliding-lookback trailing
    /// edge) must NOT re-key. Pre-fix these rows carried no bounds at all and
    /// fell to the content hash, re-emitting every cycle.
    #[test]
    fn top_shaped_rows_key_on_last_seen_despite_count_percent_drift() {
        let cycle_1 = vec![json!({
            "src_ip": "10.1.1.10",
            "count": 42,
            "percent": 61.5,
            "_first_seen": "2026-06-07 10:00:00.000",
            "_last_seen": "2026-06-07 11:00:00.000",
        })];
        let cycle_2 = vec![json!({
            "src_ip": "10.1.1.10",
            "count": 17,          // old events aged out of the window
            "percent": 23.9,      // mix shifted
            "_first_seen": "2026-06-07 10:25:00.000", // trailing edge crept up
            "_last_seen": "2026-06-07 11:00:00.000",  // newest activity unchanged
        })];

        let (h1, _) = DetectionService::finding_dedup_identity(
            "alert", rule_id(), "src_ip", "10.1.1.10", &cycle_1,
        );
        let (h2, _) = DetectionService::finding_dedup_identity(
            "alert", rule_id(), "src_ip", "10.1.1.10", &cycle_2,
        );
        assert_eq!(h1, h2, "count/percent/_first_seen drift must not re-key top rows");
    }

    /// NAN-1711 / audit D15: a `| timechart`-shaped row — the dedup "entity"
    /// for an un-split timechart is the row's OWN time bucket (the
    /// `group_events_by_entity` fallback), so its identity is `bucket + its
    /// own _last_seen`, self-contained regardless of which other bucket rows
    /// survive the already-matched pre-filter that cycle. Intra-bucket count
    /// drift must not re-key; a later `_last_seen` within the bucket (new
    /// newest activity) re-emits.
    #[test]
    fn timechart_bucket_rows_key_on_their_own_last_seen() {
        let bucket = "2026-06-07T10:00:00Z";
        let cycle_1 = vec![json!({
            "time_bucket": bucket,
            "count": 30,
            "_first_seen": "2026-06-07 10:01:00.000",
            "_last_seen": "2026-06-07 10:04:00.000",
        })];
        // Late-arriving event OLDER than the bucket's newest: count drifts,
        // _last_seen unchanged.
        let cycle_2 = vec![json!({
            "time_bucket": bucket,
            "count": 31,
            "_first_seen": "2026-06-07 10:00:30.000",
            "_last_seen": "2026-06-07 10:04:00.000",
        })];
        // Genuinely newer activity inside the bucket → later _last_seen.
        let cycle_3 = vec![json!({
            "time_bucket": bucket,
            "count": 32,
            "_first_seen": "2026-06-07 10:00:30.000",
            "_last_seen": "2026-06-07 10:04:45.000",
        })];

        let ident = |events: &Vec<serde_json::Value>| {
            DetectionService::finding_dedup_identity(
                "alert", rule_id(), "time_bucket", bucket, events,
            )
        };
        let (h1, end1) = ident(&cycle_1);
        let (h2, _) = ident(&cycle_2);
        let (h3, end3) = ident(&cycle_3);

        assert_eq!(h1, h2, "intra-bucket count drift must not re-key");
        assert_eq!(end1.to_rfc3339(), "2026-06-07T10:04:00+00:00");
        assert_ne!(h1, h3, "a later _last_seen in the bucket must re-emit");
        assert_eq!(end3.to_rfc3339(), "2026-06-07T10:04:45+00:00");

        // Distinct buckets are distinct entities.
        let other = vec![json!({
            "time_bucket": "2026-06-07T11:00:00Z",
            "count": 30,
            "_first_seen": "2026-06-07 11:01:00.000",
            "_last_seen": "2026-06-07 10:04:00.000",
        })];
        let (h4, _) = DetectionService::finding_dedup_identity(
            "alert", rule_id(), "time_bucket", "2026-06-07T11:00:00Z", &other,
        );
        assert_ne!(h1, h4, "distinct buckets must not collide");
    }

    /// Raw (non-aggregate) groups dedup by event *content*: the same entity with
    /// different matched events re-emits, while an identical re-match collides.
    /// (Aggregate rows dedup by window instead — see the window tests above.)
    #[test]
    fn raw_groups_dedup_by_content() {
        let ev_a = vec![json!({
            "src_ip": "10.1.1.10",
            "message": "evt-a",
            "timestamp": "2026-06-07 11:00:00.000",
        })];
        let ev_a_again = vec![json!({
            "src_ip": "10.1.1.10",
            "message": "evt-a",
            "timestamp": "2026-06-07 11:00:00.000",
            // Re-evaluation stamps a fresh detection time — must not bust dedup.
            "_nano_detected_at": "2026-06-08T00:00:00Z",
        })];
        let ev_b = vec![json!({
            "src_ip": "10.1.1.10",
            "message": "evt-b",
            "timestamp": "2026-06-07 11:00:00.000",
        })];

        let (a, _) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &ev_a);
        let (a_again, _) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &ev_a_again);
        let (b, _) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &ev_b);

        assert_eq!(a, a_again, "identical content (modulo _nano_) must collide");
        assert_ne!(a, b, "different content for the same entity must re-emit");
    }

    /// Non-aggregate groups (no `_first_seen`/`_last_seen`) take `window_end`
    /// from the latest event `timestamp`, and still collide on identical
    /// re-matches.
    #[test]
    fn falls_back_to_event_timestamp_when_no_bounds() {
        let ev = vec![json!({
            "src_ip": "10.1.1.10",
            "timestamp": "2026-06-07 11:00:00.000",
            "_nano_detected_at": "2026-06-07T23:30:00Z",
        })];
        let ev2 = vec![json!({
            "src_ip": "10.1.1.10",
            "timestamp": "2026-06-07 11:00:00.000",
            "_nano_detected_at": "2026-06-08T11:40:00Z",
        })];
        let (h1, end1) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &ev);
        let (h2, _) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &ev2);
        assert_eq!(h1, h2);
        assert_eq!(end1.to_rfc3339(), "2026-06-07T11:00:00+00:00");
    }

    /// Live (bake-in) and alerting emissions must NOT share a dedup slot for the
    /// same entity+window, or promoting a rule Live → Alerting over an
    /// overlapping window would suppress its first real alert.
    #[test]
    fn live_and_alert_kinds_do_not_collide() {
        let ev = vec![json!({
            "src_ip": "10.1.1.10",
            "_first_seen": "2026-06-07 10:00:00.000",
            "_last_seen": "2026-06-07 11:00:00.000",
        })];
        let (live, _) = DetectionService::finding_dedup_identity("live", rule_id(), "src_ip", "10.1.1.10", &ev);
        let (alert, _) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &ev);
        assert_ne!(live, alert, "live and alert emissions must be namespaced apart");
    }

    /// NAN-1308 regression: the real OCSF aggregate row shape uses USER-aliased
    /// `first_seen`/`last_seen` (not `_first_seen`/`_last_seen`) and carries a
    /// fluctuating `failures` count. Over a stable activity window the dedup key
    /// must collide despite the count drift — previously this content-hashed the
    /// whole row (including `failures`) and re-emitted every cycle (the flood).
    #[test]
    fn user_aliased_window_dedups_across_count_drift() {
        // Same window (first_seen/last_seen), different `failures` each cycle.
        let cycle1 = vec![json!({
            "src_endpoint.ip": "10.1.4.238",
            "first_seen": "2026-06-08T13:45:33.138Z",
            "last_seen": "2026-06-08T13:49:59.473Z",
            "failures": 6,
            "users": "kmiller, rmartin",
            "_nano_detected_at": "2026-06-08T14:00:29.374Z",
        })];
        let cycle2 = vec![json!({
            "src_endpoint.ip": "10.1.4.238",
            "first_seen": "2026-06-08T13:45:33.138Z",
            "last_seen": "2026-06-08T13:49:59.473Z",
            "failures": 9, // count drifted
            "users": "kmiller, rmartin",
            "_nano_detected_at": "2026-06-08T14:05:31.001Z", // later execution
        })];

        let (h1, end1) = DetectionService::finding_dedup_identity(
            "alert", rule_id(), "src_endpoint.ip", "10.1.4.238", &cycle1,
        );
        let (h2, _) = DetectionService::finding_dedup_identity(
            "alert", rule_id(), "src_endpoint.ip", "10.1.4.238", &cycle2,
        );

        assert_eq!(h1, h2, "same window must collide despite count/exec-time drift");
        // window_end is stamped from last_seen (source time), not now().
        assert_eq!(end1.to_rfc3339(), "2026-06-08T13:49:59.473+00:00");
    }

    /// The canonical `_last_seen` wins over a user-aliased `last_seen` when both
    /// are present (post-injection rows carry both), so the dedup identity is
    /// anchored to the system field.
    #[test]
    fn canonical_window_preferred_over_user_alias() {
        let ev = vec![json!({
            "src_ip": "10.1.1.10",
            "_first_seen": "2026-06-07 10:00:00.000",
            "_last_seen": "2026-06-07 11:00:00.000",
            "first_seen": "1999-01-01 00:00:00.000",
            "last_seen": "1999-01-01 00:00:00.000",
        })];
        let (_, end) = DetectionService::finding_dedup_identity("alert", rule_id(), "src_ip", "10.1.1.10", &ev);
        assert_eq!(end.to_rfc3339(), "2026-06-07T11:00:00+00:00", "must use canonical _last_seen");
    }

    /// NAN-1309 regression: a sliding lookback window's trailing edge drops the
    /// oldest events each cycle, so `_first_seen` drifts upward even on static
    /// data while `_last_seen` (newest activity) stays put. The dedup key must
    /// NOT include the drifting `_first_seen` — same entity + same `_last_seen`
    /// must collide regardless of `_first_seen`, else every cron cycle re-emits
    /// (the static-data flood that survived NAN-1305/1308).
    #[test]
    fn trailing_edge_first_seen_drift_does_not_re_emit() {
        let cycle1 = vec![json!({
            "src_endpoint.ip": "10.1.1.234",
            "_first_seen": "2026-06-08 13:35:00.000",
            "_last_seen": "2026-06-08 13:50:16.652",
        })];
        let cycle2 = vec![json!({
            "src_endpoint.ip": "10.1.1.234",
            // window slid 5 min → oldest events aged out → first_seen advanced...
            "_first_seen": "2026-06-08 13:40:00.000",
            // ...but newest activity (last_seen) is unchanged (static data).
            "_last_seen": "2026-06-08 13:50:16.652",
        })];
        let (h1, _) = DetectionService::finding_dedup_identity(
            "alert", rule_id(), "src_endpoint.ip", "10.1.1.234", &cycle1,
        );
        let (h2, _) = DetectionService::finding_dedup_identity(
            "alert", rule_id(), "src_endpoint.ip", "10.1.1.234", &cycle2,
        );
        assert_eq!(
            h1, h2,
            "first_seen drift on static data must NOT create a new finding"
        );
    }

    // ------------------------------------------------------------------------
    // Real-time window-bucket dedup identity (audit D13)
    // ------------------------------------------------------------------------

    /// D13 core: signals for the same (rule, entity) inside one 60s bucket must
    /// collide (one alert per entity per window), while a signal in a later
    /// bucket re-keys and re-emits.
    #[test]
    fn realtime_same_bucket_collides_later_bucket_re_emits() {
        use chrono::TimeZone;
        let t0 = chrono::Utc.with_ymd_and_hms(2026, 7, 6, 10, 0, 3).unwrap();
        let t1 = chrono::Utc.with_ymd_and_hms(2026, 7, 6, 10, 0, 58).unwrap(); // same minute
        let t2 = chrono::Utc.with_ymd_and_hms(2026, 7, 6, 10, 1, 1).unwrap(); // next minute

        let c0 = realtime_finding_candidate("alert", rule_id(), "src_ip", "10.0.0.9", t0, vec![]);
        let c1 = realtime_finding_candidate("alert", rule_id(), "src_ip", "10.0.0.9", t1, vec![]);
        let c2 = realtime_finding_candidate("alert", rule_id(), "src_ip", "10.0.0.9", t2, vec![]);

        assert_eq!(
            c0.finding_hash, c1.finding_hash,
            "same entity + same bucket must collide"
        );
        assert_ne!(
            c0.finding_hash, c2.finding_hash,
            "a later bucket is new activity and must re-emit"
        );
        // window_end is the bucket start (the identity's activity window).
        assert_eq!(c0.window_end.to_rfc3339(), "2026-07-06T10:00:00+00:00");
        assert_eq!(c2.window_end.to_rfc3339(), "2026-07-06T10:01:00+00:00");
    }

    /// Distinct entities and distinct rules in the same bucket must not collide.
    #[test]
    fn realtime_bucket_distinct_entities_and_rules() {
        use chrono::TimeZone;
        let ts = chrono::Utc.with_ymd_and_hms(2026, 7, 6, 10, 0, 30).unwrap();
        let other_rule = Uuid::parse_str("00000000-0000-0000-0000-0000000000bb").unwrap();

        let a = realtime_finding_candidate("alert", rule_id(), "src_ip", "10.0.0.9", ts, vec![]);
        let b = realtime_finding_candidate("alert", rule_id(), "src_ip", "10.0.0.10", ts, vec![]);
        let c = realtime_finding_candidate("alert", other_rule, "src_ip", "10.0.0.9", ts, vec![]);

        assert_ne!(a.finding_hash, b.finding_hash, "entities must not collide");
        assert_ne!(a.finding_hash, c.finding_hash, "rules must not collide");
    }

    /// Live bake-in and Alerting emissions must be namespaced apart (audit D17
    /// parity): a live emission over a bucket must not suppress the first real
    /// alert after promotion to Alerting.
    #[test]
    fn realtime_bucket_kind_namespaced() {
        use chrono::TimeZone;
        let ts = chrono::Utc.with_ymd_and_hms(2026, 7, 6, 10, 0, 30).unwrap();
        let live = realtime_finding_candidate("live", rule_id(), "src_ip", "10.0.0.9", ts, vec![]);
        let alert =
            realtime_finding_candidate("alert", rule_id(), "src_ip", "10.0.0.9", ts, vec![]);
        assert_ne!(live.finding_hash, alert.finding_hash);
    }

    /// The bucket floors to the containing minute, epoch-aligned.
    #[test]
    fn realtime_window_bucket_floors_to_minute() {
        use chrono::TimeZone;
        let base = chrono::Utc.with_ymd_and_hms(2026, 7, 6, 10, 0, 0).unwrap();
        for secs in [0, 1, 30, 59] {
            assert_eq!(
                realtime_window_bucket(base + chrono::Duration::seconds(secs)),
                base,
                "second {secs} must floor to the minute start"
            );
        }
        assert_eq!(
            realtime_window_bucket(base + chrono::Duration::seconds(60)),
            base + chrono::Duration::seconds(60)
        );
        // Sub-second precision floors too.
        assert_eq!(
            realtime_window_bucket(base + chrono::Duration::milliseconds(59_999)),
            base
        );
    }

    /// The real-time identity is DERIVED FROM (not a fork of) the scheduled
    /// path's `finding_dedup_identity`: it must be byte-identical to hashing an
    /// aggregate whose `_last_seen` is the bucket start. This pins the shared
    /// derivation so the two paths can never silently diverge.
    #[test]
    fn realtime_identity_matches_scheduled_aggregate_derivation() {
        use chrono::TimeZone;
        let ts = chrono::Utc.with_ymd_and_hms(2026, 7, 6, 10, 0, 45).unwrap();
        let bucket = realtime_window_bucket(ts);

        let candidate =
            realtime_finding_candidate("alert", rule_id(), "src_ip", "10.0.0.9", ts, vec![]);
        let scheduled_events = vec![json!({
            "_first_seen": bucket.to_rfc3339(),
            "_last_seen": bucket.to_rfc3339(),
        })];
        let (scheduled_hash, scheduled_end) = DetectionService::finding_dedup_identity(
            "alert",
            rule_id(),
            "src_ip",
            "10.0.0.9",
            &scheduled_events,
        );

        assert_eq!(candidate.finding_hash, scheduled_hash);
        assert_eq!(candidate.window_end, scheduled_end);
    }

    /// But genuinely new activity — a later `_last_seen` — must still re-emit.
    #[test]
    fn advancing_last_seen_re_emits() {
        let earlier = vec![json!({
            "src_endpoint.ip": "10.1.1.234",
            "_first_seen": "2026-06-08 13:35:00.000",
            "_last_seen": "2026-06-08 13:50:16.652",
        })];
        let later = vec![json!({
            "src_endpoint.ip": "10.1.1.234",
            "_first_seen": "2026-06-08 13:35:00.000",
            "_last_seen": "2026-06-08 13:58:42.100", // new logon arrived
        })];
        let (h1, _) = DetectionService::finding_dedup_identity(
            "alert", rule_id(), "src_endpoint.ip", "10.1.1.234", &earlier,
        );
        let (h2, _) = DetectionService::finding_dedup_identity(
            "alert", rule_id(), "src_endpoint.ip", "10.1.1.234", &later,
        );
        assert_ne!(h1, h2, "a later last_seen is new activity and must re-emit");
    }
}

#[cfg(test)]
mod matched_events_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kind_namespaces_live_and_alert() {
        // Audit D17: Live bake-in and Alerting must record/filter under distinct
        // namespaces so bake-in records don't suppress the first real alert.
        assert_eq!(MatchedEventKind::for_mode(RuleMode::Alerting), MatchedEventKind::Alert);
        assert_eq!(MatchedEventKind::for_mode(RuleMode::Live), MatchedEventKind::Live);
        // Staging/Paused never reach execution; treated as bake-in if they did.
        assert_eq!(MatchedEventKind::for_mode(RuleMode::Staging), MatchedEventKind::Live);
        assert_eq!(MatchedEventKind::for_mode(RuleMode::Paused), MatchedEventKind::Live);
        assert_eq!(MatchedEventKind::Live.as_str(), "live");
        assert_eq!(MatchedEventKind::Alert.as_str(), "alert");
    }

    #[test]
    fn matched_event_id_prefers_log_id_then_id_then_hash() {
        assert_eq!(
            matched_event_id(&json!({"log_id": "L1", "id": "I1", "x": 1})),
            "L1"
        );
        assert_eq!(matched_event_id(&json!({"id": "I1", "x": 1})), "I1");
        // No log_id/id → stable SHA-256 of the canonical JSON.
        let h1 = matched_event_id(&json!({"x": 1, "y": 2}));
        let h2 = matched_event_id(&json!({"x": 1, "y": 2}));
        assert_eq!(h1, h2, "hash must be stable for identical content");
        assert_eq!(h1.len(), 64, "sha256 hex is 64 chars");
        assert_ne!(h1, matched_event_id(&json!({"x": 1, "y": 3})));
    }

    #[test]
    fn matched_event_id_ignores_injected_nano_fields() {
        // Codex/D5: filter runs on the raw event, record runs AFTER
        // inject_detected_at adds `_nano_detected_at`. The fallback id must be
        // identical either way, or the event re-alerts forever.
        let raw = json!({"src_ip": "10.0.0.1", "action": "login"});
        let mut injected = raw.clone();
        injected
            .as_object_mut()
            .unwrap()
            .insert("_nano_detected_at".to_string(), json!("2026-07-05T12:00:00Z"));
        assert_eq!(matched_event_id(&raw), matched_event_id(&injected));
    }

    #[test]
    fn regression_p1_7_detection_service_entity_resolution_json_string_and_array() {
        let ev = json!({
            "unmapped": {
                "req": "{\"principal_subject\":\"alice@corp.io\"}",
                "user_groups": "[\"system:masters\",\"ops\"]"
            }
        });
        assert_eq!(
            DetectionService::get_string_field_from_event(&ev, "req.principal_subject").as_deref(),
            Some("alice@corp.io")
        );
        assert_eq!(
            DetectionService::get_string_field_from_event(&ev, "unmapped.user_groups").as_deref(),
            Some("system:masters")
        );
        assert_eq!(
            DetectionService::get_string_fields_from_event(&ev, "unmapped.user_groups"),
            vec!["system:masters".to_string(), "ops".to_string()]
        );
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Thin NanoStore query & `nano-spool` transport adapter for the native Tier-0/Tier-1
//! detection signal pipeline (`NAN-6027`, split into `nanosiem-rules` in `NAN-6143`).
//!
//! All storage-agnostic rule decision logic (mode gating, weighted risk scoring, tenant scope,
//! dedup/suppression cache, per-rule `FindingRateBreaker`, OCSF `2004` finding construction,
//! PostgreSQL alert/outbox/recovery persistence, GDPR fencing, gap reconciliation, and case
//! grouping / shadow investigation / webhook hook dispatch) lives in
//! [`nanosiem_rules::detection::nano_signals`].
//!
//! This module retains ONLY the `nano-spool` & `NanoOcsfBackend` boundaries:
//! - Tier-0 nPL tier classification (`classify_npl_tier`, `is_tier0_realtime_eligible`,
//!   `build_tier0_rule_specs`, `tier0_rules_fingerprint`)
//! - [`SpoolTier0Transport`]: [`NanoSignalEndpointTransport`] implementation over
//!   [`nano_spool::detection::Tier0IngestClient`]
//! - [`NanoSignalProcessor`]: facade wiring [`NanoSignalEngine`] to `Tier0IngestClient`s and
//!   `PUT /internal/detections/tier0/rules` fan-out
//! - [`list_nano_ioc_feed_names`]: NanoStore segment query for retro-hunt IOC feed discovery

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Result};
use chrono::Utc;
use futures::future::BoxFuture;
pub use nano_spool::detection::{classify_npl_tier, DetectionTier};
use nano_spool::detection::{
    RuleLoadReport, Tier0IngestClient, Tier0RuleSpec, Tier0Signal,
};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::extensions::{CaseGroupingHook, ShadowInvestigationHook};
use nanosiem_core::models::DetectionRule;
use nanosiem_core::webhooks::WebhookService;
use nanosiem_rules::detection::nano_signals::{
    is_tier0_realtime_eligible_with, NanoSignalEndpointTransport, NanoSignalEngine,
    Tier0BreakerStatus, Tier0DrainPage, Tier0EndpointStatus,
};
/// Re-exported from `nanosiem-rules` (NAN-6143).
///
/// Note on the `NAN-6143` crate boundary: `NanoSignalEvaluator`'s Tier-0 methods
/// take `&Tier0SignalRecord` (the storage-agnostic wire type in `nanosiem-rules`)
/// rather than `&nano_spool::detection::Tier0Signal`. Callers in `nanosiem-search`
/// can convert owned pages without cloning via [`tier0_signal_into_record`] or
/// borrowed signals via [`tier0_signal_to_record`].
pub use nanosiem_rules::detection::nano_signals::{
    compute_per_event_signal_dedup_hash, compute_signal_dedup_hash,
    effective_suppression_window_secs, estimate_tier0_gap_start_ms, load_global_risk_weight,
    parse_nano_ocsf_ingest_urls, resolve_nano_ocsf_ingest_urls, rule_tenant_scope,
    rule_tenant_scope_with_fallback, rule_uuid_to_tier0_id, severity_label,
    signal_tenant_in_rule_scope, stamp_scan_truncated, store_nano_detection_match,
    NanoSignalDrainReport, NanoSignalEvaluator, NanoSignalOutcome, NanoSignalPlan,
    NanoSignalProcessorConfig, NanoTier1BatchReport, PendingTier0Gap, Tier0SignalRecord,
    DEFAULT_FINDINGS_RETRY_ATTEMPTS, DEFAULT_FINDINGS_RETRY_BASE_BACKOFF_MS,
    DEFAULT_PENDING_FINDINGS_RETRY_CAP, DEFAULT_PENDING_FINDINGS_RETRY_MAX_BYTES,
    DEFAULT_SIGNAL_DEDUP_CACHE_CAPACITY, DEFAULT_SIGNAL_POLL_INTERVAL_MS,
    DEFAULT_SUPPRESSION_WINDOW_SECS, DEFAULT_TIER0_RULE_SYNC_SECS,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use super::detections::NanoDetectionAlert;

/// Returns `true` when `rule` should execute in-flight in `nanostore`'s Tier-0 real-time engine:
/// active (`Live` or `Alerting`), non-archived, non-retro-hunt, `logs` dataset, `RealTime`
/// detection mode, and stateless single-event nPL query (`DetectionTier::Tier0Realtime`).
pub fn is_tier0_realtime_eligible(rule: &DetectionRule) -> bool {
    is_tier0_realtime_eligible_with(rule, |query| {
        matches!(classify_npl_tier(query, 1), Ok(DetectionTier::Tier0Realtime))
    })
}

/// Convert all eligible active real-time rules from PostgreSQL into [`Tier0RuleSpec`]s for
/// `PUT /internal/detections/tier0/rules`.
pub fn build_tier0_rule_specs(rules: &[DetectionRule]) -> Vec<Tier0RuleSpec> {
    let mut specs: Vec<Tier0RuleSpec> = rules
        .iter()
        .filter(|r| is_tier0_realtime_eligible(r))
        .map(|r| {
            // Carbon-16 P0-1 + Mythos f026: EVERY rule is tenant-pinned. An explicit
            // `tenant:<id>` tag pins it there; an untagged rule is pinned to this deployment's
            // own tenant. `tenant_id: None` would make the Tier-0 engine evaluate the rule
            // against every tenant's events and raise this deployment's alerts on them.
            let tenant_id = Some(rule_tenant_scope(r));
            Tier0RuleSpec {
                rule_id: rule_uuid_to_tier0_id(r.id),
                rule_uid: r.id.to_string(),
                name: r.name.clone(),
                tenant_id,
                npl_query: r.query.clone(),
                class_uid_hint: None,
                severity: severity_label(r.severity).to_string(),
                enabled: true,
            }
        })
        .collect();
    specs.sort_by(|a, b| a.rule_uid.cmp(&b.rule_uid));
    specs
}

/// Compute a deterministic SHA-256 fingerprint over a rule set so the sync loop only pushes
/// `PUT /internal/detections/tier0/rules` when rule definitions actually change.
pub fn tier0_rules_fingerprint(specs: &[Tier0RuleSpec]) -> String {
    let mut hasher = Sha256::new();
    for s in specs {
        hasher.update(s.rule_id.to_le_bytes());
        hasher.update((s.rule_uid.len() as u64).to_le_bytes());
        hasher.update(s.rule_uid.as_bytes());
        hasher.update((s.name.len() as u64).to_le_bytes());
        hasher.update(s.name.as_bytes());
        hasher.update((s.npl_query.len() as u64).to_le_bytes());
        hasher.update(s.npl_query.as_bytes());
        hasher.update((s.severity.len() as u64).to_le_bytes());
        hasher.update(s.severity.as_bytes());
        hasher.update([u8::from(s.enabled)]);
        if let Some(ref tid) = s.tenant_id {
            hasher.update((tid.len() as u64).to_le_bytes());
            hasher.update(tid.as_bytes());
        } else {
            hasher.update(0u64.to_le_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

/// Convert a `nano-spool` [`Tier0Signal`] by value into the storage-agnostic
/// [`Tier0SignalRecord`] consumed by [`NanoSignalEvaluator`] without cloning
/// strings or the `matched_event` JSON tree on the Tier-0 hot path.
pub fn tier0_signal_into_record(sig: Tier0Signal) -> Tier0SignalRecord {
    Tier0SignalRecord {
        seq: sig.seq,
        event_id: sig.event_id,
        tenant_id: sig.tenant_id,
        source_type: sig.source_type,
        class_uid: sig.class_uid,
        ocsf_version: sig.ocsf_version,
        event_time_ms: sig.event_time_ms,
        ingest_time_ms: sig.ingest_time_ms,
        rule_id: sig.rule_id,
        rule_uid: sig.rule_uid,
        rule_name: sig.rule_name,
        severity: sig.severity,
        matched_event: sig.matched_event,
    }
}

/// Convert a borrowed `nano-spool` [`Tier0Signal`] into the storage-agnostic
/// [`Tier0SignalRecord`] consumed by [`NanoSignalEvaluator`].
pub fn tier0_signal_to_record(sig: &Tier0Signal) -> Tier0SignalRecord {
    Tier0SignalRecord {
        seq: sig.seq,
        event_id: sig.event_id.clone(),
        tenant_id: sig.tenant_id.clone(),
        source_type: sig.source_type.clone(),
        class_uid: sig.class_uid,
        ocsf_version: sig.ocsf_version.clone(),
        event_time_ms: sig.event_time_ms,
        ingest_time_ms: sig.ingest_time_ms,
        rule_id: sig.rule_id,
        rule_uid: sig.rule_uid.clone(),
        rule_name: sig.rule_name.clone(),
        severity: sig.severity.clone(),
        matched_event: sig.matched_event.clone(),
    }
}

/// `nano-spool` HTTP transport implementation of [`NanoSignalEndpointTransport`].
struct SpoolTier0Transport {
    endpoint_url: String,
    client: Tier0IngestClient,
    last_rules_fingerprint: Mutex<Option<String>>,
}

impl SpoolTier0Transport {
    fn new(client: Tier0IngestClient) -> Self {
        let endpoint_url = client.base_url().to_string();
        Self {
            endpoint_url,
            client,
            last_rules_fingerprint: Mutex::new(None),
        }
    }
}

impl NanoSignalEndpointTransport for SpoolTier0Transport {
    fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    fn matches_url(&self, needle: &str) -> bool {
        self.endpoint_url == needle || self.client.ingest_url() == needle
    }

    fn invalidate_rules_sync_cache(&self) {
        *self
            .last_rules_fingerprint
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn drain_signals(&self, since_seq: u64, limit: usize) -> BoxFuture<'_, Result<Tier0DrainPage>> {
        Box::pin(async move {
            let page = self.client.drain_signals(since_seq, limit).await?;
            Ok(Tier0DrainPage {
                boot_id: page.boot_id,
                signals: page
                    .signals
                    .into_iter()
                    .map(tier0_signal_into_record)
                    .collect(),
                next_seq: page.next_seq,
                latest_seq: page.latest_seq,
                oldest_seq: page.oldest_seq,
                dropped_total: page.dropped_total,
                max_evicted_seq: page.max_evicted_seq,
                signals_throttled: page.signals_throttled,
                signals_suppressed_total: page.signals_suppressed_total,
                throttled_rules: page.throttled_rules,
            })
        })
    }

    fn status(&self) -> BoxFuture<'_, Result<Tier0EndpointStatus>> {
        Box::pin(async move {
            let status = self.client.status().await?;
            Ok(Tier0EndpointStatus {
                breaker: status.breaker.map(|b| Tier0BreakerStatus {
                    active_throttled_rules: b.active_throttled_rules,
                    signals_suppressed_total: b.signals_suppressed_total,
                    throttled_rules: b.throttled_rules,
                }),
            })
        })
    }

    fn ingest_findings_2004<'a>(
        &'a self,
        tenant_hdr: Option<&'a str>,
        findings: &'a [Value],
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.client
                .ingest_ocsf_events("signals", tenant_hdr, findings)
                .await
        })
    }
}

/// Native `nanostore` Real-Time & Unified Signal Processor (`NAN-6027`, hardened in `NAN-6032`,
/// split into `nanosiem-rules` in `NAN-6143`).
///
/// Thin transport facade over [`NanoSignalEngine`] wiring Multi-VM [`Tier0IngestClient`]
/// endpoints and Tier-0 rule compilation/sync (`PUT /internal/detections/tier0/rules`).
pub struct NanoSignalProcessor {
    engine: NanoSignalEngine,
    spool_endpoints: Vec<Arc<SpoolTier0Transport>>,
    last_published_pg_rules_fp: Mutex<Option<String>>,
}

impl NanoSignalProcessor {
    /// Create a new processor backed by PostgreSQL + configured `nanostore` HTTP ingest endpoint(s).
    pub fn new(pg_pool: PgPool, config: NanoSignalProcessorConfig) -> Self {
        let spool_endpoints: Vec<Arc<SpoolTier0Transport>> = config
            .effective_ingest_urls()
            .into_iter()
            .filter_map(|url| match Tier0IngestClient::from_ingest_url(&url) {
                Ok(c) => Some(Arc::new(SpoolTier0Transport::new(c))),
                Err(err) => {
                    tracing::warn!(url, error = %err, "Invalid NANO_OCSF_INGEST_URL(S) entry for NanoSignalProcessor");
                    None
                }
            })
            .collect();
        let transports: Vec<Arc<dyn NanoSignalEndpointTransport>> = spool_endpoints
            .iter()
            .map(|ep| Arc::clone(ep) as Arc<dyn NanoSignalEndpointTransport>)
            .collect();
        let engine = NanoSignalEngine::new(pg_pool, config, transports)
            .with_risk_stage_reader(nano_spool::query::risk_stage_fields);
        Self {
            engine,
            spool_endpoints,
            last_published_pg_rules_fp: Mutex::new(None),
        }
    }

    /// Override retry attempts, base backoff (ms), and pending retry buffer capacity for OCSF `2004`
    /// findings emission (`A4.3`).
    pub fn with_findings_retry_policy(
        mut self,
        max_attempts: usize,
        base_backoff_ms: u64,
        buffer_cap: usize,
    ) -> Self {
        self.engine =
            self.engine
                .with_findings_retry_policy(max_attempts, base_backoff_ms, buffer_cap);
        self
    }

    /// Number of OCSF `2004` Detection Findings currently waiting in the bounded retry buffer (`A4.3`).
    pub fn pending_findings_retry_len(&self) -> usize {
        self.engine.pending_findings_retry_len()
    }

    /// Cumulative count of oldest OCSF `2004` findings evicted because the retry buffer filled (`A4.3`).
    pub fn findings_retry_dropped_total(&self) -> u64 {
        self.engine.findings_retry_dropped_total()
    }

    /// Inspect any in-memory pending Tier-0 gap `(gap_start_ms, reason)` awaiting Tier-1 reconciliation (`A4.2`).
    pub fn pending_tier0_gap_in_memory(&self) -> Option<(i64, String)> {
        self.engine.pending_tier0_gap_in_memory()
    }

    /// Inspect full in-memory gap state including bounded upper bound and monotonic generation (`P1-06`).
    pub fn pending_tier0_gap_state_in_memory(&self) -> Option<PendingTier0Gap> {
        self.engine.pending_tier0_gap_state_in_memory()
    }

    /// Record a Tier-0 gap start timestamp in memory, keeping the earliest un-reconciled start
    /// and advancing the monotonic gap generation (`A4.2`, `P1-06`).
    pub fn record_tier0_gap_in_memory(&self, gap_start_ms: i64, reason: impl Into<String>) {
        self.engine.record_tier0_gap_in_memory(gap_start_ms, reason)
    }

    /// Clear any in-memory pending Tier-0 gap marker (`A4.2`).
    pub fn clear_tier0_gap_in_memory(&self) {
        self.engine.clear_tier0_gap_in_memory()
    }

    pub fn with_ingest_client(self, client: Tier0IngestClient) -> Self {
        self.with_ingest_clients(vec![client])
    }

    /// Attach multiple Multi-VM `nanostore` ingest endpoints (P1-9).
    pub fn with_ingest_clients(mut self, clients: Vec<Tier0IngestClient>) -> Self {
        let spool_endpoints: Vec<Arc<SpoolTier0Transport>> = clients
            .into_iter()
            .map(|c| Arc::new(SpoolTier0Transport::new(c)))
            .collect();
        let transports: Vec<Arc<dyn NanoSignalEndpointTransport>> = spool_endpoints
            .iter()
            .map(|ep| Arc::clone(ep) as Arc<dyn NanoSignalEndpointTransport>)
            .collect();
        self.spool_endpoints = spool_endpoints;
        self.engine = self.engine.with_transports(transports);
        self
    }

    pub fn with_case_grouping(mut self, hook: Arc<dyn CaseGroupingHook>) -> Self {
        self.engine = self.engine.with_case_grouping(hook);
        self
    }

    pub fn with_shadow_investigation(mut self, hook: Arc<dyn ShadowInvestigationHook>) -> Self {
        self.engine = self.engine.with_shadow_investigation(hook);
        self
    }

    pub fn with_webhook_service(mut self, service: WebhookService) -> Self {
        self.engine = self.engine.with_webhook_service(service);
        self
    }

    pub fn config(&self) -> &NanoSignalProcessorConfig {
        self.engine.config()
    }

    pub fn last_seq(&self) -> u64 {
        self.engine.last_seq()
    }

    pub fn endpoint_last_seq(&self, endpoint_url: &str) -> Option<u64> {
        self.engine.endpoint_last_seq(endpoint_url)
    }

    pub fn endpoint_count(&self) -> usize {
        self.engine.endpoint_count()
    }

    pub fn suppression_cache_len(&self) -> usize {
        self.engine.suppression_cache_len()
    }

    pub fn has_ingest_client(&self) -> bool {
        self.engine.has_ingest_client()
    }

    /// Force-clear cached rule fingerprints across all endpoints (and the PG snapshot cache) so
    /// the next `sync_tier0_rules` pushes unconditionally.
    pub fn invalidate_rules_sync_cache(&self) {
        *self
            .last_published_pg_rules_fp
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.engine.invalidate_rules_sync_cache();
    }

    /// Hot-swap eligible Tier-0 real-time rules to ALL configured `nanostore` ingest endpoints
    /// (`PUT /internal/detections/tier0/rules`, P1-9).
    ///
    /// Tracks per-endpoint rule fingerprints so healthy endpoints skip redundant pushes while
    /// restarted or newly recovered endpoints still receive the current rule set.
    pub async fn sync_tier0_rules(
        &self,
        rules: &[DetectionRule],
        force: bool,
    ) -> Result<Option<RuleLoadReport>> {
        let specs = build_tier0_rule_specs(rules);
        let fp = tier0_rules_fingerprint(&specs);

        // Publish canonical Tier-0 rules snapshot into PostgreSQL `nanostore_control_state` so
        // dynamically autoscaled Multi-VM HPA ingest pods hydrate & converge via LISTEN/NOTIFY.
        let pg_changed = force
            || self
                .last_published_pg_rules_fp
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_deref()
                != Some(fp.as_str());
        if pg_changed {
            let payload = serde_json::json!({ "rules": &specs });
            match nanosiem_core::nanostore_control_plane::publish_control_state(
                self.engine.pg_pool(),
                nanosiem_core::nanostore_control_plane::DOMAIN_TIER0_RULES,
                &payload,
            )
            .await
            {
                Ok(_) => {
                    *self
                        .last_published_pg_rules_fp
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(fp.clone());
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Failed publishing Tier-0 rules to nanostore_control_state (will retry)"
                    );
                }
            }
        }

        if self.spool_endpoints.is_empty() {
            return Ok(None);
        }

        let mut last_report: Option<RuleLoadReport> = None;
        let mut last_err: Option<anyhow::Error> = None;
        for ep in &self.spool_endpoints {
            if !force {
                let unchanged = ep
                    .last_rules_fingerprint
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_deref()
                    == Some(fp.as_str());
                if unchanged {
                    continue;
                }
            }
            match ep.client.sync_rules(&specs).await {
                Ok(report) => {
                    *ep.last_rules_fingerprint
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(fp.clone());
                    last_report = Some(report);
                }
                Err(err) => {
                    tracing::warn!(
                        endpoint = %ep.endpoint_url,
                        error = %err,
                        "Failed to sync Tier-0 rules to nanostore endpoint"
                    );
                    last_err = Some(err);
                }
            }
        }
        if last_report.is_some() {
            Ok(last_report)
        } else if let Some(err) = last_err {
            Err(err)
        } else {
            Ok(None)
        }
    }

    pub async fn persist_tier0_gap_checked(&self, gap_start_ms: i64, reason: &str) -> Result<()> {
        self.engine
            .persist_tier0_gap_checked(gap_start_ms, reason)
            .await
    }

    pub async fn persist_tier0_gap(&self, gap_start_ms: i64, reason: &str) {
        self.engine.persist_tier0_gap(gap_start_ms, reason).await
    }

    pub async fn load_pending_tier0_gap_state(&self) -> Option<PendingTier0Gap> {
        self.engine.load_pending_tier0_gap_state().await
    }

    pub async fn load_pending_tier0_gap(&self) -> Option<(i64, String)> {
        self.engine.load_pending_tier0_gap().await
    }

    pub async fn mark_tier0_gap_interval_reconciled(
        &self,
        expected: &PendingTier0Gap,
        scanned_from_ms: i64,
        scanned_to_ms: i64,
    ) -> bool {
        self.engine
            .mark_tier0_gap_interval_reconciled(expected, scanned_from_ms, scanned_to_ms)
            .await
    }

    pub async fn mark_tier0_gap_reconciled(&self, reconciled_up_to_ms: i64) {
        self.engine
            .mark_tier0_gap_reconciled(reconciled_up_to_ms)
            .await
    }

    pub async fn drain_and_process_once(
        &self,
        rules: &[DetectionRule],
    ) -> Result<NanoSignalDrainReport> {
        self.engine.drain_and_process_once(rules).await
    }

    pub async fn process_tier1_alerts(
        &self,
        rules_by_id: &HashMap<String, &DetectionRule>,
        alerts: &[NanoDetectionAlert],
    ) -> NanoTier1BatchReport {
        self.engine.process_tier1_alerts(rules_by_id, alerts).await
    }

    pub async fn flush_findings_2004(
        &self,
        pending_by_tenant: HashMap<Option<String>, Vec<Value>>,
    ) -> usize {
        self.engine.flush_findings_2004(pending_by_tenant).await
    }

    /// Durable through-time of the first Tier-0 endpoint (tests and diagnostics).
    pub fn tier0_durable_through_ms(&self) -> Option<i64> {
        self.engine.tier0_durable_through_ms()
    }

    /// Whether the findings outbox may still hold undelivered rows.
    pub fn findings_outbox_maybe_rows(&self) -> bool {
        self.engine.findings_outbox_maybe_rows()
    }

    #[cfg(test)]
    async fn flush_findings_2004_with_limits(
        &self,
        pending_by_tenant: HashMap<Option<String>, Vec<Value>>,
        max_chunk_items: usize,
        max_chunk_bytes: usize,
    ) -> usize {
        self.engine
            .flush_findings_2004_with_limits(pending_by_tenant, max_chunk_items, max_chunk_bytes)
            .await
    }

    #[cfg(test)]
    async fn dispatch_pending_alert_hooks_idempotent(
        &self,
        rule: &DetectionRule,
        rule_repo: &nanosiem_core::db::repository::DetectionRuleRepository,
        alert: &nanosiem_core::models::Alert,
        is_fresh_alert: bool,
    ) -> Result<()> {
        self.engine
            .dispatch_pending_alert_hooks_idempotent(rule, rule_repo, alert, is_fresh_alert)
            .await
    }

    #[cfg(test)]
    async fn drain_pending_alert_hooks(
        &self,
        rules_by_id: &HashMap<String, &DetectionRule>,
        rule_repo: &nanosiem_core::db::repository::DetectionRuleRepository,
    ) {
        self.engine
            .drain_pending_alert_hooks(rules_by_id, rule_repo)
            .await
    }

    #[cfg(test)]
    fn with_evaluator<R>(&self, f: impl FnOnce(&mut NanoSignalEvaluator) -> R) -> R {
        self.engine.with_evaluator(f)
    }
}

/// Discover distinct live IOC feed names observed in `nanostore` OCSF segments under fail-closed
/// [`ScopeSet`] RBAC (used by `GET /api/rules/retro-hunt/feeds` in zero-ClickHouse mode).
/// Default lookback window (days) for IOC feed name discovery (`GET /api/rules/retro-hunt/feeds`),
/// preventing all-time uncached full-store scans (Carbon #480 #3).
const IOC_FEED_DISCOVERY_LOOKBACK_DAYS: i64 = 30;

pub async fn list_nano_ioc_feed_names(
    backend: &Arc<super::backend::NanoOcsfBackend>,
    scope: &ScopeSet,
) -> Result<Vec<String>> {
    use nano_spool::query::gear1::QueryCancelContext;
    use nano_spool::query::{optimize_plan, NplPlan, PipeStage};
    use nano_spool::types::FilterExpr;

    let cancel = Arc::new(super::agentlane::AgentLaneCancelToken::new());
    let mut drop_cancel = super::CancelTokenDropGuard::new(Some(Arc::clone(&cancel)));
    let lane_permit = backend
        .lane_controller()
        .acquire(super::lanes::QueryLane::Interactive, Some(cancel.as_ref()))
        .await
        .map_err(|e| anyhow!("list_nano_ioc_feed_names admission failed: {e}"))?;

    let this = Arc::clone(backend);
    let scope = scope.clone();
    let worker_cancel = Arc::clone(&cancel);

    let res = tokio::task::spawn_blocking(move || {
        let _lane_permit = lane_permit;
        if worker_cancel.is_cancelled() {
            return Err(anyhow!("list_nano_ioc_feed_names cancelled"));
        }
        let _ = this.store().refresh_if_changed_nonblocking_sidecars();
        let snap = this.store().snapshot();
        if snap.segments.is_empty() {
            return Ok(Vec::new());
        }
        let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);
        let lookback_ms =
            (Utc::now() - chrono::Duration::days(IOC_FEED_DISCOVERY_LOOKBACK_DAYS))
                .timestamp_millis();
        // Carbon #480 #3: route through `resolve_segments_for_query_with_hints_and_cancel`
        // (uses bounded LRU reader cache + finite lookback window instead of opening 100% of
        // all-time segments uncached).
        let active_segs = this
            .resolve_segments_for_query_with_hints_and_cancel(
                &snap,
                &rbac,
                None,
                None,
                Some(lookback_ms),
                None,
                Some(&worker_cancel),
            )
            .map_err(|e| anyhow!("list_nano_ioc_feed_names segment resolve failed: {e}"))?
            .segments;
        if active_segs.is_empty() {
            return Ok(Vec::new());
        }
        let plan = optimize_plan(NplPlan {
            search: FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: nano_spool::types::CmpOp::Gte,
                value: lookback_ms.to_string(),
            },
            stages: vec![
                PipeStage::Head(25_000),
                PipeStage::Table(vec![
                    "enrichments.ioc_feed".to_string(),
                    "enrichments.ioc_source".to_string(),
                    "enrichments.provider".to_string(),
                    "unmapped.ioc_feed".to_string(),
                    "unmapped.enrichment_name".to_string(),
                ]),
            ],
        });
        let qctx = QueryCancelContext::with_cancel_flag(worker_cancel.cancel_flag_arc());
        let qctx_cb = qctx.clone();
        let _cb_guard = worker_cancel.register_scoped_interrupt(move || qctx_cb.cancel());
        let (qres, _) = this
            .engine()
            .execute_plan_with_cancel(&plan, &active_segs, &rbac, None, Some(&qctx))?;
        let mut feeds = BTreeSet::new();
        for row in qres.rows {
            for col in [
                "enrichments.ioc_feed",
                "enrichments.ioc_source",
                "enrichments.provider",
                "unmapped.ioc_feed",
                "unmapped.enrichment_name",
            ] {
                if let Some(val) = row.get(col) {
                    collect_feed_values(val, &mut feeds);
                }
            }
        }
        Ok(feeds.into_iter().take(500).collect())
    })
    .await
    .map_err(|e| anyhow!("list_nano_ioc_feed_names worker failed: {e}"))?;
    drop_cancel.disarm();
    res
}

fn collect_feed_values(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::String(s) => {
            for part in s.split(',') {
                let t = part.trim();
                if !t.is_empty() {
                    out.insert(t.to_string());
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_feed_values(item, out);
            }
        }
        _ => {}
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, TimeZone};
    use nano_spool::detection::Tier0SignalRingBuffer;
    use nano_spool::ingest::server::{serve_with_config, IngestServerConfig};
    use nano_spool::ingest::ParserRegistry;
    use nanosiem_core::db::repository::{AlertRepository, DetectionRuleRepository};
    use nanosiem_core::detection::risk::RiskModifier;
    use nanosiem_core::models::detection_rule::AiTriageHints;
    use nanosiem_core::models::{Alert, AlertMode, DetectionMode, RuleMode, Severity};
    use nanosiem_rules::detection::nano_signals::{
        chunk_findings_by_count_and_bytes, chunk_outbox_items_with_per_finding_idempotency,
        OutboxChunkItem,
    };
    use serde_json::json;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use uuid::Uuid;

    /// NAN-6320 f108: score, entity and factors of `queries` are what they were in v2.7.6, where
    /// every risk field on a row was believed. Returns how many of them have a `| risk` stage.
    fn assert_risk_results_unchanged(queries: &[(String, String)]) -> usize {
        use nano_spool::query::PipeStage;
        const RISK_FIELDS: [&str; 6] = [
            "raw_risk_score",
            "risk_weight",
            "risk_entity",
            "risk_entity_field",
            "risk_entity_type",
            "risk_factors",
        ];
        let now = Utc::now();
        let mut with_risk = 0;
        for (name, query) in queries {
            // The fields the engine itself writes for this query. A few rules use commands that
            // nano handles before this parser sees them (`sequence`, `prevalence`).
            let query_text = nanosiem_core::query::strip_comments(query);
            let written: Vec<String> = match nano_spool::query::parse_npl(&query_text) {
                Ok(plan) => plan
                    .stages
                    .into_iter()
                    .filter_map(|stage| match stage {
                        PipeStage::Eval { target, .. } => Some(target),
                        _ => None,
                    })
                    .collect(),
                Err(_) => nano_spool::query::risk_stage_fields(&query_text)
                    .unwrap_or_else(|| panic!("{name}: the risk stage cannot be read")),
            };
            let written: Vec<&str> =
                RISK_FIELDS.into_iter().filter(|f| written.iter().any(|w| w == f)).collect();
            let named = RISK_FIELDS.iter().any(|f| query_text.contains(f))
                || nano_spool::query::risk_stage_fields(&query_text).is_some_and(|f| !f.is_empty());
            assert_eq!(named, !written.is_empty(), "{name}: names risk fields nano does not write");
            with_risk += usize::from(!written.is_empty());
            let mut row = json!({
                "event_time_ms": now.timestamp_millis(),
                "user": { "name": "alice" },
                "device": { "hostname": "ws-01" },
            });
            for field in written {
                row[field] = match field {
                    "raw_risk_score" => json!(63),
                    "risk_weight" => json!(2),
                    "risk_entity" => json!("ws-77"),
                    "risk_entity_field" => json!("device.hostname"),
                    "risk_entity_type" => json!("host"),
                    _ => json!("Factor of the rule"),
                };
            }
            for alert_mode in [AlertMode::PerEvent, AlertMode::Grouped] {
                let mut rule = sample_rule(RuleMode::Alerting, alert_mode, DetectionMode::Scheduled);
                rule.query = query.clone();
                rule.risk_entity_field = None;
                // Rows of `dataset=risk` are nano's own, so all their fields are still believed.
                let mut before = rule.clone();
                before.dataset = Some("risk".to_string());
                let alert = NanoDetectionAlert {
                    rule_id: rule.id.to_string(),
                    rule_name: rule.name.clone(),
                    tenant_id: None,
                    severity: "high".to_string(),
                    entity_key: "ws-01".to_string(),
                    match_count: 1,
                    window_start_ms: now.timestamp_millis() - 300_000,
                    window_end_ms: now.timestamp_millis(),
                    window_bucket_start_ms: now.timestamp_millis() - 300_000,
                    dedup_hash: "hash".to_string(),
                    is_late_arrival_backcheck: false,
                    matched_rows: vec![row.clone()],
                    scan_truncated: false,
                };
                let result = |rule: &DetectionRule| {
                    let plan = nanosiem_rules::detection::nano_signals::NanoSignalEvaluator::new(300, 16)
                        .with_risk_stage_reader(nano_spool::query::risk_stage_fields)
                        .evaluate_tier1_alert(rule, &alert, 1.0, now);
                    (plan.risk_result, plan.risk_entity_type, plan.dedup_hash)
                };
                assert_eq!(result(&rule), result(&before), "{name}");
            }
        }
        with_risk
    }

    /// Every way to write a `| risk` stage, and whether nano records the entity's field name.
    const RISK_FORMS: [(&str, bool); 16] = [
        ("class_uid=1007 | risk score=70 entity=user.name", true),
        ("class_uid=1007\n| risk\n  score=70\n  entity=user.name\n  factor=\"tool\"", true),
        ("class_uid=1007 |\trisk\tscore=70\tentity=user.name", true),
        ("class_uid=1007 | RISK score=70 entity=user.name", true),
        ("class_uid=1007 // why\n| risk score=70 entity=user.name", true),
        ("class_uid=1007 | /* why */ risk score=70 /* | */ entity=user.name", true),
        ("class_uid=1007 | risk score=70 factor=\"PS | Encoded\" entity=user.name weight=0.5", true),
        (
            "class_uid=1007 | risk score=if(match(process.cmd_line, \"enc|bypass\"), 80, 40) \
             entity=user.name weight=0.5",
            true,
        ),
        ("process.cmd_line=/enc|bypass/ | risk score=70 entity=user.name", true),
        ("class_uid=1007 | risk score=70 entity=user.name | risk score=20 factor=\"b\"", true),
        ("class_uid=1007 | risk score=20 | risk score=70 weight=0.5 entity=user.name", true),
        ("class_uid=1007 | risk field=user.name score=25 type=\"brute | force\"", true),
        ("class_uid=1007 | risk type=\"b\" score=25 field=user.name", true),
        ("class_uid=1007 | risk score=70", false),
        // Only a signed MSSP pack can bring these: the API refuses them.
        ("class_uid=1007 | risk score=70 entity=user.name entity_type=\"user\" reason=\"r\"", true),
        ("class_uid=1007 | risk score=70 entity=coalesce(user.name, device.hostname)", false),
    ];

    #[test]
    fn f108_every_form_of_a_risk_stage_keeps_its_result() {
        let queries: Vec<(String, String)> = RISK_FORMS
            .iter()
            .map(|(query, _)| (query.to_string(), query.to_string()))
            .collect();
        assert_eq!(assert_risk_results_unchanged(&queries), RISK_FORMS.len());
        for (query, names_field) in RISK_FORMS {
            let query = nanosiem_core::query::strip_comments(query);
            let fields = nano_spool::query::risk_stage_fields(&query).unwrap();
            assert_eq!(fields.iter().any(|f| f == "risk_entity_field"), names_field, "{query}");
        }
        // A stage that nano's own parser does not know does not hide the risk stage after it.
        let after = "a | sequence by user.name [x] [y] | risk score=70 entity=user.name";
        let fields = nano_spool::query::risk_stage_fields(after).unwrap();
        assert!(fields.iter().any(|f| f == "risk_entity_field"));
    }

    #[test]
    fn f108_benchmark_rules_keep_their_risk_results() {
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../benchmarks/public/detections/rules.json");
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        let queries: Vec<(String, String)> = doc["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["name"].as_str().unwrap().into(), r["query"].as_str().unwrap().into()))
            .collect();
        assert!(queries.len() >= 200);
        assert_risk_results_unchanged(&queries);
    }

    /// The rules nano ships live in `nano-rs/rules`. Point `NANO_SHIPPED_RULES_DIR` at a checkout:
    /// `cargo test -p nanosiem-search --lib -- f108_shipped_rules --ignored --nocapture`
    #[test]
    #[ignore = "requires NANO_SHIPPED_RULES_DIR (a checkout of nano-rs/rules)"]
    fn f108_shipped_rules_keep_their_risk_results() {
        fn collect(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.display().to_string();
                if path.is_dir() {
                    if !name.contains("/.") {
                        collect(&path, out);
                    }
                } else if name.ends_with(".yml") || name.ends_with(".yaml") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let mut parts = text.splitn(3, "---\n");
                    let (Some(""), Some(head), Some(query)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        continue;
                    };
                    assert!(!head.contains("\ndataset:"), "{name} reads a dataset: check f057-f059");
                    out.push((name, query.trim().to_string()));
                }
            }
        }
        let dir = std::env::var("NANO_SHIPPED_RULES_DIR").unwrap();
        let mut queries = Vec::new();
        collect(std::path::Path::new(&dir), &mut queries);
        let with_risk = assert_risk_results_unchanged(&queries);
        println!("{} rules checked, {with_risk} with a risk stage", queries.len());
        assert!(with_risk > 100);
    }

    fn sample_rule(mode: RuleMode, alert_mode: AlertMode, detection_mode: DetectionMode) -> DetectionRule {
        DetectionRule {
            id: Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap(),
            name: "Mimikatz Credential Dump".to_string(),
            description: None,
            query: r#"class_uid=1007 process.name="mimikatz.exe""#.to_string(),
            severity: Severity::High,
            mitre_tactics: vec!["TA0006".to_string()],
            mitre_techniques: vec!["T1003".to_string()],
            schedule_cron: None,
            mode,
            narrative: None,
            reference_url: None,
            author: None,
            tags: vec![],
            ai_generated: false,
            realtime_enabled: detection_mode == DetectionMode::RealTime,
            detection_mode,
            materialized_view_name: None,
            risk_score: Some(80),
            risk_entity_field: Some("src_endpoint.ip".to_string()),
            risk_modifiers: sqlx::types::Json(vec![RiskModifier {
                condition: "process.name = mimikatz.exe".to_string(),
                score: 95,
            }]),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(AiTriageHints::default()),
            lookback_minutes: Some(15),
            dataset: None,
            auto_tuning_enabled: false,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".to_string(),
            case_assigned_group: None,
            alert_mode,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        }
    }

    fn sample_signal(seq: u64, event_time_ms: i64, src_ip: &str, rule_id: Uuid) -> Tier0Signal {
        Tier0Signal {
            seq,
            event_id: Uuid::now_v7().to_string(),
            tenant_id: "default".to_string(),
            source_type: "windows_sysmon".to_string(),
            class_uid: 1007,
            ocsf_version: "1.10.0".to_string(),
            event_time_ms,
            ingest_time_ms: event_time_ms + 5,
            rule_id: rule_uuid_to_tier0_id(rule_id),
            rule_uid: rule_id.to_string(),
            rule_name: "Mimikatz Credential Dump".to_string(),
            severity: "high".to_string(),
            matched_event: json!({
                "class_uid": 1007,
                "source_type": "windows_sysmon",
                "src_endpoint": { "ip": src_ip },
                "device": { "hostname": "wkstn-01" },
                "process": { "name": "mimikatz.exe", "cmd_line": "mimikatz.exe sekurlsa::logonpasswords" },
                "metadata": { "version": "1.10.0" }
            }),
        }
    }


    #[test]
    fn builds_tier0_specs_only_for_active_stateless_realtime_log_rules() {
        let rt_ok = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);

        let mut rt_live = sample_rule(RuleMode::Live, AlertMode::Grouped, DetectionMode::RealTime);
        rt_live.id = Uuid::new_v4();

        let mut rt_staging = sample_rule(RuleMode::Staging, AlertMode::Grouped, DetectionMode::RealTime);
        rt_staging.id = Uuid::new_v4();

        let mut rt_archived = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        rt_archived.id = Uuid::new_v4();
        rt_archived.archived = true;

        let mut rt_stateful = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        rt_stateful.id = Uuid::new_v4();
        rt_stateful.query = "class_uid=3002 status_id=2 | stats count by src_endpoint.ip".to_string();

        let mut sched = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        sched.id = Uuid::new_v4();

        let mut non_logs = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        non_logs.id = Uuid::new_v4();
        non_logs.dataset = Some("risk".to_string());

        let specs = build_tier0_rule_specs(&[
            rt_ok.clone(),
            rt_live.clone(),
            rt_staging,
            rt_archived,
            rt_stateful,
            sched,
            non_logs,
        ]);
        assert_eq!(specs.len(), 2);
        let uids: Vec<&str> = specs.iter().map(|s| s.rule_uid.as_str()).collect();
        assert!(uids.contains(&rt_ok.id.to_string().as_str()));
        assert!(uids.contains(&rt_live.id.to_string().as_str()));
        assert_eq!(tier0_rules_fingerprint(&specs), tier0_rules_fingerprint(&specs));
    }

    #[test]
    fn tier0_signal_serde_and_throttle_warning_parity_with_spool() {
        use nano_spool::detection::{
            is_tier0_throttle_warning_signal, TIER0_THROTTLE_WARNING_RULE_UID,
        };

        let rule_id = Uuid::new_v4();
        let sig = sample_signal(42, 1_760_000_000_000, "10.1.2.3", rule_id);
        let wire_json = serde_json::to_value(&sig).expect("serialize spool Tier0Signal");
        let deserialized: Tier0SignalRecord =
            serde_json::from_value(wire_json).expect("deserialize Tier0SignalRecord from spool JSON");
        let converted = tier0_signal_to_record(&sig);

        assert_eq!(deserialized.seq, converted.seq);
        assert_eq!(deserialized.event_id, converted.event_id);
        assert_eq!(deserialized.tenant_id, converted.tenant_id);
        assert_eq!(deserialized.source_type, converted.source_type);
        assert_eq!(deserialized.class_uid, converted.class_uid);
        assert_eq!(deserialized.ocsf_version, converted.ocsf_version);
        assert_eq!(deserialized.event_time_ms, converted.event_time_ms);
        assert_eq!(deserialized.ingest_time_ms, converted.ingest_time_ms);
        assert_eq!(deserialized.rule_id, converted.rule_id);
        assert_eq!(deserialized.rule_uid, converted.rule_uid);
        assert_eq!(deserialized.rule_name, converted.rule_name);
        assert_eq!(deserialized.severity, converted.severity);
        assert_eq!(deserialized.matched_event, converted.matched_event);
        assert_eq!(
            is_tier0_throttle_warning_signal(&sig),
            deserialized.is_throttle_warning()
        );

        let mut throttle_uid_sig = sig.clone();
        throttle_uid_sig.rule_uid = TIER0_THROTTLE_WARNING_RULE_UID.to_string();
        assert!(is_tier0_throttle_warning_signal(&throttle_uid_sig));
        assert!(tier0_signal_to_record(&throttle_uid_sig).is_throttle_warning());

        let mut throttle_flag_sig = sig;
        throttle_flag_sig.matched_event = json!({ "_nano_tier0_throttle_warning": true });
        // NAN-6320 f213: the flag alone comes from the event, so it proves nothing.
        assert!(!is_tier0_throttle_warning_signal(&throttle_flag_sig));
        let owned = tier0_signal_into_record(throttle_flag_sig.clone());
        assert!(!owned.is_throttle_warning());
        // Reverse-direction serde parity: Tier0SignalRecord -> JSON -> spool Tier0Signal
        let reverse_json =
            serde_json::to_value(&owned).expect("serialize Tier0SignalRecord back to JSON");
        let roundtripped: Tier0Signal = serde_json::from_value(reverse_json)
            .expect("deserialize spool Tier0Signal from Tier0SignalRecord JSON");
        assert_eq!(roundtripped.seq, throttle_flag_sig.seq);
        assert_eq!(roundtripped.event_id, throttle_flag_sig.event_id);
        assert_eq!(roundtripped.rule_uid, throttle_flag_sig.rule_uid);
        assert_eq!(roundtripped.matched_event, throttle_flag_sig.matched_event);
        assert!(!is_tier0_throttle_warning_signal(&roundtripped));

        // Cross-crate constant parity with nano-spool & detections.rs.
        assert_eq!(
            nanosiem_rules::detection::nano_signals::DEFAULT_TIER0_DRAIN_LIMIT,
            nano_spool::detection::DEFAULT_TIER0_DRAIN_LIMIT
        );
        assert_eq!(
            nanosiem_rules::detection::nano_signals::MAX_TIER0_DRAIN_LIMIT,
            nano_spool::detection::MAX_TIER0_DRAIN_LIMIT
        );
        assert_eq!(
            nanosiem_rules::detection::nano_signals::TIER0_THROTTLE_WARNING_RULE_UID,
            TIER0_THROTTLE_WARNING_RULE_UID
        );
    }


    #[tokio::test]
    async fn live_tier0_ingest_to_evaluator_to_ocsf_2004_round_trip_without_clickhouse() {
        let registry = Arc::new(ParserRegistry::new());
        let ingested_2004: Arc<Mutex<Vec<nano_spool::types::OcsfRecord>>> =
            Arc::new(Mutex::new(Vec::new()));
        let cap = Arc::clone(&ingested_2004);
        let sink: nano_spool::ingest::server::IngestSink = Arc::new(move |recs| {
            cap.lock().unwrap().extend(recs);
        });

        let test_ingest_tok = "test-tier0-ingest-token".to_string();
        let test_internal_tok = "test-tier0-internal-token".to_string();
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Some(sink),
            IngestServerConfig {
                tier0_ring: Some(Arc::new(Tier0SignalRingBuffer::with_capacity(64))),
                ingest_tokens: vec![test_ingest_tok.clone()],
                internal_control_token: Some(test_internal_tok.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let client = Tier0IngestClient::from_ingest_url(&format!("{}/ingest", handle.base_url()))
            .unwrap()
            .with_ingest_token(Some(test_ingest_tok))
            .with_internal_control_token(Some(test_internal_tok));
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let specs = build_tier0_rule_specs(std::slice::from_ref(&rule));
        let load_rep = client.sync_rules(&specs).await.unwrap();
        assert_eq!(load_rep.loaded, 1);

        // Ingest an OCSF 1.10.0 event matching the Tier-0 rule
        let ev = json!({
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "type_uid": 100701,
            "time": Utc::now().timestamp_millis(),
            "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" },
            "src_endpoint": { "ip": "198.51.100.77" },
            "process": { "name": "mimikatz.exe" },
            "source_type": "windows_sysmon"
        });
        client
            .ingest_ocsf_events("windows_sysmon", None, &[ev])
            .await
            .unwrap();

        // Drain signal -> evaluate -> emit OCSF 1.10.0 class_uid=2004 finding back into nanostore
        let page = client.drain_signals(0, 50).await.unwrap();
        assert_eq!(page.signals.len(), 1);
        let mut evaluator = NanoSignalEvaluator::new(60, 128);
        let plan = evaluator.evaluate_tier0_signal(
            &rule,
            &tier0_signal_to_record(&page.signals[0]),
            1.0,
            Utc::now(),
        );
        assert_eq!(plan.outcome, NanoSignalOutcome::AlertReady);
        let finding = plan.finding_2004.expect("expected 2004 finding");
        assert_eq!(finding["class_uid"], 2004);
        assert_eq!(finding["metadata"]["version"], "1.10.0");

        client
            .ingest_ocsf_events("signals", None, std::slice::from_ref(&finding))
            .await
            .unwrap();

        // Confirm finding landed in sink AND did NOT loop back into Tier-0 signals
        let after = client.drain_signals(page.next_seq, 50).await.unwrap();
        assert!(after.signals.is_empty(), "2004 finding must not re-trigger Tier-0");
        let recs = ingested_2004.lock().unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].class_uid, 1007);
        assert_eq!(recs[1].class_uid, 2004);
        assert_eq!(recs[1].source_type, "signals");

        handle.shutdown().await;
    }


    #[tokio::test]
    async fn p1_8_p1_9_p2_7_tenant_dedup_multi_endpoint_drain_and_transient_pg_retry() {
        // 1. P1-8: compute_signal_dedup_hash MUST isolate distinct tenants
        let rid = Uuid::now_v7();
        let h_a = compute_signal_dedup_hash("alert", Some("tenant-a"), rid, "src_endpoint.ip", "10.0.0.1", 60_000);
        let h_b = compute_signal_dedup_hash("alert", Some("tenant-b"), rid, "src_endpoint.ip", "10.0.0.1", 60_000);
        let h_def1 = compute_signal_dedup_hash("alert", None, rid, "src_endpoint.ip", "10.0.0.1", 60_000);
        let h_def2 = compute_signal_dedup_hash("alert", Some("default"), rid, "src_endpoint.ip", "10.0.0.1", 60_000);
        assert_ne!(h_a, h_b, "Tenant A and Tenant B MUST have distinct dedup hashes");
        assert_eq!(h_def1, h_def2, "None and 'default' normalize identically");

        // Multi-tenant Grouped evaluation: Tenant A MUST NOT suppress Tenant B!
        // (Mythos f026: a rule is pinned to ONE tenant, so the same rule id is pinned per tenant.)
        let mut eval = NanoSignalEvaluator::new(60, 64);
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let mut rule_a = rule.clone();
        rule_a.tags = vec!["tenant:tenant-a".to_string()];
        let mut rule_b = rule.clone();
        rule_b.tags = vec!["tenant:tenant-b".to_string()];
        let now = Utc.with_ymd_and_hms(2026, 11, 27, 10, 0, 10).unwrap();
        let t0 = now.timestamp_millis();
        let mut sig_a = sample_signal(1, t0, "10.0.0.1", rule.id);
        sig_a.tenant_id = "tenant-a".to_string();
        let mut sig_b = sample_signal(2, t0, "10.0.0.1", rule.id);
        sig_b.tenant_id = "tenant-b".to_string();
        assert_eq!(eval.evaluate_tier0_signal(&rule_a, &tier0_signal_to_record(&sig_a), 1.0, now).outcome, NanoSignalOutcome::AlertReady);
        assert_eq!(eval.evaluate_tier0_signal(&rule_b, &tier0_signal_to_record(&sig_b), 1.0, now).outcome, NanoSignalOutcome::AlertReady);

        // 2. P1-9: parse_nano_ocsf_ingest_urls parses comma/whitespace-separated deduplicated URLs
        let parsed_urls = parse_nano_ocsf_ingest_urls(
            "http://ingest-1:18080/ , http://ingest-2:18080\nhttp://ingest-1:18080",
        );
        assert_eq!(
            parsed_urls,
            vec!["http://ingest-1:18080", "http://ingest-2:18080"]
        );

        // 3. P1-9: Multi-endpoint fan-out sync + drain-to-caught-up across >1 page per endpoint
        //    + uncommitted suppression & held watermark on transient PG failure!
        let test_ingest_tok = "test-multi-ingest-token".to_string();
        let test_internal_tok = "test-multi-internal-token".to_string();
        let h1 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                tier0_ring: Some(Arc::new(Tier0SignalRingBuffer::with_capacity(64))),
                ingest_tokens: vec![test_ingest_tok.clone()],
                internal_control_token: Some(test_internal_tok.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let h2 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                tier0_ring: Some(Arc::new(Tier0SignalRingBuffer::with_capacity(64))),
                ingest_tokens: vec![test_ingest_tok.clone()],
                internal_control_token: Some(test_internal_tok.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let c1 = Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h1.base_url()))
            .unwrap()
            .with_ingest_token(Some(test_ingest_tok.clone()))
            .with_internal_control_token(Some(test_internal_tok.clone()));
        let c2 = Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h2.base_url()))
            .unwrap()
            .with_ingest_token(Some(test_ingest_tok.clone()))
            .with_internal_control_token(Some(test_internal_tok.clone()));

        // Lazy PG pool pointing at closed port: simulates transient PG outage on `alert_repo.create`!
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();

        let mut cfg = NanoSignalProcessorConfig::default();
        cfg.drain_batch_size = 2; // Force multi-page drain-to-caught-up loop!
        cfg.ingest_url = None;
        cfg.ingest_urls.clear();

        let proc = NanoSignalProcessor::new(dead_pg, cfg).with_ingest_clients(vec![
            Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h1.base_url()))
                .unwrap()
                .with_ingest_token(Some(test_ingest_tok.clone()))
                .with_internal_control_token(Some(test_internal_tok.clone())),
            Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h2.base_url()))
                .unwrap()
                .with_ingest_token(Some(test_ingest_tok))
                .with_internal_control_token(Some(test_internal_tok)),
        ]);
        assert_eq!(proc.endpoint_count(), 2);

        // Phase A (P0-09 + P1-05): With PG unavailable, HTTP Live mode MUST fail closed and
        // MUST NOT swallow outbox/GDPR errors or advance watermarks across either endpoint!
        let live_rule = sample_rule(RuleMode::Live, AlertMode::PerEvent, DetectionMode::RealTime);
        proc.sync_tier0_rules(std::slice::from_ref(&live_rule), true)
            .await
            .unwrap();

        let mk_ev = |ip: &str| {
            json!({
                "class_uid": 1007,
                "category_uid": 1,
                "activity_id": 1,
                "type_uid": 100701,
                "time": Utc::now().timestamp_millis(),
                "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" },
                "src_endpoint": { "ip": ip },
                "process": { "name": "mimikatz.exe" },
                "source_type": "windows_sysmon"
            })
        };
        c1.ingest_ocsf_events("windows_sysmon", None, &[mk_ev("10.0.0.1"), mk_ev("10.0.0.2"), mk_ev("10.0.0.3")])
            .await
            .unwrap();
        c2.ingest_ocsf_events("windows_sysmon", None, &[mk_ev("10.0.1.1"), mk_ev("10.0.1.2")])
            .await
            .unwrap();

        let rep = proc
            .drain_and_process_once(std::slice::from_ref(&live_rule))
            .await
            .unwrap();
        assert_eq!(
            rep.live_matches_recorded, 0,
            "P1-05: HTTP Live mode must NOT advance without durable PG persistence"
        );
        assert!(
            rep.pg_transient_errors >= 2,
            "both endpoints must surface transient PG error: {rep:?}"
        );
        assert_eq!(
            proc.endpoint_last_seq(&h1.base_url()),
            Some(0),
            "P1-05: ep1 watermark must hold at 0 when PG outbox/GDPR check fails"
        );
        assert_eq!(
            proc.endpoint_last_seq(&h2.base_url()),
            Some(0),
            "P1-05: ep2 watermark must hold at 0 when PG outbox/GDPR check fails"
        );

        // Phase B: Alerting + Grouped rule hitting transient PG error MUST NOT commit suppression
        // and MUST NOT advance `endpoint_last_seq` past the failed signal!
        let alert_rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        proc.sync_tier0_rules(std::slice::from_ref(&alert_rule), true)
            .await
            .unwrap();
        c1.ingest_ocsf_events("windows_sysmon", None, &[mk_ev("10.0.9.9")])
            .await
            .unwrap();

        let cache_before = proc.suppression_cache_len();
        let rep_fail = proc
            .drain_and_process_once(std::slice::from_ref(&alert_rule))
            .await
            .unwrap();
        assert!(rep_fail.pg_transient_errors >= 1);
        assert_eq!(rep_fail.alerts_created, 0);
        assert_eq!(
            proc.suppression_cache_len(),
            cache_before,
            "P1-9: suppression cache MUST NOT be poisoned on transient PG failure"
        );
        assert_eq!(
            proc.endpoint_last_seq(&h1.base_url()),
            Some(0),
            "P1-9: watermark MUST NOT advance past unpersisted signal"
        );

        h1.shutdown().await;
        h2.shutdown().await;
    }

    /// R3-a5-12: a signal whose rule is not in the synced set is looked up in Postgres. A
    /// Postgres error there is transient: the watermark holds and nothing counts as
    /// `rule_missing` (it used to skip the signal for good).

    #[tokio::test]
    async fn r3_tier0_rule_lookup_pg_error_holds_the_watermark() {
        let ingest_tok = "r3-a5-12-ingest".to_string();
        let internal_tok = "r3-a5-12-internal".to_string();
        let h = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                tier0_ring: Some(Arc::new(Tier0SignalRingBuffer::with_capacity(64))),
                ingest_tokens: vec![ingest_tok.clone()],
                internal_control_token: Some(internal_tok.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let client = || {
            Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h.base_url()))
                .unwrap()
                .with_ingest_token(Some(ingest_tok.clone()))
                .with_internal_control_token(Some(internal_tok.clone()))
        };
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let mut cfg = NanoSignalProcessorConfig::default();
        cfg.ingest_url = None;
        cfg.ingest_urls.clear();
        let proc = NanoSignalProcessor::new(dead_pg, cfg).with_ingest_clients(vec![client()]);
        let rule = sample_rule(RuleMode::Live, AlertMode::PerEvent, DetectionMode::RealTime);
        proc.sync_tier0_rules(std::slice::from_ref(&rule), true).await.unwrap();
        let ev = json!({
            "class_uid": 1007, "category_uid": 1, "activity_id": 1, "type_uid": 100701,
            "time": Utc::now().timestamp_millis(),
            "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" },
            "src_endpoint": { "ip": "10.0.0.1" },
            "process": { "name": "mimikatz.exe" },
            "source_type": "windows_sysmon"
        });
        client().ingest_ocsf_events("windows_sysmon", None, &[ev]).await.unwrap();
        // The rule is unknown to this drain (deleted from the synced set), so it is looked up.
        let rep = proc.drain_and_process_once(&[]).await.unwrap();
        assert_eq!(rep.rule_missing, 0, "a Postgres error is not a missing rule");
        assert!(rep.pg_transient_errors >= 1, "{rep:?}");
        assert_eq!(proc.endpoint_last_seq(&h.base_url()).unwrap_or(0), 0, "watermark held");
        h.shutdown().await;
    }


    #[test]
    fn tier0_stateless_piped_risk_rule_scores_and_emits_2004_finding() {
        use nano_spool::detection::{Tier0DetectionEngine, Tier0SignalRingBuffer};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let cs_query = r#"class_uid=1007
| where metadata.log_source="windows_sysmon" OR metadata.log_source="endpoint_edr"
| where process.cmd_line CONTAINS "\\MSSE-" OR process.cmd_line CONTAINS "\\postex_" OR process.cmd_line CONTAINS "\\status_" OR process.cmd_line CONTAINS "\\msagent_" OR process.cmd_line CONTAINS "\\postex_ssh_"
| eval esc_default_cs_named_pipe=(lower(process.cmd_line) CONTAINS "\\msse-" AND lower(process.cmd_line) CONTAINS "\\pipe\\")
| risk score=min(100, 90 + if(esc_default_cs_named_pipe, 5, 0)) entity=device.hostname factor=concat("Cobalt Strike indicators", if(esc_default_cs_named_pipe, "; Default CS named pipe", ""))
| table time, device.hostname, actor.user.name, process.name, process.cmd_line, risk_score, risk_factors"#;

        let mut cs_rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        cs_rule.name = "cobalt_strike_indicators".to_string();
        cs_rule.query = cs_query.to_string();
        cs_rule.risk_score = None;
        cs_rule.risk_entity_field = None;
        cs_rule.risk_modifiers = sqlx::types::Json(vec![]);

        // Must be classified as Tier-0 real-time eligible and included in Tier-0 specs.
        assert!(is_tier0_realtime_eligible(&cs_rule));
        let specs = build_tier0_rule_specs(std::slice::from_ref(&cs_rule));
        assert_eq!(specs.len(), 1);

        let (engine, report) = Tier0DetectionEngine::with_rules(specs).unwrap();
        assert_eq!(report.loaded, 1);
        assert!(report.errors.is_empty());

        let now = Utc.with_ymd_and_hms(2026, 11, 27, 15, 0, 0).unwrap();
        let ts_ms = now.timestamp_millis();
        let rec = OcsfRecord {
            id: mint_uuidv8(ts_ms, 1007, 1, 99),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 3,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 7,
            source_type: "windows_sysmon".to_string(),
            payload: json!({
                "class_uid": 1007,
                "metadata": { "log_source": "windows_sysmon", "version": "1.10.0" },
                "device": { "hostname": "WIN-BEACON-01" },
                "actor": { "user": { "name": "corp\\svc_deploy" } },
                "process": {
                    "name": "cmd.exe",
                    "cmd_line": "cmd.exe /c echo test > \\\\.\\pipe\\MSSE-4192-server"
                }
            }),
            wire_bytes: 320,
            matched_rule_ids: Vec::new(),
        };

        // Production ingest always evaluates per tenant (Mythos f026: rules are tenant-pinned).
        let matches = engine
            .evaluate_batch_for_tenant(&crate::middleware::resolve_default_tenant_id(), std::slice::from_ref(&rec));
        assert_eq!(matches.len(), 1);
        let ring = Tier0SignalRingBuffer::with_capacity(64);
        assert_eq!(ring.push_matches("default", std::slice::from_ref(&rec), &matches), 1);
        let drained = ring.drain_since(0, 10);
        assert_eq!(drained.signals.len(), 1);

        let mut eval = NanoSignalEvaluator::new(60, 1024);
        let plan = eval.evaluate_tier0_signal(&cs_rule, &tier0_signal_to_record(&drained.signals[0]), 1.0, now);
        assert_eq!(plan.outcome, NanoSignalOutcome::AlertReady);
        assert_eq!(plan.risk_result.raw_score, 95);
        assert_eq!(plan.risk_result.weighted_score, 95);
        assert_eq!(plan.risk_result.entity, "WIN-BEACON-01");
        assert_eq!(plan.risk_result.entity_field.as_deref(), Some("device.hostname"));
        assert_eq!(plan.risk_entity_type, "hostname");
        assert_eq!(
            plan.risk_result.factors,
            vec!["Cobalt Strike indicators; Default CS named pipe".to_string()]
        );
        let finding = plan.finding_2004.expect("OCSF 2004 finding expected");
        assert!(finding.get("unmapped").is_none());
        assert_eq!(finding["source_type"], "signals");
        assert_eq!(finding["risk_score"], 95);
        assert_eq!(finding["risk_level_id"], 4);
        assert_eq!(finding["risk_level"], "Critical");
        assert_eq!(finding["resources"][0]["uid"], "WIN-BEACON-01");
        assert_eq!(finding["resources"][0]["type"], "hostname");
        assert_eq!(finding["resources"][0]["hostname"], "WIN-BEACON-01");
        assert_eq!(finding["observables"][0]["name"], "device.hostname");
        assert_eq!(finding["observables"][0]["value"], "WIN-BEACON-01");
        assert_eq!(finding["observables"][0]["type_id"], 1);
        assert_eq!(finding["observables"][0]["type"], "Hostname");
        assert_eq!(
            finding["risk_details"],
            "Cobalt Strike indicators; Default CS named pipe"
        );
        assert_eq!(
            finding["finding_info"]["analytic"]["algorithm"],
            "nanostore_realtime"
        );
    }


    #[tokio::test]
    async fn a4_2_and_a4_6_drain_records_tier0_gaps_on_boot_reset_ring_eviction_and_throttle() {
        use axum::{extract::State, routing::get, Json, Router};
        use nano_spool::detection::{
            Tier0RuleFloodBreaker, Tier0SignalsResponse, Tier0StatusResponse, Tier0ThrottleWarning,
        };

        #[derive(Clone)]
        struct MockState {
            responses: Arc<Mutex<VecDeque<Tier0SignalsResponse>>>,
        }

        let warn = Tier0ThrottleWarning {
            tenant_id: "acme".to_string(),
            rule_id: "r-loud".to_string(),
            rule_name: "Loud Rule".to_string(),
            max_signals_per_rule_per_min: 600,
            suppressed_in_window: 12,
            overflow: false,
            transitioned: true,
        };
        let mut synth_sig =
            Tier0RuleFloodBreaker::to_synthetic_warning_signal(&warn, Utc::now().timestamp_millis());
        synth_sig.seq = 21;

        let queue = VecDeque::from(vec![
            // Tick 1: healthy boot-a at seq 5.
            Tier0SignalsResponse {
                boot_id: "boot-a".to_string(),
                signals: Vec::new(),
                next_seq: 5,
                latest_seq: 5,
                oldest_seq: Some(1),
                dropped_total: 0, max_evicted_seq: 0,
                buffered: 0,
                capacity: 64,
                signals_throttled: false,
                signals_suppressed_total: 0,
                throttled_rules: Vec::new(),
            },
            // Tick 2 (initial poll): boot-b (restart detected!).
            Tier0SignalsResponse {
                boot_id: "boot-b".to_string(),
                signals: Vec::new(),
                next_seq: 0,
                latest_seq: 2,
                oldest_seq: Some(1),
                dropped_total: 0, max_evicted_seq: 0,
                buffered: 0,
                capacity: 64,
                signals_throttled: false,
                signals_suppressed_total: 0,
                throttled_rules: Vec::new(),
            },
            // Tick 2 (re-poll from 0 after rewind): empty.
            Tier0SignalsResponse {
                boot_id: "boot-b".to_string(),
                signals: Vec::new(),
                next_seq: 2,
                latest_seq: 2,
                oldest_seq: Some(1),
                dropped_total: 0, max_evicted_seq: 0,
                buffered: 0,
                capacity: 64,
                signals_throttled: false,
                signals_suppressed_total: 0,
                throttled_rules: Vec::new(),
            },
            // Tick 3: ring eviction gap (oldest_seq=20 > since_seq=2+1) + synthetic throttle warning signal!
            Tier0SignalsResponse {
                boot_id: "boot-b".to_string(),
                signals: vec![synth_sig],
                next_seq: 21,
                latest_seq: 21,
                oldest_seq: Some(20),
                dropped_total: 17, max_evicted_seq: 0,
                buffered: 2,
                capacity: 64,
                signals_throttled: true,
                signals_suppressed_total: 12,
                throttled_rules: vec!["acme:r-loud".to_string()],
            },
        ]);

        let st = MockState {
            responses: Arc::new(Mutex::new(queue)),
        };
        let app = Router::new()
            .route(
                "/internal/detections/tier0/signals",
                get(|State(s): State<MockState>| async move {
                    let next = s
                        .responses
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_default();
                    Json(next)
                }),
            )
            .route(
                "/internal/detections/tier0/status",
                get(|| async move { Json(Tier0StatusResponse::default()) }),
            )
            .with_state(st);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        let processor = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(client);

        // Tick 1: establishes boot-a and seq=5, no gap.
        let r1 = processor.drain_and_process_once(&[]).await.unwrap();
        assert!(!r1.tier0_gap_detected);
        assert_eq!(r1.boot_id_reset_events, 0);
        assert!(processor.pending_tier0_gap_in_memory().is_none());

        // Tick 2: boot-a -> boot-b restart records durable Tier-0 gap!
        let r2 = processor.drain_and_process_once(&[]).await.unwrap();
        assert_eq!(r2.boot_id_reset_events, 1);
        assert!(r2.tier0_gap_detected);
        assert!(r2.tier0_gap_start_ms.is_some());
        let (gap_ms, reason) = processor
            .pending_tier0_gap_in_memory()
            .expect("boot_id change must record pending Tier-0 gap");
        assert!(gap_ms > 0);
        assert!(reason.contains("tier0_boot_id_reset"));

        // Clear after simulated reconciliation.
        processor.clear_tier0_gap_in_memory();
        assert!(processor.pending_tier0_gap_in_memory().is_none());

        // Tick 3: ring eviction gap + synthetic throttle warning signal!
        let r3 = processor.drain_and_process_once(&[]).await.unwrap();
        assert_eq!(r3.ring_gap_events, 1);
        assert_eq!(r3.throttled_events, 1);
        assert_eq!(
            r3.rule_missing, 0,
            "synthetic throttle warning signal must NOT be counted as rule_missing"
        );
        assert!(r3.tier0_gap_detected);
        assert!(r3.throttled_rules.iter().any(|x| x == "acme:r-loud"));
        let (_, r3_reason) = processor
            .pending_tier0_gap_in_memory()
            .expect("ring gap + throttle must record pending Tier-0 gap");
        assert!(r3_reason.contains("tier0_ring_eviction_gap"));
        assert!(r3_reason.contains("tier0_flood_breaker_throttled"));

        srv.abort();
    }

    async fn quiet_tier0_mock() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use axum::{routing::get, Json, Router};
        use nano_spool::detection::{Tier0SignalsResponse, Tier0StatusResponse};
        let app = Router::new()
            .route(
                "/internal/detections/tier0/signals",
                get(|| async move {
                    Json(Tier0SignalsResponse {
                        boot_id: "boot-quiet".to_string(),
                        signals: Vec::new(),
                        next_seq: 5,
                        latest_seq: 5,
                        oldest_seq: Some(1),
                        capacity: 64,
                        ..Default::default()
                    })
                }),
            )
            .route(
                "/internal/detections/tier0/status",
                get(|| async move { Json(Tier0StatusResponse::default()) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, srv)
    }


    #[tokio::test]
    async fn r2_p1_3_unhydrated_caught_up_drain_does_not_advance_through_time() {
        let (addr, srv) = quiet_tier0_mock().await;
        // Postgres is down at startup: the saved watermark cannot be loaded.
        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let processor = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(
                Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
            );
        for _ in 0..2 {
            let _ = processor.drain_and_process_once(&[]).await;
        }
        assert_eq!(
            processor.tier0_durable_through_ms(),
            Some(0),
            "a caught-up page before hydration must not move the through-time past a saved gap"
        );
        srv.abort();
    }


    #[tokio::test]
    async fn r2_p1_3_quiet_drain_persists_through_time_without_seq_change() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("signals").await else {
            eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
            return;
        };
        let url = test_db.url.clone();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_tier0_watermarks")
            .execute(&pool)
            .await;
        let (addr, srv) = quiet_tier0_mock().await;
        let processor = NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
            .with_ingest_client(
                Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
            );
        let before = Utc::now().timestamp_millis();
        processor.drain_and_process_once(&[]).await.unwrap();
        processor.drain_and_process_once(&[]).await.unwrap();
        let saved: i64 = sqlx::query_scalar(
            "SELECT durable_through_ms FROM nanostore_tier0_watermarks WHERE endpoint_url = $1",
        )
        .bind(format!("http://{addr}"))
        .fetch_optional(&pool)
        .await
        .unwrap()
        .expect("a quiet endpoint must still get its through-time saved");
        assert!(saved >= before - 1_000, "saved={saved} before={before}");
        srv.abort();
    }


    #[tokio::test]
    async fn r2_a4_3_findings_outbox_survives_processor_restart() {
        use axum::{extract::State, http::StatusCode, routing::post, Router};
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("signals").await else {
            eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
            return;
        };
        let url = test_db.url.clone();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_findings_outbox").execute(&pool).await;

        let up = Arc::new(Mutex::new(false));
        let received = Arc::new(Mutex::new(Vec::<Value>::new()));
        let app = Router::new()
            .route(
                "/ingest",
                post(
                    |State((up, recv)): State<(Arc<Mutex<bool>>, Arc<Mutex<Vec<Value>>>)>,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        if !*up.lock().unwrap() {
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        recv.lock().unwrap().extend(body);
                        StatusCode::OK
                    },
                ),
            )
            .with_state((Arc::clone(&up), Arc::clone(&received)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let mk = || {
            NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                .with_ingest_client(
                    Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
                )
                .with_findings_retry_policy(1, 1, 16)
        };

        // Endpoint down: findings go to the Postgres outbox, not memory.
        let p1 = mk();
        let mut batch: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch.insert(Some("tenant-a".into()), vec![json!({"class_uid": 2004, "seq": 1}), json!({"class_uid": 2004, "seq": 2})]);
        assert_eq!(p1.flush_findings_2004(batch).await, 0);
        assert_eq!(p1.pending_findings_retry_len(), 0, "stored durably, not in memory");
        drop(p1); // API restart

        // New processor, endpoint back: the outbox is delivered once and cleared.
        *up.lock().unwrap() = true;
        // Review P1-2: an empty Tier-1 tick (memory queue 0 after the restart) must still drain it.
        let p2 = mk();
        assert_eq!(p2.pending_findings_retry_len(), 0);
        assert!(p2.findings_outbox_maybe_rows(), "unknown at boot");
        let rep = p2.process_tier1_alerts(&HashMap::new(), &[]).await;
        assert_eq!(rep.findings_emitted, 2);
        assert!(!p2.findings_outbox_maybe_rows(), "cleared after a full drain");
        let rep = p2.process_tier1_alerts(&HashMap::new(), &[]).await;
        assert_eq!(rep.findings_emitted, 0, "delivered rows are removed");
        let got = received.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        srv.abort();
    }


    #[tokio::test]
    async fn a4_3_tier1_transient_pg_error_is_counted_and_findings_2004_retry_buffer_recovers() {
        use axum::{extract::State, http::StatusCode, routing::post, Router};

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();

        // 1. Verify `process_tier1_alerts` reports `failed_alerts` + `transient_errors` + `failed_rule_ids`
        //    whenever `alert_repo.create` hits a transient PostgreSQL failure!
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        let mut rules_by_id = HashMap::new();
        rules_by_id.insert(rule.id.to_string(), &rule);
        let now_ms = Utc::now().timestamp_millis();
        let alert = NanoDetectionAlert {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.clone(),
            tenant_id: None,
            severity: "high".to_string(),
            entity_key: "src_endpoint.ip=10.1.1.1".to_string(),
            match_count: 1,
            window_start_ms: now_ms - 60_000,
            window_end_ms: now_ms,
            window_bucket_start_ms: now_ms - 60_000,
            dedup_hash: "a4_3_transient_pg_hash".to_string(),
            is_late_arrival_backcheck: false,
            matched_rows: vec![json!({
                "class_uid": 1007,
                "src_endpoint.ip": "10.1.1.1",
                "process.name": "mimikatz.exe",
            })],
            scan_truncated: false,
        };

        let proc_pg_fail =
            NanoSignalProcessor::new(lazy_pool.clone(), NanoSignalProcessorConfig::default());
        let batch_rep = proc_pg_fail
            .process_tier1_alerts(&rules_by_id, std::slice::from_ref(&alert))
            .await;
        assert_eq!(batch_rep.alerts_created, 0);
        assert_eq!(batch_rep.failed_alerts, 1);
        assert_eq!(batch_rep.transient_errors, 1);
        assert!(batch_rep.failed_rule_ids.contains(&rule.id.to_string()));

        // 2. Verify `flush_findings_2004` retries with backoff, retains in bounded retry buffer on
        //    sustained failure (respecting buffer cap), and drains cleanly on next tick once healthy!
        let fail_remaining = Arc::new(Mutex::new(3u64));
        let received = Arc::new(Mutex::new(Vec::<Value>::new()));
        let st_fail = Arc::clone(&fail_remaining);
        let st_recv = Arc::clone(&received);

        let app = Router::new()
            .route(
                "/ingest",
                post(
                    |State((rem, recv)): State<(Arc<Mutex<u64>>, Arc<Mutex<Vec<Value>>>)>,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        let should_fail = {
                            let mut guard = rem.lock().unwrap();
                            if *guard > 0 {
                                *guard -= 1;
                                true
                            } else {
                                false
                            }
                        };
                        if should_fail {
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        recv.lock().unwrap().extend(body);
                        StatusCode::OK
                    },
                ),
            )
            .with_state((st_fail, st_recv));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        // Configure 2 attempts (1ms backoff) and cap=2 so first tick fails both attempts and buffers 2 newest of 3!
        let proc_retry = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(client)
            .with_findings_retry_policy(2, 1, 2);

        let mut batch1: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch1.insert(
            None,
            vec![
                json!({ "class_uid": 2004, "seq": 1 }),
                json!({ "class_uid": 2004, "seq": 2 }),
                json!({ "class_uid": 2004, "seq": 3 }),
            ],
        );
        // Server rejects 3 calls: attempt 1 & 2 fail (rem goes 3->1), 2 newest buffered, 1 dropped on cap=2.
        let emitted1 = proc_retry.flush_findings_2004(batch1).await;
        assert_eq!(emitted1, 0);
        assert_eq!(proc_retry.pending_findings_retry_len(), 2);
        assert_eq!(proc_retry.findings_retry_dropped_total(), 1);

        // Next tick with empty fresh map: attempt 1 fails (rem goes 1->0), attempt 2 succeeds and delivers both!
        let emitted2 = proc_retry.flush_findings_2004(HashMap::new()).await;
        assert_eq!(emitted2, 2);
        assert_eq!(proc_retry.pending_findings_retry_len(), 0);
        let delivered = received.lock().unwrap();
        assert_eq!(delivered.len(), 2);
        assert_eq!(delivered[0]["seq"], 2);
        assert_eq!(delivered[1]["seq"], 3);

        srv.abort();
    }


    #[tokio::test]
    async fn d30_9_findings_outbox_chunking_partial_delivery_and_413_dead_letter() {
        use axum::{body::Bytes, extract::State, http::StatusCode, routing::post, Router};

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();

        // Server enforces a strict 64 KiB body limit (returning HTTP 413 above that) AND records
        // each individual POST chunk size & body; also supports failing chunk #2 transiently.
        #[derive(Default)]
        struct ServerState {
            chunk_sizes: Vec<usize>,
            chunk_bytes: Vec<usize>,
            received: Vec<Value>,
            max_body_bytes: usize,
            reject_413_always_tag: Option<String>,
            fail_on_call_idx: Option<usize>,
            calls: usize,
        }
        let st = Arc::new(Mutex::new(ServerState {
            max_body_bytes: 64 * 1024,
            reject_413_always_tag: Some("untruncatable-413".to_string()),
            ..ServerState::default()
        }));

        let app = Router::new()
            .route(
                "/ingest",
                post(
                    |State(state): State<Arc<Mutex<ServerState>>>, body: Bytes| async move {
                        let mut g = state.lock().unwrap();
                        let call_idx = g.calls;
                        g.calls += 1;
                        if g.fail_on_call_idx == Some(call_idx) {
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        if body.len() > g.max_body_bytes {
                            return StatusCode::PAYLOAD_TOO_LARGE;
                        }
                        let parsed: Vec<Value> = serde_json::from_slice(&body).unwrap();
                        if let Some(ref tag) = g.reject_413_always_tag {
                            if parsed.iter().any(|v| {
                                v.pointer("/finding_info/uid").and_then(Value::as_str)
                                    == Some(tag.as_str())
                            }) {
                                return StatusCode::PAYLOAD_TOO_LARGE;
                            }
                        }
                        g.chunk_sizes.push(parsed.len());
                        g.chunk_bytes.push(body.len());
                        g.received.extend(parsed);
                        StatusCode::OK
                    },
                ),
            )
            .with_state(Arc::clone(&st));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        let proc = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(client)
            .with_findings_retry_policy(1, 1, 1024);

        // 1. 600 small findings -> must chunk at <= 250 items/POST (250 + 250 + 100 = 3 POSTs)!
        let mut batch_600: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch_600.insert(
            Some("tenant-a".into()),
            (0..600)
                .map(|i| json!({ "class_uid": 2004, "seq": i }))
                .collect(),
        );
        let emitted = proc.flush_findings_2004(batch_600).await;
        assert_eq!(emitted, 600);
        {
            let g = st.lock().unwrap();
            assert_eq!(g.chunk_sizes, vec![250, 250, 100]);
            assert_eq!(g.received.len(), 600);
        }

        // 2. Oversized finding with giant `raw_data` (>64 KiB server limit) + un-truncatable 413
        //    poison finding + healthy neighbor:
        //    - Multi-item chunk gets 413 -> splits cleanly
        //    - Giant `raw_data` finding truncates & delivers!
        //    - Un-truncatable `dead_tag` finding dead-letters (NOT requeued!)
        //    - Healthy neighbor delivers cleanly!
        {
            let mut g = st.lock().unwrap();
            g.chunk_sizes.clear();
            g.chunk_bytes.clear();
            g.received.clear();
        }
        let mut batch_413: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch_413.insert(
            Some("tenant-b".into()),
            vec![
                json!({
                    "class_uid": 2004,
                    "finding_info": { "uid": "oversize-truncatable" },
                    "raw_data": "X".repeat(90 * 1024),
                }),
                json!({
                    "class_uid": 2004,
                    "finding_info": { "uid": "untruncatable-413" },
                    "message": "small but server always 413s",
                }),
                json!({
                    "class_uid": 2004,
                    "finding_info": { "uid": "healthy-neighbor" },
                }),
            ],
        );
        let emitted_413 = proc.flush_findings_2004(batch_413).await;
        assert_eq!(emitted_413, 2, "truncatable oversize + healthy neighbor must deliver while poison 413 dead-letters");
        assert_eq!(
            proc.pending_findings_retry_len(),
            0,
            "dead-lettered 413 finding must NEVER be requeued to deadlock the outbox"
        );
        {
            let g = st.lock().unwrap();
            let uids: Vec<&str> = g
                .received
                .iter()
                .filter_map(|v| v.pointer("/finding_info/uid").and_then(Value::as_str))
                .collect();
            assert!(uids.contains(&"oversize-truncatable"));
            assert!(uids.contains(&"healthy-neighbor"));
            assert!(!uids.contains(&"untruncatable-413"));
            let trunc_row = g
                .received
                .iter()
                .find(|v| {
                    v.pointer("/finding_info/uid").and_then(Value::as_str)
                        == Some("oversize-truncatable")
                })
                .unwrap();
            assert_eq!(trunc_row.get("_nano_truncated"), Some(&Value::Bool(true)));
        }

        // 2b. Byte-budget chunking (`chunk_findings_by_count_and_bytes`) enforces <= 4 MiB ceiling!
        let big_items: Vec<(Option<i64>, Value)> = (0..10)
            .map(|i| {
                (
                    Some(i as i64),
                    json!({ "class_uid": 2004, "blob": "A".repeat(1024 * 1024) }),
                )
            })
            .collect();
        let byte_chunks = chunk_findings_by_count_and_bytes(big_items, 250, 4 * 1024 * 1024);
        assert!(
            byte_chunks.len() >= 3,
            "10 x 1 MiB findings must split into >=3 chunks under 4 MiB byte cap, got {}",
            byte_chunks.len()
        );
        for (c, _) in &byte_chunks {
            let payload: Vec<&Value> = c.iter().map(|(_, v)| v).collect();
            let bytes = serde_json::to_vec(&payload).unwrap().len();
            assert!(
                bytes <= 4 * 1024 * 1024,
                "each chunk must stay <= 4 MiB, got {bytes}"
            );
        }

        // 3. Partial delivery across chunks: 500 small findings (2 chunks of 250); chunk 1 succeeds,
        //    chunk 2 fails 503 -> 250 emitted, ONLY 250 remaining requeued (no duplicate chunk 1!).
        {
            let mut g = st.lock().unwrap();
            g.chunk_sizes.clear();
            g.received.clear();
            g.calls = 0;
            g.fail_on_call_idx = Some(1); // fail 2nd POST
        }
        let mut batch_partial: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch_partial.insert(
            Some("tenant-c".into()),
            (0..500)
                .map(|i| json!({ "class_uid": 2004, "seq": i }))
                .collect(),
        );
        let emitted_partial = proc.flush_findings_2004(batch_partial).await;
        assert_eq!(emitted_partial, 250);
        assert_eq!(proc.pending_findings_retry_len(), 250);

        // Next tick with server healthy drains the remaining 250!
        st.lock().unwrap().fail_on_call_idx = None;
        let emitted_rest = proc.flush_findings_2004(HashMap::new()).await;
        assert_eq!(emitted_rest, 250);
        assert_eq!(proc.pending_findings_retry_len(), 0);
        assert_eq!(st.lock().unwrap().received.len(), 500);

        srv.abort();
    }

    // ---- Mythos f026: real-time rules and alerts are tenant-scoped ----


    #[test]
    fn f026_untagged_rule_spec_is_pinned_to_the_deployment_tenant_not_global() {
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let specs = build_tier0_rule_specs(std::slice::from_ref(&rule));
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].tenant_id.as_deref(),
            Some(crate::middleware::resolve_default_tenant_id().as_str()),
            "an untagged rule must never be `None` (= every tenant)"
        );
        let mut tagged = rule.clone();
        tagged.tags = vec![" TENANT: acme ".to_string()];
        let specs = build_tier0_rule_specs(std::slice::from_ref(&tagged));
        assert_eq!(specs[0].tenant_id.as_deref(), Some("acme"));
    }


    #[test]
    fn f026_tier0_engine_does_not_evaluate_untagged_rule_on_foreign_tenant() {
        use nano_spool::detection::Tier0DetectionEngine;
        let mut rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        rule.query = "class_uid=1007".to_string();
        assert!(is_tier0_realtime_eligible(&rule));
        let specs = build_tier0_rule_specs(std::slice::from_ref(&rule));
        let (engine, report) = Tier0DetectionEngine::with_rules(specs).unwrap();
        assert_eq!(report.loaded, 1);
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        let ts_ms = Utc::now().timestamp_millis();
        let rec = OcsfRecord {
            id: mint_uuidv8(ts_ms, 1007, 1, 7),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 1,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 7,
            source_type: "windows_sysmon".to_string(),
            payload: json!({"class_uid": 1007, "metadata": {"log_source": "windows_sysmon"}}),
            wire_bytes: 64,
            matched_rule_ids: Vec::new(),
        };
        let own = engine.evaluate_batch_for_tenant(
            &crate::middleware::resolve_default_tenant_id(),
            std::slice::from_ref(&rec),
        );
        assert_eq!(own.len(), 1, "rule still fires on the deployment's own tenant");
        let foreign = engine.evaluate_batch_for_tenant("tenant-other-f026", std::slice::from_ref(&rec));
        assert!(foreign.is_empty(), "deployment rule must not fire on another tenant's events");
    }


    #[tokio::test]
    async fn wave2_p1_12_process_tier1_alerts_drains_retry_buffer_on_quiet_tick() {
        use axum::{extract::State, http::StatusCode, routing::post, Router};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct MockState {
            fail: AtomicBool,
            received: AtomicUsize,
        }
        let st = Arc::new(MockState {
            fail: AtomicBool::new(true),
            received: AtomicUsize::new(0),
        });
        let app = Router::new()
            .route(
                "/ingest",
                post(|State(s): State<Arc<MockState>>, body: String| async move {
                    if s.fail.load(Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    let count = serde_json::from_str::<Vec<Value>>(&body)
                        .map(|v| v.len())
                        .unwrap_or(1);
                    s.received.fetch_add(count, Ordering::SeqCst);
                    StatusCode::OK
                }),
            )
            .with_state(Arc::clone(&st));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        let proc = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(client)
            .with_findings_retry_policy(1, 0, 100);

        // Step 1: initial flush fails -> finding is buffered in `pending_findings_retry`.
        let mut pending: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        pending.insert(
            Some("default".to_string()),
            vec![json!({"class_uid": 2004, "finding_info": {"uid": "quiet-drain-1"}})],
        );
        let emitted1 = proc.flush_findings_2004(pending).await;
        assert_eq!(emitted1, 0);
        assert_eq!(proc.pending_findings_retry_len(), 1);

        // Step 2: ingest recovers; a QUIET Tier-1 tick (`alerts = &[]`) MUST drain the retry buffer!
        st.fail.store(false, Ordering::SeqCst);
        let rep = proc.process_tier1_alerts(&HashMap::new(), &[]).await;
        assert_eq!(rep.findings_emitted, 1);
        assert_eq!(proc.pending_findings_retry_len(), 0);
        assert_eq!(st.received.load(Ordering::SeqCst), 1);

        srv.abort();
    }


    #[tokio::test]
    async fn astra_p1_05_p1_06_p0_09_pg_end_to_end_crash_recovery_gap_and_gdpr_fence() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("signals").await else {
            return;
        };
        let url = test_db.url.clone();
        use axum::{extract::State, http::StatusCode, routing::post, Router};

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .unwrap();

        // Ensure minimal required tables exist in the throwaway test DB.
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS alerts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                disposition TEXT,
                matched_events JSONB NOT NULL DEFAULT '[]'::jsonb,
                assigned_to TEXT,
                acknowledged_by TEXT,
                acknowledged_at TIMESTAMPTZ,
                closed_by TEXT,
                closed_at TIMESTAMPTZ,
                event_hash TEXT,
                kind TEXT NOT NULL DEFAULT 'detection',
                source_id TEXT,
                matched_event_count INTEGER,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let _ = sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_rule_event_hash_test \
             ON alerts (rule_id, event_hash) WHERE event_hash IS NOT NULL",
        )
        .execute(&pool)
        .await;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS detection_matches (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                matched_events JSONB NOT NULL,
                event_count INTEGER NOT NULL,
                event_hash TEXT NOT NULL,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (rule_id, event_hash)
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_findings_outbox")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_findings_delivery_receipts")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_alert_hook_outbox")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_tier0_reconcile_gaps")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_tier0_signals")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_gdpr_tenant_generations")
            .execute(&pool)
            .await;

        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_signals (
                id BIGSERIAL PRIMARY KEY,
                node_id TEXT NOT NULL,
                boot_id TEXT NOT NULL DEFAULT '',
                ring_seq BIGINT NOT NULL DEFAULT 0,
                is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                claimed_until TIMESTAMPTZ,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        // Mock nanostore ingest server to observe delivered class 2004 findings.
        let received = Arc::new(Mutex::new(Vec::<Value>::new()));
        let allow_ingest = Arc::new(AtomicBool::new(false));
        let app = Router::new()
            .route(
                "/internal/detections/tier0/signals",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "boot_id": "boot-1",
                        "signals": [],
                        "next_seq": 0,
                        "latest_seq": 0,
                        "oldest_seq": null,
                        "dropped_total": 0,
                        "buffered": 0
                    }))
                }),
            )
            .route(
                "/ingest",
                post(
                    |State((allow, recv)): State<(Arc<AtomicBool>, Arc<Mutex<Vec<Value>>>)>,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        if !allow.load(Ordering::Acquire) {
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        recv.lock().unwrap().extend(body);
                        StatusCode::OK
                    },
                ),
            )
            .with_state((Arc::clone(&allow_ingest), Arc::clone(&received)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mk_proc = || {
            NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                .with_ingest_client(
                    Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
                )
                .with_findings_retry_policy(1, 0, 100)
        };

        // --- P1-05 Test 1: Crash after alert insert BEFORE finding outbox insert -> DuplicateAlert replay reconstructs & delivers EXACTLY 1 linked finding ---
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let base_ts = Utc::now().timestamp_millis();
        let sig = sample_signal(101, base_ts, "10.9.9.9", rule.id);

        // Pre-insert the alert row with the exact dedup hash (simulating crash after alert insert, before outbox write).
        let proc1 = mk_proc();
        let eval_plan = proc1.with_evaluator(|eval| {
            eval.evaluate_tier0_signal_uncommitted(&rule, &tier0_signal_to_record(&sig), 1.0, Utc::now())
        });
        let _ = sqlx::query("DELETE FROM alerts WHERE rule_id = $1")
            .bind(rule.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM detection_matches WHERE rule_id = $1")
            .bind(rule.id)
            .execute(&pool)
            .await;
        let pre_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, $2, 'detection') RETURNING id",
        )
        .bind(rule.id)
        .bind(eval_plan.dedup_hash.as_deref())
        .fetch_one(&pool)
        .await
        .unwrap();

        // Enqueue the Tier-0 signal in PG; ingest endpoint is DOWN so flush cannot deliver yet.
        let sig_json = serde_json::to_value(&sig).unwrap();
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 101, FALSE, $1)",
        )
        .bind(&sig_json)
        .execute(&pool)
        .await
        .unwrap();

        let rep1 = proc1.drain_and_process_once(&[rule.clone()]).await.unwrap();
        assert_eq!(rep1.pg_deduped, 1, "must hit DuplicateAlert path");
        assert_eq!(rep1.findings_emitted, 0, "ingest is down during simulated crash");
        let remaining_queue: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM nanostore_tier0_signals")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining_queue, 0, "signal acked only AFTER durable outbox + review persist");
        let review_rows_cnt: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM detection_matches WHERE rule_id = $1")
                .bind(rule.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(review_rows_cnt, 1, "review row persisted durably on DuplicateAlert recovery");
        drop(proc1); // Simulate API pod crash/restart BEFORE HTTP flush!

        // Restart: bring ingest UP, drain outbox -> MUST deliver EXACTLY 1 finding linked to pre_alert_id.
        allow_ingest.store(true, Ordering::Release);
        let proc2 = mk_proc();
        let rep2 = proc2.process_tier1_alerts(&HashMap::new(), &[]).await;
        assert_eq!(rep2.findings_emitted, 1, "restarted worker must deliver durable outbox finding");
        {
            let got = received.lock().unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(
                got[0]["finding_info"]["uid"],
                pre_alert_id.to_string(),
                "reconstructed finding must be linked to existing alert UUID"
            );
        }

        // Re-enqueue the exact same signal -> DuplicateAlert hits ON CONFLICT (dedup_key) DO NOTHING -> ZERO duplicate findings!
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 101, FALSE, $1)",
        )
        .bind(&sig_json)
        .execute(&pool)
        .await
        .unwrap();
        let rep3 = proc2.drain_and_process_once(&[rule.clone()]).await.unwrap();
        assert_eq!(rep3.findings_emitted, 0, "delivered dedup_key must prevent duplicate finding emission");
        assert_eq!(received.lock().unwrap().len(), 1);

        // --- P1-06 PG Test: Concurrent earlier gap marker & >24h horizon clamp in PostgreSQL ---
        let t_a = 1_700_000_100_000i64;
        let t_b = 1_700_000_050_000i64;
        proc2.persist_tier0_gap(t_a, "pg_gap_a").await;
        let snap_a = proc2.load_pending_tier0_gap_state().await.unwrap();
        assert!(snap_a.db_generation.is_some());
        proc2.persist_tier0_gap(t_b, "pg_gap_b").await;
        let cleared = proc2
            .mark_tier0_gap_interval_reconciled(&snap_a, t_a, t_a + 60_000)
            .await;
        assert!(!cleared, "PG generation fence must reject stale clear when earlier marker arrived");
        let after = proc2.load_pending_tier0_gap_state().await.unwrap();
        assert_eq!(after.gap_start_ms, t_b);

        srv.abort();
    }

    /// R2-Track 5 `P1-06`: Delayed gap markers (>24h old) MUST preserve their true unclamped
    /// `gap_start_ms` (never clamped to 24h), and `transfer_pg_tier0_gap_marker_atomic` MUST
    /// fail when PG is unavailable so callers never ack a gap marker without persisting the gap.

    #[tokio::test]
    async fn r2_p1_05_regrouped_outbox_retry_preserves_per_finding_idempotency_key() {
        use axum::{extract::State, http::{HeaderMap, StatusCode}, routing::post, Router};

        let items = vec![
            OutboxChunkItem {
                outbox_id: Some(10i64),
                dedup_key: Some("alert:aaa".to_string()),
                finding: json!({"id": "A"}),
                verified_gdpr_generation: Some(1),
            },
            OutboxChunkItem {
                outbox_id: Some(11i64),
                dedup_key: Some("alert:bbb".to_string()),
                finding: json!({"id": "B"}),
                verified_gdpr_generation: Some(1),
            },
            OutboxChunkItem {
                outbox_id: None,
                dedup_key: None,
                finding: json!({"id": "mem1"}),
                verified_gdpr_generation: Some(1),
            },
            OutboxChunkItem {
                outbox_id: None,
                dedup_key: None,
                finding: json!({"id": "mem2"}),
                verified_gdpr_generation: Some(1),
            },
        ];
        let chunks = chunk_outbox_items_with_per_finding_idempotency(items, 250, 4 * 1024 * 1024);
        assert_eq!(chunks.len(), 3, "durable items A & B must each be 1-item chunks; unkeyed items batch");
        assert_eq!(chunks[0].0.len(), 1);
        assert_eq!(chunks[0].0[0].dedup_key.as_deref(), Some("alert:aaa"));
        assert_eq!(chunks[1].0.len(), 1);
        assert_eq!(chunks[1].0[0].dedup_key.as_deref(), Some("alert:bbb"));
        assert_eq!(chunks[2].0.len(), 2);

        // Verify `Tier0IngestClient::ingest_ocsf_events` produces byte-identical Idempotency-Key
        // for finding A whether posted alone or alongside B when sent via per-finding chunks.
        let keys: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route(
                "/ingest",
                post(
                    |State(ks): State<Arc<Mutex<Vec<(String, String)>>>>,
                     headers: HeaderMap,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        let idk = headers
                            .get("idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let tag = body[0]["finding_info"]["uid"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        ks.lock().unwrap().push((tag, idk));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(Arc::clone(&keys));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        let finding_a = json!({"class_uid": 2004, "finding_info": {"uid": "alert-A"}});
        let finding_b = json!({"class_uid": 2004, "finding_info": {"uid": "alert-B"}});
        client
            .ingest_ocsf_events("signals", Some("acme"), std::slice::from_ref(&finding_a))
            .await
            .unwrap();
        client
            .ingest_ocsf_events("signals", Some("acme"), std::slice::from_ref(&finding_a))
            .await
            .unwrap();
        client
            .ingest_ocsf_events("signals", Some("acme"), std::slice::from_ref(&finding_b))
            .await
            .unwrap();
        let recorded = keys.lock().unwrap().clone();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0].0, "alert-A");
        assert_eq!(recorded[1].0, "alert-A");
        assert!(!recorded[0].1.is_empty());
        assert_eq!(recorded[0].1, recorded[1].1, "retry of A must keep identical Idempotency-Key");
        assert_ne!(recorded[0].1, recorded[2].1, "distinct finding B gets distinct Idempotency-Key");

        srv.abort();
    }

    /// R2-Track 5 comprehensive PostgreSQL integration test covering:
    /// - `NEW-P1-04`: Migration 427 idempotency, `rc.17` outbox SELECT returning 0 delivered rows,
    ///   separate `nanostore_findings_delivery_receipts`, and `BEFORE UPDATE` legacy gap trigger
    /// - `NEW-P1-05`: Corrupt signal JSON recording a reconciliation gap BEFORE atomic removal
    /// - `P1-05` & `NEW-P1-06`: Duplicate-alert retry executing unfinished case/webhook hooks ONCE,
    ///   and rule archived AFTER alert insert STILL running recovery
    /// - `P0-09`: Outbox POST retry re-checking tenant GDPR generation after backoff and dropping
    ///   a newly erased finding before sending attempt #2!

    #[tokio::test]
    async fn r2_pg_track5_migration427_receipts_hooks_archived_rule_corrupt_signal_and_gdpr_retry() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("signals").await else {
            return;
        };
        let url = test_db.url.clone();
        use axum::{extract::State, http::{HeaderMap, StatusCode}, routing::post, Router};
        use nanosiem_core::extensions::{
            AlertCasePermissions, AlertGrouped, CaseGroupingHook, ExtensionError,
        };
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::atomic::AtomicUsize;

        struct CountingCaseHook {
            calls: Arc<Mutex<Vec<Uuid>>>,
        }
        impl CaseGroupingHook for CountingCaseHook {
            fn group_alert<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                alert: &'life1 Alert,
                _rule_name: Option<&'life2 str>,
                _permissions: Option<AlertCasePermissions>,
            ) -> Pin<
                Box<
                    dyn Future<Output = std::result::Result<Option<AlertGrouped>, ExtensionError>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                let id = alert.id;
                let calls = Arc::clone(&self.calls);
                Box::pin(async move {
                    calls.lock().unwrap().push(id);
                    Ok(Some(AlertGrouped {
                        case_id: Uuid::now_v7(),
                        case_number: 1,
                        is_new_case: true,
                        notebook_id: None,
                    }))
                })
            }

            fn storm_rollup_store(
                &self,
            ) -> Option<Arc<dyn nanosiem_core::extensions::StormRollupStore>> {
                None
            }
        }

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(6)
            .connect(&url)
            .await
            .unwrap();

        // Clean slate for all Track-5 tables (including prior test alerts/review rows).
        let _ = sqlx::query("TRUNCATE TABLE alerts, detection_matches")
            .execute(&pool)
            .await;
        for stmt in [
            "DROP TABLE IF EXISTS nanostore_findings_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_findings_delivery_receipts CASCADE",
            "DROP TABLE IF EXISTS nanostore_alert_hook_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_reconcile_gaps CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_signals CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_tenant_generations CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_erase_jobs CASCADE",
        ] {
            let _ = sqlx::query(stmt).execute(&pool).await;
        }

        // Create pre-427 base tables matching migrations 413/415/424.
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS alerts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                disposition TEXT,
                matched_events JSONB NOT NULL DEFAULT '[]'::jsonb,
                assigned_to TEXT,
                acknowledged_by TEXT,
                acknowledged_at TIMESTAMPTZ,
                closed_by TEXT,
                closed_at TIMESTAMPTZ,
                event_hash TEXT,
                kind TEXT NOT NULL DEFAULT 'detection',
                source_id TEXT,
                matched_event_count INTEGER,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let _ = sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_rule_event_hash_r2 \
             ON alerts (rule_id, event_hash) WHERE event_hash IS NOT NULL",
        )
        .execute(&pool)
        .await;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS detection_matches (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                matched_events JSONB NOT NULL,
                event_count INTEGER NOT NULL,
                event_hash TEXT NOT NULL,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (rule_id, event_hash)
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_findings_outbox (
                id BIGSERIAL PRIMARY KEY,
                tenant_hdr TEXT,
                finding JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_reconcile_gaps (
                id TEXT PRIMARY KEY,
                gap_start_ms BIGINT NOT NULL,
                reason TEXT NOT NULL,
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reconciled_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_signals (
                id BIGSERIAL PRIMARY KEY,
                node_id TEXT NOT NULL,
                boot_id TEXT NOT NULL DEFAULT '',
                ring_seq BIGINT NOT NULL DEFAULT 0,
                is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                claimed_until TIMESTAMPTZ,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_gdpr_erase_jobs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                request_id UUID NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                subject_sha256 TEXT NOT NULL,
                subject_len INTEGER NOT NULL DEFAULT 0,
                mode TEXT NOT NULL DEFAULT 'drop_matching_rows',
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                lease_until TIMESTAMPTZ,
                last_error TEXT,
                receipt JSONB,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        // 1. Apply Migration 427 TWICE to prove full SQL idempotency!
        let mig427_sql = include_str!("../../../migrations/postgres/427_signals_outbox_and_gap_generation.sql");
        for run in 1..=2 {
            sqlx::raw_sql(mig427_sql)
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("Migration 427 SQL failed on run {run}: {e}"));
        }

        // 2. NEW-P1-04 Legacy Gap Trigger verification:
        let now_ms = Utc::now().timestamp_millis();
        let t_old = now_ms - 30 * 3_600_000;
        let t_end = now_ms - 24 * 3_600_000;
        sqlx::query(
            "INSERT INTO nanostore_tier0_reconcile_gaps (id, gap_start_ms, gap_end_ms, reason, generation, reconciled_at) \
             VALUES ('default', $1, $2, 'narrowed_30h', 5, NULL)",
        )
        .bind(t_old)
        .bind(t_end)
        .execute(&pool)
        .await
        .unwrap();
        // Legacy rc.17 clearer attempts to set reconciled_at = NOW() without bumping generation ->
        // trigger MUST preserve the narrowed uncovered suffix (`reconciled_at IS NULL`)!
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET reconciled_at = NOW() \
             WHERE id = 'default' AND reconciled_at IS NULL",
        )
        .execute(&pool)
        .await
        .unwrap();
        let (reconciled_after_legacy_clear, gen_after_clear, end_after_clear): (
            Option<DateTime<Utc>>,
            i64,
            Option<i64>,
        ) = sqlx::query_as(
            "SELECT reconciled_at, generation, gap_end_ms FROM nanostore_tier0_reconcile_gaps WHERE id = 'default'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            reconciled_after_legacy_clear.is_none(),
            "NEW-P1-04 trigger must prevent legacy rc.17 clearer from clearing a narrowed gap!"
        );
        assert_eq!(end_after_clear, Some(t_end));
        assert!(gen_after_clear >= 5);

        // Legacy rc.17 writer re-opens / shifts gap_start_ms without advancing generation ->
        // trigger MUST bump generation AND clear gap_end_ms to NULL!
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET gap_start_ms = LEAST(gap_start_ms, $1), reason = 'legacy_rc17_gap', reconciled_at = NULL \
             WHERE id = 'default'",
        )
        .bind(t_old - 60_000)
        .execute(&pool)
        .await
        .unwrap();
        let (gen_after_legacy_write, end_after_write): (i64, Option<i64>) = sqlx::query_as(
            "SELECT generation, gap_end_ms FROM nanostore_tier0_reconcile_gaps WHERE id = 'default'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            gen_after_legacy_write > gen_after_clear,
            "NEW-P1-04 trigger must bump generation on legacy rc.17 gap write"
        );
        assert!(
            end_after_write.is_none(),
            "NEW-P1-04 trigger must reset gap_end_ms=NULL on legacy rc.17 gap write"
        );
        sqlx::query("DELETE FROM nanostore_tier0_reconcile_gaps")
            .execute(&pool)
            .await
            .unwrap();

        // 3. Mock HTTP ingest server observing findings & Idempotency-Keys, plus supporting
        //    on-the-fly GDPR injection between retry attempt 1 and attempt 2!
        #[derive(Clone)]
        struct IngestMockState {
            received: Arc<Mutex<Vec<(String, Vec<Value>)>>>,
            fail_next_n: Arc<AtomicUsize>,
            on_first_503_gdpr_pool: Option<PgPool>,
            inject_gdpr_on_503: Arc<AtomicBool>,
        }
        let mock_state = IngestMockState {
            received: Arc::new(Mutex::new(Vec::new())),
            fail_next_n: Arc::new(AtomicUsize::new(0)),
            on_first_503_gdpr_pool: Some(pool.clone()),
            inject_gdpr_on_503: Arc::new(AtomicBool::new(false)),
        };
        let app = Router::new()
            .route(
                "/internal/detections/tier0/signals",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "boot_id": "boot-r2",
                        "signals": [],
                        "next_seq": 0,
                        "latest_seq": 0,
                        "oldest_seq": null,
                        "dropped_total": 0,
                        "buffered": 0
                    }))
                }),
            )
            .route(
                "/ingest",
                post(
                    |State(st): State<IngestMockState>,
                     headers: HeaderMap,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        let rem = st.fail_next_n.load(Ordering::Acquire);
                        if rem > 0 {
                            st.fail_next_n.fetch_sub(1, Ordering::AcqRel);
                            if st.inject_gdpr_on_503.swap(false, Ordering::AcqRel) {
                                if let Some(ref pg) = st.on_first_503_gdpr_pool {
                                    // Inject an active GDPR drop_matching_rows job for "bob@erased.test"
                                    // in tenant "acme" AND bump nanostore_gdpr_tenant_generations!
                                    let subj = "bob@erased.test";
                                    let sha = nanosiem_core::gdpr::nanostore_jobs::subject_sha256(subj);
                                    let _ = sqlx::query(
                                        "INSERT INTO nanostore_gdpr_erase_jobs \
                                             (request_id, tenant_id, subject_sha256, subject_len, mode, status) \
                                         VALUES ($1, 'acme', $2, $3, 'drop_matching_rows', 'pending')",
                                    )
                                    .bind(Uuid::now_v7())
                                    .bind(&sha)
                                    .bind(subj.len() as i32)
                                    .execute(pg)
                                    .await;
                                    let _ = nanosiem_core::gdpr::nanostore_jobs::bump_tenant_gdpr_generation(
                                        pg,
                                        "acme",
                                    )
                                    .await;
                                }
                            }
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        let idk = headers
                            .get("idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        st.received.lock().unwrap().push((idk, body));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(mock_state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let case_calls = Arc::new(Mutex::new(Vec::<Uuid>::new()));
        let mk_proc = |retries: usize, backoff_ms: u64| {
            NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                .with_ingest_client(
                    Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
                )
                .with_findings_retry_policy(retries, backoff_ms, 100)
                .with_case_grouping(Arc::new(CountingCaseHook {
                    calls: Arc::clone(&case_calls),
                }))
        };

        // 4. NEW-P1-05: Corrupt signal JSON in PG queue MUST record a reconciliation gap BEFORE removal!
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 1, FALSE, '{\"corrupt\": true}'::jsonb)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let proc_corrupt = mk_proc(1, 0);
        let rep_corrupt = proc_corrupt.drain_and_process_once(&[]).await.unwrap();
        assert!(rep_corrupt.tier0_gap_detected, "corrupt signal must record gap");
        let gap_reason: String = sqlx::query_scalar(
            "SELECT reason FROM nanostore_tier0_reconcile_gaps WHERE id = 'default' AND reconciled_at IS NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(gap_reason.contains("tier0_pg_signal_malformed_payload"), "got {gap_reason}");
        let sig_left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nanostore_tier0_signals")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(sig_left, 0, "corrupt signal atomically deleted after gap persisted");

        // 5. NEW-P1-06 + NEW-P1-04: Duplicate-alert retry executes unfinished case hook ONCE,
        //    AND rc.17 outbox SELECT returns 0 delivered rows after flush!
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let sig = sample_signal(10, now_ms, "10.20.30.40", rule.id);
        let eval_plan = proc_corrupt.with_evaluator(|eval| {
            eval.evaluate_tier0_signal_uncommitted(&rule, &tier0_signal_to_record(&sig), 1.0, Utc::now())
        });
        let _ = sqlx::query("DELETE FROM alerts WHERE rule_id = $1")
            .bind(rule.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM detection_matches WHERE rule_id = $1")
            .bind(rule.id)
            .execute(&pool)
            .await;
        let pre_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, $2, 'detection') RETURNING id",
        )
        .bind(rule.id)
        .bind(eval_plan.dedup_hash.as_deref())
        .fetch_one(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 10, FALSE, $1)",
        )
        .bind(serde_json::to_value(&sig).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let rep_dup = proc_corrupt
            .drain_and_process_once(std::slice::from_ref(&rule))
            .await
            .unwrap();
        assert_eq!(rep_dup.pg_deduped, 1);
        assert_eq!(rep_dup.findings_emitted, 1);
        assert_eq!(
            *case_calls.lock().unwrap(),
            vec![pre_alert_id],
            "NEW-P1-06: DuplicateAlert retry MUST execute unfinished case-grouping hook!"
        );

        // Verify rc.17 legacy outbox SELECT sees ZERO rows while receipts table holds `alert:{id}`!
        let rc17_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM (SELECT id, tenant_hdr, finding FROM nanostore_findings_outbox ORDER BY id LIMIT 1000) sub",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            rc17_rows, 0,
            "NEW-P1-04: rc.17 outbox SELECT MUST see 0 delivered rows (no '{{}}' placeholders!)"
        );
        let receipt_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM nanostore_findings_delivery_receipts WHERE dedup_key = $1)",
        )
        .bind(format!("alert:{pre_alert_id}"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(receipt_exists, "NEW-P1-04: delivery receipt must exist in separate table");

        // Replay the exact same signal AGAIN -> hooks MUST NOT double-fire AND 0 duplicate findings!
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 10, FALSE, $1)",
        )
        .bind(serde_json::to_value(&sig).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let rep_dup2 = proc_corrupt
            .drain_and_process_once(std::slice::from_ref(&rule))
            .await
            .unwrap();
        assert_eq!(rep_dup2.findings_emitted, 0, "receipt prevents duplicate finding");
        assert_eq!(
            case_calls.lock().unwrap().len(),
            1,
            "NEW-P1-06: already-dispatched hook MUST NOT fire twice on replay"
        );

        // 6. P1-05: Rule archived AFTER alert insert STILL recovers review row, finding & hooks!
        let mut archived_rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let sig_arch = sample_signal(20, now_ms, "10.99.88.77", archived_rule.id);
        let arch_plan = proc_corrupt.with_evaluator(|eval| {
            eval.evaluate_tier0_signal_uncommitted(&archived_rule, &tier0_signal_to_record(&sig_arch), 1.0, Utc::now())
        });
        let arch_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, $2, 'detection') RETURNING id",
        )
        .bind(archived_rule.id)
        .bind(arch_plan.dedup_hash.as_deref())
        .fetch_one(&pool)
        .await
        .unwrap();
        // Now archive the rule (and also test paused mode!) before the signal is retried!
        archived_rule.archived = true;
        archived_rule.mode = RuleMode::Paused;
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 20, FALSE, $1)",
        )
        .bind(serde_json::to_value(&sig_arch).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let rep_arch = proc_corrupt
            .drain_and_process_once(std::slice::from_ref(&archived_rule))
            .await
            .unwrap();
        assert_eq!(rep_arch.pg_deduped, 1, "P1-05: archived/paused rule with existing alert must recover");
        assert_eq!(rep_arch.findings_emitted, 1, "P1-05: archived rule recovery must emit linked finding");
        assert_eq!(
            case_calls.lock().unwrap().last().copied(),
            Some(arch_alert_id),
            "P1-05 / NEW-P1-06: archived rule recovery must execute unfinished case hook"
        );

        // 7. P0-09: Outbox POST retry re-checks tenant GDPR generation after backoff and DROPS
        //    a newly erased finding BEFORE attempt #2!
        let before_count = mock_state.received.lock().unwrap().len();
        sqlx::query(
            "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key) \
             VALUES ('acme', $1, 'live:gdpr-retry-drop-1')",
        )
        .bind(json!({
            "class_uid": 2004,
            "time": now_ms - 1_000,
            "finding_info": { "uid": "live:gdpr-retry-drop-1" },
            "evidences": [{ "user": { "email_addr": "bob@erased.test" } }]
        }))
        .execute(&pool)
        .await
        .unwrap();
        mock_state.fail_next_n.store(1, Ordering::Release);
        mock_state.inject_gdpr_on_503.store(true, Ordering::Release);
        let proc_gdpr_retry = mk_proc(3, 5);
        let emitted_after_gdpr = proc_gdpr_retry.flush_findings_2004(HashMap::new()).await;
        assert_eq!(
            emitted_after_gdpr, 0,
            "P0-09: retry after backoff MUST detect GDPR generation bump and drop erased finding"
        );
        assert_eq!(
            mock_state.received.lock().unwrap().len(),
            before_count,
            "P0-09: erased finding must NEVER be delivered to ingest on retry attempt #2"
        );
        let outbox_remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM nanostore_findings_outbox")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(outbox_remaining, 0, "dropped outbox finding must be deleted cleanly");

        srv.abort();
    }

    /// Round-3 Track 4 comprehensive live-PG regression test closing:
    /// - `R2-03` (P0): Per-item `verified_gdpr_generation` across multi-chunk outbox flush
    ///   (both mid-chunk-1 HTTP bump AND pre-chunk-1 bump where chunk 1 drops itself -> chunk 2
    ///   MUST STILL detect `g < g+1`, refresh/re-scrub/drop itself before POST!).
    /// - `NEW-P1-04`: `BEFORE DELETE ON nanostore_findings_outbox` trigger records receipt even on
    ///   plain legacy `DELETE FROM nanostore_findings_outbox WHERE id = $1`, AND Astra's exact
    ///   5-step gap widening sequence blocks stale legacy clears while HEAD CAS clear succeeds!
    /// - `P1-05` residual: Rule demoted `Alerting -> Live` AFTER PG alert insert still recovers
    ///   under `alert:{id}` (never creates a `live:` finding or skips hooks!).
    /// - `NEW-P1-06` residual: Atomic `claimed_at` lease prevents two concurrent readers from
    ///   double-sending alert hooks, and `drain_pending_alert_hooks` recovers stranded rows!
    /// - `P1-06` residual: HTTP ring flood-breaker throttle warning holds HTTP cursor if PG gap
    ///   persist fails and advances cursor strictly AFTER persisting durable PG gap!

    #[tokio::test]
    async fn astra_r3_t4_pg_r2_03_p1_05_p1_06_new_p1_04_new_p1_06_hardening() {
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::post;
        use axum::Router;
        use nano_spool::detection::{Tier0SignalRingBuffer, Tier0ThrottleWarning};
        use nano_spool::ingest::{serve_with_config, IngestServerConfig};
        use nanosiem_core::extensions::{
            AlertCasePermissions, AlertGrouped, CaseGroupingHook, ExtensionError,
        };
        use nanosiem_core::gdpr::nanostore_jobs::{
            bump_tenant_gdpr_generation, ensure_tenant_generations_table, subject_sha256,
        };
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::atomic::AtomicUsize;

        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("signals").await else {
            return;
        };
        let url = test_db.url.clone();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .connect(&url)
            .await
            .unwrap();

        let _ = sqlx::query("TRUNCATE TABLE alerts, detection_matches")
            .execute(&pool)
            .await;
        for stmt in [
            "DROP TABLE IF EXISTS nanostore_findings_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_findings_delivery_receipts CASCADE",
            "DROP TABLE IF EXISTS nanostore_alert_hook_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_reconcile_gaps CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_signals CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_endpoints CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_erase_jobs CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_tenant_generations CASCADE",
            "DROP TABLE IF EXISTS gdpr_erasure_tombstones CASCADE",
        ] {
            let _ = sqlx::query(stmt).execute(&pool).await;
        }

        // Base schema matching pre-427 tables.
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS alerts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                disposition TEXT,
                matched_events JSONB NOT NULL DEFAULT '[]'::jsonb,
                assigned_to TEXT,
                acknowledged_by TEXT,
                acknowledged_at TIMESTAMPTZ,
                closed_by TEXT,
                closed_at TIMESTAMPTZ,
                event_hash TEXT,
                kind TEXT NOT NULL DEFAULT 'detection',
                source_id TEXT,
                matched_event_count INTEGER,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let _ = sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_rule_event_hash_r3 \
             ON alerts (rule_id, event_hash) WHERE event_hash IS NOT NULL",
        )
        .execute(&pool)
        .await;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS detection_rules (
                id UUID PRIMARY KEY,
                name TEXT NOT NULL,
                query TEXT NOT NULL DEFAULT ''
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS alert_triage_results (
                alert_id UUID NOT NULL,
                verdict_type TEXT,
                confidence REAL,
                verdict JSONB,
                status TEXT NOT NULL DEFAULT 'completed',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS detection_matches (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                matched_events JSONB NOT NULL,
                event_count INTEGER NOT NULL,
                event_hash TEXT NOT NULL,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (rule_id, event_hash)
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_findings_outbox (
                id BIGSERIAL PRIMARY KEY,
                tenant_hdr TEXT,
                finding JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_reconcile_gaps (
                id TEXT PRIMARY KEY,
                gap_start_ms BIGINT NOT NULL,
                reason TEXT NOT NULL,
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reconciled_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_signals (
                id BIGSERIAL PRIMARY KEY,
                node_id TEXT NOT NULL,
                boot_id TEXT NOT NULL DEFAULT '',
                ring_seq BIGINT NOT NULL DEFAULT 0,
                is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                claimed_until TIMESTAMPTZ,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_gdpr_erase_jobs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                request_id UUID NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                subject_sha256 TEXT NOT NULL,
                subject_len INTEGER NOT NULL DEFAULT 0,
                mode TEXT NOT NULL DEFAULT 'drop_matching_rows',
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                lease_until TIMESTAMPTZ,
                last_error TEXT,
                receipt JSONB,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE gdpr_erasure_tombstones (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                request_id UUID NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                subject_identifier TEXT NOT NULL,
                subject_type TEXT NOT NULL DEFAULT 'email',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        // Apply Migration 427 twice (idempotency proof).
        let mig427_sql =
            include_str!("../../../migrations/postgres/427_signals_outbox_and_gap_generation.sql");
        for run in 1..=2 {
            sqlx::raw_sql(mig427_sql)
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("Migration 427 SQL failed on run {run}: {e}"));
        }
        ensure_tenant_generations_table(&pool).await.unwrap();

        let now_ms = Utc::now().timestamp_millis();

        // ------------------------------------------------------------------
        // 1. NEW-P1-04 (a): Legacy plain `DELETE FROM nanostore_findings_outbox WHERE id = $1`
        //    MUST automatically record a receipt in `nanostore_findings_delivery_receipts`!
        // ------------------------------------------------------------------
        let legacy_alert_id = Uuid::now_v7();
        let legacy_row_id: i64 = sqlx::query_scalar(
            "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id) \
             VALUES ('acme', '{\"class_uid\": 2004}'::jsonb, 'alert:legacy-rc17-del', $1) RETURNING id",
        )
        .bind(legacy_alert_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM nanostore_findings_outbox WHERE id = $1")
            .bind(legacy_row_id)
            .execute(&pool)
            .await
            .unwrap();
        let (rec_alert, rec_tenant): (Option<Uuid>, String) = sqlx::query_as(
            "SELECT alert_id, tenant_id FROM nanostore_findings_delivery_receipts \
             WHERE dedup_key = 'alert:legacy-rc17-del'",
        )
        .fetch_one(&pool)
        .await
        .expect("NEW-P1-04: BEFORE DELETE trigger must auto-record delivery receipt on legacy DELETE");
        assert_eq!(rec_alert, Some(legacy_alert_id));
        assert_eq!(rec_tenant, "acme");

        // ------------------------------------------------------------------
        // 2. NEW-P1-04 (b): Astra's 5-step gap widening sequence blocks stale legacy clears!
        // ------------------------------------------------------------------
        let t_2h = now_ms - 2 * 3_600_000;
        let t_1h = now_ms - 3_600_000;
        let t_30m = now_ms - 1_800_000;
        // Step 1: HEAD inserts open gap [-1h, -30m] (gen 1), then Step 2: HEAD CAS clears (gen 2)
        sqlx::query(
            "INSERT INTO nanostore_tier0_reconcile_gaps \
                 (id, gap_start_ms, gap_end_ms, reason, generation, reconciled_at) \
             VALUES ('default', $1, $2, 'step1', 1, NULL)",
        )
        .bind(t_1h)
        .bind(t_30m)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET reconciled_at = NOW(), generation = generation + 1 \
             WHERE id = 'default' AND generation = 1",
        )
        .execute(&pool)
        .await
        .unwrap();
        // Step 3: Legacy N-1 reopens gap without bumping generation
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET gap_start_ms = $1, reason = 'legacy_reopen', detected_at = NOW(), reconciled_at = NULL \
             WHERE id = 'default'",
        )
        .bind(t_1h)
        .execute(&pool)
        .await
        .unwrap();
        // Step 4: HEAD widens open gap back to -2h (generation = generation + 1)
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET gap_start_ms = LEAST(gap_start_ms, $1), gap_end_ms = NULL, \
                 generation = generation + 1, reconciled_at = NULL \
             WHERE id = 'default'",
        )
        .bind(t_2h)
        .execute(&pool)
        .await
        .unwrap();
        // Step 5: Stale legacy N-1 clear (no generation CAS) MUST BE BLOCKED!
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET reconciled_at = NOW() \
             WHERE id = 'default' AND reconciled_at IS NULL",
        )
        .execute(&pool)
        .await
        .unwrap();
        let (gap_start_after_stale, rec_after_stale, gen_after_stale): (
            i64,
            Option<DateTime<Utc>>,
            i64,
        ) = sqlx::query_as(
            "SELECT gap_start_ms, reconciled_at, generation \
             FROM nanostore_tier0_reconcile_gaps WHERE id = 'default'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(gap_start_after_stale, t_2h);
        assert!(
            rec_after_stale.is_none(),
            "NEW-P1-04: stale legacy clear MUST NOT wipe HEAD-widened gap!"
        );
        // Step 6: HEAD CAS clear with matching generation closes cleanly.
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET reconciled_at = NOW(), generation = generation + 1 \
             WHERE id = 'default' AND generation = $1",
        )
        .bind(gen_after_stale)
        .execute(&pool)
        .await
        .unwrap();
        let rec_after_cas: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT reconciled_at FROM nanostore_tier0_reconcile_gaps WHERE id = 'default'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(rec_after_cas.is_some(), "HEAD CAS clear must close gap");

        // ------------------------------------------------------------------
        // 3. R2-03 (P0): Two outbox chunks for tenant `acme` with GDPR generation bump
        //    between chunk 1 and chunk 2 (BOTH mid-chunk-1 POST AND chunk-1 retry drop!).
        // ------------------------------------------------------------------
        #[derive(Clone)]
        struct R203MockState {
            received: Arc<Mutex<Vec<(String, String)>>>,
            pg: sqlx::PgPool,
            on_first_503_bump_pair: Arc<AtomicBool>,
            on_next_ok_bump_chunk2: Arc<AtomicBool>,
        }
        let r203_state = R203MockState {
            received: Arc::new(Mutex::new(Vec::new())),
            pg: pool.clone(),
            on_first_503_bump_pair: Arc::new(AtomicBool::new(false)),
            on_next_ok_bump_chunk2: Arc::new(AtomicBool::new(false)),
        };

        let r203_app = Router::new()
            .route(
                "/ingest",
                post(
                    |State(st): State<R203MockState>, headers: HeaderMap, body: String| async move {
                        if st
                            .on_first_503_bump_pair
                            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            // Inject drop rule for `alice@r203.test` + redact rule for `bob@r203.test`
                            // and bump tenant `acme` generation `g -> g+1`!
                            for (subj, mode) in [
                                ("alice@r203.test", "drop_matching_rows"),
                                ("bob@r203.test", "redact_fields"),
                            ] {
                                let req_id = Uuid::now_v7();
                                let sha = subject_sha256(subj);
                                let _ = sqlx::query(
                                    "INSERT INTO gdpr_erasure_tombstones (request_id, tenant_id, subject_identifier, subject_type) \
                                     VALUES ($1, 'acme', $2, 'email')",
                                )
                                .bind(req_id)
                                .bind(subj)
                                .execute(&st.pg)
                                .await;
                                let _ = sqlx::query(
                                    "INSERT INTO nanostore_gdpr_erase_jobs (request_id, tenant_id, subject_sha256, subject_len, mode, status) \
                                     VALUES ($1, 'acme', $2, $3, $4, 'pending')",
                                )
                                .bind(req_id)
                                .bind(&sha)
                                .bind(subj.len() as i32)
                                .bind(mode)
                                .execute(&st.pg)
                                .await;
                            }
                            let _ = bump_tenant_gdpr_generation(&st.pg, "acme").await;
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        if st
                            .on_next_ok_bump_chunk2
                            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            // Chunk 1 succeeded; while its HTTP handler runs, erase `chunk2-pii@r203.test`
                            // and bump generation `g -> g+1` before chunk 2 is sent!
                            let req_id = Uuid::now_v7();
                            let subj = "chunk2-pii@r203.test";
                            let sha = subject_sha256(subj);
                            let _ = sqlx::query(
                                "INSERT INTO gdpr_erasure_tombstones (request_id, tenant_id, subject_identifier, subject_type) \
                                 VALUES ($1, 'acme', $2, 'email')",
                            )
                            .bind(req_id)
                            .bind(subj)
                            .execute(&st.pg)
                            .await;
                            let _ = sqlx::query(
                                "INSERT INTO nanostore_gdpr_erase_jobs (request_id, tenant_id, subject_sha256, subject_len, mode, status) \
                                 VALUES ($1, 'acme', $2, $3, 'drop_matching_rows', 'pending')",
                            )
                            .bind(req_id)
                            .bind(&sha)
                            .bind(subj.len() as i32)
                            .execute(&st.pg)
                            .await;
                            let _ = bump_tenant_gdpr_generation(&st.pg, "acme").await;
                        }
                        let idk = headers
                            .get("idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        st.received.lock().unwrap().push((idk, body));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(r203_state.clone());
        let r203_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r203_addr = r203_listener.local_addr().unwrap();
        let r203_srv = tokio::spawn(async move {
            let _ = axum::serve(r203_listener, r203_app).await;
        });

        struct SlowCountingCaseHook {
            calls: Arc<Mutex<Vec<Uuid>>>,
            delay_ms: u64,
        }
        impl CaseGroupingHook for SlowCountingCaseHook {
            fn group_alert<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                alert: &'life1 Alert,
                _rule_name: Option<&'life2 str>,
                _permissions: Option<AlertCasePermissions>,
            ) -> Pin<
                Box<
                    dyn Future<Output = std::result::Result<Option<AlertGrouped>, ExtensionError>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                let id = alert.id;
                let delay_ms = self.delay_ms;
                let calls = Arc::clone(&self.calls);
                Box::pin(async move {
                    if delay_ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    }
                    calls.lock().unwrap().push(id);
                    Ok(Some(AlertGrouped {
                        case_id: Uuid::now_v7(),
                        case_number: 1,
                        is_new_case: true,
                        notebook_id: None,
                    }))
                })
            }

            fn storm_rollup_store(
                &self,
            ) -> Option<Arc<dyn nanosiem_core::extensions::StormRollupStore>> {
                None
            }
        }

        let hook_calls = Arc::new(Mutex::new(Vec::<Uuid>::new()));
        let mk_r203_proc = |delay_ms: u64| {
            NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                .with_ingest_client(
                    Tier0IngestClient::from_ingest_url(&format!("http://{r203_addr}/ingest"))
                        .unwrap(),
                )
                .with_findings_retry_policy(3, 5, 100)
                .with_case_grouping(Arc::new(SlowCountingCaseHook {
                    calls: Arc::clone(&hook_calls),
                    delay_ms,
                }))
        };

        // Case A: Mid-chunk-1 HTTP POST bumps generation -> chunk 2 MUST drop itself before POST!
        for (dk, payload) in [
            (
                "live:r203-a-chunk1",
                json!({
                    "class_uid": 2004,
                    "time": now_ms - 5_000,
                    "finding_info": { "uid": "live:r203-a-chunk1" },
                    "evidences": [{ "unmapped": { "id": "innocent-a@r203.test" } }]
                }),
            ),
            (
                "live:r203-a-chunk2",
                json!({
                    "class_uid": 2004,
                    "time": now_ms - 4_000,
                    "finding_info": { "uid": "live:r203-a-chunk2" },
                    "evidences": [{ "unmapped": { "id": "chunk2-pii@r203.test" } }]
                }),
            ),
        ] {
            sqlx::query(
                "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key) \
                 VALUES ('acme', $1, $2)",
            )
            .bind(payload)
            .bind(dk)
            .execute(&pool)
            .await
            .unwrap();
        }
        r203_state
            .on_next_ok_bump_chunk2
            .store(true, Ordering::Release);
        let proc_a = mk_r203_proc(0);
        let emitted_a = proc_a
            .flush_findings_2004_with_limits(HashMap::new(), 1, 1024 * 1024)
            .await;
        assert_eq!(emitted_a, 1, "R2-03 Case A: only chunk 1 should be emitted");
        {
            let got = r203_state.received.lock().unwrap();
            assert_eq!(got.len(), 1);
            assert!(got[0].1.contains("innocent-a@r203.test"));
            assert!(
                !got[0].1.contains("chunk2-pii@r203.test"),
                "R2-03 Case A: erased chunk 2 MUST NEVER reach ingest!"
            );
        }

        // Case B (exact Astra shared-`checked_gen` trap!):
        // Chunk 1 (`alice@r203.test`) gets 503 -> bump `g -> g+1` -> chunk 1 drops itself!
        // Chunk 2 (`alice@r203.test`) MUST STILL drop itself (NOT skip scrub!), AND
        // Chunk 3 (`bob@r203.test` in `unmapped.id`) MUST redact itself before POST!
        r203_state.received.lock().unwrap().clear();
        for (dk, email) in [
            ("live:r203-b-chunk1", "alice@r203.test"),
            ("live:r203-b-chunk2", "alice@r203.test"),
            ("live:r203-b-chunk3", "bob@r203.test"),
        ] {
            sqlx::query(
                "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key) \
                 VALUES ('acme', $1, $2)",
            )
            .bind(json!({
                "class_uid": 2004,
                "time": now_ms - 3_000,
                "finding_info": { "uid": dk },
                "evidences": [{ "unmapped": { "id": email } }]
            }))
            .bind(dk)
            .execute(&pool)
            .await
            .unwrap();
        }
        r203_state
            .on_first_503_bump_pair
            .store(true, Ordering::Release);
        let emitted_b = proc_a
            .flush_findings_2004_with_limits(HashMap::new(), 1, 1024 * 1024)
            .await;
        assert_eq!(
            emitted_b, 1,
            "R2-03 Case B: chunk 1 & chunk 2 must BOTH drop; only redacted chunk 3 delivered"
        );
        {
            let got = r203_state.received.lock().unwrap();
            assert_eq!(got.len(), 1, "only chunk 3 should reach ingest, got: {got:?}");
            assert!(
                !got[0].1.contains("alice@r203.test"),
                "R2-03 Case B: chunk 2 MUST NOT leak alice@r203.test after chunk 1 dropped!"
            );
            assert!(
                !got[0].1.contains("bob@r203.test"),
                "R2-03 Case B: chunk 3 MUST redact bob@r203.test in nested unmapped.id!"
            );
            assert!(
                got[0]
                    .1
                    .contains(nanosiem_core::search::external_executor::GDPR_REDACTED_PLACEHOLDER),
                "chunk 3 should carry redacted placeholder: {}",
                got[0].1
            );
        }

        // ------------------------------------------------------------------
        // 4. P1-05 residual: Rule demoted `Alerting -> Live` AFTER PG alert insert MUST still
        //    recover under `alert:{id}` (NOT take the `live:` branch)!
        // ------------------------------------------------------------------
        let live_receipt_cnt_before: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM nanostore_findings_delivery_receipts WHERE dedup_key LIKE 'live:%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        hook_calls.lock().unwrap().clear();
        let mut demoted_rule =
            sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let sig_demoted = sample_signal(77, now_ms, "10.77.77.77", demoted_rule.id);
        let demoted_plan = proc_a.with_evaluator(|eval| {
            eval.evaluate_tier0_signal_uncommitted(&demoted_rule, &tier0_signal_to_record(&sig_demoted), 1.0, Utc::now())
        });
        let pre_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', $3, $2, 'detection') RETURNING id",
        )
        .bind(demoted_rule.id)
        .bind(demoted_plan.dedup_hash.as_deref())
        .bind(serde_json::json!(demoted_plan.matched_events))
        .fetch_one(&pool)
        .await
        .unwrap();
        // Demote rule from Alerting -> Live before signal retry!
        demoted_rule.mode = RuleMode::Live;
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 77, FALSE, $1)",
        )
        .bind(serde_json::to_value(&sig_demoted).unwrap())
        .execute(&pool)
        .await
        .unwrap();

        let rep_demoted = proc_a
            .drain_and_process_once(std::slice::from_ref(&demoted_rule))
            .await
            .unwrap();
        assert_eq!(
            rep_demoted.pg_deduped, 1,
            "P1-05: Alerting->Live demoted rule with existing PG alert MUST take alert recovery"
        );
        assert_eq!(
            rep_demoted.live_matches_recorded, 0,
            "P1-05: Alerting->Live demoted rule MUST NOT emit a duplicate live match for existing alert"
        );
        assert_eq!(rep_demoted.findings_emitted, 1);
        assert_eq!(*hook_calls.lock().unwrap(), vec![pre_alert_id]);
        let alert_receipt_ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM nanostore_findings_delivery_receipts WHERE dedup_key = $1)",
        )
        .bind(format!("alert:{pre_alert_id}"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(alert_receipt_ok, "P1-05: recovery must record alert:{pre_alert_id} receipt");
        let live_receipt_cnt: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM nanostore_findings_delivery_receipts WHERE dedup_key LIKE 'live:%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            live_receipt_cnt, live_receipt_cnt_before,
            "P1-05: zero new live: receipts may be created for an Alerting->Live demoted alert"
        );

        // ------------------------------------------------------------------
        // 5. NEW-P1-06 residual: Atomic `claimed_at` prevents concurrent double-send AND
        //    `drain_pending_alert_hooks` recovers stranded pending obligations!
        // ------------------------------------------------------------------
        hook_calls.lock().unwrap().clear();
        let conc_rule =
            sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let conc_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, 'conc-hook-hash', 'detection') RETURNING id",
        )
        .bind(conc_rule.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nanostore_alert_hook_outbox (alert_id, rule_id) VALUES ($1, $2)",
        )
        .bind(conc_alert_id)
        .bind(conc_rule.id)
        .execute(&pool)
        .await
        .unwrap();
        let alert_repo = AlertRepository::new(pool.clone());
        let empty_allowed = std::collections::BTreeSet::new();
        let conc_alert = alert_repo
            .find_by_id(conc_alert_id, &empty_allowed)
            .await
            .unwrap();
        let rule_repo = DetectionRuleRepository::new(pool.clone());

        let proc_slow1 = Arc::new(mk_r203_proc(120));
        let proc_slow2 = Arc::new(mk_r203_proc(120));
        let (res1, res2) = tokio::join!(
            proc_slow1.dispatch_pending_alert_hooks_idempotent(
                &conc_rule,
                &rule_repo,
                &conc_alert,
                false
            ),
            proc_slow2.dispatch_pending_alert_hooks_idempotent(
                &conc_rule,
                &rule_repo,
                &conc_alert,
                false
            ),
        );
        let ok_count = usize::from(res1.is_ok()) + usize::from(res2.is_ok());
        let err_count = usize::from(res1.is_err()) + usize::from(res2.is_err());
        assert_eq!(
            (ok_count, err_count),
            (1, 1),
            "NEW-P1-06: exactly one concurrent worker may win claim; loser must get Err (res1={res1:?}, res2={res2:?})"
        );
        assert_eq!(
            hook_calls.lock().unwrap().len(),
            1,
            "NEW-P1-06: concurrent hook dispatch MUST NOT double-send!"
        );

        // Stranded pending hook row is recovered automatically by `drain_pending_alert_hooks`!
        let stranded_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, 'stranded-hook-hash', 'detection') RETURNING id",
        )
        .bind(conc_rule.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nanostore_alert_hook_outbox (alert_id, rule_id) VALUES ($1, $2)",
        )
        .bind(stranded_alert_id)
        .bind(conc_rule.id)
        .execute(&pool)
        .await
        .unwrap();
        let mut rules_by_id = HashMap::new();
        rules_by_id.insert(conc_rule.id.to_string(), &conc_rule);
        proc_a
            .drain_pending_alert_hooks(&rules_by_id, &rule_repo)
            .await;
        assert!(
            hook_calls.lock().unwrap().contains(&stranded_alert_id),
            "NEW-P1-06: stranded pending hook must be drained"
        );

        // ------------------------------------------------------------------
        // 6. P1-06 residual: HTTP ring flood-breaker warning persists gap BEFORE advancing cursor!
        // ------------------------------------------------------------------
        let _ = sqlx::query("DELETE FROM nanostore_tier0_reconcile_gaps")
            .execute(&pool)
            .await;
        let ring = Arc::new(Tier0SignalRingBuffer::with_capacity(16));
        let throttle_warn = Tier0ThrottleWarning {
            tenant_id: "default".to_string(),
            rule_id: "rule-noisy-1".to_string(),
            rule_name: "Noisy Rule".to_string(),
            max_signals_per_rule_per_min: 100,
            suppressed_in_window: 42,
            overflow: false,
            transitioned: true,
        };
        let pushed_sig = ring.push_throttle_warning_signal(&throttle_warn, now_ms - 5_000);
        let pushed_seq = pushed_sig.seq;
        assert!(pushed_seq >= 1);

        let ring_srv = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                tier0_ring: Some(Arc::clone(&ring)),
                ingest_tokens: vec!["tok-p106".to_string()],
                internal_control_token: Some("int-p106".to_string()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let mk_ring_client = || {
            Tier0IngestClient::from_ingest_url(&format!("{}/ingest", ring_srv.base_url()))
                .unwrap()
                .with_ingest_token(Some("tok-p106".to_string()))
                .with_internal_control_token(Some("int-p106".to_string()))
        };

        // First drain with unreachable PG pool -> MUST hold HTTP cursor at 0 (not advance)!
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let proc_dead = NanoSignalProcessor::new(dead_pg, NanoSignalProcessorConfig::default())
            .with_ingest_clients(vec![mk_ring_client()]);
        let rep_dead = proc_dead.drain_and_process_once(&[]).await.unwrap();
        assert!(rep_dead.tier0_gap_detected);
        assert_eq!(
            proc_dead.last_seq(),
            0,
            "P1-06: HTTP ring cursor MUST NOT advance when flood-breaker gap PG persist fails!"
        );

        // Next drain with healthy PG pool -> persists gap FIRST, then advances cursor to `pushed_seq`!
        let proc_live = NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
            .with_ingest_clients(vec![mk_ring_client()]);
        let rep_live = proc_live.drain_and_process_once(&[]).await.unwrap();
        assert!(rep_live.tier0_gap_detected);
        assert_eq!(
            proc_live.last_seq(),
            pushed_seq,
            "P1-06: HTTP ring cursor advances strictly AFTER durable PG gap is persisted"
        );
        let persisted_gap_reason: String = sqlx::query_scalar(
            "SELECT reason FROM nanostore_tier0_reconcile_gaps WHERE id = 'default' AND reconciled_at IS NULL",
        )
        .fetch_one(&pool)
        .await
        .expect("P1-06: durable flood-breaker gap must be persisted in PG");
        assert!(
            persisted_gap_reason.contains("tier0_flood_breaker_throttled"),
            "got {persisted_gap_reason}"
        );
        let _ = AtomicUsize::new(0);

        ring_srv.shutdown().await;
        r203_srv.abort();
    }


}

/// NAN-6307: the printer's spelling of a filter must mean the same to both nPL
/// parsers. `nanosiem-query` reads searches; the parser in `nano-spool` reads
/// real-time rules and sorts them into tiers.
#[cfg(test)]
mod printed_filter_parity {
    use super::*;
    use crate::nano_ocsf::adapter::compile_core_query;
    use nano_spool::query::npl::{CiCompiledFilter, OptimizedNplPlan, PipeStage};
    use nano_spool::query::parse_and_optimize;
    use nano_spool::types::FilterExpr;
    use nanosiem_core::query::{parse_query, PrettyPrint};
    use serde_json::{json, Value};

    const NAMES: &[&str] = &[
        "user.name", "a b", "http.path", "ioc", "latest", "unmapped.a b", "unmapped.k8s/app", "it's", "say\"hi", "and",
    ];
    const VALUES: &[&str] = &[
        "/x", "/x*", "/x?", "*/x*", "/x/y", "/x y", "*", "**", "x", "x*", "a b", "a b*", "a|b", "a)b", "5", "true",
        "10.0.0.1", r"C:\dir\x", "it's", "say\"hi", "",
    ];
    /// Values an event can have next to the ones above.
    const NEAR: &[&str] = &["/xyz", "a/x", "/xy", "xyz", "a bc", "7", "10.0.0.2", "X", "false"];

    fn answers(plan: &OptimizedNplPlan, name: &str) -> Result<String, String> {
        let mut events = vec![json!({"class_uid": 1007}), json!({"class_uid": 1007, name: 7})];
        events.extend(VALUES.iter().chain(NEAR).map(|v| json!({"class_uid": 1007, name: v})));
        keep(plan, &events)
    }

    /// One answer per event: does the plan keep it?
    fn keep(plan: &OptimizedNplPlan, events: &[Value]) -> Result<String, String> {
        let compile = |filter: &FilterExpr| CiCompiledFilter::compile(filter).map_err(|e| e.to_string());
        let scan = compile(&plan.scan_filter)?;
        let wheres = plan
            .stages
            .iter()
            .map(|stage| match stage {
                PipeStage::Where(filter) => compile(filter).map(Some),
                PipeStage::Eval { .. } => Ok(None),
                other => Err(format!("stage {other:?}")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = String::new();
        for event in events {
            let mut event = event.clone();
            let mut keep = scan.eval_json(&event);
            for (stage, filter) in plan.stages.iter().zip(&wheres) {
                match (stage, filter) {
                    (_, Some(filter)) => keep &= filter.eval_json(&event),
                    (PipeStage::Eval { target, expr }, _) => {
                        let value = expr.eval_row(&|field| match &event[field] {
                            Value::Null => String::new(),
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        });
                        event[target.as_str()] = json!(value);
                    }
                    _ => unreachable!(),
                }
            }
            out.push(if keep { '1' } else { '0' });
        }
        Ok(out)
    }

    fn spool(query: &str, name: &str) -> Result<String, String> {
        answers(&parse_and_optimize(query).map_err(|e| e.to_string())?, name)
    }

    fn search(query: &str, name: &str) -> Result<String, String> {
        let compiled = compile_core_query(query, None, 1_787_083_200_000)?;
        if !compiled.duckdb_stages.is_empty() || !compiled.post_stages.is_empty() {
            return Err("runs outside the filter".into());
        }
        answers(&compiled.plan, name)
    }

    /// Every comparison the printer has its own spelling for: bare names, quoted names,
    /// names only `'…'` can hold, and values that are bare, quoted or in parentheses.
    fn filters() -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        for name in NAMES.iter().copied() {
            let quoted = if name.contains('"') { format!("'{name}'") } else { format!("\"{name}\"") };
            let bare = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.');
            for written in bare.then(|| name.to_string()).into_iter().chain([quoted]) {
                for op in ["=", "!=", ">", ">=", "<", "<="] {
                    for value in VALUES {
                        for v in [value.to_string(), format!("\"{value}\""), format!("'{value}'"), format!("(\"{value}\")")] {
                            out.push((name, format!("{written}{op}{v}")));
                        }
                    }
                }
                // NAN-6343: these ignore case in a rule too.
                for op in ["CONTAINS", "STARTSWITH", "ENDSWITH"] {
                    for value in VALUES.iter().chain(NEAR) {
                        let quoted = if value.contains('"') { format!("'{value}'") } else { format!("\"{value}\"") };
                        for not in ["", "NOT "] {
                            out.push((name, format!("{written} {not}{op} {quoted}")));
                        }
                    }
                }
                for regex in ["/x/", r"/\/x/", "/^x y$/", "/(?-i)X/"] {
                    out.push((name, format!("{written}={regex}")));
                    out.push((name, format!("{written}!={regex}")));
                }
                for tree in [
                    "N=/x OR N=x N!=x",
                    "N=/x OR N=x class_uid=1",
                    "class_uid=1 N=x OR N=/x",
                    "(N=/x OR N=x) class_uid=1007",
                    "NOT N=/x class_uid=1007 OR N=x",
                    "NOT (N=/x OR N=x*)",
                ] {
                    out.push((name, tree.replace('N', &written)));
                }
            }
        }
        out
    }

    /// Differences older than the printer's spellings (listed on NAN-6307).
    fn known(command: &str, filter: &str, tree: &str, printed: &str) -> bool {
        // Two quoted strings: a constant, compared as text or by the wildcard rules.
        tree.contains("LiteralComparison")
            // `ioc=…` is an indicator match, which only the search path expands.
            || tree.contains("IocMatch")
            // `>*` keeps every event in a search; `**` keeps events without the field.
            || filter.contains('*') && ["String(\"*\")", "String(\"**\")", "String(\"%%\")"].iter().any(|v| tree.contains(v))
            // `| search a OR b c` is `(a OR b) c` to a search and `a OR (b c)` to a rule.
            || command == "search" && filter.contains(" OR ") && !filter.starts_with('(')
            // `name>("5")` compares numbers in a rule and text in a search.
            || (filter.ends_with("(\"5\")") || filter.ends_with("(\"\")")) && tree.contains("FieldFunctionFilter { field: \"") && !printed.contains("where \"") && !printed.contains("where '")
            // A name in `'…'` before a regex or a word like CONTAINS is text to the rule parser.
            || filter.starts_with('\'') && (tree.contains("Regex(") || ["CONTAINS ", "STARTSWITH ", "ENDSWITH "].iter().any(|op| filter.contains(op)))
    }

    #[test]
    fn printed_filters_mean_the_same_to_both_parsers() {
        let mut wrong = Vec::new();
        let (mut parenthesized, mut searches, mut checked) = (0, 0, 0);
        let mut seen = std::collections::BTreeSet::new();
        for (name, filter) in filters() {
            for command in ["where", "search"] {
                let query = format!("class_uid=1007 | {command} {filter}");
                let Ok(tree) = parse_query(&query) else { continue };
                let printed = tree.pretty_print();
                if parse_query(&printed).ok().as_ref() != Some(&tree) {
                    wrong.push(format!("{query} => {printed}: another query"));
                }
                if let Ok(tier) = classify_npl_tier(&query, 1) {
                    let after = classify_npl_tier(&printed, 1);
                    if after.as_ref().ok() != Some(&tier) {
                        wrong.push(format!("{query} => {printed}: {tier:?} became {after:?}"));
                    }
                }
                if known(command, &filter, &format!("{tree:?}"), &printed) || !seen.insert(printed.clone()) {
                    continue;
                }
                let Ok(wanted) = search(&printed, name) else { continue };
                checked += 1;
                parenthesized += usize::from(printed.contains("=("));
                searches += usize::from(printed.contains("| search "));
                let got = spool(&printed, name);
                if got.as_ref() != Ok(&wanted) {
                    wrong.push(format!("{printed}: {got:?}, a search gives {wanted}"));
                }
            }
        }
        assert!(checked > 500 && parenthesized > 50 && searches > 0, "{checked} {parenthesized} {searches}");
        assert!(wrong.is_empty(), "{} differences:\n{}", wrong.len(), wrong.join("\n"));
    }

    /// Rules nano ships in this repository, and those under `NANO_RULES_DIR`
    /// (a checkout of the rules repository) when that is set.
    fn shipped_rules() -> Vec<(String, String)> {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let bench = std::fs::read_to_string(repo.join("benchmarks/public/detections/rules.json")).expect("rules.json");
        let bench: Value = serde_json::from_str(&bench).expect("rules.json");
        let mut out: Vec<(String, String)> = bench["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .map(|r| (r["name"].as_str().unwrap().to_string(), r["query"].as_str().unwrap().to_string()))
            .collect();
        // migrations/postgres-enterprise/9000033_default_risk_notable_rule.sql
        out.push(("default risk rule".into(), "* | where score_24h > 500 or score_7d > 1000".into()));
        if let Ok(dir) = std::env::var("NANO_RULES_DIR") {
            for folder in std::fs::read_dir(dir).expect("NANO_RULES_DIR").flatten() {
                if !folder.file_name().to_string_lossy().ends_with("-ocsf") {
                    continue;
                }
                for file in std::fs::read_dir(folder.path()).unwrap().flatten() {
                    let text = std::fs::read_to_string(file.path()).unwrap();
                    let query = text.splitn(3, "---\n").nth(2).expect("a query after the front matter");
                    let name = format!("{}/{}", folder.file_name().to_string_lossy(), file.file_name().to_string_lossy());
                    out.push((name, query.trim().to_string()));
                }
            }
        }
        out.sort();
        out
    }

    /// The base search and each `where` of a rule, each as a query of its own.
    fn filters_of(query: &str) -> Vec<String> {
        let mut parts: Vec<String> = Vec::new();
        for piece in query.split('|') {
            // A `|` inside quotes or a regex leaves a piece that does not parse alone.
            match parts.last_mut() {
                Some(last) if parse_query(&format!("* | {last}")).is_err() && parse_query(last).is_err() => {
                    last.push('|');
                    last.push_str(piece);
                }
                _ => parts.push(piece.to_string()),
            }
        }
        let mut out = vec![parts[0].trim().to_string()];
        out.extend(parts[1..].iter().filter(|p| p.trim_start().starts_with("where ")).map(|p| format!("* | {}", p.trim())));
        out
    }

    fn leaves(filter: &FilterExpr, out: &mut std::collections::BTreeMap<String, Vec<String>>) {
        match filter {
            FilterExpr::Compare { field, value, .. } => {
                // The text a simple pattern stands for, next to the pattern itself.
                let text = value.trim_start_matches("(?s)").trim_start_matches("(?i)").trim_matches(['^', '$']);
                let text = text.replace(".*", "mid").replace('\\', "");
                let mut near = vec![value.clone(), value.to_uppercase(), text.clone(), format!("aa{text}zz"), format!("aa {value} zz")];
                near.extend(text.split(['|', '(', ')']).filter(|t| !t.is_empty()).map(String::from));
                if let Ok(n) = value.parse::<f64>() {
                    near.extend([(n - 1.0).to_string(), (n + 1.0).to_string(), (n * 10.0).to_string()]);
                }
                out.entry(field.clone()).or_default().extend(near);
            }
            FilterExpr::InSet { field, values } => out.entry(field.clone()).or_default().extend(values.iter().take(20).cloned()),
            FilterExpr::Keyword(word) => out.entry("message".into()).or_default().push(format!("aa {word} zz")),
            FilterExpr::And(all) | FilterExpr::Or(all) => all.iter().for_each(|f| leaves(f, out)),
            FilterExpr::Not(inner) => leaves(inner, out),
            FilterExpr::ArrayElemMatch { .. } | FilterExpr::True => {}
        }
    }

    /// Events built from the values the two readings look for.
    fn events_for(plans: [&OptimizedNplPlan; 2]) -> Vec<Value> {
        let mut fields = std::collections::BTreeMap::new();
        for plan in plans {
            leaves(&plan.scan_filter, &mut fields);
            for stage in &plan.stages {
                match stage {
                    PipeStage::Where(filter) => leaves(filter, &mut fields),
                    PipeStage::Eval { expr, .. } => {
                        let mut used = std::collections::BTreeSet::new();
                        expr.referenced_fields(&mut used);
                        for field in used {
                            fields.entry(field).or_default().extend(["5".to_string(), "x".to_string()]);
                        }
                    }
                    _ => {}
                }
            }
        }
        for (field, values) in &mut fields {
            // Addresses, in and out of the ranges a rule asks for.
            if field.ends_with(".ip") {
                values.retain(|v| v.parse::<std::net::IpAddr>().is_ok());
                values.extend(["10.1.2.3", "172.20.0.1", "192.168.1.1", "127.0.0.1", "8.8.8.8", "203.0.113.9"].map(String::from));
                values.extend(["169.254.1.1", "::1", "fd00::1", "fe80::1", "2606:4700::1111"].map(String::from));
            }
        }
        // A search calls a column it does not know `unmapped.<name>`, here because the
        // `stats` that made it is not part of the filter. Both names get one value.
        let copies: Vec<(String, String)> = fields
            .keys()
            .filter_map(|k| Some((k.strip_prefix("unmapped.")?.to_string(), k.clone())))
            .filter(|(plain, _)| fields.contains_key(plain))
            .collect();
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % below as u64) as usize
        };
        (0..400)
            .map(|_| {
                let mut event = serde_json::Map::new();
                for (field, values) in &fields {
                    match next(8) {
                        0 => {}
                        1 if !field.ends_with(".ip") => drop(event.insert(field.clone(), json!("other"))),
                        _ => {
                            let v = &values[next(values.len())];
                            let v = v.parse::<i64>().map_or_else(|_| json!(v), |n| json!(n));
                            event.insert(field.clone(), v);
                        }
                    }
                }
                for (plain, unmapped) in &copies {
                    match event.get(plain).cloned() {
                        Some(v) => drop(event.insert(unmapped.clone(), v)),
                        None => drop(event.remove(unmapped)),
                    }
                }
                Value::Object(event)
            })
            .collect()
    }

    /// `a AND length(b) > 1` is printed without its AND, which the rule parser needs.
    fn and_function(text: &str) -> bool {
        ["AND length(", "AND is_private_ip("].iter().any(|call| text.contains(call))
    }

    /// The filters of shipped rules must keep the same events in both parsers. The
    /// causes counted here are older than the printer's spellings (NAN-6307); any
    /// other difference fails.
    #[test]
    fn shipped_rules_mean_the_same_to_both_parsers() {
        let (mut rules, mut filters, mut matched) = (0, 0, 0);
        let mut wrong = Vec::new();
        let mut known = std::collections::BTreeMap::<&str, std::collections::BTreeSet<String>>::new();
        for (name, query) in shipped_rules() {
            rules += 1;
            let printed = parse_query(&query).unwrap_or_else(|e| panic!("{name}: {e:?}")).pretty_print();
            let (before, after) = (classify_npl_tier(&query, 1), classify_npl_tier(&printed, 1));
            if let Err(e) = &before {
                let cause = if e.to_string().contains("`enrich`") {
                    "rule parser: no `prevalence enrich=`"
                } else if e.to_string().contains("`sequence`") {
                    "rule parser: no `sequence`"
                } else {
                    wrong.push(format!("{name}: {e}"));
                    continue;
                };
                known.entry(cause).or_default().insert(name.clone());
            }
            if before.as_ref().ok() != after.as_ref().ok() {
                if after.is_err() && and_function(&query) {
                    known.entry("printed AND before a function").or_default().insert(name.clone());
                } else {
                    wrong.push(format!("{name}: {before:?} became {after:?} as {printed}"));
                }
            }
            for filter in filters_of(&query) {
                filters += 1;
                let compiled = compile_core_query(&filter, None, 1_787_083_200_000).unwrap_or_else(|e| panic!("{name}: {filter}: {e}"));
                assert!(compiled.duckdb_stages.is_empty() && compiled.post_stages.is_empty(), "{name}: {filter}");
                let theirs = compiled.plan;
                for text in [filter.clone(), parse_query(&filter).unwrap().pretty_print()] {
                    let ours = match parse_and_optimize(&text) {
                        Ok(plan) => plan,
                        Err(_) if text.contains("now() - INTERVAL") => {
                            known.entry("rule parser: no `now() - INTERVAL`").or_default().insert(name.clone());
                            continue;
                        }
                        Err(_) if text != filter && and_function(&filter) => continue,
                        Err(e) => {
                            wrong.push(format!("{name}: {text}: {e}"));
                            continue;
                        }
                    };
                    let events = events_for([&ours, &theirs]);
                    let wanted = keep(&theirs, &events).unwrap();
                    matched += usize::from(wanted.contains('1'));
                    if keep(&ours, &events).as_ref() == Ok(&wanted) {
                        continue;
                    }
                    let shown = format!("{:?} {:?}", ours.scan_filter, ours.stages);
                    if text != filter && and_function(&filter) {
                        known.entry("printed AND before a function").or_default().insert(name.clone());
                    } else {
                        wrong.push(format!("{name}: {text}\n  rule   {shown}\n  search {:?} {:?}", theirs.scan_filter, theirs.stages));
                    }
                }
            }
        }
        println!("SHIPPED {rules} rules, {filters} filters, {matched} of {} readings keep events", filters * 2);
        for (cause, names) in &known {
            println!("KNOWN {cause}: {} rules {names:?}", names.len());
        }
        assert!(wrong.is_empty(), "{} differences:\n{}", wrong.len(), wrong.join("\n"));
    }
}

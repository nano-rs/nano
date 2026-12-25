// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rules-based SIEM-health analysis (open core).
//!
//! Produces a deterministic `AnalysisResult` from collected metrics without
//! invoking AI. Used as a fallback when AI is not configured or fails: see
//! `super::scheduler::run_health_check_with_trigger`, which calls the
//! `SiemHealthAiAnalyzer` extension trait first and falls through to
//! [`fallback_report`] on `Err`.
//!
//! The AI-driven path (system prompt + AI invocation + JSON parsing) lives
//! in `nanosiem-enterprise::siem_health::ai_analyzer` (lifted in Phase 3.6
//! of NAN-744).

use super::types::*;

/// Lightweight view of a suppression that can be injected into AI prompts
/// or matched against fallback findings. Defined here so neither the
/// scheduler nor the enterprise AI analyzer needs to depend on the
/// suppressions DB layer; `scheduler` maps repository rows into this shape.
#[derive(Debug, Clone)]
pub struct SuppressedFinding {
    pub title: String,
    pub reason: String,
}

/// Heading for the deterministic (non-AI) summary.
///
/// Enterprise says why the richer narrative is missing; open has no AI to miss,
/// so it just names what this is (NAN-2357).
#[cfg(feature = "enterprise")]
const HEURISTIC_SUMMARY_HEADING: &str = "**Automated health check** (AI unavailable)";
#[cfg(not(feature = "enterprise"))]
const HEURISTIC_SUMMARY_HEADING: &str = "**Automated health check**";

/// Per-dimension prose when no AI narrative was produced. Scores and findings
/// for the dimension are unaffected — only the paragraph is missing.
#[cfg(feature = "enterprise")]
const HEURISTIC_DIMENSION_DETAIL: &str = "AI analysis unavailable";
#[cfg(not(feature = "enterprise"))]
const HEURISTIC_DIMENSION_DETAIL: &str = "Scored from live metrics";

/// Produce a fallback report when AI is unavailable or fails.
///
/// First classifies the deployment (Fresh / Stalled / Live) and short-circuits
/// to a tailored report for the empty-deployment cases (NAN-617). For Live
/// deployments, runs the per-dimension heuristic scorers.
pub fn fallback_report(metrics: &CollectedMetrics) -> AnalysisResult {
    // NAN-616 / NAN-617: zero events in the last 48h means one of two very
    // different things — and confusing them was the bug NAN-617 fixed. A
    // fresh deployment with no setup is fine; a configured tenant whose
    // ingestion stopped is a critical outage.
    //
    // NAN-1405: a firing hard-critical insert-integrity signal bypasses BOTH
    // shortcircuits. A FAILED logs dict discards every insert, so a tenant
    // whose first events all bounced still has zero stored events — Fresh
    // would report 100/healthy while data is actively being lost, and
    // Stalled's generic report would bury the precise dictionary pointer the
    // Live-path scorer and recommendations carry.
    if !has_critical_insert_integrity(&metrics.ingestion.insert_integrity) {
        match deployment_state(metrics) {
            DeploymentState::Fresh => return fresh_deployment_report(),
            DeploymentState::Stalled => return stalled_ingestion_report(metrics),
            DeploymentState::Live => {}
        }
    }

    // Simple heuristic scoring without AI
    let ingestion_score = score_ingestion(&metrics.ingestion);
    let parsing_score = score_parsing(&metrics.parsing);
    let enrichment_score = score_enrichment(&metrics.enrichment);
    let detection_score = score_detection(&metrics.detection);
    let alerting_score = score_alerting(&metrics.alerting, &metrics.detection);
    let overall_score = (ingestion_score as f64 * 0.25
        + parsing_score as f64 * 0.20
        + enrichment_score as f64 * 0.15
        + detection_score as f64 * 0.25
        + alerting_score as f64 * 0.15) as i32;

    let alerting_summary_total: i64 = metrics.alerting.total_alerts_24h;
    let alerting_noisy = noisy_alerting_count(&metrics.detection) as usize;
    let live_noisy = metrics
        .detection
        .noisy_rules
        .len()
        .saturating_sub(alerting_noisy);
    let noisy_summary = if live_noisy > 0 {
        format!("{alerting_noisy} noisy alerting ({live_noisy} live)")
    } else {
        format!("{} noisy", metrics.detection.noisy_rules.len())
    };

    AnalysisResult {
        overall_score,
        ingestion_score,
        parsing_score,
        enrichment_score,
        detection_score,
        alerting_score,
        summary: format!(
            // NAN-2357: "(AI unavailable)" is a useful warning in an ENTERPRISE
            // build — it means a configured AI provider failed and the operator
            // is getting less than they paid for. In an OPEN build there is no
            // AI to be unavailable, so the same words turn a complete, correct
            // report into something that reads broken. Same content, honest
            // framing for the edition actually running.
            "{}\n\n\
             - **Ingestion**: {} source types active, {} events in last 24h, {} silent sources\n\
             - **Parsing**: {} source types analyzed, {} sources with many unmapped fields\n\
             - **Enrichment**: GeoIP {:.0}% · ASN {:.0}% · IOC {:.0}% · identity {:.0}%\n\
             - **Detection**: {} enabled rules, {} stale, {}\n\
             - **Alerting**: {} alerts in 24h, {} active webhooks, {} routing rules",
            HEURISTIC_SUMMARY_HEADING,
            metrics.ingestion.source_volumes.len(),
            metrics.ingestion.total_events_24h,
            metrics.ingestion.silent_sources.len(),
            metrics.parsing.field_coverage.len(),
            metrics.parsing.high_ext_sources.len(),
            metrics.enrichment.geoip_fill_pct,
            metrics.enrichment.asn_fill_pct,
            metrics.enrichment.ioc_hit_pct,
            metrics.enrichment.identity_fill_pct,
            metrics.detection.total_enabled_rules,
            metrics.detection.stale_rules.len(),
            noisy_summary,
            alerting_summary_total,
            metrics.alerting.active_webhooks,
            metrics.alerting.active_routing_rules,
        ),
        // NAN-1405: fired insert-integrity signals become explicit critical/high
        // recommendations even without AI — silent ingestion loss must never
        // depend on an LLM being reachable to surface.
        // NAN-1643: same posture for ingest-lowercase invariant drift — silent
        // query divergence must not depend on an LLM either.
        recommendations: {
            let mut recs =
                insert_integrity_recommendations(&metrics.ingestion.insert_integrity);
            recs.extend(lowercase_invariant_recommendations(&metrics.parsing));
            recs.extend(enrichment_never_synced_recommendations(&metrics.enrichment));
            recs.extend(coverage_gap_recommendations(&metrics.detection));
            recs.extend(failing_rule_recommendations(&metrics.detection));
            recs
        },
        // NAN-2357: same framing problem as the summary heading. The scores and
        // findings for every dimension are real; only the prose narrative is
        // absent. The open-edition page hides this block entirely rather than
        // showing a placeholder, but API/desktop consumers still read the field.
        dimension_details: DimensionDetails {
            ingestion: HEURISTIC_DIMENSION_DETAIL.to_string(),
            parsing: HEURISTIC_DIMENSION_DETAIL.to_string(),
            enrichment: HEURISTIC_DIMENSION_DETAIL.to_string(),
            detection: HEURISTIC_DIMENSION_DETAIL.to_string(),
            alerting: HEURISTIC_DIMENSION_DETAIL.to_string(),
        },
    }
}

/// Three high-level deployment states the heuristic recognizes before
/// falling through to per-dimension scoring (NAN-617).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeploymentState {
    /// No events anywhere AND no operator setup yet — fresh install. Score
    /// 100, no findings: nothing to assess.
    Fresh,
    /// No events in the last 48h but the tenant HAS setup (rules, routing,
    /// or webhooks configured). Ingestion has stalled — critical.
    Stalled,
    /// Events are flowing; run the normal heuristic.
    Live,
}

fn deployment_state(metrics: &CollectedMetrics) -> DeploymentState {
    let no_events = metrics.ingestion.total_events_24h == 0
        && metrics.ingestion.total_events_prior_24h == 0
        && metrics.enrichment.total_events_24h == 0;
    if !no_events {
        return DeploymentState::Live;
    }
    // "Configured" = the operator has done meaningful setup OR sources were
    // recently active in the 14-day baseline and went silent >48h ago. Any of
    // these signals indicates this is not a brand-new idle tenant.
    let configured = metrics.detection.total_enabled_rules > 0
        || metrics.alerting.active_routing_rules > 0
        || metrics.alerting.active_webhooks > 0
        || !metrics.ingestion.silent_sources.is_empty();
    if configured {
        DeploymentState::Stalled
    } else {
        DeploymentState::Fresh
    }
}

/// Heuristic response for a brand-new deployment with no operator setup
/// and no events. Score 100; nothing to assess yet.
fn fresh_deployment_report() -> AnalysisResult {
    AnalysisResult {
        overall_score: 100,
        ingestion_score: 100,
        parsing_score: 100,
        enrichment_score: 100,
        detection_score: 100,
        alerting_score: 100,
        summary: "**Fresh deployment.** No events have been ingested yet \
                  and no detection rules, routing rules, or webhooks are \
                  configured. The platform is idle — connect a log source \
                  and the next health check will produce a real assessment."
            .to_string(),
        recommendations: vec![],
        dimension_details: DimensionDetails {
            ingestion: "No events ingested yet — this is a fresh deployment."
                .to_string(),
            parsing: "No events to parse.".to_string(),
            enrichment: "No events to enrich.".to_string(),
            detection: "No detection rules configured yet.".to_string(),
            alerting: "No alerts because no detections fired.".to_string(),
        },
    }
}

/// Heuristic response for a configured tenant whose ingestion has stalled.
/// This is a critical outage: agents stopped, Vector died, network gateway
/// blocked, or upstream filtering is dropping everything. The operator
/// almost always wants to know about it loudly.
fn stalled_ingestion_report(metrics: &CollectedMetrics) -> AnalysisResult {
    let rules = metrics.detection.total_enabled_rules;
    let routing = metrics.alerting.active_routing_rules;
    let webhooks = metrics.alerting.active_webhooks;

    let mut configured_bits = Vec::new();
    if rules > 0 {
        configured_bits.push(format!("{rules} detection rule(s) enabled"));
    }
    if routing > 0 {
        configured_bits.push(format!("{routing} routing rule(s) configured"));
    }
    if webhooks > 0 {
        configured_bits.push(format!("{webhooks} webhook(s) configured"));
    }
    if !metrics.ingestion.silent_sources.is_empty() {
        configured_bits.push(format!(
            "{} previously active source(s) silent",
            metrics.ingestion.silent_sources.len()
        ));
    }
    let configured_summary = configured_bits.join(", ");

    AnalysisResult {
        // Treat ingestion as down (0) and the rest as unknown — without events
        // there's nothing to score positively. Overall lands deep in the red.
        overall_score: 10,
        ingestion_score: 0,
        parsing_score: 0,
        enrichment_score: 0,
        detection_score: 50,
        alerting_score: 50,
        summary: format!(
            "**Ingestion has stalled.** No events received in the last 48h, \
             but this tenant is configured ({configured_summary}). Detection \
             rules cannot fire on data that isn't arriving — this is a \
             critical outage, not an idle deployment. Investigate log \
             sources, Vector / agent connectivity, and upstream filtering."
        ),
        recommendations: vec![Recommendation {
            title: "Investigate stalled ingestion: zero events in the last 48h"
                .to_string(),
            description: format!(
                "This tenant has {configured_summary} but no events have \
                 been ingested in the last 48 hours. Check that Vector and \
                 any forwarders are running, that log sources are still \
                 enabled, and that upstream filtering / network gateways \
                 are not dropping traffic. Until events resume, no \
                 detection rule can fire and no alerts will be generated."
            ),
            priority: "critical".to_string(),
        }],
        dimension_details: DimensionDetails {
            ingestion: format!(
                "**No events in the last 48h.** This tenant is \
                 configured ({configured_summary}), so \
                 empty ingestion is an outage, not a fresh-install \
                 idle state."
            ),
            parsing: "No events flowing means nothing to parse.".to_string(),
            enrichment: "No events flowing means nothing to enrich.".to_string(),
            detection: format!(
                "{rules} rule(s) are enabled but cannot fire without \
                 ingestion."
            ),
            alerting: "No alerts will be generated until ingestion resumes."
                .to_string(),
        },
    }
}

/// NAN-1405: true when an insert-integrity signal proves rows are being
/// discarded right now — a FAILED dict referenced by the logs MATERIALIZED
/// columns (every flush THROWs), or INSERTs finishing for an hour with ZERO
/// new parts reaching disk (the exact NAN-1404 correlation that diagnosed
/// Saturn). The >=10 floor keeps a quiet tenant's trickle from alarming on a
/// thin window. Shared by the scorer, the recommendations, and the
/// deployment-state bypass in `fallback_report`.
fn has_critical_insert_integrity(ii: &InsertIntegrityMetrics) -> bool {
    !ii.failed_logs_dictionaries.is_empty()
        // NAN-1461: require the part_log probe to have actually run — a missing
        // system.part_log grant leaves new_parts_1h at its default 0 while
        // query_log inserts read fine, which otherwise reads as "data loss".
        || (ii.new_parts_probe_ok && ii.logs_inserts_1h >= 10 && ii.new_parts_1h == 0)
}

// Simple heuristic scorers for fallback mode
pub(crate) fn score_ingestion(m: &IngestionMetrics) -> i32 {
    // NAN-1405: insert-path integrity first — these signals mean rows are
    // being discarded RIGHT NOW, regardless of what the 24h volume windows
    // show (during the first hours of a NAN-1404-style outage the 24h totals
    // still look normal). Checked before the empty-source-volumes early
    // return: a long-dead pipeline can have empty volumes AND a FAILED dict.
    let ii = &m.insert_integrity;
    if has_critical_insert_integrity(ii) {
        return 5;
    }

    if m.source_volumes.is_empty() {
        return 50;
    }
    let silent_penalty = (m.silent_sources.len() as i32) * 15;
    // Penalize non-silent sources whose 14-day baseline flagged a severe anomalous drop
    // (e.g., a steady high-volume source falling well below its operating floor).
    let anomalous_drop_count = m
        .source_volumes
        .iter()
        .filter(|sv| {
            sv.baseline
                .as_ref()
                .is_some_and(|b| b.anomalous_drop && !b.unexpectedly_silent)
        })
        .count() as i32;
    let anomalous_drop_penalty = (anomalous_drop_count * 10).min(30);
    // Only penalize fleet-wide percentage drops when the prior 24h had meaningful volume;
    // small/low-volume deployments naturally fluctuate >20-50% day to day, while a total
    // fleet drop to 0 from >= LEARNING_SILENT_MIN_PRIOR_24H still penalizes.
    let volume_change =
        if m.total_events_prior_24h >= super::source_baseline::LOW_VOLUME_MEDIAN_THRESHOLD {
            let pct = (m.total_events_24h as f64 - m.total_events_prior_24h as f64)
                / m.total_events_prior_24h as f64;
            if pct < -0.5 {
                30
            } else if pct < -0.2 {
                15
            } else {
                0
            }
        } else if m.total_events_24h == 0
            && m.total_events_prior_24h >= super::source_baseline::LEARNING_SILENT_MIN_PRIOR_24H
        {
            30
        } else {
            0
        };
    // Secondary integrity tells: not proof of loss on their own, but the
    // NAN-1404 collateral signatures — worth dragging the score down.
    let mut integrity_penalty = 0;
    if ii.async_insert_failures_1h.unwrap_or(0) > 0 {
        integrity_penalty += 30;
    }
    if ii.memory_limit_errors > 0 {
        integrity_penalty += 20;
    }
    if ii.cache_dictionary_update_fails > 0 {
        integrity_penalty += 15;
    }
    // NAN-1407: a failing/stale dict-staging refresh degrades ENRICHMENT
    // freshness, not ingestion — rows keep landing with the last good
    // snapshot (that's the entire point of the staging indirection). Worth a
    // visible drag, never the critical floor.
    if !ii.stale_dict_refreshes.is_empty() {
        integrity_penalty += 15;
    }
    if ii.ingest_watchdog.iter().any(watchdog_views_stopped) {
        integrity_penalty += 10;
    }
    // NAN-5296: a stuck flush halts every insert on the server.
    if ii.stuck_async_flushes > 0 {
        integrity_penalty += 40;
    }
    // NAN-5819: a stale latest sample is missing coverage too, never calm.
    if ii.ingest_watchdog.iter().any(|state| {
        state.replicas.iter().any(|replica| !replica.reachable || replica.stale)
    }) {
        integrity_penalty += 10;
    }
    // NAN-4957: dictionaries holding half the server limit leave a reload (which
    // needs the same again) and every query fighting over the rest.
    if dictionary_memory_share_pct(ii).is_some_and(|pct| pct >= DICT_MEMORY_HIGH_PCT) {
        integrity_penalty += 10;
    }
    (100 - silent_penalty - anomalous_drop_penalty - volume_change - integrity_penalty)
        .clamp(0, 100)
}

/// Dictionary share of the server memory limit at which SIEM Health warns
/// (NAN-4957). A reload builds the new copy next to the old one, so at 35% a
/// reload alone takes 70% of the limit.
pub(crate) const DICT_MEMORY_WARN_PCT: u64 = 35;
/// Share at which the warning is high priority and drags the ingestion score.
pub(crate) const DICT_MEMORY_HIGH_PCT: u64 = 50;

/// Resident dictionary bytes as a percentage of the server memory limit, when
/// both were measured.
pub(crate) fn dictionary_memory_share_pct(ii: &InsertIntegrityMetrics) -> Option<u64> {
    (ii.dictionary_memory_probe_ok && ii.server_memory_limit_bytes > 0)
        .then(|| ii.dictionary_bytes_total.saturating_mul(100) / ii.server_memory_limit_bytes)
}

fn mib(bytes: u64) -> String {
    format!("{:.0} MiB", bytes as f64 / 1_048_576.0)
}

fn watchdog_views_stopped(state: &IngestWatchdogHealth) -> bool {
    !state.disabled_views.is_empty()
        && matches!(
            state.action.as_str(),
            "auto_stop"
                | "manual_stop"
                | "manual_stop_reapplied"
                | "observed_manual_stop"
                | "auto_enabled_shedding"
        )
}

/// NAN-4957: warn when the dictionaries hold too much of the server memory
/// limit, naming the largest ones.
fn dictionary_memory_recommendation(ii: &InsertIntegrityMetrics) -> Option<Recommendation> {
    let pct = dictionary_memory_share_pct(ii)?;
    if pct < DICT_MEMORY_WARN_PCT {
        return None;
    }
    let top = ii
        .dictionary_memory
        .iter()
        .take(3)
        .map(|d| format!("{} ({}, {})", d.name, d.layout, mib(d.bytes_allocated)))
        .collect::<Vec<_>>()
        .join(", ");
    Some(Recommendation {
        title: format!("ClickHouse dictionaries hold {pct}% of the server memory limit"),
        description: format!(
            "Resident dictionaries take {} of the {} ClickHouse memory limit. Largest: {top}. \
             A dictionary reload builds the new copy next to the old one, so a reload needs the \
             same again, and searches and inserts share what is left; past the limit they fail \
             with MEMORY_LIMIT_EXCEEDED (241). Enrichment (the IPinfo, Tor and ThreatFox \
             feeds) requires 6 GB for ClickHouse: set CLICKHOUSE_MEM_LIMIT=6G on compose \
             installs, or disable the feeds (PLATFORM_FEEDS_AUTO_UPDATE=false). Without \
             enrichment, 2-4 GB is fine for small and test tenants.",
            mib(ii.dictionary_bytes_total),
            mib(ii.server_memory_limit_bytes)
        ),
        priority: if pct >= DICT_MEMORY_HIGH_PCT { "high" } else { "medium" }.to_string(),
    })
}

/// NAN-5296: an async-insert flush that has run for more than five minutes
/// holds an async-insert thread forever. Once every thread is held, new
/// inserts queue without a timeout and then fail with code 202, so ingest
/// stops on the whole server. Critical: nothing is landing.
fn stuck_async_flush_recommendation(ii: &InsertIntegrityMetrics) -> Option<Recommendation> {
    if ii.stuck_async_flushes == 0 {
        return None;
    }
    Some(Recommendation {
        title: "Async-insert flushes are stuck; ingestion is halted".to_string(),
        description: format!(
            "{} AsyncInsertFlush quer{} on ClickHouse {} been running for more than {} \
             seconds (longest {}s). While they hold the async-insert threads, every new insert \
             waits and then fails with code 202 (TOO_MANY_SIMULTANEOUS_QUERIES). Check \
             system.stack_trace for the flush query IDs. If they wait in \
             CPULeaseAllocation::renew, a workload CPU cap is starving nested materialized-view \
             executors: run the ClickHouse migrator (migration 198 removes the ingest cap) or \
             `CREATE OR REPLACE WORKLOAD ingest IN nano SETTINGS weight = 10`. Otherwise \
             `KILL QUERY WHERE query_kind = 'AsyncInsertFlush'`; Vector retries the rejected \
             batches.",
            ii.stuck_async_flushes,
            if ii.stuck_async_flushes == 1 { "y" } else { "ies" },
            if ii.stuck_async_flushes == 1 { "has" } else { "have" },
            crate::ingest_stall::STUCK_FLUSH_ALERT_SECS,
            ii.longest_async_flush_secs,
        ),
        priority: "critical".to_string(),
    })
}

/// Recommendations for fired insert-integrity signals (NAN-1405). Used by the
/// heuristic fallback path; the enterprise AI analyzer sees the same metrics
/// JSON and produces its own. Each maps a signal to the diagnostic recipe
/// proven during NAN-1404 (dict status → part_log → system.errors).
pub(crate) fn insert_integrity_recommendations(ii: &InsertIntegrityMetrics) -> Vec<Recommendation> {
    let mut recs = Vec::new();
    if let Some(rec) = stuck_async_flush_recommendation(ii) {
        recs.push(rec);
    }
    if let Some(rec) = dictionary_memory_recommendation(ii) {
        recs.push(rec);
    }
    if !ii.failed_logs_dictionaries.is_empty() {
        let dicts = ii
            .failed_logs_dictionaries
            .iter()
            .map(|d| d.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        recs.push(Recommendation {
            title: format!("Unhealthy enrichment dictionary is halting ingestion: {dicts}"),
            description: format!(
                "The logs table's MATERIALIZED columns call dictGetOrDefault on {dicts}, and an \
                 unhealthy dictionary makes that call THROW on every insert flush — all incoming \
                 batches are being discarded while every upstream ACK stays green (NAN-1404). \
                 This is either FAILED status OR a degraded CACHE dict (e.g. a prevalence dict) \
                 that reports LOADED while its source errors and every lookup throws (NAN-1667). \
                 Inspect system.dictionaries.last_exception, fix the dictionary source, then \
                 SYSTEM RELOAD DICTIONARY to restore ingestion."
            ),
            priority: "critical".to_string(),
        });
    }
    if ii.new_parts_probe_ok && ii.logs_inserts_1h >= 10 && ii.new_parts_1h == 0 {
        recs.push(Recommendation {
            title: format!(
                "{} log INSERTs in the last hour produced ZERO new parts on disk",
                ii.logs_inserts_1h
            ),
            description: "INSERTs into the logs table keep finishing (the ingest chain is \
                 ACKing), but part_log shows no new parts reaching storage — async-insert \
                 flushes are discarding every batch (the NAN-1404 silent-loss fingerprint). \
                 Check system.dictionaries for FAILED dictionaries, system.errors for \
                 MEMORY_LIMIT_EXCEEDED, and system.asynchronous_insert_log for flush \
                 exceptions."
                .to_string(),
            priority: "critical".to_string(),
        });
    }
    if ii.async_insert_failures_1h.unwrap_or(0) > 0 {
        let failures = ii.async_insert_failures_1h.unwrap_or(0);
        recs.push(Recommendation {
            title: format!("{failures} async-insert flush failures in the last hour"),
            description: format!(
                "system.asynchronous_insert_log recorded {failures} non-Ok flush entries — \
                 those batches were ACKed to the sender and then dropped. Last exception: {}",
                ii.last_async_insert_error.as_deref().unwrap_or("(none)")
            ),
            priority: "critical".to_string(),
        });
    }
    if ii.memory_limit_errors > 0 {
        recs.push(Recommendation {
            title: "ClickHouse is hitting its memory limit".to_string(),
            description: format!(
                "system.errors shows {} MEMORY_LIMIT_EXCEEDED occurrences with activity in the \
                 last 24h. On a memory-capped deployment this is the NAN-1404 trigger: \
                 dictionary loads / insert flushes OOM and ingestion fails. Check dictionary \
                 source queries and merge pressure before it escalates.",
                ii.memory_limit_errors
            ),
            priority: "high".to_string(),
        });
    }
    if ii.cache_dictionary_update_fails > 0 {
        // NAN-2360: the count is cumulative for the life of the server, so say so
        // rather than implying every one of them just happened. The collector has
        // already excluded the boot window; what survives is a post-startup
        // failure, which is what makes this actionable.
        recs.push(Recommendation {
            title: "Cache dictionary updates are failing".to_string(),
            description: format!(
                "system.errors has {} CACHE_DICTIONARY_UPDATE_FAIL occurrences (a running total \
                 since ClickHouse started), most recently within the last 24h and after startup \
                 settled — a cache-layout dictionary (e.g. hash_prevalence_dict) cannot refresh \
                 from its source. Inspect system.dictionaries.last_exception for the failing \
                 dictionary. If system.dictionaries shows every dictionary LOADED with an empty \
                 last_exception, the failures have already cleared and no action is needed.",
                ii.cache_dictionary_update_fails
            ),
            priority: "high".to_string(),
        });
    }
    if !ii.stale_dict_refreshes.is_empty() {
        let views = ii
            .stale_dict_refreshes
            .iter()
            .map(|r| r.view.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let detail = ii
            .stale_dict_refreshes
            .iter()
            .find(|r| !r.exception.is_empty())
            .map(|r| format!(" Last refresh exception: {}", r.exception))
            .unwrap_or_default();
        recs.push(Recommendation {
            title: format!("Enrichment activation is failing or stale: {views}"),
            description: format!(
                "The dictionary-staging refresh views or durable post-migration activation jobs \
                 ({views}) are failing or overdue. Ingestion is NOT affected — dictionaries keep \
                 serving the last good staging snapshot — but enrichment values \
                 (GeoIP/IOC/identity/prevalence) are drifting stale. Inspect \
                 system.view_refreshes and nanosiem._migration_refreshes, fix the underlying \
                 source query/table, then allow the jobs leader to retry.{detail}"
            ),
            priority: "high".to_string(),
        });
    }
    let stopped = ii
        .ingest_watchdog
        .iter()
        .filter(|state| watchdog_views_stopped(state))
        .collect::<Vec<_>>();
    if !stopped.is_empty() {
        let nodes = stopped
            .iter()
            .map(|state| {
                format!(
                    "{} (mode {}, views: {})",
                    state.node,
                    state.mode,
                    state.disabled_views.join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        let manual = stopped
            .iter()
            .any(|state| state.mode.eq_ignore_ascii_case("manual"));
        let ownership = if manual {
            "At least one shard is in manual mode: the watchdog will never restart those views. Run `nanosiem-jobs ingest-watchdog manual-start` when it is safe, then `nanosiem-jobs ingest-watchdog auto` to return ownership."
        } else {
            "Automatic mode restarts and catches the views up after twenty calm samples and at least fifteen minutes. Use `nanosiem-jobs ingest-watchdog status` to inspect current pressure."
        };
        recs.push(Recommendation {
            title: "Refreshable views are stopped to protect ingestion".to_string(),
            description: format!(
                "The ingest watchdog stopped refreshable views on {nodes}. Primary ingest remains running and incremental materialized views are untouched. {ownership}"
            ),
            priority: "high".to_string(),
        });
    }
    let unreachable = ii
        .ingest_watchdog
        .iter()
        .flat_map(|state| {
            state
                .replicas
                .iter()
                .filter(|replica| !replica.reachable && !replica.stale)
                .map(|replica| format!("{}/{} ({})", state.node, replica.replica, replica.error))
        })
        .collect::<Vec<_>>();
    if !unreachable.is_empty() {
        recs.push(Recommendation {
            title: "Ingest watchdog replica coverage is degraded".to_string(),
            description: format!(
                "The watchdog cannot sample {}. Missing coverage is never counted as CALM; jobs and ingest remain up while the watchdog retries. Restore replica connectivity and confirm all targets in `nanosiem-jobs ingest-watchdog status`.",
                unreachable.join(", ")
            ),
            priority: "high".to_string(),
        });
    }
    // NAN-5819: a latest sample past the staleness bound is old evidence. The
    // watchdog stopped, or its status writes fail; either way the last row
    // (perhaps reachable and calm) says nothing about the replica now.
    let stale = ii
        .ingest_watchdog
        .iter()
        .flat_map(|state| {
            state
                .replicas
                .iter()
                .filter(|replica| replica.stale)
                .map(|replica| format!("{}/{} (last sample {} s ago)", state.node, replica.replica, replica.sample_age_secs))
        })
        .collect::<Vec<_>>();
    if !stale.is_empty() {
        recs.push(Recommendation {
            title: "Ingest watchdog replica status is stale".to_string(),
            description: format!(
                "No recent watchdog sample for {}. A stale sample is not counted as reachable or CALM: the watchdog may have stopped, or its status writes are failing. Check nanosiem-jobs for \"Could not persist watchdog replica status\" and run `nanosiem-jobs ingest-watchdog status`.",
                stale.join(", ")
            ),
            priority: "high".to_string(),
        });
    }
    recs
}

/// NAN-1643: recommendation for fired ingest-lowercase invariant violations.
/// High, not critical, per the house line: critical is reserved for proven
/// data LOSS (NAN-1405); this is data landing but silently invisible to
/// raw-compare queries — a correctness degradation with the rows still
/// recoverable once the lane is fixed.
fn lowercase_invariant_recommendations(p: &ParsingMetrics) -> Vec<Recommendation> {
    if p.lowercase_invariant_violations.is_empty() {
        return vec![];
    }
    let columns = p
        .lowercase_invariant_violations
        .iter()
        .map(|v| format!("{} ({} rows)", v.column, v.violation_count))
        .collect::<Vec<_>>()
        .join(", ");
    vec![Recommendation {
        title: format!(
            "Ingest-lowercase invariant broken: mixed-case values landing in {}",
            p.lowercase_invariant_violations
                .iter()
                .map(|v| v.column.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        description: format!(
            "In the last hour, rows landed with mixed-case values in ingest-lowercased \
             column(s): {columns}. The query engine compares these columns RAW (no lower() \
             wrapper) so their bloom/primary-key indexes prune — equality searches and \
             detection rules on these fields will silently MISS the mixed-case rows \
             (case-sensitive divergence, no error). Find the ingest lane writing them \
             (a new source, a backfill, or a parser regression that skips the Vector \
             downcase stage) and restore lowercase normalization; existing mixed-case \
             rows should be rewritten or re-ingested."
        ),
        priority: "high".to_string(),
    }]
}

/// NAN-4910: recorded detection coverage gaps. High, not critical: the events
/// are still stored (nothing was lost from the log store), but the listed rules
/// never evaluated these windows, so a detection may have been missed there.
/// NAN-4954: append the audit-durability findings to ANY analysis result —
/// AI, fallback, or the Fresh/Stalled short-circuits. While ClickHouse is
/// failing, ingestion probes read zero and the heuristic can land on "Fresh"
/// (score 100, no findings); the audit backlog must still surface there, and
/// it must not depend on an LLM choosing to mention it.
///
/// A live backlog also caps the overall score — warning (≤ 79), critical
/// (≤ 49) once the oldest event is 15 minutes old — so the headline can never
/// read "healthy" while the audit trail has a hole in it.
pub fn ensure_audit_durability_findings(analysis: &mut AnalysisResult, metrics: &CollectedMetrics) {
    for rec in audit_durability_recommendations(metrics.audit_durability.as_ref()) {
        let cap = match rec.priority.as_str() {
            "critical" => Some(49),
            "high" => Some(79),
            _ => None,
        };
        if let Some(cap) = cap {
            analysis.overall_score = analysis.overall_score.min(cap);
        }
        if !analysis.recommendations.iter().any(|r| r.title == rec.title) {
            analysis.recommendations.insert(0, rec);
        }
    }
}

/// NAN-5367: the nano ClickHouse users (`nanosiem*`) whose network list
/// admits any address. Reads `system.users`, which only the admin identity may
/// read: when the probe client is the runtime-user fallback (no admin
/// credentials) it returns no users instead of issuing a query that would be
/// denied.
pub async fn open_clickhouse_users(
    system_probe_client: &clickhouse::Client,
) -> Result<Vec<String>, clickhouse::error::Error> {
    let current: String = system_probe_client.query("SELECT currentUser()").fetch_one().await?;
    let runtime = std::env::var("CLICKHOUSE_USER").unwrap_or_else(|_| "nanosiem".into());
    if current == runtime {
        return Ok(Vec::new());
    }
    system_probe_client
        .query(
            "SELECT name FROM system.users WHERE startsWith(name, 'nanosiem') \
             AND (has(host_ip, '::/0') OR has(host_ip, '0.0.0.0/0')) ORDER BY name",
        )
        .fetch_all::<String>()
        .await
}

/// NAN-5367: title of the any-address ClickHouse users finding.
pub const OPEN_CLICKHOUSE_USERS_TITLE: &str = "ClickHouse users accept connections from any address";

/// NAN-5367: a high finding when nano ClickHouse users admit any address.
pub fn ensure_clickhouse_network_findings(analysis: &mut AnalysisResult, open_users: &[String]) {
    if open_users.is_empty() {
        return;
    }
    analysis.overall_score = analysis.overall_score.min(79);
    if analysis.recommendations.iter().any(|r| r.title == OPEN_CLICKHOUSE_USERS_TITLE) {
        return;
    }
    analysis.recommendations.insert(
        0,
        Recommendation {
            title: OPEN_CLICKHOUSE_USERS_TITLE.to_string(),
            description: format!(
                "{} accept ClickHouse connections from any address. Set \
                 clickhouse.allowedNetworks to your pod/node CIDRs (Helm), or re-run install.sh \
                 (Compose), so only the deployment's own networks can log in. Reachability is \
                 still limited by the ClusterIP Services and NetworkPolicy, but one exposed port \
                 or LoadBalancer would open every nano user.",
                open_users.join(", ")
            ),
            priority: "high".to_string(),
        },
    );
}

/// Security review 2026-11-08 (group B): insecure deployment settings that
/// are still accepted in v2.0.x (a public install token, config delivery on
/// the install token, development keys on a public deployment). Deterministic
/// and emitted on every report path, like the audit-durability findings, and
/// they cap the score the same way.
pub fn ensure_deployment_posture_findings(
    analysis: &mut AnalysisResult,
    inputs: &crate::deployment_posture::PostureInputs,
) {
    for finding in crate::deployment_posture::posture_findings(inputs) {
        let cap = match finding.priority {
            "critical" => Some(49),
            "high" => Some(79),
            _ => None,
        };
        if let Some(cap) = cap {
            analysis.overall_score = analysis.overall_score.min(cap);
        }
        if !analysis.recommendations.iter().any(|r| r.title == finding.title) {
            analysis.recommendations.insert(
                0,
                Recommendation {
                    title: finding.title,
                    description: finding.description,
                    priority: finding.priority.to_string(),
                },
            );
        }
    }
}

/// Title of the NAN-5204 stale-backup finding (stable: suppressions key on it).
pub const BACKUP_STALE_TITLE: &str = "No successful backup in the last 36 hours";

/// NAN-5204: automatic backups are enabled but nothing succeeded within
/// [`crate::backup_status::STALE_AFTER_HOURS`]. Uses the one staleness rule
/// ([`crate::backup_status::is_stale`]); no row or a disabled schedule adds
/// nothing.
pub fn backup_recommendations(
    status: Option<&crate::backup_status::BackupStatus>,
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<Recommendation> {
    let Some(status) = status else {
        return Vec::new();
    };
    if !crate::backup_status::is_stale(status, now) {
        // NAN-5204 review M4: a fresh but partial backup (lookup rows
        // missing) must not read as healthy either.
        if status.enabled && status.last_outcome.as_deref() == Some("partial") {
            let reason = status.last_failure_error.as_deref().unwrap_or("no detail");
            return vec![Recommendation {
                title: "Last backup is missing the ClickHouse lookup tables".to_string(),
                description: format!(
                    "The last automatic backup stored PostgreSQL and the configuration, but not \
                     the lookup-table rows: {reason}. Detections that join a lookup would lose \
                     those rows on a restore from it. Check that the backup service reaches \
                     ClickHouse (see \"Automatic backups\" in the backup documentation)."
                ),
                priority: "high".to_string(),
            }];
        }
        return Vec::new();
    }
    let last_success = match status.last_success_at {
        Some(at) => format!(
            "{} ({}h ago)",
            at.format("%Y-%m-%d %H:%M UTC"),
            (now - at).num_hours()
        ),
        None => "never".to_string(),
    };
    let mut description = format!(
        "Automatic backups are enabled but the last successful backup was: {last_success}."
    );
    if status.consecutive_failures > 0 {
        description.push_str(&format!(
            " {} consecutive attempt(s) failed.",
            status.consecutive_failures
        ));
    }
    if let Some(error) = status.last_failure_error.as_deref().filter(|e| !e.is_empty()) {
        let at = status
            .last_failure_at
            .map(|t| format!(" at {}", t.format("%Y-%m-%d %H:%M UTC")))
            .unwrap_or_default();
        description.push_str(&format!(" Last error{at}: {error}"));
        if !description.ends_with('.') {
            description.push('.');
        }
    }
    description.push_str(
        " Check the schedule and the last run with `scripts/nano backup-schedule --status` \
         on the host, and see \"Automatic backups\" in the backup documentation. Without a \
         recent backup a host or disk loss loses the configuration (rules, users, cases).",
    );
    vec![Recommendation {
        title: BACKUP_STALE_TITLE.to_string(),
        description,
        priority: "high".to_string(),
    }]
}

/// NAN-5204: append the stale-backup finding on every report path (AI,
/// fallback, Fresh), capping the score like other high findings (<= 79).
pub fn ensure_backup_findings(
    analysis: &mut AnalysisResult,
    status: Option<&crate::backup_status::BackupStatus>,
    now: chrono::DateTime<chrono::Utc>,
) {
    for rec in backup_recommendations(status, now) {
        analysis.overall_score = analysis.overall_score.min(79);
        if !analysis.recommendations.iter().any(|r| r.title == rec.title) {
            analysis.recommendations.insert(0, rec);
        }
    }
}

/// Title of the NAN-5938 finding (stable: suppressions key on it).
pub const BACKUP_REPORTS_REFUSED_TITLE: &str = "Backups run, but nano cannot see their results";

/// NAN-5938: the backup service has run against this database (it created
/// its `nano_backup` PostgreSQL role) but no status report was ever stored:
/// nano-api refuses them (no `NANO_BACKUP_STATUS_TOKEN`). The
/// Settings card and the stale-backup finding are then blind, whether backups
/// succeed or fail. Happens when nano-api was not recreated after automatic
/// backups were turned on.
pub fn backup_report_recommendations(reports_refused: bool) -> Vec<Recommendation> {
    if !reports_refused {
        return Vec::new();
    }
    vec![Recommendation {
        title: BACKUP_REPORTS_REFUSED_TITLE.to_string(),
        description: "The automatic backup service on this host is making backups, but nano-api \
             started before automatic backups were turned on, so it does not accept the \
             service's status reports. Settings and SIEM Health cannot show whether backups \
             succeed or fail. On the host, restart nano-api with the backup settings: \
             `scripts/nano backup-schedule --configure` again (it restarts nano-api for you), \
             or `docker compose up -d nano-api` with the same Compose files the install uses. \
             The next backup then shows on the Last backup card."
            .to_string(),
        priority: "high".to_string(),
    }]
}

/// NAN-5938: append the refused-reports finding (score capped like other
/// high findings).
pub fn ensure_backup_report_findings(analysis: &mut AnalysisResult, reports_refused: bool) {
    for rec in backup_report_recommendations(reports_refused) {
        analysis.overall_score = analysis.overall_score.min(79);
        if !analysis.recommendations.iter().any(|r| r.title == rec.title) {
            analysis.recommendations.insert(0, rec);
        }
    }
}

/// NAN-5032: surface log sources whose events are stored under a
/// platform-owned source type. Deterministic; emitted on every report path
/// (AI, fallback, Fresh), like the audit-durability findings.
pub fn ensure_reserved_source_name_findings(
    analysis: &mut AnalysisResult,
    metrics: &CollectedMetrics,
) {
    for rec in reserved_source_name_recommendations(&metrics.reserved_source_names) {
        if !analysis.recommendations.iter().any(|r| r.title == rec.title) {
            analysis.recommendations.push(rec);
        }
    }
}

/// NAN-5342: shards diverging in write rate, parts or merge load (warning
/// level, `medium`, no score cap), plus a `low` notice when the check could
/// not run. Deterministic on every report path.
pub fn ensure_shard_skew_findings(analysis: &mut AnalysisResult, metrics: &CollectedMetrics) {
    let Some(skew) = metrics.shard_skew.as_ref() else {
        return;
    };
    for rec in super::shard_skew::shard_skew_recommendations(skew) {
        if !analysis.recommendations.iter().any(|r| r.title == rec.title) {
            analysis.recommendations.push(rec);
        }
    }
}

/// NAN-5826: Live/Alerting scheduled rules stored with no schedule never
/// run. Saves now refuse to leave a rule like that (a missing cron gets the
/// default, and an edit that activates one is a promotion), but rows from
/// before stay inert: surface them instead of activating them behind the
/// operator's back.
pub fn unscheduled_rule_recommendations(d: &DetectionMetrics) -> Vec<Recommendation> {
    if d.unscheduled_rules_total <= 0 {
        return vec![];
    }
    let names = d
        .unscheduled_rules
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    vec![Recommendation {
        title: format!(
            "{} scheduled detection rule(s) have no schedule and never run",
            d.unscheduled_rules_total
        ),
        description: format!(
            "These Live or Alerting rules are scheduled but have no cron schedule, so \
             the detection scheduler never runs them: {names}. Their events are \
             never checked. Open each rule and set a schedule (saving it gives the \
             default */5 * * * * when none is set); turning it on is a promotion, \
             so it needs detections:promote."
        ),
        priority: "high".to_string(),
    }]
}

/// NAN-5826: append the unscheduled-rule finding on every report path (AI,
/// fallback, Fresh).
pub fn ensure_unscheduled_rule_findings(analysis: &mut AnalysisResult, metrics: &CollectedMetrics) {
    for rec in unscheduled_rule_recommendations(&metrics.detection) {
        if !analysis.recommendations.iter().any(|r| r.title == rec.title) {
            analysis.recommendations.push(rec);
        }
    }
}

/// NAN-5032: findings for [`super::types::ReservedSourceNames`].
pub fn reserved_source_name_recommendations(
    names: &super::types::ReservedSourceNames,
) -> Vec<Recommendation> {
    let mut recs = Vec::new();
    if !names.enforced.is_empty() {
        recs.push(Recommendation {
            title: format!(
                "{} log source(s) use a source type reserved for nano's own records",
                names.enforced.len()
            ),
            description: format!(
                "Log source route key(s) {} collide with source types nano writes itself \
                 (audit / findings records). Since v2.0.1 their events are stored as \
                 `reserved_spoof` (the original value is kept as `claimed_source_type`) so \
                 they can no longer appear as audit entries or detection findings. Rename \
                 the source(s) and update their senders.",
                names.enforced.join(", ")
            ),
            priority: "high".to_string(),
        });
    }
    if !names.warn_only.is_empty() {
        recs.push(Recommendation {
            title: format!(
                "{} log source(s) use a source type reserved for future platform use",
                names.warn_only.len()
            ),
            description: format!(
                "Log source route key(s) {} use a name nano reserves (`signal(s)`, `nano_*`). \
                 They are still accepted in this release and will be rejected in a future \
                 one. Rename the source(s) and update their senders.",
                names.warn_only.join(", ")
            ),
            priority: "medium".to_string(),
        });
    }
    recs
}

/// NAN-5077: IP allowlist rule-load failures, read from the system-health
/// event bus (nanosiem-api / nanosiem-search publish them; this report runs
/// in nanosiem-jobs). A failed load no longer opens the allowlist — it
/// enforces the last-known rules, or refuses every non-loopback client when
/// none were ever loaded — so the operator needs to know either way.
/// Deterministic, on every report path.
pub fn ip_allowlist_load_recommendations(
    events: &[crate::system_health::SystemHealthEvent],
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<Recommendation> {
    let mut recs = Vec::new();
    for event in events
        .iter()
        .filter(|e| e.dedup_key.starts_with(crate::ip_allowlist::LOAD_FAILED_DEDUP_PREFIX))
    {
        let component = match &event.resource_id {
            Some(instance) => format!(
                "{} ({instance})",
                event.resource_name.as_deref().unwrap_or(&event.source)
            ),
            None => event.resource_name.clone().unwrap_or_else(|| event.source.clone()),
        };
        // A producer heartbeats an ongoing condition; one not seen for
        // LOAD_FAILED_STALE_SECS belongs to a process that died mid-outage.
        let live = event.status == "active"
            && now.signed_duration_since(event.last_seen_at)
                <= chrono::Duration::seconds(crate::ip_allowlist::LOAD_FAILED_STALE_SECS);
        let (title, priority) = if live {
            if event.severity == "critical" {
                (
                    format!("{component}: IP allowlist rules cannot be loaded — protected routes are refusing clients"),
                    "critical",
                )
            } else {
                (
                    format!("{component}: IP allowlist rules cannot be refreshed — the last-known rules are enforced"),
                    "high",
                )
            }
        } else if now.signed_duration_since(event.last_seen_at) <= chrono::Duration::hours(24) {
            (
                format!("{component}: IP allowlist rule loading failed in the last 24 hours"),
                "medium",
            )
        } else {
            continue;
        };
        let mut description = event.summary.clone();
        if let Some(remediation) = &event.remediation {
            description.push(' ');
            description.push_str(remediation);
        }
        recs.push(Recommendation {
            title,
            description,
            priority: priority.into(),
        });
    }
    recs
}

/// Insert the NAN-5077 allowlist findings and cap the score like the other
/// deterministic security findings.
pub fn ensure_ip_allowlist_findings(
    analysis: &mut AnalysisResult,
    events: &[crate::system_health::SystemHealthEvent],
) {
    for rec in ip_allowlist_load_recommendations(events, chrono::Utc::now()) {
        let cap = match rec.priority.as_str() {
            "critical" => Some(49),
            "high" => Some(79),
            _ => None,
        };
        if let Some(cap) = cap {
            analysis.overall_score = analysis.overall_score.min(cap);
        }
        if !analysis.recommendations.iter().any(|r| r.title == rec.title) {
            analysis.recommendations.insert(0, rec);
        }
    }
}

/// NAN-5149: sign-in failures for one email, across source addresses,
/// reached the alert threshold in the last 24 hours, as published to the
/// system-health bus by the auth service (one grouped condition). It does not
/// cap the score: an attack is not a platform fault.
pub fn login_guessing_recommendations(
    events: &[crate::system_health::SystemHealthEvent],
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<Recommendation> {
    events
        .iter()
        .filter(|e| {
            e.dedup_key == crate::auth::login_throttle::GUESSING_DEDUP_KEY
                && e.status != "resolved"
                && now.signed_duration_since(e.last_seen_at) <= chrono::Duration::hours(24)
        })
        .max_by_key(|e| e.last_seen_at)
        .map(|e| Recommendation {
            title: "Accounts had repeated failed sign-ins in the last 24 hours".into(),
            description: format!(
                "Failed password or MFA-code attempts for an email reached {} within an hour \
                 {} time(s) since {} (latest: {}), possibly from many source addresses. nano \
                 locks each source address after repeated failures and delays further attempts \
                 for the email, but does not lock the account. Review the \
                 login_account_throttled and login_failed audit events, confirm the accounts \
                 use MFA or SSO, and block the source addresses.",
                crate::auth::login_throttle::ACCOUNT_ALERT_THRESHOLD,
                e.occurrence_count,
                e.first_seen_at.format("%Y-%m-%d %H:%M UTC"),
                e.resource_name.as_deref().unwrap_or("unknown"),
            ),
            priority: "high".into(),
        })
        .into_iter()
        .collect()
}

/// Insert the NAN-5149 sign-in guessing finding (idempotent).
pub fn ensure_login_guessing_findings(
    analysis: &mut AnalysisResult,
    events: &[crate::system_health::SystemHealthEvent],
) {
    for rec in login_guessing_recommendations(events, chrono::Utc::now()) {
        if !analysis.recommendations.iter().any(|r| r.title == rec.title) {
            analysis.recommendations.insert(0, rec);
        }
    }
}

/// NAN-4954: security-critical audit events that are recorded in PostgreSQL
/// but not yet in ClickHouse, and inline ClickHouse audit-write failures.
/// Deterministic (no AI needed) and emitted on every report path, because an
/// audit trail with holes in it is a security problem, not a data-quality one.
pub fn audit_durability_recommendations(
    stats: Option<&crate::audit::AuditOutboxStats>,
) -> Vec<Recommendation> {
    let Some(stats) = stats else {
        return vec![];
    };
    let mut recs = Vec::new();
    if stats.is_backlogged() {
        let age_min = stats.oldest_pending_age_secs.unwrap_or(0) / 60;
        recs.push(Recommendation {
            title: format!(
                "{} security audit events are not in ClickHouse yet",
                stats.overdue
            ),
            description: format!(
                "{} security-critical audit event(s) (logins, MFA, API-key and credential \
                 changes) are safely recorded in PostgreSQL but have not reached ClickHouse; \
                 the oldest is {} minute(s) old after {} delivery attempt(s). Audit search and \
                 the audit page are missing them until ClickHouse accepts inserts again — \
                 delivery then resumes automatically. Last ClickHouse error: {}",
                stats.overdue,
                age_min,
                stats.max_attempts,
                stats.last_error.as_deref().unwrap_or("none recorded"),
            ),
            priority: if stats.dead_lettered > 0 || age_min >= 15 {
                "critical"
            } else {
                "high"
            }
            .to_string(),
        });
    } else if stats.deferred_24h > 0 {
        recs.push(Recommendation {
            title: format!(
                "{} security audit writes to ClickHouse failed in the last 24h",
                stats.deferred_24h
            ),
            description: format!(
                "{} of {} security-critical audit event(s) in the last 24h could not be written \
                 to ClickHouse when they happened and were delivered later from the PostgreSQL \
                 outbox. Nothing was lost, but ClickHouse was refusing inserts — check its \
                 memory limit (MEMORY_LIMIT_EXCEEDED) and availability.",
                stats.deferred_24h, stats.recorded_24h,
            ),
            priority: "medium".to_string(),
        });
    }
    recs
}

fn coverage_gap_recommendations(d: &DetectionMetrics) -> Vec<Recommendation> {
    if d.coverage_gaps_7d_total <= 0 {
        return vec![];
    }
    let examples = d
        .coverage_gaps_7d
        .iter()
        .take(5)
        .map(|g| {
            format!(
                "{} [{} → {}]",
                g.rule_name,
                g.window_start.format("%Y-%m-%d %H:%M:%SZ"),
                g.window_end.format("%Y-%m-%d %H:%M:%SZ")
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    vec![Recommendation {
        title: format!(
            "{} detection window(s) could not be evaluated in the last 7 days",
            d.coverage_gaps_7d_total
        ),
        description: format!(
            "The detection scheduler gave up on these windows after bounded retries \
             (the smallest catch-up slice kept hitting a ClickHouse size limit, or \
             the rule's results could not be stored): {examples}. Events in those \
             windows are stored but were never checked by the rule, so a detection \
             may have been missed. Fix the cause shown in each gap's error (narrow \
             the rule, raise ClickHouse limits, or check the rule's last error), \
             then replay the windows listed in detection_coverage_gaps by hand \
             (e.g. a retro hunt over each window)."
        ),
        // NAN-5424: an unevaluated window is a detection blind spot. NAN-5629:
        // but a recorded one is history (the rule has moved past it), so it is
        // a warning; only a rule failing now is critical.
        priority: "high".to_string(),
    }]
}

/// Maximum detection-score penalty from noisy alerting rules. High rule match
/// volume (which naturally fluctuates with bursts, pentests, or incidents) is a
/// tuning signal — never enough on its own to claim the detection engine is
/// broken when zero rules are failing and zero windows were missed.
pub(crate) const MAX_NOISE_PENALTY: i32 = 15;

/// True when a `failing_rules` entry is strictly a `[partial]` per-tick safety
/// cap notice (e.g. 50k post-pipeline scan cap or per-tick alert cap) rather
/// than a real execution/storage failure or an incomplete-coverage/prevalence
/// drop: the rule ran, evaluated matches, and is not failing now.
pub(crate) fn is_partial_cap_only(r: &crate::detection::health::FailingRuleSummary) -> bool {
    !r.failing_now
        && r.consecutive_failures == 0
        && r.failing_since.is_none()
        && r.last_error.as_deref().is_some_and(|e| {
            e.starts_with("[partial]")
                && !e.contains("DETECTION COVERAGE INCOMPLETE")
                && !e.contains("prevalence rescue")
        })
}

/// True when every recorded `failing_rules` entry is accounted for in the list
/// (not truncated by `LIMIT`) and every one is a `[partial]` safety-cap notice.
fn all_failing_rules_are_partial_caps_only(d: &DetectionMetrics) -> bool {
    d.currently_failing_rules_total == 0
        && d.failing_rules_total > 0
        && (d.failing_rules.len() as i64) >= d.failing_rules_total
        && d.failing_rules.iter().all(is_partial_cap_only)
}

/// NAN-5424: a rule whose executions fail (for example because PostgreSQL
/// refuses its matched events) silently stops alerting; surface it without
/// an LLM.
///
/// NAN-5629: critical only while a rule is failing NOW
/// (`currently_failing_rules_total`). Rules that failed in the last 24 hours
/// but whose last run succeeded are a high (warning) finding. Rules that only
/// hit `[partial]` per-tick scan or alert safety caps (ran & matched, never
/// errored) surface as a `medium` tuning recommendation with accurate wording.
fn failing_rule_recommendations(d: &DetectionMetrics) -> Vec<Recommendation> {
    if d.failing_rules_total <= 0 {
        return vec![];
    }
    let failing_now = d.currently_failing_rules_total > 0;
    let partial_caps_only = all_failing_rules_are_partial_caps_only(d);
    let format_example = |r: &crate::detection::health::FailingRuleSummary| {
        let error: String = r
            .last_error
            .as_deref()
            .unwrap_or("no error recorded")
            .chars()
            .take(160)
            .collect();
        if r.consecutive_failures > 0 {
            format!("{} ({} failed runs in a row: {error})", r.rule_name, r.consecutive_failures)
        } else {
            format!("{} ({error})", r.rule_name)
        }
    };

    if partial_caps_only {
        let examples = d
            .failing_rules
            .iter()
            .take(5)
            .map(format_example)
            .collect::<Vec<_>>()
            .join("; ");
        return vec![Recommendation {
            title: format!(
                "{} detection rule(s) hit per-tick scan or alert safety caps in the last 24 hours",
                d.failing_rules_total
            ),
            description: format!(
                "These rules executed and produced matches, but reached per-tick safety caps during \
                 high-volume ticks: {examples}. Narrow the rule query, add exclusions, or tighten \
                 aggregation thresholds so ticks stay below the safety cap."
            ),
            priority: "medium".to_string(),
        }];
    }

    // When listing recovered failures, prefer genuine non-partial execution errors
    // ahead of `[partial]` cap notices so real failures are never buried by caps.
    let mut selected: Vec<&crate::detection::health::FailingRuleSummary> = d
        .failing_rules
        .iter()
        .filter(|r| if failing_now { r.failing_now } else { !is_partial_cap_only(r) })
        .take(5)
        .collect();
    if selected.is_empty() {
        selected = d.failing_rules.iter().take(5).collect();
    }
    let examples = selected
        .into_iter()
        .map(format_example)
        .collect::<Vec<_>>()
        .join("; ");
    let (title, priority) = if failing_now {
        (
            format!(
                "{} detection rule(s) are failing to run or to store their matches",
                d.currently_failing_rules_total
            ),
            // Detection that silently stops alerting is the SIEM's core failure.
            "critical",
        )
    } else {
        (
            format!(
                "{} detection rule(s) failed to run or to store their matches in the last 24 hours and have since recovered",
                d.failing_rules_total
            ),
            "high",
        )
    };
    vec![Recommendation {
        title,
        description: format!(
            "These rules hit execution errors: {examples}. While a rule fails, \
             its matches are not alerted. The scheduler retries each window a \
             bounded number of times, then records it in detection_coverage_gaps \
             and moves on. Check the rule's last error in the rule details and \
             replay any recorded gaps."
        ),
        priority: priority.to_string(),
    }]
}

/// NAN-6012: key in a stored report's `metrics` JSON naming the dimensions
/// that had no data to score. Read by the upgrade's SIEM Health gate
/// (`scripts/nano-upgrade.py`), which must not treat "no data before, measured
/// now" as a regression the upgrade caused.
pub const NO_DATA_DIMENSIONS_KEY: &str = "no_data_dimensions";

/// Parsing has nothing to measure: no source type has field coverage yet and
/// no lowercase invariant violation was seen. [`score_parsing`] gives it a
/// neutral score instead of a measured one.
pub(crate) fn parsing_has_no_data(m: &ParsingMetrics) -> bool {
    m.field_coverage.is_empty() && m.lowercase_invariant_violations.is_empty()
}

/// Enrichment has nothing to measure: no events in the last 24 hours.
/// [`score_enrichment`] gives it a neutral score instead of a measured one.
pub(crate) fn enrichment_has_no_data(m: &EnrichmentMetrics) -> bool {
    m.total_events_24h == 0
}

/// NAN-6012: the dimensions whose score in this report is a neutral
/// placeholder because there was no data to measure, by dimension name.
/// Derived from the collected metrics, so it holds for AI-scored reports too.
pub fn no_data_dimensions(metrics: &CollectedMetrics) -> Vec<&'static str> {
    let mut names = Vec::new();
    if parsing_has_no_data(&metrics.parsing) {
        names.push("parsing");
    }
    if enrichment_has_no_data(&metrics.enrichment) {
        names.push("enrichment");
    }
    names
}

/// OCSF-class-aware per-source parsing quality score (0..=100).
///
/// Many legitimate OCSF event classes do not carry both `src_endpoint.ip` and
/// `user.name`/`actor.user.name` (for example HTTP access logs carry `src_endpoint.ip` without
/// a user, IAM logs carry `actor.user.name` without always having an IP, and operational/process/
/// Base-Event-0 logs carry structured `class_uid`/`metadata.event_code` + `message` with neither).
/// Averaging all four slots equally capped healthy deployments at ~50/100; instead we weight
/// OCSF classification (`event_type_filled_pct`) and `message` primarily, reward extracted
/// identity/IP entities (`max(src_ip, user)`) when present, and still harshly penalize genuine
/// unparsed passthrough sources (`high_ext_sources` or 0% classified).
fn score_source_parsing(f: &FieldCoverageMetric, is_high_ext: bool) -> f64 {
    let classified = f.event_type_filled_pct.clamp(0.0, 100.0);
    let message = f.message_filled_pct.clamp(0.0, 100.0);
    let entity = f
        .src_ip_filled_pct
        .max(f.user_filled_pct)
        .clamp(0.0, 100.0);
    if is_high_ext {
        // Genuine unparsed / passthrough source: require both classification and entity extraction.
        classified * 0.45 + entity * 0.35 + message * 0.20
    } else if entity > 0.0 {
        (classified * 0.50 + message * 0.25 + entity * 0.25)
            .max(classified * 0.65 + message * 0.25)
    } else {
        // Operational/process/system source naturally lacking both src_ip and user.
        // Scores 90 when 100% classified + 100% message, 25 when raw message-only with 0%
        // classification, and 0 when empty (broken json_generic).
        classified * 0.65 + message * 0.25
    }
}

fn score_parsing(m: &ParsingMetrics) -> i32 {
    // NAN-1643: active ingest-lowercase invariant drift means raw-compare
    // queries are silently missing rows RIGHT NOW — a hard drag on the score
    // regardless of how good field coverage looks, and applied even on the
    // low-volume early return (a single mixed-case lane can predate coverage).
    let invariant_penalty = if m.lowercase_invariant_violations.is_empty() {
        0
    } else {
        30
    };
    if m.field_coverage.is_empty() {
        // `parsing_has_no_data` is this branch with no invariant penalty.
        return (50 - invariant_penalty).clamp(0, 100);
    }
    let high_ext_names: std::collections::HashSet<String> = m
        .high_ext_sources
        .iter()
        .map(|s| s.source_type.to_ascii_lowercase())
        .collect();
    let avg_coverage: f64 = m
        .field_coverage
        .iter()
        .map(|f| {
            let is_high_ext = high_ext_names.contains(&f.source_type.to_ascii_lowercase());
            score_source_parsing(f, is_high_ext)
        })
        .sum::<f64>()
        / m.field_coverage.len() as f64;
    let ext_penalty = (m.high_ext_sources.len() as i32) * 10;
    (avg_coverage.round() as i32 - ext_penalty - invariant_penalty).clamp(0, 100)
}

/// True when GeoIP/ASN fill is near zero (< 5%) and every configured GeoIP/ASN
/// enrichment provider is disabled or has never synced (`never_synced`).
/// Fresh/unconfigured installs should land in the neutral attention band (60)
/// with an informative note rather than screaming "Enrichment is down" (score 0).
fn enrichment_geo_asn_never_synced(m: &EnrichmentMetrics) -> bool {
    if m.geoip_fill_pct >= 5.0 || m.asn_fill_pct >= 5.0 {
        return false;
    }
    let geo_asn_providers: Vec<&EnrichmentProviderStatus> = m
        .providers
        .iter()
        .filter(|p| {
            matches!(
                p.enrichment_type.trim().to_ascii_lowercase().as_str(),
                "geo" | "geoip" | "asn"
            )
        })
        .collect();
    !geo_asn_providers.is_empty()
        && geo_asn_providers.iter().all(|p| {
            !p.enabled
                || p.last_run_status
                    .as_deref()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("never_synced"))
        })
}

/// Informative note when GeoIP / ASN enrichment providers have never synced on
/// a fresh or unconfigured deployment (no outage, no data loss).
pub fn enrichment_never_synced_recommendations(m: &EnrichmentMetrics) -> Vec<Recommendation> {
    if enrichment_has_no_data(m) || !enrichment_geo_asn_never_synced(m) {
        return vec![];
    }
    let names: Vec<String> = m
        .providers
        .iter()
        .filter(|p| {
            matches!(
                p.enrichment_type.trim().to_ascii_lowercase().as_str(),
                "geo" | "geoip" | "asn"
            )
        })
        .map(|p| format!("{} ({})", p.name, p.enrichment_type))
        .collect();
    vec![Recommendation {
        title: "GeoIP / ASN enrichment feed has never synced".to_string(),
        description: format!(
            "GeoIP ({:.0}%) and ASN ({:.0}%) fill are currently low because the configured \
             GeoIP/ASN provider(s) ({}) have never synced or are disabled rather than failing. \
             Configure and sync a GeoIP/ASN feed under Settings → Enrichments when you are ready \
             to populate network geography and ASN context.",
            m.geoip_fill_pct,
            m.asn_fill_pct,
            names.join(", "),
        ),
        priority: "low".to_string(),
    }]
}

fn score_enrichment(m: &EnrichmentMetrics) -> i32 {
    if enrichment_has_no_data(m) {
        // No events yet — don't penalize an empty deployment.
        return 50;
    }
    if enrichment_geo_asn_never_synced(m) {
        // Neutral attention band instead of 0 ("Enrichment is down") when every
        // GeoIP/ASN provider is disabled or has never synced.
        return 60;
    }
    // Score on GeoIP + ASN, the universally-applicable network enrichments,
    // now measured over geo-eligible rows (NAN-1178). Identity enrichment and
    // IOC hit rate are informational, not scoring signals: most deployments
    // never populate a user registry, so weighting identity (the old 0.2)
    // dragged otherwise-healthy enrichment into the Warning band.
    let weighted = m.geoip_fill_pct * 0.6 + m.asn_fill_pct * 0.4;
    weighted.clamp(0.0, 100.0) as i32
}

/// Count noisy rules that actually page (`mode == "alerting"`).
///
/// `live`-mode rules count matches and emit signals by design without paging
/// anyone, so high signal volume must not dock platform health. Legacy stored
/// reports where `mode` is `None` are treated as alerting only when the
/// deployment has alerting rules (or an empty `rules_by_mode`).
fn noisy_alerting_count(m: &DetectionMetrics) -> i32 {
    let has_alerting_rules = m
        .rules_by_mode
        .iter()
        .any(|r| r.mode.eq_ignore_ascii_case("alerting") && r.count > 0);
    m.noisy_rules
        .iter()
        .filter(|r| match r.mode.as_deref() {
            Some(mode) => mode.eq_ignore_ascii_case("alerting"),
            None => has_alerting_rules || m.rules_by_mode.is_empty(),
        })
        .count() as i32
}

fn score_detection(m: &DetectionMetrics) -> i32 {
    if m.total_enabled_rules == 0 {
        return 0;
    }
    let stale_pct = m.stale_rules.len() as f64 / m.total_enabled_rules as f64;
    let stale_penalty = if stale_pct > 0.5 {
        50
    } else if stale_pct > 0.25 {
        25
    } else {
        (stale_pct * 40.0) as i32
    };
    // Cap alerting-rule noise drag at `MAX_NOISE_PENALTY` (15 pts) so volume
    // bursts/incidents prompt tuning without falsely flagging a healthy,
    // non-failing detection engine as broken.
    let noise_penalty = (noisy_alerting_count(m) * 3).min(MAX_NOISE_PENALTY);
    // NAN-4910: windows a rule never evaluated are a coverage hole.
    let gap_penalty = if m.coverage_gaps_7d_total > 0 { 20 } else { 0 };
    // NAN-5424: rules that fail to run or to store matches. NAN-5629: the
    // full penalty only while a rule is failing now; a rule that failed in
    // the last 24h and recovered is a light warning-level drag; rules that
    // only hit `[partial]` per-tick safety caps (ran and matched cleanly)
    // take a minimal tuning drag.
    let failing_penalty = if m.currently_failing_rules_total > 0 {
        30
    } else if all_failing_rules_are_partial_caps_only(m) {
        5
    } else if m.failing_rules_total > 0 {
        10
    } else {
        0
    };
    (100 - stale_penalty - noise_penalty - gap_penalty - failing_penalty).clamp(0, 100)
}

fn score_alerting(m: &AlertingMetrics, d: &DetectionMetrics) -> i32 {
    // Detections-only posture: when no rule is in Alerting mode, zero alerts is
    // correct *by design*. Per the Staging → Live → Alerting lifecycle, Live-mode
    // rules count matches and log signals but never raise alerts. Many
    // deployments run this way deliberately. Flagging it as a pipeline outage
    // (the old behaviour) was a false alarm — NAN-1178.
    let alerting_mode_rules: i64 = d
        .rules_by_mode
        .iter()
        .filter(|r| r.mode.eq_ignore_ascii_case("alerting"))
        .map(|r| r.count)
        .sum();

    if alerting_mode_rules == 0 {
        // Engine actively firing detections, just not wired to alert → healthy.
        // Otherwise nothing is matching either → mild warning, not critical.
        return if d.total_matches_24h > 0 { 90 } else { 70 };
    }

    // At least one rule is in Alerting mode → alerts ARE expected here. Run the
    // health heuristic, including the genuine outage signal.
    let mut score: i32 = 80;

    // Volume signal — alerts stopped despite alerting-mode rules that fired
    // yesterday is a real outage. Now correctly gated on alerting-mode rules.
    if m.total_alerts_24h == 0 && m.total_alerts_prior_24h > 0 {
        score -= 50;
    }

    // MTTA signal: reward fast acks, penalize slow ones.
    if let Some(mtta) = m.mean_mtta_minutes {
        if mtta > 240.0 {
            score -= 20;
        } else if mtta > 60.0 {
            score -= 10;
        } else if mtta < 15.0 {
            score += 10;
        }
    }

    // Webhook delivery health.
    if let Some(success_pct) = m.webhook_success_pct {
        if success_pct < 80.0 {
            score -= 20;
        } else if success_pct < 95.0 {
            score -= 5;
        }
    }

    // No webhooks AND no routing rules = no alerting plumbing.
    if m.active_webhooks == 0 && m.active_routing_rules == 0 {
        score -= 15;
    }

    score.clamp(0, 100)
}

#[cfg(test)]
#[path = "analyzer_dict_memory_tests.rs"]
mod dict_memory_tests;

#[cfg(test)]
#[path = "audit_durability_tests.rs"]
mod audit_durability_tests;
#[cfg(test)]
#[path = "reserved_source_names_tests.rs"]
mod reserved_source_names_tests;
#[cfg(test)]
#[path = "deployment_posture_findings_tests.rs"]
mod deployment_posture_findings_tests;

#[cfg(test)]
#[path = "backup_findings_tests.rs"]
mod backup_findings_tests;

#[cfg(test)]
#[path = "ip_allowlist_findings_tests.rs"]
mod ip_allowlist_findings_tests;

#[cfg(test)]
#[path = "login_guessing_findings_tests.rs"]
mod login_guessing_findings_tests;

#[cfg(test)]
#[path = "analyzer_ingest_watchdog_tests.rs"]
mod ingest_watchdog_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// NAN-617: a fresh install with no operator setup and no events yet
    /// must score 100/healthy with an empty recommendations list. Otherwise
    /// the page yellow-flags every brand-new deployment.
    #[test]
    fn fresh_deployment_returns_100s() {
        let metrics = base_zero_metrics_fixture();
        // No rules, no routing, no webhooks → fresh
        assert_eq!(deployment_state(&metrics), DeploymentState::Fresh);

        let report = fallback_report(&metrics);
        assert_eq!(report.overall_score, 100);
        assert_eq!(report.ingestion_score, 100);
        assert!(report.recommendations.is_empty());
        assert!(
            report.summary.contains("Fresh deployment"),
            "summary should explain the deployment is fresh, not faulty"
        );
    }

    /// NAN-617: a configured tenant (rules / routing / webhooks present)
    /// with zero events for 48h is a critical outage, NOT a healthy idle
    /// deployment. This is the bug the user hit: 4 rules + 2 routing rules
    /// + 0 events scored 100/healthy under NAN-616.
    #[test]
    fn stalled_ingestion_returns_critical() {
        let mut metrics = base_zero_metrics_fixture();
        metrics.detection.total_enabled_rules = 4;
        metrics.alerting.active_routing_rules = 2;
        assert_eq!(deployment_state(&metrics), DeploymentState::Stalled);

        let report = fallback_report(&metrics);
        assert_ne!(
            report.overall_score, 100,
            "stalled ingestion must NOT score 100 — that was the NAN-617 bug"
        );
        assert!(report.overall_score < 50, "stalled ingestion is critical");
        assert_eq!(report.ingestion_score, 0);
        assert!(
            !report.recommendations.is_empty(),
            "stalled ingestion must surface a recommendation, not stay silent"
        );
        let rec = &report.recommendations[0];
        assert_eq!(rec.priority, "critical");
        assert!(
            rec.title.to_lowercase().contains("stalled"),
            "recommendation title must reference stalled ingestion, got: {}",
            rec.title
        );
        assert!(
            report.summary.contains("stalled") || report.summary.contains("Ingestion has stalled"),
            "summary must lead with stalled-ingestion language"
        );
    }

    /// Even a single configured webhook flips fresh → stalled. Don't let
    /// the only-rules-count check sneak past the guard.
    #[test]
    fn webhook_alone_is_enough_to_flip_fresh_to_stalled() {
        let mut metrics = base_zero_metrics_fixture();
        metrics.alerting.active_webhooks = 1;
        assert_eq!(deployment_state(&metrics), DeploymentState::Stalled);
    }

    /// Sanity: when events ARE flowing, neither shortcut fires and the
    /// per-dimension heuristics run. Asserts the early-return doesn't eat
    /// real traffic.
    #[test]
    fn live_deployment_runs_normal_heuristic() {
        let mut metrics = base_zero_metrics_fixture();
        metrics.ingestion.total_events_24h = 100_000;
        metrics.ingestion.total_events_prior_24h = 95_000;
        metrics.enrichment.total_events_24h = 100_000;
        metrics.enrichment.geoip_fill_pct = 80.0;
        metrics.enrichment.asn_fill_pct = 70.0;
        assert_eq!(deployment_state(&metrics), DeploymentState::Live);

        let report = fallback_report(&metrics);
        // Not the shortcut output (no "Fresh" / "stalled" verbiage).
        assert!(!report.summary.contains("Fresh deployment"));
        assert!(!report.summary.contains("stalled"));
    }

    /// If 24h is empty but prior-24h had events, the deployment is in
    /// transition (a real volume drop), not stalled-since-forever — must
    /// fall through to the per-dimension heuristic so the existing volume
    /// scoring catches it.
    #[test]
    fn prior_24h_events_keeps_us_in_live_state() {
        let mut metrics = base_zero_metrics_fixture();
        metrics.ingestion.total_events_prior_24h = 1_000;
        assert_eq!(deployment_state(&metrics), DeploymentState::Live);
    }

    /// Base fixture with everything at zero — tests above tweak fields to
    /// exercise specific deployment_state branches.
    pub(crate) fn base_zero_metrics_fixture() -> CollectedMetrics {
        CollectedMetrics {
            ingestion: IngestionMetrics {
                source_volumes: vec![],
                total_events_24h: 0,
                total_events_prior_24h: 0,
                silent_sources: vec![],
                removed_sources: vec![],
                insert_integrity: Default::default(),
            },
            parsing: ParsingMetrics {
                field_coverage: vec![],
                high_ext_sources: vec![],
                lowercase_invariant_violations: vec![],
            },
            enrichment: EnrichmentMetrics {
                total_events_24h: 0,
                geoip_fill_pct: 0.0,
                asn_fill_pct: 0.0,
                ioc_hit_pct: 0.0,
                identity_fill_pct: 0.0,
                identity_fill_prior_pct: 0.0,
                per_source_coverage: vec![],
                providers: vec![],
            },
            detection: DetectionMetrics {
                total_enabled_rules: 0,
                total_matches_24h: 0,
                rules_by_mode: vec![],
                stale_rules: vec![],
                noisy_rules: vec![],
                alerts_24h_by_severity: vec![],
                coverage_gaps_7d: vec![],
                coverage_gaps_7d_total: 0,
                failing_rules: vec![],
                failing_rules_total: 0,
                currently_failing_rules_total: 0,
                unscheduled_rules: vec![],
                unscheduled_rules_total: 0,
            },
            audit_durability: None,
            reserved_source_names: Default::default(),
            shard_skew: None,
            disk: None,
            alerting: AlertingMetrics {
                total_alerts_24h: 0,
                total_alerts_prior_24h: 0,
                by_status: vec![],
                mean_mtta_minutes: None,
                active_webhooks: 0,
                webhook_deliveries_24h: 0,
                webhook_success_pct: None,
                active_routing_rules: 0,
            },
            collected_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn health_report_source_envelope_unions_known_lanes_but_stays_incomplete() {
        let mut metrics = base_zero_metrics_fixture();
        metrics.ingestion.source_volumes.push(SourceVolumeMetric {
            source_type: " Windows_Event ".to_string(),
            count_24h: 1,
            count_prior_24h: 0,
            change_pct: 100.0,
            baseline: None,
        });
        metrics
            .ingestion
            .silent_sources
            .push("AWS_CloudTrail".to_string());
        metrics.parsing.field_coverage.push(FieldCoverageMetric {
            source_type: "windows_event".to_string(),
            total_events: 1,
            src_ip_filled_pct: 100.0,
            user_filled_pct: 100.0,
            event_type_filled_pct: 100.0,
            message_filled_pct: 100.0,
        });
        metrics
            .enrichment
            .per_source_coverage
            .push(EnrichmentCoverageMetric {
                source_type: "apache".to_string(),
                total_events: 1,
                geoip_pct: 100.0,
                ioc_pct: 0.0,
                identity_pct: 0.0,
            });

        let provenance = metrics.source_provenance();
        assert_eq!(
            provenance.source_types(),
            &[
                "apache".to_string(),
                "aws_cloudtrail".to_string(),
                "windows_event".to_string()
            ]
        );
        // NAN-2222 deliberately KEEPS this assertion. The stamp is honest —
        // detection/alerting totals, fleet enrichment rates, integrity probes,
        // and every generated prose block are still not partition-attributed,
        // so flipping it to `true` would be a real source-scoped fail-open, not
        // a paperwork fix. What was wrong was the READ gate that required this
        // bit for a row to exist at all; completeness now governs only the
        // narrative half of the artifact
        // (`SiemHealthReport::narrative_visible_to`), which is exactly what it
        // describes.
        assert!(
            !provenance.is_complete(),
            "global scores and report prose are not source-partition-attributed yet"
        );
    }

    fn detection_with(alerting_rules: i64, matches: i64) -> DetectionMetrics {
        let mut rules_by_mode = vec![RulesByMode {
            mode: "live".to_string(),
            count: 26,
        }];
        if alerting_rules > 0 {
            rules_by_mode.push(RulesByMode {
                mode: "alerting".to_string(),
                count: alerting_rules,
            });
        }
        DetectionMetrics {
            total_enabled_rules: 26 + alerting_rules,
            total_matches_24h: matches,
            rules_by_mode,
            stale_rules: vec![],
            noisy_rules: vec![],
            alerts_24h_by_severity: vec![],
            coverage_gaps_7d: vec![],
            coverage_gaps_7d_total: 0,
            failing_rules: vec![],
            failing_rules_total: 0,
            currently_failing_rules_total: 0,
            unscheduled_rules: vec![],
            unscheduled_rules_total: 0,
        }
    }

    fn alerting_zeroed() -> AlertingMetrics {
        AlertingMetrics {
            total_alerts_24h: 0,
            total_alerts_prior_24h: 0,
            by_status: vec![],
            mean_mtta_minutes: None,
            active_webhooks: 0,
            webhook_deliveries_24h: 0,
            webhook_success_pct: None,
            active_routing_rules: 0,
        }
    }

    /// NAN-1178: detections-only deployment — Live-mode rules firing thousands
    /// of matches, no rule in Alerting mode, zero alerts. That is correct by
    /// design and must score Healthy, NOT flag an outage.
    #[test]
    fn detections_only_with_matches_is_healthy() {
        let det = detection_with(0, 8_778);
        let score = score_alerting(&alerting_zeroed(), &det);
        assert!(
            score >= 80,
            "detections firing + no alerting-mode rules must be Healthy, got {score}"
        );
    }

    /// NAN-4910: a recorded detection coverage gap is a high-priority finding
    /// and drags the detection score, without an LLM.
    /// NAN-5826: cron-less Live/Alerting scheduled rules are surfaced, not
    /// activated behind the operator's back.
    #[test]
    fn unscheduled_rules_are_a_high_finding() {
        let clean = detection_with(1, 10);
        assert!(unscheduled_rule_recommendations(&clean).is_empty());
        let mut d = detection_with(1, 10);
        d.unscheduled_rules = vec!["legacy_rule".to_string()];
        d.unscheduled_rules_total = 1;
        let recs = unscheduled_rule_recommendations(&d);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].priority, "high");
        assert!(recs[0].title.contains("have no schedule and never run"), "{}", recs[0].title);
        assert!(recs[0].description.contains("legacy_rule"));
    }

    #[test]
    fn detection_coverage_gaps_recommend_and_drag_detection_score() {
        let clean = detection_with(5, 100);
        assert!(coverage_gap_recommendations(&clean).is_empty());
        let mut gapped = detection_with(5, 100);
        gapped.coverage_gaps_7d_total = 2;
        gapped.coverage_gaps_7d = vec![DetectionCoverageGapSummary {
            rule_name: "Brute force".to_string(),
            window_start: chrono::DateTime::parse_from_rfc3339("2026-07-05T03:00:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
            window_end: chrono::DateTime::parse_from_rfc3339("2026-07-05T03:05:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
            recorded_at: chrono::Utc::now(),
            error_message: "Code: 241. DB::Exception: Memory limit (for query) exceeded (MEMORY_LIMIT_EXCEEDED)".to_string(),
        }];
        let recs = coverage_gap_recommendations(&gapped);
        assert_eq!(recs.len(), 1);
        // NAN-5629: a recorded gap is history, a warning.
        assert_eq!(recs[0].priority, "high");
        assert!(recs[0].title.starts_with("2 detection window(s)"), "{}", recs[0].title);
        assert!(recs[0].description.contains("Brute force [2026-07-05 03:00:00Z"));
        assert!(score_detection(&gapped) < score_detection(&clean));
    }

    fn failing_rule(
        name: &str,
        consecutive_failures: i16,
        failing_now: bool,
        last_error: Option<&str>,
    ) -> crate::detection::health::FailingRuleSummary {
        crate::detection::health::FailingRuleSummary {
            rule_id: uuid::Uuid::new_v4(),
            rule_name: name.to_string(),
            consecutive_failures,
            failing_since: None,
            last_error: last_error.map(str::to_string),
            last_error_at: None,
            failing_now,
        }
    }

    /// NAN-5629: the reported box. `unsigned_kernel_driver_load` is listed
    /// (a coverage gap in the last 24h) but ran again: `consecutive_failures:
    /// 0`, `last_error: null`, nothing failing now. That is a warning, never
    /// critical, and it drags the score far less than a rule failing now.
    #[test]
    fn a_recovered_rule_is_a_warning_not_a_critical_failure() {
        let mut recovered = detection_with(5, 100);
        recovered.failing_rules_total = 1;
        recovered.currently_failing_rules_total = 0;
        recovered.failing_rules = vec![failing_rule("unsigned_kernel_driver_load", 0, false, None)];
        // The listing comes from the coverage gap the rule left behind.
        recovered.coverage_gaps_7d_total = 1;
        recovered.coverage_gaps_7d = vec![DetectionCoverageGapSummary {
            rule_name: "unsigned_kernel_driver_load".to_string(),
            window_start: chrono::Utc::now() - chrono::Duration::hours(3),
            window_end: chrono::Utc::now() - chrono::Duration::hours(3) + chrono::Duration::minutes(5),
            recorded_at: chrono::Utc::now() - chrono::Duration::hours(2),
            error_message: "[data] PostgreSQL error (SQLSTATE 22P05)".to_string(),
        }];
        assert_eq!(coverage_gap_recommendations(&recovered)[0].priority, "high");
        let recs = failing_rule_recommendations(&recovered);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].priority, "high", "{}", recs[0].title);
        assert!(recs[0].title.contains("have since recovered"), "{}", recs[0].title);
        assert!(recs[0].description.contains("unsigned_kernel_driver_load (no error recorded)"));

        let mut failing = recovered.clone();
        failing.currently_failing_rules_total = 1;
        failing.failing_rules = vec![
            failing_rule("unsigned_kernel_driver_load", 0, false, None),
            failing_rule("brute_force", 3, true, Some("[data] PostgreSQL error (SQLSTATE 22P05)")),
        ];
        failing.failing_rules_total = 2;
        let recs = failing_rule_recommendations(&failing);
        assert_eq!(recs[0].priority, "critical");
        assert!(recs[0].title.starts_with("1 detection rule(s) are failing"), "{}", recs[0].title);
        // Only the rule failing now is named as the critical cause.
        assert!(recs[0].description.contains("brute_force (3 failed runs in a row"));
        assert!(!recs[0].description.contains("unsigned_kernel_driver_load"));

        // A rule failing only on a pending catch-up retry (no consecutive
        // failures) is still named as the critical cause.
        let mut catchup = recovered.clone();
        catchup.currently_failing_rules_total = 1;
        catchup.failing_rules = vec![failing_rule("slow_rule", 0, true, Some("size limit"))];
        let recs = failing_rule_recommendations(&catchup);
        assert_eq!(recs[0].priority, "critical");
        assert!(recs[0].description.contains("slow_rule (size limit)"), "{}", recs[0].description);

        // Warning band (50..80), not critical: the gap (-20) plus the
        // recovered failure (-10). A rule failing now drags it further.
        let clean = detection_with(5, 100);
        let recovered_score = score_detection(&recovered);
        assert!(recovered_score < score_detection(&clean));
        assert!((50..80).contains(&recovered_score), "{recovered_score}");
        assert!(score_detection(&failing) < recovered_score);
    }

    /// No alerting-mode rules AND nothing matching → mild Warning, not critical.
    #[test]
    fn detections_only_but_quiet_is_warning_not_critical() {
        let det = detection_with(0, 0);
        let score = score_alerting(&alerting_zeroed(), &det);
        assert!(
            (50..80).contains(&score),
            "no alerting rules + no matches should be Warning band, got {score}"
        );
    }

    /// A genuine outage — a rule IS in Alerting mode and alerts fired yesterday
    /// but stopped today — must still be penalized into the critical band.
    #[test]
    fn alerting_mode_rule_gone_silent_is_critical() {
        let det = detection_with(3, 5_000);
        let mut alerting = alerting_zeroed();
        alerting.total_alerts_prior_24h = 40; // fired yesterday, zero today
        let score = score_alerting(&alerting, &det);
        assert!(
            score < 50,
            "alerting-mode rule that went silent must be critical, got {score}"
        );
    }

    /// NAN-1178: enrichment is scored on GeoIP + ASN only; a deployment with
    /// healthy network enrichment but no user-registry (identity 0%) must not
    /// be dragged into the Warning band by the missing identity signal.
    #[test]
    fn enrichment_healthy_geo_asn_scores_healthy_without_identity() {
        let mut m = EnrichmentMetrics {
            total_events_24h: 1_000_000,
            geoip_fill_pct: 95.0,
            asn_fill_pct: 90.0,
            ioc_hit_pct: 0.0,
            identity_fill_pct: 0.0,
            identity_fill_prior_pct: 0.0,
            per_source_coverage: vec![],
            providers: vec![],
        };
        assert!(
            score_enrichment(&m) >= 80,
            "healthy geo+asn must score Healthy regardless of identity"
        );
        // And a real geo gap still drags the score down.
        m.geoip_fill_pct = 10.0;
        m.asn_fill_pct = 10.0;
        assert!(score_enrichment(&m) < 50, "genuinely low geo/asn is still bad");
    }

    /// NAN-1405: a healthy ingestion fixture for the insert-integrity tests —
    /// volumes that would score Healthy without the integrity signals.
    fn healthy_ingestion() -> IngestionMetrics {
        IngestionMetrics {
            source_volumes: vec![SourceVolumeMetric {
                source_type: "windows_event".to_string(),
                count_24h: 1_000_000,
                count_prior_24h: 1_000_000,
                change_pct: 0.0,
                baseline: None,
            }],
            total_events_24h: 1_000_000,
            total_events_prior_24h: 1_000_000,
            silent_sources: vec![],
            removed_sources: vec![],
            insert_integrity: InsertIntegrityMetrics {
                probes_available: true,
                ..Default::default()
            },
        }
    }

    #[test]
    fn failed_logs_dict_forces_critical_ingestion_score() {
        // NAN-1405: a FAILED dict referenced by the logs MATERIALIZED columns
        // is a guaranteed total ingestion halt — must score critical even
        // when the 24h volume windows still look perfectly healthy (Saturn
        // looked "healthy" for 36 hours).
        let mut m = healthy_ingestion();
        m.insert_integrity.failed_logs_dictionaries = vec![FailedDictionary {
            name: "nanosiem.ip_enrichment_dict".to_string(),
            last_exception: "MEMORY_LIMIT_EXCEEDED".to_string(),
        }];
        assert!(
            score_ingestion(&m) < 50,
            "FAILED logs dict must be critical (got {})",
            score_ingestion(&m)
        );
        let recs = insert_integrity_recommendations(&m.insert_integrity);
        assert!(
            recs.iter()
                .any(|r| r.priority == "critical" && r.title.contains("ip_enrichment_dict")),
            "must raise a critical recommendation naming the dict; got {recs:?}"
        );
    }

    #[test]
    fn inserts_without_new_parts_force_critical_ingestion_score() {
        // The exact NAN-1404 correlation: INSERTs keep finishing (ACK layer
        // green) while zero new parts reach disk. NOTE deliberately NOT keyed
        // on written_rows — per-query async entries read written_rows=0 even
        // when healthy (791/795 on a healthy node, verified live).
        let mut m = healthy_ingestion();
        m.insert_integrity.logs_inserts_1h = 452;
        m.insert_integrity.new_parts_1h = 0;
        m.insert_integrity.new_parts_probe_ok = true; // we actually measured 0
        assert!(
            score_ingestion(&m) < 50,
            "inserts-without-parts must be critical (got {})",
            score_ingestion(&m)
        );
        let recs = insert_integrity_recommendations(&m.insert_integrity);
        assert!(
            recs.iter()
                .any(|r| r.priority == "critical" && r.title.contains("ZERO new parts")),
            "must raise a critical inserts-without-parts recommendation; got {recs:?}"
        );

        // NAN-1461: 0 parts because the part_log probe COULDN'T run (missing
        // grant) must NOT alarm — query_log inserts read fine while new_parts
        // defaults to 0. This is the Saturn false positive.
        let mut no_probe = healthy_ingestion();
        no_probe.insert_integrity.logs_inserts_1h = 481;
        no_probe.insert_integrity.new_parts_1h = 0;
        no_probe.insert_integrity.new_parts_probe_ok = false;
        assert!(
            score_ingestion(&no_probe) >= 80,
            "missing part_log probe must not read as data loss (got {})",
            score_ingestion(&no_probe)
        );
        assert!(
            !insert_integrity_recommendations(&no_probe.insert_integrity)
                .iter()
                .any(|r| r.title.contains("ZERO new parts")),
            "must not raise inserts-without-parts when the probe didn't run"
        );

        // ...but a quiet tenant's trickle must NOT page on a thin window.
        let mut quiet = healthy_ingestion();
        quiet.insert_integrity.logs_inserts_1h = 3;
        quiet.insert_integrity.new_parts_1h = 0;
        quiet.insert_integrity.new_parts_probe_ok = true;
        assert!(
            score_ingestion(&quiet) >= 80,
            "below the floor, a thin window is not an alarm"
        );

        // ...and inserts with parts landing is healthy operation.
        let mut healthy = healthy_ingestion();
        healthy.insert_integrity.logs_inserts_1h = 452;
        healthy.insert_integrity.new_parts_1h = 6;
        assert!(
            score_ingestion(&healthy) >= 80,
            "parts landing means storage is receiving data"
        );
    }

    #[test]
    fn secondary_integrity_tells_drag_score_down() {
        // Flush failures + OOM counters: not the hard-critical path, but the
        // score must reflect that the insert path is degrading.
        let mut m = healthy_ingestion();
        m.insert_integrity.async_insert_failures_1h = Some(7);
        m.insert_integrity.memory_limit_errors = 204;
        let score = score_ingestion(&m);
        assert!(
            score < 80,
            "flush failures + OOM must not score Healthy (got {score})"
        );
        let recs = insert_integrity_recommendations(&m.insert_integrity);
        assert!(
            recs.iter().any(|r| r.priority == "critical"
                && r.title.contains("flush failures")),
            "flush failures are confirmed loss — critical; got {recs:?}"
        );
        assert!(
            recs.iter()
                .any(|r| r.priority == "high" && r.title.contains("memory limit")),
            "OOM counter is a high-priority tell; got {recs:?}"
        );
    }

    #[test]
    fn stale_dict_refresh_is_high_priority_not_critical() {
        // NAN-1407: a failing dict-staging refresh degrades ENRICHMENT
        // freshness — rows still land with the last good snapshot (that is
        // the entire point of the staging indirection). It must drag the
        // score and raise a high-priority recommendation, but must NOT trip
        // the hard-critical path reserved for proven data loss.
        let mut m = healthy_ingestion();
        m.insert_integrity.stale_dict_refreshes = vec![StaleDictRefresh {
            view: "ip_enrichment_dict_refresh".to_string(),
            exception: "Code: 241. DB::Exception: MEMORY_LIMIT_EXCEEDED".to_string(),
            last_success_age_secs: 7200,
        }];
        let score = score_ingestion(&m);
        assert!(
            (50..90).contains(&score),
            "stale refresh drags the score without hitting the critical floor (got {score})"
        );
        let recs = insert_integrity_recommendations(&m.insert_integrity);
        let rec = recs
            .iter()
            .find(|r| r.title.contains("ip_enrichment_dict_refresh"))
            .expect("must raise a recommendation naming the stale refresh view");
        assert_eq!(
            rec.priority, "high",
            "staleness is degradation, not loss — never critical"
        );
        assert!(
            rec.description.contains("Ingestion is NOT affected"),
            "the rec must say rows keep landing: {}",
            rec.description
        );
    }

    /// NAN-6012: the no-data marker names exactly the dimensions that got a
    /// neutral score, and a measured dimension (even one scoring 0) is not in it.
    #[test]
    fn no_data_dimensions_mark_neutral_scores_only() {
        let mut m = base_zero_metrics_fixture();
        assert_eq!(no_data_dimensions(&m), vec!["parsing", "enrichment"]);
        assert_eq!(score_parsing(&m.parsing), 50);
        assert_eq!(score_enrichment(&m.enrichment), 50);

        // CT122: the first real json_generic traffic scores parsing 0.
        m.parsing.field_coverage = vec![FieldCoverageMetric {
            source_type: "json_generic".to_string(),
            total_events: 472,
            user_filled_pct: 0.0,
            src_ip_filled_pct: 0.0,
            message_filled_pct: 0.0,
            event_type_filled_pct: 0.0,
        }];
        m.enrichment.total_events_24h = 43;
        assert_eq!(score_parsing(&m.parsing), 0);
        assert!(no_data_dimensions(&m).is_empty());

        // Invariant drift with no coverage is measured, not neutral.
        let mut drift = base_zero_metrics_fixture();
        drift.parsing.lowercase_invariant_violations = vec![LowercaseInvariantViolation {
            column: "src_ip".to_string(),
            violation_count: 3,
        }];
        assert_eq!(score_parsing(&drift.parsing), 20);
        assert_eq!(no_data_dimensions(&drift), vec!["enrichment"]);
    }

    /// NAN-1643: ingest-lowercase invariant drift must drag the parsing score
    /// and raise a high-priority recommendation naming the offending columns
    /// and counts — the consequence (raw-compare queries silently missing
    /// rows) must never depend on an LLM being reachable to surface.
    #[test]
    fn lowercase_invariant_violations_drag_parsing_and_recommend() {
        let clean = ParsingMetrics {
            field_coverage: vec![],
            high_ext_sources: vec![],
            lowercase_invariant_violations: vec![],
        };
        assert!(lowercase_invariant_recommendations(&clean).is_empty());
        let clean_score = score_parsing(&clean);

        let mut drifting = clean.clone();
        drifting.lowercase_invariant_violations = vec![
            LowercaseInvariantViolation {
                column: "src_ip".to_string(),
                violation_count: 1_842,
            },
            LowercaseInvariantViolation {
                column: "user".to_string(),
                violation_count: 12,
            },
        ];
        assert!(
            score_parsing(&drifting) < clean_score,
            "active invariant drift must drag the parsing score"
        );

        let recs = lowercase_invariant_recommendations(&drifting);
        assert_eq!(recs.len(), 1, "one finding covering all columns");
        let rec = &recs[0];
        assert_eq!(
            rec.priority, "high",
            "divergence is degradation, not proven loss — high, not critical"
        );
        assert!(
            rec.title.contains("src_ip") && rec.title.contains("user"),
            "finding must name the offending columns: {}",
            rec.title
        );
        assert!(
            rec.description.contains("1842 rows") && rec.description.contains("12 rows"),
            "finding must carry per-column counts: {}",
            rec.description
        );
        assert!(
            rec.description.to_lowercase().contains("miss"),
            "finding must explain the consequence (raw-compare queries miss rows): {}",
            rec.description
        );

        // ...and it survives into the fallback report on a live deployment.
        let mut metrics = base_zero_metrics_fixture();
        metrics.ingestion.total_events_24h = 100_000;
        metrics.enrichment.total_events_24h = 100_000;
        metrics.parsing = drifting;
        let report = fallback_report(&metrics);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.priority == "high" && r.title.contains("Ingest-lowercase")),
            "invariant finding must survive into the fallback report; got {:?}",
            report.recommendations
        );
    }

    #[test]
    fn healthy_integrity_raises_nothing() {
        let m = healthy_ingestion();
        assert!(score_ingestion(&m) >= 90, "healthy fixture scores healthy");
        assert!(
            insert_integrity_recommendations(&m.insert_integrity).is_empty(),
            "no integrity signals → no recommendations"
        );
        // async_insert_failures_1h == Some(0) (log enabled, zero failures) is
        // healthy, distinct from None (log not enabled).
        let mut with_log = healthy_ingestion();
        with_log.insert_integrity.async_insert_failures_1h = Some(0);
        assert!(insert_integrity_recommendations(&with_log.insert_integrity).is_empty());
    }

    #[test]
    fn critical_insert_integrity_bypasses_fresh_and_stalled_shortcircuits() {
        // NAN-1405: a tenant whose FIRST events all bounced off a FAILED dict
        // has zero stored events and (often) no rules yet — deployment_state
        // calls that Fresh and NAN-617's shortcircuit would report 100/healthy
        // while data is actively being lost. The integrity-critical bypass
        // must route it to the Live scorer instead.
        let mut metrics = base_zero_metrics_fixture();
        metrics.ingestion.insert_integrity = InsertIntegrityMetrics {
            probes_available: true,
            failed_logs_dictionaries: vec![FailedDictionary {
                name: "nanosiem.ip_enrichment_dict".to_string(),
                last_exception: "MEMORY_LIMIT_EXCEEDED".to_string(),
            }],
            ..Default::default()
        };
        let report = fallback_report(&metrics);
        assert!(
            report.ingestion_score < 50,
            "FAILED dict on a zero-event deployment must not report healthy (got {})",
            report.ingestion_score
        );
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.priority == "critical" && r.title.contains("ip_enrichment_dict")),
            "the dict pointer must survive into the report; got {:?}",
            report.recommendations
        );
    }

    #[test]
    fn pre_nan1405_reports_deserialize_without_insert_integrity() {
        // Reports stored before NAN-1405 lack the insert_integrity key — the
        // serde(default) must keep them loadable.
        let old_json = r#"{
            "source_volumes": [],
            "total_events_24h": 5,
            "total_events_prior_24h": 7,
            "silent_sources": []
        }"#;
        let m: IngestionMetrics =
            serde_json::from_str(old_json).expect("pre-NAN-1405 report deserializes");
        assert!(!m.insert_integrity.probes_available);
        assert!(m.insert_integrity.async_insert_failures_1h.is_none());
    }

    #[test]
    fn ws2_score_parsing_is_ocsf_class_aware_and_penalizes_unparsed_passthrough() {
        // 1. Healthy operational/Base-Event-0 source (e.g. nano-platform-api: 0% IP, 0% user,
        //    100% classified, 100% message) must score >= 85 (not 50!).
        let ops_only = ParsingMetrics {
            field_coverage: vec![FieldCoverageMetric {
                source_type: "nano-platform-api".to_string(),
                total_events: 5_000,
                src_ip_filled_pct: 0.0,
                user_filled_pct: 0.0,
                event_type_filled_pct: 100.0,
                message_filled_pct: 100.0,
            }],
            high_ext_sources: vec![],
            lowercase_invariant_violations: vec![],
        };
        assert_eq!(score_parsing(&ops_only), 90);

        // 2. Healthy production mix (operational + HTTP access + CloudTrail) must score >= 90.
        let healthy_mix = ParsingMetrics {
            field_coverage: vec![
                FieldCoverageMetric {
                    source_type: "nano-platform-api".to_string(),
                    total_events: 5_000,
                    src_ip_filled_pct: 15.0,
                    user_filled_pct: 0.0,
                    event_type_filled_pct: 100.0,
                    message_filled_pct: 100.0,
                },
                FieldCoverageMetric {
                    source_type: "nginx".to_string(),
                    total_events: 10_000,
                    src_ip_filled_pct: 100.0,
                    user_filled_pct: 0.0,
                    event_type_filled_pct: 100.0,
                    message_filled_pct: 100.0,
                },
                FieldCoverageMetric {
                    source_type: "aws_cloudtrail".to_string(),
                    total_events: 8_000,
                    src_ip_filled_pct: 95.0,
                    user_filled_pct: 90.0,
                    event_type_filled_pct: 100.0,
                    message_filled_pct: 100.0,
                },
            ],
            high_ext_sources: vec![],
            lowercase_invariant_violations: vec![],
        };
        assert!(
            score_parsing(&healthy_mix) >= 95,
            "healthy OCSF mix must score >= 95, got {}",
            score_parsing(&healthy_mix)
        );

        // 3. Genuinely unparsed passthrough source flagged in high_ext_sources must still score low!
        let unparsed = ParsingMetrics {
            field_coverage: vec![FieldCoverageMetric {
                source_type: "raw_broken_vendor".to_string(),
                total_events: 2_000,
                src_ip_filled_pct: 0.0,
                user_filled_pct: 0.0,
                event_type_filled_pct: 0.0,
                message_filled_pct: 100.0,
            }],
            high_ext_sources: vec![ExtUsageMetric {
                source_type: "raw_broken_vendor".to_string(),
                total_events: 2_000,
                ext_usage_pct: 100.0,
            }],
            lowercase_invariant_violations: vec![],
        };
        assert!(
            score_parsing(&unparsed) <= 15,
            "genuinely unparsed passthrough source must score <= 15, got {}",
            score_parsing(&unparsed)
        );
    }

    #[test]
    fn baseline_aware_fallback_analyzer_catches_stalled_silent_anomalous_drop_and_total_outage() {
        use super::super::source_baseline::compute_source_baseline;

        // 1. Zero events in 48h + no rules/webhooks BUT a multi-day silent source -> Stalled (NOT Fresh).
        let mut stalled_metrics = CollectedMetrics {
            ingestion: IngestionMetrics {
                source_volumes: vec![SourceVolumeMetric {
                    source_type: "gcp_audit".to_string(),
                    count_24h: 0,
                    count_prior_24h: 0,
                    change_pct: 0.0,
                    baseline: Some(compute_source_baseline(
                        0,
                        &[50_000, 50_000, 50_000, 50_000, 50_000, 50_000, 50_000, 50_000, 50_000, 50_000, 50_000, 50_000, 0, 0],
                        14,
                    )),
                }],
                total_events_24h: 0,
                total_events_prior_24h: 0,
                silent_sources: vec!["gcp_audit".to_string()],
                removed_sources: vec![],
                insert_integrity: InsertIntegrityMetrics::default(),
            },
            parsing: ParsingMetrics {
                field_coverage: vec![],
                high_ext_sources: vec![],
                lowercase_invariant_violations: vec![],
            },
            enrichment: EnrichmentMetrics {
                total_events_24h: 0,
                geoip_fill_pct: 0.0,
                asn_fill_pct: 0.0,
                ioc_hit_pct: 0.0,
                identity_fill_pct: 0.0,
                identity_fill_prior_pct: 0.0,
                per_source_coverage: vec![],
                providers: vec![],
            },
            detection: DetectionMetrics::default(),
            alerting: AlertingMetrics {
                total_alerts_24h: 0,
                total_alerts_prior_24h: 0,
                by_status: vec![],
                mean_mtta_minutes: None,
                active_webhooks: 0,
                webhook_deliveries_24h: 0,
                webhook_success_pct: None,
                active_routing_rules: 0,
            },
            audit_durability: None,
            reserved_source_names: ReservedSourceNames::default(),
            shard_skew: None,
            disk: None,
            collected_at: chrono::Utc::now(),
        };
        assert_eq!(deployment_state(&stalled_metrics), DeploymentState::Stalled);
        let stalled = fallback_report(&stalled_metrics);
        assert_eq!(stalled.ingestion_score, 0);
        assert!(stalled.summary.contains("1 previously active source(s) silent"));

        // 2. Non-silent steady source with `anomalous_drop: true` docks `score_ingestion`.
        let drop_baseline = compute_source_baseline(10_000, &[80_000; 14], 14);
        assert!(drop_baseline.anomalous_drop && !drop_baseline.unexpectedly_silent);
        stalled_metrics.ingestion = IngestionMetrics {
            source_volumes: vec![
                SourceVolumeMetric {
                    source_type: "steady_ok".to_string(),
                    count_24h: 200_000,
                    count_prior_24h: 200_000,
                    change_pct: 0.0,
                    baseline: Some(compute_source_baseline(200_000, &[200_000; 14], 14)),
                },
                SourceVolumeMetric {
                    source_type: "steady_dropped".to_string(),
                    count_24h: 10_000,
                    count_prior_24h: 80_000,
                    change_pct: -87.5,
                    baseline: Some(drop_baseline),
                },
            ],
            total_events_24h: 210_000,
            total_events_prior_24h: 280_000,
            silent_sources: vec![],
            removed_sources: vec![],
            insert_integrity: InsertIntegrityMetrics::default(),
        };
        // -10 anomalous_drop, -15 volume_change (-25%) -> 75
        assert_eq!(score_ingestion(&stalled_metrics.ingestion), 75);

        // 3. Low-volume fleet (1,500/day -> 0 total outage) still docks -30 (`volume_change`).
        let low_vol_outage = IngestionMetrics {
            source_volumes: vec![SourceVolumeMetric {
                source_type: "small_a".to_string(),
                count_24h: 0,
                count_prior_24h: 1_500,
                change_pct: -100.0,
                baseline: Some(compute_source_baseline(0, &[1_500; 14], 14)),
            }],
            total_events_24h: 0,
            total_events_prior_24h: 1_500,
            silent_sources: vec![],
            removed_sources: vec![],
            insert_integrity: InsertIntegrityMetrics::default(),
        };
        assert_eq!(score_ingestion(&low_vol_outage), 70);
    }

    #[test]
    fn detection_noise_ignores_live_rules_caps_alerting_penalty_and_distinguishes_partial_caps() {
        let mk_noisy = |name: &str, matches: i64, mode: Option<&str>| NoisyRule {
            rule_name: name.to_string(),
            matches_24h: matches,
            severity: "high".to_string(),
            mode: mode.map(str::to_string),
        };

        // 1. Live (signal-only) noisy rules must NEVER penalize detection_score.
        let mut live_only = detection_with(5, 200_000);
        live_only.noisy_rules = (0..10)
            .map(|i| mk_noisy(&format!("live_sig_{i}"), 50_000, Some("live")))
            .collect();
        assert_eq!(score_detection(&live_only), 100);

        // 2. Alerting noisy rules scale gently (-3/rule) and cap at MAX_NOISE_PENALTY (-15).
        let mut two_alerting = detection_with(10, 50_000);
        two_alerting.noisy_rules = vec![
            mk_noisy("alert_a", 5_000, Some("alerting")),
            mk_noisy("alert_b", 2_000, Some("alerting")),
        ];
        assert_eq!(score_detection(&two_alerting), 94);

        let mut ten_alerting = detection_with(20, 500_000);
        ten_alerting.noisy_rules = (0..10)
            .map(|i| mk_noisy(&format!("alert_{i}"), 20_000, Some("alerting")))
            .collect();
        assert_eq!(score_detection(&ten_alerting), 100 - MAX_NOISE_PENALTY);

        // 3. Legacy stored reports with `mode: None` deserialize cleanly; ignored on
        //    detections-only deployments (0 alerting rules) and scored when alerting exists.
        let legacy_json = r#"{"rule_name":"old_rule","matches_24h":3000,"severity":"medium"}"#;
        let legacy_rule: NoisyRule = serde_json::from_str(legacy_json).expect("legacy NoisyRule");
        assert!(legacy_rule.mode.is_none());
        let mut det_only_legacy = detection_with(0, 3_000);
        det_only_legacy.total_enabled_rules = 5;
        det_only_legacy.noisy_rules = vec![legacy_rule.clone()];
        assert_eq!(score_detection(&det_only_legacy), 100);
        let mut alerting_legacy = detection_with(5, 3_000);
        alerting_legacy.noisy_rules = vec![legacy_rule];
        assert_eq!(score_detection(&alerting_legacy), 97);

        // 4. `[partial]` per-tick safety caps dock -5 and emit a `medium` tuning recommendation,
        //    never a `high` "failed to run" alert — while truncated totals fail safe to -10/high.
        let mut partial_only = detection_with(31, 797_000);
        partial_only.total_enabled_rules = 146;
        partial_only.stale_rules = (0..6)
            .map(|i| StaleRule {
                rule_name: format!("stale_{i}"),
                last_matched: None,
                days_since_match: 999,
            })
            .collect();
        partial_only.noisy_rules = (0..6)
            .map(|i| mk_noisy(&format!("live_{i}"), 30_000, Some("live")))
            .chain((0..5).map(|i| mk_noisy(&format!("alert_{i}"), 20_000, Some("alerting"))))
            .collect();
        partial_only.failing_rules = (0..5)
            .map(|i| {
                failing_rule(
                    &format!("cap_rule_{i}"),
                    0,
                    false,
                    Some("[partial] rule hit post-pipeline scan cap (50,000 rows)"),
                )
            })
            .collect();
        partial_only.failing_rules_total = 5;
        partial_only.currently_failing_rules_total = 0;

        // Exact `path.nano.rs` profile: 100 - 1 (stale) - 15 (capped alerting noise) - 5 (partial caps) = 79
        assert_eq!(score_detection(&partial_only), 79);
        let recs = failing_rule_recommendations(&partial_only);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].priority, "medium");
        assert!(recs[0].title.contains("safety caps"), "{}", recs[0].title);

        // Truncated list (`failing_rules_total > failing_rules.len()`): fail safe to -10 / high.
        let mut truncated = partial_only.clone();
        truncated.failing_rules_total = 25;
        assert_eq!(score_detection(&truncated), 74);
        assert_eq!(failing_rule_recommendations(&truncated)[0].priority, "high");

        // Mixed `[partial]` + real recovered error: stays -10 / high and surfaces real error first.
        let mut mixed = partial_only;
        mixed.failing_rules.push(failing_rule(
            "real_pg_error",
            0,
            false,
            Some("[data] SQLSTATE 22P05"),
        ));
        mixed.failing_rules_total = 6;
        assert_eq!(score_detection(&mixed), 74);
        let mixed_recs = failing_rule_recommendations(&mixed);
        assert_eq!(mixed_recs[0].priority, "high");
        assert!(mixed_recs[0].description.contains("real_pg_error"));
        assert!(!mixed_recs[0].description.contains("cap_rule_0"));

        // Incomplete-coverage notices, prevalence-rescue drops, and active `failing_since`
        // must NOT downgrade to `is_partial_cap_only`.
        assert!(!is_partial_cap_only(&failing_rule(
            "cov_incomplete",
            0,
            false,
            Some("[partial] DETECTION COVERAGE INCOMPLETE: 412,000 events exceeded budget"),
        )));
        assert!(!is_partial_cap_only(&failing_rule(
            "prev_drop",
            0,
            false,
            Some("[partial] prevalence rescue left out 3 dict-blind artifact(s)"),
        )));
        let mut with_failing_since = failing_rule(
            "still_marked_failing",
            0,
            false,
            Some("[partial] rule hit post-pipeline scan cap (50,000 rows)"),
        );
        with_failing_since.failing_since = Some(chrono::Utc::now());
        assert!(!is_partial_cap_only(&with_failing_since));
    }

    #[test]
    fn enrichment_never_synced_providers_score_attention_not_down() {
        let mut metrics = base_zero_metrics_fixture();
        metrics.ingestion.total_events_24h = 5_000;
        metrics.enrichment.total_events_24h = 5_000;
        metrics.enrichment.geoip_fill_pct = 0.0;
        metrics.enrichment.asn_fill_pct = 0.0;
        metrics.enrichment.providers = vec![
            EnrichmentProviderStatus {
                name: "IPinfo Lite".to_string(),
                enrichment_type: "geo".to_string(),
                enabled: true,
                last_run_status: Some("never_synced".to_string()),
            },
            EnrichmentProviderStatus {
                name: "IPinfo ASN".to_string(),
                enrichment_type: "asn".to_string(),
                enabled: false,
                last_run_status: Some("failed".to_string()),
            },
            // Non-geo/asn provider (e.g. IOC feed) does not interfere with geo/asn check.
            EnrichmentProviderStatus {
                name: "ThreatFox".to_string(),
                enrichment_type: "ioc".to_string(),
                enabled: true,
                last_run_status: Some("success".to_string()),
            },
        ];

        assert_eq!(score_enrichment(&metrics.enrichment), 60);
        let report = fallback_report(&metrics);
        assert_eq!(report.enrichment_score, 60);
        let rec = report
            .recommendations
            .iter()
            .find(|r| r.title.contains("GeoIP / ASN enrichment feed has never synced"))
            .expect("expected informative never_synced recommendation");
        assert_eq!(rec.priority, "low");
        assert!(rec.description.contains("IPinfo Lite"));
    }

    #[test]
    fn enrichment_synced_or_failing_geo_provider_at_zero_still_scores_zero() {
        let mut metrics = base_zero_metrics_fixture();
        metrics.ingestion.total_events_24h = 5_000;
        metrics.enrichment.total_events_24h = 5_000;
        metrics.enrichment.geoip_fill_pct = 0.0;
        metrics.enrichment.asn_fill_pct = 0.0;
        metrics.enrichment.providers = vec![EnrichmentProviderStatus {
            name: "IPinfo Lite".to_string(),
            enrichment_type: "geo".to_string(),
            enabled: true,
            last_run_status: Some("success".to_string()),
        }];
        assert_eq!(score_enrichment(&metrics.enrichment), 0);
        assert!(enrichment_never_synced_recommendations(&metrics.enrichment).is_empty());

        metrics.enrichment.providers[0].last_run_status = Some("error".to_string());
        assert_eq!(score_enrichment(&metrics.enrichment), 0);
        assert!(enrichment_never_synced_recommendations(&metrics.enrichment).is_empty());
    }
}

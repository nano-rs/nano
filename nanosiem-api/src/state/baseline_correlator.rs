// SPDX-License-Identifier: AGPL-3.0-or-later

//! Leader-only scheduled Episode Correlator worker (`2.7.3-rc.1` WS-D).
//!
//! Reads materialized single-source behavioral deviations (`dataset="deviations"`,
//! `class_uid = 2099`) from `nano/spool` via [`SearchService`], correlates them
//! through [`EpisodeCorrelator`] (non-transitive original-anchor matching,
//! rolling multi-day hub-degree defense, unconditional `DimScope::Actor`
//! self-merge, max 32 exemplar UIDs, max 16,384 open episodes), evaluates the
//! 5 deterministic server-verified benign checks, and upserts compact episode
//! metadata + `exemplar_event_uids` into PostgreSQL `baseline_episodes`
//! (**ZERO raw log copies / PII payloads persisted in Postgres**).
//!
//! Uses per-source watermarks (`baseline_correlator_watermarks`) with a
//! **30-minute late-arrival overlap buffer** (`LATE_ARRIVAL_OVERLAP_SECS`) to
//! absorb CloudTrail / pull-connector ingest lag idempotently.
//!
//! Strictly `nano/spool`-only: cleanly parks on legacy ClickHouse deployments.

use futures::stream::{self, StreamExt};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, TimeZone, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use nanosiem_core::auth::{ScopeSet, INVALID_TENANT_SENTINEL, UNRESOLVED_SOURCE_SENTINEL};
use nanosiem_core::behavior::episodes::{
    evaluate_server_benign_checks_for_measurements, is_privileged_or_sensitive_measurement,
    FusedRuleSignal, MAX_FUSED_SIGNALS_PER_EPISODE,
};
use nanosiem_core::behavior::{
    analyze_edr_process_chain, analyze_web_ssrf_callbacks, attribute_web_front_door,
    canonicalize_hostname_shape, derive_subject_cohort, format_behavior_scope_token,
    format_npl_quoted_literal, is_privileged_or_sensitive_relation, match_prior_ruling_behaviors,
    normalize_privileged_group_name, AnchorKey, BaselineMeasurementRecord, BenignCheckInputs,
    CorrelatedEpisode, DeviationInput, EdrBreachKind, EdrDnsQueryEvent, EdrOutboundNetEvent,
    EdrProcessEvent, EpisodeCorrelator, FrontDoorAttribution, FrontDoorStatus, LbHopEvent,
    WebFrontDoorEvent, DEFAULT_HUB_DEGREE_THRESHOLD, LATE_ARRIVAL_OVERLAP_SECS, MAX_OPEN_EPISODES,
};
use nanosiem_core::db::pg_text::{pg_safe_json, pg_safe_str, pg_safe_strings};
use nanosiem_core::db::DualPool;
use nanosiem_core::nanostore_control_plane::{
    is_undefined_column_error, is_undefined_table_error,
};
use nanosiem_core::risk::signal_emit::{
    apply_entity_risk_to_baseline_episode, build_baseline_risk_signal_spec,
    lookup_live_entity_risk_context, BaselineEpisodeRiskInput,
    RISK_SHADOW_PROMOTE_MIN_SURPRISE_BITS,
};
use nanosiem_core::search::external_executor::with_gdpr_tenant;
use nanosiem_core::search::{SearchRequest, TimeRangeInput};
use nanosiem_search::nano_ocsf::backend::NanoMetadataSnapshot;
use nanosiem_search::NanoOcsfBackend;

use super::AppState;

/// Canonical sentinel UUID reserved for AI-authored rows (never counted as human
/// rulings). Matches `nanosiem_core::hunts::case_seed::SYSTEM_AI_USER_ID` and
/// `nanosiem_enterprise::cases::service::SYSTEM_AI_USER_ID` (verified in tests).
const SYSTEM_AI_USER_ID: Uuid = uuid::uuid!("00000000-0000-0000-0000-000000000099");

const CORRELATOR_POLL_SECS: u64 = 60;
const INITIAL_LOOKBACK_SECS: i64 = 2 * 3600;
const MAX_DEVIATIONS_PER_POLL: usize = 5_000;
const MAX_PAGES_PER_TICK: usize = 4;
const MAX_BACKLOG_OVERLAP_PAGES: usize = 2;
const MAX_PEER_ROLLOUT_CHECKS_PER_EPISODE: usize = 3;
const MAX_ENRICHED_EPISODES_PER_PAGE: usize = 48;
const EPISODE_PERSIST_CONCURRENCY: usize = 8;

/// OCSF `class_uid` for materialized `dataset="deviations"` segments in `nano/spool`.
const DEVIATION_CLASS_UID: u32 = 2099;

/// Bounded safety overlap (5 minutes) ALWAYS preserved even in backlog catch-up mode
/// so rows published slightly out-of-order across ingest nodes or concurrent flushes
/// behind the forward backlog cursor are NEVER skipped!
pub(crate) const BACKLOG_SAFETY_OVERLAP_SECS: i64 = 5 * 60;

/// Maximum `(ingest_time_ms, tenant_id, deviation_uid)` keys held in the in-memory
/// correlator deduplication cache (~6 MiB worst-case ceiling).
const MAX_SEEN_DEVIATION_KEYS: usize = 100_000;

/// Reserved legacy global tenant key in `baseline_correlator_watermarks` (kept for
/// N-1 / single-tenant upgrade compatibility; new cursors are stored per-tenant under
/// `(tenant_id, CORRELATOR_BACKLOG_SOURCE)`).
const CORRELATOR_BACKLOG_TENANT: &str = "__global__";
const CORRELATOR_BACKLOG_SOURCE: &str = "__correlator_scan_cursor__";

/// Sources whose watermark lags more than 1 hour behind the active frontier are
/// decoupled from the global scan and caught up independently per-source so one
/// sparse/quiet source (e.g. silent for 20 hours) can NEVER pin busy sources!
const SPARSE_SOURCE_LAG_SECS: i64 = 3600;
const MAX_LAGGING_SOURCES_PER_TICK: usize = 8;

/// Wide event-time envelope (days) passed in `SearchRequest.time_range` while filtering
/// strictly by monotonic `ingest_time_ms` in nPL, so late-arriving deviations from delayed
/// connectors (CloudTrail, Okta polling, batch uploads >30m or even days late) are NEVER
/// pruned out by `event_time_ms` segment pruning!
const LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS: i64 = 7;

/// Bounded 90-day Postgres retention sweep cadence (once per hour, 500 rows/batch).
const RETENTION_SWEEP_INTERVAL_SECS: i64 = 3600;
const RETENTION_BATCH_LIMIT: i64 = 500;

/// Tier-0 crown-jewel & cohort registry cache TTL (5 minutes), error retry backoff (30s),
/// global entry cap, and per-tenant priority cap so cohort tags never crowd out Tier-0 assets.
const TIER0_CACHE_TTL_SECS: i64 = 5 * 60;
const TIER0_CACHE_RETRY_BACKOFF_SECS: i64 = 30;
const TIER0_CACHE_MAX_ENTRIES: usize = 10_000;
const TIER0_PER_TENANT_TAG_CAP: usize = 2_000;
#[cfg(feature = "enterprise")]
const TIER0_WATCHLIST_MEMBER_LIMIT: usize = 2_000;
#[cfg(feature = "enterprise")]
const DEDICATED_WATCHLIST_TENANT_UUID: &str = "00000000-0000-0000-0000-000000000100";

/// Tier-0 priority query on `baseline_entity_tags`: loads ONLY `tier = 'tier0'` rows FIRST
/// with a per-tenant `ROW_NUMBER()` cap and `ORDER BY rn ASC` round-robin interleaving so
/// cohort-only tags (and noisy tenants) can NEVER crowd out Tier-0 crown jewels!
pub(crate) const TIER0_ENTITY_TAGS_SQL: &str = "\
    SELECT tenant_id, entity_kind, entity_value, tier, cohort \
      FROM ( \
          SELECT tenant_id, entity_kind, entity_value, tier, cohort, \
                 ROW_NUMBER() OVER ( \
                     PARTITION BY tenant_id \
                     ORDER BY updated_at DESC, id ASC \
                 ) AS rn \
            FROM baseline_entity_tags \
           WHERE tier = 'tier0' \
      ) sub \
     WHERE rn <= $1 \
     ORDER BY rn ASC, tenant_id ASC \
     LIMIT $2";

/// Secondary query on `baseline_entity_tags`: loads `tier1` and cohort-only tags strictly
/// AFTER all Tier-0 sources with per-tenant `ROW_NUMBER()` fairness and `tier1` priority.
pub(crate) const TIER1_COHORT_ENTITY_TAGS_SQL: &str = "\
    SELECT tenant_id, entity_kind, entity_value, tier, cohort \
      FROM ( \
          SELECT tenant_id, entity_kind, entity_value, tier, cohort, \
                 CASE tier WHEN 'tier1' THEN 0 ELSE 1 END AS prio, \
                 ROW_NUMBER() OVER ( \
                     PARTITION BY tenant_id \
                     ORDER BY CASE tier WHEN 'tier1' THEN 0 ELSE 1 END ASC, updated_at DESC, id ASC \
                 ) AS rn \
            FROM baseline_entity_tags \
           WHERE tier = 'tier1' \
              OR (tier <> 'tier0' AND cohort IS NOT NULL AND btrim(cohort) <> '') \
      ) sub \
     WHERE rn <= $1 \
     ORDER BY prio ASC, rn ASC, tenant_id ASC \
     LIMIT $2";

/// Rolling 24h noisy-subject throttling bounds (capped at 8,192 keys).
const MAX_NOISY_SUBJECT_KEYS: usize = 8_192;
const NOISY_SUBJECT_WINDOW_SECS: i64 = 24 * 3600;
const NOISY_SUBJECT_OPEN_THRESHOLD: usize = 6;
const NOISY_SUBJECT_DAMPING_FACTOR: f64 = 0.5;

/// Bounded weak-signal detection fusion search parameters (`class_uid = 2004`, `severity_id <= 3`).
const WEAK_SIGNAL_FUSION_TIMEOUT_SECS: u64 = 4;
const WEAK_SIGNAL_FUSION_LIMIT: usize = 20;
const MAX_FUSED_EXEMPLAR_UIDS: usize = 4;

/// Upsert SQL for `baseline_episodes`:
/// - Guards the `ON CONFLICT (tenant_id, fingerprint) DO UPDATE` with a strict `WHERE`
///   change predicate so an identical/duplicate re-upsert (from overlap re-scans or
///   post-restart cold-cache replays with no new deviation/measurement/escalation) is a
///   true Postgres no-op — ZERO spurious `revision` bumps and ZERO `triaged_at` resets!
/// - Increments `revision = baseline_episodes.revision + 1` whenever a real change lands
///   so optimistic concurrency in triage detects mid-triage merges cleanly.
/// - Re-opens `status = 'open'` and clears `triaged_at = NULL` from
///   `('dismissed', 'resolved', 'annotated')` AND from already-triaged `open` episodes
///   (`status = 'open' AND triaged_at IS NOT NULL`) whenever a qualifying new deviation
///   merges (raises `privileged`, adds a new family or relation, adds a new
///   `(relation, object)` measurement pair, raises `max_surprise_bits` by >= 4.0, crosses
///   the 8.0 surprise escalation bar on a triaged `open` episode, or attaches front-door
///   attribution).
/// - Merges `baseline_episodes.measurements_json` and `EXCLUDED.measurements_json`
///   deduplicated by `deviationUid`, ordered by `(privileged DESC, surpriseBits DESC)`,
///   capped at 64 so API restarts never drop new high-surprise measurements.
pub(crate) const UPSERT_BASELINE_EPISODE_SQL: &str = "\
    INSERT INTO baseline_episodes ( \
         id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
         families, relations, deviation_count, max_surprise_bits, priority_score, \
         coverage, active_days, shadow, privileged, status, origin_source_types, \
         exemplar_event_uids, first_seen, last_seen, measurements_json, benign_checks_json, \
         baseline_version, front_door_attribution_json, fused_signals_json, asset_tier, \
         entity_cohort, updated_at \
     ) VALUES ( \
         $1, $2, $3, $4, $5, $6, \
         $7, $8, $9, $10, $11, \
         $12, $13, $14, $15, 'open', $16, \
         $17, $18, $19, $20, $21, \
         $22, $23, $24, $25, \
         $26, NOW() \
     ) \
     ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET \
         title = EXCLUDED.title, \
         families = ARRAY(SELECT DISTINCT x FROM unnest(baseline_episodes.families || EXCLUDED.families) AS x ORDER BY x), \
         relations = ARRAY(SELECT DISTINCT x FROM unnest(baseline_episodes.relations || EXCLUDED.relations) AS x ORDER BY x), \
         deviation_count = GREATEST( \
             baseline_episodes.deviation_count + ( \
                 SELECT COUNT(*)::int \
                   FROM jsonb_array_elements( \
                       CASE \
                           WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                           THEN EXCLUDED.measurements_json \
                           ELSE '[]'::jsonb \
                       END \
                   ) AS nm \
                  WHERE NOT EXISTS ( \
                      SELECT 1 \
                        FROM jsonb_array_elements( \
                            CASE \
                                WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                THEN baseline_episodes.measurements_json \
                                ELSE '[]'::jsonb \
                            END \
                        ) AS om \
                       WHERE COALESCE(om->>'deviationUid', om::text) = COALESCE(nm->>'deviationUid', nm::text) \
                  ) \
                    AND ( \
                        jsonb_array_length( \
                            CASE \
                                WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                THEN baseline_episodes.measurements_json \
                                ELSE '[]'::jsonb \
                            END \
                        ) < 64 \
                        OR COALESCE((nm->>'privileged')::boolean, false) \
                        OR COALESCE((nm->>'surpriseBits')::double precision, 0.0) > COALESCE( \
                            ( \
                                SELECT MIN(COALESCE((om2->>'surpriseBits')::double precision, 0.0)) \
                                  FROM jsonb_array_elements( \
                                      CASE \
                                          WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                          THEN baseline_episodes.measurements_json \
                                          ELSE '[]'::jsonb \
                                      END \
                                  ) AS om2 \
                            ), \
                            0.0 \
                        ) \
                    ) \
             ), \
             EXCLUDED.deviation_count \
         ), \
         max_surprise_bits = GREATEST(baseline_episodes.max_surprise_bits, EXCLUDED.max_surprise_bits), \
         priority_score = GREATEST(baseline_episodes.priority_score, EXCLUDED.priority_score), \
         coverage = CASE WHEN EXCLUDED.active_days >= baseline_episodes.active_days THEN EXCLUDED.coverage ELSE baseline_episodes.coverage END, \
         active_days = GREATEST(baseline_episodes.active_days, EXCLUDED.active_days), \
         shadow = baseline_episodes.shadow AND EXCLUDED.shadow, \
         privileged = baseline_episodes.privileged OR EXCLUDED.privileged, \
         revision = baseline_episodes.revision + 1, \
         status = CASE \
             WHEN ( \
                 baseline_episodes.status IN ('dismissed', 'resolved', 'annotated') \
                 OR (baseline_episodes.status = 'open' AND baseline_episodes.triaged_at IS NOT NULL) \
             ) \
              AND ( \
                  (NOT baseline_episodes.privileged AND EXCLUDED.privileged) \
                  OR NOT (EXCLUDED.families <@ baseline_episodes.families) \
                  OR NOT (EXCLUDED.relations <@ baseline_episodes.relations) \
                  OR EXCLUDED.max_surprise_bits >= baseline_episodes.max_surprise_bits + 4.0 \
                  OR ( \
                      baseline_episodes.status = 'open' \
                      AND baseline_episodes.triaged_at IS NOT NULL \
                      AND baseline_episodes.max_surprise_bits < 8.0 \
                      AND EXCLUDED.max_surprise_bits >= 8.0 \
                  ) \
                  OR ( \
                      baseline_episodes.front_door_attribution_json IS NULL \
                      AND EXCLUDED.front_door_attribution_json IS NOT NULL \
                  ) \
                  OR EXISTS ( \
                      SELECT 1 \
                        FROM jsonb_array_elements( \
                            CASE \
                                WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                                THEN EXCLUDED.measurements_json \
                                ELSE '[]'::jsonb \
                            END \
                        ) AS nm \
                       WHERE COALESCE(btrim(nm->>'object'), '') <> '' \
                         AND NOT EXISTS ( \
                             SELECT 1 \
                               FROM jsonb_array_elements( \
                                   CASE \
                                       WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                       THEN baseline_episodes.measurements_json \
                                       ELSE '[]'::jsonb \
                                   END \
                               ) AS om \
                              WHERE lower(btrim(COALESCE(om->>'relation', ''))) = lower(btrim(COALESCE(nm->>'relation', ''))) \
                                AND lower(btrim(COALESCE(om->>'object', ''))) = lower(btrim(COALESCE(nm->>'object', ''))) \
                         ) \
                  ) \
              ) \
             THEN 'open' \
             ELSE baseline_episodes.status \
         END, \
         triaged_at = CASE \
             WHEN ( \
                 baseline_episodes.status IN ('dismissed', 'resolved', 'annotated') \
                 OR (baseline_episodes.status = 'open' AND baseline_episodes.triaged_at IS NOT NULL) \
             ) \
              AND ( \
                  (NOT baseline_episodes.privileged AND EXCLUDED.privileged) \
                  OR NOT (EXCLUDED.families <@ baseline_episodes.families) \
                  OR NOT (EXCLUDED.relations <@ baseline_episodes.relations) \
                  OR EXCLUDED.max_surprise_bits >= baseline_episodes.max_surprise_bits + 4.0 \
                  OR ( \
                      baseline_episodes.status = 'open' \
                      AND baseline_episodes.triaged_at IS NOT NULL \
                      AND baseline_episodes.max_surprise_bits < 8.0 \
                      AND EXCLUDED.max_surprise_bits >= 8.0 \
                  ) \
                  OR ( \
                      baseline_episodes.front_door_attribution_json IS NULL \
                      AND EXCLUDED.front_door_attribution_json IS NOT NULL \
                  ) \
                  OR EXISTS ( \
                      SELECT 1 \
                        FROM jsonb_array_elements( \
                            CASE \
                                WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                                THEN EXCLUDED.measurements_json \
                                ELSE '[]'::jsonb \
                            END \
                        ) AS nm \
                       WHERE COALESCE(btrim(nm->>'object'), '') <> '' \
                         AND NOT EXISTS ( \
                             SELECT 1 \
                               FROM jsonb_array_elements( \
                                   CASE \
                                       WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                       THEN baseline_episodes.measurements_json \
                                       ELSE '[]'::jsonb \
                                   END \
                               ) AS om \
                              WHERE lower(btrim(COALESCE(om->>'relation', ''))) = lower(btrim(COALESCE(nm->>'relation', ''))) \
                                AND lower(btrim(COALESCE(om->>'object', ''))) = lower(btrim(COALESCE(nm->>'object', ''))) \
                         ) \
                  ) \
              ) \
             THEN NULL \
             ELSE baseline_episodes.triaged_at \
         END, \
         origin_source_types = ARRAY(SELECT DISTINCT x FROM unnest(baseline_episodes.origin_source_types || EXCLUDED.origin_source_types) AS x ORDER BY x), \
         exemplar_event_uids = (ARRAY(SELECT DISTINCT x FROM unnest(baseline_episodes.exemplar_event_uids || EXCLUDED.exemplar_event_uids) AS x))[1:32], \
         first_seen = LEAST(baseline_episodes.first_seen, EXCLUDED.first_seen), \
         last_seen = GREATEST(baseline_episodes.last_seen, EXCLUDED.last_seen), \
         measurements_json = COALESCE( \
             ( \
                 SELECT jsonb_agg(m ORDER BY m_priv DESC, m_surprise DESC) \
                   FROM ( \
                       SELECT m, m_priv, m_surprise \
                         FROM ( \
                             SELECT DISTINCT ON (COALESCE(elem->>'deviationUid', elem::text)) \
                                    elem AS m, \
                                    (COALESCE((elem->>'privileged')::boolean, false) \
                                     OR COALESCE((elem->>'privilegedBudget30d')::int, 0) > 0 \
                                     OR COALESCE(elem->>'relation', '') LIKE 'cloud.principal%' \
                                     OR COALESCE(elem->>'relation', '') LIKE 'cloud.privileged%' \
                                     OR COALESCE(elem->>'relation', '') LIKE 'iam.%' \
                                     OR COALESCE(elem->>'relation', '') LIKE 'auth.user_mfa%' \
                                     OR COALESCE(elem->>'relation', '') LIKE 'dns.host_rare_query_type%' \
                                     OR COALESCE(elem->>'relation', '') LIKE '%.privileged%' \
                                     OR COALESCE(elem->>'relation', '') LIKE '%.priv_%' \
                                     OR COALESCE(elem->>'relation', '') LIKE '%.iam_%' \
                                     OR COALESCE(elem->>'relation', '') LIKE '%_denied') AS m_priv, \
                                    COALESCE((elem->>'surpriseBits')::double precision, 0.0) AS m_surprise \
                               FROM jsonb_array_elements( \
                                   CASE \
                                       WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                       THEN baseline_episodes.measurements_json \
                                       ELSE '[]'::jsonb \
                                   END \
                                   || \
                                   CASE \
                                       WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                                       THEN EXCLUDED.measurements_json \
                                       ELSE '[]'::jsonb \
                                   END \
                               ) AS elem \
                              ORDER BY COALESCE(elem->>'deviationUid', elem::text), \
                                       (COALESCE((elem->>'privileged')::boolean, false) \
                                        OR COALESCE((elem->>'privilegedBudget30d')::int, 0) > 0 \
                                        OR COALESCE(elem->>'relation', '') LIKE 'cloud.principal%' \
                                        OR COALESCE(elem->>'relation', '') LIKE 'cloud.privileged%' \
                                        OR COALESCE(elem->>'relation', '') LIKE 'iam.%' \
                                        OR COALESCE(elem->>'relation', '') LIKE 'auth.user_mfa%' \
                                        OR COALESCE(elem->>'relation', '') LIKE 'dns.host_rare_query_type%' \
                                        OR COALESCE(elem->>'relation', '') LIKE '%.privileged%' \
                                        OR COALESCE(elem->>'relation', '') LIKE '%.priv_%' \
                                        OR COALESCE(elem->>'relation', '') LIKE '%.iam_%' \
                                        OR COALESCE(elem->>'relation', '') LIKE '%_denied') DESC, \
                                       COALESCE((elem->>'surpriseBits')::double precision, 0.0) DESC \
                         ) deduped \
                        ORDER BY m_priv DESC, m_surprise DESC \
                        LIMIT 64 \
                   ) top64 \
             ), \
             '[]'::jsonb \
         ), \
         benign_checks_json = EXCLUDED.benign_checks_json, \
         front_door_attribution_json = COALESCE(EXCLUDED.front_door_attribution_json, baseline_episodes.front_door_attribution_json), \
         fused_signals_json = COALESCE( \
             ( \
                 SELECT jsonb_agg(sig) \
                   FROM ( \
                       SELECT DISTINCT ON (COALESCE(NULLIF(btrim(elem->>'ruleId'), ''), NULLIF(btrim(elem->>'ruleName'), ''), elem::text)) \
                              elem AS sig \
                         FROM jsonb_array_elements( \
                             CASE \
                                 WHEN jsonb_typeof(baseline_episodes.fused_signals_json) = 'array' \
                                 THEN baseline_episodes.fused_signals_json \
                                 ELSE '[]'::jsonb \
                             END \
                             || \
                             CASE \
                                 WHEN jsonb_typeof(EXCLUDED.fused_signals_json) = 'array' \
                                 THEN EXCLUDED.fused_signals_json \
                                 ELSE '[]'::jsonb \
                             END \
                         ) AS elem \
                        ORDER BY COALESCE(NULLIF(btrim(elem->>'ruleId'), ''), NULLIF(btrim(elem->>'ruleName'), ''), elem::text) \
                        LIMIT 16 \
                   ) top16 \
             ), \
             '[]'::jsonb \
         ), \
         asset_tier = CASE \
             WHEN EXCLUDED.asset_tier = 'tier0' OR baseline_episodes.asset_tier = 'tier0' THEN 'tier0' \
             ELSE COALESCE(EXCLUDED.asset_tier, baseline_episodes.asset_tier) \
         END, \
         entity_cohort = COALESCE(EXCLUDED.entity_cohort, baseline_episodes.entity_cohort), \
         updated_at = NOW() \
      WHERE NOT (EXCLUDED.families <@ baseline_episodes.families) \
         OR NOT (EXCLUDED.relations <@ baseline_episodes.relations) \
         OR NOT (EXCLUDED.origin_source_types <@ baseline_episodes.origin_source_types) \
         OR ( \
             COALESCE(array_length(baseline_episodes.exemplar_event_uids, 1), 0) < 32 \
             AND NOT (EXCLUDED.exemplar_event_uids <@ baseline_episodes.exemplar_event_uids) \
         ) \
         OR EXCLUDED.deviation_count > baseline_episodes.deviation_count \
         OR EXCLUDED.max_surprise_bits > baseline_episodes.max_surprise_bits \
         OR EXCLUDED.priority_score > baseline_episodes.priority_score \
         OR EXCLUDED.active_days > baseline_episodes.active_days \
         OR (baseline_episodes.shadow AND NOT EXCLUDED.shadow) \
         OR (NOT baseline_episodes.privileged AND EXCLUDED.privileged) \
         OR EXCLUDED.first_seen < baseline_episodes.first_seen \
         OR EXCLUDED.last_seen > baseline_episodes.last_seen \
         OR ( \
             baseline_episodes.front_door_attribution_json IS NULL \
             AND EXCLUDED.front_door_attribution_json IS NOT NULL \
         ) \
         OR ( \
             EXCLUDED.asset_tier IS NOT NULL \
             AND EXCLUDED.asset_tier IS DISTINCT FROM baseline_episodes.asset_tier \
             AND baseline_episodes.asset_tier IS DISTINCT FROM 'tier0' \
         ) \
         OR ( \
             EXCLUDED.entity_cohort IS NOT NULL \
             AND EXCLUDED.entity_cohort IS DISTINCT FROM baseline_episodes.entity_cohort \
         ) \
         OR ( \
             jsonb_typeof(EXCLUDED.fused_signals_json) = 'array' \
             AND jsonb_array_length(EXCLUDED.fused_signals_json) > 0 \
             AND COALESCE(jsonb_array_length( \
                 CASE \
                     WHEN jsonb_typeof(baseline_episodes.fused_signals_json) = 'array' \
                     THEN baseline_episodes.fused_signals_json \
                     ELSE '[]'::jsonb \
                 END \
             ), 0) < 16 \
             AND EXISTS ( \
                 SELECT 1 \
                   FROM jsonb_array_elements(EXCLUDED.fused_signals_json) AS nf \
                  WHERE NOT EXISTS ( \
                      SELECT 1 \
                        FROM jsonb_array_elements( \
                            CASE \
                                WHEN jsonb_typeof(baseline_episodes.fused_signals_json) = 'array' \
                                THEN baseline_episodes.fused_signals_json \
                                ELSE '[]'::jsonb \
                            END \
                        ) AS of_sig \
                       WHERE COALESCE(NULLIF(btrim(of_sig->>'ruleId'), ''), NULLIF(btrim(of_sig->>'ruleName'), ''), of_sig::text) \
                           = COALESCE(NULLIF(btrim(nf->>'ruleId'), ''), NULLIF(btrim(nf->>'ruleName'), ''), nf::text) \
                  ) \
             ) \
         ) \
         OR EXISTS ( \
             SELECT 1 \
               FROM jsonb_array_elements( \
                   CASE \
                       WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                       THEN EXCLUDED.measurements_json \
                       ELSE '[]'::jsonb \
                   END \
               ) AS nm \
              WHERE NOT EXISTS ( \
                  SELECT 1 \
                    FROM jsonb_array_elements( \
                        CASE \
                            WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                            THEN baseline_episodes.measurements_json \
                            ELSE '[]'::jsonb \
                        END \
                    ) AS om \
                   WHERE COALESCE(om->>'deviationUid', om::text) = COALESCE(nm->>'deviationUid', nm::text) \
              ) \
                AND ( \
                    jsonb_array_length( \
                        CASE \
                            WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                            THEN baseline_episodes.measurements_json \
                            ELSE '[]'::jsonb \
                        END \
                    ) < 64 \
                    OR COALESCE((nm->>'privileged')::boolean, false) \
                    OR COALESCE((nm->>'surpriseBits')::double precision, 0.0) > COALESCE( \
                        ( \
                            SELECT MIN(COALESCE((om2->>'surpriseBits')::double precision, 0.0)) \
                              FROM jsonb_array_elements( \
                                  CASE \
                                      WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                      THEN baseline_episodes.measurements_json \
                                      ELSE '[]'::jsonb \
                                  END \
                              ) AS om2 \
                        ), \
                        0.0 \
                    ) \
                ) \
         )";

/// N-1 rolling-upgrade fallback upsert SQL for pre-441 databases lacking
/// `fused_signals_json`, `asset_tier`, and `entity_cohort`.
pub(crate) const UPSERT_BASELINE_EPISODE_LEGACY_SQL: &str = "\
    INSERT INTO baseline_episodes ( \
         id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
         families, relations, deviation_count, max_surprise_bits, priority_score, \
         coverage, active_days, shadow, privileged, status, origin_source_types, \
         exemplar_event_uids, first_seen, last_seen, measurements_json, benign_checks_json, \
         baseline_version, front_door_attribution_json, updated_at \
     ) VALUES ( \
         $1, $2, $3, $4, $5, $6, \
         $7, $8, $9, $10, $11, \
         $12, $13, $14, $15, 'open', $16, \
         $17, $18, $19, $20, $21, \
         $22, $23, NOW() \
     ) \
     ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET \
         title = EXCLUDED.title, \
         families = ARRAY(SELECT DISTINCT x FROM unnest(baseline_episodes.families || EXCLUDED.families) AS x ORDER BY x), \
         relations = ARRAY(SELECT DISTINCT x FROM unnest(baseline_episodes.relations || EXCLUDED.relations) AS x ORDER BY x), \
         deviation_count = GREATEST( \
             baseline_episodes.deviation_count + ( \
                 SELECT COUNT(*)::int \
                   FROM jsonb_array_elements( \
                       CASE \
                           WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                           THEN EXCLUDED.measurements_json \
                           ELSE '[]'::jsonb \
                       END \
                   ) AS nm \
                  WHERE NOT EXISTS ( \
                      SELECT 1 \
                        FROM jsonb_array_elements( \
                            CASE \
                                WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                THEN baseline_episodes.measurements_json \
                                ELSE '[]'::jsonb \
                            END \
                        ) AS om \
                       WHERE COALESCE(om->>'deviationUid', om::text) = COALESCE(nm->>'deviationUid', nm::text) \
                  ) \
                    AND ( \
                        jsonb_array_length( \
                            CASE \
                                WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                THEN baseline_episodes.measurements_json \
                                ELSE '[]'::jsonb \
                            END \
                        ) < 64 \
                        OR COALESCE((nm->>'privileged')::boolean, false) \
                        OR COALESCE((nm->>'surpriseBits')::double precision, 0.0) > COALESCE( \
                            ( \
                                SELECT MIN(COALESCE((om2->>'surpriseBits')::double precision, 0.0)) \
                                  FROM jsonb_array_elements( \
                                      CASE \
                                          WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                          THEN baseline_episodes.measurements_json \
                                          ELSE '[]'::jsonb \
                                      END \
                                  ) AS om2 \
                            ), \
                            0.0 \
                        ) \
                    ) \
             ), \
             EXCLUDED.deviation_count \
         ), \
         max_surprise_bits = GREATEST(baseline_episodes.max_surprise_bits, EXCLUDED.max_surprise_bits), \
         priority_score = GREATEST(baseline_episodes.priority_score, EXCLUDED.priority_score), \
         coverage = CASE WHEN EXCLUDED.active_days >= baseline_episodes.active_days THEN EXCLUDED.coverage ELSE baseline_episodes.coverage END, \
         active_days = GREATEST(baseline_episodes.active_days, EXCLUDED.active_days), \
         shadow = baseline_episodes.shadow AND EXCLUDED.shadow, \
         privileged = baseline_episodes.privileged OR EXCLUDED.privileged, \
         revision = baseline_episodes.revision + 1, \
         status = CASE \
             WHEN ( \
                 baseline_episodes.status IN ('dismissed', 'resolved', 'annotated') \
                 OR (baseline_episodes.status = 'open' AND baseline_episodes.triaged_at IS NOT NULL) \
             ) \
              AND ( \
                  (NOT baseline_episodes.privileged AND EXCLUDED.privileged) \
                  OR NOT (EXCLUDED.families <@ baseline_episodes.families) \
                  OR NOT (EXCLUDED.relations <@ baseline_episodes.relations) \
                  OR EXCLUDED.max_surprise_bits >= baseline_episodes.max_surprise_bits + 4.0 \
                  OR ( \
                      baseline_episodes.status = 'open' \
                      AND baseline_episodes.triaged_at IS NOT NULL \
                      AND baseline_episodes.max_surprise_bits < 8.0 \
                      AND EXCLUDED.max_surprise_bits >= 8.0 \
                  ) \
                  OR ( \
                      baseline_episodes.front_door_attribution_json IS NULL \
                      AND EXCLUDED.front_door_attribution_json IS NOT NULL \
                  ) \
                  OR EXISTS ( \
                      SELECT 1 \
                        FROM jsonb_array_elements( \
                            CASE \
                                WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                                THEN EXCLUDED.measurements_json \
                                ELSE '[]'::jsonb \
                            END \
                        ) AS nm \
                       WHERE COALESCE(btrim(nm->>'object'), '') <> '' \
                         AND NOT EXISTS ( \
                             SELECT 1 \
                               FROM jsonb_array_elements( \
                                   CASE \
                                       WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                       THEN baseline_episodes.measurements_json \
                                       ELSE '[]'::jsonb \
                                   END \
                               ) AS om \
                              WHERE lower(btrim(COALESCE(om->>'relation', ''))) = lower(btrim(COALESCE(nm->>'relation', ''))) \
                                AND lower(btrim(COALESCE(om->>'object', ''))) = lower(btrim(COALESCE(nm->>'object', ''))) \
                         ) \
                  ) \
              ) \
             THEN 'open' \
             ELSE baseline_episodes.status \
         END, \
         triaged_at = CASE \
             WHEN ( \
                 baseline_episodes.status IN ('dismissed', 'resolved', 'annotated') \
                 OR (baseline_episodes.status = 'open' AND baseline_episodes.triaged_at IS NOT NULL) \
             ) \
              AND ( \
                  (NOT baseline_episodes.privileged AND EXCLUDED.privileged) \
                  OR NOT (EXCLUDED.families <@ baseline_episodes.families) \
                  OR NOT (EXCLUDED.relations <@ baseline_episodes.relations) \
                  OR EXCLUDED.max_surprise_bits >= baseline_episodes.max_surprise_bits + 4.0 \
                  OR ( \
                      baseline_episodes.status = 'open' \
                      AND baseline_episodes.triaged_at IS NOT NULL \
                      AND baseline_episodes.max_surprise_bits < 8.0 \
                      AND EXCLUDED.max_surprise_bits >= 8.0 \
                  ) \
                  OR ( \
                      baseline_episodes.front_door_attribution_json IS NULL \
                      AND EXCLUDED.front_door_attribution_json IS NOT NULL \
                  ) \
                  OR EXISTS ( \
                      SELECT 1 \
                        FROM jsonb_array_elements( \
                            CASE \
                                WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                                THEN EXCLUDED.measurements_json \
                                ELSE '[]'::jsonb \
                            END \
                        ) AS nm \
                       WHERE COALESCE(btrim(nm->>'object'), '') <> '' \
                         AND NOT EXISTS ( \
                             SELECT 1 \
                               FROM jsonb_array_elements( \
                                   CASE \
                                       WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                       THEN baseline_episodes.measurements_json \
                                       ELSE '[]'::jsonb \
                                   END \
                               ) AS om \
                              WHERE lower(btrim(COALESCE(om->>'relation', ''))) = lower(btrim(COALESCE(nm->>'relation', ''))) \
                                AND lower(btrim(COALESCE(om->>'object', ''))) = lower(btrim(COALESCE(nm->>'object', ''))) \
                         ) \
                  ) \
              ) \
             THEN NULL \
             ELSE baseline_episodes.triaged_at \
         END, \
         origin_source_types = ARRAY(SELECT DISTINCT x FROM unnest(baseline_episodes.origin_source_types || EXCLUDED.origin_source_types) AS x ORDER BY x), \
         exemplar_event_uids = (ARRAY(SELECT DISTINCT x FROM unnest(baseline_episodes.exemplar_event_uids || EXCLUDED.exemplar_event_uids) AS x))[1:32], \
         first_seen = LEAST(baseline_episodes.first_seen, EXCLUDED.first_seen), \
         last_seen = GREATEST(baseline_episodes.last_seen, EXCLUDED.last_seen), \
         measurements_json = COALESCE( \
             ( \
                 SELECT jsonb_agg(m ORDER BY m_priv DESC, m_surprise DESC) \
                   FROM ( \
                       SELECT m, m_priv, m_surprise \
                         FROM ( \
                             SELECT DISTINCT ON (COALESCE(elem->>'deviationUid', elem::text)) \
                                    elem AS m, \
                                    (COALESCE((elem->>'privileged')::boolean, false) \
                                     OR COALESCE((elem->>'privilegedBudget30d')::int, 0) > 0 \
                                     OR COALESCE(elem->>'relation', '') LIKE 'cloud.principal%' \
                                     OR COALESCE(elem->>'relation', '') LIKE 'cloud.privileged%' \
                                     OR COALESCE(elem->>'relation', '') LIKE 'iam.%' \
                                     OR COALESCE(elem->>'relation', '') LIKE 'auth.user_mfa%' \
                                     OR COALESCE(elem->>'relation', '') LIKE 'dns.host_rare_query_type%' \
                                     OR COALESCE(elem->>'relation', '') LIKE '%.privileged%' \
                                     OR COALESCE(elem->>'relation', '') LIKE '%.priv_%' \
                                     OR COALESCE(elem->>'relation', '') LIKE '%.iam_%' \
                                     OR COALESCE(elem->>'relation', '') LIKE '%_denied') AS m_priv, \
                                    COALESCE((elem->>'surpriseBits')::double precision, 0.0) AS m_surprise \
                               FROM jsonb_array_elements( \
                                   CASE \
                                       WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                       THEN baseline_episodes.measurements_json \
                                       ELSE '[]'::jsonb \
                                   END \
                                   || \
                                   CASE \
                                       WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                                       THEN EXCLUDED.measurements_json \
                                       ELSE '[]'::jsonb \
                                   END \
                               ) AS elem \
                              ORDER BY COALESCE(elem->>'deviationUid', elem::text), \
                                       (COALESCE((elem->>'privileged')::boolean, false) \
                                        OR COALESCE((elem->>'privilegedBudget30d')::int, 0) > 0 \
                                        OR COALESCE(elem->>'relation', '') LIKE 'cloud.principal%' \
                                        OR COALESCE(elem->>'relation', '') LIKE 'cloud.privileged%' \
                                        OR COALESCE(elem->>'relation', '') LIKE 'iam.%' \
                                        OR COALESCE(elem->>'relation', '') LIKE 'auth.user_mfa%' \
                                        OR COALESCE(elem->>'relation', '') LIKE 'dns.host_rare_query_type%' \
                                        OR COALESCE(elem->>'relation', '') LIKE '%.privileged%' \
                                        OR COALESCE(elem->>'relation', '') LIKE '%.priv_%' \
                                        OR COALESCE(elem->>'relation', '') LIKE '%.iam_%' \
                                        OR COALESCE(elem->>'relation', '') LIKE '%_denied') DESC, \
                                       COALESCE((elem->>'surpriseBits')::double precision, 0.0) DESC \
                         ) deduped \
                        ORDER BY m_priv DESC, m_surprise DESC \
                        LIMIT 64 \
                   ) top64 \
             ), \
             '[]'::jsonb \
         ), \
         benign_checks_json = EXCLUDED.benign_checks_json, \
         front_door_attribution_json = COALESCE(EXCLUDED.front_door_attribution_json, baseline_episodes.front_door_attribution_json), \
         updated_at = NOW() \
      WHERE NOT (EXCLUDED.families <@ baseline_episodes.families) \
         OR NOT (EXCLUDED.relations <@ baseline_episodes.relations) \
         OR NOT (EXCLUDED.origin_source_types <@ baseline_episodes.origin_source_types) \
         OR ( \
             COALESCE(array_length(baseline_episodes.exemplar_event_uids, 1), 0) < 32 \
             AND NOT (EXCLUDED.exemplar_event_uids <@ baseline_episodes.exemplar_event_uids) \
         ) \
         OR EXCLUDED.deviation_count > baseline_episodes.deviation_count \
         OR EXCLUDED.max_surprise_bits > baseline_episodes.max_surprise_bits \
         OR EXCLUDED.priority_score > baseline_episodes.priority_score \
         OR EXCLUDED.active_days > baseline_episodes.active_days \
         OR (baseline_episodes.shadow AND NOT EXCLUDED.shadow) \
         OR (NOT baseline_episodes.privileged AND EXCLUDED.privileged) \
         OR EXCLUDED.first_seen < baseline_episodes.first_seen \
         OR EXCLUDED.last_seen > baseline_episodes.last_seen \
         OR ( \
             baseline_episodes.front_door_attribution_json IS NULL \
             AND EXCLUDED.front_door_attribution_json IS NOT NULL \
         ) \
         OR EXISTS ( \
             SELECT 1 \
               FROM jsonb_array_elements( \
                   CASE \
                       WHEN jsonb_typeof(EXCLUDED.measurements_json) = 'array' \
                       THEN EXCLUDED.measurements_json \
                       ELSE '[]'::jsonb \
                   END \
               ) AS nm \
              WHERE NOT EXISTS ( \
                  SELECT 1 \
                    FROM jsonb_array_elements( \
                        CASE \
                            WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                            THEN baseline_episodes.measurements_json \
                            ELSE '[]'::jsonb \
                        END \
                    ) AS om \
                   WHERE COALESCE(om->>'deviationUid', om::text) = COALESCE(nm->>'deviationUid', nm::text) \
              ) \
                AND ( \
                    jsonb_array_length( \
                        CASE \
                            WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                            THEN baseline_episodes.measurements_json \
                            ELSE '[]'::jsonb \
                        END \
                    ) < 64 \
                    OR COALESCE((nm->>'privileged')::boolean, false) \
                    OR COALESCE((nm->>'surpriseBits')::double precision, 0.0) > COALESCE( \
                        ( \
                            SELECT MIN(COALESCE((om2->>'surpriseBits')::double precision, 0.0)) \
                              FROM jsonb_array_elements( \
                                  CASE \
                                      WHEN jsonb_typeof(baseline_episodes.measurements_json) = 'array' \
                                      THEN baseline_episodes.measurements_json \
                                      ELSE '[]'::jsonb \
                                  END \
                              ) AS om2 \
                        ), \
                        0.0 \
                    ) \
                ) \
         )";

/// Active scheduled maintenance / deploy change windows lookup SQL (migration 441).
/// Requires FULL containment (`starts_at <= ep.first_seen AND ends_at >= ep.last_seen`) —
/// NEVER partial overlap — and returns `(id, window_kind, scope_kind, scope_value, starts_at, ends_at)`
/// so relation-scoped windows cover ONLY matching relations!
pub(crate) const ACTIVE_CHANGE_WINDOWS_SQL: &str = "\
    SELECT id, window_kind, scope_kind, scope_value, starts_at, ends_at \
      FROM baseline_change_windows \
     WHERE tenant_id = $1 \
       AND cancelled_at IS NULL \
       AND created_by <> $7 \
       AND starts_at <= $2 \
       AND ends_at >= $3 \
       AND ( \
             (scope_kind = 'tenant' AND lower(btrim(scope_value)) IN ('*', lower(btrim($1)))) \
          OR (scope_kind = 'cohort' AND cardinality($4::text[]) > 0 AND lower(btrim(scope_value)) = ANY($4::text[])) \
          OR (scope_kind = 'entity' AND cardinality($5::text[]) > 0 AND lower(btrim(scope_value)) = ANY($5::text[])) \
          OR (scope_kind = 'relation' AND cardinality($6::text[]) > 0 AND lower(btrim(scope_value)) = ANY($6::text[])) \
       ) \
     ORDER BY CASE scope_kind \
                  WHEN 'entity' THEN 1 \
                  WHEN 'cohort' THEN 2 \
                  WHEN 'tenant' THEN 3 \
                  ELSE 4 \
              END, \
              created_at DESC \
     LIMIT 16";

/// Enterprise-only active AI-authored suppression lookup in unified `hunt_suppressions`
/// (migration 9000203). Fail-closed on tenant fingerprint, provenance `source_types <@`,
/// non-revoked/non-lapsed/unexpired bounds, and exact `suppressed_behaviors_json` tokens.
#[cfg(feature = "enterprise")]
pub(crate) const ACTIVE_AGENT_SUPPRESSION_SQL: &str = "\
    SELECT id, suppressed_behaviors_json \
      FROM hunt_suppressions \
     WHERE origin = 'agent' \
       AND origin_episode_id IS NOT NULL \
       AND created_by IS NULL \
       AND revoked_at IS NULL \
       AND lapsed_at IS NULL \
       AND expires_at IS NOT NULL \
       AND expires_at > NOW() \
       AND suppressed_behaviors_json IS NOT NULL \
       AND source_types_complete = TRUE \
       AND cardinality(source_types) > 0 \
       AND NOT (source_types @> ARRAY['__nano:unresolved_source__']::text[]) \
       AND source_types <@ $3::text[] \
       AND lower(entity_value) = lower($2) \
       AND ( \
             starts_with(COALESCE(fingerprint, ''), 'baseline_noise:t:' || $1 || ':') \
          OR ( \
                 $1 = 'default' \
             AND starts_with(COALESCE(fingerprint, ''), 'baseline_noise:') \
             AND NOT starts_with(COALESCE(fingerprint, ''), 'baseline_noise:t:') \
             ) \
       ) \
     ORDER BY created_at DESC \
     LIMIT 16";

/// Prior human ruling lookup SQL: strictly scoped to the last 90 days and
/// human authors (`ruled_by <> SYSTEM_AI_USER_ID`), preferring the immutable
/// `r.ruled_behaviors_json` snapshot recorded at ruling time (migration 440)
/// and falling back to `prev.measurements_json` only for legacy pre-440 rows.
pub(crate) const PRIOR_HUMAN_RULING_SQL: &str = "\
    SELECT r.verdict, r.id, r.reason, r.fingerprint, r.ruled_behaviors_json, prev.measurements_json \
      FROM baseline_episode_rulings r \
      LEFT JOIN baseline_episodes prev ON prev.id = r.episode_id \
     WHERE r.tenant_id = $1 \
       AND r.ruled_by <> $4 \
       AND r.ruled_at >= NOW() - INTERVAL '90 days' \
       AND (r.fingerprint = $2 OR r.primary_subject = $3) \
     ORDER BY (r.fingerprint = $2) DESC, r.ruled_at DESC \
     LIMIT 32";

/// N-1 rolling-upgrade fallback when `r.ruled_behaviors_json` is not yet present (`42703`).
const PRIOR_HUMAN_RULING_LEGACY_SQL: &str = "\
    SELECT r.verdict, r.id, r.reason, r.fingerprint, NULL::jsonb, prev.measurements_json \
      FROM baseline_episode_rulings r \
      JOIN baseline_episodes prev ON prev.id = r.episode_id \
     WHERE r.tenant_id = $1 \
       AND r.ruled_by <> $4 \
       AND r.ruled_at >= NOW() - INTERVAL '90 days' \
       AND (r.fingerprint = $2 OR r.primary_subject = $3) \
     ORDER BY (r.fingerprint = $2) DESC, r.ruled_at DESC \
     LIMIT 32";

/// Extract the exact `(relation::object)` scope tokens covered by a prior human ruling.
/// Prefers the immutable `ruled_behaviors_json` snapshot taken when the analyst recorded
/// the ruling so subsequent merges into that historical episode can NEVER retroactively
/// expand what the human approved as benign. Falls back to `prev_measurements_json` ONLY
/// for legacy pre-440 ruling rows where `ruled_behaviors_json` is `NULL`.
pub(crate) fn extract_prior_ruling_tokens(
    ruled_behaviors_json: Option<&serde_json::Value>,
    prev_measurements_json: Option<&serde_json::Value>,
) -> Vec<String> {
    if let Some(serde_json::Value::Array(arr)) = ruled_behaviors_json {
        return arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|t| t.contains("::"))
            .collect();
    }
    let Some(serde_json::Value::Array(arr)) = prev_measurements_json else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|elem| {
            let rel = elem.get("relation").and_then(|v| v.as_str())?;
            let obj = elem.get("object").and_then(|v| v.as_str())?;
            let tok = format_behavior_scope_token(rel, obj);
            tok.contains("::").then_some(tok)
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Partition per-`(tenant_id, source_type)` watermarks into:
/// - `frontier_wm`: the `MIN(wm)` across active frontier sources (within
///   [`SPARSE_SOURCE_LAG_SECS`] of the newest active source), so a sparse source
///   quiet for 20 hours NEVER pins busy sources back 20h!
/// - `lagging_sources`: sources active within the last 24h that lag > 1h behind
///   the frontier, scanned independently per-source and advanced even when empty.
pub(crate) fn partition_frontier_and_lagging_watermarks(
    rows: &[(String, String, i64)],
    now: DateTime<Utc>,
) -> (Option<i64>, Vec<(String, String, i64)>) {
    let cutoff_24h_ms = (now - Duration::hours(24)).timestamp_millis();
    let non_cursor: Vec<&(String, String, i64)> = rows
        .iter()
        .filter(|(_, src, ms)| *ms > 0 && src != CORRELATOR_BACKLOG_SOURCE)
        .collect();

    let max_active = non_cursor
        .iter()
        .map(|(_, _, ms)| *ms)
        .filter(|&ms| ms >= cutoff_24h_ms)
        .max();

    let Some(frontier_max) = max_active else {
        let all_wms: Vec<i64> = non_cursor.iter().map(|(_, _, ms)| *ms).collect();
        return (select_active_watermark_ms(&all_wms, now), Vec::new());
    };

    let lag_cutoff_ms = frontier_max.saturating_sub(SPARSE_SOURCE_LAG_SECS * 1_000);
    let mut frontier_min: Option<i64> = None;
    let mut lagging: Vec<(String, String, i64)> = Vec::new();

    for (tenant, src, ms) in non_cursor {
        let ms = *ms;
        if ms >= lag_cutoff_ms {
            frontier_min = Some(match frontier_min {
                Some(prev) => prev.min(ms),
                None => ms,
            });
        } else if ms >= cutoff_24h_ms {
            lagging.push((tenant.clone(), src.clone(), ms));
        }
    }

    lagging.sort_by_key(|(_, _, ms)| *ms);
    lagging.truncate(MAX_LAGGING_SOURCES_PER_TICK);
    (frontier_min.or(Some(frontier_max)), lagging)
}

/// Scan plan for one tenant's correlator tick.
///
/// NEVER drops the overlap window to zero — even in backlog catch-up mode, preserves
/// a bounded [`BACKLOG_SAFETY_OVERLAP_SECS`] safety window behind `forward_cursor`
/// while continuing monotonically forward from `forward_cursor` so backlog catch-up
/// neither skips late-published rows nor livelocks on the overlap window!
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CorrelatorScanPlan {
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub resuming_backlog: bool,
    pub forward_cursor: Option<(i64, Option<String>)>,
}

/// Compute the full [`CorrelatorScanPlan`] for a tenant tick.
///
/// - Normal mode (`backlog_cursor = None`): scans from `frontier_wm - 30m`
///   (`LATE_ARRIVAL_OVERLAP_SECS`, capped at 24h) to `now`.
/// - Backlog catch-up mode (`backlog_cursor = Some((cursor_ms, cursor_uid))`):
///   preserves a bounded safety overlap `[cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS, cursor_ms]`
///   (clamped at `now - 24h`) for out-of-order/late-published rows while keeping
///   `forward_cursor = Some((effective_cursor_ms, effective_cursor_uid))` so forward
///   pagination advances strictly monotonically without stalling or looping infinitely.
pub(crate) fn compute_tick_scan_plan(
    frontier_wm_ms: Option<i64>,
    backlog_cursor: Option<(i64, Option<String>)>,
    now: DateTime<Utc>,
) -> CorrelatorScanPlan {
    let now_ms = now.timestamp_millis();
    if let Some((cursor_ms, cursor_uid)) = backlog_cursor.filter(|(ms, _)| *ms > 0 && *ms < now_ms)
    {
        let floor = now - Duration::hours(24);
        let cursor_dt = Utc
            .timestamp_millis_opt(cursor_ms)
            .single()
            .unwrap_or(floor)
            .max(floor);
        let effective_cursor_ms = cursor_dt.timestamp_millis();
        let effective_cursor_uid = if effective_cursor_ms == cursor_ms {
            cursor_uid
        } else {
            None
        };
        let overlap_start =
            (cursor_dt - Duration::seconds(BACKLOG_SAFETY_OVERLAP_SECS)).max(floor);
        let end = if now <= cursor_dt {
            cursor_dt + Duration::seconds(1)
        } else {
            now
        };
        return CorrelatorScanPlan {
            window_start: overlap_start,
            window_end: end,
            resuming_backlog: true,
            forward_cursor: Some((effective_cursor_ms, effective_cursor_uid)),
        };
    }
    let (start, end) = compute_correlator_scan_window(frontier_wm_ms, now);
    CorrelatorScanPlan {
        window_start: start,
        window_end: end,
        resuming_backlog: false,
        forward_cursor: None,
    }
}

/// Compute `(window_start, window_end, resuming_backlog)` for a correlator tick.
/// Always preserves an overlap buffer (`LATE_ARRIVAL_OVERLAP_SECS` in normal mode,
/// `BACKLOG_SAFETY_OVERLAP_SECS` in backlog catch-up mode — NEVER zero!).
#[cfg(test)]
pub(crate) fn compute_tick_scan_window(
    frontier_wm_ms: Option<i64>,
    backlog_cursor_ms: Option<i64>,
    now: DateTime<Utc>,
) -> (DateTime<Utc>, DateTime<Utc>, bool) {
    let plan = compute_tick_scan_plan(
        frontier_wm_ms,
        backlog_cursor_ms.map(|ms| (ms, None)),
        now,
    );
    (plan.window_start, plan.window_end, plan.resuming_backlog)
}

/// Bounded in-memory deduplication cache keyed by exact
/// `(ingest_time_ms, tenant_id, deviation_uid)`.
///
/// Guarantees:
/// - Distinct UIDs sharing the exact same `ingest_time_ms` NEVER collide.
/// - Re-scanned rows in normal 30m overlap or backlog safety overlap windows are
///   skipped in O(log N) without re-triggering correlation or Postgres writes.
/// - Keys are committed ONLY after persistence succeeds (rolled-back failed episodes
///   are never marked seen).
#[derive(Debug, Clone)]
pub(crate) struct SeenDeviationCache {
    max_entries: usize,
    entries: BTreeSet<(i64, String, String)>,
}

impl Default for SeenDeviationCache {
    fn default() -> Self {
        Self::new(MAX_SEEN_DEVIATION_KEYS)
    }
}

impl SeenDeviationCache {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: BTreeSet::new(),
        }
    }

    pub(crate) fn contains(&self, tenant_id: &str, ingest_time_ms: i64, deviation_uid: &str) -> bool {
        self.entries.contains(&(
            ingest_time_ms,
            tenant_id.trim().to_ascii_lowercase(),
            deviation_uid.to_string(),
        ))
    }

    pub(crate) fn insert(&mut self, tenant_id: &str, ingest_time_ms: i64, deviation_uid: &str) -> bool {
        let key = (
            ingest_time_ms,
            tenant_id.trim().to_ascii_lowercase(),
            deviation_uid.to_string(),
        );
        let inserted = self.entries.insert(key);
        while self.entries.len() > self.max_entries {
            self.entries.pop_first();
        }
        inserted
    }

    pub(crate) fn prune_before(&mut self, min_ingest_ms: i64) {
        while let Some(first) = self.entries.first() {
            if first.0 < min_ingest_ms {
                self.entries.pop_first();
            } else {
                break;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Format a strict exact-match nPL literal that fails closed (`None`) on empty strings,
/// control characters, unrepresentable quote combinations, AND nPL wildcard metacharacters
/// (`*` and `?`), which nPL base-search field equality treats as wildcard globs with no
/// literal escape (so an attacker object `"*"` can NEVER match arbitrary fleet peers!).
pub(crate) fn format_npl_exact_literal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('*') || trimmed.contains('?') {
        return None;
    }
    format_npl_quoted_literal(trimmed)
}

/// Build an injection- and wildcard-safe nPL query filtering
/// `class_uid=<uid> device.hostname=<lit> | head <limit>`.
/// Returns `None` if `host` contains wildcards (`*`/`?`), unrepresentable quotes, or control chars.
pub(crate) fn build_host_class_query(class_uid: u32, host: &str, limit: usize) -> Option<String> {
    build_host_class_query_with_raw(class_uid, host, None, limit)
}

/// Build an injection- and wildcard-safe nPL query filtering `class_uid=<uid>` on
/// `device.hostname=<host>` and (when distinct, e.g. a pre-folded Kubernetes pod name)
/// `device.hostname=<raw_host>`.
pub(crate) fn build_host_class_query_with_raw(
    class_uid: u32,
    host: &str,
    raw_host: Option<&str>,
    limit: usize,
) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    let lit = format_npl_exact_literal(trimmed)?;
    let raw_lit = raw_host
        .map(str::trim)
        .filter(|r| !r.is_empty() && r.len() <= 256 && !r.eq_ignore_ascii_case(trimmed))
        .and_then(format_npl_exact_literal);
    match raw_lit {
        Some(rl) => Some(format!(
            "class_uid={class_uid} (device.hostname={lit} OR device.hostname={rl}) | head {limit}"
        )),
        None => Some(format!(
            "class_uid={class_uid} device.hostname={lit} | head {limit}"
        )),
    }
}

/// Normalize an entity kind label across `baseline_entity_tags`, `CorrelatedEpisode`,
/// `lookup_assets`, `user_registry`, and enterprise `risk_watchlist_members`.
fn normalize_asset_entity_kind(kind: &str) -> &'static str {
    match kind.trim().to_ascii_lowercase().as_str() {
        "host" | "hostname" | "device" => "host",
        "user" | "account" | "email" => "user",
        "ip" | "src_ip" | "dst_ip" => "ip",
        "service" => "service",
        "principal" => "principal",
        "domain" => "domain",
        "app" | "route" => "app",
        _ => "entity",
    }
}

/// Extract the lowercase short hostname label (prefix before the first `.`) when
/// `norm_kind` is `"host"` or `"entity"` and `value_lower` looks like a hostname FQDN.
/// Strictly NEVER splits emails containing `@`, IPv4/IPv6 addresses, domains, or
/// user/principal/service identifiers!
pub(crate) fn host_short_label<'a>(norm_kind: &str, value_lower: &'a str) -> Option<&'a str> {
    let trimmed = value_lower.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return None;
    }
    if !matches!(norm_kind, "host" | "entity") {
        return None;
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let (short, rest) = trimmed.split_once('.')?;
    if short.is_empty() || rest.is_empty() {
        return None;
    }
    let valid_host = short
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && trimmed.chars().any(|c| c.is_ascii_alphabetic());
    valid_host.then_some(short)
}

/// Immutable read-only snapshot of cached Tier-0 crown-jewel assets & cohort overrides
/// shared across concurrent episode persistence tasks (lock-free, `Arc`-shared).
#[derive(Debug, Clone, Default)]
pub(crate) struct Tier0AssetSnapshot {
    /// True ONLY after at least one clean DB load succeeded without transient errors.
    /// When `false`, callers MUST fail closed (treat Tier-0 status as unknown and block
    /// automated suppression, peer-rollout closure, deploy closure, and noisy damping).
    pub(crate) loaded_successfully: bool,
    /// Tenant-scoped Tier-0 tags: `(tenant_lower, norm_kind, value_lower)`.
    tier0_tenant: HashSet<(String, String, String)>,
    /// Tenant-scoped Tier-1 tags: `(tenant_lower, norm_kind, value_lower)`.
    tier1_tenant: HashSet<(String, String, String)>,
    /// Tenant-scoped cohort overrides from `baseline_entity_tags`:
    /// `(tenant_lower, norm_kind, value_lower) -> cohort`.
    cohort_overrides: HashMap<(String, String, String), String>,
    /// Global Tier-0 entries loaded from `public.lookup_assets`, `public.user_registry`,
    /// and (enterprise) dedicated-tenant `risk_watchlists`: `(norm_kind, value_lower)`.
    tier0_global: HashSet<(String, String)>,
}

impl Tier0AssetSnapshot {
    pub(crate) fn is_tier0_status_known(&self) -> bool {
        self.loaded_successfully
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn total_entries(&self) -> usize {
        self.tier0_tenant.len()
            + self.tier1_tenant.len()
            + self.cohort_overrides.len()
            + self.tier0_global.len()
    }

    pub(crate) fn insert_tenant_tier0(&mut self, tenant: &str, kind: &str, value: &str) {
        let t = tenant.trim().to_ascii_lowercase();
        let k = normalize_asset_entity_kind(kind).to_string();
        let v = value.trim().to_ascii_lowercase();
        if t.is_empty() || v.is_empty() {
            return;
        }
        if let Some(short) = host_short_label(&k, &v).map(str::to_string) {
            self.tier0_tenant.insert((t.clone(), k.clone(), short));
        }
        self.tier0_tenant.insert((t, k, v));
    }

    pub(crate) fn insert_tenant_tier1(&mut self, tenant: &str, kind: &str, value: &str) {
        let t = tenant.trim().to_ascii_lowercase();
        let k = normalize_asset_entity_kind(kind).to_string();
        let v = value.trim().to_ascii_lowercase();
        if t.is_empty() || v.is_empty() {
            return;
        }
        if let Some(short) = host_short_label(&k, &v).map(str::to_string) {
            self.tier1_tenant.insert((t.clone(), k.clone(), short));
        }
        self.tier1_tenant.insert((t, k, v));
    }

    pub(crate) fn insert_cohort_override(
        &mut self,
        tenant: &str,
        kind: &str,
        value: &str,
        cohort: &str,
    ) {
        let t = tenant.trim().to_ascii_lowercase();
        let k = normalize_asset_entity_kind(kind).to_string();
        let v = value.trim().to_ascii_lowercase();
        let c = cohort.trim();
        if t.is_empty() || v.is_empty() || c.is_empty() {
            return;
        }
        if let Some(short) = host_short_label(&k, &v).map(str::to_string) {
            self.cohort_overrides
                .entry((t.clone(), k.clone(), short))
                .or_insert_with(|| c.to_string());
        }
        self.cohort_overrides.insert((t, k, v), c.to_string());
    }

    pub(crate) fn insert_global_tier0(&mut self, kind: &str, value: &str) {
        let k = normalize_asset_entity_kind(kind).to_string();
        let v = value.trim().to_ascii_lowercase();
        if v.is_empty() {
            return;
        }
        if let Some(short) = host_short_label(&k, &v).map(str::to_string) {
            self.tier0_global.insert((k.clone(), short));
        }
        self.tier0_global.insert((k, v));
    }

    fn candidate_kinds(subject_kind: &str) -> &'static [&'static str] {
        match normalize_asset_entity_kind(subject_kind) {
            "host" => &["host"],
            "user" => &["user", "principal"],
            "principal" => &["principal", "user", "service"],
            "ip" => &["ip"],
            "service" => &["service", "principal"],
            "domain" => &["domain"],
            "app" => &["app"],
            _ => &["entity", "host", "user", "principal", "ip", "service", "domain", "app"],
        }
    }

    fn candidate_values(subject: &str, subject_kind: &str, raw_hostnames: &BTreeSet<String>) -> Vec<String> {
        let norm_kind = normalize_asset_entity_kind(subject_kind);
        let mut out = Vec::new();
        let mut push_norm = |raw: &str| {
            let norm = raw.trim().to_ascii_lowercase();
            if norm.is_empty() {
                return;
            }
            if !out.contains(&norm) {
                out.push(norm.clone());
            }
            if let Some(short) = host_short_label(norm_kind, &norm) {
                if !out.iter().any(|v| v == short) {
                    out.push(short.to_string());
                }
            }
        };
        push_norm(subject);
        if norm_kind == "host" {
            for raw in raw_hostnames {
                push_norm(raw);
            }
        }
        out
    }

    pub(crate) fn is_tier0(
        &self,
        tenant_id: &str,
        subject_kind: &str,
        subject: &str,
        raw_hostnames: &BTreeSet<String>,
    ) -> bool {
        let norm_tenant = tenant_id.trim().to_ascii_lowercase();
        let kinds = Self::candidate_kinds(subject_kind);
        let values = Self::candidate_values(subject, subject_kind, raw_hostnames);
        for val in &values {
            for &kind in kinds {
                if self
                    .tier0_tenant
                    .contains(&(norm_tenant.clone(), kind.to_string(), val.clone()))
                {
                    return true;
                }
                if self.tier0_global.contains(&(kind.to_string(), val.clone())) {
                    return true;
                }
            }
        }
        false
    }

    pub(crate) fn asset_tier_for(
        &self,
        tenant_id: &str,
        subject_kind: &str,
        subject: &str,
        raw_hostnames: &BTreeSet<String>,
    ) -> Option<&'static str> {
        if self.is_tier0(tenant_id, subject_kind, subject, raw_hostnames) {
            return Some("tier0");
        }
        let norm_tenant = tenant_id.trim().to_ascii_lowercase();
        let kinds = Self::candidate_kinds(subject_kind);
        let values = Self::candidate_values(subject, subject_kind, raw_hostnames);
        for val in &values {
            for &kind in kinds {
                if self
                    .tier1_tenant
                    .contains(&(norm_tenant.clone(), kind.to_string(), val.clone()))
                {
                    return Some("tier1");
                }
            }
        }
        None
    }

    pub(crate) fn cohort_override(
        &self,
        tenant_id: &str,
        subject_kind: &str,
        subject: &str,
        raw_hostnames: &BTreeSet<String>,
    ) -> Option<&str> {
        let norm_tenant = tenant_id.trim().to_ascii_lowercase();
        let kinds = Self::candidate_kinds(subject_kind);
        let values = Self::candidate_values(subject, subject_kind, raw_hostnames);
        for val in &values {
            for &kind in kinds {
                if let Some(cohort) =
                    self.cohort_overrides
                        .get(&(norm_tenant.clone(), kind.to_string(), val.clone()))
                {
                    return Some(cohort.as_str());
                }
            }
        }
        None
    }
}

/// Bounded (10,000 entries, 5m TTL, 30s error retry backoff) Tier-0 crown-jewel & cohort cache
/// loaded from open-core tables (`baseline_entity_tags`, `public.lookup_assets`,
/// `public.user_registry`) and (under `#[cfg(feature = "enterprise")]`) enabled
/// `risk_watchlists` + `risk_watchlist_members`.
///
/// Fail-closed durability:
/// - On DB error, logs at `warn!`, NEVER overwrites an existing last-good snapshot, and retries
///   after [`TIER0_CACHE_RETRY_BACKOFF_SECS`] (30s) instead of waiting 5 minutes.
/// - Until at least one clean load completes, `is_tier0_status_known()` is `false` so callers
///   fail closed and block automated suppression / peer-rollout / deploy closure / damping.
#[derive(Debug, Clone)]
pub(crate) struct Tier0AssetCache {
    snapshot: Arc<Tier0AssetSnapshot>,
    refreshed_at: Option<DateTime<Utc>>,
    next_refresh_at: Option<DateTime<Utc>>,
    loaded_successfully: bool,
    max_entries: usize,
}

impl Default for Tier0AssetCache {
    fn default() -> Self {
        Self {
            snapshot: Arc::new(Tier0AssetSnapshot::default()),
            refreshed_at: None,
            next_refresh_at: None,
            loaded_successfully: false,
            max_entries: TIER0_CACHE_MAX_ENTRIES,
        }
    }
}

impl Tier0AssetCache {
    pub(crate) fn snapshot(&self) -> Arc<Tier0AssetSnapshot> {
        Arc::clone(&self.snapshot)
    }

    pub(crate) fn is_tier0_status_known(&self) -> bool {
        self.loaded_successfully && self.snapshot.is_tier0_status_known()
    }

    pub(crate) fn is_refresh_due(&self, now: DateTime<Utc>) -> bool {
        self.next_refresh_at.is_none_or(|next| now >= next)
    }

    pub(crate) fn apply_refresh_result(
        &mut self,
        res: Result<Tier0AssetSnapshot, String>,
        now: DateTime<Utc>,
    ) {
        match res {
            Ok(mut fresh) => {
                fresh.loaded_successfully = true;
                self.snapshot = Arc::new(fresh);
                self.refreshed_at = Some(now);
                self.next_refresh_at = Some(now + Duration::seconds(TIER0_CACHE_TTL_SECS));
                self.loaded_successfully = true;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    preserving_last_good_snapshot = self.loaded_successfully,
                    retry_backoff_secs = TIER0_CACHE_RETRY_BACKOFF_SECS,
                    "baseline_correlator: Tier-0 asset cache refresh failed; preserving prior snapshot and scheduling short retry"
                );
                // NEVER overwrite `self.snapshot` on DB error! Keep last-good snapshot (or
                // remain `loaded_successfully = false` fail-closed if no clean load has occurred).
                self.next_refresh_at =
                    Some(now + Duration::seconds(TIER0_CACHE_RETRY_BACKOFF_SECS));
            }
        }
    }

    pub(crate) async fn refresh_if_stale(&mut self, pool: &PgPool, now: DateTime<Utc>) {
        if !self.is_refresh_due(now) {
            return;
        }
        let res = load_tier0_asset_snapshot(pool, self.max_entries).await;
        self.apply_refresh_result(res, now);
    }
}

async fn load_tier0_asset_snapshot(
    pool: &PgPool,
    max_entries: usize,
) -> Result<Tier0AssetSnapshot, String> {
    let mut snap = Tier0AssetSnapshot::default();
    let cap = max_entries.max(1);
    let per_tenant_cap = i64::try_from(TIER0_PER_TENANT_TAG_CAP.min(cap)).unwrap_or(2_000);
    let mut loaded_rows = 0usize;

    // 1. PRIORITY 1: Open-core `baseline_entity_tags` Tier-0 tags ONLY (per-tenant cap,
    //    interleaved by `rn ASC` so neither cohort-only tags nor another tenant can EVER
    //    crowd out Tier-0 crown jewels!).
    let tier0_rows: Result<Vec<(String, String, String, String, Option<String>)>, sqlx::Error> =
        sqlx::query_as(TIER0_ENTITY_TAGS_SQL)
            .bind(per_tenant_cap)
            .bind(i64::try_from(cap).unwrap_or(10_000))
            .fetch_all(pool)
            .await;
    match tier0_rows {
        Ok(rows) => {
            for (tenant_id, entity_kind, entity_value, _tier, cohort) in rows {
                if loaded_rows >= cap {
                    break;
                }
                snap.insert_tenant_tier0(&tenant_id, &entity_kind, &entity_value);
                if let Some(c) = cohort.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    snap.insert_cohort_override(&tenant_id, &entity_kind, &entity_value, c);
                }
                loaded_rows += 1;
            }
        }
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
        Err(err) => {
            tracing::warn!(error = %err, "baseline_correlator: baseline_entity_tags (tier0) cache load failed");
            return Err(format!("baseline_entity_tags (tier0): {err}"));
        }
    }

    // 2. PRIORITY 2: Open-core `public.lookup_assets` (`criticality IN ('critical','tier0','high')`).
    if loaded_rows < cap {
        let remaining = cap.saturating_sub(loaded_rows);
        let asset_rows: Result<Vec<(String, String)>, sqlx::Error> = sqlx::query_as(
            "SELECT COALESCE(hostname, ''), COALESCE(ip, '') \
               FROM public.lookup_assets \
              WHERE lower(btrim(criticality)) IN ('critical', 'tier0', 'high') \
              ORDER BY CASE lower(btrim(criticality)) \
                           WHEN 'tier0' THEN 0 \
                           WHEN 'critical' THEN 1 \
                           ELSE 2 \
                       END, \
                       COALESCE(hostname, ''), COALESCE(ip, '') \
              LIMIT $1",
        )
        .bind(i64::try_from(remaining).unwrap_or(10_000))
        .fetch_all(pool)
        .await;
        match asset_rows {
            Ok(rows) => {
                for (hostname, ip) in rows {
                    if loaded_rows >= cap {
                        break;
                    }
                    let h = hostname.trim();
                    let ip_norm = ip.trim();
                    if !h.is_empty() {
                        snap.insert_global_tier0("host", h);
                    }
                    if !ip_norm.is_empty() {
                        snap.insert_global_tier0("ip", ip_norm);
                    }
                    if !h.is_empty() || !ip_norm.is_empty() {
                        loaded_rows += 1;
                    }
                }
            }
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
            Err(err) => {
                tracing::warn!(error = %err, "baseline_correlator: public.lookup_assets cache load failed");
                return Err(format!("public.lookup_assets: {err}"));
            }
        }
    }

    // 3. PRIORITY 3: Open-core `public.user_registry` (privileged administrative groups).
    if loaded_rows < cap {
        let remaining = cap.saturating_sub(loaded_rows);
        let user_rows: Result<Vec<(String, String, String, Vec<String>)>, sqlx::Error> =
            sqlx::query_as(
                "SELECT COALESCE(username, ''), COALESCE(upn, ''), COALESCE(email, ''), \
                        COALESCE(groups, '{}'::text[]) \
                   FROM public.user_registry \
                  WHERE COALESCE(account_enabled, TRUE) = TRUE \
                    AND COALESCE(cardinality(groups), 0) > 0 \
                    AND lower(array_to_string(groups, ',')) ~ '(admin|owner|sudo|wheel)' \
                  ORDER BY COALESCE(username, ''), COALESCE(upn, ''), COALESCE(email, '') \
                  LIMIT $1",
            )
            .bind(i64::try_from(remaining).unwrap_or(10_000))
            .fetch_all(pool)
            .await;
        match user_rows {
            Ok(rows) => {
                for (username, upn, email, groups) in rows {
                    if loaded_rows >= cap {
                        break;
                    }
                    if !groups.iter().any(|g| normalize_privileged_group_name(g).is_some()) {
                        continue;
                    }
                    let mut inserted_any = false;
                    for raw_id in [username, upn, email] {
                        let norm = raw_id.trim();
                        if !norm.is_empty() {
                            snap.insert_global_tier0("user", norm);
                            inserted_any = true;
                        }
                    }
                    if inserted_any {
                        loaded_rows += 1;
                    }
                }
            }
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
            Err(err) => {
                tracing::warn!(error = %err, "baseline_correlator: public.user_registry cache load failed");
                return Err(format!("public.user_registry: {err}"));
            }
        }
    }

    // 4. PRIORITY 4 (Enterprise): `risk_watchlists` + `risk_watchlist_members`
    //    (`enabled = TRUE`, `weight >= 0.50`, per-tenant capped, interleaved by `rn ASC`).
    #[cfg(feature = "enterprise")]
    if loaded_rows < cap {
        let remaining = cap
            .saturating_sub(loaded_rows)
            .min(TIER0_WATCHLIST_MEMBER_LIMIT);
        let wl_per_tenant = i64::try_from(TIER0_PER_TENANT_TAG_CAP.min(remaining.max(1))).unwrap_or(2_000);
        let wl_rows: Result<Vec<(String, String, String)>, sqlx::Error> = sqlx::query_as(
            "SELECT tenant_id, entity_type, entity_value \
               FROM ( \
                   SELECT m.tenant_id::text AS tenant_id, m.entity_type, m.entity_value, \
                          ROW_NUMBER() OVER ( \
                              PARTITION BY m.tenant_id \
                              ORDER BY w.weight DESC, m.entity_value ASC \
                          ) AS rn \
                     FROM risk_watchlist_members m \
                     JOIN risk_watchlists w \
                       ON w.tenant_id = m.tenant_id AND w.id = m.watchlist_id \
                    WHERE w.enabled = TRUE \
                      AND w.weight >= 0.50 \
               ) sub \
              WHERE rn <= $1 \
              ORDER BY rn ASC, tenant_id ASC \
              LIMIT $2",
        )
        .bind(wl_per_tenant)
        .bind(i64::try_from(remaining).unwrap_or(2_000))
        .fetch_all(pool)
        .await;
        match wl_rows {
            Ok(rows) => {
                for (wl_tenant, entity_type, entity_value) in rows {
                    if loaded_rows >= cap {
                        break;
                    }
                    let v = entity_value.trim();
                    if v.is_empty() {
                        continue;
                    }
                    let t_norm = wl_tenant.trim().to_ascii_lowercase();
                    if t_norm.is_empty() || t_norm == DEDICATED_WATCHLIST_TENANT_UUID {
                        snap.insert_global_tier0(&entity_type, v);
                    } else {
                        snap.insert_tenant_tier0(&t_norm, &entity_type, v);
                    }
                    loaded_rows += 1;
                }
            }
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
            Err(err) => {
                tracing::warn!(error = %err, "baseline_correlator: risk_watchlists cache load failed");
                return Err(format!("risk_watchlists: {err}"));
            }
        }
    }

    // 5. LOWEST PRIORITY: `tier1` and cohort-only rows from `baseline_entity_tags`,
    //    loaded strictly AFTER all Tier-0 sources with per-tenant `ROW_NUMBER()` fairness so
    //    cohort-only tags can NEVER displace Tier-0 tags!
    if loaded_rows < cap {
        let remaining = cap.saturating_sub(loaded_rows);
        let secondary_rows: Result<Vec<(String, String, String, String, Option<String>)>, sqlx::Error> =
            sqlx::query_as(TIER1_COHORT_ENTITY_TAGS_SQL)
                .bind(per_tenant_cap)
                .bind(i64::try_from(remaining).unwrap_or(10_000))
                .fetch_all(pool)
                .await;
        match secondary_rows {
            Ok(rows) => {
                for (tenant_id, entity_kind, entity_value, tier, cohort) in rows {
                    if loaded_rows >= cap {
                        break;
                    }
                    if tier.trim().eq_ignore_ascii_case("tier1") {
                        snap.insert_tenant_tier1(&tenant_id, &entity_kind, &entity_value);
                    }
                    if let Some(c) = cohort.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        snap.insert_cohort_override(&tenant_id, &entity_kind, &entity_value, c);
                    }
                    loaded_rows += 1;
                }
            }
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
            Err(err) => {
                tracing::warn!(error = %err, "baseline_correlator: baseline_entity_tags (tier1/cohort) cache load failed");
                return Err(format!("baseline_entity_tags (tier1/cohort): {err}"));
            }
        }
    }

    snap.loaded_successfully = true;
    Ok(snap)
}

/// Apply Tier-0 crown-jewel priority boost (`1.5x`) and shadow promotion (`max_surprise_bits >= 6.0`).
pub(crate) fn apply_tier0_promotion(
    priority_score: &mut f64,
    shadow: &mut bool,
    max_surprise_bits: f64,
    is_tier0: bool,
) {
    if !is_tier0 {
        return;
    }
    if priority_score.is_finite() {
        *priority_score = ((*priority_score * 1.5) * 100.0).round() / 100.0;
    }
    if max_surprise_bits.is_finite() && max_surprise_bits >= 6.0 {
        *shadow = false;
    }
}

/// Bounded rolling 24h episode-open tracker per `(tenant_id, subject)` (capped at 8,192 keys).
/// Non-privileged, non-Tier-0 subjects with `>= 6` episode opens in 24h receive
/// `noisy_subject_damping = 0.5`, sorting after normal episodes so noisy hosts never
/// starve `MAX_ENRICHED_EPISODES_PER_PAGE`.
#[derive(Debug, Clone)]
pub(crate) struct NoisySubjectTracker {
    max_keys: usize,
    threshold: usize,
    opens: HashMap<(String, String), VecDeque<i64>>,
}

impl Default for NoisySubjectTracker {
    fn default() -> Self {
        Self::new(MAX_NOISY_SUBJECT_KEYS, NOISY_SUBJECT_OPEN_THRESHOLD)
    }
}

impl NoisySubjectTracker {
    pub(crate) fn new(max_keys: usize, threshold: usize) -> Self {
        Self {
            max_keys: max_keys.max(1),
            threshold: threshold.max(1),
            opens: HashMap::new(),
        }
    }

    pub(crate) fn prune(&mut self, now: DateTime<Utc>) {
        let cutoff = now.timestamp() - NOISY_SUBJECT_WINDOW_SECS;
        self.opens.retain(|_, q| {
            while let Some(&front) = q.front() {
                if front < cutoff {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }

    pub(crate) fn record_open(&mut self, tenant_id: &str, subject: &str, now: DateTime<Utc>) -> usize {
        let t = tenant_id.trim().to_ascii_lowercase();
        let s = subject.trim().to_ascii_lowercase();
        if t.is_empty() || s.is_empty() {
            return 0;
        }
        let now_secs = now.timestamp();
        let cutoff = now_secs - NOISY_SUBJECT_WINDOW_SECS;
        let key = (t, s);
        if !self.opens.contains_key(&key) && self.opens.len() >= self.max_keys {
            self.prune(now);
            if self.opens.len() >= self.max_keys {
                if let Some(victim) = self
                    .opens
                    .iter()
                    .min_by_key(|(_, q)| (q.len(), q.back().copied().unwrap_or(i64::MIN)))
                    .map(|(k, _)| k.clone())
                {
                    self.opens.remove(&victim);
                }
            }
        }
        let max_q = self.threshold.saturating_mul(4).max(32);
        let q = self.opens.entry(key).or_default();
        while let Some(&front) = q.front() {
            if front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(now_secs);
        while q.len() > max_q {
            q.pop_front();
        }
        q.len()
    }

    pub(crate) fn recent_open_count(
        &self,
        tenant_id: &str,
        subject: &str,
        now: DateTime<Utc>,
    ) -> usize {
        let key = (
            tenant_id.trim().to_ascii_lowercase(),
            subject.trim().to_ascii_lowercase(),
        );
        let cutoff = now.timestamp() - NOISY_SUBJECT_WINDOW_SECS;
        self.opens
            .get(&key)
            .map(|q| q.iter().filter(|&&ts| ts >= cutoff).count())
            .unwrap_or(0)
    }

    pub(crate) fn damping_for(
        &self,
        tenant_id: &str,
        subject: &str,
        privileged: bool,
        tier0_asset: bool,
        now: DateTime<Utc>,
    ) -> f64 {
        if privileged || tier0_asset {
            return 1.0;
        }
        if self.recent_open_count(tenant_id, subject, now) >= self.threshold {
            NOISY_SUBJECT_DAMPING_FACTOR
        } else {
            1.0
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.opens.len()
    }
}

/// Sort touched episodes before enrichment/persistence so urgent normal episodes ALWAYS
/// precede noisy-subject damped episodes and never lose `MAX_ENRICHED_EPISODES_PER_PAGE`
/// budget to chattering non-privileged boxes.
pub(crate) fn sort_touched_episodes_for_persistence(touched_eps: &mut [CorrelatedEpisode]) {
    touched_eps.sort_by(|a, b| {
        let a_urgent = !a.shadow
            || (a.tier0_asset && a.max_surprise_bits >= 6.0)
            || (a.families.contains("network") && a.max_surprise_bits >= 8.0);
        let b_urgent = !b.shadow
            || (b.tier0_asset && b.max_surprise_bits >= 6.0)
            || (b.families.contains("network") && b.max_surprise_bits >= 8.0);
        let a_normal = a.noisy_subject_damping >= 1.0;
        let b_normal = b.noisy_subject_damping >= 1.0;
        b_urgent
            .cmp(&a_urgent)
            .then_with(|| b_normal.cmp(&a_normal))
            .then_with(|| b.priority_score.total_cmp(&a.priority_score))
    });
}

/// Build a bounded nPL query searching low-severity detection findings
/// (`class_uid = 2004`, `severity_id <= 3`) matching `primary_subject` (and optional
/// distinct raw hostname for folded hosts). Fails closed (`None`) on unsafe literals.
pub(crate) fn build_weak_signal_fusion_query(
    subject_kind: &str,
    primary_subject: &str,
    raw_hostname: Option<&str>,
) -> Option<String> {
    let subj_lit = format_npl_exact_literal(primary_subject)?;
    let kind = subject_kind.trim().to_ascii_lowercase();
    let entity_clause = match kind.as_str() {
        "host" => {
            let raw_extra = raw_hostname
                .map(str::trim)
                .filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case(primary_subject.trim()))
                .and_then(format_npl_exact_literal);
            match raw_extra {
                Some(raw_lit) => format!(
                    "(device.hostname={subj_lit} OR device.hostname={raw_lit} OR resources.name={subj_lit} OR resources.name={raw_lit} OR observables.value={subj_lit} OR observables.value={raw_lit})"
                ),
                None => format!(
                    "(device.hostname={subj_lit} OR resources.name={subj_lit} OR observables.value={subj_lit})"
                ),
            }
        }
        "user" | "principal" => format!(
            "(actor.user.name={subj_lit} OR user.name={subj_lit} OR resources.name={subj_lit} OR observables.value={subj_lit})"
        ),
        "src_ip" | "ip" => format!(
            "(src_endpoint.ip={subj_lit} OR resources.name={subj_lit} OR observables.value={subj_lit})"
        ),
        _ => return None,
    };
    Some(format!(
        "class_uid=2004 severity_id<=3 {entity_clause} | head {WEAK_SIGNAL_FUSION_LIMIT}"
    ))
}

fn collect_finding_row_origin_sources(row: &serde_json::Value) -> Vec<String> {
    let mut sources = BTreeSet::new();
    let mut push_val = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => {
            let norm = s.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                sources.insert(norm);
            }
        }
        serde_json::Value::Array(arr) => {
            for elem in arr {
                if let Some(s) = elem.as_str() {
                    let norm = s.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        sources.insert(norm);
                    }
                }
            }
        }
        _ => {}
    };

    for (dot_key, path) in [
        ("finding_info.data_sources", &["finding_info", "data_sources"][..]),
        ("unmapped.origin_source_types", &["unmapped", "origin_source_types"][..]),
        ("origin_source_types", &["origin_source_types"][..]),
        ("origin_source_type", &["origin_source_type"][..]),
        ("metadata.log_source", &["metadata", "log_source"][..]),
        ("_source_type", &["_source_type"][..]),
        ("source_type", &["source_type"][..]),
    ] {
        if let Some(v) = row.get(dot_key) {
            push_val(v);
        }
        let mut cur = Some(row);
        for seg in path {
            cur = cur.and_then(|obj| obj.get(*seg));
        }
        if let Some(v) = cur {
            push_val(v);
        }
    }

    sources.into_iter().collect()
}

/// Anti-feedback-loop guard for weak-signal detection fusion (P1-2):
/// NEVER fuse `class_uid = 2004` findings emitted by baseline/deviation rules
/// OR derived risk signals (`baseline_episode` / `hunt_lead`, `"Baseline: "` /
/// `"Hunt: "` prefixes) or `class_uid = 2099` / `dataset="deviations"` rows
/// back into baseline episodes!
pub(crate) fn is_baseline_or_deviation_finding(
    row: &serde_json::Value,
    rule_id: &str,
    rule_name: &str,
    row_sources: &[String],
) -> bool {
    if json_i64_at(row, "class_uid", &["class_uid"]) == Some(i64::from(DEVIATION_CLASS_UID)) {
        return true;
    }
    let mentions_baseline_or_deviation = |raw: &str| -> bool {
        let lower = raw.trim().to_ascii_lowercase();
        lower.contains("baseline") || lower.contains("deviation") || lower.contains("class_uid=2099")
    };
    let is_derived_signal_kind = |raw: &str| -> bool {
        let lower = raw.trim().to_ascii_lowercase();
        matches!(lower.as_str(), "baseline_episode" | "hunt_lead")
            || lower.starts_with("risk_signal_")
    };
    let has_derived_rule_prefix = |raw: &str| -> bool {
        let lower = raw.trim().to_ascii_lowercase();
        lower.starts_with("baseline:") || lower.starts_with("hunt:")
    };
    if mentions_baseline_or_deviation(rule_id)
        || mentions_baseline_or_deviation(rule_name)
        || has_derived_rule_prefix(rule_name)
    {
        return true;
    }
    if row_sources.iter().any(|s| {
        let norm = s.trim().to_ascii_lowercase();
        norm == "deviations" || norm == "baseline" || norm == "baselines"
    }) {
        return true;
    }
    for (dot_key, path) in [
        ("finding_info.analytic.category", &["finding_info", "analytic", "category"][..]),
        ("finding_info.analytic.type", &["finding_info", "analytic", "type"][..]),
        ("finding_info.analytic.algorithm", &["finding_info", "analytic", "algorithm"][..]),
        ("finding_info.analytic.name", &["finding_info", "analytic", "name"][..]),
        ("finding_info.title", &["finding_info", "title"][..]),
        ("signal_type", &["signal_type"][..]),
        ("unmapped.signal_type", &["unmapped", "signal_type"][..]),
        ("detection_path", &["detection_path"][..]),
        ("unmapped.detection_path", &["unmapped", "detection_path"][..]),
        ("unmapped.rule_name", &["unmapped", "rule_name"][..]),
        ("unmapped.rule_type", &["unmapped", "rule_type"][..]),
        ("unmapped.rule_category", &["unmapped", "rule_category"][..]),
        ("unmapped.dataset", &["unmapped", "dataset"][..]),
        ("unmapped.query", &["unmapped", "query"][..]),
        ("unmapped.rule_query", &["unmapped", "rule_query"][..]),
        ("rule_query", &["rule_query"][..]),
        ("dataset", &["dataset"][..]),
    ] {
        let val = json_str_at(row, dot_key, path);
        if !val.is_empty()
            && (mentions_baseline_or_deviation(&val)
                || is_derived_signal_kind(&val)
                || has_derived_rule_prefix(&val)
                || val.trim().to_ascii_lowercase().starts_with("risk_signal:"))
        {
            return true;
        }
    }
    // Also check `finding_info.types` array/string (canonical OCSF 1.10.0 signal_type home,
    // e.g. `["baseline_episode"]` or `["hunt_lead"]`) so derived 2004 findings NEVER loop back in.
    for types_val in [
        row.get("finding_info.types"),
        row.pointer("/finding_info/types"),
    ]
    .into_iter()
    .flatten()
    {
        match types_val {
            serde_json::Value::String(s)
                if mentions_baseline_or_deviation(s) || is_derived_signal_kind(s) =>
            {
                return true;
            }
            serde_json::Value::Array(arr)
                if arr
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .any(|s| mentions_baseline_or_deviation(s) || is_derived_signal_kind(s)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Parse matched low-severity OCSF `class_uid = 2004` rows and apply weak-signal fusion boosts:
/// - Populates `fused_signals` (capped at 16, deduplicated by `rule_id`), preserving each
///   finding's exact `source_type` (or `UNRESOLVED_SOURCE_SENTINEL` when unattributed) on the
///   `FusedRuleSignal` itself so API & triage layers filter per-viewer against `denied_sources`
///   WITHOUT mutating `episode.origin_source_types` (preventing restricted analysts from losing
///   visibility into episodes whose own baseline source they are allowed to view!).
/// - Enforces the anti-feedback-loop guard (never fuses `baseline` / `deviation` rules!).
/// - Adds `"detection_signal"` to `families_set`.
/// - Boosts `priority_score += 4.0 * distinct_rules.min(3)`.
/// - Promotes `shadow = false` when `max_surprise_bits >= 5.0`.
/// - Appends up to 4 finding UIDs to `exemplar_uids` (capped at 32 total).
#[allow(clippy::too_many_arguments)]
pub(crate) fn fuse_weak_detection_signals(
    rows: &[serde_json::Value],
    existing_signals: &[FusedRuleSignal],
    families_set: &mut BTreeSet<String>,
    exemplar_uids: &mut Vec<String>,
    priority_score: &mut f64,
    shadow: &mut bool,
    max_surprise_bits: f64,
) -> Vec<FusedRuleSignal> {
    let mut fused: Vec<FusedRuleSignal> = existing_signals
        .iter()
        .take(MAX_FUSED_SIGNALS_PER_EPISODE)
        .cloned()
        .collect();
    let mut seen_rule_keys: HashSet<String> = fused
        .iter()
        .map(|s| {
            if !s.rule_id.trim().is_empty() {
                s.rule_id.trim().to_ascii_lowercase()
            } else {
                s.rule_name.trim().to_ascii_lowercase()
            }
        })
        .filter(|k| !k.is_empty())
        .collect();

    let mut matched_rule_keys: HashSet<String> = HashSet::new();
    let mut appended_exemplars = 0usize;

    for row in rows {
        if let Some(sev_id) = json_i64_at(row, "severity_id", &["severity_id"]) {
            if sev_id > 3 {
                continue;
            }
        }

        let rule_id = {
            let candidates = [
                json_str_at(row, "finding_info.analytic.uid", &["finding_info", "analytic", "uid"]),
                json_str_at(row, "finding_info.uid", &["finding_info", "uid"]),
                json_str_at(row, "unmapped.rule_id", &["unmapped", "rule_id"]),
                json_str_at(row, "metadata.uid", &["metadata", "uid"]),
            ];
            candidates
                .into_iter()
                .map(|s| s.trim().to_string())
                .find(|s| !s.is_empty())
                .unwrap_or_default()
        };
        let rule_name = {
            let candidates = [
                json_str_at(row, "finding_info.analytic.name", &["finding_info", "analytic", "name"]),
                json_str_at(row, "finding_info.title", &["finding_info", "title"]),
                json_str_at(row, "unmapped.rule_name", &["unmapped", "rule_name"]),
            ];
            candidates
                .into_iter()
                .map(|s| s.trim().to_string())
                .find(|s| !s.is_empty())
                .unwrap_or_else(|| rule_id.clone())
        };
        if rule_id.is_empty() && rule_name.is_empty() {
            continue;
        }

        let row_sources = collect_finding_row_origin_sources(row);
        if is_baseline_or_deviation_finding(row, &rule_id, &rule_name, &row_sources) {
            continue;
        }

        let rule_key = if !rule_id.is_empty() {
            rule_id.to_ascii_lowercase()
        } else {
            rule_name.to_ascii_lowercase()
        };
        matched_rule_keys.insert(rule_key.clone());

        // Populate `FusedRuleSignal.source_type` accurately (or `UNRESOLVED_SOURCE_SENTINEL`
        // when unattributed so read-time `filter_fused_signals_for_scope` fails closed for
        // restricted viewers) WITHOUT mutating `episode.origin_source_types`!
        let primary_source = row_sources
            .iter()
            .find(|s| s.as_str() != "signals" && s.as_str() != "findings")
            .or_else(|| row_sources.first())
            .cloned()
            .or_else(|| Some(UNRESOLVED_SOURCE_SENTINEL.to_string()));

        let event_uid = {
            let uid = json_str_at(row, "metadata.uid", &["metadata", "uid"]);
            if !uid.trim().is_empty() {
                Some(uid.trim().to_string())
            } else {
                let id = json_str_at(row, "id", &["id"]);
                (!id.trim().is_empty()).then(|| id.trim().to_string())
            }
        };

        if let Some(ref uid) = event_uid {
            if appended_exemplars < MAX_FUSED_EXEMPLAR_UIDS
                && exemplar_uids.len() < 32
                && !exemplar_uids.contains(uid)
            {
                exemplar_uids.push(uid.clone());
                appended_exemplars += 1;
            }
        }

        let severity = {
            let raw_sev = json_str_at(row, "severity", &["severity"]);
            if !raw_sev.trim().is_empty() {
                raw_sev.trim().to_ascii_lowercase()
            } else {
                match json_i64_at(row, "severity_id", &["severity_id"]) {
                    Some(1) => "informational".to_string(),
                    Some(2) => "low".to_string(),
                    Some(3) => "medium".to_string(),
                    _ => "unknown".to_string(),
                }
            }
        };
        let matched_at =
            extract_event_time_ms(row).and_then(|ms| Utc.timestamp_millis_opt(ms).single());

        if fused.len() < MAX_FUSED_SIGNALS_PER_EPISODE && seen_rule_keys.insert(rule_key) {
            fused.push(FusedRuleSignal {
                rule_id: if rule_id.is_empty() {
                    rule_name.clone()
                } else {
                    rule_id
                },
                rule_name,
                severity,
                event_uid,
                source_type: primary_source,
                matched_at,
            });
        }
    }

    let distinct_rules = matched_rule_keys.len();
    if distinct_rules >= 1 {
        families_set.insert("detection_signal".to_string());
        if priority_score.is_finite() {
            let boost = 4.0 * (distinct_rules.min(3) as f64);
            *priority_score = ((*priority_score + boost) * 100.0).round() / 100.0;
        }
        if max_surprise_bits.is_finite() && max_surprise_bits >= 5.0 {
            *shadow = false;
        }
    }

    fused
}

/// Derive the host peer-rollout cohort filter when `primary_subject_kind == "host"`.
/// Uses explicit `entity_cohort` override if structured, else `canonicalize_hostname_shape`.
/// Returns `None` for non-host subjects or unstructured `single:*` hostnames.
pub(crate) fn resolve_host_rollout_cohort(
    primary_subject: &str,
    primary_subject_kind: &str,
    entity_cohort: Option<&str>,
) -> Option<String> {
    if !primary_subject_kind.eq_ignore_ascii_case("host") {
        return None;
    }
    if let Some(c) = entity_cohort.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = c.to_ascii_lowercase();
        let stripped = norm.strip_prefix("host:").unwrap_or(&norm);
        if !stripped.is_empty()
            && !stripped.starts_with("single:")
            && stripped != "default"
            && stripped != "unstructured"
            && stripped != "unknown"
        {
            return Some(norm);
        }
    }
    let shape = canonicalize_hostname_shape(primary_subject).to_ascii_lowercase();
    if !shape.is_empty() && !shape.starts_with("single:") {
        Some(shape)
    } else {
        None
    }
}

/// True when a candidate tenured peer belongs to `required_cohort` (either by explicit
/// cohort tag/row field, derived `canonicalize_hostname_shape`, or `derive_subject_cohort`).
pub(crate) fn peer_matches_host_cohort(
    required_cohort: &str,
    peer_subject: &str,
    peer_row_cohort: Option<&str>,
    peer_tag_cohort: Option<&str>,
) -> bool {
    let req = required_cohort.trim().to_ascii_lowercase();
    if req.is_empty() {
        return true;
    }
    let req_stripped = req.strip_prefix("host:").unwrap_or(&req);
    for explicit in [peer_tag_cohort, peer_row_cohort].into_iter().flatten() {
        let norm = explicit.trim().to_ascii_lowercase();
        let stripped = norm.strip_prefix("host:").unwrap_or(&norm);
        if !norm.is_empty() && (norm == req || stripped == req_stripped) {
            return true;
        }
    }
    let peer_shape = canonicalize_hostname_shape(peer_subject).to_ascii_lowercase();
    if !peer_shape.is_empty()
        && !peer_shape.starts_with("single:")
        && (peer_shape == req || peer_shape == req_stripped)
    {
        return true;
    }
    let derived = derive_subject_cohort(peer_subject, "host").to_ascii_lowercase();
    let derived_stripped = derived.strip_prefix("host:").unwrap_or(&derived);
    !derived_stripped.is_empty()
        && !derived_stripped.starts_with("single:")
        && derived_stripped != "default"
        && (derived == req || derived_stripped == req_stripped)
}

/// Anti-worm peer rollout evidence: requires BOTH `>= 3` distinct tenured peers AND
/// observations across `>= 2` distinct relative 24h prior-day buckets strictly before
/// `episode_first_seen` (guaranteeing at least 2 full days of prior history and blocking
/// a worm that waits 24 hours or straddles UTC midnight!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RolloutPeerEvidence {
    pub distinct_peers: u32,
    pub distinct_prior_days: u32,
}

impl RolloutPeerEvidence {
    pub(crate) fn qualifies(&self) -> bool {
        self.distinct_peers >= 3 && self.distinct_prior_days >= 2
    }
}

/// Evaluate cohort-scoped, multi-day tenured peer rollout evidence strictly prior to
/// `episode_first_seen`. Every qualifying row MUST:
/// - match `tenant_id`, exclude `primary_subject`, and match `required_cohort` (if `Some`),
/// - carry a valid event timestamp at least 24 hours BEFORE `episode_first_seen`
///   (`ev_ts <= episode_first_seen - 24h`), bucketed by relative 24h prior-day offset
///   `(episode_first_seen - ev_ts).num_hours() / 24` (`>= 1`) so UTC midnight tricks cannot
///   masquerade as two distinct prior days!
pub(crate) fn evaluate_qualifying_rollout_peers(
    rows: &[serde_json::Value],
    tenant_id: &str,
    primary_subject: &str,
    required_cohort: Option<&str>,
    tier0_snap: &Tier0AssetSnapshot,
    episode_first_seen: DateTime<Utc>,
) -> RolloutPeerEvidence {
    let empty_raw = BTreeSet::new();
    let cutoff = episode_first_seen - Duration::hours(24);
    let mut distinct_peers: HashSet<String> = HashSet::new();
    let mut distinct_prior_day_buckets: HashSet<i64> = HashSet::new();

    for row in rows {
        if !row_matches_tenant(row, tenant_id) {
            continue;
        }
        let Some(subj) = row
            .get("deviation.subject")
            .or_else(|| row.get("deviation").and_then(|d| d.get("subject")))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
        else {
            continue;
        };
        if subj.is_empty() || subj.eq_ignore_ascii_case(primary_subject) {
            continue;
        }
        if let Some(req_cohort) = required_cohort {
            let row_cohort = row
                .get("deviation.cohort_id")
                .or_else(|| row.get("deviation").and_then(|d| d.get("cohort_id")))
                .or_else(|| row.get("deviation.entity_cohort"))
                .or_else(|| row.get("deviation").and_then(|d| d.get("entity_cohort")))
                .and_then(|v| v.as_str());
            let tag_cohort = tier0_snap.cohort_override(tenant_id, "host", &subj, &empty_raw);
            if !peer_matches_host_cohort(req_cohort, &subj, row_cohort, tag_cohort) {
                continue;
            }
        }
        let Some(ev_ms) = extract_event_time_ms(row) else {
            continue;
        };
        let Some(ev_ts) = Utc.timestamp_millis_opt(ev_ms).single() else {
            continue;
        };
        if ev_ts > cutoff {
            continue;
        }
        let age_hours = (episode_first_seen - ev_ts).num_hours();
        if age_hours < 24 {
            continue;
        }
        let prior_day_bucket = age_hours / 24;
        distinct_peers.insert(subj);
        distinct_prior_day_buckets.insert(prior_day_bucket);
    }

    RolloutPeerEvidence {
        distinct_peers: u32::try_from(distinct_peers.len()).unwrap_or(u32::MAX),
        distinct_prior_days: u32::try_from(distinct_prior_day_buckets.len()).unwrap_or(u32::MAX),
    }
}

/// Count distinct tenured peer subjects matching `tenant_id`, distinct from `primary_subject`,
/// and (when `required_cohort` is `Some`) matching the host's behavioral cohort.
#[cfg(test)]
pub(crate) fn count_qualifying_rollout_peers(
    rows: &[serde_json::Value],
    tenant_id: &str,
    primary_subject: &str,
    required_cohort: Option<&str>,
    tier0_snap: &Tier0AssetSnapshot,
) -> u32 {
    let empty_raw = BTreeSet::new();
    let distinct_peers: HashSet<String> = rows
        .iter()
        .filter(|row| row_matches_tenant(row, tenant_id))
        .filter_map(|row| {
            let subj = row
                .get("deviation.subject")
                .or_else(|| row.get("deviation").and_then(|d| d.get("subject")))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())?;
            if subj.is_empty() || subj.eq_ignore_ascii_case(primary_subject) {
                return None;
            }
            if let Some(req_cohort) = required_cohort {
                let row_cohort = row
                    .get("deviation.cohort_id")
                    .or_else(|| row.get("deviation").and_then(|d| d.get("cohort_id")))
                    .or_else(|| row.get("deviation.entity_cohort"))
                    .or_else(|| row.get("deviation").and_then(|d| d.get("entity_cohort")))
                    .and_then(|v| v.as_str());
                let tag_cohort = tier0_snap.cohort_override(tenant_id, "host", &subj, &empty_raw);
                if !peer_matches_host_cohort(req_cohort, &subj, row_cohort, tag_cohort) {
                    return None;
                }
            }
            Some(subj)
        })
        .collect();
    u32::try_from(distinct_peers.len()).unwrap_or(u32::MAX)
}

/// Build an injection- and wildcard-safe nPL query scanning `dataset="deviations"` by monotonic
/// `ingest_time_ms` with an optional `(ingest_time_ms, metadata.uid)` same-millisecond tiebreaker
/// so late-arriving deviations (>30m / hours / days behind `now`) AND >5,000 rows arriving in the
/// same millisecond are ALWAYS fetched in deterministic order without skipping rows.
///
/// Aliases `ingest_time_ms` onto `_correlator_ingest_ms` in Gear-1 before final UI stripping so
/// the correlator reads the true spool ingest arrival timestamp from every returned row.
pub(crate) fn build_deviations_scan_query(
    min_ingest_ms: i64,
    last_uid: Option<&str>,
    source_type: Option<&str>,
    tenant_id: Option<&str>,
) -> Option<String> {
    let mut clauses = vec!["class_uid=2099".to_string()];

    if let Some(uid) = last_uid.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(uid_lit) = format_npl_exact_literal(uid) {
            clauses.push(format!(
                "(ingest_time_ms>{min_ingest_ms} OR (ingest_time_ms={min_ingest_ms} AND metadata.uid>{uid_lit}))"
            ));
        } else {
            clauses.push(format!("ingest_time_ms>={min_ingest_ms}"));
        }
    } else {
        clauses.push(format!("ingest_time_ms>={min_ingest_ms}"));
    }

    if let Some(src) = source_type.map(str::trim).filter(|s| !s.is_empty()) {
        if src.len() > 128 {
            return None;
        }
        let lit = format_npl_exact_literal(src)?;
        clauses.push(format!("deviation.origin_source_type={lit}"));
    }

    if let Some(tenant) = tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        if tenant.len() > 128 {
            return None;
        }
        let lit = format_npl_exact_literal(&tenant.to_ascii_lowercase())?;
        clauses.push(format!("deviation.tenant_id={lit}"));
    }

    Some(format!(
        "{} | eval _correlator_ingest_ms=ingest_time_ms | sort +ingest_time_ms, +metadata.uid",
        clauses.join(" ")
    ))
}

/// Build a bounded descending overlap nPL query over `[min_ingest_ms, max_ingest_ms]`
/// (with optional `(max_ingest_ms, upper_uid)` descending pagination tiebreaker) used in
/// backlog catch-up mode so late-published rows landing behind the forward cursor are
/// caught cleanly without regressing forward progress.
pub(crate) fn build_deviations_overlap_query(
    min_ingest_ms: i64,
    max_ingest_ms: i64,
    upper_uid: Option<&str>,
    source_type: Option<&str>,
    tenant_id: Option<&str>,
) -> Option<String> {
    if min_ingest_ms > max_ingest_ms {
        return None;
    }
    let mut clauses = vec![
        "class_uid=2099".to_string(),
        format!("ingest_time_ms>={min_ingest_ms}"),
    ];

    if let Some(uid) = upper_uid.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(uid_lit) = format_npl_exact_literal(uid) {
            clauses.push(format!(
                "(ingest_time_ms<{max_ingest_ms} OR (ingest_time_ms={max_ingest_ms} AND metadata.uid<{uid_lit}))"
            ));
        } else {
            clauses.push(format!("ingest_time_ms<={max_ingest_ms}"));
        }
    } else {
        clauses.push(format!("ingest_time_ms<={max_ingest_ms}"));
    }

    if let Some(src) = source_type.map(str::trim).filter(|s| !s.is_empty()) {
        if src.len() > 128 {
            return None;
        }
        let lit = format_npl_exact_literal(src)?;
        clauses.push(format!("deviation.origin_source_type={lit}"));
    }

    if let Some(tenant) = tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        if tenant.len() > 128 {
            return None;
        }
        let lit = format_npl_exact_literal(&tenant.to_ascii_lowercase())?;
        clauses.push(format!("deviation.tenant_id={lit}"));
    }

    Some(format!(
        "{} | eval _correlator_ingest_ms=ingest_time_ms | sort -ingest_time_ms, -metadata.uid",
        clauses.join(" ")
    ))
}

/// Retreat a descending `(ingest_time_ms, deviation_uid)` overlap page cursor strictly
/// downward toward `min_ingest_ms` without looping on same-ms ties. Returns `None` once
/// the overlap floor `min_ingest_ms` has been passed.
pub(crate) fn retreat_ingest_page_cursor(
    min_ingest_ms: i64,
    prev_ms: i64,
    prev_uid: Option<&str>,
    page_min_ingest_ms: i64,
    page_min_uid: Option<&str>,
) -> Option<(i64, Option<String>)> {
    let clean_uid = page_min_uid
        .map(str::trim)
        .filter(|u| !u.is_empty() && format_npl_exact_literal(u).is_some())
        .map(str::to_string);
    let prev_uid_norm = prev_uid.map(str::trim).filter(|u| !u.is_empty());

    if let Some(ref uid) = clean_uid {
        let strictly_retreated = page_min_ingest_ms < prev_ms
            || (page_min_ingest_ms == prev_ms
                && prev_uid_norm.is_none_or(|pu| uid.as_str() < pu));
        if strictly_retreated && page_min_ingest_ms >= min_ingest_ms {
            return Some((page_min_ingest_ms, Some(uid.clone())));
        }
    }

    let next_ms = page_min_ingest_ms.min(prev_ms).saturating_sub(1);
    (next_ms >= min_ingest_ms).then_some((next_ms, None))
}

/// Build an injection- and wildcard-safe nPL query for per-source lagging watermark catchup.
pub(crate) fn build_source_catchup_query(
    source_type: &str,
    tenant_id: &str,
    min_ingest_ms: i64,
) -> Option<String> {
    build_deviations_scan_query(min_ingest_ms, None, Some(source_type), Some(tenant_id))
}

/// Build an injection-, wildcard-, and tenant-safe nPL query for `check_tenured_peer_rollout`.
/// Returns `None` when `tenant_id`, `relation`, or `object` contains `*`/`?` wildcards,
/// unrepresentable quotes, or control chars (fail closed!).
pub(crate) fn build_peer_rollout_query(
    tenant_id: &str,
    relation: &str,
    object: &str,
) -> Option<String> {
    let tenant_lit = format_npl_exact_literal(&tenant_id.trim().to_ascii_lowercase())?;
    let rel_lit = format_npl_exact_literal(relation)?;
    let obj_lit = format_npl_exact_literal(object)?;
    Some(format!(
        "deviation.tenant_id={tenant_lit} deviation.relation={rel_lit} deviation.object={obj_lit} deviation.active_days>=14"
    ))
}

/// Advance the `(ingest_time_ms, deviation_uid)` page cursor monotonically after a full page.
/// Preserves the exact millisecond and advances via `deviation_uid` tiebreaker whenever a valid
/// UID is available and strictly progresses past `(prev_ms, prev_uid)`; only falls back to
/// `max_ms + 1` if UIDs are absent or did not advance, preventing both same-ms row skips and
/// infinite pagination loops.
pub(crate) fn advance_ingest_page_cursor(
    prev_ms: i64,
    prev_uid: Option<&str>,
    page_max_ingest_ms: i64,
    page_max_uid: Option<&str>,
) -> (i64, Option<String>) {
    let clean_uid = page_max_uid
        .map(str::trim)
        .filter(|u| !u.is_empty() && format_npl_exact_literal(u).is_some())
        .map(str::to_string);
    let prev_uid_norm = prev_uid.map(str::trim).filter(|u| !u.is_empty());

    if let Some(ref uid) = clean_uid {
        let strictly_advanced = page_max_ingest_ms > prev_ms
            || (page_max_ingest_ms == prev_ms
                && prev_uid_norm.is_none_or(|pu| uid.as_str() > pu));
        if strictly_advanced {
            return (page_max_ingest_ms, Some(uid.clone()));
        }
    }

    (page_max_ingest_ms.max(prev_ms).saturating_add(1), None)
}

/// Build a tightened HTTP front-door nPL query scoped to `inferred_vhosts` when
/// available so busy 100+ RPS CDNs don't push the exploit out of `head 600`.
pub(crate) fn build_front_door_http_query(inferred_vhosts: &[String]) -> Option<String> {
    let mut clauses = Vec::new();
    for raw in inferred_vhosts.iter().take(6) {
        let safe_hint: String = raw
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .take(64)
            .collect();
        if safe_hint.len() < 3 {
            continue;
        }
        let pat = format!("*{safe_hint}*");
        if let Some(lit) = format_npl_quoted_literal(&pat) {
            clauses.push(format!(
                "(dst_endpoint.hostname={lit} OR http_request.url.hostname={lit})"
            ));
        }
    }
    if clauses.is_empty() {
        return None;
    }
    Some(format!("class_uid=4002 ({}) | head 600", clauses.join(" OR ")))
}

/// Relations that MUST NEVER self-excuse via `check_tenured_peer_rollout`
/// (privileged/sensitive, lateral movement, C2 egress, port/NXDOMAIN/spray probes).
pub(crate) fn is_peer_rollout_ineligible_relation(relation: &str, scoped_token: &str) -> bool {
    if is_privileged_or_sensitive_relation(relation)
        || is_privileged_or_sensitive_relation(scoped_token)
    {
        return true;
    }
    let rel = relation.trim().to_ascii_lowercase();
    matches!(
        rel.as_str(),
        "network.host_internal_lateral"
            | "network.process_destination"
            | "network.host_external_port"
            | "dns.host_nxdomain_novel"
            | "dns.host_rare_query_type"
            | "auth.password_spray"
            | "auth.nonexistent_user_probe"
            | "auth.nonstandard_device_name"
    ) || rel.contains("lateral")
        || rel.contains("beacon")
        || rel.contains("spray")
        || rel.contains("stuffing")
        || rel.contains("exfil")
        || rel.contains("persistence")
        || rel.contains("tamper")
}

/// Select the effective scan watermark across all per-source watermarks for a
/// tenant without letting a dead/decommissioned source pin the scan window to
/// `now - 24h` forever:
/// - Prefer `MIN(wm)` across sources active within the last 24h so lagging
///   live sources keep full overlap coverage.
/// - If NO source was active in the last 24h, fall back to `MAX(wm)` (which
///   `compute_correlator_scan_window` then bounds to `now - 24h`).
pub(crate) fn select_active_watermark_ms(watermarks: &[i64], now: DateTime<Utc>) -> Option<i64> {
    let cutoff_ms = (now - Duration::hours(24)).timestamp_millis();
    let active_min = watermarks
        .iter()
        .copied()
        .filter(|&ms| ms >= cutoff_ms)
        .min();
    active_min.or_else(|| watermarks.iter().copied().filter(|&ms| ms > 0).max())
}

/// Compute the scan start timestamp given the earliest stored active watermark
/// (`last_event_time_ms`) and the mandatory 30-minute late-arrival overlap buffer.
pub(crate) fn compute_correlator_scan_window(
    min_watermark_ms: Option<i64>,
    now: DateTime<Utc>,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = match min_watermark_ms.filter(|&ms| ms > 0) {
        Some(ms) => {
            let wm = Utc.timestamp_millis_opt(ms).single().unwrap_or(now);
            let overlapped = wm - Duration::seconds(LATE_ARRIVAL_OVERLAP_SECS);
            // Cap maximum single-tick catchup to 24h so a long sleep never OOMs.
            overlapped.max(now - Duration::hours(24))
        }
        None => now - Duration::seconds(INITIAL_LOOKBACK_SECS),
    };
    let end = if now <= start {
        start + Duration::seconds(1)
    } else {
        now
    };
    (start, end)
}

impl AppState {
    /// Start the leader-only Continuous Baseline Episode Correlator loop.
    ///
    /// Active ONLY when `nano/spool` (`self.nano_ocsf.is_some()` or
    /// `self.search_service.supports_deviations_dataset()`) is enabled; cleanly
    /// parked on ClickHouse deployments until graceful shutdown.
    pub(crate) fn start_baseline_episode_correlator(&self) -> tokio::task::JoinHandle<()> {
        let shutdown = self.shutdown_token();
        if self.nano_ocsf.is_none() && !self.search_service.supports_deviations_dataset() {
            tracing::info!(
                "Baseline episode correlator parked (requires nano/spool storage engine)"
            );
            return tokio::spawn(async move {
                shutdown.cancelled().await;
            });
        }

        let pool = self.pool.clone();
        let dual_pool = self.dual_pool.clone();
        let search_service = self.search_service.clone();
        let nano_ocsf = self.nano_ocsf.clone();
        let has_nano_ocsf = nano_ocsf.is_some();
        #[cfg(feature = "enterprise")]
        let melod_service = Arc::clone(&self.melod_service);
        let fence = self.leader_fence.clone();
        let node_id = self.node_id.clone();

        tokio::spawn(async move {
            let mut correlator =
                EpisodeCorrelator::new(MAX_OPEN_EPISODES, DEFAULT_HUB_DEGREE_THRESHOLD);
            let mut seen_cache = SeenDeviationCache::default();
            let mut tier0_cache = Tier0AssetCache::default();
            let mut noisy_tracker = NoisySubjectTracker::default();
            let mut rehydrated = false;
            let mut was_leader = false;
            let mut interval =
                tokio::time::interval(StdDuration::from_secs(CORRELATOR_POLL_SECS));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_retention_sweep: Option<DateTime<Utc>> = None;

            tracing::info!(
                node_id = %node_id,
                poll_secs = CORRELATOR_POLL_SECS,
                late_arrival_overlap_secs = LATE_ARRIVAL_OVERLAP_SECS,
                backlog_safety_overlap_secs = BACKLOG_SAFETY_OVERLAP_SECS,
                "Continuous baseline episode correlator started (leader-only, nano/spool)"
            );

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = interval.tick() => {}
                }
                if !fence.still_leader(&pool).await {
                    was_leader = false;
                    continue;
                }
                if !was_leader {
                    // Fresh leadership acquisition / failover: reset stale in-memory state
                    // and rehydrate recently-updated episodes from Postgres so overlap scans
                    // never re-form existing episodes or thrash `revision`.
                    correlator =
                        EpisodeCorrelator::new(MAX_OPEN_EPISODES, DEFAULT_HUB_DEGREE_THRESHOLD);
                    seen_cache = SeenDeviationCache::default();
                    tier0_cache = Tier0AssetCache::default();
                    noisy_tracker = NoisySubjectTracker::default();
                    rehydrated = false;
                    was_leader = true;
                }
                if !rehydrated {
                    match rehydrate_recent_episodes_from_pg(&pool, &mut correlator).await {
                        Ok(count) => {
                            rehydrated = true;
                            if count > 0 {
                                tracing::info!(
                                    rehydrated_episodes = count,
                                    "Rehydrated recent baseline episodes into correlator cache"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "Failed to rehydrate baseline episodes on startup; will retry next tick"
                            );
                        }
                    }
                }
                #[cfg(feature = "enterprise")]
                let ai_triage_active = melod_service.read().await.is_some();
                #[cfg(not(feature = "enterprise"))]
                let ai_triage_active = false;
                let risk_rt = CorrelatorRiskRuntime {
                    dual_pool: dual_pool.clone(),
                    has_nano_ocsf,
                    ai_triage_active,
                };
                if let Err(err) = run_correlator_tick(
                    &pool,
                    &search_service,
                    nano_ocsf.as_deref(),
                    &risk_rt,
                    &mut correlator,
                    &mut seen_cache,
                    &mut tier0_cache,
                    &mut noisy_tracker,
                )
                .await
                {
                    tracing::warn!(error = %err, "Baseline episode correlator tick failed");
                }

                // Leader-only bounded 90-day retention sweep (once per hour, 500 rows/batch).
                let now = Utc::now();
                let retention_due = last_retention_sweep.is_none_or(|prev| {
                    (now - prev).num_seconds() >= RETENTION_SWEEP_INTERVAL_SECS
                });
                if retention_due {
                    last_retention_sweep = Some(now);
                    match run_baseline_retention_sweep(&pool).await {
                        Ok((eps_del, rulings_del)) if eps_del > 0 || rulings_del > 0 => {
                            tracing::info!(
                                episodes_deleted = eps_del,
                                rulings_deleted = rulings_del,
                                "Baseline 90-day retention sweep removed expired rows"
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "Baseline 90-day retention sweep failed"
                            );
                        }
                    }
                }
            }
        })
    }
}

async fn run_baseline_retention_sweep(pool: &PgPool) -> Result<(u64, u64), String> {
    let episodes_deleted = sqlx::query(
        "DELETE FROM baseline_episodes \
          WHERE id IN ( \
              SELECT id FROM baseline_episodes \
               WHERE last_seen < NOW() - INTERVAL '90 days' \
               ORDER BY last_seen ASC \
               LIMIT $1 \
          )",
    )
    .bind(RETENTION_BATCH_LIMIT)
    .execute(pool)
    .await
    .map_err(|e| format!("retention delete baseline_episodes: {e}"))?
    .rows_affected();

    let rulings_deleted = sqlx::query(
        "DELETE FROM baseline_episode_rulings \
          WHERE id IN ( \
              SELECT id FROM baseline_episode_rulings \
               WHERE ruled_at < NOW() - INTERVAL '90 days' \
               ORDER BY ruled_at ASC \
               LIMIT $1 \
          )",
    )
    .bind(RETENTION_BATCH_LIMIT)
    .execute(pool)
    .await
    .map_err(|e| format!("retention delete baseline_episode_rulings: {e}"))?
    .rows_affected();

    Ok((episodes_deleted, rulings_deleted))
}

async fn upsert_correlator_watermark(
    pool: &PgPool,
    tenant_id: &str,
    source_type: &str,
    ev_ms: i64,
    ing_ms: i64,
) -> Result<(), String> {
    let safe_tenant = pg_safe_str(tenant_id);
    let safe_source = pg_safe_str(source_type);
    sqlx::query(
        "INSERT INTO baseline_correlator_watermarks \
             (tenant_id, source_type, last_event_time_ms, last_ingest_time_ms, updated_at) \
         VALUES ($1, $2, $3, $4, NOW()) \
         ON CONFLICT (tenant_id, source_type) DO UPDATE SET \
             last_event_time_ms = GREATEST(baseline_correlator_watermarks.last_event_time_ms, EXCLUDED.last_event_time_ms), \
             last_ingest_time_ms = GREATEST(baseline_correlator_watermarks.last_ingest_time_ms, EXCLUDED.last_ingest_time_ms), \
             updated_at = NOW()",
    )
    .bind(safe_tenant.as_ref())
    .bind(safe_source.as_ref())
    .bind(ev_ms)
    .bind(ing_ms)
    .execute(pool)
    .await
    .map_err(|e| format!("advance correlator watermark: {e}"))?;
    Ok(())
}

async fn set_backlog_cursor(
    pool: &PgPool,
    tenant_id: &str,
    cursor_ingest_ms: i64,
    cursor_uid: Option<&str>,
) -> Result<(), String> {
    let safe_tenant = pg_safe_str(tenant_id);
    let safe_uid = pg_safe_str(cursor_uid.unwrap_or(""));
    let res = sqlx::query(
        "INSERT INTO baseline_correlator_watermarks \
             (tenant_id, source_type, last_event_time_ms, last_ingest_time_ms, last_deviation_uid, updated_at) \
         VALUES ($1, $2, $3, $4, $5, NOW()) \
         ON CONFLICT (tenant_id, source_type) DO UPDATE SET \
             last_event_time_ms = EXCLUDED.last_event_time_ms, \
             last_ingest_time_ms = EXCLUDED.last_ingest_time_ms, \
             last_deviation_uid = EXCLUDED.last_deviation_uid, \
             updated_at = NOW()",
    )
    .bind(safe_tenant.as_ref())
    .bind(CORRELATOR_BACKLOG_SOURCE)
    .bind(cursor_ingest_ms)
    .bind(cursor_ingest_ms)
    .bind(safe_uid.as_ref())
    .execute(pool)
    .await;

    match res {
        Ok(_) => Ok(()),
        Err(err) if is_undefined_column_error(&err) => {
            // N-1 rolling upgrade before migration 440 adds `last_deviation_uid`.
            sqlx::query(
                "INSERT INTO baseline_correlator_watermarks \
                     (tenant_id, source_type, last_event_time_ms, last_ingest_time_ms, updated_at) \
                 VALUES ($1, $2, $3, $4, NOW()) \
                 ON CONFLICT (tenant_id, source_type) DO UPDATE SET \
                     last_event_time_ms = EXCLUDED.last_event_time_ms, \
                     last_ingest_time_ms = EXCLUDED.last_ingest_time_ms, \
                     updated_at = NOW()",
            )
            .bind(safe_tenant.as_ref())
            .bind(CORRELATOR_BACKLOG_SOURCE)
            .bind(cursor_ingest_ms)
            .bind(cursor_ingest_ms)
            .execute(pool)
            .await
            .map_err(|e| format!("persist correlator backlog cursor (legacy): {e}"))?;
            Ok(())
        }
        Err(err) => Err(format!("persist correlator backlog cursor: {err}")),
    }
}

/// Normalize a correlator tenant identifier, rejecting empty strings and reserved
/// internal sentinels (`__global__`, `INVALID_TENANT_SENTINEL`).
pub(crate) fn normalize_correlator_tenant(raw: &str) -> Option<String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty()
        || norm == CORRELATOR_BACKLOG_TENANT
        || norm == INVALID_TENANT_SENTINEL
    {
        return None;
    }
    Some(norm)
}

/// Extract every active tenant owning `dataset="deviations"` (`class_uid = 2099`) hot or
/// cold segments directly from an in-memory [`NanoMetadataSnapshot`] (zero `.seg` footer reads).
pub(crate) fn collect_deviation_tenants_from_metadata_snapshot(
    meta_snap: &NanoMetadataSnapshot,
) -> BTreeSet<String> {
    let mut tenants = BTreeSet::new();
    for seg in &meta_snap.hot_segments {
        if seg.class_uid != DEVIATION_CLASS_UID {
            continue;
        }
        if let Some(t) = normalize_correlator_tenant(&seg.tenant_id) {
            tenants.insert(t);
        }
        for raw in &seg.tenant_ids {
            if let Some(t) = normalize_correlator_tenant(raw) {
                tenants.insert(t);
            }
        }
    }
    for cold in &meta_snap.cold_segments {
        if cold.class_uid != DEVIATION_CLASS_UID {
            continue;
        }
        for raw in &cold.tenant_ids {
            if let Some(t) = normalize_correlator_tenant(raw) {
                tenants.insert(t);
            }
        }
    }
    tenants
}

/// Resolve the active backlog cursor for `tenant_id`, seamlessly inheriting a legacy
/// pre-multi-tenant `(__global__, __correlator_scan_cursor__)` cursor on `default_tenant`
/// during single-tenant rolling upgrades.
pub(crate) fn resolve_tenant_backlog_cursor(
    tenant_id: &str,
    default_tenant: &str,
    backlog_cursors: &HashMap<String, (i64, Option<String>)>,
) -> (Option<(i64, Option<String>)>, bool) {
    let norm = tenant_id.trim().to_ascii_lowercase();
    if let Some(cur) = backlog_cursors.get(&norm) {
        return (Some(cur.clone()), false);
    }
    if norm == default_tenant.trim().to_ascii_lowercase() {
        if let Some(legacy) = backlog_cursors.get(CORRELATOR_BACKLOG_TENANT) {
            return (Some(legacy.clone()), true);
        }
    }
    (None, false)
}

/// Discover all active tenants to correlate on this tick:
/// 1. Always includes `default_tenant` (preserving seamless single-tenant behavior).
/// 2. Live `nano/spool` `class_uid = 2099` hot/cold segment tenants from `metadata_snapshot()`.
/// 3. Existing watermark, definition, and episode tenants from PostgreSQL (N-1 safe).
async fn discover_active_correlator_tenants(
    pool: &PgPool,
    nano_ocsf: Option<&NanoOcsfBackend>,
    all_watermarks: &[(String, String, i64)],
    default_tenant: &str,
) -> Vec<String> {
    let mut tenants = BTreeSet::new();
    if let Some(def) = normalize_correlator_tenant(default_tenant) {
        tenants.insert(def);
    } else {
        tenants.insert("default".to_string());
    }

    if let Some(nano) = nano_ocsf {
        match nano.metadata_snapshot() {
            Ok(snap) => {
                tenants.extend(collect_deviation_tenants_from_metadata_snapshot(&snap));
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "baseline_correlator: metadata_snapshot unavailable for tenant discovery; using Postgres/default tenants"
                );
            }
        }
    }

    for (t, _, _) in all_watermarks {
        if let Some(norm) = normalize_correlator_tenant(t) {
            tenants.insert(norm);
        }
    }

    for sql in [
        "SELECT DISTINCT tenant_id FROM baseline_definitions",
        "SELECT DISTINCT tenant_id FROM baseline_episodes",
    ] {
        match sqlx::query_scalar::<_, String>(sql).fetch_all(pool).await {
            Ok(rows) => {
                for raw in rows {
                    if let Some(norm) = normalize_correlator_tenant(&raw) {
                        tenants.insert(norm);
                    }
                }
            }
            Err(err) if is_undefined_table_error(&err) => {}
            Err(err) => {
                tracing::debug!(error = %err, sql, "baseline_correlator: optional tenant discovery query failed");
            }
        }
    }

    tenants.into_iter().collect()
}

/// Load all per-`(tenant_id, source_type)` watermarks AND per-tenant backlog cursors
/// (`source_type = CORRELATOR_BACKLOG_SOURCE`) from `baseline_correlator_watermarks`.
async fn load_correlator_watermarks(
    pool: &PgPool,
) -> Result<
    (
        Vec<(String, String, i64)>,
        HashMap<String, (i64, Option<String>)>,
    ),
    String,
> {
    let rows_with_uid: Result<Vec<(String, String, i64, String)>, sqlx::Error> = sqlx::query_as(
        "SELECT tenant_id, source_type, \
                COALESCE(NULLIF(last_ingest_time_ms, 0), last_event_time_ms), \
                COALESCE(last_deviation_uid, '') \
           FROM baseline_correlator_watermarks",
    )
    .fetch_all(pool)
    .await;

    let rows: Vec<(String, String, i64, String)> = match rows_with_uid {
        Ok(r) => r,
        Err(err) if is_undefined_column_error(&err) => {
            let legacy: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT tenant_id, source_type, \
                        COALESCE(NULLIF(last_ingest_time_ms, 0), last_event_time_ms) \
                   FROM baseline_correlator_watermarks",
            )
            .fetch_all(pool)
            .await
            .map_err(|e| format!("read correlator watermarks (legacy): {e}"))?;
            legacy
                .into_iter()
                .map(|(t, s, ms)| (t, s, ms, String::new()))
                .collect()
        }
        Err(err) => return Err(format!("read correlator watermarks: {err}")),
    };

    let mut backlog_cursors: HashMap<String, (i64, Option<String>)> = HashMap::new();
    let mut watermark_triples: Vec<(String, String, i64)> = Vec::with_capacity(rows.len());

    for (t, s, ms, uid) in rows {
        let norm_t = t.trim().to_ascii_lowercase();
        if s == CORRELATOR_BACKLOG_SOURCE {
            if ms > 0 {
                let uid_opt = (!uid.trim().is_empty()).then(|| uid.trim().to_string());
                backlog_cursors.insert(norm_t, (ms, uid_opt));
            }
        } else {
            watermark_triples.push((norm_t, s, ms));
        }
    }

    Ok((watermark_triples, backlog_cursors))
}

#[derive(sqlx::FromRow)]
struct RehydrateEpisodeRow {
    id: Uuid,
    tenant_id: String,
    fingerprint: String,
    title: String,
    primary_subject: String,
    primary_subject_kind: String,
    families: Vec<String>,
    relations: Vec<String>,
    deviation_count: i32,
    max_surprise_bits: f64,
    priority_score: f64,
    coverage: String,
    active_days: i32,
    shadow: bool,
    privileged: bool,
    origin_source_types: Vec<String>,
    exemplar_event_uids: Vec<String>,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    measurements_json: serde_json::Value,
    baseline_version: i32,
    updated_at: DateTime<Utc>,
    fused_signals_json: serde_json::Value,
    asset_tier: Option<String>,
    entity_cohort: Option<String>,
}

/// Rehydrate recently-updated episodes (last 3 hours) from Postgres into the in-memory
/// [`EpisodeCorrelator`] on startup or leadership acquisition so overlap scans do not
/// re-form already-persisted episodes or thrash `revision`.
async fn rehydrate_recent_episodes_from_pg(
    pool: &PgPool,
    correlator: &mut EpisodeCorrelator,
) -> Result<usize, String> {
    let limit = i64::try_from(MAX_OPEN_EPISODES).unwrap_or(16_384);
    let rows_res: Result<Vec<RehydrateEpisodeRow>, sqlx::Error> = sqlx::query_as(
        "SELECT id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
                families, relations, deviation_count, max_surprise_bits, priority_score, \
                coverage, active_days, shadow, privileged, origin_source_types, \
                exemplar_event_uids, first_seen, last_seen, measurements_json, \
                baseline_version, updated_at, \
                COALESCE(fused_signals_json, '[]'::jsonb) AS fused_signals_json, \
                asset_tier, entity_cohort \
           FROM baseline_episodes \
          WHERE updated_at >= NOW() - INTERVAL '3 hours' \
          ORDER BY updated_at DESC \
          LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await;

    let rows: Vec<RehydrateEpisodeRow> = match rows_res {
        Ok(r) => r,
        Err(err) if is_undefined_column_error(&err) => sqlx::query_as(
            "SELECT id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
                    families, relations, deviation_count, max_surprise_bits, priority_score, \
                    coverage, active_days, shadow, privileged, origin_source_types, \
                    exemplar_event_uids, first_seen, last_seen, measurements_json, \
                    baseline_version, updated_at, \
                    '[]'::jsonb AS fused_signals_json, \
                    NULL::text AS asset_tier, \
                    NULL::text AS entity_cohort \
               FROM baseline_episodes \
              WHERE updated_at >= NOW() - INTERVAL '3 hours' \
              ORDER BY updated_at DESC \
              LIMIT $1",
        )
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(|e| format!("rehydrate baseline_episodes (legacy): {e}"))?,
        Err(err) => return Err(format!("rehydrate baseline_episodes: {err}")),
    };

    let mut inserted = 0usize;
    for row in rows {
        let measurements: Vec<BaselineMeasurementRecord> =
            serde_json::from_value(row.measurements_json).unwrap_or_default();
        let fused_signals: Vec<FusedRuleSignal> =
            serde_json::from_value(row.fused_signals_json).unwrap_or_default();
        let mut seen_deviation_uids = BTreeSet::new();
        let mut privileged_measurement_uids = BTreeSet::new();
        let mut max_fast_lane_ewma = 0.0f64;
        let mut max_priv_budget_30d = 0u32;
        for m in &measurements {
            if !m.deviation_uid.trim().is_empty() {
                seen_deviation_uids.insert(m.deviation_uid.clone());
                if is_privileged_or_sensitive_measurement(m) {
                    privileged_measurement_uids.insert(m.deviation_uid.clone());
                }
            }
            if m.fast_lane_ewma.is_finite() && m.fast_lane_ewma > max_fast_lane_ewma {
                max_fast_lane_ewma = m.fast_lane_ewma;
            }
            if m.privileged_budget_30d > max_priv_budget_30d {
                max_priv_budget_30d = m.privileged_budget_30d;
            }
        }
        let mut anchor_keys = BTreeSet::new();
        anchor_keys.insert(AnchorKey::actor(
            &row.primary_subject_kind,
            &row.primary_subject,
        ));
        let ep = CorrelatedEpisode {
            id: row.id,
            tenant_id: row.tenant_id.trim().to_ascii_lowercase(),
            fingerprint: row.fingerprint,
            title: row.title,
            primary_subject: row.primary_subject,
            primary_subject_kind: row.primary_subject_kind,
            anchor_keys,
            families: row.families.into_iter().collect(),
            relations: row.relations.into_iter().collect(),
            origin_source_types: row.origin_source_types.into_iter().collect(),
            exemplar_event_uids: row.exemplar_event_uids,
            seen_deviation_uids,
            measurements,
            privileged_measurement_uids,
            deviation_count: row.deviation_count,
            max_surprise_bits: row.max_surprise_bits,
            max_fast_lane_ewma,
            max_priv_budget_30d,
            priority_score: row.priority_score,
            coverage: row.coverage,
            active_days: row.active_days,
            shadow: row.shadow,
            privileged: row.privileged,
            first_seen: row.first_seen,
            last_seen: row.last_seen,
            last_touched_ms: row.updated_at.timestamp_millis(),
            baseline_version: row.baseline_version,
            raw_hostnames: BTreeSet::new(),
            tier0_asset: row
                .asset_tier
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("tier0")),
            entity_cohort: row.entity_cohort,
            fused_signals,
            noisy_subject_damping: 1.0,
        };
        if correlator.rehydrate_episode(ep) {
            inserted += 1;
        }
    }
    Ok(inserted)
}

/// Structural classification of episode persistence failures (Blocker #8 / P1-25).
///
/// Strictly allowlists genuine permanent per-episode data/constraint/serialization
/// corruption as [`PersistErrorClass::Poison`]; treats EVERY transient DB/pool/IO/
/// contention/resource error AND any unclassified/unknown error as
/// [`PersistErrorClass::Transient`] (fail-safe!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PersistErrorClass {
    /// Permanent single-episode data poison (SQLSTATE `22*` data exception,
    /// `23502`/`23503`/`23514`/`23P01` constraint violation, encode/serde failure).
    /// Quarantined so healthy episodes and watermarks proceed cleanly.
    Poison,
    /// Transient DB/pool/IO/lock/serialization/resource OR unknown error (fail-safe).
    /// Holds watermarks & backlog cursors so the next tick retries cleanly.
    Transient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EpisodePersistError {
    pub class: PersistErrorClass,
    pub sqlstate: Option<String>,
    pub message: String,
}

impl std::fmt::Display for EpisodePersistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(ref code) = self.sqlstate {
            write!(f, "[{:?} sqlstate={code}] {}", self.class, self.message)
        } else {
            write!(f, "[{:?}] {}", self.class, self.message)
        }
    }
}

/// Classify a PostgreSQL SQLSTATE code structurally:
/// - `Poison`: ONLY `22*` (data exception, e.g. `22021` invalid UTF-8 byte sequence,
///   `22001` string truncation, `22003` numeric out of range, `22P02` invalid text
///   representation) and explicit integrity constraints (`23502` NOT NULL, `23503` FK,
///   `23514` CHECK, `23P01` EXCLUSION).
/// - `Transient`: ALL contention/availability/resource codes (`40001`, `40P01`, `55P03`,
///   `53*`, `08*`, `57*`, `25006`, etc.) AND `None` or ANY unrecognized SQLSTATE (fail-safe!).
pub(crate) fn classify_sqlstate(code: Option<&str>) -> PersistErrorClass {
    let Some(c) = code.map(str::trim).filter(|s| !s.is_empty()) else {
        return PersistErrorClass::Transient;
    };
    if c.starts_with("22") || matches!(c, "23502" | "23503" | "23514" | "23P01") {
        PersistErrorClass::Poison
    } else {
        PersistErrorClass::Transient
    }
}

impl EpisodePersistError {
    pub(crate) fn from_sqlx(context: &str, err: sqlx::Error) -> Self {
        match &err {
            sqlx::Error::Database(db_err) => {
                let code = db_err.code().map(|c| c.into_owned());
                let class = classify_sqlstate(code.as_deref());
                Self {
                    class,
                    sqlstate: code,
                    message: format!("{context}: {err}"),
                }
            }
            sqlx::Error::Encode(_) => Self {
                class: PersistErrorClass::Poison,
                sqlstate: None,
                message: format!("{context}: {err}"),
            },
            // PoolTimedOut, PoolClosed, Io, Tls, Protocol, WorkerCrashed, Decode,
            // Configuration, and any other unclassified sqlx::Error fail-safe -> Transient!
            _ => Self {
                class: PersistErrorClass::Transient,
                sqlstate: None,
                message: format!("{context}: {err}"),
            },
        }
    }

    pub(crate) fn serialization(context: &str, err: serde_json::Error) -> Self {
        Self {
            class: PersistErrorClass::Poison,
            sqlstate: None,
            message: format!("{context}: {err}"),
        }
    }
}

/// Outcome of reconciling per-episode persistence results for a page.
#[derive(Debug, Default)]
pub(crate) struct EpisodePersistReconciliation {
    pub persisted_ok: usize,
    pub poison_failed: usize,
    pub transient_failed: usize,
    pub failed_episode_ids: BTreeSet<Uuid>,
    pub first_transient_err: Option<String>,
}

impl EpisodePersistReconciliation {
    /// Fail-safe cursor guard: hold watermark & backlog cursor whenever ANY episode
    /// failed with a transient/unclassified error (even when other episodes succeeded!).
    pub(crate) fn should_hold_cursor(&self) -> bool {
        self.transient_failed > 0
    }
}

/// Reconcile per-episode persistence results with structural poison-row isolation:
/// - Healthy episodes stay committed in `correlator`.
/// - Failed episodes are individually rolled back in `correlator`, logged with structured
///   `tracing::error!` (including `error_class` and `sqlstate`), and counted in
///   `nanosiem_baseline_correlator_persist_failures_total`.
/// - Genuine `Poison` failures quarantine only the poison episode so healthy episodes and
///   watermarks advance; ANY `Transient` (or unclassified) failure sets
///   `should_hold_cursor() == true` so watermarks and backlog cursors NEVER skip past it!
pub(crate) fn reconcile_episode_persist_results(
    correlator: &mut EpisodeCorrelator,
    undo_map: &mut HashMap<Uuid, Option<CorrelatedEpisode>>,
    results: Vec<(Uuid, Result<(), EpisodePersistError>)>,
) -> EpisodePersistReconciliation {
    let mut rec = EpisodePersistReconciliation::default();

    for (ep_id, r) in results {
        match r {
            Ok(()) => {
                rec.persisted_ok += 1;
            }
            Err(err) => {
                rec.failed_episode_ids.insert(ep_id);
                // Roll back ONLY the failed episode's state in `correlator` so its deviations
                // are not left permanently deduplicated while healthy episodes proceed cleanly.
                let prev = undo_map.remove(&ep_id).flatten();
                correlator.rollback_episode(ep_id, prev);
                metrics::counter!("nanosiem_baseline_correlator_persist_failures_total")
                    .increment(1);
                match err.class {
                    PersistErrorClass::Poison => {
                        rec.poison_failed += 1;
                        metrics::counter!(
                            "nanosiem_baseline_correlator_poison_quarantined_total"
                        )
                        .increment(1);
                        tracing::error!(
                            episode_id = %ep_id,
                            error_class = "poison",
                            sqlstate = err.sqlstate.as_deref().unwrap_or(""),
                            error = %err,
                            "Quarantined poison baseline episode; rolled back and continuing healthy episodes"
                        );
                    }
                    PersistErrorClass::Transient => {
                        rec.transient_failed += 1;
                        tracing::error!(
                            episode_id = %ep_id,
                            error_class = "transient",
                            sqlstate = err.sqlstate.as_deref().unwrap_or(""),
                            error = %err,
                            "Transient baseline episode persistence failure; holding watermark/cursor for retry"
                        );
                        if rec.first_transient_err.is_none() {
                            rec.first_transient_err = Some(err.to_string());
                        }
                    }
                }
            }
        }
    }

    rec
}

/// Record newly opened episodes in `noisy_tracker` strictly AFTER `persist_episode`
/// succeeds and strictly for non-`shadow` episodes (never on failed writes, merges, or shadow opens).
pub(crate) fn record_persisted_episode_opens(
    noisy_tracker: &mut NoisySubjectTracker,
    opened_ids: &BTreeSet<Uuid>,
    persisted_episodes: &[(Uuid, String, String, bool)],
    failed_episode_ids: &BTreeSet<Uuid>,
    now: DateTime<Utc>,
) {
    for (ep_id, tenant_id, subject, shadow) in persisted_episodes {
        if !*shadow && opened_ids.contains(ep_id) && !failed_episode_ids.contains(ep_id) {
            noisy_tracker.record_open(tenant_id, subject, now);
        }
    }
}

/// Shared dual-backend risk emission context threaded through correlator ticks.
#[derive(Clone)]
struct CorrelatorRiskRuntime {
    dual_pool: DualPool,
    has_nano_ocsf: bool,
    /// When `false` (open-core or enterprise without an active AI provider),
    /// non-shadow escalated episodes emit bounded correlator risk (`20..=35`).
    /// When `true`, `baseline_trips` owns post-triage emission so AI-suppressed
    /// episodes never receive speculative risk points.
    ai_triage_active: bool,
}

#[allow(clippy::too_many_arguments)]
async fn ingest_and_persist_deviations_page(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    risk_rt: &CorrelatorRiskRuntime,
    correlator: &mut EpisodeCorrelator,
    seen_cache: &mut SeenDeviationCache,
    tier0_snap: &Arc<Tier0AssetSnapshot>,
    noisy_tracker: &mut NoisySubjectTracker,
    parsed: Vec<DeviationInput>,
    now: DateTime<Utc>,
) -> Result<(usize, BTreeMap<(String, String), (i64, i64)>), String> {
    let mut per_source_max: BTreeMap<(String, String), (i64, i64)> = BTreeMap::new();
    let mut touched_ids: BTreeSet<Uuid> = BTreeSet::new();
    let mut opened_ids: BTreeSet<Uuid> = BTreeSet::new();
    let mut undo_map: HashMap<Uuid, Option<CorrelatedEpisode>> = HashMap::new();
    let mut dev_seen_candidates: Vec<((String, i64, String), Uuid)> = Vec::with_capacity(parsed.len());

    for dev in parsed {
        let key = (dev.tenant_id.clone(), dev.origin_source_type.clone());
        let ev_ms = dev.event_time.timestamp_millis();
        let ing_ms = dev.ingest_time.timestamp_millis();
        per_source_max
            .entry(key)
            .and_modify(|(max_ev, max_ing)| {
                if ev_ms > *max_ev {
                    *max_ev = ev_ms;
                }
                if ing_ms > *max_ing {
                    *max_ing = ing_ms;
                }
            })
            .or_insert((ev_ms, ing_ms));

        if seen_cache.contains(&dev.tenant_id, ing_ms, &dev.deviation_uid) {
            continue;
        }

        let seen_key = (dev.tenant_id.clone(), ing_ms, dev.deviation_uid.clone());
        match correlator.ingest_tracking_undo_at(dev, now, &mut undo_map) {
            nanosiem_core::behavior::CorrelateOutcome::Opened(id) => {
                opened_ids.insert(id);
                touched_ids.insert(id);
                dev_seen_candidates.push((seen_key, id));
            }
            nanosiem_core::behavior::CorrelateOutcome::Merged(id) => {
                touched_ids.insert(id);
                dev_seen_candidates.push((seen_key, id));
            }
            nanosiem_core::behavior::CorrelateOutcome::Duplicate(id) => {
                dev_seen_candidates.push((seen_key, id));
            }
        }
    }

    if touched_ids.is_empty() {
        for ((tenant, ing_ms, uid), _) in dev_seen_candidates {
            seen_cache.insert(&tenant, ing_ms, &uid);
        }
        return Ok((0, per_source_max));
    }

    // Prioritize non-shadow, Tier-0, and high-surprise SSRF/web-breach candidates for expensive
    // search enrichments while damping noisy non-privileged, non-Tier-0 subjects so noisy boxes
    // never starve `MAX_ENRICHED_EPISODES_PER_PAGE`. When Tier-0 cache status is unknown,
    // fail closed and never damp potential crown jewels!
    let tier0_unknown = !tier0_snap.is_tier0_status_known();
    let mut touched_eps: Vec<CorrelatedEpisode> = touched_ids
        .into_iter()
        .filter_map(|ep_id| correlator.episode_by_id(ep_id).cloned())
        .map(|mut ep| {
            let is_tier0 = ep.tier0_asset
                || tier0_snap.is_tier0(
                    &ep.tenant_id,
                    &ep.primary_subject_kind,
                    &ep.primary_subject,
                    &ep.raw_hostnames,
                );
            ep.tier0_asset = is_tier0;
            let damping = noisy_tracker.damping_for(
                &ep.tenant_id,
                &ep.primary_subject,
                ep.privileged,
                is_tier0 || tier0_unknown,
                now,
            );
            ep.apply_noisy_subject_damping(damping);
            ep
        })
        .collect();
    sort_touched_episodes_for_persistence(&mut touched_eps);

    let persist_items: Vec<(CorrelatedEpisode, bool)> = touched_eps
        .into_iter()
        .enumerate()
        .map(|(idx, ep)| {
            let eligible_for_enrich = idx < MAX_ENRICHED_EPISODES_PER_PAGE
                && (!ep.shadow
                    || ep.max_surprise_bits >= RISK_SHADOW_PROMOTE_MIN_SURPRISE_BITS
                    || (ep.tier0_asset && ep.max_surprise_bits >= 6.0)
                    || (ep.families.contains("network") && ep.max_surprise_bits >= 8.0));
            (ep, eligible_for_enrich)
        })
        .collect();

    let persist_outcomes: Vec<(Uuid, String, String, bool, Result<(), EpisodePersistError>)> =
        stream::iter(persist_items)
            .map(|(mut ep, enrich_searches)| {
                let tier0 = Arc::clone(tier0_snap);
                let risk_rt = risk_rt.clone();
                async move {
                    let id = ep.id;
                    let res = persist_episode(
                        pool,
                        search_service,
                        &risk_rt,
                        &mut ep,
                        &tier0,
                        now,
                        enrich_searches,
                    )
                    .await;
                    (id, ep.tenant_id, ep.primary_subject, ep.shadow, res)
                }
            })
            .buffer_unordered(EPISODE_PERSIST_CONCURRENCY)
            .collect()
            .await;

    let mut persisted_meta: Vec<(Uuid, String, String, bool)> =
        Vec::with_capacity(persist_outcomes.len());
    let mut results: Vec<(Uuid, Result<(), EpisodePersistError>)> =
        Vec::with_capacity(persist_outcomes.len());
    for (id, tenant_id, subject, shadow, res) in persist_outcomes {
        persisted_meta.push((id, tenant_id, subject, shadow));
        results.push((id, res));
    }

    let rec = reconcile_episode_persist_results(correlator, &mut undo_map, results);

    // Count newly opened non-shadow episodes ONLY after persistence succeeds!
    record_persisted_episode_opens(
        noisy_tracker,
        &opened_ids,
        &persisted_meta,
        &rec.failed_episode_ids,
        now,
    );

    // Commit ONLY deviations whose episode did NOT fail persistence into `seen_cache`.
    for ((tenant, ing_ms, uid), ep_id) in dev_seen_candidates {
        if !rec.failed_episode_ids.contains(&ep_id) {
            seen_cache.insert(&tenant, ing_ms, &uid);
        }
    }

    // Fail-safe cursor guard (Blocker #8 / P1-25): if ANY episode in the page failed
    // with a transient or unclassified error (even when other episodes succeeded!),
    // abort and HOLD watermarks + backlog cursor so the next tick retries cleanly.
    if rec.should_hold_cursor() {
        return Err(rec
            .first_transient_err
            .unwrap_or_else(|| "transient baseline episode persistence failure".to_string()));
    }

    Ok((rec.persisted_ok, per_source_max))
}

#[allow(clippy::too_many_arguments)]
async fn run_tenant_correlator_tick(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    risk_rt: &CorrelatorRiskRuntime,
    correlator: &mut EpisodeCorrelator,
    seen_cache: &mut SeenDeviationCache,
    tier0_snap: &Arc<Tier0AssetSnapshot>,
    noisy_tracker: &mut NoisySubjectTracker,
    tenant_id: &str,
    default_tenant: &str,
    tenant_watermarks: &[(String, String, i64)],
    backlog_cursors: &HashMap<String, (i64, Option<String>)>,
    now: DateTime<Utc>,
) -> Result<(usize, i64), String> {
    let now_ms = now.timestamp_millis();
    let (frontier_wm_ms, lagging_sources) =
        partition_frontier_and_lagging_watermarks(tenant_watermarks, now);
    let (tenant_backlog_cursor, inherited_legacy_cursor) =
        resolve_tenant_backlog_cursor(tenant_id, default_tenant, backlog_cursors);
    let plan = compute_tick_scan_plan(frontier_wm_ms, tenant_backlog_cursor.clone(), now);
    let window_end_ms = plan.window_end.timestamp_millis();
    // Wide event_time envelope so segments holding late-arriving CloudTrail/Okta/batch
    // deviations (older event_time, recent ingest_time_ms) are NEVER pruned!
    let envelope_end = now + Duration::minutes(5);

    let mut total_persisted = 0usize;
    let mut total_rows_scanned = 0usize;

    // Phase 1 (Backlog Safety Overlap Pass): when resuming a backlog cursor, ALWAYS sweep
    // the bounded safety overlap window `[window_start, forward_cursor_ms]` behind the
    // forward cursor (deduplicated via `seen_cache`) so rows published slightly out-of-order
    // across nodes or concurrent flushes are NEVER skipped in backlog mode!
    if let Some((fwd_ms, _)) = plan.forward_cursor.as_ref() {
        let overlap_start_ms = plan.window_start.timestamp_millis();
        let mut upper_ms = *fwd_ms;
        let mut upper_uid: Option<String> = None;

        for _overlap_page in 0..MAX_BACKLOG_OVERLAP_PAGES {
            let Some(query) = build_deviations_overlap_query(
                overlap_start_ms,
                upper_ms,
                upper_uid.as_deref(),
                None,
                None,
            ) else {
                break;
            };
            let env_start = plan.window_start - Duration::days(LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS);
            let req = SearchRequest {
                query,
                time_range: TimeRangeInput::new(env_start, envelope_end),
                limit: Some(MAX_DEVIATIONS_PER_POLL),
                offset: Some(0),
                include_sql: Some(false),
                skip_histogram: true,
                skip_field_stats: true,
                use_cache: false,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: Some("background".to_string()),
                dataset: Some("deviations".to_string()),
            };
            let rows = search_for_tenant(search_service, tenant_id, req)
                .await
                .map_err(|e| format!("search dataset=deviations overlap (tenant={tenant_id}): {e}"))?;
            if rows.is_empty() {
                break;
            }
            let raw_count = rows.len();
            total_rows_scanned += raw_count;

            let mut parsed: Vec<DeviationInput> = rows
                .iter()
                .filter_map(|row| parse_deviation_row_with_ingest_time(row, tenant_id))
                .filter(|d| d.tenant_id.eq_ignore_ascii_case(tenant_id))
                .collect();
            let page_min_ingest: Option<(i64, String)> = parsed
                .iter()
                .map(|d| (d.ingest_time.timestamp_millis(), d.deviation_uid.clone()))
                .min();
            parsed.sort_by_key(|d| d.event_time);

            let (overlap_persisted, overlap_source_max) = ingest_and_persist_deviations_page(
                pool,
                search_service,
                risk_rt,
                correlator,
                seen_cache,
                tier0_snap,
                noisy_tracker,
                parsed,
                now,
            )
            .await?;
            total_persisted += overlap_persisted;
            for ((row_tenant, source_type), (ev_ms, ing_ms)) in overlap_source_max {
                if let Err(err) =
                    upsert_correlator_watermark(pool, &row_tenant, &source_type, ev_ms, ing_ms)
                        .await
                {
                    tracing::error!(
                        tenant_id = %row_tenant,
                        source_type = %source_type,
                        error = %err,
                        "Failed to advance per-source correlator watermark from overlap pass; continuing"
                    );
                }
            }

            if raw_count < MAX_DEVIATIONS_PER_POLL {
                break;
            }
            let Some((min_ing_ms, min_uid)) = page_min_ingest else {
                break;
            };
            let Some((next_upper_ms, next_upper_uid)) = retreat_ingest_page_cursor(
                overlap_start_ms,
                upper_ms,
                upper_uid.as_deref(),
                min_ing_ms,
                Some(min_uid.as_str()),
            ) else {
                break;
            };
            upper_ms = next_upper_ms;
            upper_uid = next_upper_uid;
        }
    }

    // Phase 2 (Monotonic Forward Pass): strictly bound to `tenant_id` via `search_for_tenant`
    // (`with_gdpr_tenant`), starting from `forward_cursor` in backlog mode (guaranteeing strict
    // monotonic forward progress without livelocking on overlap!) or `window_start` in normal mode.
    let (mut cursor_ingest_ms, mut cursor_uid) = match plan.forward_cursor {
        Some((ms, uid)) => (ms, uid),
        None => (plan.window_start.timestamp_millis(), None),
    };

    let mut caught_up = true;
    let mut next_backlog_cursor: Option<(i64, Option<String>)> = None;

    for page in 0..MAX_PAGES_PER_TICK {
        let Some(query) =
            build_deviations_scan_query(cursor_ingest_ms, cursor_uid.as_deref(), None, None)
        else {
            break;
        };
        let cursor_dt = Utc
            .timestamp_millis_opt(cursor_ingest_ms)
            .single()
            .unwrap_or(plan.window_start);
        let envelope_start = cursor_dt - Duration::days(LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS);

        let req = SearchRequest {
            query,
            time_range: TimeRangeInput::new(envelope_start, envelope_end),
            limit: Some(MAX_DEVIATIONS_PER_POLL),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("background".to_string()),
            dataset: Some("deviations".to_string()),
        };

        let rows = search_for_tenant(search_service, tenant_id, req)
            .await
            .map_err(|e| format!("search dataset=deviations (tenant={tenant_id}): {e}"))?;

        if rows.is_empty() {
            break;
        }
        let raw_count = rows.len();
        total_rows_scanned += raw_count;

        let mut parsed: Vec<DeviationInput> = rows
            .iter()
            .filter_map(|row| parse_deviation_row_with_ingest_time(row, tenant_id))
            .filter(|d| d.tenant_id.eq_ignore_ascii_case(tenant_id))
            .collect();

        // Capture the page's monotonic `(ingest_time_ms, deviation_uid)` high-water mark
        // BEFORE sorting by `event_time` for anchor correlation!
        let page_max_ingest: Option<(i64, String)> = parsed
            .iter()
            .map(|d| (d.ingest_time.timestamp_millis(), d.deviation_uid.clone()))
            .max();

        // Sort chronologically by event_time so non-transitive anchors open cleanly.
        parsed.sort_by_key(|d| d.event_time);

        let (page_persisted, per_source_max) = ingest_and_persist_deviations_page(
            pool,
            search_service,
            risk_rt,
            correlator,
            seen_cache,
            tier0_snap,
            noisy_tracker,
            parsed,
            now,
        )
        .await?;
        total_persisted += page_persisted;

        for ((row_tenant, source_type), (ev_ms, ing_ms)) in per_source_max {
            if let Err(err) =
                upsert_correlator_watermark(pool, &row_tenant, &source_type, ev_ms, ing_ms).await
            {
                tracing::error!(
                    tenant_id = %row_tenant,
                    source_type = %source_type,
                    error = %err,
                    "Failed to advance per-source correlator watermark; continuing"
                );
            }
        }

        if raw_count < MAX_DEVIATIONS_PER_POLL {
            break;
        }

        let Some((max_ing_ms, max_uid)) = page_max_ingest else {
            tracing::warn!(
                tenant_id,
                raw_count,
                cursor_ingest_ms,
                "Baseline episode correlator received full page with zero parseable deviations; stopping tick"
            );
            break;
        };
        let (next_ms, next_uid) = advance_ingest_page_cursor(
            cursor_ingest_ms,
            cursor_uid.as_deref(),
            max_ing_ms,
            Some(max_uid.as_str()),
        );

        if next_ms > window_end_ms {
            break;
        }
        if page + 1 == MAX_PAGES_PER_TICK {
            caught_up = false;
            next_backlog_cursor = Some((next_ms, next_uid));
            break;
        }
        cursor_ingest_ms = next_ms;
        cursor_uid = next_uid;
    }

    let mut tenant_lag_secs = 0i64;
    if !caught_up {
        if let Some((cursor_ms, ref uid_opt)) = next_backlog_cursor {
            set_backlog_cursor(pool, tenant_id, cursor_ms, uid_opt.as_deref()).await?;
            if inherited_legacy_cursor {
                let _ = set_backlog_cursor(pool, CORRELATOR_BACKLOG_TENANT, 0, None).await;
            }
            let lag_secs = (window_end_ms.saturating_sub(cursor_ms)).max(0) / 1_000;
            tenant_lag_secs = lag_secs;
            metrics::counter!("nanosiem_baseline_correlator_cap_hits_total").increment(1);
            tracing::warn!(
                tenant_id,
                pages_scanned = MAX_PAGES_PER_TICK,
                rows_scanned = total_rows_scanned,
                cursor_ingest_time_ms = cursor_ms,
                cursor_uid = uid_opt.as_deref().unwrap_or(""),
                lag_secs,
                resuming_backlog = plan.resuming_backlog,
                "Baseline episode correlator hit per-tick scan cap; persisted forward ingest cursor to resume on next tick"
            );
        }
    } else {
        if tenant_backlog_cursor.is_some() {
            set_backlog_cursor(pool, tenant_id, 0, None).await?;
            if inherited_legacy_cursor {
                let _ = set_backlog_cursor(pool, CORRELATOR_BACKLOG_TENANT, 0, None).await;
            }
        }

        // Scan lagging sparse sources independently (tenant-scoped, ingest-time ordered,
        // wide 7d event-time envelope) and advance each source's watermark even when empty!
        for (lag_tenant, lag_source, lag_wm_ms) in lagging_sources {
            let (src_start, _) = compute_correlator_scan_window(Some(lag_wm_ms), now);
            let src_start_ms = src_start.timestamp_millis();
            let Some(query) = build_source_catchup_query(&lag_source, &lag_tenant, src_start_ms)
            else {
                upsert_correlator_watermark(pool, &lag_tenant, &lag_source, window_end_ms, now_ms)
                    .await?;
                continue;
            };
            let src_env_start = src_start - Duration::days(LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS);
            let req = SearchRequest {
                query,
                time_range: TimeRangeInput::new(src_env_start, envelope_end),
                limit: Some(MAX_DEVIATIONS_PER_POLL),
                offset: Some(0),
                include_sql: Some(false),
                skip_histogram: true,
                skip_field_stats: true,
                use_cache: false,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: Some("background".to_string()),
                dataset: Some("deviations".to_string()),
            };
            let Ok(rows) = search_for_tenant(search_service, &lag_tenant, req).await else {
                continue;
            };
            let raw_count = rows.len();
            if raw_count == 0 {
                upsert_correlator_watermark(pool, &lag_tenant, &lag_source, window_end_ms, now_ms)
                    .await?;
                continue;
            }
            let mut parsed: Vec<DeviationInput> = rows
                .iter()
                .filter_map(|row| parse_deviation_row_with_ingest_time(row, &lag_tenant))
                .filter(|d| d.tenant_id.eq_ignore_ascii_case(&lag_tenant))
                .collect();
            let page_max_ing_ms = parsed
                .iter()
                .map(|d| d.ingest_time.timestamp_millis())
                .max();
            let page_max_ev_ms = parsed
                .iter()
                .map(|d| d.event_time.timestamp_millis())
                .max()
                .unwrap_or(window_end_ms);
            parsed.sort_by_key(|d| d.event_time);
            if !parsed.is_empty() {
                let (persisted, _) = ingest_and_persist_deviations_page(
                    pool,
                    search_service,
                    risk_rt,
                    correlator,
                    seen_cache,
                    tier0_snap,
                    noisy_tracker,
                    parsed,
                    now,
                )
                .await?;
                total_persisted += persisted;
            }
            let new_ing_wm = if raw_count < MAX_DEVIATIONS_PER_POLL {
                now_ms
            } else if let Some(m) = page_max_ing_ms {
                m.max(lag_wm_ms).saturating_add(1).min(now_ms)
            } else {
                lag_wm_ms
            };
            upsert_correlator_watermark(pool, &lag_tenant, &lag_source, page_max_ev_ms, new_ing_wm)
                .await?;
        }
    }

    if total_persisted > 0 {
        tracing::info!(
            tenant_id,
            persisted = total_persisted,
            window_end = %plan.window_end,
            caught_up,
            "Baseline episode correlator persisted episodes"
        );
    }

    Ok((total_persisted, tenant_lag_secs))
}

#[allow(clippy::too_many_arguments)]
async fn run_correlator_tick(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    nano_ocsf: Option<&NanoOcsfBackend>,
    risk_rt: &CorrelatorRiskRuntime,
    correlator: &mut EpisodeCorrelator,
    seen_cache: &mut SeenDeviationCache,
    tier0_cache: &mut Tier0AssetCache,
    noisy_tracker: &mut NoisySubjectTracker,
) -> Result<usize, String> {
    let default_tenant = nanosiem_core::search::external_executor::current_gdpr_tenant()
        .unwrap_or_else(nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id)
        .trim()
        .to_ascii_lowercase();

    let now = Utc::now();
    correlator.prune_expired(now);
    seen_cache.prune_before((now - Duration::hours(24)).timestamp_millis());
    noisy_tracker.prune(now);
    tier0_cache.refresh_if_stale(pool, now).await;
    let tier0_snap = tier0_cache.snapshot();

    // Load ALL per-(tenant_id, source_type) ingest-time watermarks & per-tenant backlog cursors.
    let (all_watermarks, backlog_cursors) = load_correlator_watermarks(pool).await?;
    let active_tenants =
        discover_active_correlator_tenants(pool, nano_ocsf, &all_watermarks, &default_tenant).await;

    let mut total_persisted = 0usize;
    let mut max_lag_secs = 0i64;
    let mut tenant_errors: Vec<String> = Vec::new();

    for tenant_id in active_tenants {
        let tenant_wms: Vec<(String, String, i64)> = all_watermarks
            .iter()
            .filter(|(t, _, _)| t.eq_ignore_ascii_case(&tenant_id))
            .cloned()
            .collect();
        match run_tenant_correlator_tick(
            pool,
            search_service,
            risk_rt,
            correlator,
            seen_cache,
            &tier0_snap,
            noisy_tracker,
            &tenant_id,
            &default_tenant,
            &tenant_wms,
            &backlog_cursors,
            now,
        )
        .await
        {
            Ok((persisted, lag_secs)) => {
                total_persisted += persisted;
                if lag_secs > max_lag_secs {
                    max_lag_secs = lag_secs;
                }
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    error = %err,
                    "Baseline episode correlator tick failed for tenant; cursor held for retry"
                );
                tenant_errors.push(format!("{tenant_id}: {err}"));
            }
        }
    }

    metrics::gauge!("nanosiem_baseline_correlator_lag_seconds").set(max_lag_secs as f64);

    if !tenant_errors.is_empty() {
        return Err(tenant_errors.join("; "));
    }

    Ok(total_persisted)
}

/// Row returned by [`ACTIVE_CHANGE_WINDOWS_SQL`].
#[derive(Debug, Clone)]
pub(crate) struct ActiveChangeWindowRow {
    pub id: Uuid,
    pub window_kind: String,
    pub scope_kind: String,
    pub scope_value: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
}

/// Strictly check full containment: the episode's `[ep_first_seen, ep_last_seen]` MUST
/// lie completely inside `[window_starts_at, window_ends_at]` (never partial overlap!).
pub(crate) fn change_window_contains_episode(
    window_starts_at: DateTime<Utc>,
    window_ends_at: DateTime<Utc>,
    ep_first_seen: DateTime<Utc>,
    ep_last_seen: DateTime<Utc>,
) -> bool {
    ep_first_seen <= ep_last_seen
        && ep_first_seen >= window_starts_at
        && ep_last_seen <= window_ends_at
}

/// Select cleanly scoped `(active_analyst_window_ref, deploy_marker_ref)` from candidate
/// change windows:
/// - Rejects any window that does NOT fully contain `[ep_first_seen, ep_last_seen]`.
/// - For each window kind (`change` / `deploy`), if a broader `entity`/`cohort`/`tenant`
///   window contains the episode, emits `change_window:<id>` / `deploy_window:<id>`.
/// - If ONLY `relation`-scoped window(s) contain the episode, encodes the exact relation
///   scope suffix (`change_window:<id>|relation:<rel1>,<rel2>`) so `episodes.rs` covers ONLY
///   matching relations and NEVER grants a blanket check to unrelated relations!
pub(crate) fn select_active_change_window_refs(
    rows: &[ActiveChangeWindowRow],
    ep_first_seen: DateTime<Utc>,
    ep_last_seen: DateTime<Utc>,
) -> (Option<String>, Option<String>) {
    let mut broad_change_id: Option<Uuid> = None;
    let mut broad_deploy_id: Option<Uuid> = None;
    let mut rel_change_id: Option<Uuid> = None;
    let mut rel_change_scopes: BTreeSet<String> = BTreeSet::new();
    let mut rel_deploy_id: Option<Uuid> = None;
    let mut rel_deploy_scopes: BTreeSet<String> = BTreeSet::new();

    for row in rows {
        if !change_window_contains_episode(row.starts_at, row.ends_at, ep_first_seen, ep_last_seen) {
            continue;
        }
        let kind = row.window_kind.trim().to_ascii_lowercase();
        let scope_kind = row.scope_kind.trim().to_ascii_lowercase();
        let clean_scope_val = row
            .scope_value
            .trim()
            .to_ascii_lowercase()
            .replace(['|', ','], "");

        match (kind.as_str(), scope_kind.as_str()) {
            ("change", "entity" | "cohort" | "tenant") => {
                if broad_change_id.is_none() {
                    broad_change_id = Some(row.id);
                }
            }
            ("change", "relation") => {
                if !clean_scope_val.is_empty() {
                    if rel_change_id.is_none() {
                        rel_change_id = Some(row.id);
                    }
                    rel_change_scopes.insert(clean_scope_val);
                }
            }
            ("deploy", "entity" | "cohort" | "tenant") => {
                if broad_deploy_id.is_none() {
                    broad_deploy_id = Some(row.id);
                }
            }
            ("deploy", "relation") => {
                if !clean_scope_val.is_empty() {
                    if rel_deploy_id.is_none() {
                        rel_deploy_id = Some(row.id);
                    }
                    rel_deploy_scopes.insert(clean_scope_val);
                }
            }
            _ => {}
        }
    }

    let change_ref = if let Some(id) = broad_change_id {
        Some(format!("change_window:{id}"))
    } else if let Some(id) = rel_change_id {
        let rels: Vec<String> = rel_change_scopes.into_iter().collect();
        (!rels.is_empty()).then(|| format!("change_window:{id}|relation:{}", rels.join(",")))
    } else {
        None
    };

    let deploy_ref = if let Some(id) = broad_deploy_id {
        Some(format!("deploy_window:{id}"))
    } else if let Some(id) = rel_deploy_id {
        let rels: Vec<String> = rel_deploy_scopes.into_iter().collect();
        (!rels.is_empty()).then(|| format!("deploy_window:{id}|relation:{}", rels.join(",")))
    } else {
        None
    };

    (change_ref, deploy_ref)
}

async fn lookup_active_change_windows(
    pool: &PgPool,
    tenant_id: &str,
    ep: &CorrelatedEpisode,
    resolved_cohort: Option<&str>,
) -> (Option<String>, Option<String>) {
    let mut cohort_candidates: BTreeSet<String> = BTreeSet::new();
    if let Some(c) = resolved_cohort.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = c.to_ascii_lowercase();
        cohort_candidates.insert(lower.clone());
        if let Some(stripped) = lower.strip_prefix("host:") {
            if !stripped.is_empty() {
                cohort_candidates.insert(stripped.to_string());
            }
        }
    }
    if ep.primary_subject_kind.eq_ignore_ascii_case("host") {
        let shape = canonicalize_hostname_shape(&ep.primary_subject).to_ascii_lowercase();
        if !shape.is_empty() && !shape.starts_with("single:") {
            cohort_candidates.insert(shape);
        }
    }
    let cohort_vec: Vec<String> = cohort_candidates.into_iter().collect();

    let entity_candidates = Tier0AssetSnapshot::candidate_values(
        &ep.primary_subject,
        &ep.primary_subject_kind,
        &ep.raw_hostnames,
    );

    let mut relation_candidates: BTreeSet<String> = ep
        .relations
        .iter()
        .map(|r| r.trim().to_ascii_lowercase())
        .filter(|r| !r.is_empty())
        .collect();
    for m in &ep.measurements {
        let rel = m.relation.trim().to_ascii_lowercase();
        if !rel.is_empty() {
            relation_candidates.insert(rel);
        }
        let tok = format_behavior_scope_token(&m.relation, &m.object);
        if !tok.is_empty() {
            relation_candidates.insert(tok);
        }
    }
    let relations_vec: Vec<String> = relation_candidates.into_iter().collect();

    let safe_tenant = pg_safe_str(tenant_id);
    let safe_entities: Vec<String> = pg_safe_strings(&entity_candidates).into_owned();
    let safe_cohorts: Vec<String> = pg_safe_strings(&cohort_vec).into_owned();
    let safe_relations: Vec<String> = pg_safe_strings(&relations_vec).into_owned();

    let rows: Result<
        Vec<(Uuid, String, String, String, DateTime<Utc>, DateTime<Utc>)>,
        sqlx::Error,
    > = sqlx::query_as(ACTIVE_CHANGE_WINDOWS_SQL)
        .bind(safe_tenant.as_ref())
        .bind(ep.first_seen)
        .bind(ep.last_seen)
        .bind(&safe_cohorts)
        .bind(&safe_entities)
        .bind(&safe_relations)
        .bind(SYSTEM_AI_USER_ID)
        .fetch_all(pool)
        .await;

    let rows = match rows {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
            return (None, None);
        }
        Err(err) => {
            tracing::warn!(error = %err, "baseline_correlator: baseline_change_windows lookup failed (fail closed)");
            return (None, None);
        }
    };

    let parsed: Vec<ActiveChangeWindowRow> = rows
        .into_iter()
        .map(
            |(id, window_kind, scope_kind, scope_value, starts_at, ends_at)| ActiveChangeWindowRow {
                id,
                window_kind,
                scope_kind,
                scope_value,
                starts_at,
                ends_at,
            },
        )
        .collect();
    select_active_change_window_refs(&parsed, ep.first_seen, ep.last_seen)
}

#[cfg(feature = "enterprise")]
async fn lookup_active_agent_suppression(
    pool: &PgPool,
    ep: &CorrelatedEpisode,
    is_tier0: bool,
    behavior_tokens: &[String],
    ep_sources: &[String],
) -> Option<String> {
    if ep.privileged
        || is_tier0
        || ep.measurements.iter().any(is_privileged_or_sensitive_measurement)
        || behavior_tokens.is_empty()
        || ep_sources.is_empty()
    {
        return None;
    }

    let norm_tenant = {
        let t = ep.tenant_id.trim().to_ascii_lowercase();
        if t.is_empty() {
            "default".to_string()
        } else {
            t
        }
    };
    let safe_tenant = pg_safe_str(&norm_tenant);
    let safe_subject = pg_safe_str(&ep.primary_subject);
    let safe_sources: Vec<String> = pg_safe_strings(ep_sources).into_owned();

    let rows: Result<Vec<(Uuid, serde_json::Value)>, sqlx::Error> =
        sqlx::query_as(ACTIVE_AGENT_SUPPRESSION_SQL)
            .bind(safe_tenant.as_ref())
            .bind(safe_subject.as_ref())
            .bind(&safe_sources)
            .fetch_all(pool)
            .await;

    let candidates = match rows {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
            return None;
        }
        Err(err) => {
            tracing::debug!(error = %err, "baseline_correlator: hunt_suppressions agent lookup failed (fail closed)");
            return None;
        }
    };

    for (supp_id, suppressed_behaviors_json) in candidates {
        let supp_tokens = extract_prior_ruling_tokens(Some(&suppressed_behaviors_json), None);
        let matched = match_prior_ruling_behaviors(behavior_tokens, &supp_tokens, false);
        if !matched.is_empty() {
            if let Err(err) = sqlx::query(
                "UPDATE hunt_suppressions \
                    SET match_count = match_count + 1, \
                        last_matched_at = NOW() \
                  WHERE id = $1 \
                    AND revoked_at IS NULL \
                    AND lapsed_at IS NULL \
                    AND expires_at > NOW()",
            )
            .bind(supp_id)
            .execute(pool)
            .await
            {
                if !is_undefined_table_error(&err) && !is_undefined_column_error(&err) {
                    tracing::debug!(
                        suppression_id = %supp_id,
                        error = %err,
                        "baseline_correlator: failed to increment hunt_suppressions.match_count"
                    );
                }
            }
            return Some(supp_id.to_string());
        }
    }

    None
}

#[cfg(not(feature = "enterprise"))]
async fn lookup_active_agent_suppression(
    _pool: &PgPool,
    _ep: &CorrelatedEpisode,
    _is_tier0: bool,
    _behavior_tokens: &[String],
    _ep_sources: &[String],
) -> Option<String> {
    None
}

async fn search_weak_detection_signals(
    search_service: &nanosiem_core::SearchService,
    ep: &CorrelatedEpisode,
) -> Vec<serde_json::Value> {
    let raw_host = ep
        .raw_hostnames
        .iter()
        .map(String::as_str)
        .find(|h| !h.trim().is_empty() && !h.trim().eq_ignore_ascii_case(ep.primary_subject.trim()));
    let Some(query) =
        build_weak_signal_fusion_query(&ep.primary_subject_kind, &ep.primary_subject, raw_host)
    else {
        return Vec::new();
    };
    let req = SearchRequest {
        query,
        time_range: TimeRangeInput::new(
            ep.first_seen - Duration::minutes(15),
            ep.last_seen + Duration::minutes(15),
        ),
        limit: Some(WEAK_SIGNAL_FUSION_LIMIT),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: Some("background".to_string()),
        // Leave `dataset: None` so unrestricted correlator search covers BOTH internal
        // nano `class_uid=2004` signals AND external vendor `class_uid=2004` findings!
        dataset: None,
    };
    match tokio::time::timeout(
        StdDuration::from_secs(WEAK_SIGNAL_FUSION_TIMEOUT_SECS),
        search_for_tenant(search_service, &ep.tenant_id, req),
    )
    .await
    {
        Ok(Ok(rows)) => rows,
        Ok(Err(err)) => {
            tracing::debug!(
                episode_id = %ep.id,
                error = %err,
                "baseline_correlator: weak-signal 2004 fusion search failed; continuing"
            );
            Vec::new()
        }
        Err(_) => {
            tracing::debug!(
                episode_id = %ep.id,
                "baseline_correlator: weak-signal 2004 fusion search timed out after {}s; continuing",
                WEAK_SIGNAL_FUSION_TIMEOUT_SECS
            );
            Vec::new()
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn persist_episode(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    risk_rt: &CorrelatorRiskRuntime,
    ep: &mut CorrelatedEpisode,
    tier0_snap: &Tier0AssetSnapshot,
    now: DateTime<Utc>,
    enrich_searches: bool,
) -> Result<(), EpisodePersistError> {
    let relations: Vec<String> = ep.relations.iter().cloned().collect();
    let behavior_tokens: Vec<String> = if !ep.measurements.is_empty() {
        ep.measurements
            .iter()
            .map(|m| format_behavior_scope_token(&m.relation, &m.object))
            .filter(|t| !t.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        relations.clone()
    };

    // 0. Resolve Tier-0 crown-jewel classification & behavioral cohort from cache + subject derivation.
    //    Fail-closed guard: when NO Tier-0 snapshot has ever loaded cleanly, `tier0_guard_active`
    //    blocks automated suppression, peer-rollout closure, and deploy-marker closure while
    //    avoiding false `asset_tier = 'tier0'` stamping or score inflation!
    let asset_tier_opt = tier0_snap.asset_tier_for(
        &ep.tenant_id,
        &ep.primary_subject_kind,
        &ep.primary_subject,
        &ep.raw_hostnames,
    );
    let is_tier0 = ep.tier0_asset || asset_tier_opt == Some("tier0");
    let tier0_guard_active = is_tier0 || !tier0_snap.is_tier0_status_known();
    let effective_asset_tier: Option<&'static str> = if is_tier0 {
        Some("tier0")
    } else {
        asset_tier_opt
    };
    let explicit_cohort_override = tier0_snap
        .cohort_override(
            &ep.tenant_id,
            &ep.primary_subject_kind,
            &ep.primary_subject,
            &ep.raw_hostnames,
        )
        .map(str::to_string);
    let resolved_cohort: Option<String> = explicit_cohort_override
        .clone()
        .or_else(|| ep.entity_cohort.clone())
        .or_else(|| {
            let derived = derive_subject_cohort(&ep.primary_subject, &ep.primary_subject_kind);
            let trimmed = derived.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });
    ep.tier0_asset = is_tier0;
    ep.entity_cohort = resolved_cohort.clone();

    let mut families_set: BTreeSet<String> = ep.families.iter().cloned().collect();
    let mut origin_sources_set: BTreeSet<String> = ep
        .origin_source_types
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut exemplar_uids: Vec<String> = ep.exemplar_event_uids.clone();
    let mut title = ep.title.clone();
    let mut priority_score = ep.priority_score;
    let mut privileged = ep.privileged;
    let mut shadow = ep.shadow;

    apply_tier0_promotion(&mut priority_score, &mut shadow, ep.max_surprise_bits, is_tier0);

    // 0b. Risk -> Baselines: check live entity accumulated non-derived risk (bounded timeout,
    //     fail-open). Hot entities (`score_24h >= 50 || score_7d >= 100` from real detection rules)
    //     receive a bounded priority boost (`+4.0` medium-high, `+8.0` high/critical) and
    //     non-trivial shadow deviations (`max_surprise_bits >= 5.0`) promote out of passive shadow.
    //     Capture pre-boost values so the no-AI Tier-3 risk emission bar below is evaluated on the
    //     episode's own merits and can never self-amplify solely from entity risk boost (P1-1).
    let shadow_before_risk_boost = shadow;
    let entity_risk_context = if enrich_searches {
        lookup_live_entity_risk_context(
            search_service,
            pool,
            &ep.tenant_id,
            &ep.primary_subject,
            None,
            StdDuration::from_secs(2),
        )
        .await
    } else {
        None
    };
    let applied_risk_priority_boost = if let Some(ref risk_ctx) = entity_risk_context {
        apply_entity_risk_to_baseline_episode(
            risk_ctx,
            &mut priority_score,
            &mut shadow,
            ep.max_surprise_bits,
        )
    } else {
        0.0
    };

    // 1. Human-only prior ruling check (`ruled_by != SYSTEM_AI_USER_ID`, strictly
    //    within last 90 days). Matches ONLY exact `fingerprint` OR exact
    //    `(primary_subject, covered_behaviors)` where every `(relation::object)`
    //    behavior token of the new episode was explicitly covered by the immutable
    //    `ruled_behaviors_json` snapshot taken at ruling time (NEVER bare `relations`!).
    let safe_tenant = pg_safe_str(&ep.tenant_id);
    let safe_fp = pg_safe_str(&ep.fingerprint);
    let safe_subject = pg_safe_str(&ep.primary_subject);
    let ruling_candidates: Vec<(
        String,
        Uuid,
        Option<String>,
        String,
        Option<serde_json::Value>,
        Option<serde_json::Value>,
    )> = match sqlx::query_as(PRIOR_HUMAN_RULING_SQL)
        .bind(safe_tenant.as_ref())
        .bind(safe_fp.as_ref())
        .bind(safe_subject.as_ref())
        .bind(SYSTEM_AI_USER_ID)
        .fetch_all(pool)
        .await
    {
        Ok(rows) => rows,
        Err(err) if is_undefined_column_error(&err) => sqlx::query_as(PRIOR_HUMAN_RULING_LEGACY_SQL)
            .bind(safe_tenant.as_ref())
            .bind(safe_fp.as_ref())
            .bind(safe_subject.as_ref())
            .bind(SYSTEM_AI_USER_ID)
            .fetch_all(pool)
            .await
            .map_err(|e| EpisodePersistError::from_sqlx("query baseline_episode_rulings (legacy)", e))?,
        Err(err) => return Err(EpisodePersistError::from_sqlx("query baseline_episode_rulings", err)),
    };

    let mut prior_human_ruling: Option<(String, Uuid, Option<String>)> = None;
    let mut prior_ruling_matched_behaviors: Vec<String> = Vec::new();
    for (verdict, ruling_id, reason, r_fingerprint, ruled_behaviors_val, prev_measurements_val) in
        ruling_candidates
    {
        let prev_tokens =
            extract_prior_ruling_tokens(ruled_behaviors_val.as_ref(), prev_measurements_val.as_ref());
        let exact_fp = r_fingerprint == ep.fingerprint;
        let matched = match_prior_ruling_behaviors(&behavior_tokens, &prev_tokens, exact_fp);
        if !matched.is_empty() {
            prior_human_ruling = Some((verdict, ruling_id, reason));
            prior_ruling_matched_behaviors = matched;
            break;
        }
    }

    // 2. Active scheduled change / deploy windows (migration 441, N-1 safe on pre-441 DBs).
    let (active_analyst_window_ref, deploy_marker_ref) =
        lookup_active_change_windows(pool, &ep.tenant_id, ep, resolved_cohort.as_deref()).await;

    // 2b. Unified AI-authored suppression lookup in `hunt_suppressions` (enterprise-only,
    //     fail-closed on tenant, provenance, non-privileged, non-Tier-0/unknown-Tier-0, and exact behaviors).
    let base_ep_sources: Vec<String> = origin_sources_set.iter().cloned().collect();
    let active_agent_suppression_ref = lookup_active_agent_suppression(
        pool,
        ep,
        tier0_guard_active,
        &behavior_tokens,
        &base_ep_sources,
    )
    .await;

    // 3. Cohort-scoped multi-day tenured peer rollout check (>= 3 tenured peers with
    //    active_days >= 14 across >= 2 distinct prior days strictly before `ep.first_seen`).
    //    Skipped on Tier-0 crown jewels or when Tier-0 cache status is unknown (fail closed!).
    // Strictly scopes `verified_behaviors` ONLY to the exact non-privileged,
    // non-lateral `(relation::object)` pairs queried and confirmed.
    let (tenured_peer_rollout_count, tenured_peer_rollout_verified_behaviors) =
        if enrich_searches && !shadow && !tier0_guard_active {
            check_tenured_peer_rollout(
                search_service,
                ep,
                explicit_cohort_override
                    .as_deref()
                    .or(ep.entity_cohort.as_deref()),
                tier0_snap,
                now,
            )
            .await
        } else {
            (None, Vec::new())
        };

    let check_inputs = BenignCheckInputs {
        episode_subject: ep.primary_subject.clone(),
        resource_scope: format!("tenant:{}/subject:{}", ep.tenant_id, ep.primary_subject),
        first_seen: ep.first_seen,
        last_seen: ep.last_seen,
        coverage: ep.coverage.clone(),
        active_days: u32::try_from(ep.active_days.max(0)).unwrap_or(0),
        relations: behavior_tokens,
        prior_human_ruling,
        tenured_peer_rollout_count,
        tenured_peer_rollout_verified_behaviors,
        active_analyst_window_ref,
        deploy_marker_ref,
        checked_at: now,
        is_tier0_asset: tier0_guard_active,
        active_agent_suppression_ref,
    };
    let (ui_checks, _) = evaluate_server_benign_checks_for_measurements(
        &check_inputs,
        &ep.measurements,
        Some(&prior_ruling_matched_behaviors),
    );

    // 4. Hard-mode Web-to-EDR process-tree breach chain & reverse front-door attribution
    //    for eligible host process/network episodes (works with zero LB logs, zero trace IDs, zero CMDB!).
    let (front_door_attr, front_door_observed_sources) = if enrich_searches {
        match evaluate_web_edr_front_door(pool, search_service, ep).await {
            Some((attr, sources)) => (Some(attr), sources),
            None => (None, BTreeSet::new()),
        }
    } else {
        (None, BTreeSet::new())
    };

    if let Some(ref attr) = front_door_attr {
        // Append the actual source types of any attributed WAF/LB/EDR rows into
        // `origin_source_types` so source-scoped RBAC never leaks denied-source
        // vhost/process info!
        for src in attr
            .trigger_sources
            .iter()
            .chain(front_door_observed_sources.iter())
        {
            let norm = src.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                origin_sources_set.insert(norm);
            }
        }
        if attr.status == FrontDoorStatus::Attributed {
            families_set.insert("web_api".to_string());
            privileged = true;
            shadow = false;
            priority_score = priority_score.max(46.0);
            for uid in &attr.trigger_event_uids {
                if exemplar_uids.len() >= 32 {
                    break;
                }
                if !uid.is_empty() && !exemplar_uids.contains(uid) {
                    exemplar_uids.push(uid.clone());
                }
            }
            if let (Some(vh), Some(rt)) = (attr.vhost.as_deref(), attr.route.as_deref()) {
                let kind_label = if attr
                    .process_chain
                    .iter()
                    .any(|s| s.process.starts_with("dns_callback:") || s.process.starts_with("ssrf_egress:"))
                {
                    "Web-to-Host SSRF/OOB"
                } else {
                    "Web-to-EDR RCE"
                };
                title = format!("{kind_label} on {} <- {}{}", ep.primary_subject, vh, rt)
                    .chars()
                    .take(240)
                    .collect();
            }
        }
    }

    // 5. Weak-signal fusion with low-severity detections (`class_uid = 2004`, `severity_id <= 3`).
    //    Does NOT mutate `origin_sources_set`: each `FusedRuleSignal` retains its own `source_type`
    //    so API & triage layers filter fused signals per-viewer against `denied_sources` without
    //    hiding the baseline episode itself from restricted analysts!
    let fused_signals = if enrich_searches {
        let finding_rows = search_weak_detection_signals(search_service, ep).await;
        fuse_weak_detection_signals(
            &finding_rows,
            &ep.fused_signals,
            &mut families_set,
            &mut exemplar_uids,
            &mut priority_score,
            &mut shadow,
            ep.max_surprise_bits,
        )
    } else {
        ep.fused_signals.clone()
    };
    ep.fused_signals = fused_signals.clone();
    ep.shadow = shadow;

    let families_vec: Vec<String> = families_set.into_iter().collect();
    let families: Vec<String> = pg_safe_strings(&families_vec).into_owned();
    let safe_relations: Vec<String> = pg_safe_strings(&relations).into_owned();
    let origin_sources_vec: Vec<String> = origin_sources_set.into_iter().collect();
    let origin_source_types: Vec<String> = pg_safe_strings(&origin_sources_vec).into_owned();
    let safe_exemplar_uids: Vec<String> = pg_safe_strings(&exemplar_uids).into_owned();
    let safe_title = pg_safe_str(&title);
    let safe_subject_kind = pg_safe_str(&ep.primary_subject_kind);
    let safe_coverage = pg_safe_str(&ep.coverage);
    let raw_measurements_json = serde_json::to_value(&ep.measurements)
        .map_err(|e| EpisodePersistError::serialization("serialize episode measurements", e))?;
    let measurements_json = pg_safe_json(&raw_measurements_json).into_owned();
    let raw_benign_checks_json = serde_json::to_value(&ui_checks)
        .map_err(|e| EpisodePersistError::serialization("serialize benign checks", e))?;
    let benign_checks_json = pg_safe_json(&raw_benign_checks_json).into_owned();
    let front_door_json: Option<serde_json::Value> = front_door_attr
        .as_ref()
        .map(|a| {
            serde_json::to_value(a)
                .map(|val| pg_safe_json(&val).into_owned())
                .map_err(|e| {
                    EpisodePersistError::serialization("serialize front door attribution", e)
                })
        })
        .transpose()?;
    let raw_fused_signals_json = serde_json::to_value(&fused_signals)
        .map_err(|e| EpisodePersistError::serialization("serialize fused signals", e))?;
    let fused_signals_json = pg_safe_json(&raw_fused_signals_json).into_owned();
    let safe_asset_tier: Option<String> =
        effective_asset_tier.map(|t| pg_safe_str(t).into_owned());
    let safe_entity_cohort: Option<String> = resolved_cohort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|c| pg_safe_str(c).into_owned());

    // Persist ONLY compact measurement stats + exemplar UID refs + structured attribution
    // (ZERO raw event bodies, NUL-byte sanitized for Postgres UTF-8 safety, N-1 fallback to pre-441!).
    let upsert_res = sqlx::query(UPSERT_BASELINE_EPISODE_SQL)
        .bind(ep.id)
        .bind(safe_tenant.as_ref())
        .bind(safe_fp.as_ref())
        .bind(safe_title.as_ref())
        .bind(safe_subject.as_ref())
        .bind(safe_subject_kind.as_ref())
        .bind(&families)
        .bind(&safe_relations)
        .bind(ep.deviation_count)
        .bind(ep.max_surprise_bits)
        .bind(priority_score)
        .bind(safe_coverage.as_ref())
        .bind(ep.active_days)
        .bind(shadow)
        .bind(privileged)
        .bind(&origin_source_types)
        .bind(&safe_exemplar_uids)
        .bind(ep.first_seen)
        .bind(ep.last_seen)
        .bind(&measurements_json)
        .bind(&benign_checks_json)
        .bind(ep.baseline_version)
        .bind(&front_door_json)
        .bind(&fused_signals_json)
        .bind(safe_asset_tier.as_deref())
        .bind(safe_entity_cohort.as_deref())
        .execute(pool)
        .await;

    match upsert_res {
        Ok(_) => {}
        Err(err) if is_undefined_column_error(&err) => {
            sqlx::query(UPSERT_BASELINE_EPISODE_LEGACY_SQL)
                .bind(ep.id)
                .bind(safe_tenant.as_ref())
                .bind(safe_fp.as_ref())
                .bind(safe_title.as_ref())
                .bind(safe_subject.as_ref())
                .bind(safe_subject_kind.as_ref())
                .bind(&families)
                .bind(&safe_relations)
                .bind(ep.deviation_count)
                .bind(ep.max_surprise_bits)
                .bind(priority_score)
                .bind(safe_coverage.as_ref())
                .bind(ep.active_days)
                .bind(shadow)
                .bind(privileged)
                .bind(&origin_source_types)
                .bind(&safe_exemplar_uids)
                .bind(ep.first_seen)
                .bind(ep.last_seen)
                .bind(&measurements_json)
                .bind(&benign_checks_json)
                .bind(ep.baseline_version)
                .bind(&front_door_json)
                .execute(pool)
                .await
                .map_err(|e| EpisodePersistError::from_sqlx("upsert baseline_episodes (legacy)", e))?;
        }
        Err(err) => return Err(EpisodePersistError::from_sqlx("upsert baseline_episodes", err)),
    }

    // Resolve the authoritative stored episode row (handles ON CONFLICT fingerprint merges).
    let stored_row: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, status FROM baseline_episodes WHERE tenant_id = $1 AND fingerprint = $2",
    )
    .bind(safe_tenant.as_ref())
    .bind(safe_fp.as_ref())
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let (stored_ep_id, stored_status) = stored_row.unwrap_or((ep.id, "open".to_string()));

    // Persist compact live `entity_risk_context` non-destructively into `triage_packet_json`
    // without touching existing triage summaries or `risk_signal_score` idempotency stamps.
    if let Some(ref risk_ctx) = entity_risk_context {
        if let Ok(risk_val) = serde_json::to_value(risk_ctx) {
            let safe_risk = pg_safe_json(&risk_val).into_owned();
            let _ = sqlx::query(
                "UPDATE baseline_episodes \
                    SET triage_packet_json = COALESCE(triage_packet_json, '{}'::jsonb) \
                        || jsonb_build_object('entity_risk_context', $2::jsonb), \
                        updated_at = NOW() \
                  WHERE id = $1",
            )
            .bind(stored_ep_id)
            .bind(&safe_risk)
            .execute(pool)
            .await;
        }
    }

    // Baselines -> Risk (open-core / no-AI fallback): when AI triage is inactive,
    // emit a bounded (`20..=35`) idempotent `2004` risk finding (via durable
    // `risk_signal_outbox`) ONLY for episodes that cross the correlator escalation
    // bar on their own merits (excluding risk-boost shadow un-shadowing and
    // risk-boost priority points so entity risk can never self-amplify, P1-1).
    let has_confirmed_benign = ui_checks
        .iter()
        .any(|c| c.outcome.eq_ignore_ascii_case("confirmed"));
    let own_merit_shadow = shadow || (shadow_before_risk_boost && applied_risk_priority_boost > 0.0 && !privileged && fused_signals.is_empty());
    let own_merit_priority = (priority_score - applied_risk_priority_boost).max(0.0);
    if !risk_rt.ai_triage_active
        && !own_merit_shadow
        && !has_confirmed_benign
        && stored_status != "dismissed"
    {
        let score_input = BaselineEpisodeRiskInput {
            shadow: own_merit_shadow,
            status: &stored_status,
            triage_verdict: None,
            human_verdict: None,
            priority_score: own_merit_priority,
            privileged,
            max_surprise_bits: ep.max_surprise_bits,
            distinct_families: families.len(),
            correlator_escalated: true,
        };
        if let Some(spec) = build_baseline_risk_signal_spec(
            stored_ep_id,
            Some(safe_tenant.as_ref()),
            safe_subject.as_ref(),
            safe_subject_kind.as_ref(),
            safe_title.as_ref(),
            &safe_relations,
            &families,
            &origin_source_types,
            ep.deviation_count,
            ep.last_seen,
            &score_input,
        ) {
            if let Err(err) = crate::state::risk_signals::emit_baseline_episode_risk_idempotent(
                pool,
                &risk_rt.dual_pool,
                risk_rt.has_nano_ocsf,
                spec,
            )
            .await
            {
                tracing::warn!(
                    episode_id = %stored_ep_id,
                    subject = %ep.primary_subject,
                    error = %err,
                    "baseline_correlator: failed emitting open-core/no-AI baseline risk finding"
                );
            }
        }
    }

    Ok(())
}

fn json_str_at<'a>(row: &'a serde_json::Value, dot_key: &str, path: &[&str]) -> String {
    if let Some(s) = row.get(dot_key).and_then(|v| v.as_str()) {
        if !s.trim().is_empty() {
            return s.to_string();
        }
    }
    let mut cur = Some(row);
    for seg in path {
        cur = cur.and_then(|v| v.get(*seg));
    }
    cur.and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_default()
}

fn json_i64_at(row: &serde_json::Value, dot_key: &str, path: &[&str]) -> Option<i64> {
    if let Some(v) = row.get(dot_key) {
        if let Some(n) = v.as_i64() {
            return Some(n);
        }
        if let Some(u) = v.as_u64() {
            return i64::try_from(u).ok();
        }
        if let Some(s) = v.as_str() {
            if let Ok(n) = s.trim().parse::<i64>() {
                return Some(n);
            }
        }
    }
    let mut cur = Some(row);
    for seg in path {
        cur = cur.and_then(|v| v.get(*seg));
    }
    cur.and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })
}

fn extract_event_time_ms(row: &serde_json::Value) -> Option<i64> {
    if let Some(ms) = json_i64_at(row, "time", &["time"]) {
        if ms > 1_000_000_000_000 {
            return Some(ms);
        }
        if ms > 1_000_000_000 {
            return Some(ms * 1_000);
        }
    }
    for key in ["timestamp", "@timestamp", "time"] {
        if let Some(s) = row.get(key).and_then(|v| v.as_str()) {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
                return Some(dt.timestamp_millis());
            }
        }
    }
    None
}

/// Extract the authoritative spool ingest arrival timestamp from a `dataset="deviations"`
/// search row (populated via `| eval _correlator_ingest_ms=ingest_time_ms`, or raw
/// `ingest_time_ms` / `_ingest_time_ms` / `metadata.logged_time`).
pub(crate) fn extract_row_ingest_time(row: &serde_json::Value) -> Option<DateTime<Utc>> {
    for (dot_key, path) in [
        ("_correlator_ingest_ms", &["_correlator_ingest_ms"][..]),
        ("ingest_time_ms", &["ingest_time_ms"][..]),
        ("_ingest_time_ms", &["_ingest_time_ms"][..]),
        ("metadata.logged_time", &["metadata", "logged_time"][..]),
    ] {
        if let Some(raw) = json_i64_at(row, dot_key, path) {
            let ms = if raw > 1_000_000_000_000 {
                raw
            } else if raw > 1_000_000_000 {
                raw * 1_000
            } else {
                continue;
            };
            if let Some(dt) = Utc.timestamp_millis_opt(ms).single() {
                return Some(dt);
            }
        }
        let s = json_str_at(row, dot_key, path);
        if !s.trim().is_empty() {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s.trim()) {
                return Some(dt.with_timezone(&Utc));
            }
        }
    }
    None
}

/// Parse a `dataset="deviations"` search row and stamp its real spool `ingest_time`
/// (falling back to `event_time` only if absent — NEVER stamping `Utc::now()`).
pub(crate) fn parse_deviation_row_with_ingest_time(
    row: &serde_json::Value,
    default_tenant: &str,
) -> Option<DeviationInput> {
    let mut dev = DeviationInput::from_search_row(row, default_tenant)?;
    dev.ingest_time = extract_row_ingest_time(row).unwrap_or(dev.event_time);
    Some(dev)
}

/// Defense-in-depth row tenant check: returns `false` if a search result row explicitly carries
/// a tenant identifier belonging to a different tenant.
pub(crate) fn row_matches_tenant(row: &serde_json::Value, expected_tenant: &str) -> bool {
    let expected = expected_tenant.trim().to_ascii_lowercase();
    if expected.is_empty() {
        return true;
    }
    let row_tenant = row
        .get("deviation.tenant_id")
        .or_else(|| row.get("deviation").and_then(|d| d.get("tenant_id")))
        .or_else(|| row.get("_tenant_id"))
        .or_else(|| row.get("tenant_id"))
        .or_else(|| row.get("metadata.tenant_uid"))
        .or_else(|| row.get("metadata").and_then(|m| m.get("tenant_uid")))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    row_tenant.is_none_or(|t| t == expected)
}

/// Execute an internal correlator enrichment search strictly scoped to `tenant_id` via the
/// task-local tenant boundary (`with_gdpr_tenant` -> `NanoOcsfBackend::for_tenant`) plus a
/// defense-in-depth row post-filter so multi-tenant deployments never cross-read another
/// tenant's logs or deviations.
async fn search_for_tenant(
    search_service: &nanosiem_core::SearchService,
    tenant_id: &str,
    req: SearchRequest,
) -> Result<Vec<serde_json::Value>, String> {
    let norm_tenant = {
        let t = tenant_id.trim().to_ascii_lowercase();
        if t.is_empty() {
            nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id()
                .trim()
                .to_ascii_lowercase()
        } else {
            t
        }
    };
    let resp = with_gdpr_tenant(norm_tenant.clone(), async move {
        search_service.search(req, &ScopeSet::unrestricted()).await
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(resp
        .results
        .into_iter()
        .filter(|row| row_matches_tenant(row, &norm_tenant))
        .collect())
}

/// Derive `(is_novel_domain, fleet_prevalence_hosts)` for an OCSF 4003 DNS query row from
/// real episode deviation measurements and/or OCSF prevalence fields (NEVER hard-coding
/// novelty = `true` / prevalence = `Some(1)` on routine corporate DNS traffic!).
pub(crate) fn derive_dns_novelty_and_prevalence(
    query_hostname: &str,
    row: &serde_json::Value,
    measurements: &[BaselineMeasurementRecord],
) -> (bool, Option<u32>) {
    let q = query_hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let row_prev = json_i64_at(row, "prevalence_domain", &["prevalence_domain"])
        .or_else(|| {
            json_i64_at(
                row,
                "unmapped.prevalence_domain",
                &["unmapped", "prevalence_domain"],
            )
        })
        .or_else(|| {
            json_i64_at(
                row,
                "unmapped.fleet_prevalence_hosts",
                &["unmapped", "fleet_prevalence_hosts"],
            )
        })
        .and_then(|v| u32::try_from(v).ok());

    let mut matched_measurement: Option<&BaselineMeasurementRecord> = None;
    if !q.is_empty() {
        for m in measurements {
            let rel = m.relation.trim().to_ascii_lowercase();
            if !(rel.starts_with("dns.") || rel.starts_with("network.")) {
                continue;
            }
            let obj = m.object.trim().trim_end_matches('.').to_ascii_lowercase();
            if obj.is_empty() {
                continue;
            }
            let domain_match = q == obj
                || (obj.contains('.') && q.ends_with(&format!(".{obj}")))
                || (q.contains('.') && obj.ends_with(&format!(".{q}")));
            if domain_match {
                matched_measurement = Some(m);
                break;
            }
        }
    }

    if let Some(m) = matched_measurement {
        let inferred_prev = row_prev.or_else(|| {
            if m.peer_expected > 0.0 {
                Some(m.peer_expected.round().clamp(1.0, u32::MAX as f64) as u32)
            } else if m.surprise_bits >= 6.0 {
                Some(1)
            } else {
                None
            }
        });
        return (true, inferred_prev);
    }

    if let Some(prev) = row_prev {
        return (prev <= 1, Some(prev));
    }

    (false, None)
}

/// Derive `is_novel` for an OCSF 4001 outbound network row from real episode network
/// deviation measurements and/or OCSF destination prevalence fields (NEVER hard-coding
/// `is_novel = true` on habitual corporate connections!).
pub(crate) fn derive_outbound_net_novelty(
    dst_ip: &str,
    dst_port: u16,
    row: &serde_json::Value,
    measurements: &[BaselineMeasurementRecord],
) -> bool {
    let ip = dst_ip.trim().to_ascii_lowercase();
    if ip.is_empty() {
        return false;
    }
    let ip_port = if dst_port > 0 {
        format!("{ip}:{dst_port}")
    } else {
        ip.clone()
    };
    for m in measurements {
        let rel = m.relation.trim().to_ascii_lowercase();
        if !rel.starts_with("network.") {
            continue;
        }
        let obj = m.object.trim().to_ascii_lowercase();
        if obj.is_empty() {
            continue;
        }
        if obj == ip
            || obj == ip_port
            || obj.ends_with(&format!(":{ip}"))
            || obj.ends_with(&format!(":{ip_port}"))
            || obj.starts_with(&format!("{ip}:"))
            || obj.contains(&format!(":{ip}:"))
        {
            return true;
        }
    }
    json_i64_at(row, "prevalence_dst_ip", &["prevalence_dst_ip"])
        .or_else(|| {
            json_i64_at(
                row,
                "unmapped.prevalence_dst_ip",
                &["unmapped", "prevalence_dst_ip"],
            )
        })
        .is_some_and(|v| v >= 0 && v <= 1)
}

fn build_background_logs_search_request(
    query: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: usize,
) -> SearchRequest {
    SearchRequest {
        query,
        time_range: TimeRangeInput::new(start, end),
        limit: Some(limit),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: Some("background".to_string()),
        dataset: Some("logs".to_string()),
    }
}

/// Query `nano-spool` `/internal/baseline/routes` for up to 8 distinct vhosts
/// observed in the web window so `WebFrontDoorEvent.route_admitted` reflects the
/// true ledger admission state (never blindly defaulting admitted routes like
/// `POST /login` to `false`!).
async fn fetch_admitted_routes_for_vhosts(
    pool: &PgPool,
    tenant: &str,
    vhosts: &BTreeSet<String>,
) -> std::collections::HashSet<(String, String)> {
    let mut admitted = std::collections::HashSet::new();
    if vhosts.is_empty() {
        return admitted;
    }
    let endpoints =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(pool).await;
    let Some(base) = endpoints.first() else {
        return admitted;
    };
    let Ok(client) = crate::handlers::parsers_forge::nanostore_client_builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
    else {
        return admitted;
    };
    let token = crate::handlers::parsers_forge::resolve_internal_control_token();

    for vhost in vhosts.iter().take(8) {
        let Ok(mut url) = reqwest::Url::parse(&format!(
            "{}/internal/baseline/routes",
            base.trim_end_matches('/')
        )) else {
            continue;
        };
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("tenant", tenant);
            qp.append_pair("host", vhost);
        }
        let mut req = client.get(url);
        if let Some(ref tok) = token {
            req = req.header(
                crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
                tok,
            );
        }
        let Ok(resp) = req.send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.json::<serde_json::Value>().await else {
            continue;
        };
        if let Some(routes) = body.get("routes").and_then(|v| v.as_array()) {
            for r in routes {
                if r.get("admitted").and_then(|v| v.as_bool()) == Some(true) {
                    if let Some(tmpl) = r.get("route_template").and_then(|v| v.as_str()) {
                        let t_norm = tmpl.trim().to_ascii_lowercase();
                        if !t_norm.is_empty() {
                            admitted.insert((vhost.clone(), t_norm));
                        }
                    }
                }
            }
        }
    }
    admitted
}

fn extract_row_source_type(row: &serde_json::Value) -> Option<String> {
    for (dot_key, path) in [
        ("metadata.log_source", &["metadata", "log_source"][..]),
        ("_source_type", &["_source_type"][..]),
        ("source_type", &["source_type"][..]),
    ] {
        let s = json_str_at(row, dot_key, path);
        let norm = s.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            return Some(norm);
        }
    }
    None
}

async fn evaluate_web_edr_front_door(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    ep: &CorrelatedEpisode,
) -> Option<(FrontDoorAttribution, BTreeSet<String>)> {
    let is_host_proc_or_net = (ep.families.contains("process")
        || ep.families.contains("network")
        || ep.families.contains("file")
        || ep.families.contains("registry"))
        && ep.primary_subject_kind.eq_ignore_ascii_case("host");
    if !is_host_proc_or_net {
        return None;
    }
    let host = ep.primary_subject.trim();
    let raw_host = ep
        .raw_hostnames
        .iter()
        .map(String::as_str)
        .find(|h| !h.trim().is_empty() && !h.trim().eq_ignore_ascii_case(host));
    let proc_query = build_host_class_query_with_raw(1007, host, raw_host, 200)?;
    let proc_start = ep.first_seen - Duration::minutes(2);
    let proc_end = ep.last_seen + Duration::seconds(30);
    let mut observed_sources: BTreeSet<String> = BTreeSet::new();

    // 1. Fetch bounded recent OCSF 1007 process events for this host from nano/spool (tenant-scoped!).
    let proc_req = build_background_logs_search_request(proc_query, proc_start, proc_end, 200);
    let proc_rows = search_for_tenant(search_service, &ep.tenant_id, proc_req)
        .await
        .unwrap_or_default();

    // Determine per-relation novelty from the ledger measurements so habitual legacy
    // web commands (e.g. `w3wp.exe -> cmd.exe /c pdfgen.bat`) stay `is_novel_cmd = false`
    // even when an attacker runs `w3wp.exe -> cmd.exe /c whoami` on the same worker!
    let mut novel_pairs: BTreeSet<String> = BTreeSet::new();
    let mut novel_procs: BTreeSet<String> = BTreeSet::new();
    let mut novel_cmd_skeletons: BTreeSet<String> = BTreeSet::new();
    let mut has_any_proc_measurement = false;
    for m in &ep.measurements {
        let obj = m.object.trim().to_ascii_lowercase();
        if obj.is_empty() {
            continue;
        }
        match m.relation.trim() {
            "process.host_parent_child" => {
                has_any_proc_measurement = true;
                novel_pairs.insert(obj);
            }
            "process.host_process" | "process.user_process" => {
                has_any_proc_measurement = true;
                novel_procs.insert(obj);
            }
            "process.host_cmdline_skeleton" => {
                has_any_proc_measurement = true;
                novel_cmd_skeletons.insert(obj);
            }
            _ => {}
        }
    }

    let mut edr_events: Vec<EdrProcessEvent> = Vec::with_capacity(proc_rows.len());
    for (idx, row) in proc_rows.iter().enumerate() {
        let ts_ms = match extract_event_time_ms(row) {
            Some(t) => t,
            None => continue,
        };
        let pname = json_str_at(row, "process.name", &["process", "name"]);
        if pname.is_empty() {
            continue;
        }
        if let Some(src) = extract_row_source_type(row) {
            observed_sources.insert(src);
        }
        let parent_name = json_str_at(
            row,
            "process.parent_process.name",
            &["process", "parent_process", "name"],
        );
        let parent_cmd_line = json_str_at(
            row,
            "process.parent_process.cmd_line",
            &["process", "parent_process", "cmd_line"],
        );
        let cmd = json_str_at(row, "process.cmd_line", &["process", "cmd_line"]);
        let user = {
            let u = json_str_at(row, "actor.user.name", &["actor", "user", "name"]);
            if u.is_empty() {
                json_str_at(row, "user.name", &["user", "name"])
            } else {
                u
            }
        };
        let pid = json_i64_at(row, "process.pid", &["process", "pid"])
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or((10_000 + idx) as u32);
        let ppid = json_i64_at(
            row,
            "process.parent_process.pid",
            &["process", "parent_process", "pid"],
        )
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
        let uid = json_str_at(row, "metadata.uid", &["metadata", "uid"]);

        let pname_l = pname.to_ascii_lowercase();
        let parent_l = parent_name.to_ascii_lowercase();
        let pair_tok = format!("{parent_l}->{pname_l}");
        let cmd_skel = nanosiem_core::behavior::canon::skeletonize_cmdline(&cmd).to_ascii_lowercase();

        let (is_novel_pair, is_novel_cmd) = if !has_any_proc_measurement {
            (true, true)
        } else {
            let pair_hit = novel_pairs.contains(&pair_tok) || novel_procs.contains(&pname_l);
            let cmd_hit = !cmd_skel.is_empty() && novel_cmd_skeletons.contains(&cmd_skel);
            (pair_hit, cmd_hit)
        };

        edr_events.push(EdrProcessEvent {
            event_uid: uid,
            event_time_ms: ts_ms,
            host: host.to_string(),
            pid,
            ppid,
            name: pname,
            parent_name,
            cmd_line: cmd,
            parent_cmd_line,
            user,
            is_novel_pair,
            is_novel_cmd,
        });
    }

    let parse_outbound_net = |rows: &[serde_json::Value]| -> Vec<EdrOutboundNetEvent> {
        let mut out = Vec::new();
        for row in rows {
            let Some(ts_ms) = extract_event_time_ms(row) else {
                continue;
            };
            let dst_ip = json_str_at(row, "dst_endpoint.ip", &["dst_endpoint", "ip"]);
            if dst_ip.is_empty() {
                continue;
            }
            let dst_port = json_i64_at(row, "dst_endpoint.port", &["dst_endpoint", "port"])
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0);
            let dst_asn = json_i64_at(
                row,
                "dst_endpoint.autonomous_system.number",
                &["dst_endpoint", "autonomous_system", "number"],
            )
            .and_then(|v| u32::try_from(v).ok());
            let proc_name = json_str_at(row, "actor.process.name", &["actor", "process", "name"]);
            let pid = json_i64_at(row, "actor.process.pid", &["actor", "process", "pid"])
                .and_then(|v| u32::try_from(v).ok());
            let is_novel = derive_outbound_net_novelty(&dst_ip, dst_port, row, &ep.measurements);
            out.push(EdrOutboundNetEvent {
                event_time_ms: ts_ms,
                host: host.to_string(),
                dst_ip,
                dst_port,
                dst_asn,
                process_name: proc_name,
                pid,
                is_novel,
            });
        }
        out
    };

    let mut cached_outbound_net: Option<Vec<EdrOutboundNetEvent>> = None;
    let mut chain = analyze_edr_process_chain(&edr_events);
    if chain.kind == EdrBreachKind::BenignEnterpriseNoise {
        // Fallback: check for shell-less blind SSRF / strange OAST DNS (`4003`) & IMDS/JNDI (`4001`) callbacks!
        let dns_query = build_host_class_query_with_raw(4003, host, raw_host, 150)?;
        let dns_req = build_background_logs_search_request(dns_query, proc_start, proc_end, 150);
        let dns_rows = search_for_tenant(search_service, &ep.tenant_id, dns_req)
            .await
            .unwrap_or_default();
        let mut dns_events = Vec::new();
        for row in &dns_rows {
            if let Some(src) = extract_row_source_type(row) {
                observed_sources.insert(src);
            }
            let Some(ts_ms) = extract_event_time_ms(row) else {
                continue;
            };
            let q = json_str_at(row, "query.hostname", &["query", "hostname"]);
            if q.is_empty() {
                continue;
            }
            let uid = json_str_at(row, "metadata.uid", &["metadata", "uid"]);
            let pname = json_str_at(row, "actor.process.name", &["actor", "process", "name"]);
            let (is_novel_domain, fleet_prevalence_hosts) =
                derive_dns_novelty_and_prevalence(&q, row, &ep.measurements);
            dns_events.push(EdrDnsQueryEvent {
                event_uid: uid,
                event_time_ms: ts_ms,
                host: host.to_string(),
                query_hostname: q,
                process_name: pname,
                is_novel_domain,
                fleet_prevalence_hosts,
            });
        }

        let ssrf_net_query = build_host_class_query_with_raw(4001, host, raw_host, 100)?;
        let ssrf_net_req =
            build_background_logs_search_request(ssrf_net_query, proc_start, proc_end, 100);
        let ssrf_net_rows = search_for_tenant(search_service, &ep.tenant_id, ssrf_net_req)
            .await
            .unwrap_or_default();
        for row in &ssrf_net_rows {
            if let Some(src) = extract_row_source_type(row) {
                observed_sources.insert(src);
            }
        }
        let ssrf_net_events = parse_outbound_net(&ssrf_net_rows);
        let ssrf_chain = analyze_web_ssrf_callbacks(
            host,
            &dns_events,
            &ssrf_net_events,
            chain.inferred_vhosts.clone(),
        );
        if ssrf_chain.kind != EdrBreachKind::SsrfOobCallback {
            return None;
        }
        cached_outbound_net = Some(ssrf_net_events);
        chain = ssrf_chain;
    }

    if chain.kind == EdrBreachKind::NonWebBreach {
        return Some((
            attribute_web_front_door(host, &chain, &[], &[], &[]),
            observed_sources,
        ));
    }

    // 2. WebWorkerRce or SsrfOobCallback confirmed! Tighten HTTP (`4002`) query around
    //    `[t0 - 15s, t_last + 2s]` (`[t0 - 15s, t0 + 2s]` for single-shot!) filtered by
    //    `chain.inferred_vhosts` first so 100+ RPS CDNs never push the exploit out of `head 600`.
    let t0_ms = chain
        .shell_spawns
        .first()
        .map(|s| s.event_time_ms)
        .unwrap_or_else(|| ep.first_seen.timestamp_millis());
    let t_last_ms = chain
        .shell_spawns
        .last()
        .map(|s| s.event_time_ms)
        .unwrap_or(t0_ms)
        .min(t0_ms.saturating_add(60_000));
    let web_start = Utc
        .timestamp_millis_opt(t0_ms - 15_000)
        .single()
        .unwrap_or(proc_start);
    let web_end = Utc
        .timestamp_millis_opt(t_last_ms + 2_000)
        .single()
        .unwrap_or(proc_end);

    let mut web_rows = if let Some(filtered_q) = build_front_door_http_query(&chain.inferred_vhosts)
    {
        let filtered_req = build_background_logs_search_request(filtered_q, web_start, web_end, 600);
        search_for_tenant(search_service, &ep.tenant_id, filtered_req)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if web_rows.is_empty() {
        let web_req = build_background_logs_search_request(
            "class_uid=4002 | head 600".to_string(),
            web_start,
            web_end,
            600,
        );
        web_rows = search_for_tenant(search_service, &ep.tenant_id, web_req)
            .await
            .unwrap_or_default();
    }

    let mut web_events: Vec<WebFrontDoorEvent> = Vec::new();
    let mut lb_events: Vec<LbHopEvent> = Vec::new();
    for row in &web_rows {
        let Some(ts_ms) = extract_event_time_ms(row) else {
            continue;
        };
        let src_type = {
            let s = json_str_at(row, "metadata.log_source", &["metadata", "log_source"]);
            if s.is_empty() {
                json_str_at(row, "_source_type", &["_source_type"])
            } else {
                s
            }
        };
        let vhost = {
            let h = json_str_at(row, "dst_endpoint.hostname", &["dst_endpoint", "hostname"]);
            if h.is_empty() {
                json_str_at(
                    row,
                    "http_request.url.hostname",
                    &["http_request", "url", "hostname"],
                )
            } else {
                h
            }
        };
        let method = {
            let m = json_str_at(
                row,
                "http_request.http_method",
                &["http_request", "http_method"],
            );
            if m.is_empty() {
                "GET".to_string()
            } else {
                m.to_ascii_uppercase()
            }
        };
        let path = {
            let p = json_str_at(row, "http_request.url.path", &["http_request", "url", "path"]);
            if p.is_empty() {
                "/".to_string()
            } else {
                p
            }
        };
        let query_string = json_str_at(
            row,
            "http_request.url.query_string",
            &["http_request", "url", "query_string"],
        );
        let client_ip = json_str_at(row, "src_endpoint.ip", &["src_endpoint", "ip"]);
        let status_code = json_i64_at(row, "http_response.code", &["http_response", "code"])
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(200);
        let trace_id = {
            let t = json_str_at(row, "unmapped.trace_id", &["unmapped", "trace_id"]);
            if !t.is_empty() {
                Some(t)
            } else {
                let c = json_str_at(
                    row,
                    "metadata.correlation_uid",
                    &["metadata", "correlation_uid"],
                );
                if !c.is_empty() {
                    Some(c)
                } else {
                    let r = json_str_at(row, "unmapped.RayID", &["unmapped", "RayID"]);
                    if !r.is_empty() {
                        Some(r)
                    } else {
                        let r_lower = json_str_at(row, "unmapped.rayid", &["unmapped", "rayid"]);
                        if !r_lower.is_empty() {
                            Some(r_lower)
                        } else {
                            None
                        }
                    }
                }
            }
        };
        let upstream_host = json_str_at(
            row,
            "unmapped.upstream_host",
            &["unmapped", "upstream_host"],
        );
        if !upstream_host.is_empty() {
            lb_events.push(LbHopEvent {
                event_time_ms: ts_ms,
                source_type: src_type,
                upstream_host,
                vhost,
                xff_ip: client_ip,
                method,
                path,
                status_code,
                trace_id,
            });
            continue;
        }
        if client_ip.is_empty() {
            continue;
        }
        let disp_id = json_i64_at(row, "disposition_id", &["disposition_id"])
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(1);
        let duration_ms = json_i64_at(row, "unmapped.duration_ms", &["unmapped", "duration_ms"])
            .or_else(|| json_i64_at(row, "duration", &["duration"]))
            .or_else(|| {
                json_i64_at(
                    row,
                    "unmapped.OriginResponseDurationMs",
                    &["unmapped", "OriginResponseDurationMs"],
                )
            })
            .or_else(|| {
                json_i64_at(
                    row,
                    "unmapped.originresponsedurationms",
                    &["unmapped", "originresponsedurationms"],
                )
            })
            .or_else(|| {
                json_i64_at(
                    row,
                    "unmapped.origin_response_time_ns",
                    &["unmapped", "origin_response_time_ns"],
                )
                .map(|ns| ns / 1_000_000)
            })
            .and_then(|v| u64::try_from(v).ok());
        let bot_score = json_i64_at(row, "unmapped.BotScore", &["unmapped", "BotScore"])
            .or_else(|| json_i64_at(row, "unmapped.bot_score", &["unmapped", "bot_score"]))
            .and_then(|v| u8::try_from(v).ok());
        let client_asn = json_i64_at(
            row,
            "src_endpoint.autonomous_system.number",
            &["src_endpoint", "autonomous_system", "number"],
        )
        .and_then(|v| u32::try_from(v).ok());
        let uid = json_str_at(row, "metadata.uid", &["metadata", "uid"]);

        web_events.push(WebFrontDoorEvent {
            event_uid: uid,
            event_time_ms: ts_ms,
            source_type: if src_type.is_empty() {
                "http_edge".to_string()
            } else {
                src_type
            },
            vhost,
            method,
            path,
            query_string,
            client_ip,
            client_asn,
            status_code,
            disposition_id: disp_id,
            duration_ms,
            bot_score,
            trace_id,
            route_admitted: false,
        });
    }

    // Populate real `route_admitted` from nano/spool host-route baselines so busy
    // admitted endpoints (e.g. `POST /login`) get full single-shot abstention protection.
    if !web_events.is_empty() {
        let vhosts: BTreeSet<String> = web_events
            .iter()
            .map(|w| w.vhost.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let admitted_routes = fetch_admitted_routes_for_vhosts(pool, &ep.tenant_id, &vhosts).await;
        if !admitted_routes.is_empty() {
            for w in &mut web_events {
                let vh = w.vhost.trim().to_ascii_lowercase();
                let tmpl = nanosiem_core::behavior::canon::route_template(&w.path)
                    .template
                    .to_ascii_lowercase();
                if admitted_routes.contains(&(vh, tmpl)) {
                    w.route_admitted = true;
                }
            }
        }
    }

    // 3. Query bounded outbound `4001` network events from the victim host for single-shot C2 overlap.
    let outbound_net = if let Some(net) = cached_outbound_net {
        net
    } else if let Some(net_query) = build_host_class_query_with_raw(4001, host, raw_host, 100) {
        let net_start = Utc
            .timestamp_millis_opt(t0_ms - 15_000)
            .single()
            .unwrap_or(web_start);
        let net_end = Utc
            .timestamp_millis_opt(t0_ms + 30_000)
            .single()
            .unwrap_or(web_end);
        let net_req = build_background_logs_search_request(net_query, net_start, net_end, 100);
        let net_rows = search_for_tenant(search_service, &ep.tenant_id, net_req)
            .await
            .unwrap_or_default();
        for row in &net_rows {
            if let Some(src) = extract_row_source_type(row) {
                observed_sources.insert(src);
            }
        }
        parse_outbound_net(&net_rows)
    } else {
        Vec::new()
    };

    let attr = attribute_web_front_door(
        host,
        &chain,
        &web_events,
        &lb_events,
        &outbound_net,
    );
    // Include attributed WAF/LB sources alongside EDR/Net/DNS sources!
    for src in &attr.trigger_sources {
        let norm = src.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            observed_sources.insert(norm);
        }
    }
    Some((attr, observed_sources))
}

async fn check_tenured_peer_rollout(
    search_service: &nanosiem_core::SearchService,
    ep: &CorrelatedEpisode,
    effective_cohort: Option<&str>,
    tier0_snap: &Tier0AssetSnapshot,
    now: DateTime<Utc>,
) -> (Option<u32>, Vec<String>) {
    let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut candidates: Vec<(&str, &str, String)> = Vec::new();
    for m in &ep.measurements {
        let token = format_behavior_scope_token(&m.relation, &m.object);
        if m.object.trim().is_empty()
            || is_peer_rollout_ineligible_relation(&m.relation, &token)
        {
            continue;
        }
        let key = (
            m.relation.trim().to_ascii_lowercase(),
            m.object.trim().to_ascii_lowercase(),
        );
        if seen_pairs.insert(key) {
            candidates.push((m.relation.as_str(), m.object.as_str(), token));
            if candidates.len() >= MAX_PEER_ROLLOUT_CHECKS_PER_EPISODE {
                break;
            }
        }
    }
    if candidates.is_empty() {
        return (None, Vec::new());
    }

    let required_cohort = resolve_host_rollout_cohort(
        &ep.primary_subject,
        &ep.primary_subject_kind,
        effective_cohort,
    );

    let mut verified_behaviors: Vec<String> = Vec::new();
    let mut min_verified_count: Option<u32> = None;
    let mut max_unverified_count: Option<u32> = None;

    let anchor = ep.first_seen.min(now);

    for (relation, object, token) in candidates {
        let Some(query) = build_peer_rollout_query(&ep.tenant_id, relation, object) else {
            continue;
        };
        let req = SearchRequest {
            query,
            // Require >= 3 tenured peers across >= 2 distinct relative prior days strictly
            // BEFORE `ep.first_seen` (`[anchor - 7d, anchor - 24h]`) so neither a fast worm
            // nor a 24h-delayed / UTC-midnight-straddling worm can self-excuse as a rollout!
            time_range: TimeRangeInput::new(anchor - Duration::days(7), anchor - Duration::hours(24)),
            limit: Some(500),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("background".to_string()),
            dataset: Some("deviations".to_string()),
        };
        let Ok(rows) = search_for_tenant(search_service, &ep.tenant_id, req).await else {
            continue;
        };
        let evidence = evaluate_qualifying_rollout_peers(
            &rows,
            &ep.tenant_id,
            &ep.primary_subject,
            required_cohort.as_deref(),
            tier0_snap,
            anchor,
        );
        if evidence.qualifies() {
            verified_behaviors.push(token);
            min_verified_count = Some(match min_verified_count {
                Some(prev) => prev.min(evidence.distinct_peers),
                None => evidence.distinct_peers,
            });
        } else {
            max_unverified_count = Some(match max_unverified_count {
                Some(prev) => prev.max(evidence.distinct_peers),
                None => evidence.distinct_peers,
            });
        }
    }

    if !verified_behaviors.is_empty() {
        (min_verified_count, verified_behaviors)
    } else {
        (max_unverified_count, Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_watermark_selection_ignores_dead_sources_while_preserving_live_lag() {
        let now = Utc::now();
        let dead_10d = (now - Duration::days(10)).timestamp_millis();
        let live_2h = (now - Duration::hours(2)).timestamp_millis();
        let live_5m = (now - Duration::minutes(5)).timestamp_millis();

        // Dead source 10 days ago MUST NOT pin the scan window behind live sources!
        let selected = select_active_watermark_ms(&[dead_10d, live_2h, live_5m], now);
        assert_eq!(selected, Some(live_2h));

        // When ALL sources are dead > 24h, fall back to MAX (bounded to 24h by compute_correlator_scan_window).
        let dead_2d = (now - Duration::days(2)).timestamp_millis();
        let all_dead = select_active_watermark_ms(&[dead_10d, dead_2d], now);
        assert_eq!(all_dead, Some(dead_2d));
        let (start, end) = compute_correlator_scan_window(all_dead, now);
        assert_eq!((end - start).num_hours(), 24);

        // Ascending scan query parses cleanly so `MAX_DEVIATIONS_PER_POLL` advances monotonically.
        assert!(nanosiem_core::query::parse_query("class_uid=2099 | sort +time").is_ok());
    }

    #[test]
    fn correlator_scan_window_applies_30m_late_arrival_overlap_and_24h_cap() {
        let now = Utc::now();

        // First boot (no watermark): scans initial 2h lookback.
        let (start, end) = compute_correlator_scan_window(None, now);
        assert_eq!((end - start).num_seconds(), INITIAL_LOOKBACK_SECS);

        // Watermark 10m ago -> re-scans from 40m ago (30m late-arrival buffer!).
        let wm = (now - Duration::minutes(10)).timestamp_millis();
        let (start2, end2) = compute_correlator_scan_window(Some(wm), now);
        assert!((end2 - start2).num_seconds() >= 39 * 60);
        assert!((end2 - start2).num_seconds() <= 41 * 60);

        // Stale watermark 5 days ago -> capped safely to 24h catchup!
        let old_wm = (now - Duration::days(5)).timestamp_millis();
        let (start3, end3) = compute_correlator_scan_window(Some(old_wm), now);
        assert_eq!((end3 - start3).num_hours(), 24);

        #[cfg(feature = "enterprise")]
        assert_eq!(
            SYSTEM_AI_USER_ID,
            nanosiem_core::hunts::case_seed::SYSTEM_AI_USER_ID
        );
    }

    #[test]
    fn enterprise_v2_scoped_sensitive_behaviors_blocked_from_peer_rollout_closure() {
        // Scoped sensitive behaviors (IMDS, lateral fan-out, SSO bypass, persistence, sensitive file)
        // must never qualify for tenured peer rollout auto-closure.
        for (rel, obj) in [
            ("network.host_internal_lateral", "imds:169.254.169.254:80"),
            ("network.host_internal_lateral", "lateral_fanout:6hosts"),
            ("auth.user_auth_path", "servicenow|local_password"),
            ("auth.src_ip_saas_fanout", "apps:servicenow,splunk|users:alice,bob"),
            ("auth.user_spn_fanout", "kerberoast_rc4:5spns"),
            ("auth.privileged_group_change", "domain admins"),
            ("cloud.principal_src_ip", "185.220.101.44"),
            ("file.host_sensitive_or_burst", "sensitive:/etc/shadow"),
            ("registry.host_persistence", r"reg:\currentversion\run\evil"),
        ] {
            let tok = format_behavior_scope_token(rel, obj);
            assert!(
                is_privileged_or_sensitive_relation(&tok),
                "expected {tok} to be blocked from benign peer rollout auto-closure"
            );
        }
        // Ordinary non-sensitive lateral/process edges:
        // Note: lateral movement is skipped by `is_peer_rollout_ineligible_relation`,
        // while ordinary non-sensitive process executions remain checkable!
        assert!(is_peer_rollout_ineligible_relation(
            "network.host_internal_lateral",
            &format_behavior_scope_token("network.host_internal_lateral", "10.0.5.20:445")
        ));
        assert!(!is_peer_rollout_ineligible_relation(
            "process.host_process",
            &format_behavior_scope_token("process.host_process", "curl")
        ));
    }

    #[test]
    fn npl_injection_from_attacker_object_or_host_is_prevented_in_correlator_queries() {
        use nanosiem_core::query::{Query, SearchExpr};

        fn has_or_or_class_uid(expr: &SearchExpr) -> bool {
            match expr {
                SearchExpr::Or(_, _) => true,
                SearchExpr::FieldFilter { field, .. } => field == "class_uid",
                SearchExpr::And(l, r) => has_or_or_class_uid(l) || has_or_or_class_uid(r),
                SearchExpr::Not(inner) | SearchExpr::Group(inner) => has_or_or_class_uid(inner),
                _ => false,
            }
        }

        // 1. Double-quote breakout attempt `" OR class_uid=1007` MUST parse as ONE literal
        //    string filter on `deviation.object` with ZERO `OR` or `class_uid` AST nodes!
        let hostile_obj = r#"curl" OR class_uid=1007"#;
        let q = build_peer_rollout_query("tenant-a", "process.host_process", hostile_obj)
            .expect("double-quote-only object safely single-quoted");
        assert!(
            q.contains("deviation.tenant_id=\"tenant-a\""),
            "peer rollout query must include explicit tenant scope: {q}"
        );
        let parsed = nanosiem_core::query::parse_query(&q).expect("valid nPL query");
        match parsed {
            Query::Search(ref expr) => {
                assert!(
                    !has_or_or_class_uid(expr),
                    "attacker object injected OR/class_uid into AST: query={q}, ast={expr:?}"
                );
            }
            other => panic!("unexpected piped AST from injected object: {other:?}"),
        }

        // 2. Mixed single + double quotes, newlines, AND nPL wildcards (`*` / `?`) MUST fail closed!
        assert!(
            build_peer_rollout_query("tenant-a", "process.host_process", "a\" ' OR class_uid=1007")
                .is_none()
        );
        assert!(
            build_peer_rollout_query("tenant-a", "process.host_process", "curl\n| output evil")
                .is_none()
        );
        assert!(
            build_peer_rollout_query("tenant-a", "process.host_process", "*").is_none(),
            "wildcard `*` object MUST fail closed and NEVER confirm tenured_peer_rollout"
        );
        assert!(
            build_peer_rollout_query("tenant-a", "process.host_process", "evil?bin").is_none(),
            "wildcard `?` object MUST fail closed"
        );
        assert!(build_peer_rollout_query("tenant*", "process.host_process", "curl").is_none());
        assert!(build_host_class_query(1007, "web-01\" ' OR 1=1", 200).is_none());
        assert!(build_host_class_query(1007, "web-01\n| head 1", 200).is_none());
        assert!(build_host_class_query(1007, "*", 200).is_none());
        assert!(build_host_class_query(1007, "web-0?", 200).is_none());

        // 3. Host containing `"` without `'` safely single-quotes and stays a single filter!
        let host_q = build_host_class_query(1007, r#"web-01" OR user.name="root"#, 200)
            .expect("host safely single-quoted");
        let parsed_host = nanosiem_core::query::parse_query(&host_q).expect("valid host query");
        if let Query::Piped { source, .. } = parsed_host {
            if let Query::Search(SearchExpr::And(_, right)) = *source {
                assert!(
                    !matches!(*right, SearchExpr::Or(_, _)),
                    "host quote breakout injected OR node: {right:?}"
                );
            } else {
                panic!("unexpected host search AST: {source:?}");
            }
        } else {
            panic!("expected piped head query: {parsed_host:?}");
        }
    }

    #[test]
    fn sparse_source_does_not_pin_busy_frontier_and_backlog_cursor_resumes_forward() {
        let now = Utc::now();
        let busy_1m = (now - Duration::minutes(1)).timestamp_millis();
        let live_10m = (now - Duration::minutes(10)).timestamp_millis();
        let sparse_20h = (now - Duration::hours(20)).timestamp_millis();

        let rows = vec![
            ("tenant_a".into(), "cloudflare_http".into(), busy_1m),
            ("tenant_b".into(), "okta".into(), live_10m),
            ("tenant_a".into(), "aws_cloudtrail".into(), sparse_20h),
            (
                CORRELATOR_BACKLOG_TENANT.into(),
                CORRELATOR_BACKLOG_SOURCE.into(),
                (now - Duration::hours(3)).timestamp_millis(),
            ),
        ];

        // Sparse source silent for 20h MUST NOT pin frontier below `live_10m`!
        let (frontier_wm, lagging) = partition_frontier_and_lagging_watermarks(&rows, now);
        assert_eq!(frontier_wm, Some(live_10m));
        assert_eq!(lagging.len(), 1);
        assert_eq!(lagging[0].0, "tenant_a");
        assert_eq!(lagging[0].1, "aws_cloudtrail");

        // When a backlog cursor is persisted at `now - 3h`, the next tick MUST preserve the
        // bounded safety overlap (`BACKLOG_SAFETY_OVERLAP_SECS`, NEVER zero!) behind `cursor_ms`
        // while keeping `forward_cursor = Some((cursor_ms, uid))` so forward progress drains
        // monotonically without skipping late-published rows or livelocking!
        let cursor_ms = (now - Duration::hours(3)).timestamp_millis();
        let plan = compute_tick_scan_plan(
            frontier_wm,
            Some((cursor_ms, Some("u-5000".into()))),
            now,
        );
        assert!(plan.resuming_backlog);
        assert_eq!(
            plan.window_start.timestamp_millis(),
            cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS * 1_000,
            "backlog mode MUST preserve bounded safety overlap behind cursor_ms"
        );
        assert_eq!(plan.forward_cursor, Some((cursor_ms, Some("u-5000".into()))));
        assert_eq!(plan.window_end, now);

        let (start, end, resuming) = compute_tick_scan_window(frontier_wm, Some(cursor_ms), now);
        assert!(resuming);
        assert_eq!(
            start.timestamp_millis(),
            cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS * 1_000
        );
        assert_eq!(end, now);

        // When caught up (`backlog_cursor_ms = None`), normal 30m late-arrival overlap applies!
        let (norm_start, _, norm_resuming) = compute_tick_scan_window(frontier_wm, None, now);
        assert!(!norm_resuming);
        assert_eq!(
            norm_start.timestamp_millis(),
            live_10m - LATE_ARRIVAL_OVERLAP_SECS * 1_000
        );
    }

    #[test]
    fn upsert_and_prior_ruling_sql_enforce_reopen_top64_merge_and_90d_expiry() {
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("revision = baseline_episodes.revision + 1"));
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("IN ('dismissed', 'resolved', 'annotated')"));
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("NOT baseline_episodes.privileged AND EXCLUDED.privileged"));
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("NOT (EXCLUDED.relations <@ baseline_episodes.relations)"));
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("baseline_episodes.max_surprise_bits + 4.0"));
        assert!(
            UPSERT_BASELINE_EPISODE_SQL.contains("COALESCE(om->>'object', '')"),
            "UPSERT must reopen dismissed/resolved/annotated episodes when a new (relation, object) pair merges"
        );
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("triaged_at = CASE"));
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("DISTINCT ON (COALESCE(elem->>'deviationUid'"));
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("LIMIT 64"));

        assert!(PRIOR_HUMAN_RULING_SQL.contains("INTERVAL '90 days'"));
        assert!(PRIOR_HUMAN_RULING_SQL.contains("r.ruled_behaviors_json"));
        assert!(PRIOR_HUMAN_RULING_SQL.contains("prev.measurements_json"));
        assert!(!PRIOR_HUMAN_RULING_SQL.contains("prev.relations ="));

        let vhost_q = build_front_door_http_query(&["shop".into(), "bad\"host".into()]).unwrap();
        assert!(vhost_q.contains("dst_endpoint.hostname=\"*shop*\""));
        assert!(nanosiem_core::query::parse_query(&vhost_q).is_ok());
    }

    #[test]
    fn ingest_time_scan_query_parses_and_advances_same_millisecond_uid_tiebreaker() {
        // Initial ingest scan query without UID tiebreaker parses cleanly.
        let q1 = build_deviations_scan_query(1_735_000_000_000, None, None, None).unwrap();
        assert!(q1.contains("ingest_time_ms>=1735000000000"));
        assert!(q1.contains("eval _correlator_ingest_ms=ingest_time_ms"));
        assert!(q1.contains("sort +ingest_time_ms, +metadata.uid"));
        assert!(nanosiem_core::query::parse_query(&q1).is_ok(), "q1 failed to parse: {q1}");

        // Same-millisecond tiebreaker query for >5,000 rows in 1ms parses cleanly.
        let q2 = build_deviations_scan_query(
            1_735_000_000_000,
            Some("00000000000000000000000000004999"),
            None,
            None,
        )
        .unwrap();
        assert!(q2.contains("ingest_time_ms>1735000000000 OR (ingest_time_ms=1735000000000 AND metadata.uid>\"00000000000000000000000000004999\")"));
        assert!(nanosiem_core::query::parse_query(&q2).is_ok(), "q2 failed to parse: {q2}");

        // Lagging source catchup query includes tenant + origin_source_type + ingest_time_ms.
        let q3 = build_source_catchup_query("aws_cloudtrail", "tenant-a", 1_735_000_000_000).unwrap();
        assert!(q3.contains("deviation.origin_source_type=\"aws_cloudtrail\""));
        assert!(q3.contains("deviation.tenant_id=\"tenant-a\""));
        assert!(nanosiem_core::query::parse_query(&q3).is_ok(), "q3 failed to parse: {q3}");

        // Same-millisecond cursor advancement keeps the millisecond and advances UID!
        let (next_ms, next_uid) = advance_ingest_page_cursor(
            1_735_000_000_000,
            Some("0001"),
            1_735_000_000_000,
            Some("5000"),
        );
        assert_eq!(next_ms, 1_735_000_000_000);
        assert_eq!(next_uid.as_deref(), Some("5000"));

        // Stalled same-ms UID falls back to ms + 1 so pagination can never livelock.
        let (fallback_ms, fallback_uid) = advance_ingest_page_cursor(
            1_735_000_000_000,
            Some("5000"),
            1_735_000_000_000,
            Some("5000"),
        );
        assert_eq!(fallback_ms, 1_735_000_000_001);
        assert_eq!(fallback_uid, None);

        // Late-arriving deviation (event_time 3 hours ago, ingest_time now) preserves real ingest_time!
        let event_ts = Utc::now() - Duration::hours(3);
        let ingest_ts = Utc::now();
        let row = serde_json::json!({
            "time": event_ts.timestamp_millis(),
            "_correlator_ingest_ms": ingest_ts.timestamp_millis(),
            "metadata.uid": "dev-late-cloudtrail-1",
            "deviation.tenant_id": "acme",
            "deviation.origin_source_type": "aws_cloudtrail",
            "deviation.relation": "cloud.principal_action",
            "deviation.family": "cloud_iam",
            "deviation.subject": "arn:aws:iam::123:user/alice",
            "deviation.object": "iam:CreateAccessKey",
            "deviation.surprise_bits": 11.5,
            "deviation.active_days": 20,
            "deviation.coverage": "established",
            "deviation.privileged": true
        });
        let dev = parse_deviation_row_with_ingest_time(&row, "default").unwrap();
        assert_eq!(dev.event_time.timestamp_millis(), event_ts.timestamp_millis());
        assert_eq!(dev.ingest_time.timestamp_millis(), ingest_ts.timestamp_millis());
    }

    #[test]
    fn poison_row_isolation_rolls_back_only_failed_episode_and_preserves_healthy_ones() {
        let mut correlator = EpisodeCorrelator::new(128, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mut undo_map: HashMap<Uuid, Option<CorrelatedEpisode>> = HashMap::new();
        let now = Utc::now();

        let mk_dev = |uid: &str, tenant: &str, subject: &str, obj: &str| DeviationInput {
            deviation_uid: uid.to_string(),
            tenant_id: tenant.to_string(),
            event_time: now,
            ingest_time: now,
            relation: "process.host_process".to_string(),
            family: "process".to_string(),
            subject: subject.to_string(),
            subject_kind: "host".to_string(),
            object: obj.to_string(),
            observed: 1.0,
            expected: 0.0,
            peer_expected: 0.0,
            surprise_bits: 9.0,
            active_days: 15,
            coverage: "established".to_string(),
            baseline_version: 1,
            shadow: false,
            privileged: false,
            origin_source_type: "sysmon".to_string(),
            exemplar_event_uids: vec![format!("ex-{uid}")],
            link_keys: vec![("host".to_string(), subject.to_string())],
            privileged_budget_30d: 0,
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: 0.0,
            raw_device_hostname: None,
            cohort_id: None,
        };

        let healthy_id = match correlator.ingest_tracking_undo(
            mk_dev("dev-healthy", "tenant-a", "host-good", "curl"),
            &mut undo_map,
        ) {
            nanosiem_core::behavior::CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened, got {other:?}"),
        };
        let poison_id = match correlator.ingest_tracking_undo(
            mk_dev("dev-poison", "tenant-b", "host-bad\0nul", "evil\0bin"),
            &mut undo_map,
        ) {
            nanosiem_core::behavior::CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened, got {other:?}"),
        };

        let rec = reconcile_episode_persist_results(
            &mut correlator,
            &mut undo_map,
            vec![
                (healthy_id, Ok(())),
                (
                    poison_id,
                    Err(EpisodePersistError {
                        class: classify_sqlstate(Some("22021")),
                        sqlstate: Some("22021".into()),
                        message: "upsert baseline_episodes: invalid byte sequence for encoding UTF8: 0x00".into(),
                    }),
                ),
            ],
        );
        assert_eq!(rec.persisted_ok, 1);
        assert_eq!(rec.poison_failed, 1);
        assert_eq!(rec.transient_failed, 0);
        assert!(!rec.should_hold_cursor());
        assert!(rec.first_transient_err.is_none());
        // Healthy episode remains committed in correlator; poison episode is rolled back!
        assert!(correlator.episode_by_id(healthy_id).is_some());
        assert!(correlator.episode_by_id(poison_id).is_none());

        // NUL-byte sanitization strips `\0` cleanly before Postgres bind.
        assert!(!pg_safe_str("host-bad\0nul").contains('\0'));
        let dirty_json = serde_json::json!({"obj": "evil\0bin"});
        assert!(!pg_safe_json(&dirty_json)["obj"]
            .as_str()
            .unwrap()
            .contains('\0'));
    }

    #[test]
    fn prior_ruling_tokens_prefer_immutable_snapshot_over_later_episode_merges() {
        let snapshot = serde_json::json!(["process.host_process::curl"]);
        let later_merged_measurements = serde_json::json!([
            {
                "deviationUid": "d1",
                "relation": "process.host_process",
                "family": "process",
                "subject": "web-01",
                "object": "curl",
                "observed": 1.0,
                "expected": 0.0,
                "peerExpected": 0.0,
                "surpriseBits": 8.0,
                "activeDays": 15,
                "coverage": "established"
            },
            {
                "deviationUid": "d2",
                "relation": "process.host_process",
                "family": "process",
                "subject": "web-01",
                "object": "xmrig",
                "observed": 1.0,
                "expected": 0.0,
                "peerExpected": 0.0,
                "surpriseBits": 14.0,
                "activeDays": 15,
                "coverage": "established"
            }
        ]);

        // Snapshot freezes ruled tokens to `curl` only; later merged `xmrig` MUST NOT match!
        let tokens = extract_prior_ruling_tokens(Some(&snapshot), Some(&later_merged_measurements));
        assert_eq!(tokens, vec!["process.host_process::curl"]);

        // Legacy pre-440 ruling (`ruled_behaviors_json = None`) falls back cleanly.
        let legacy_tokens = extract_prior_ruling_tokens(None, Some(&later_merged_measurements));
        assert_eq!(legacy_tokens.len(), 2);
    }

    #[test]
    fn ssrf_novelty_derived_from_measurements_and_prevalence_instead_of_hardcoded() {
        let empty_row = serde_json::json!({});
        let routine_measurements: Vec<BaselineMeasurementRecord> = Vec::new();

        // Routine high-entropy CDN domain with NO deviation measurement -> NOT novel!
        let (is_novel, prev) = derive_dns_novelty_and_prevalence(
            "a9f3e2d1c4b8.cloudfront.net",
            &empty_row,
            &routine_measurements,
        );
        assert!(!is_novel);
        assert_eq!(prev, None);

        // Outbound net connection with NO network deviation measurement -> NOT novel!
        assert!(!derive_outbound_net_novelty(
            "10.0.1.50",
            443,
            &empty_row,
            &routine_measurements
        ));

        // Matching DNS & network deviation measurements -> derived novelty = true!
        let now = Utc::now();
        let measurements = vec![
            BaselineMeasurementRecord {
                deviation_uid: "d-dns".into(),
                relation: "dns.host_domain".into(),
                family: "network".into(),
                subject: "web-01".into(),
                object: "evil-c2.example".into(),
                observed: 1.0,
                expected: 0.0,
                peer_expected: 0.0,
                surprise_bits: 10.5,
                active_days: 20,
                coverage: "established".into(),
                baseline_version: 1,
                shadow: false,
                privileged: false,
                origin_source_type: "zeek_dns".into(),
                parser_quarantined: false,
                privileged_budget_30d: 0,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                event_time: now,
                exemplar_event_uids: Vec::new(),
            },
            BaselineMeasurementRecord {
                deviation_uid: "d-net".into(),
                relation: "network.host_destination".into(),
                family: "network".into(),
                subject: "web-01".into(),
                object: "198.51.100.99:1389".into(),
                observed: 1.0,
                expected: 0.0,
                peer_expected: 0.0,
                surprise_bits: 12.0,
                active_days: 20,
                coverage: "established".into(),
                baseline_version: 1,
                shadow: false,
                privileged: false,
                origin_source_type: "sysmon".into(),
                parser_quarantined: false,
                privileged_budget_30d: 0,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                event_time: now,
                exemplar_event_uids: Vec::new(),
            },
        ];
        let (dns_novel, dns_prev) = derive_dns_novelty_and_prevalence(
            "tok1234567890.evil-c2.example",
            &empty_row,
            &measurements,
        );
        assert!(dns_novel);
        assert_eq!(dns_prev, Some(1));
        assert!(derive_outbound_net_novelty(
            "198.51.100.99",
            1389,
            &empty_row,
            &measurements
        ));

        // Tenant post-filter drops rows explicitly belonging to another tenant.
        assert!(row_matches_tenant(&serde_json::json!({"_tenant_id": "acme"}), "acme"));
        assert!(!row_matches_tenant(&serde_json::json!({"_tenant_id": "globex"}), "acme"));
        assert!(!row_matches_tenant(
            &serde_json::json!({"deviation.tenant_id": "globex"}),
            "acme"
        ));
    }

    #[derive(Debug)]
    struct MockSqlxDbError {
        code: Option<String>,
        message: String,
    }

    impl std::fmt::Display for MockSqlxDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.message)
        }
    }

    impl std::error::Error for MockSqlxDbError {}

    impl sqlx::error::DatabaseError for MockSqlxDbError {
        fn message(&self) -> &str {
            &self.message
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.code.as_deref().map(std::borrow::Cow::Borrowed)
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn mock_db_sqlx_err(code: Option<&str>, msg: &str) -> sqlx::Error {
        sqlx::Error::Database(Box::new(MockSqlxDbError {
            code: code.map(str::to_string),
            message: msg.to_string(),
        }))
    }

    #[test]
    fn blocker2_and_blocker6_upsert_sql_reopens_triaged_open_and_guards_noop_reupserts() {
        // Blocker #2: BOTH `status` and `triaged_at` CASE arms MUST include
        // `(baseline_episodes.status = 'open' AND baseline_episodes.triaged_at IS NOT NULL)`!
        let open_triaged_arm =
            "(baseline_episodes.status = 'open' AND baseline_episodes.triaged_at IS NOT NULL)";
        assert_eq!(
            UPSERT_BASELINE_EPISODE_SQL.matches(open_triaged_arm).count(),
            2,
            "BOTH status and triaged_at CASE arms must handle open + triaged_at IS NOT NULL"
        );
        // Blocker #6: `ON CONFLICT ... DO UPDATE` MUST have a `WHERE` change guard so
        // duplicate/no-op overlap re-upserts do NOT spuriously bump `revision` or clear `triaged_at`!
        let where_idx = UPSERT_BASELINE_EPISODE_SQL
            .rfind(" WHERE NOT (EXCLUDED.families <@ baseline_episodes.families)")
            .expect("UPSERT_BASELINE_EPISODE_SQL must end with DO UPDATE WHERE change guard");
        let set_idx = UPSERT_BASELINE_EPISODE_SQL
            .find("ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET")
            .unwrap();
        assert!(where_idx > set_idx);
        let where_tail = &UPSERT_BASELINE_EPISODE_SQL[where_idx..];
        assert!(where_tail.contains("EXCLUDED.deviation_count > baseline_episodes.deviation_count"));
        assert!(where_tail.contains("NOT baseline_episodes.privileged AND EXCLUDED.privileged"));
        assert!(where_tail.contains("COALESCE(om->>'deviationUid', om::text) = COALESCE(nm->>'deviationUid', nm::text)"));
    }

    #[tokio::test]
    async fn blocker2_and_blocker6_live_pg_upsert_if_configured() {
        let Ok(url) = std::env::var("NANOSIEM_TEST_DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.expect("connect test pg");
        let tenant = format!("t_fable_r2_{}", Uuid::now_v7().simple());
        let fp = format!("fp_{}", Uuid::now_v7().simple());
        let ep_id = Uuid::now_v7();
        let t0 = Utc::now() - Duration::hours(6);
        let m1 = serde_json::json!([{
            "deviationUid": "dev-1",
            "relation": "process.host_process",
            "family": "process",
            "subject": "alice",
            "object": "curl",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 5.0,
            "activeDays": 20,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": false,
            "originSourceType": "sysmon",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 0,
            "eventTime": t0.to_rfc3339(),
            "exemplarEventUids": ["evt-1"]
        }]);
        let checks = serde_json::json!([]);

        // 1. Insert initial episode (revision = 1, status = 'open', triaged_at = NULL).
        sqlx::query(UPSERT_BASELINE_EPISODE_SQL)
            .bind(ep_id)
            .bind(&tenant)
            .bind(&fp)
            .bind("process deviation on alice")
            .bind("alice")
            .bind("host")
            .bind(&vec!["process".to_string()])
            .bind(&vec!["process.host_process".to_string()])
            .bind(1i32)
            .bind(5.0f64)
            .bind(5.0f64)
            .bind("established")
            .bind(20i32)
            .bind(false)
            .bind(false)
            .bind(&vec!["sysmon".to_string()])
            .bind(&vec!["evt-1".to_string()])
            .bind(t0)
            .bind(t0)
            .bind(&m1)
            .bind(&checks)
            .bind(1i32)
            .bind(Option::<serde_json::Value>::None)
            .bind(serde_json::json!([]))
            .bind(Option::<String>::None)
            .bind(Option::<String>::None)
            .execute(&pool)
            .await
            .expect("initial insert");

        // Mark triaged leaving `status = 'open'` and `triaged_at = NOW()` (P1-1 state!).
        sqlx::query(
            "UPDATE baseline_episodes SET status = 'open', triage_verdict = 'needs_review', triaged_at = NOW() WHERE id = $1",
        )
        .bind(ep_id)
        .execute(&pool)
        .await
        .expect("mark open triaged");

        // 2. Re-upsert identical deviation 30 times -> 0 revision bumps, triaged_at stays SET!
        for _ in 0..30 {
            let res = sqlx::query(UPSERT_BASELINE_EPISODE_SQL)
                .bind(Uuid::now_v7())
                .bind(&tenant)
                .bind(&fp)
                .bind("process deviation on alice")
                .bind("alice")
                .bind("host")
                .bind(&vec!["process".to_string()])
                .bind(&vec!["process.host_process".to_string()])
                .bind(1i32)
                .bind(5.0f64)
                .bind(5.0f64)
                .bind("established")
                .bind(20i32)
                .bind(false)
                .bind(false)
                .bind(&vec!["sysmon".to_string()])
                .bind(&vec!["evt-1".to_string()])
                .bind(t0)
                .bind(t0)
                .bind(&m1)
                .bind(&checks)
                .bind(1i32)
                .bind(Option::<serde_json::Value>::None)
                .bind(serde_json::json!([]))
                .bind(Option::<String>::None)
                .bind(Option::<String>::None)
                .execute(&pool)
                .await
                .expect("noop re-upsert");
            assert_eq!(res.rows_affected(), 0, "no-op re-upsert must not update row");
        }
        let (rev_after_noop, status_noop, triaged_noop): (i64, String, Option<DateTime<Utc>>) =
            sqlx::query_as("SELECT revision, status, triaged_at FROM baseline_episodes WHERE id = $1")
                .bind(ep_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(rev_after_noop, 1);
        assert_eq!(status_noop, "open");
        assert!(triaged_noop.is_some());

        // 3. Merge a privileged deviation into that open+triaged episode ->
        //    revision increments to 2, status stays 'open', triaged_at resets to NULL!
        let m2 = serde_json::json!([{
            "deviationUid": "dev-priv-2",
            "relation": "cloud.privileged_op",
            "family": "cloud_iam",
            "subject": "alice",
            "object": "iam:CreateAccessKey",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 14.0,
            "activeDays": 20,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": true,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 1,
            "eventTime": (t0 + Duration::minutes(2)).to_rfc3339(),
            "exemplarEventUids": ["evt-2"]
        }]);
        sqlx::query(UPSERT_BASELINE_EPISODE_SQL)
            .bind(Uuid::now_v7())
            .bind(&tenant)
            .bind(&fp)
            .bind("Privileged process + cloud_iam deviation on alice")
            .bind("alice")
            .bind("host")
            .bind(&vec!["cloud_iam".to_string()])
            .bind(&vec!["cloud.privileged_op".to_string()])
            .bind(1i32)
            .bind(14.0f64)
            .bind(18.0f64)
            .bind("established")
            .bind(20i32)
            .bind(false)
            .bind(true)
            .bind(&vec!["aws_cloudtrail".to_string()])
            .bind(&vec!["evt-2".to_string()])
            .bind(t0 + Duration::minutes(2))
            .bind(t0 + Duration::minutes(2))
            .bind(&m2)
            .bind(&checks)
            .bind(1i32)
            .bind(Option::<serde_json::Value>::None)
            .bind(serde_json::json!([]))
            .bind(Option::<String>::None)
            .bind(Option::<String>::None)
            .execute(&pool)
            .await
            .expect("privileged merge");

        let (rev_priv, status_priv, triaged_priv, is_priv, dev_cnt): (
            i64,
            String,
            Option<DateTime<Utc>>,
            bool,
            i32,
        ) = sqlx::query_as(
            "SELECT revision, status, triaged_at, privileged, deviation_count FROM baseline_episodes WHERE id = $1",
        )
        .bind(ep_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(rev_priv, 2);
        assert_eq!(status_priv, "open");
        assert!(
            triaged_priv.is_none(),
            "privileged merge into triaged open episode MUST clear triaged_at to NULL"
        );
        assert!(is_priv);
        assert_eq!(dev_cnt, 2);

        let _ = sqlx::query("DELETE FROM baseline_episodes WHERE id = $1")
            .bind(ep_id)
            .execute(&pool)
            .await;
    }

    #[test]
    fn blocker5_backlog_preserves_overlap_and_dedups_exact_ingest_ms_uid_pairs() {
        let now = Utc::now();
        let frontier_wm = (now - Duration::minutes(10)).timestamp_millis();

        // 1. Normal mode applies full 30-minute overlap.
        let norm_plan = compute_tick_scan_plan(Some(frontier_wm), None, now);
        assert!(!norm_plan.resuming_backlog);
        assert!(norm_plan.forward_cursor.is_none());
        assert_eq!(
            norm_plan.window_start.timestamp_millis(),
            frontier_wm - LATE_ARRIVAL_OVERLAP_SECS * 1_000
        );

        // 2. Backlog catch-up mode NEVER drops overlap to zero!
        let cursor_ms = (now - Duration::hours(2)).timestamp_millis();
        let backlog_plan =
            compute_tick_scan_plan(Some(frontier_wm), Some((cursor_ms, Some("uid-5000".into()))), now);
        assert!(backlog_plan.resuming_backlog);
        assert_eq!(
            backlog_plan.window_start.timestamp_millis(),
            cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS * 1_000
        );
        assert!(
            backlog_plan.window_start.timestamp_millis() < cursor_ms,
            "backlog overlap start must be strictly before forward cursor"
        );
        assert_eq!(
            backlog_plan.forward_cursor,
            Some((cursor_ms, Some("uid-5000".into())))
        );

        // 3. Descending overlap query parses cleanly & retreats monotonically without looping!
        let overlap_min = backlog_plan.window_start.timestamp_millis();
        let oq1 = build_deviations_overlap_query(overlap_min, cursor_ms, None, None, None).unwrap();
        assert!(oq1.contains(&format!("ingest_time_ms>={overlap_min}")));
        assert!(oq1.contains(&format!("ingest_time_ms<={cursor_ms}")));
        assert!(oq1.contains("sort -ingest_time_ms, -metadata.uid"));
        assert!(nanosiem_core::query::parse_query(&oq1).is_ok(), "oq1 failed: {oq1}");

        let oq2 = build_deviations_overlap_query(
            overlap_min,
            cursor_ms,
            Some("uid-2500"),
            None,
            None,
        )
        .unwrap();
        assert!(oq2.contains("metadata.uid<\"uid-2500\""));
        assert!(nanosiem_core::query::parse_query(&oq2).is_ok(), "oq2 failed: {oq2}");

        assert_eq!(
            retreat_ingest_page_cursor(overlap_min, cursor_ms, Some("uid-2500"), cursor_ms, Some("uid-1000")),
            Some((cursor_ms, Some("uid-1000".into())))
        );
        assert_eq!(
            retreat_ingest_page_cursor(overlap_min, cursor_ms, Some("uid-1000"), cursor_ms, Some("uid-1000")),
            Some((cursor_ms - 1, None))
        );
        assert_eq!(
            retreat_ingest_page_cursor(overlap_min, overlap_min, Some("uid-0001"), overlap_min, Some("uid-0001")),
            None
        );

        // 4. Exact `(ingest_time_ms, tenant_id, uid)` dedup preserves distinct same-ms UIDs
        //    and catches late-published rows landing behind the backlog cursor!
        let mut seen = SeenDeviationCache::new(100);
        let same_ms = cursor_ms - 15_000;
        assert!(!seen.contains("tenant-a", same_ms, "uid-aaa"));
        assert!(seen.insert("tenant-a", same_ms, "uid-aaa"));
        // Exact duplicate is skipped:
        assert!(seen.contains("tenant-a", same_ms, "uid-aaa"));
        // Distinct UID at the EXACT SAME millisecond is NOT dropped:
        assert!(!seen.contains("tenant-a", same_ms, "uid-bbb"));
        assert!(seen.insert("tenant-a", same_ms, "uid-bbb"));
        // Same UID in a different tenant is NOT dropped:
        assert!(!seen.contains("tenant-b", same_ms, "uid-aaa"));
        assert!(seen.insert("tenant-b", same_ms, "uid-aaa"));
        // Late-published row at `cursor_ms - 60_000` (inside backlog overlap) is NOT in seen:
        let late_ms = cursor_ms - 60_000;
        assert!(!seen.contains("tenant-a", late_ms, "uid-late-published"));
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn blocker8_structural_sqlstate_classification_and_failsafe_cursor_hold() {
        // 1. Structural SQLSTATE classification:
        //    ONLY permanent data-poison codes (`22*`, `23502`, `23503`, `23514`, `23P01`) -> Poison.
        for poison_code in ["22021", "22001", "22003", "22P02", "23502", "23503", "23514", "23P01"]
        {
            assert_eq!(
                classify_sqlstate(Some(poison_code)),
                PersistErrorClass::Poison,
                "SQLSTATE {poison_code} must classify as Poison"
            );
            let e = EpisodePersistError::from_sqlx("upsert", mock_db_sqlx_err(Some(poison_code), "bad data"));
            assert_eq!(e.class, PersistErrorClass::Poison);
            assert_eq!(e.sqlstate.as_deref(), Some(poison_code));
        }

        //    ALL transient DB/contention/resource codes AND unknown/missing codes -> Transient (fail-safe!).
        for transient_code in [
            Some("40001"), // serialization_failure
            Some("40P01"), // deadlock_detected
            Some("55P03"), // lock_not_available
            Some("53100"), // disk_full
            Some("53200"), // out_of_memory
            Some("53300"), // too_many_connections
            Some("57P01"), // admin_shutdown
            Some("08006"), // connection_failure
            Some("25006"), // read_only_sql_transaction
            Some("99XYZ"), // unlisted/unknown SQLSTATE -> fail-safe Transient!
            None,          // missing SQLSTATE -> fail-safe Transient!
        ] {
            assert_eq!(
                classify_sqlstate(transient_code),
                PersistErrorClass::Transient,
                "SQLSTATE {transient_code:?} must fail-safe to Transient"
            );
            let e = EpisodePersistError::from_sqlx(
                "upsert",
                mock_db_sqlx_err(transient_code, "some unlisted postgres failure"),
            );
            assert_eq!(e.class, PersistErrorClass::Transient);
        }

        //    Non-database sqlx pool/IO errors -> Transient; serde/Encode -> Poison.
        assert_eq!(
            EpisodePersistError::from_sqlx("upsert", sqlx::Error::PoolTimedOut).class,
            PersistErrorClass::Transient
        );
        assert_eq!(
            EpisodePersistError::from_sqlx("upsert", sqlx::Error::PoolClosed).class,
            PersistErrorClass::Transient
        );
        let serde_err = serde_json::from_str::<serde_json::Value>("{invalid").unwrap_err();
        assert_eq!(
            EpisodePersistError::serialization("serialize", serde_err).class,
            PersistErrorClass::Poison
        );

        // 2. Cursor-hold semantics:
        let now = Utc::now();
        let mk_dev = |uid: &str, subject: &str| DeviationInput {
            deviation_uid: uid.to_string(),
            tenant_id: "default".to_string(),
            event_time: now,
            ingest_time: now,
            relation: "process.host_process".to_string(),
            family: "process".to_string(),
            subject: subject.to_string(),
            subject_kind: "host".to_string(),
            object: "curl".to_string(),
            observed: 1.0,
            expected: 0.0,
            peer_expected: 0.0,
            surprise_bits: 9.0,
            active_days: 15,
            coverage: "established".to_string(),
            baseline_version: 1,
            shadow: false,
            privileged: false,
            origin_source_type: "sysmon".to_string(),
            exemplar_event_uids: vec![],
            link_keys: vec![],
            privileged_budget_30d: 0,
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: 0.0,
            raw_device_hostname: None,
            cohort_id: None,
        };

        // (a) 1 succeeded + 1 transient failure MUST HOLD CURSOR (should_hold_cursor() == true)!
        let mut corr_a = EpisodeCorrelator::new(64, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mut undo_a = HashMap::new();
        let ok_id = corr_a
            .ingest_tracking_undo_at(mk_dev("d-ok", "host-1"), now, &mut undo_a)
            .episode_id();
        let deadlock_id = corr_a
            .ingest_tracking_undo_at(mk_dev("d-dl", "host-2"), now, &mut undo_a)
            .episode_id();
        let rec_a = reconcile_episode_persist_results(
            &mut corr_a,
            &mut undo_a,
            vec![
                (ok_id, Ok(())),
                (
                    deadlock_id,
                    Err(EpisodePersistError::from_sqlx(
                        "upsert",
                        mock_db_sqlx_err(Some("40P01"), "deadlock detected"),
                    )),
                ),
            ],
        );
        assert_eq!(rec_a.persisted_ok, 1);
        assert_eq!(rec_a.transient_failed, 1);
        assert!(
            rec_a.should_hold_cursor(),
            "1 ok + 1 transient failure MUST hold watermark/backlog cursor"
        );
        assert!(corr_a.episode_by_id(ok_id).is_some());
        assert!(corr_a.episode_by_id(deadlock_id).is_none());

        // (b) 1 succeeded + 1 unlisted/unknown DB error MUST HOLD CURSOR!
        let mut corr_b = EpisodeCorrelator::new(64, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mut undo_b = HashMap::new();
        let ok_id_b = corr_b
            .ingest_tracking_undo_at(mk_dev("d-ok-b", "host-1"), now, &mut undo_b)
            .episode_id();
        let unknown_id = corr_b
            .ingest_tracking_undo_at(mk_dev("d-unk", "host-2"), now, &mut undo_b)
            .episode_id();
        let rec_b = reconcile_episode_persist_results(
            &mut corr_b,
            &mut undo_b,
            vec![
                (ok_id_b, Ok(())),
                (
                    unknown_id,
                    Err(EpisodePersistError::from_sqlx(
                        "upsert",
                        mock_db_sqlx_err(Some("XX000"), "unlisted internal backend error"),
                    )),
                ),
            ],
        );
        assert!(
            rec_b.should_hold_cursor(),
            "unlisted/unknown DB error MUST fail-safe and hold cursor"
        );

        // (c) 1 succeeded + 1 genuine poison SQLSTATE 22021 quarantines poison & allows cursor advance!
        let mut corr_c = EpisodeCorrelator::new(64, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mut undo_c = HashMap::new();
        let ok_id_c = corr_c
            .ingest_tracking_undo_at(mk_dev("d-ok-c", "host-1"), now, &mut undo_c)
            .episode_id();
        let poison_id = corr_c
            .ingest_tracking_undo_at(mk_dev("d-poison", "host-2"), now, &mut undo_c)
            .episode_id();
        let rec_c = reconcile_episode_persist_results(
            &mut corr_c,
            &mut undo_c,
            vec![
                (ok_id_c, Ok(())),
                (
                    poison_id,
                    Err(EpisodePersistError::from_sqlx(
                        "upsert",
                        mock_db_sqlx_err(Some("22021"), "invalid byte sequence for encoding UTF8"),
                    )),
                ),
            ],
        );
        assert_eq!(rec_c.persisted_ok, 1);
        assert_eq!(rec_c.poison_failed, 1);
        assert_eq!(rec_c.transient_failed, 0);
        assert!(
            !rec_c.should_hold_cursor(),
            "genuine SQLSTATE 22021 poison error must quarantine poison episode and allow cursor advance"
        );
        assert!(corr_c.episode_by_id(ok_id_c).is_some());
        assert!(corr_c.episode_by_id(poison_id).is_none());
    }

    #[tokio::test]
    async fn multi_tenant_frontier_scan_discovers_and_scans_each_tenant_with_own_binding() {
        use std::sync::Arc;
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::{DualPool, SearchService};

        let dir = tempfile::tempdir().expect("tempdir");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let stid = deterministic_source_type_id("aws_cloudtrail");

        let mk_dev_rec = |tenant: &str, subject: &str, obj: &str, seq: u64, offset_ms: i64| {
            let ts_ms = now_ms - offset_ms;
            let id = mint_uuidv8(ts_ms, DEVIATION_CLASS_UID, stid, seq);
            let uid = Uuid::from_bytes(id).to_string();
            let payload = serde_json::json!({
                "class_uid": DEVIATION_CLASS_UID,
                "category_uid": 2,
                "activity_id": 1,
                "type_uid": 209901,
                "severity_id": 3,
                "time": ts_ms,
                "metadata": {
                    "version": "1.10.0",
                    "uid": uid,
                    "log_source": "aws_cloudtrail"
                },
                "deviation": {
                    "tenant_id": tenant,
                    "relation": "cloud.privileged_op",
                    "family": "cloud_iam",
                    "subject": subject,
                    "object": obj,
                    "surprise_bits": 14.0,
                    "active_days": 20,
                    "coverage": "established",
                    "privileged": true,
                    "shadow": false,
                    "origin_source_type": "aws_cloudtrail"
                }
            });
            OcsfRecord {
                id,
                event_time_ms: ts_ms,
                ingest_time_ms: ts_ms + 5,
                class_uid: DEVIATION_CLASS_UID,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "aws_cloudtrail".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        for (seg_name, tenant, subject, obj, seq) in [
            ("dev_tenant_alpha", "tenant-alpha", "alice@alpha", "iam:CreateAccessKey", 1),
            ("dev_tenant_beta", "tenant-beta", "bob@beta", "sts:AssumeRole", 2),
        ] {
            let rec = mk_dev_rec(tenant, subject, obj, seq, 5_000);
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.path().join(format!("{seg_name}.seg")),
                vec![rec],
                WriterConfig {
                    segment_id: seg_name.to_string(),
                    tenant_id: tenant.to_string(),
                    ..Default::default()
                },
            )
            .expect("write deviation segment");
            coord
                .commit_segment(
                    ManifestSegmentEntry::from_meta(&meta, format!("{seg_name}.seg"), "l0"),
                    None,
                )
                .expect("commit deviation segment");
        }

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).expect("open nano-ocsf"));

        // 1. Metadata snapshot discovery finds BOTH non-default tenants!
        let snap = backend.metadata_snapshot().expect("metadata snapshot");
        let discovered = collect_deviation_tenants_from_metadata_snapshot(&snap);
        assert!(discovered.contains("tenant-alpha"));
        assert!(discovered.contains("tenant-beta"));

        let executor = Arc::new(crate::state::nano_search_executor::NanoOcsfCoreSearchExecutor::new(
            Arc::clone(&backend),
        ));
        let dual = DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/unused")
            .expect("lazy dual pool");
        let search_service = SearchService::with_dual_pool(&dual).with_external_executor(executor);

        let min_ingest_ms = now_ms - 60_000;
        let mk_req = || SearchRequest {
            query: build_deviations_scan_query(min_ingest_ms, None, None, None).unwrap(),
            time_range: TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5)),
            limit: Some(100),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("background".to_string()),
            dataset: Some("deviations".to_string()),
        };

        // 2. Unbound search collapses to default tenant and sees 0 rows from alpha/beta.
        let unbound = search_service
            .search(mk_req(), &ScopeSet::unrestricted())
            .await
            .expect("unbound search");
        assert!(
            unbound.results.is_empty(),
            "unbound search must fail closed to default tenant and not see non-default tenants"
        );

        // 3. Scanning each discovered tenant via `search_for_tenant` retrieves ONLY that
        //    tenant's deviation and correlates BOTH tenants cleanly!
        let alpha_rows = search_for_tenant(&search_service, "tenant-alpha", mk_req())
            .await
            .expect("alpha scan");
        assert_eq!(alpha_rows.len(), 1);
        let alpha_dev =
            parse_deviation_row_with_ingest_time(&alpha_rows[0], "tenant-alpha").unwrap();
        assert_eq!(alpha_dev.tenant_id, "tenant-alpha");
        assert_eq!(alpha_dev.subject, "alice@alpha");

        let beta_rows = search_for_tenant(&search_service, "tenant-beta", mk_req())
            .await
            .expect("beta scan");
        assert_eq!(beta_rows.len(), 1);
        let beta_dev = parse_deviation_row_with_ingest_time(&beta_rows[0], "tenant-beta").unwrap();
        assert_eq!(beta_dev.tenant_id, "tenant-beta");
        assert_eq!(beta_dev.subject, "bob@beta");

        // 3b. Verify descending backlog overlap query executes cleanly against real NanoOcsfBackend
        //     and retrieves a row published inside `[cursor - 5m, cursor]` for tenant-alpha!
        let fwd_cursor_ms = now_ms - 1_000;
        let overlap_min_ms = fwd_cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS * 1_000;
        let overlap_req = SearchRequest {
            query: build_deviations_overlap_query(overlap_min_ms, fwd_cursor_ms, None, None, None)
                .unwrap(),
            time_range: TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5)),
            limit: Some(100),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("background".to_string()),
            dataset: Some("deviations".to_string()),
        };
        let overlap_rows = search_for_tenant(&search_service, "tenant-alpha", overlap_req)
            .await
            .expect("alpha overlap scan");
        assert_eq!(
            overlap_rows.len(),
            1,
            "backlog safety overlap query must retrieve late-published row behind forward cursor"
        );
        let overlap_dev =
            parse_deviation_row_with_ingest_time(&overlap_rows[0], "tenant-alpha").unwrap();
        assert_eq!(overlap_dev.subject, "alice@alpha");

        // 4. Per-tenant backlog cursor resolution keeps tenants isolated while preserving
        //    single-tenant fallback from legacy `__global__` cursor on `default`.
        let mut cursors: HashMap<String, (i64, Option<String>)> = HashMap::new();
        cursors.insert(
            CORRELATOR_BACKLOG_TENANT.to_string(),
            (1_735_000_000_000, Some("legacy-u".into())),
        );
        cursors.insert(
            "tenant-alpha".to_string(),
            (1_735_000_123_000, Some("alpha-u".into())),
        );
        assert_eq!(
            resolve_tenant_backlog_cursor("default", "default", &cursors),
            (Some((1_735_000_000_000, Some("legacy-u".into()))), true)
        );
        assert_eq!(
            resolve_tenant_backlog_cursor("tenant-alpha", "default", &cursors),
            (Some((1_735_000_123_000, Some("alpha-u".into()))), false)
        );
        assert_eq!(
            resolve_tenant_backlog_cursor("tenant-beta", "default", &cursors),
            (None, false)
        );
    }

    #[test]
    fn rc5_cohort_scoped_peer_rollout_filters_cross_cohort_peers_and_honors_tag_overrides() {
        let snap = Tier0AssetSnapshot::default();

        // Structured workstation hostname `ws-fin-412` requires matching `ws-<A>-<N>` peers;
        // 4 database servers (`srv-db-01..04`) MUST NOT auto-excuse a finance workstation!
        let req_cohort = resolve_host_rollout_cohort("ws-fin-412", "host", None);
        assert_eq!(req_cohort.as_deref(), Some("ws-<a>-<n>"));

        let cross_cohort_rows = vec![
            serde_json::json!({"deviation": {"subject": "srv-db-01", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "srv-db-02", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "srv-db-03", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-fin-412", "tenant_id": "default"}}),
        ];
        assert_eq!(
            count_qualifying_rollout_peers(
                &cross_cohort_rows,
                "default",
                "ws-fin-412",
                req_cohort.as_deref(),
                &snap,
            ),
            0,
            "server-cohort peers must NOT count toward workstation peer rollout"
        );

        let same_cohort_rows = vec![
            serde_json::json!({"deviation": {"subject": "ws-eng-101", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-hr-202", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-fin-303", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "srv-db-01", "tenant_id": "default"}}),
        ];
        assert_eq!(
            count_qualifying_rollout_peers(
                &same_cohort_rows,
                "default",
                "ws-fin-412",
                req_cohort.as_deref(),
                &snap,
            ),
            3
        );

        // Explicit cohort tag override groups mixed hostname shapes cleanly.
        let mut tagged_snap = Tier0AssetSnapshot::default();
        for h in ["lt-fin-01", "mac-cfo", "ws-fin-999"] {
            tagged_snap.cohort_overrides.insert(
                ("default".into(), "host".into(), h.into()),
                "finance-endpoints".into(),
            );
        }
        let tagged_cohort =
            resolve_host_rollout_cohort("ws-fin-412", "host", Some("finance-endpoints"));
        assert_eq!(tagged_cohort.as_deref(), Some("finance-endpoints"));
        let mixed_rows = vec![
            serde_json::json!({"deviation": {"subject": "lt-fin-01", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "mac-cfo", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-fin-999", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-eng-101", "tenant_id": "default"}}),
        ];
        assert_eq!(
            count_qualifying_rollout_peers(
                &mixed_rows,
                "default",
                "ws-fin-412",
                tagged_cohort.as_deref(),
                &tagged_snap,
            ),
            3
        );

        // Unstructured single-label hostnames (`single:<A>`) and non-host subjects return `None`.
        assert_eq!(resolve_host_rollout_cohort("zzblah", "host", None), None);
        assert_eq!(resolve_host_rollout_cohort("alice", "user", None), None);
    }

    #[test]
    fn rc5_noisy_subject_throttling_damps_chattering_boxes_without_starving_normal_or_tier0() {
        let now = Utc::now();
        let mut tracker = NoisySubjectTracker::new(4, 6);

        // 5 opens in 24h -> not yet damped (1.0).
        for i in 0..5 {
            tracker.record_open("default", "noisy-box-01", now - Duration::minutes(i * 10));
        }
        assert_eq!(
            tracker.damping_for("default", "noisy-box-01", false, false, now),
            1.0
        );

        // 6th open in 24h -> non-privileged, non-Tier-0 gets damped to 0.5!
        tracker.record_open("default", "noisy-box-01", now);
        assert_eq!(
            tracker.damping_for("default", "noisy-box-01", false, false, now),
            0.5
        );
        // Privileged OR Tier-0 subjects are NEVER damped even past threshold!
        assert_eq!(
            tracker.damping_for("default", "noisy-box-01", true, false, now),
            1.0
        );
        assert_eq!(
            tracker.damping_for("default", "noisy-box-01", false, true, now),
            1.0
        );

        // Capacity bound (`max_keys = 4`) is strictly enforced.
        for i in 0..10 {
            tracker.record_open("default", &format!("box-{i}"), now);
        }
        assert!(tracker.len() <= 4);

        // Sorting places normal urgent episodes STRICTLY ahead of noisy damped episodes
        // even if the noisy box had a higher raw score before damping!
        let mut corr = EpisodeCorrelator::new(64, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mk = |uid: &str, subject: &str, surprise: f64| DeviationInput {
            deviation_uid: uid.into(),
            tenant_id: "default".into(),
            relation: "process.host_process".into(),
            family: "process".into(),
            subject: subject.into(),
            subject_kind: "host".into(),
            object: "curl".into(),
            observed: 1.0,
            expected: 0.0,
            peer_expected: 0.0,
            surprise_bits: surprise,
            active_days: 20,
            coverage: "established".into(),
            baseline_version: 1,
            shadow: false,
            privileged: false,
            origin_source_type: "sysmon".into(),
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: 0.0,
            privileged_budget_30d: 0,
            event_time: now,
            ingest_time: now,
            exemplar_event_uids: vec![],
            link_keys: vec![],
            raw_device_hostname: None,
            cohort_id: None,
        };
        let noisy_id = corr.ingest(mk("n1", "noisy-box-01", 20.0)).episode_id();
        let normal_id = corr.ingest(mk("ok1", "quiet-box-02", 7.0)).episode_id();
        let mut noisy_ep = corr.episode_by_id(noisy_id).unwrap().clone();
        let normal_ep = corr.episode_by_id(normal_id).unwrap().clone();
        noisy_ep.apply_noisy_subject_damping(0.5);
        assert!(noisy_ep.priority_score > normal_ep.priority_score);

        let mut eps = vec![noisy_ep, normal_ep];
        sort_touched_episodes_for_persistence(&mut eps);
        assert_eq!(
            eps[0].primary_subject, "quiet-box-02",
            "normal episode must sort ahead of noisy damped episode to protect enrichment budget"
        );
        assert_eq!(eps[1].primary_subject, "noisy-box-01");
    }

    #[test]
    fn rc5_tier0_cache_lookup_and_promotion_rules() {
        let mut snap = Tier0AssetSnapshot::default();
        snap.tier0_tenant
            .insert(("acme".into(), "host".into(), "dc01.corp.local".into()));
        snap.tier1_tenant
            .insert(("acme".into(), "host".into(), "app-01".into()));
        snap.cohort_overrides.insert(
            ("acme".into(), "host".into(), "dc01.corp.local".into()),
            "domain-controllers".into(),
        );
        snap.tier0_global
            .insert(("user".into(), "alice@corp.local".into()));

        let raw_pods: BTreeSet<String> = ["dc01.corp.local".to_string()].into_iter().collect();
        assert!(snap.is_tier0("acme", "host", "dc01", &raw_pods));
        assert_eq!(snap.asset_tier_for("acme", "host", "dc01", &raw_pods), Some("tier0"));
        assert_eq!(
            snap.cohort_override("acme", "host", "dc01", &raw_pods),
            Some("domain-controllers")
        );
        // Tenant isolation: `globex` does NOT inherit `acme`'s tenant-scoped Tier-0 tag!
        assert!(!snap.is_tier0("globex", "host", "dc01", &raw_pods));
        assert_eq!(
            snap.asset_tier_for("acme", "host", "app-01", &BTreeSet::new()),
            Some("tier1")
        );
        // Global `user_registry` privileged user matches both `user` and `principal`!
        assert!(snap.is_tier0("globex", "principal", "alice@corp.local", &BTreeSet::new()));

        // Tier-0 promotion multiplies priority_score by 1.5 and promotes shadow when surprise >= 6.0.
        let mut score = 10.0;
        let mut shadow = true;
        apply_tier0_promotion(&mut score, &mut shadow, 6.0, true);
        assert_eq!(score, 15.0);
        assert!(!shadow, "Tier-0 shadow episode with surprise >= 6.0 must promote to shadow=false");

        // Below 6.0 bits, score still boosts 1.5x while shadow stays true.
        let mut low_score = 8.0;
        let mut low_shadow = true;
        apply_tier0_promotion(&mut low_score, &mut low_shadow, 5.5, true);
        assert_eq!(low_score, 12.0);
        assert!(low_shadow);
    }

    #[test]
    fn rc5_weak_signal_fusion_rbac_source_union_boost_and_raw_hostname_queries() {
        // 1. Weak-signal fusion query parses cleanly for host (with raw K8s pod), user, and IP,
        //    and fails closed on wildcard injection!
        let host_q = build_weak_signal_fusion_query(
            "host",
            "checkout-api",
            Some("checkout-api-6d8f9b7c4-x9k2p"),
        )
        .expect("host fusion query");
        assert!(host_q.contains("class_uid=2004 severity_id<=3"));
        assert!(host_q.contains("device.hostname=\"checkout-api\""));
        assert!(host_q.contains("device.hostname=\"checkout-api-6d8f9b7c4-x9k2p\""));
        assert!(host_q.ends_with("| head 20"));
        assert!(nanosiem_core::query::parse_query(&host_q).is_ok());

        let user_q = build_weak_signal_fusion_query("user", "alice", None).expect("user fusion query");
        assert!(user_q.contains("actor.user.name=\"alice\" OR user.name=\"alice\""));
        assert!(nanosiem_core::query::parse_query(&user_q).is_ok());

        let ip_q = build_weak_signal_fusion_query("src_ip", "198.51.100.77", None).expect("ip fusion query");
        assert!(ip_q.contains("src_endpoint.ip=\"198.51.100.77\""));
        assert!(nanosiem_core::query::parse_query(&ip_q).is_ok());

        assert!(build_weak_signal_fusion_query("host", "web*", None).is_none());

        // 2. Raw hostname front-door query includes both folded and raw pod hostnames safely.
        let fd_q = build_host_class_query_with_raw(
            1007,
            "checkout-api",
            Some("checkout-api-6d8f9b7c4-x9k2p"),
            200,
        )
        .expect("front-door raw host query");
        assert!(fd_q.contains("device.hostname=\"checkout-api\" OR device.hostname=\"checkout-api-6d8f9b7c4-x9k2p\""));
        assert!(nanosiem_core::query::parse_query(&fd_q).is_ok());

        // 3. Weak-signal fusion RBAC source union, priority boost (capped at 3*4=12), shadow promotion,
        //    exemplar UID append cap (4), and high-severity (>3) exclusion!
        let now_ms = Utc::now().timestamp_millis();
        let rows = vec![
            serde_json::json!({
                "time": now_ms,
                "class_uid": 2004,
                "severity_id": 2,
                "severity": "Low",
                "metadata": { "uid": "find-1", "log_source": "signals" },
                "finding_info": {
                    "uid": "f1",
                    "title": "Suspicious Recon Tool",
                    "data_sources": ["hr_audit", "linux_auditd"],
                    "analytic": { "uid": "rule-recon", "name": "Suspicious Recon Tool" }
                }
            }),
            serde_json::json!({
                "time": now_ms + 1_000,
                "class_uid": 2004,
                "severity_id": 3,
                "severity": "Medium",
                "metadata": { "uid": "find-2", "log_source": "aws_guardduty" },
                "finding_info": {
                    "uid": "rule-gd",
                    "title": "Recon:EC2/PortProbe"
                }
            }),
            serde_json::json!({
                "time": now_ms + 2_000,
                "class_uid": 2004,
                "severity_id": 1,
                "metadata": { "uid": "find-3" },
                "unmapped": {
                    "rule_id": "rule-info-3",
                    "rule_name": "Info Signal 3",
                    "origin_source_types": ["restricted_finance_logs"]
                }
            }),
            serde_json::json!({
                "time": now_ms + 3_000,
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "find-4", "log_source": "zeek" },
                "finding_info": { "uid": "rule-4", "title": "Rule 4" }
            }),
            serde_json::json!({
                "time": now_ms + 4_000,
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "find-5", "log_source": "zeek" },
                "finding_info": { "uid": "rule-5", "title": "Rule 5" }
            }),
            // Severity 4 (High) must be skipped by weak-signal fusion!
            serde_json::json!({
                "time": now_ms + 5_000,
                "class_uid": 2004,
                "severity_id": 4,
                "metadata": { "uid": "find-high-skip", "log_source": "should_not_leak" },
                "finding_info": { "uid": "rule-high", "title": "High Rule" }
            }),
        ];

        let mut families: BTreeSet<String> = ["process".to_string()].into_iter().collect();
        let mut exemplars: Vec<String> = vec!["evt-base".to_string()];
        let mut score = 6.0;
        let mut shadow = true;

        let fused = fuse_weak_detection_signals(
            &rows,
            &[],
            &mut families,
            &mut exemplars,
            &mut score,
            &mut shadow,
            5.5,
        );

        assert_eq!(fused.len(), 5);
        assert!(families.contains("detection_signal"));
        // 5 distinct rules -> capped at 3 * 4.0 = +12.0 => 6.0 + 12.0 = 18.0!
        assert_eq!(score, 18.0);
        // max_surprise_bits = 5.5 >= 5.0 -> promoted out of shadow!
        assert!(!shadow);
        // Up to 4 finding UIDs appended (+ 1 existing = 5 total).
        assert_eq!(exemplars.len(), 5);
        assert!(!exemplars.contains(&"find-5".to_string()));
        assert!(!exemplars.contains(&"find-high-skip".to_string()));

        // Each `FusedRuleSignal` retains its own `source_type` so API & triage layers filter
        // per-viewer without polluting `episode.origin_source_types`!
        assert_eq!(fused[0].source_type.as_deref(), Some("hr_audit"));
        assert_eq!(fused[1].source_type.as_deref(), Some("aws_guardduty"));
        assert_eq!(fused[2].source_type.as_deref(), Some("restricted_finance_logs"));
        assert_eq!(fused[3].source_type.as_deref(), Some("zeek"));

        // Unattributed finding row without any source type stamps UNRESOLVED_SOURCE_SENTINEL
        // on the signal itself (fail closed for restricted viewers, without hiding the episode!).
        let unattr = vec![serde_json::json!({
            "class_uid": 2004,
            "severity_id": 2,
            "finding_info": { "uid": "r-unattr", "title": "Unattributed" }
        })];
        let unattr_fused = fuse_weak_detection_signals(
            &unattr,
            &[],
            &mut BTreeSet::new(),
            &mut Vec::new(),
            &mut 5.0,
            &mut false,
            6.0,
        );
        assert_eq!(unattr_fused.len(), 1);
        assert_eq!(
            unattr_fused[0].source_type.as_deref(),
            Some(UNRESOLVED_SOURCE_SENTINEL)
        );

        // Anti-feedback-loop guard: baseline/deviation rules MUST NEVER be fused back in!
        let feedback_rows = vec![
            serde_json::json!({
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "fb-1", "log_source": "signals" },
                "finding_info": {
                    "uid": "baseline_anomaly_01",
                    "title": "Baseline Process Deviation",
                    "analytic": { "uid": "rule-baseline-1", "name": "Baseline Deviation Alert" }
                }
            }),
            serde_json::json!({
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "fb-2", "log_source": "deviations" },
                "finding_info": { "uid": "rule-custom-1", "title": "Custom Alert" }
            }),
            serde_json::json!({
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "fb-3", "log_source": "signals" },
                "unmapped": { "rule_id": "rule-3", "rule_name": "Normal Name", "dataset": "deviations" }
            }),
        ];
        let mut fb_families = BTreeSet::new();
        let mut fb_score = 5.0;
        let mut fb_shadow = true;
        let fb_fused = fuse_weak_detection_signals(
            &feedback_rows,
            &[],
            &mut fb_families,
            &mut Vec::new(),
            &mut fb_score,
            &mut fb_shadow,
            6.0,
        );
        assert!(fb_fused.is_empty(), "baseline/deviation rules must never be fused: {fb_fused:?}");
        assert!(!fb_families.contains("detection_signal"));
        assert_eq!(fb_score, 5.0);
        assert!(fb_shadow);

        // Verify SQL contracts for migration 441 + 9000203 + N-1 legacy fallback.
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("fused_signals_json"));
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("asset_tier"));
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("entity_cohort"));
        assert!(UPSERT_BASELINE_EPISODE_SQL.contains("IS DISTINCT FROM"));
        assert!(!UPSERT_BASELINE_EPISODE_LEGACY_SQL.contains("fused_signals_json"));
        assert!(ACTIVE_CHANGE_WINDOWS_SQL.contains("baseline_change_windows"));
        assert!(ACTIVE_CHANGE_WINDOWS_SQL.contains("cancelled_at IS NULL"));
        assert!(ACTIVE_CHANGE_WINDOWS_SQL.contains("starts_at <= $2"));
        assert!(ACTIVE_CHANGE_WINDOWS_SQL.contains("ends_at >= $3"));
        #[cfg(feature = "enterprise")]
        {
            assert!(ACTIVE_AGENT_SUPPRESSION_SQL.contains("origin = 'agent'"));
            assert!(ACTIVE_AGENT_SUPPRESSION_SQL.contains("origin_episode_id IS NOT NULL"));
            assert!(ACTIVE_AGENT_SUPPRESSION_SQL.contains("suppressed_behaviors_json IS NOT NULL"));
            assert!(ACTIVE_AGENT_SUPPRESSION_SQL.contains("source_types <@ $3::text[]"));
        }
    }

    #[test]
    fn rc5_p0_5_tier0_cache_fail_closed_preserves_last_good_prioritizes_per_tenant_and_matches_short_fqdn() {
        let t0 = Utc::now();
        let mut cache = Tier0AssetCache::default();

        // 1. Before any clean load: status is UNKNOWN (fail-closed!).
        assert!(!cache.is_tier0_status_known());
        assert!(!cache.snapshot().is_tier0_status_known());
        assert!(cache.is_refresh_due(t0));

        // 2. First load fails -> remains unknown, retries in 30s (NOT 5 minutes!).
        cache.apply_refresh_result(Err("connection refused".into()), t0);
        assert!(!cache.is_tier0_status_known());
        assert!(!cache.is_refresh_due(t0 + Duration::seconds(29)));
        assert!(cache.is_refresh_due(t0 + Duration::seconds(30)));

        // 3. Clean load succeeds -> bidirectional host short/FQDN matching works BOTH ways,
        //    while emails (`@`), usernames, domains, and IPs are NEVER split at `.`!
        let mut loaded = Tier0AssetSnapshot::default();
        loaded.insert_tenant_tier0("acme", "host", "dc01.corp.local");
        loaded.insert_tenant_tier0("acme", "host", "dc02");
        loaded.insert_tenant_tier0("acme", "user", "alice.smith@corp.local");
        loaded.insert_tenant_tier0("acme", "user", "bob.jones");
        loaded.insert_tenant_tier0("acme", "ip", "10.0.0.1");
        loaded.insert_cohort_override("acme", "host", "dc01.corp.local", "domain-controllers");
        cache.apply_refresh_result(Ok(loaded), t0 + Duration::seconds(30));

        assert!(cache.is_tier0_status_known());
        assert!(!cache.is_refresh_due(t0 + Duration::seconds(30 + 299)));
        assert!(cache.is_refresh_due(t0 + Duration::seconds(30 + 300)));

        let snap = cache.snapshot();
        let empty = BTreeSet::new();
        // Tag saved as FQDN `dc01.corp.local` matches short event `dc01` (even with empty raw_hostnames!)
        assert!(snap.is_tier0("acme", "host", "dc01", &empty));
        assert!(snap.is_tier0("acme", "host", "dc01.corp.local", &empty));
        assert!(snap.is_tier0("acme", "entity", "dc01.corp.local", &empty));
        assert_eq!(
            snap.cohort_override("acme", "host", "dc01", &empty),
            Some("domain-controllers")
        );
        // Tag saved as short `dc02` matches FQDN event `dc02.corp.local`!
        assert!(snap.is_tier0("acme", "host", "dc02.corp.local", &empty));
        assert!(snap.is_tier0("acme", "host", "dc02", &empty));
        // Usernames, emails with `@`, and IPs MUST NOT be split at `.`!
        assert!(snap.is_tier0("acme", "user", "alice.smith@corp.local", &empty));
        assert!(!snap.is_tier0("acme", "user", "alice", &empty));
        assert!(!snap.is_tier0("acme", "entity", "alice", &empty));
        assert!(!snap.is_tier0("acme", "user", "bob", &empty));
        assert!(snap.is_tier0("acme", "ip", "10.0.0.1", &empty));
        assert!(!snap.is_tier0("acme", "ip", "10", &empty));
        assert_eq!(host_short_label("host", "dc01.corp.local"), Some("dc01"));
        assert_eq!(host_short_label("host", "10.0.0.1"), None);
        assert_eq!(host_short_label("host", "alice.smith@corp.local"), None);
        assert_eq!(host_short_label("user", "alice.smith"), None);
        assert_eq!(host_short_label("entity", "alice.smith@corp.local"), None);

        // 4. Subsequent refresh hits DB error -> MUST preserve last-good snapshot and retry in 30s!
        let t_err = t0 + Duration::seconds(330);
        cache.apply_refresh_result(Err("pool timed out".into()), t_err);
        assert!(cache.is_tier0_status_known());
        assert!(
            cache.snapshot().is_tier0("acme", "host", "dc01", &empty),
            "last-good Tier-0 snapshot must NEVER be overwritten with empty snapshot on DB error"
        );
        assert!(!cache.is_refresh_due(t_err + Duration::seconds(29)));
        assert!(cache.is_refresh_due(t_err + Duration::seconds(30)));

        // 5. SQL contracts: Tier-0 tags load FIRST with per-tenant ROW_NUMBER() + round-robin `rn ASC`,
        //    completely separate from cohort-only tags so cohorts can NEVER crowd out Tier-0!
        assert!(TIER0_ENTITY_TAGS_SQL.contains("WHERE tier = 'tier0'"));
        assert!(TIER0_ENTITY_TAGS_SQL.contains("ROW_NUMBER() OVER"));
        assert!(TIER0_ENTITY_TAGS_SQL.contains("PARTITION BY tenant_id"));
        assert!(TIER0_ENTITY_TAGS_SQL.contains("ORDER BY rn ASC"));
        assert!(TIER1_COHORT_ENTITY_TAGS_SQL.contains("tier <> 'tier0'"));
        assert!(TIER1_COHORT_ENTITY_TAGS_SQL.contains("PARTITION BY tenant_id"));
    }

    #[test]
    fn rc5_p0_6_change_window_requires_full_containment_and_scopes_relations() {
        let t0 = Utc::now();
        let ep_start = t0;
        let ep_end = t0 + Duration::minutes(45);

        // Partial overlap before, after, or strictly inside episode MUST be rejected!
        assert!(!change_window_contains_episode(
            ep_start - Duration::minutes(10),
            ep_end - Duration::minutes(1),
            ep_start,
            ep_end,
        ));
        assert!(!change_window_contains_episode(
            ep_start + Duration::minutes(1),
            ep_end + Duration::minutes(10),
            ep_start,
            ep_end,
        ));
        assert!(!change_window_contains_episode(
            ep_start + Duration::minutes(10),
            ep_end - Duration::minutes(10),
            ep_start,
            ep_end,
        ));
        // Full containment (`window.starts_at <= ep.first_seen && window.ends_at >= ep.last_seen`) passes.
        assert!(change_window_contains_episode(
            ep_start,
            ep_end,
            ep_start,
            ep_end,
        ));
        assert!(change_window_contains_episode(
            ep_start - Duration::minutes(5),
            ep_end + Duration::minutes(5),
            ep_start,
            ep_end,
        ));

        let cw_partial = Uuid::now_v7();
        let cw_rel = Uuid::now_v7();
        let dw_rel = Uuid::now_v7();
        let rows = vec![
            // Partial overlap entity window -> MUST be ignored!
            ActiveChangeWindowRow {
                id: cw_partial,
                window_kind: "change".into(),
                scope_kind: "entity".into(),
                scope_value: "app-01".into(),
                starts_at: ep_start + Duration::minutes(10),
                ends_at: ep_end + Duration::minutes(30),
            },
            // Fully containing relation-scoped change window -> encodes `|relation:process.host_process`!
            ActiveChangeWindowRow {
                id: cw_rel,
                window_kind: "change".into(),
                scope_kind: "relation".into(),
                scope_value: "process.host_process".into(),
                starts_at: ep_start - Duration::minutes(5),
                ends_at: ep_end + Duration::minutes(5),
            },
            // Fully containing relation-scoped deploy window -> encodes `|relation:web.route`!
            ActiveChangeWindowRow {
                id: dw_rel,
                window_kind: "deploy".into(),
                scope_kind: "relation".into(),
                scope_value: "web.route".into(),
                starts_at: ep_start - Duration::minutes(5),
                ends_at: ep_end + Duration::minutes(5),
            },
        ];
        let (change_ref, deploy_ref) = select_active_change_window_refs(&rows, ep_start, ep_end);
        assert_eq!(
            change_ref.as_deref(),
            Some(format!("change_window:{cw_rel}|relation:process.host_process").as_str())
        );
        assert_eq!(
            deploy_ref.as_deref(),
            Some(format!("deploy_window:{dw_rel}|relation:web.route").as_str())
        );
    }

    #[test]
    fn rc5_p1_anti_worm_rollout_requires_three_peers_across_at_least_two_prior_days() {
        let snap = Tier0AssetSnapshot::default();
        let ep_first_seen = Utc.with_ymd_and_hms(2026, 12, 10, 0, 15, 0).unwrap();
        let req_cohort = resolve_host_rollout_cohort("ws-fin-412", "host", None);

        let mk_row = |subj: &str, ts: DateTime<Utc>| {
            serde_json::json!({
                "time": ts.timestamp_millis(),
                "deviation": { "subject": subj, "tenant_id": "default" }
            })
        };

        // 1. 24h-delayed worm: 4 peers all infected 25 hours ago (1 prior day) -> BLOCKED!
        let worm_24h = vec![
            mk_row("ws-eng-101", ep_first_seen - Duration::hours(25)),
            mk_row("ws-hr-202", ep_first_seen - Duration::hours(25)),
            mk_row("ws-fin-303", ep_first_seen - Duration::hours(26)),
            mk_row("ws-ops-404", ep_first_seen - Duration::hours(27)),
        ];
        let ev_worm = evaluate_qualifying_rollout_peers(
            &worm_24h,
            "default",
            "ws-fin-412",
            req_cohort.as_deref(),
            &snap,
            ep_first_seen,
        );
        assert_eq!(ev_worm.distinct_peers, 4);
        assert_eq!(ev_worm.distinct_prior_days, 1);
        assert!(
            !ev_worm.qualifies(),
            "worm waiting 24h (1 prior day) MUST NOT satisfy enterprise rollout check"
        );

        // 2. UTC-midnight straddling worm: peers at 23:55 UTC (24h20m ago) and 00:05 UTC (24h10m ago)
        //    both fall in relative prior-day bucket 1 -> BLOCKED!
        let midnight_worm = vec![
            mk_row("ws-eng-101", ep_first_seen - Duration::minutes(24 * 60 + 20)),
            mk_row("ws-hr-202", ep_first_seen - Duration::minutes(24 * 60 + 10)),
            mk_row("ws-fin-303", ep_first_seen - Duration::minutes(24 * 60 + 5)),
        ];
        let ev_mid = evaluate_qualifying_rollout_peers(
            &midnight_worm,
            "default",
            "ws-fin-412",
            req_cohort.as_deref(),
            &snap,
            ep_first_seen,
        );
        assert_eq!(ev_mid.distinct_prior_days, 1);
        assert!(!ev_mid.qualifies());

        // 3. Peers inside the last 24h window or missing timestamps -> rejected!
        let recent_and_untimed = vec![
            mk_row("ws-eng-101", ep_first_seen - Duration::hours(2)),
            mk_row("ws-hr-202", ep_first_seen - Duration::hours(12)),
            serde_json::json!({"deviation": {"subject": "ws-fin-303", "tenant_id": "default"}}),
        ];
        let ev_recent = evaluate_qualifying_rollout_peers(
            &recent_and_untimed,
            "default",
            "ws-fin-412",
            req_cohort.as_deref(),
            &snap,
            ep_first_seen,
        );
        assert_eq!(ev_recent.distinct_peers, 0);
        assert!(!ev_recent.qualifies());

        // 4. Genuine multi-day cohort rollout: >= 3 distinct peers across >= 2 distinct prior days
        //    (bucket 2 = 50h ago, bucket 1 = 26h ago) -> CONFIRMED!
        let real_rollout = vec![
            mk_row("ws-eng-101", ep_first_seen - Duration::hours(50)),
            mk_row("ws-hr-202", ep_first_seen - Duration::hours(52)),
            mk_row("ws-fin-303", ep_first_seen - Duration::hours(26)),
        ];
        let ev_ok = evaluate_qualifying_rollout_peers(
            &real_rollout,
            "default",
            "ws-fin-412",
            req_cohort.as_deref(),
            &snap,
            ep_first_seen,
        );
        assert_eq!(ev_ok.distinct_peers, 3);
        assert_eq!(ev_ok.distinct_prior_days, 2);
        assert!(ev_ok.qualifies());
    }

    #[test]
    fn rc5_p1_noisy_tracker_counts_only_after_persist_and_excludes_shadow_or_merged() {
        let now = Utc::now();
        let mut tracker = NoisySubjectTracker::new(16, 2);

        let ep_ok_open = Uuid::now_v7();
        let ep_failed_open = Uuid::now_v7();
        let ep_shadow_open = Uuid::now_v7();
        let ep_merged = Uuid::now_v7();

        let opened_ids: BTreeSet<Uuid> = [ep_ok_open, ep_failed_open, ep_shadow_open]
            .into_iter()
            .collect();
        let failed_ids: BTreeSet<Uuid> = [ep_failed_open].into_iter().collect();
        let persisted_meta = vec![
            (ep_ok_open, "default".to_string(), "host-a".to_string(), false),
            (ep_failed_open, "default".to_string(), "host-a".to_string(), false),
            (ep_shadow_open, "default".to_string(), "host-a".to_string(), true),
            (ep_merged, "default".to_string(), "host-a".to_string(), false),
        ];

        record_persisted_episode_opens(&mut tracker, &opened_ids, &persisted_meta, &failed_ids, now);

        // ONLY `ep_ok_open` should have incremented `host-a` (count = 1, NOT 3 or 4!).
        assert_eq!(
            tracker.recent_open_count("default", "host-a", now),
            1,
            "failed writes, shadow opens, and merges must NEVER increment NoisySubjectTracker"
        );
        assert_eq!(tracker.damping_for("default", "host-a", false, false, now), 1.0);

        // Second genuine non-shadow persisted open hits threshold=2 -> now damped.
        let ep_ok_open_2 = Uuid::now_v7();
        let opened_2: BTreeSet<Uuid> = [ep_ok_open_2].into_iter().collect();
        let meta_2 = vec![(ep_ok_open_2, "default".to_string(), "host-a".to_string(), false)];
        record_persisted_episode_opens(&mut tracker, &opened_2, &meta_2, &BTreeSet::new(), now);
        assert_eq!(tracker.recent_open_count("default", "host-a", now), 2);
        assert_eq!(tracker.damping_for("default", "host-a", false, false, now), 0.5);
    }

    #[test]
    fn rc5_p0_7_migration_9000203_uses_non_fk_origin_episode_id_and_unique_active_index() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../migrations/postgres-enterprise/9000203_baseline_agent_hunt_suppressions.sql");
        let sql = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => panic!("failed to read {}: {err}", path.display()),
        };
        assert!(
            sql.contains("ADD COLUMN IF NOT EXISTS origin_episode_id UUID"),
            "9000203 must add non-FK origin_episode_id UUID"
        );
        assert!(
            !sql.contains("REFERENCES baseline_episodes"),
            "9000203 must NOT attach REFERENCES baseline_episodes(id) ON DELETE SET NULL which crashes retention/GDPR deletes"
        );
        assert!(
            sql.contains("DROP CONSTRAINT IF EXISTS hunt_suppressions_origin_episode_id_fkey"),
            "9000203 must idempotently drop any pre-release FK constraint"
        );
        assert!(
            sql.contains("CREATE UNIQUE INDEX IF NOT EXISTS idx_hunt_suppressions_active_baseline_agent_unique"),
            "9000203 must enforce unique partial index against concurrent duplicate active agent baseline suppressions"
        );
        assert!(
            sql.contains("suppressed_behaviors_json"),
            "unique index must cover suppressed_behaviors_json"
        );
    }

    #[test]
    fn risk_to_baselines_correlator_boost_and_shadow_promotion_and_anti_loop() {
        use nanosiem_core::risk::signal_emit::{
            apply_entity_risk_to_baseline_episode, LiveEntityRiskContext,
        };

        // Elevated host (`score_24h >= 50`): +4.0 boost & promotes shadow when surprise >= 5.0
        let med_hot = LiveEntityRiskContext {
            entity: "app-srv-02".into(),
            entity_type: "hostname".into(),
            score_24h: 55,
            score_7d: 90,
            risk_band: "high".into(),
            ..Default::default()
        };
        let mut prio = 12.0;
        let mut shadow = true;
        assert_eq!(
            apply_entity_risk_to_baseline_episode(&med_hot, &mut prio, &mut shadow, 5.2),
            4.0
        );
        assert_eq!(prio, 16.0);
        assert!(!shadow, "hot host non-trivial deviation must leave shadow");

        // High/critical host (`score_7d >= 150`): +8.0 boost; trivial <5.0 bits stays shadow
        let crit_hot = LiveEntityRiskContext {
            entity: "dc-01".into(),
            entity_type: "hostname".into(),
            score_24h: 40,
            score_7d: 165,
            risk_band: "critical".into(),
            ..Default::default()
        };
        let mut prio2 = 15.0;
        let mut shadow2 = true;
        assert_eq!(
            apply_entity_risk_to_baseline_episode(&crit_hot, &mut prio2, &mut shadow2, 3.5),
            8.0
        );
        assert_eq!(prio2, 23.0);
        assert!(shadow2, "trivial <5.0 bits deviation must not leave shadow");

        // Anti-loop check on `finding_info.types = ["baseline_episode"]` even without "Baseline:" title
        let row = serde_json::json!({
            "class_uid": 2004,
            "finding_info": {
                "types": ["baseline_episode"],
                "analytic": { "category": "baseline_episode", "uid": "abc", "name": "custom" }
            }
        });
        assert!(is_baseline_or_deviation_finding(&row, "abc", "custom", &["edr".into()]));

        // P1-2: Anti-loop check on `hunt_lead` and `"Hunt: "` findings (never fuse back!)
        let hunt_row = serde_json::json!({
            "class_uid": 2004,
            "finding_info": {
                "types": ["hunt_lead"],
                "analytic": { "category": "hunt_lead", "uid": "hunt-1", "name": "Hunt: LSASS Sweep" }
            }
        });
        assert!(is_baseline_or_deviation_finding(&hunt_row, "hunt-1", "custom", &["edr".into()]));
        let hunt_prefix = serde_json::json!({ "class_uid": 2004 });
        assert!(is_baseline_or_deviation_finding(&hunt_prefix, "hunt-1", "Hunt: Kerberoast", &["edr".into()]));
        // Normal rule mentioning "Hunting" (not "Hunt:") stays fusible.
        assert!(!is_baseline_or_deviation_finding(&hunt_prefix, "rule-9", "Credential Hunting Tool", &["edr".into()]));
    }
}

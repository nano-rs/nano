// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL-backed control-plane state publishing, `LISTEN/NOTIFY` signalling, and
//! dynamic ingest replica discovery for Multi-VM NanoStore HPA.
//!
//! In Multi-VM Kubernetes deployments with `HorizontalPodAutoscaler` enabled on
//! `nanostore-ingest`, static `NANO_OCSF_INGEST_URLS` only lists fixed ordinal pods
//! (`-0..-1`). This module provides:
//! 1. Canonical state snapshots in `nanostore_control_state` (with monotonic versions
//!    and `pg_notify('nanostore_control_plane', ...)`), so newly autoscaled ingest pods
//!    hydrate 100% of control state BEFORE `/readyz` returns 200 OK.
//! 2. Dynamic membership lookup from `nanostore_ingest_nodes` (falling back seamlessly
//!    to `resolve_nano_ocsf_base_urls()` for Single-VM, Compose, and N-1 upgrades).
//! 3. Helpers to detect active PG-registered ingest nodes so token usage accounting and
//!    Tier-0 signal draining avoid static-endpoint blind spots and counter-reset glitches.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, Row};

/// PostgreSQL `LISTEN`/`NOTIFY` channel used by `nanosiem-api` and `nano-spool --role ingest`.
pub const CONTROL_PLANE_NOTIFY_CHANNEL: &str = "nanostore_control_plane";

/// Canonical `nanostore_control_state.domain` keys and notification tags.
pub const DOMAIN_DYNAMIC_TOKENS: &str = "dynamic_tokens";
pub const DOMAIN_TIER0_RULES: &str = "tier0_rules";
pub const DOMAIN_PIPELINES: &str = "pipelines";
pub const DOMAIN_FORGE_PROFILES: &str = "forge_profiles";
pub const DOMAIN_PAUSE: &str = "pause";
pub const DOMAIN_TIMEZONES: &str = "timezones";
pub const DOMAIN_FORGED_PARSERS: &str = "forged_parsers";
pub const DOMAIN_VECTOR_MTLS: &str = "vector_mtls";
pub const DOMAIN_RETENTION: &str = "retention";
pub const DOMAIN_GDPR: &str = "gdpr";
pub const DOMAIN_BASELINE_DEFINITIONS: &str = "baseline_definitions";

/// Heartbeat liveness window (seconds) for considering a `nanostore_ingest_nodes` row active.
/// Ingest pods heartbeat every 10s, so 35s tolerates 3 missed ticks without premature eviction.
pub const INGEST_NODE_LEASE_TTL_SECS: i64 = 35;

/// Maximum delivery attempts before a persistently failing Tier-0 signal is dead-lettered so
/// one poison-pill row can never wedge the real-time alert pipeline.
pub const MAX_PG_TIER0_SIGNAL_ATTEMPTS: i32 = 10;

/// Sticky latch: once active PG ingest nodes have been observed in this process, never revert
/// to legacy `/metrics` lifetime scraping on a transient PG hiccup (prevents double counting).
static PG_INGEST_NODES_STICKY: AtomicBool = AtomicBool::new(false);

/// Snapshot of an active Multi-VM `nanostore-ingest` replica from `nanostore_ingest_nodes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveIngestNode {
    pub node_id: String,
    pub base_url: String,
    pub boot_id: String,
    pub state: String,
    pub paused: bool,
    pub control_version: i64,
    pub dirty_pending_retries: i64,
    pub headroom_json: Option<serde_json::Value>,
    pub started_at: DateTime<Utc>,
    pub last_heartbeat_at: DateTime<Utc>,
}

/// One claimed row from `nanostore_tier0_signals`.
#[derive(Debug, Clone)]
pub struct ClaimedPgTier0Signal {
    pub id: i64,
    pub node_id: String,
    pub boot_id: String,
    pub ring_seq: i64,
    pub attempts: i32,
    pub is_gap_marker: bool,
    pub created_at_ms: i64,
    pub payload_json: serde_json::Value,
}

/// True when `err` is PostgreSQL `42P01` (`undefined_table`), which can occur transiently
/// during an N-1 rolling upgrade before migration 424/427 has been applied.
pub fn is_undefined_table_error(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "42P01")
}

/// True when `err` is PostgreSQL `42703` (`undefined_column`), which can occur transiently
/// during an N-1 rolling upgrade before additive migration 427 columns have been applied.
pub fn is_undefined_column_error(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "42703")
}

/// True when `url` is a routable HTTP/HTTPS base URL (rejects empty strings and unspecified
/// wildcard bind addresses like `http://0.0.0.0:18080` or `http://[::]:18080`).
pub fn is_routable_ingest_base_url(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    !host.is_empty() && host != "0.0.0.0" && host != "::" && host != "*"
}

/// Upsert a canonical control-plane snapshot into `nanostore_control_state` on an existing
/// PostgreSQL connection/transaction.
///
/// Strictly idempotent: bumps `version` and emits `pg_notify` ONLY when `payload_json` actually
/// changed (`IS DISTINCT FROM`), preventing periodic leader reconciles from triggering
/// unnecessary `NOTIFY` storms across all HPA pods and eliminating process-local fingerprint drift.
///
/// Returns `Ok(Some(version))` when inserted/changed, or `Ok(None)` when unchanged or `42P01`.
pub async fn publish_control_state_on_conn(
    conn: &mut PgConnection,
    domain: &str,
    payload: &serde_json::Value,
) -> Result<Option<i64>, sqlx::Error> {
    let row = match sqlx::query(
        "INSERT INTO nanostore_control_state (domain, version, payload_json, updated_at)
         VALUES ($1, 1, $2, NOW())
         ON CONFLICT (domain) DO UPDATE
            SET version = nanostore_control_state.version + 1,
                payload_json = EXCLUDED.payload_json,
                updated_at = NOW()
          WHERE nanostore_control_state.payload_json IS DISTINCT FROM EXCLUDED.payload_json
         RETURNING version",
    )
    .bind(domain)
    .bind(payload)
    .fetch_optional(&mut *conn)
    .await
    {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) => {
            tracing::warn!(
                domain,
                "nanostore_control_state table not yet present (N-1 upgrade); skipping PG publish"
            );
            return Ok(None);
        }
        Err(err) => return Err(err),
    };

    let Some(row) = row else {
        return Ok(None);
    };

    let version: i64 = row.try_get("version")?;
    let notify_payload = format!("{domain}:{version}");
    if let Err(err) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CONTROL_PLANE_NOTIFY_CHANNEL)
        .bind(&notify_payload)
        .execute(&mut *conn)
        .await
    {
        tracing::warn!(
            domain,
            version,
            error = %err,
            "best-effort pg_notify for nanostore_control_plane failed (5s poll fallback will converge)"
        );
    }
    Ok(Some(version))
}

/// Upsert a canonical control-plane snapshot into `nanostore_control_state`, bump its
/// monotonic `version` iff `payload_json` changed, and broadcast
/// `pg_notify('nanostore_control_plane', '<domain>:<version>')`.
///
/// Tolerates `42P01` (`undefined_table`) during N-1 rolling upgrades by returning `Ok(0)`.
pub async fn publish_control_state(
    pool: &PgPool,
    domain: &str,
    payload: &serde_json::Value,
) -> Result<i64, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    Ok(publish_control_state_on_conn(&mut conn, domain, payload)
        .await?
        .unwrap_or(0))
}

/// The last published snapshot of `domain`; `None` if there is none yet.
pub async fn read_control_state(
    pool: &PgPool,
    domain: &str,
) -> Result<Option<serde_json::Value>, sqlx::Error> {
    match sqlx::query_scalar("SELECT payload_json FROM nanostore_control_state WHERE domain = $1")
        .bind(domain)
        .fetch_optional(pool)
        .await
    {
        Err(err) if is_undefined_table_error(&err) => Ok(None),
        other => other,
    }
}

/// Broadcast a best-effort `pg_notify('nanostore_control_plane', '<domain>')` wake-up for
/// authoritative tables read directly by ingest pods (`system_settings`, `log_sources`,
/// `forged_parsers`, `vector_native_client_certs`, `nanostore_gdpr_erase_jobs`, etc.).
pub async fn notify_control_plane(pool: &PgPool, domain: &str) {
    if let Err(err) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CONTROL_PLANE_NOTIFY_CHANNEL)
        .bind(domain)
        .execute(pool)
        .await
    {
        tracing::warn!(
            domain,
            error = %err,
            "best-effort pg_notify on nanostore_control_plane failed (5s poll fallback will converge)"
        );
    }
}

async fn query_ingest_nodes(
    pool: &PgPool,
    states: &[&str],
) -> Result<Vec<ActiveIngestNode>, sqlx::Error> {
    let rows = match sqlx::query(
        "SELECT node_id, base_url, boot_id, state, paused, control_version,
                dirty_pending_retries, headroom_json, started_at, last_heartbeat_at
           FROM nanostore_ingest_nodes
          WHERE state = ANY($1)
            AND last_heartbeat_at > NOW() - ($2 * INTERVAL '1 second')
          ORDER BY node_id ASC",
    )
    .bind(states)
    .bind(INGEST_NODE_LEASE_TTL_SECS)
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(ActiveIngestNode {
            node_id: row.try_get("node_id")?,
            base_url: row.try_get("base_url")?,
            boot_id: row.try_get("boot_id")?,
            state: row.try_get("state")?,
            paused: row.try_get("paused")?,
            control_version: row.try_get("control_version")?,
            dirty_pending_retries: row.try_get("dirty_pending_retries").unwrap_or(0),
            headroom_json: row.try_get("headroom_json")?,
            started_at: row.try_get("started_at")?,
            last_heartbeat_at: row.try_get("last_heartbeat_at")?,
        });
    }
    Ok(out)
}

/// Query all active (`starting` or `ready` with fresh heartbeat) Multi-VM ingest nodes
/// registered in `nanostore_ingest_nodes`.
///
/// Returns `Ok(Vec::new())` if migration 424 is not yet applied (`42P01`).
pub async fn list_active_ingest_nodes(pool: &PgPool) -> Result<Vec<ActiveIngestNode>, sqlx::Error> {
    query_ingest_nodes(pool, &["starting", "ready"]).await
}

/// Query all non-stopped (`starting`, `ready`, or `draining` with fresh heartbeat) Multi-VM
/// ingest nodes. Used for Tier-0 HTTP skip-lists (so draining pods are never double-polled)
/// and GDPR physical erasure completion checks (so draining pods cannot resurrect PII).
pub async fn list_non_stopped_ingest_nodes(
    pool: &PgPool,
) -> Result<Vec<ActiveIngestNode>, sqlx::Error> {
    query_ingest_nodes(pool, &["starting", "ready", "draining"]).await
}

/// Query all non-stopped nodes whose heartbeat is either fresh OR at/after `since` (used by
/// GDPR erasure verification so a node alive when a job was created cannot slip past `mark_done`
/// during a brief heartbeat lapse).
pub async fn list_gdpr_required_ingest_nodes(
    pool: &PgPool,
    since: DateTime<Utc>,
) -> Result<Vec<ActiveIngestNode>, sqlx::Error> {
    let rows = match sqlx::query(
        "SELECT node_id, base_url, boot_id, state, paused, control_version,
                dirty_pending_retries, headroom_json, started_at, last_heartbeat_at
           FROM nanostore_ingest_nodes
          WHERE state IN ('starting', 'ready', 'draining')
            AND (last_heartbeat_at > NOW() - ($1 * INTERVAL '1 second') OR last_heartbeat_at >= $2)
          ORDER BY node_id ASC",
    )
    .bind(INGEST_NODE_LEASE_TTL_SECS)
    .bind(since)
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(ActiveIngestNode {
            node_id: row.try_get("node_id")?,
            base_url: row.try_get("base_url")?,
            boot_id: row.try_get("boot_id")?,
            state: row.try_get("state")?,
            paused: row.try_get("paused")?,
            control_version: row.try_get("control_version")?,
            dirty_pending_retries: row.try_get("dirty_pending_retries").unwrap_or(0),
            headroom_json: row.try_get("headroom_json")?,
            started_at: row.try_get("started_at")?,
            last_heartbeat_at: row.try_get("last_heartbeat_at")?,
        });
    }
    Ok(out)
}

/// Fetch the set of `node_id`s that have acknowledged local RAM/WAL GDPR erasure for `job_id`.
pub async fn list_gdpr_acked_nodes(
    pool: &PgPool,
    job_id: uuid::Uuid,
) -> Result<HashSet<String>, sqlx::Error> {
    match sqlx::query_scalar::<_, String>(
        "SELECT node_id FROM nanostore_gdpr_erase_node_acks WHERE job_id = $1",
    )
    .bind(job_id)
    .fetch_all(pool)
    .await
    {
        Ok(ids) => Ok(ids.into_iter().collect()),
        Err(err) if is_undefined_table_error(&err) => Ok(HashSet::new()),
        Err(err) => Err(err),
    }
}

/// Live (non-sticky) check of whether any Multi-VM ingest pod has heartbeated into
/// `nanostore_ingest_nodes` within [`INGEST_NODE_LEASE_TTL_SECS`].
///
/// Unlike [`has_active_pg_ingest_nodes`], this does NOT latch permanently for the
/// lifetime of the process and surfaces transient PostgreSQL errors as `Err` so
/// callers (such as `IngestTokenService::sample_nanostore_usage_from`) can fail
/// closed without double-counting while still resuming scraping automatically if
/// a deployment transitions off Multi-VM HPA.
pub async fn check_pg_ingest_nodes_live(pool: &PgPool) -> Result<bool, sqlx::Error> {
    match sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
            SELECT 1
              FROM nanostore_ingest_nodes
             WHERE state IN ('starting', 'ready', 'draining')
               AND last_heartbeat_at > NOW() - ($1 * INTERVAL '1 second')
         )",
    )
    .bind(INGEST_NODE_LEASE_TTL_SECS)
    .fetch_one(pool)
    .await
    {
        Ok(active) => Ok(active),
        Err(err) if is_undefined_table_error(&err) => Ok(false),
        Err(err) => Err(err),
    }
}

/// True when at least one Multi-VM ingest pod has heartbeated into `nanostore_ingest_nodes`
/// within [`INGEST_NODE_LEASE_TTL_SECS`] (including pods currently `draining`), OR when PG
/// ingest node mode has already been observed in this process (sticky so transient PG errors
/// or brief heartbeat lapses never fall back to `/metrics` scraping and double-count usage).
pub async fn has_active_pg_ingest_nodes(pool: &PgPool) -> bool {
    match sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
            SELECT 1
              FROM nanostore_ingest_nodes
             WHERE state IN ('starting', 'ready', 'draining')
               AND last_heartbeat_at > NOW() - ($1 * INTERVAL '1 second')
         )",
    )
    .bind(INGEST_NODE_LEASE_TTL_SECS)
    .fetch_one(pool)
    .await
    {
        Ok(true) => {
            PG_INGEST_NODES_STICKY.store(true, Ordering::Release);
            true
        }
        Ok(false) => PG_INGEST_NODES_STICKY.load(Ordering::Acquire),
        Err(err) => {
            if !is_undefined_table_error(&err) {
                tracing::debug!(
                    error = %err,
                    "failed checking nanostore_ingest_nodes presence; preserving sticky PG mode"
                );
            }
            PG_INGEST_NODES_STICKY.load(Ordering::Acquire)
        }
    }
}

/// Resolve live NanoStore ingest base URLs dynamically from PostgreSQL `nanostore_ingest_nodes`,
/// seamlessly handling HPA scale-out/scale-in, N-1 rolling upgrades (mixed registered + legacy
/// static pods), Single-VM, and Docker Compose.
pub async fn resolve_active_ingest_base_urls(pool: &PgPool) -> Vec<String> {
    let fallback = crate::enrichment::nano_feeds::resolve_nano_ocsf_base_urls();
    resolve_active_ingest_base_urls_with_fallback(pool, &fallback).await
}

/// Like [`resolve_active_ingest_base_urls`] with an explicit static fallback slice.
///
/// Strategy (handles HPA + N-1 rolling upgrades + Compose cleanly):
/// 1. Include every routable `base_url` from active (`starting`/`ready` with fresh heartbeat)
///    rows in `nanostore_ingest_nodes`.
/// 2. Also include any static `fallback` URL that is NOT known as inactive/stopped in
///    `nanostore_ingest_nodes` (so legacy N-1 replicas that haven't upgraded yet remain
///    reachable, Compose nodes without `NANO_INGEST_ADVERTISE_URL` fall back cleanly, and
///    scaled-down HPA pods marked `stopped`/`stopped_dirty`/stale are excluded).
pub async fn resolve_active_ingest_base_urls_with_fallback(
    pool: &PgPool,
    fallback: &[String],
) -> Vec<String> {
    let rows = match sqlx::query(
        "SELECT base_url,
                (state IN ('starting', 'ready')
                 AND last_heartbeat_at > NOW() - ($1 * INTERVAL '1 second')) AS is_active
           FROM nanostore_ingest_nodes
          ORDER BY node_id ASC",
    )
    .bind(INGEST_NODE_LEASE_TTL_SECS)
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(err) => {
            if !is_undefined_table_error(&err) {
                tracing::warn!(
                    error = %err,
                    "failed reading nanostore_ingest_nodes; falling back to static NANO_OCSF_INGEST_URLS"
                );
            }
            return fallback.to_vec();
        }
    };

    let mut active_urls: Vec<String> = Vec::new();
    let mut known_inactive_urls: HashSet<String> = HashSet::new();
    for row in rows {
        let raw_url: String = row.try_get("base_url").unwrap_or_default();
        let is_active: bool = row.try_get("is_active").unwrap_or(false);
        let normalized = raw_url.trim().trim_end_matches('/').to_string();
        if !is_routable_ingest_base_url(&normalized) {
            continue;
        }
        if is_active {
            if !active_urls.iter().any(|u| u == &normalized) {
                active_urls.push(normalized);
            }
        } else {
            known_inactive_urls.insert(normalized);
        }
    }

    // Union static fallback URLs for legacy N-1 pods (never registered in PG) and Compose nodes
    // that registered an empty advertise URL, while excluding pods known to be stopped/draining.
    for fb in fallback {
        let normalized = fb.trim().trim_end_matches('/').to_string();
        if normalized.is_empty() {
            continue;
        }
        if known_inactive_urls.contains(&normalized) {
            continue;
        }
        if !active_urls.iter().any(|u| u == &normalized) {
            active_urls.push(normalized);
        }
    }

    active_urls
}

/// Claim up to `limit` unclaimed (or lease-expired) Tier-0 real-time signals from
/// `nanostore_tier0_signals` using `FOR UPDATE SKIP LOCKED` so concurrent or restarted
/// `nanosiem-jobs` instances achieve crash-safe at-least-once delivery.
pub async fn claim_pg_tier0_signals(
    pool: &PgPool,
    limit: i64,
    lease_secs: i64,
) -> Result<Vec<ClaimedPgTier0Signal>, sqlx::Error> {
    let rows = match sqlx::query(
        "WITH cte AS (
             SELECT id
               FROM nanostore_tier0_signals
              WHERE claimed_until IS NULL OR claimed_until < NOW()
              ORDER BY id ASC
              LIMIT $1
              FOR UPDATE SKIP LOCKED
         )
         UPDATE nanostore_tier0_signals s
            SET claimed_until = NOW() + ($2 * INTERVAL '1 second'),
                attempts = s.attempts + 1
           FROM cte
          WHERE s.id = cte.id
         RETURNING s.id, s.node_id, s.boot_id, s.ring_seq, s.attempts, s.is_gap_marker,
                   (EXTRACT(EPOCH FROM s.created_at) * 1000)::BIGINT AS created_at_ms,
                   s.payload_json",
    )
    .bind(limit.max(1))
    .bind(lease_secs.max(5))
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(ClaimedPgTier0Signal {
            id: row.try_get("id")?,
            node_id: row.try_get("node_id")?,
            boot_id: row.try_get("boot_id").unwrap_or_default(),
            ring_seq: row.try_get("ring_seq").unwrap_or(0),
            attempts: row.try_get("attempts").unwrap_or(1),
            is_gap_marker: row.try_get("is_gap_marker").unwrap_or(false),
            created_at_ms: row.try_get("created_at_ms").unwrap_or(0),
            payload_json: row.try_get("payload_json")?,
        });
    }
    out.sort_by_key(|c| c.id);
    Ok(out)
}

/// Permanently delete processed Tier-0 signal rows after `NanoSignalProcessor` commits
/// alerts, durable finding outbox records, and suppression state cleanly.
pub async fn ack_pg_tier0_signals(pool: &PgPool, ids: &[i64]) -> Result<u64, sqlx::Error> {
    if ids.is_empty() {
        return Ok(0);
    }
    match sqlx::query("DELETE FROM nanostore_tier0_signals WHERE id = ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
    {
        Ok(res) => Ok(res.rows_affected()),
        Err(err) if is_undefined_table_error(&err) => Ok(0),
        Err(err) => Err(err),
    }
}

/// Transaction-scoped variant of [`ack_pg_tier0_signals`] so callers can pair durable finding
/// outbox persistence and signal acknowledgement atomically in one PostgreSQL transaction (P1-05).
pub async fn ack_pg_tier0_signals_on(
    conn: &mut PgConnection,
    ids: &[i64],
) -> Result<u64, sqlx::Error> {
    if ids.is_empty() {
        return Ok(0);
    }
    match sqlx::query("DELETE FROM nanostore_tier0_signals WHERE id = ANY($1)")
        .bind(ids)
        .execute(conn)
        .await
    {
        Ok(res) => Ok(res.rows_affected()),
        Err(err) if is_undefined_table_error(&err) => Ok(0),
        Err(err) => Err(err),
    }
}

/// Release claimed Tier-0 signal leases immediately on transient processing failure.
///
/// `attempts` is already incremented on claim (so even a crashing consumer advances poison pills
/// toward [`MAX_PG_TIER0_SIGNAL_ATTEMPTS`]). Pass `refund_attempt = true` for untouched trailing
/// rows in an aborted batch so they are not penalized for an earlier row's transient DB error.
pub async fn release_pg_tier0_signal_claims(
    pool: &PgPool,
    ids: &[i64],
    refund_attempt: bool,
) -> Result<u64, sqlx::Error> {
    if ids.is_empty() {
        return Ok(0);
    }
    let sql = if refund_attempt {
        "UPDATE nanostore_tier0_signals
            SET claimed_until = NULL,
                attempts = GREATEST(attempts - 1, 0)
          WHERE id = ANY($1)"
    } else {
        "UPDATE nanostore_tier0_signals
            SET claimed_until = NULL
          WHERE id = ANY($1)"
    };
    match sqlx::query(sql).bind(ids).execute(pool).await {
        Ok(res) => Ok(res.rows_affected()),
        Err(err) if is_undefined_table_error(&err) => Ok(0),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_routable_ingest_base_url_rejects_unspecified_and_blank() {
        assert!(!is_routable_ingest_base_url(""));
        assert!(!is_routable_ingest_base_url("   "));
        assert!(!is_routable_ingest_base_url("http://0.0.0.0:18080"));
        assert!(!is_routable_ingest_base_url("https://0.0.0.0:18080/"));
        assert!(!is_routable_ingest_base_url("http://[::]:18080"));
        assert!(!is_routable_ingest_base_url("not-a-url"));
        assert!(is_routable_ingest_base_url(
            "http://nano-nanostore-ingest-0.nano-nanostore-ingest-headless.nano.svc.cluster.local:18080"
        ));
        assert!(is_routable_ingest_base_url("https://nano-ocsf-ingest-1:18080"));
    }
}

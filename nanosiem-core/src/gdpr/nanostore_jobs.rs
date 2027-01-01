//! Durable queue of physical GDPR erasures for nanostore (round 3 #7, R2 B1 residual).
//!
//! A completed GDPR request in nanostore mode writes one job (same transaction as the request's
//! tombstone). A leader-only worker in nanosiem-api claims due jobs, posts each to every
//! nanostore node's `POST /internal/storage/gdpr/erase`, and marks it done only when every node
//! reports `complete: true`; otherwise it retries with backoff. A job holds the subject's
//! normalized SHA-256 and byte length only, never the plaintext: nanostore finds hashed
//! subjects inside text without it.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::subject_fit::{SubjectFit, SubjectMatcher};
use super::subject_text;
use crate::nanostore_control_plane::{is_undefined_column_error, is_undefined_table_error};
use crate::search::external_executor::GDPR_REDACTED_PLACEHOLDER;

/// Longest backoff between attempts (1 hour).
pub const MAX_BACKOFF_SECS: i64 = 3_600;

/// Attempt threshold at which a failing physical GDPR erasure job emits a
/// `Critical` operator health alert and escalation metric.
///
/// Transient `nano/spool` outages NEVER stop claiming pending GDPR jobs (they
/// continue retrying at capped 1h backoff so legal physical erasures always
/// self-heal once storage recovers, while read-time tombstones stay active).
/// Only rows carrying an explicit `[poison]` deterministic validation error
/// halt automatic claims at this cap.
pub const MAX_GDPR_ERASE_ATTEMPTS: i32 = 24;

/// Returns `true` when `attempts_after` reaches or exceeds
/// [`MAX_GDPR_ERASE_ATTEMPTS`].
pub const fn is_dead_letter_attempt(attempts_after: i32) -> bool {
    attempts_after >= MAX_GDPR_ERASE_ATTEMPTS
}

const CLAIM_DUE_SQL: &str =
    "UPDATE nanostore_gdpr_erase_jobs SET lease_until = NOW() + make_interval(secs => $2), \
         updated_at = NOW() \
     WHERE id IN ( \
         SELECT id FROM nanostore_gdpr_erase_jobs \
         WHERE status = 'pending' \
           AND NOT (attempts >= $3 AND COALESCE(last_error, '') LIKE '[poison]%') \
           AND next_attempt_at <= NOW() \
           AND (lease_until IS NULL OR lease_until < NOW()) \
         ORDER BY next_attempt_at \
         LIMIT $1 \
         FOR UPDATE SKIP LOCKED) \
     RETURNING id, request_id, tenant_id, subject_sha256, subject_len, mode, attempts, created_at";

/// Normalized subject digest, identical to nanostore's `gdpr_subject_hash`: lowercase hex
/// SHA-256 of [`gdpr_fold`] of the subject (R3-a3-3; for an ASCII subject that is the trimmed,
/// ASCII-lowercased form used before).
pub fn subject_sha256(subject: &str) -> String {
    hex::encode(Sha256::digest(gdpr_fold(subject).as_bytes()))
}

/// Byte length nanostore uses to find the hashed subject inside text.
pub fn subject_len(subject: &str) -> i32 {
    i32::try_from(gdpr_fold(subject).len()).unwrap_or(i32::MAX)
}

/// R3-a3-3: the GDPR matching form of a subject or a piece of text. Both nanostore
/// (`nano-spool` storage) and nanosiem-core's erasure queue use this exact rule, so a hash
/// taken by either matches the other. Steps, in order:
/// 1. percent-decoding of valid `%XX` sequences (when the result is valid UTF-8);
/// 2. JSON `\uXXXX` escapes (surrogate pairs included) and `\"` `\\` `\/`;
/// 3. Unicode NFC;
/// 4. full Unicode lowercase;
/// 5. whitespace runs collapsed to one space, then trimmed;
/// 6. every IPv6 literal rewritten in its canonical compressed form.
///
/// For a plain ASCII subject this equals the older `trim + ASCII lowercase`, so hashes recorded
/// before this rule still match.
pub fn gdpr_fold(input: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let pct = gdpr_percent_decode(input);
    let unesc = gdpr_json_unescape(&pct);
    let lower: String = unesc.nfc().collect::<String>().to_lowercase();
    let mut collapsed = String::with_capacity(lower.len());
    let mut in_ws = false;
    for ch in lower.chars() {
        if ch.is_whitespace() {
            in_ws = true;
        } else {
            if in_ws && !collapsed.is_empty() {
                collapsed.push(' ');
            }
            in_ws = false;
            collapsed.push(ch);
        }
    }
    gdpr_canonical_ipv6(&collapsed)
}

fn gdpr_percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn gdpr_json_unescape(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let hex4 = |cs: &[char]| -> Option<u32> {
        if cs.len() < 4 {
            return None;
        }
        u32::from_str_radix(&cs[..4].iter().collect::<String>(), 16).ok()
    };
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                'u' => {
                    if let Some(hi) = hex4(&chars[i + 2..]) {
                        if (0xD800..0xDC00).contains(&hi)
                            && chars.get(i + 6) == Some(&'\\')
                            && chars.get(i + 7) == Some(&'u')
                        {
                            if let Some(lo) = hex4(&chars[i + 8..]) {
                                if (0xDC00..0xE000).contains(&lo) {
                                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    if let Some(c) = char::from_u32(cp) {
                                        out.push(c);
                                        i += 12;
                                        continue;
                                    }
                                }
                            }
                        }
                        if let Some(c) = char::from_u32(hi) {
                            out.push(c);
                            i += 6;
                            continue;
                        }
                    }
                }
                '"' | '\\' | '/' => {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn gdpr_canonical_ipv6(s: &str) -> String {
    if s.matches(':').count() < 2 {
        return s.to_string();
    }
    let is_ip_char = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '.';
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.matches(':').count() >= 2 {
            if let Ok(ip) = run.parse::<std::net::Ipv6Addr>() {
                out.push_str(&ip.to_string());
                run.clear();
                return;
            }
        }
        out.push_str(run);
        run.clear();
    };
    for ch in s.chars() {
        if is_ip_char(ch) {
            run.push(ch);
        } else {
            flush(&mut run, &mut out);
            out.push(ch);
        }
    }
    flush(&mut run, &mut out);
    out
}


/// Backoff after `attempts` failed attempts: 30 s doubling, capped at an hour.
pub fn backoff_secs(attempts: i32) -> i64 {
    let shift = attempts.clamp(0, 7) as u32;
    (30i64 << shift).min(MAX_BACKOFF_SECS)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct NanostoreGdprJob {
    pub id: Uuid,
    pub request_id: Uuid,
    pub tenant_id: String,
    pub subject_sha256: String,
    pub subject_len: i32,
    pub mode: String,
    pub attempts: i32,
    pub created_at: DateTime<Utc>,
}

/// Runtime fallback when migration 411 has not run (same pattern as the tombstones table).
pub async fn ensure_jobs_table(pool: &PgPool) -> Result<(), sqlx::Error> {
    let existing: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.nanostore_gdpr_erase_jobs')::text")
            .fetch_one(pool)
            .await?;
    if existing.0.is_some() {
        return Ok(());
    }
    for stmt in include_str!("../../../migrations/postgres/412_nanostore_gdpr_erase_jobs.sql")
        .split(';')
        .map(|s| {
            s.lines()
                .filter(|l| !l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|s| !s.trim().is_empty())
    {
        sqlx::query(sqlx::AssertSqlSafe(stmt)).execute(pool).await?;
    }
    Ok(())
}

/// Queue one erasure inside the caller's transaction. A second call for the same request is a
/// no-op. Also advances the tenant's monotonic GDPR erasure generation (when migration 427 is
/// present) so in-flight Tier-0 signal deliveries immediately fence against the new erasure rule.
pub async fn enqueue_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    request_id: Uuid,
    tenant_id: &str,
    subject: &str,
    mode: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nanostore_gdpr_erase_jobs \
             (id, request_id, tenant_id, subject_sha256, subject_len, mode) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (request_id) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(request_id)
    .bind(tenant_id)
    .bind(subject_sha256(subject))
    .bind(subject_len(subject))
    .bind(mode)
    .execute(&mut **tx)
    .await?;

    // Best-effort generation bump via SAVEPOINT so N-1 deployments running prior to migration 427
    // never abort the enclosing GDPR request transaction on `42P01`.
    let norm_tenant = normalize_gdpr_tenant(tenant_id);
    sqlx::query("SAVEPOINT sp_nanostore_gdpr_gen")
        .execute(&mut **tx)
        .await?;
    match sqlx::query(
        "INSERT INTO nanostore_gdpr_tenant_generations (tenant_id, erasure_generation, updated_at) \
         VALUES ($1, 1, NOW()) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
             erasure_generation = nanostore_gdpr_tenant_generations.erasure_generation + 1, \
             updated_at = NOW()",
    )
    .bind(&norm_tenant)
    .execute(&mut **tx)
    .await
    {
        Ok(_) => {
            sqlx::query("RELEASE SAVEPOINT sp_nanostore_gdpr_gen")
                .execute(&mut **tx)
                .await?;
        }
        Err(err) if is_undefined_table_error(&err) => {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_nanostore_gdpr_gen")
                .execute(&mut **tx)
                .await?;
            sqlx::query("RELEASE SAVEPOINT sp_nanostore_gdpr_gen")
                .execute(&mut **tx)
                .await?;
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_nanostore_gdpr_gen")
                .execute(&mut **tx)
                .await;
            return Err(err);
        }
    }
    Ok(())
}

/// Claim up to `limit` due jobs for `lease_secs` (other workers skip them meanwhile).
///
/// Jobs that have reached [`MAX_GDPR_ERASE_ATTEMPTS`] are excluded from automatic
/// claims so a poison job cannot spin forever (their status remains `'pending'`
/// so read-time tombstones remain active until an operator resolves the failure).
pub async fn claim_due(
    pool: &PgPool,
    limit: i64,
    lease_secs: i64,
) -> Result<Vec<NanostoreGdprJob>, sqlx::Error> {
    sqlx::query_as::<_, NanostoreGdprJob>(CLAIM_DUE_SQL)
        .bind(limit)
        .bind(lease_secs as f64)
        .bind(MAX_GDPR_ERASE_ATTEMPTS)
        .fetch_all(pool)
        .await
}

/// Count pending erasure jobs that have reached the dead-letter attempt cap.
pub async fn count_dead_lettered(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM nanostore_gdpr_erase_jobs \
         WHERE status = 'pending' AND attempts >= $1",
    )
    .bind(MAX_GDPR_ERASE_ATTEMPTS)
    .fetch_one(pool)
    .await
}

/// On a request from its start until every one of its jobs is done. The request itself is
/// `completed` before that, because results hide the subject from then on.
pub(super) const ERASURE_RUNNING_NOTE: &str =
    "The erasure of the stored records is not finished yet. Records that are left are listed here when it is done";

/// `note` without [`ERASURE_RUNNING_NOTE`], if `is_done`, and with `add` at its end.
fn finished_note(note: &str, is_done: bool, add: Option<&str>) -> Option<String> {
    let running = if is_done { ERASURE_RUNNING_NOTE } else { "" };
    let kept = match running {
        "" => note.to_string(),
        running => note
            .replace(&format!("{running}. "), "")
            .replace(&format!(". {running}"), "")
            .replace(running, ""),
    };
    let parts: Vec<&str> = [kept.as_str(), add.unwrap_or_default()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect();
    Some(parts.join(". ")).filter(|note| !note.is_empty())
}

/// Finish a job. If it left unclear matches alone, the erasure request says so as well: nobody
/// looks at the job itself.
pub async fn mark_done(
    pool: &PgPool,
    id: Uuid,
    result: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let finished = sqlx::query(
        "UPDATE nanostore_gdpr_erase_jobs SET status = 'done', attempts = attempts + 1, \
             result = $2, last_error = NULL, lease_until = NULL, updated_at = NOW() \
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(id)
    .bind(result)
    .execute(&mut *tx)
    .await?;
    if finished.rows_affected() == 0 {
        // Another worker took the job over when the lease ran out, and has finished it.
        return Ok(());
    }
    let unclear = unclear_by_store(result);
    let has_requests: bool =
        sqlx::query_scalar("SELECT to_regclass('public.gdpr_anonymization_requests') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?;
    if !has_requests {
        return tx.commit().await;
    }
    // A request has one job for each name of its tenant, queued in one transaction. Only one of
    // them carries the ID of the request. The lock makes the last of two jobs see the other one.
    let request: Option<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT r.id, r.error_message FROM gdpr_anonymization_requests r \
          WHERE r.id = (SELECT s.request_id \
                          FROM nanostore_gdpr_erase_jobs j \
                          JOIN nanostore_gdpr_erase_jobs s \
                            ON s.id = j.id \
                            OR (s.created_at = j.created_at AND s.subject_sha256 = j.subject_sha256) \
                          JOIN gdpr_anonymization_requests own ON own.id = s.request_id \
                         WHERE j.id = $1 \
                         ORDER BY (s.id = j.id) DESC \
                         LIMIT 1) \
            FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((request_id, old_note)) = request else {
        return tx.commit().await;
    };
    let others_run: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM nanostore_gdpr_erase_jobs j \
                          JOIN nanostore_gdpr_erase_jobs s \
                            ON s.created_at = j.created_at AND s.subject_sha256 = j.subject_sha256 \
                         WHERE j.id = $1 AND s.status = 'pending')",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let total: u64 = unclear.iter().map(|(_, count)| count).sum();
    let left = (total > 0).then(|| {
        let stores: Vec<String> =
            unclear.iter().map(|(label, count)| format!("{label}: {count}")).collect();
        format!(
            "Not erased: {total} record(s) that may name this person or someone else ({}). \
             The server log has more details",
            stores.join(", ")
        )
    });
    let old_note = old_note.unwrap_or_default();
    sqlx::query(
        "UPDATE gdpr_anonymization_requests \
            SET error_message = $2, \
                mutation_ids = CASE WHEN $3::text IS NOT NULL AND jsonb_typeof(mutation_ids) = 'array' \
                    THEN mutation_ids || to_jsonb($3::text) ELSE mutation_ids END \
          WHERE id = $1",
    )
    .bind(request_id)
    .bind(finished_note(&old_note, !others_run, left.as_deref()))
    .bind((total > 0).then(|| format!("unclear_matches_skipped:{total}")))
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

pub async fn mark_retry(
    pool: &PgPool,
    id: Uuid,
    attempts_before: i32,
    error: &str,
    result: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    let delay = backoff_secs(attempts_before);
    let attempts_after = attempts_before.saturating_add(1);
    let updated = sqlx::query(
        "UPDATE nanostore_gdpr_erase_jobs SET attempts = attempts + 1, last_error = $2, \
             result = $3, next_attempt_at = NOW() + make_interval(secs => $4), \
             lease_until = NULL, updated_at = NOW() \
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(id)
    .bind(crate::db::pg_text::pg_safe_error_text(error))
    .bind(result)
    .bind(delay as f64)
    .execute(pool)
    .await?;
    if updated.rows_affected() > 0 && is_dead_letter_attempt(attempts_after) {
        tracing::error!(
            job_id = %id,
            attempts = attempts_after,
            max_attempts = MAX_GDPR_ERASE_ATTEMPTS,
            "nano/spool GDPR erasure job reached dead-letter attempt cap; halting automatic retries while keeping read-time tombstone active"
        );
        metrics::counter!(
            "nano_poison_batch_dead_letter_total",
            "queue" => "gdpr_erasure",
        )
        .increment(1);
    }
    Ok(())
}

/// Reschedule a GDPR job with a short fixed delay WITHOUT incrementing `attempts` while
/// waiting for Multi-VM HPA ingest pods to publish their local RAM/WAL scrub acknowledgements
/// in `nanostore_gdpr_erase_node_acks` (prevents normal flush latency from burning retry attempts
/// or backing off to 1 hour).
pub async fn defer_awaiting_acks(
    pool: &PgPool,
    id: Uuid,
    delay_secs: i64,
    reason: &str,
    result: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE nanostore_gdpr_erase_jobs
            SET last_error = $2,
                result = $3,
                next_attempt_at = NOW() + make_interval(secs => $4),
                lease_until = NULL,
                updated_at = NOW()
          WHERE id = $1 AND status = 'pending'",
    )
    .bind(id)
    .bind(crate::db::pg_text::pg_safe_error_text(reason))
    .bind(result)
    .bind(delay_secs.clamp(2, 30) as f64)
    .execute(pool)
    .await?;
    Ok(())
}

/// Wave 6C: once nanostore has verified a physical erasure on every node (the job is `done`),
/// the plaintext `subject_identifier` in `gdpr_erasure_tombstones` has no job left to do there:
/// the subject is gone from storage. Blank it (hash-only row), keeping the salted `subject_hash`
/// and `active`, so the read-time scrubber still redacts whole-value matches of anything outside
/// nanostore (it already reads hash-only rows), and stamp the job's `result` with the time.
///
/// Only rows whose job is `done` are touched: a pending job keeps its plaintext tombstone (read
/// time redaction is the only protection until the nodes are clean), and a tombstone with no
/// job (ClickHouse mode writes none; a nanostore request with no subject queues none) is never
/// touched. Idempotent; at most `limit` rows per call. Returns the rows scrubbed.
///
/// `nanostore_gdpr_erase_jobs` keeps its unkeyed `subject_sha256` and `subject_len`: they are
/// what nanostore matches on, and backup restore re-arms erasures recorded after the backup
/// from exactly those values. They never hold the plaintext.
pub async fn scrub_erased_tombstone_subjects(pool: &PgPool, limit: i64) -> Result<u64, sqlx::Error> {
    let present: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.gdpr_erasure_tombstones')::text")
            .fetch_one(pool)
            .await?;
    if present.0.is_none() {
        return Ok(0);
    }
    let res = sqlx::query(
        "WITH due AS ( \
             SELECT t.id, j.id AS job_id \
             FROM gdpr_erasure_tombstones t \
             JOIN nanostore_gdpr_erase_jobs j \
               ON j.request_id = t.request_id AND lower(btrim(j.tenant_id)) = lower(btrim(t.tenant_id)) \
             WHERE j.status = 'done' AND t.subject_identifier <> '' \
             ORDER BY t.created_at \
             LIMIT $1 \
             FOR UPDATE OF t SKIP LOCKED), \
         scrubbed AS ( \
             UPDATE gdpr_erasure_tombstones t SET subject_identifier = '' \
             FROM due WHERE t.id = due.id \
             RETURNING due.job_id) \
         UPDATE nanostore_gdpr_erase_jobs j \
         SET result = COALESCE(j.result, '{}'::jsonb) \
               || jsonb_build_object('tombstone_subject_scrubbed_at', NOW()), \
             updated_at = NOW() \
         FROM scrubbed WHERE j.id = scrubbed.job_id",
    )
    .bind(limit.max(1))
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

// =============================================================================
// P0-09 Part C: Queued Tier-0 Signal & Findings Outbox GDPR Erasure + Fence
// =============================================================================

/// Required physical/queued stores that must verify clean before a `nanostore_gdpr_erase_jobs`
/// receipt can be marked `done` (P0-09 Parts A/B/C + Round 2 positive OTel receipt).
pub const REQUIRED_GDPR_ERASE_STORES: &[&str] = &[
    "nanostore_segments_and_wal",
    "otel_native",
    "pg_tier0_signals",
    "pg_findings_outbox",
    "pg_forged_parsers",
];

/// Normalize tenant identifier for GDPR erasure matching (trimmed ASCII lowercase; empty -> `"default"`).
pub fn normalize_gdpr_tenant(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Active or recent GDPR erasure rule used to scrub PG-queued Tier-0 signals, pending
/// `nanostore_findings_outbox` rows, and in-flight `NanoSignalProcessor` deliveries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GdprJobSubjectRule {
    pub job_id: Uuid,
    pub request_id: Uuid,
    pub tenant_id: String,
    pub subject_sha256: String,
    pub subject_len: usize,
    pub plaintext_subject: Option<String>,
    pub mode: String,
    pub created_at_ms: i64,
    pub matcher: RuleMatcher,
}

/// The compiled subject of a rule, made at its first use. It lives as long as the rule, because
/// it holds the plaintext.
#[derive(Clone, Default)]
pub struct RuleMatcher(Arc<OnceLock<Option<SubjectMatcher>>>);

impl std::fmt::Debug for RuleMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RuleMatcher")
    }
}

/// Two rules are equal when the rest of them is.
impl PartialEq for RuleMatcher {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for RuleMatcher {}

impl GdprJobSubjectRule {
    pub fn from_job(job: &NanostoreGdprJob, plaintext_subject: Option<String>) -> Self {
        let cleaned_plain = plaintext_subject
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            job_id: job.id,
            request_id: job.request_id,
            tenant_id: normalize_gdpr_tenant(&job.tenant_id),
            subject_sha256: job.subject_sha256.trim().to_ascii_lowercase(),
            subject_len: usize::try_from(job.subject_len.max(0)).unwrap_or(0),
            plaintext_subject: cleaned_plain,
            mode: job.mode.clone(),
            created_at_ms: job.created_at.timestamp_millis(),
            matcher: RuleMatcher::default(),
        }
    }

    pub fn is_drop_mode(&self) -> bool {
        self.mode == "drop_matching_rows"
    }
}

/// Outcome of scrubbing a JSON document (`Tier0Signal` payload or OCSF 2004 finding) against a GDPR rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GdprJsonScrubOutcome {
    Unchanged,
    Redacted,
    DropRow,
}

/// Verification summary for scrubbing `nanostore_tier0_signals` during a GDPR erasure pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct QueuedSignalsGdprScrubReport {
    pub table_present: bool,
    pub scanned: u64,
    pub deleted: u64,
    pub redacted: u64,
    /// Rows left as they are although they may name the person: the text can also be about
    /// someone else. Their IDs are in the server log.
    pub unclear: u64,
    pub verified_clean: bool,
    pub pages_processed: u64,
    pub max_page_decoded_bytes: u64,
    pub oversized_single_rows: u64,
}

/// Verification summary for scrubbing pending `nanostore_findings_outbox` rows during a GDPR pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FindingsOutboxGdprScrubReport {
    pub table_present: bool,
    pub scanned: u64,
    pub deleted: u64,
    pub redacted: u64,
    /// Rows left as they are although they may name the person: the text can also be about
    /// someone else. Their IDs are in the server log.
    pub unclear: u64,
    pub verified_clean: bool,
    pub pages_processed: u64,
    pub max_page_decoded_bytes: u64,
    pub oversized_single_rows: u64,
}

/// Returns `true` when `result["completed_stores"]` enumerates every store in
/// [`REQUIRED_GDPR_ERASE_STORES`] (P0-09 Part C).
pub fn receipt_covers_required_stores(result: &serde_json::Value) -> bool {
    let Some(arr) = result.get("completed_stores").and_then(|v| v.as_array()) else {
        return false;
    };
    REQUIRED_GDPR_ERASE_STORES
        .iter()
        .all(|req| arr.iter().any(|v| v.as_str() == Some(*req)))
}

/// How well `raw` fits the subject of `rule`. NAN-6331: the caller deletes or rewrites a stored
/// record, so `alice@corp.local` must not match in `alice@corp.local.uk`.
fn rule_fit(raw: &str, rule: &GdprJobSubjectRule) -> SubjectFit {
    let hash = &rule.subject_sha256;
    if !hash.is_empty() && raw.trim().eq_ignore_ascii_case(hash) {
        return SubjectFit::Sure;
    }
    let subject = match (&rule.plaintext_subject, rule.matcher.0.get()) {
        (_, Some(matcher)) => {
            return matcher.as_ref().map_or(SubjectFit::Other, |matcher| matcher.text_fit(raw))
        }
        (Some(plain), None) => Some(plain.clone()),
        // The first text that has the subject tells what it is.
        (None, None) => match subject_text::recover_subject(raw, hash, rule.subject_len) {
            Ok(subject) => subject,
            // Nobody has looked through all of it.
            Err(subject_text::TooCostly) => return SubjectFit::Unclear,
        },
    };
    let Some(subject) = subject else {
        return SubjectFit::Other;
    };
    let compiled = rule.matcher.0.get_or_init(|| {
        SubjectMatcher::new(&subject)
            .inspect_err(|_| tracing::error!(job_id = %rule.job_id, "GDPR: the subject of this job cannot be searched for"))
            .ok()
    });
    compiled.as_ref().map_or(SubjectFit::Other, |matcher| matcher.text_fit(raw))
}

fn string_matches_gdpr_rule(raw: &str, rule: &GdprJobSubjectRule) -> bool {
    rule_fit(raw, rule) == SubjectFit::Sure
}

/// `raw` with the subject replaced, or `None` when `raw` does not surely name the subject. Only
/// the subject changes; the text around it keeps its case, spacing and line breaks.
pub fn redact_string_for_gdpr_rule(raw: &str, rule: &GdprJobSubjectRule) -> Option<String> {
    if !string_matches_gdpr_rule(raw, rule) {
        return None;
    }
    let matcher = rule.matcher.0.get().and_then(Option::as_ref);
    Some(
        matcher
            .and_then(|matcher| matcher.replace_sure(raw))
            .unwrap_or_else(|| GDPR_REDACTED_PLACEHOLDER.to_string()),
    )
}

/// Whether `raw` may name the subject, but could also be about someone else. An erasure leaves
/// such a text alone.
pub fn has_unclear_gdpr_match(raw: &str, rule: &GdprJobSubjectRule) -> bool {
    rule_fit(raw, rule) == SubjectFit::Unclear
}

/// [`has_unclear_gdpr_match`] for the text that an erasure looks at in a signal or a finding.
fn json_has_unclear_gdpr_match(
    val: &serde_json::Value,
    rule: &GdprJobSubjectRule,
    is_envelope: bool,
) -> bool {
    match val {
        serde_json::Value::String(s) => has_unclear_gdpr_match(s, rule),
        serde_json::Value::Array(items) => items
            .iter()
            .any(|item| json_has_unclear_gdpr_match(item, rule, false)),
        serde_json::Value::Object(map) => map.iter().any(|(k, v)| {
            !(is_envelope && is_non_subject_structural_key(k))
                && json_has_unclear_gdpr_match(v, rule, false)
        }),
        _ => false,
    }
}

/// Unclear matches of a finished job by store, from its `store_checks`.
fn unclear_by_store(result: &serde_json::Value) -> Vec<(&'static str, u64)> {
    let nodes = result["nodes"].as_array().map(Vec::as_slice).unwrap_or_default();
    let on_nodes = |key: &str| -> u64 { nodes.iter().filter_map(|node| node[key].as_u64()).sum() };
    let stores = [
        ("pg_tier0_signals", "queued signals"),
        ("pg_findings_outbox", "undelivered findings"),
        ("pg_forged_parsers", "stored parsers"),
    ]
    .map(|(store, label)| {
        (label, result["store_checks"][store]["unclear_matches"].as_u64().unwrap_or(0))
    });
    [
        ("stored events", on_nodes("rows_unclear")),
        ("traces and metrics", on_nodes("otel_rows_unclear")),
        ("summary values", on_nodes("values_unclear")),
    ]
        .into_iter()
        .chain(stores)
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// Structural OCSF/envelope keys whose scalar values are protocol/routing metadata (NOT subject PII)
/// and must NEVER be redacted or renamed during GDPR JSON scrubbing (`NEW-P1-05`).
const NON_SUBJECT_STRUCTURAL_KEYS: &[&str] = &[
    "class_uid",
    "category_uid",
    "activity_id",
    "type_uid",
    "status_id",
    "severity_id",
    "rule_id",
    "rule_uid",
    "rule_name",
    "tenant_id",
    "source_type",
    "ocsf_version",
    "severity",
    "alert_mode",
    "seq",
    "event_id",
    "event_time_ms",
    "ingest_time_ms",
    "time",
    "timestamp",
    "_id",
    "id",
];

/// Subject-bearing top-level payload fields inside a `Tier0Signal` JSON envelope (`NEW-P1-05`).
const TIER0_SIGNAL_SUBJECT_PAYLOAD_FIELDS: &[&str] = &["matched_event", "evidence", "raw"];

#[inline]
fn is_non_subject_structural_key(key: &str) -> bool {
    NON_SUBJECT_STRUCTURAL_KEYS.contains(&key)
}

/// Verify that a JSON value retains all required `Tier0Signal` envelope routing fields with their
/// expected JSON types (`NEW-P1-05`: e.g. numeric `class_uid: u32`, `seq: u64`, `rule_id: u32`,
/// `event_time_ms: i64`, `ingest_time_ms: i64`, string `event_id`/`tenant_id`/`source_type`/
/// `ocsf_version`/`rule_uid`/`rule_name`/`severity`, and `matched_event` present).
pub fn validate_tier0_signal_envelope(val: &serde_json::Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    let u64_ok = |k: &str| obj.get(k).and_then(serde_json::Value::as_u64).is_some();
    let u32_ok = |k: &str| {
        obj.get(k)
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .is_some()
    };
    let i64_ok = |k: &str| obj.get(k).and_then(serde_json::Value::as_i64).is_some();
    let str_ok = |k: &str| obj.get(k).and_then(serde_json::Value::as_str).is_some();

    u64_ok("seq")
        && str_ok("event_id")
        && str_ok("tenant_id")
        && str_ok("source_type")
        && u32_ok("class_uid")
        && str_ok("ocsf_version")
        && i64_ok("event_time_ms")
        && i64_ok("ingest_time_ms")
        && u32_ok("rule_id")
        && str_ok("rule_uid")
        && str_ok("rule_name")
        && str_ok("severity")
        && obj.contains_key("matched_event")
}

/// Returns `true` if ANY subject-bearing string leaf inside `val` matches `rule` (via plaintext or
/// normalized SHA-256 + byte length).
///
/// `NEW-P1-05` + `R2-04`:
/// - NEVER matches JSON object keys (structural schema names like `"class_uid"` or `"rule_id"`).
/// - NEVER matches JSON numeric leaves (`3002`).
/// - ONLY exempts [`NON_SUBJECT_STRUCTURAL_KEYS`] at **depth 0** (top-level `Tier0Signal` /
///   `Finding` envelope routing metadata). Inside ANY nested object or array (`depth >= 1`,
///   including `"matched_event"`, `"evidence"`, `"evidences"`, `"raw"`, `"unmapped"`, etc.),
///   NEVER exempt `"id"` or any other key — check EVERY string leaf recursively!
fn json_value_matches_gdpr_rule_at_depth(
    val: &serde_json::Value,
    rule: &GdprJobSubjectRule,
    depth: usize,
) -> bool {
    match val {
        serde_json::Value::String(s) => string_matches_gdpr_rule(s, rule),
        serde_json::Value::Array(items) => items
            .iter()
            .any(|item| json_value_matches_gdpr_rule_at_depth(item, rule, depth.saturating_add(1))),
        serde_json::Value::Object(map) => map.iter().any(|(k, v)| {
            if depth == 0 && is_non_subject_structural_key(k) {
                false
            } else {
                json_value_matches_gdpr_rule_at_depth(v, rule, depth.saturating_add(1))
            }
        }),
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null => {
            false
        }
    }
}

/// Returns `true` if ANY subject-bearing string leaf inside a top-level `Tier0Signal` / `Finding`
/// JSON envelope `val` matches `rule` (`NEW-P1-05`, `R2-04`).
pub fn json_value_matches_gdpr_rule(val: &serde_json::Value, rule: &GdprJobSubjectRule) -> bool {
    json_value_matches_gdpr_rule_at_depth(val, rule, 0)
}

/// Returns `true` if ANY string leaf anywhere inside an evidence/event payload `val` matches
/// `rule` with **ZERO** key exemptions at any depth (`R2-04`).
pub fn json_evidence_matches_gdpr_rule(val: &serde_json::Value, rule: &GdprJobSubjectRule) -> bool {
    json_value_matches_gdpr_rule_at_depth(val, rule, 1)
}

/// Redact subject-bearing string leaves in-place inside `val`.
///
/// `NEW-P1-05` + `R2-04`:
/// - NEVER renames JSON object keys.
/// - NEVER converts JSON numbers into strings.
/// - ONLY skips [`NON_SUBJECT_STRUCTURAL_KEYS`] at **depth 0** (top-level envelope routing keys).
///   Inside ANY nested object (`depth >= 1`), NEVER exempt `"id"` or any key — redact EVERY string
///   leaf recursively!
fn redact_json_value_in_place_at_depth(
    val: &mut serde_json::Value,
    rule: &GdprJobSubjectRule,
    depth: usize,
) -> bool {
    match val {
        serde_json::Value::String(s) => {
            if let Some(redacted) = redact_string_for_gdpr_rule(s, rule) {
                *s = redacted;
                true
            } else {
                false
            }
        }
        serde_json::Value::Array(items) => {
            let mut changed = false;
            for item in items.iter_mut() {
                if redact_json_value_in_place_at_depth(item, rule, depth.saturating_add(1)) {
                    changed = true;
                }
            }
            changed
        }
        serde_json::Value::Object(map) => {
            let mut changed = false;
            for (k, v) in map.iter_mut() {
                if depth == 0 && is_non_subject_structural_key(k) {
                    continue;
                }
                if redact_json_value_in_place_at_depth(v, rule, depth.saturating_add(1)) {
                    changed = true;
                }
            }
            changed
        }
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null => {
            false
        }
    }
}

fn redact_json_value_in_place(val: &mut serde_json::Value, rule: &GdprJobSubjectRule) -> bool {
    redact_json_value_in_place_at_depth(val, rule, 0)
}

/// Returns `true` if any subject-bearing payload section (`matched_event`, `evidence`, `raw`, or
/// any other non-structural top-level field) of a `Tier0Signal` JSON envelope matches `rule`
/// without touching depth-0 envelope routing fields (`NEW-P1-05`, `R2-04`).
///
/// Inside `"matched_event"`, `"evidence"`, `"raw"`, and all nested objects (`depth >= 1`), ZERO
/// keys are exempted (including `"id"` and `"unmapped.id"`).
pub fn tier0_signal_json_matches_gdpr_rule(
    val: &serde_json::Value,
    rule: &GdprJobSubjectRule,
) -> bool {
    let Some(obj) = val.as_object() else {
        return json_value_matches_gdpr_rule_at_depth(val, rule, 1);
    };
    let mut saw_payload_section = false;
    for field in TIER0_SIGNAL_SUBJECT_PAYLOAD_FIELDS {
        if let Some(sub) = obj.get(*field) {
            saw_payload_section = true;
            if json_value_matches_gdpr_rule_at_depth(sub, rule, 1) {
                return true;
            }
        }
    }
    for (k, v) in obj {
        if is_non_subject_structural_key(k) || TIER0_SIGNAL_SUBJECT_PAYLOAD_FIELDS.contains(&k.as_str()) {
            continue;
        }
        saw_payload_section = true;
        if json_value_matches_gdpr_rule_at_depth(v, rule, 1) {
            return true;
        }
    }
    if !saw_payload_section {
        return json_value_matches_gdpr_rule_at_depth(val, rule, 0);
    }
    false
}

/// Scrub ONLY subject-bearing payload sections (`matched_event`, `evidence`, `raw`, and any other
/// non-structural top-level fields) of a `Tier0Signal` JSON envelope so depth-0 envelope routing
/// fields (`rule_id`, `rule_name`, `tenant_id`, `class_uid`, `event_time_ms`, `seq`, `severity`,
/// `alert_mode`, etc.) are NEVER corrupted while EVERY nested string value (including
/// `matched_event.id` and `matched_event.unmapped.id`) IS scrubbed (`NEW-P1-05`, `R2-04`).
pub fn scrub_tier0_signal_json_for_gdpr_rule(
    val: &mut serde_json::Value,
    rule: &GdprJobSubjectRule,
) -> GdprJsonScrubOutcome {
    if !tier0_signal_json_matches_gdpr_rule(val, rule) {
        return GdprJsonScrubOutcome::Unchanged;
    }
    if rule.is_drop_mode() {
        return GdprJsonScrubOutcome::DropRow;
    }
    let Some(obj) = val.as_object_mut() else {
        return scrub_evidence_json_for_gdpr_rule(val, rule);
    };
    let mut saw_payload_section = false;
    let mut changed = false;
    for field in TIER0_SIGNAL_SUBJECT_PAYLOAD_FIELDS {
        if let Some(sub) = obj.get_mut(*field) {
            saw_payload_section = true;
            if redact_json_value_in_place_at_depth(sub, rule, 1) {
                changed = true;
            }
        }
    }
    for (k, v) in obj.iter_mut() {
        if is_non_subject_structural_key(k) || TIER0_SIGNAL_SUBJECT_PAYLOAD_FIELDS.contains(&k.as_str()) {
            continue;
        }
        saw_payload_section = true;
        if redact_json_value_in_place_at_depth(v, rule, 1) {
            changed = true;
        }
    }
    if !saw_payload_section {
        return scrub_json_value_for_gdpr_rule(val, rule);
    }
    if tier0_signal_json_matches_gdpr_rule(val, rule) {
        return GdprJsonScrubOutcome::DropRow;
    }
    if changed {
        GdprJsonScrubOutcome::Redacted
    } else {
        GdprJsonScrubOutcome::Unchanged
    }
}

/// Apply `rule` to an arbitrary evidence/event JSON payload (`matched_event`, `evidence`, `raw`)
/// with **ZERO** key exemptions at any depth (`R2-04`).
pub fn scrub_evidence_json_for_gdpr_rule(
    val: &mut serde_json::Value,
    rule: &GdprJobSubjectRule,
) -> GdprJsonScrubOutcome {
    if !json_evidence_matches_gdpr_rule(val, rule) {
        return GdprJsonScrubOutcome::Unchanged;
    }
    if rule.is_drop_mode() {
        return GdprJsonScrubOutcome::DropRow;
    }
    let changed = redact_json_value_in_place_at_depth(val, rule, 1);
    if json_evidence_matches_gdpr_rule(val, rule) {
        return GdprJsonScrubOutcome::DropRow;
    }
    if changed {
        GdprJsonScrubOutcome::Redacted
    } else {
        GdprJsonScrubOutcome::Unchanged
    }
}

/// Apply a slice of GDPR rules (ordered oldest-to-newest) to an evidence/event payload
/// (e.g. `Tier0Signal::matched_event`) with **ZERO** key exemptions at any depth (`R2-04`).
pub fn apply_gdpr_rules_to_evidence_json(
    val: &mut serde_json::Value,
    event_time_ms: i64,
    rules: &[GdprJobSubjectRule],
) -> GdprJsonScrubOutcome {
    let mut any_redacted = false;
    for rule in rules {
        if event_time_ms > 0 && rule.created_at_ms > 0 && event_time_ms > rule.created_at_ms {
            continue;
        }
        match scrub_evidence_json_for_gdpr_rule(val, rule) {
            GdprJsonScrubOutcome::DropRow => return GdprJsonScrubOutcome::DropRow,
            GdprJsonScrubOutcome::Redacted => any_redacted = true,
            GdprJsonScrubOutcome::Unchanged => {}
        }
    }
    if any_redacted {
        GdprJsonScrubOutcome::Redacted
    } else {
        GdprJsonScrubOutcome::Unchanged
    }
}

/// Apply `rule` to `val`, returning whether the row is unchanged, redacted in-place (verified
/// clean!), or must be dropped (`drop_matching_rows` or un-redactable residual match).
pub fn scrub_json_value_for_gdpr_rule(
    val: &mut serde_json::Value,
    rule: &GdprJobSubjectRule,
) -> GdprJsonScrubOutcome {
    if !json_value_matches_gdpr_rule(val, rule) {
        return GdprJsonScrubOutcome::Unchanged;
    }
    if rule.is_drop_mode() {
        return GdprJsonScrubOutcome::DropRow;
    }
    let changed = redact_json_value_in_place(val, rule);
    if json_value_matches_gdpr_rule(val, rule) {
        // Fail closed: if any residual byte still matched after redaction, drop the row rather
        // than leaving erased subject bytes behind!
        return GdprJsonScrubOutcome::DropRow;
    }
    if changed {
        GdprJsonScrubOutcome::Redacted
    } else {
        GdprJsonScrubOutcome::Unchanged
    }
}

/// Apply a slice of GDPR rules (ordered oldest-to-newest) to `val`, respecting `event_time_ms`
/// cutoff when known (`event_time_ms <= 0 || event_time_ms <= rule.created_at_ms`).
pub fn apply_gdpr_rules_to_json(
    val: &mut serde_json::Value,
    event_time_ms: i64,
    rules: &[GdprJobSubjectRule],
) -> GdprJsonScrubOutcome {
    let mut any_redacted = false;
    for rule in rules {
        if event_time_ms > 0 && rule.created_at_ms > 0 && event_time_ms > rule.created_at_ms {
            continue;
        }
        match scrub_json_value_for_gdpr_rule(val, rule) {
            GdprJsonScrubOutcome::DropRow => return GdprJsonScrubOutcome::DropRow,
            GdprJsonScrubOutcome::Redacted => any_redacted = true,
            GdprJsonScrubOutcome::Unchanged => {}
        }
    }
    if any_redacted {
        GdprJsonScrubOutcome::Redacted
    } else {
        GdprJsonScrubOutcome::Unchanged
    }
}

/// Ensure `nanostore_gdpr_tenant_generations` exists when migration 427 has not run yet (best
/// effort for test DBs; returns `Ok(false)` cleanly if table is absent and role lacks DDL rights).
pub async fn ensure_tenant_generations_table(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let existing: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.nanostore_gdpr_tenant_generations')::text")
            .fetch_one(pool)
            .await?;
    if existing.0.is_some() {
        return Ok(true);
    }
    match sqlx::query(
        "CREATE TABLE IF NOT EXISTS nanostore_gdpr_tenant_generations ( \
             tenant_id TEXT PRIMARY KEY, \
             erasure_generation BIGINT NOT NULL DEFAULT 0, \
             updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW() \
         )",
    )
    .execute(pool)
    .await
    {
        Ok(_) => Ok(true),
        Err(err) => {
            tracing::debug!(
                error = %err,
                "nanostore_gdpr_tenant_generations DDL skipped (N-1 / least-privilege role)"
            );
            Ok(false)
        }
    }
}

/// Increment and return the monotonic GDPR erasure generation for `tenant_id` (P0-09 Part C).
pub async fn bump_tenant_gdpr_generation(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<i64, sqlx::Error> {
    let norm = normalize_gdpr_tenant(tenant_id);
    if !ensure_tenant_generations_table(pool).await? {
        return Ok(0);
    }
    match sqlx::query_scalar::<_, i64>(
        "INSERT INTO nanostore_gdpr_tenant_generations (tenant_id, erasure_generation, updated_at) \
         VALUES ($1, 1, NOW()) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
             erasure_generation = nanostore_gdpr_tenant_generations.erasure_generation + 1, \
             updated_at = NOW() \
         RETURNING erasure_generation",
    )
    .bind(&norm)
    .fetch_one(pool)
    .await
    {
        Ok(gen) => Ok(gen),
        Err(err) if is_undefined_table_error(&err) => Ok(0),
        Err(err) => Err(err),
    }
}

/// Acquire a `FOR SHARE` row lock on `nanostore_gdpr_tenant_generations` for `tenant_id` inside an
/// open alert/outbox write transaction and verify that `erasure_generation == expected_gen` (`P0-09`).
///
/// Serializes signal alert/outbox writes cleanly against GDPR erasure jobs that take `FOR UPDATE`
/// on the same row when bumping generation and running final verification. Tolerates an unmigrated
/// N-1 database lacking `nanostore_gdpr_tenant_generations` (`42P01`) via a SAVEPOINT.
pub async fn lock_and_verify_tenant_gdpr_generation_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: &str,
    expected_gen: i64,
) -> Result<bool, sqlx::Error> {
    let norm = normalize_gdpr_tenant(tenant_id);
    sqlx::query("SAVEPOINT sp_gdpr_gen_share_lock")
        .execute(&mut **tx)
        .await?;
    let seed_res = sqlx::query(
        "INSERT INTO nanostore_gdpr_tenant_generations (tenant_id, erasure_generation, updated_at) \
         VALUES ($1, 0, NOW()) \
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(&norm)
    .execute(&mut **tx)
    .await;
    match seed_res {
        Ok(_) => {
            let actual: i64 = sqlx::query_scalar(
                "SELECT erasure_generation \
                 FROM nanostore_gdpr_tenant_generations \
                 WHERE tenant_id = $1 \
                 FOR SHARE",
            )
            .bind(&norm)
            .fetch_one(&mut **tx)
            .await?;
            sqlx::query("RELEASE SAVEPOINT sp_gdpr_gen_share_lock")
                .execute(&mut **tx)
                .await?;
            Ok(actual == expected_gen)
        }
        Err(err) if is_undefined_table_error(&err) => {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_gdpr_gen_share_lock")
                .execute(&mut **tx)
                .await?;
            sqlx::query("RELEASE SAVEPOINT sp_gdpr_gen_share_lock")
                .execute(&mut **tx)
                .await?;
            Ok(true)
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_gdpr_gen_share_lock")
                .execute(&mut **tx)
                .await;
            let _ = sqlx::query("RELEASE SAVEPOINT sp_gdpr_gen_share_lock")
                .execute(&mut **tx)
                .await;
            Err(err)
        }
    }
}

/// Acquire an exclusive `FOR UPDATE` barrier lock on `nanostore_gdpr_tenant_generations` for
/// `tenant_id` (optionally bumping `erasure_generation`) so every concurrent `FOR SHARE` signal /
/// outbox transaction either commits BEFORE the barrier or observes the bumped generation and
/// rolls back (`P0-09`, `NEW-P2-04`).
async fn barrier_tenant_gdpr_generation_locked(
    pool: &PgPool,
    tenant_id: &str,
    bump: bool,
) -> Result<i64, sqlx::Error> {
    let norm = normalize_gdpr_tenant(tenant_id);
    if !ensure_tenant_generations_table(pool).await? {
        return Ok(0);
    }
    let mut tx = pool.begin().await?;
    let sql = if bump {
        "INSERT INTO nanostore_gdpr_tenant_generations (tenant_id, erasure_generation, updated_at) \
         VALUES ($1, 1, NOW()) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
             erasure_generation = nanostore_gdpr_tenant_generations.erasure_generation + 1, \
             updated_at = NOW() \
         RETURNING erasure_generation"
    } else {
        "INSERT INTO nanostore_gdpr_tenant_generations (tenant_id, erasure_generation, updated_at) \
         VALUES ($1, 0, NOW()) \
         ON CONFLICT (tenant_id) DO NOTHING"
    };
    let res = if bump {
        sqlx::query_scalar::<_, i64>(sql)
            .bind(&norm)
            .fetch_one(&mut *tx)
            .await
    } else {
        match sqlx::query(sql).bind(&norm).execute(&mut *tx).await {
            Ok(_) => {
                sqlx::query_scalar::<_, i64>(
                    "SELECT erasure_generation \
                     FROM nanostore_gdpr_tenant_generations \
                     WHERE tenant_id = $1 \
                     FOR UPDATE",
                )
                .bind(&norm)
                .fetch_one(&mut *tx)
                .await
            }
            Err(err) => Err(err),
        }
    };
    match res {
        Ok(gen) => {
            tx.commit().await?;
            Ok(gen)
        }
        Err(err) if is_undefined_table_error(&err) => {
            let _ = tx.rollback().await;
            Ok(0)
        }
        Err(err) => {
            let _ = tx.rollback().await;
            Err(err)
        }
    }
}

/// Bounded keyset page size (rows) for GDPR PG queue & outbox scrubbing (`NEW-P2-04`).
/// Tightly capped at 100 rows per page on top of the decoded-JSON byte budget so TOAST-compressed
/// payloads never inflate worker RAM.
pub const GDPR_SCRUB_PAGE_LIMIT: i64 = 100;
/// Bounded per-page cumulative decoded JSON text byte budget (`16 MiB`) for GDPR scrubbing
/// (`NEW-P2-04`). Measured with `octet_length(col::text)` (NOT TOAST-compressed `pg_column_size`).
pub const GDPR_SCRUB_PAGE_MAX_BYTES: i64 = 16 * 1024 * 1024;
/// Hard per-row decoded JSON text ceiling (`32 MiB`) beyond which a single oversized row is NEVER
/// deserialized into worker RAM and fails closed explicitly (`NEW-P2-04`).
pub const GDPR_SCRUB_SINGLE_ROW_HARD_MAX_BYTES: i64 = 32 * 1024 * 1024;

/// Read the current monotonic GDPR erasure generation for `tenant_id` (`0` when absent or table
/// not yet migrated).
pub async fn current_tenant_gdpr_generation(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<i64, sqlx::Error> {
    let norm = normalize_gdpr_tenant(tenant_id);
    match sqlx::query_scalar::<_, i64>(
        "SELECT erasure_generation FROM nanostore_gdpr_tenant_generations WHERE tenant_id = $1",
    )
    .bind(&norm)
    .fetch_optional(pool)
    .await
    {
        Ok(gen) => Ok(gen.unwrap_or(0)),
        Err(err) if is_undefined_table_error(&err) => Ok(0),
        Err(err) => Err(err),
    }
}

/// Load all per-tenant GDPR erasure generations for fencing in-flight signal batches.
pub async fn load_all_tenant_gdpr_generations(
    pool: &PgPool,
) -> Result<HashMap<String, i64>, sqlx::Error> {
    match sqlx::query_as::<_, (String, i64)>(
        "SELECT tenant_id, erasure_generation FROM nanostore_gdpr_tenant_generations",
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => {
            let mut out: HashMap<String, i64> = HashMap::with_capacity(rows.len());
            for (t, g) in rows {
                let norm = normalize_gdpr_tenant(&t);
                out.entry(norm)
                    .and_modify(|prev| *prev = (*prev).max(g))
                    .or_insert(g);
            }
            Ok(out)
        }
        Err(err) if is_undefined_table_error(&err) => Ok(HashMap::new()),
        Err(err) => Err(err),
    }
}

/// Load the plaintext subject identifier from `gdpr_erasure_tombstones` for `(request_id, tenant_id)`
/// while the physical erasure job is still pending (returns `Ok(None)` if absent or already blanked).
pub async fn load_plaintext_subject_for_job(
    pool: &PgPool,
    request_id: Uuid,
    tenant_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let norm = normalize_gdpr_tenant(tenant_id);
    let res = sqlx::query_scalar::<_, Option<String>>(
        "SELECT NULLIF(BTRIM(subject_identifier), '') \
         FROM gdpr_erasure_tombstones \
         WHERE request_id = $1 \
           AND lower(COALESCE(NULLIF(BTRIM(tenant_id), ''), 'default')) = $2 \
         LIMIT 1",
    )
    .bind(request_id)
    .bind(&norm)
    .fetch_optional(pool)
    .await;
    match res {
        Ok(Some(val)) => Ok(val),
        Ok(None) => Ok(None),
        Err(err) if is_undefined_table_error(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Load all pending GDPR erasure jobs AND recently finalized jobs (within `recent_done_window_secs`)
/// for delivery fencing in `NanoSignalProcessor` (P0-09 Part C).
pub async fn load_active_gdpr_job_rules(
    pool: &PgPool,
    tenant_filter: Option<&str>,
    recent_done_window_secs: i64,
) -> Result<Vec<GdprJobSubjectRule>, sqlx::Error> {
    let norm_filter = tenant_filter.map(normalize_gdpr_tenant);
    let has_tombstones: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.gdpr_erasure_tombstones') IS NOT NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(false);

    let sql = if has_tombstones {
        "SELECT j.id, j.request_id, j.tenant_id, j.subject_sha256, j.subject_len, j.mode, \
                j.created_at, NULLIF(BTRIM(t.subject_identifier), '') AS plaintext_subject \
         FROM nanostore_gdpr_erase_jobs j \
         LEFT JOIN gdpr_erasure_tombstones t \
           ON t.request_id = j.request_id \
          AND lower(COALESCE(NULLIF(BTRIM(t.tenant_id), ''), 'default')) = lower(COALESCE(NULLIF(BTRIM(j.tenant_id), ''), 'default')) \
         WHERE (j.status = 'pending' \
                OR (j.status = 'done' AND j.updated_at >= NOW() - make_interval(secs => $1))) \
           AND ($2::text IS NULL OR lower(COALESCE(NULLIF(BTRIM(j.tenant_id), ''), 'default')) = $2) \
         ORDER BY j.created_at ASC"
    } else {
        "SELECT j.id, j.request_id, j.tenant_id, j.subject_sha256, j.subject_len, j.mode, \
                j.created_at, NULL::text AS plaintext_subject \
         FROM nanostore_gdpr_erase_jobs j \
         WHERE (j.status = 'pending' \
                OR (j.status = 'done' AND j.updated_at >= NOW() - make_interval(secs => $1))) \
           AND ($2::text IS NULL OR lower(COALESCE(NULLIF(BTRIM(j.tenant_id), ''), 'default')) = $2) \
         ORDER BY j.created_at ASC"
    };

    let rows = match sqlx::query(sql)
        .bind(recent_done_window_secs.max(60) as f64)
        .bind(norm_filter.as_deref())
        .fetch_all(pool)
        .await
    {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let tenant_raw: String = row.try_get("tenant_id")?;
        let subject_sha: String = row.try_get("subject_sha256")?;
        let subject_len: i32 = row.try_get("subject_len")?;
        let created_at: DateTime<Utc> = row.try_get("created_at")?;
        let plaintext: Option<String> = row.try_get("plaintext_subject").ok().flatten();
        out.push(GdprJobSubjectRule {
            job_id: row.try_get("id")?,
            request_id: row.try_get("request_id")?,
            tenant_id: normalize_gdpr_tenant(&tenant_raw),
            subject_sha256: subject_sha.trim().to_ascii_lowercase(),
            subject_len: usize::try_from(subject_len.max(0)).unwrap_or(0),
            plaintext_subject: plaintext.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            mode: row.try_get("mode")?,
            created_at_ms: created_at.timestamp_millis(),
            matcher: RuleMatcher::default(),
        });
    }
    Ok(out)
}

/// Scrub or delete matching queued Tier-0 signals in `nanostore_tier0_signals` for `job`'s tenant
/// using bounded keyset-paged short transactions (`LIMIT 500`, `16 MiB` byte cap per page,
/// `NEW-P2-04`), preserving valid `Tier0Signal` envelopes (`NEW-P1-05`), and verify clean under
/// the tenant's GDPR generation barrier (`P0-09`).
pub async fn scrub_pg_tier0_signals_for_gdpr_job(
    pool: &PgPool,
    job: &NanostoreGdprJob,
    plaintext_subject: Option<&str>,
) -> Result<QueuedSignalsGdprScrubReport, sqlx::Error> {
    scrub_pg_tier0_signals_for_gdpr_job_with_page_bounds(
        pool,
        job,
        plaintext_subject,
        GDPR_SCRUB_PAGE_LIMIT,
        GDPR_SCRUB_PAGE_MAX_BYTES,
    )
    .await
}

pub async fn scrub_pg_tier0_signals_for_gdpr_job_with_page_bounds(
    pool: &PgPool,
    job: &NanostoreGdprJob,
    plaintext_subject: Option<&str>,
    page_limit: i64,
    page_max_bytes: i64,
) -> Result<QueuedSignalsGdprScrubReport, sqlx::Error> {
    scrub_pg_tier0_signals_for_gdpr_job_with_bounds(
        pool,
        job,
        plaintext_subject,
        page_limit,
        page_max_bytes,
        page_max_bytes.max(GDPR_SCRUB_SINGLE_ROW_HARD_MAX_BYTES),
    )
    .await
}

pub async fn scrub_pg_tier0_signals_for_gdpr_job_with_bounds(
    pool: &PgPool,
    job: &NanostoreGdprJob,
    plaintext_subject: Option<&str>,
    page_limit: i64,
    page_max_bytes: i64,
    single_row_max_bytes: i64,
) -> Result<QueuedSignalsGdprScrubReport, sqlx::Error> {
    let present: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.nanostore_tier0_signals')::text")
            .fetch_one(pool)
            .await?;
    if present.0.is_none() {
        return Ok(QueuedSignalsGdprScrubReport {
            table_present: false,
            scanned: 0,
            deleted: 0,
            redacted: 0,
            unclear: 0,
            verified_clean: true,
            pages_processed: 0,
            max_page_decoded_bytes: 0,
            oversized_single_rows: 0,
        });
    }

    let page_limit = page_limit.max(1);
    let page_max_bytes = page_max_bytes.max(1024);
    let single_row_max_bytes = single_row_max_bytes.max(page_max_bytes);
    let rule = GdprJobSubjectRule::from_job(job, plaintext_subject.map(str::to_string));
    // A row without a tenant belongs to this job only when there is no other tenant.
    let untagged_is_ours =
        !super::service::other_tenants_exist(pool, &super::deployment_tenant_names()).await;

    // P0-09 + NEW-P2-04: Bump & barrier-lock tenant GDPR generation BEFORE paging so every
    // concurrent `FOR SHARE` signal writer either finishes before the scrub or sees the new gen.
    let _ = barrier_tenant_gdpr_generation_locked(pool, &rule.tenant_id, true).await?;

    let mut report = QueuedSignalsGdprScrubReport {
        table_present: true,
        scanned: 0,
        deleted: 0,
        redacted: 0,
        unclear: 0,
        verified_clean: false,
        pages_processed: 0,
        max_page_decoded_bytes: 0,
        oversized_single_rows: 0,
    };

    // Keyset-paged bounded scrub loop (`WHERE id > $last_id ORDER BY id ASC LIMIT $page_limit`
    // measuring DECODED UTF-8 JSON size `octet_length(payload_json::text)` so TOAST-compressed
    // payloads never bypass `$page_max_bytes` or `$single_row_max_bytes`, short per-page tx).
    let mut last_id: i64 = 0;
    loop {
        let mut tx = pool.begin().await?;
        let rows = sqlx::query(
            "WITH page AS ( \
                 SELECT id, octet_length(payload_json::text)::bigint AS sz \
                 FROM nanostore_tier0_signals \
                 WHERE id > $2 \
                   AND is_gap_marker = FALSE \
                   AND lower(COALESCE(NULLIF(BTRIM(payload_json->>'tenant_id'), ''), CASE WHEN $6 THEN 'default' END)) = $1 \
                 ORDER BY id ASC \
                 LIMIT $3 \
             ), bounded AS ( \
                 SELECT id, sz, \
                        ROW_NUMBER() OVER (ORDER BY id ASC) AS rn, \
                        SUM(sz) OVER (ORDER BY id ASC) AS cum_bytes \
                 FROM page \
             ) \
             SELECT s.id, \
                    CASE WHEN b.rn = 1 AND b.sz > $5 THEN NULL ELSE s.payload_json END AS payload_json, \
                    b.sz AS decoded_bytes, \
                    s.created_at \
             FROM nanostore_tier0_signals s \
             JOIN bounded b ON b.id = s.id \
             WHERE b.rn = 1 OR b.cum_bytes <= $4 \
             ORDER BY s.id ASC \
             FOR UPDATE OF s",
        )
        .bind(&rule.tenant_id)
        .bind(last_id)
        .bind(page_limit)
        .bind(page_max_bytes)
        .bind(single_row_max_bytes)
        .bind(untagged_is_ours)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            tx.commit().await?;
            break;
        }

        report.pages_processed += 1;
        let mut page_decoded_bytes = 0u64;
        for row in rows {
            let id: i64 = row.try_get("id")?;
            let decoded_bytes: i64 = row.try_get("decoded_bytes")?;
            let decoded_u64 = u64::try_from(decoded_bytes.max(0)).unwrap_or(0);
            page_decoded_bytes = page_decoded_bytes.saturating_add(decoded_u64);
            last_id = last_id.max(id);
            let payload_opt: Option<serde_json::Value> = row.try_get("payload_json")?;
            let Some(mut payload) = payload_opt else {
                tracing::error!(
                    row_id = id,
                    decoded_bytes,
                    single_row_max_bytes,
                    "NEW-P2-04: nanostore_tier0_signals row decoded JSON exceeds hard single-row GDPR memory cap; failing closed without loading payload into RAM"
                );
                return Err(sqlx::Error::Protocol(format!(
                    "GDPR scrub row id={id} in nanostore_tier0_signals decoded size ({decoded_bytes} bytes) exceeds single-row cap ({single_row_max_bytes} bytes)"
                )));
            };
            if decoded_bytes > page_max_bytes {
                report.oversized_single_rows += 1;
                tracing::warn!(
                    row_id = id,
                    decoded_bytes,
                    page_max_bytes,
                    "NEW-P2-04: Processing oversized nanostore_tier0_signals row solo in 1-row GDPR scrub page"
                );
            }
            let row_created_at: DateTime<Utc> = row.try_get("created_at")?;
            let sig_ingest_ms = payload
                .get("ingest_time_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if sig_ingest_ms > 0
                && rule.created_at_ms > 0
                && sig_ingest_ms > rule.created_at_ms
                && row_created_at > job.created_at
            {
                continue;
            }
            let was_valid_envelope = validate_tier0_signal_envelope(&payload);
            report.scanned += 1;
            match scrub_tier0_signal_json_for_gdpr_rule(&mut payload, &rule) {
                GdprJsonScrubOutcome::Unchanged => {}
                GdprJsonScrubOutcome::DropRow => {
                    sqlx::query("DELETE FROM nanostore_tier0_signals WHERE id = $1")
                        .bind(id)
                        .execute(&mut *tx)
                        .await?;
                    report.deleted += 1;
                }
                GdprJsonScrubOutcome::Redacted => {
                    // NEW-P1-05: Never persist a redacted Tier-0 signal whose envelope became
                    // invalid (e.g. missing/non-numeric `class_uid`).
                    if was_valid_envelope && !validate_tier0_signal_envelope(&payload) {
                        return Err(sqlx::Error::Protocol(format!(
                            "GDPR redaction invalidated Tier0Signal envelope for row id={id}"
                        )));
                    }
                    sqlx::query(
                        "UPDATE nanostore_tier0_signals SET payload_json = $2 WHERE id = $1",
                    )
                    .bind(id)
                    .bind(&payload)
                    .execute(&mut *tx)
                    .await?;
                    report.redacted += 1;
                }
            }
        }
        report.max_page_decoded_bytes = report.max_page_decoded_bytes.max(page_decoded_bytes);
        tx.commit().await?;
    }

    // Barrier-lock tenant GDPR generation before keyset-paged verification pass so any
    // concurrent `FOR SHARE` writer has drained before we certify `verified_clean`.
    let _ = barrier_tenant_gdpr_generation_locked(pool, &rule.tenant_id, false).await?;

    let mut remaining_matches = 0u64;
    let mut verify_last_id: i64 = 0;
    loop {
        let verify_rows = sqlx::query(
            "WITH page AS ( \
                 SELECT id, octet_length(payload_json::text)::bigint AS sz \
                 FROM nanostore_tier0_signals \
                 WHERE id > $2 \
                   AND is_gap_marker = FALSE \
                   AND lower(COALESCE(NULLIF(BTRIM(payload_json->>'tenant_id'), ''), CASE WHEN $6 THEN 'default' END)) = $1 \
                 ORDER BY id ASC \
                 LIMIT $3 \
             ), bounded AS ( \
                 SELECT id, sz, \
                        ROW_NUMBER() OVER (ORDER BY id ASC) AS rn, \
                        SUM(sz) OVER (ORDER BY id ASC) AS cum_bytes \
                 FROM page \
             ) \
             SELECT s.id, \
                    CASE WHEN b.rn = 1 AND b.sz > $5 THEN NULL ELSE s.payload_json END AS payload_json, \
                    b.sz AS decoded_bytes, \
                    s.created_at \
             FROM nanostore_tier0_signals s \
             JOIN bounded b ON b.id = s.id \
             WHERE b.rn = 1 OR b.cum_bytes <= $4 \
             ORDER BY s.id ASC",
        )
        .bind(&rule.tenant_id)
        .bind(verify_last_id)
        .bind(page_limit)
        .bind(page_max_bytes)
        .bind(single_row_max_bytes)
        .bind(untagged_is_ours)
        .fetch_all(pool)
        .await?;

        if verify_rows.is_empty() {
            break;
        }
        let mut unclear_ids: Vec<i64> = Vec::new();
        for row in verify_rows {
            let id: i64 = row.try_get("id")?;
            let decoded_bytes: i64 = row.try_get("decoded_bytes")?;
            verify_last_id = verify_last_id.max(id);
            let payload_opt: Option<serde_json::Value> = row.try_get("payload_json")?;
            let Some(payload) = payload_opt else {
                return Err(sqlx::Error::Protocol(format!(
                    "GDPR verification row id={id} in nanostore_tier0_signals decoded size ({decoded_bytes} bytes) exceeds single-row cap ({single_row_max_bytes} bytes)"
                )));
            };
            let row_created_at: DateTime<Utc> = row.try_get("created_at")?;
            let sig_ingest_ms = payload
                .get("ingest_time_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if sig_ingest_ms > 0
                && rule.created_at_ms > 0
                && sig_ingest_ms > rule.created_at_ms
                && row_created_at > job.created_at
            {
                continue;
            }
            if tier0_signal_json_matches_gdpr_rule(&payload, &rule) {
                remaining_matches += 1;
            }
            if json_has_unclear_gdpr_match(&payload, &rule, true) {
                unclear_ids.push(id);
            }
        }
        if !unclear_ids.is_empty() {
            report.unclear += unclear_ids.len() as u64;
            tracing::warn!(
                request_id = %rule.request_id,
                row_ids = ?unclear_ids,
                "GDPR: these rows of nanostore_tier0_signals may name the erased person or someone else; left as they are"
            );
        }
    }
    report.verified_clean = remaining_matches == 0;
    Ok(report)
}

/// Scrub or delete matching pending rows in `nanostore_findings_outbox` for `job`'s tenant using
/// bounded keyset-paged short transactions (`LIMIT 500`, `16 MiB` byte cap per page, `NEW-P2-04`)
/// and N-1-safe `nanostore_findings_delivery_receipts` (`NEW-P1-04`), then verify zero matching
/// pending rows remain under the tenant's GDPR generation barrier (`P0-09`).
pub async fn scrub_findings_outbox_for_gdpr_job(
    pool: &PgPool,
    job: &NanostoreGdprJob,
    plaintext_subject: Option<&str>,
) -> Result<FindingsOutboxGdprScrubReport, sqlx::Error> {
    scrub_findings_outbox_for_gdpr_job_with_page_bounds(
        pool,
        job,
        plaintext_subject,
        GDPR_SCRUB_PAGE_LIMIT,
        GDPR_SCRUB_PAGE_MAX_BYTES,
    )
    .await
}

pub async fn scrub_findings_outbox_for_gdpr_job_with_page_bounds(
    pool: &PgPool,
    job: &NanostoreGdprJob,
    plaintext_subject: Option<&str>,
    page_limit: i64,
    page_max_bytes: i64,
) -> Result<FindingsOutboxGdprScrubReport, sqlx::Error> {
    scrub_findings_outbox_for_gdpr_job_with_bounds(
        pool,
        job,
        plaintext_subject,
        page_limit,
        page_max_bytes,
        page_max_bytes.max(GDPR_SCRUB_SINGLE_ROW_HARD_MAX_BYTES),
    )
    .await
}

pub async fn scrub_findings_outbox_for_gdpr_job_with_bounds(
    pool: &PgPool,
    job: &NanostoreGdprJob,
    plaintext_subject: Option<&str>,
    page_limit: i64,
    page_max_bytes: i64,
    single_row_max_bytes: i64,
) -> Result<FindingsOutboxGdprScrubReport, sqlx::Error> {
    let present: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.nanostore_findings_outbox')::text")
            .fetch_one(pool)
            .await?;
    if present.0.is_none() {
        return Ok(FindingsOutboxGdprScrubReport {
            table_present: false,
            scanned: 0,
            deleted: 0,
            redacted: 0,
            unclear: 0,
            verified_clean: true,
            pages_processed: 0,
            max_page_decoded_bytes: 0,
            oversized_single_rows: 0,
        });
    }

    let page_limit = page_limit.max(1);
    let page_max_bytes = page_max_bytes.max(1024);
    let single_row_max_bytes = single_row_max_bytes.max(page_max_bytes);
    let rule = GdprJobSubjectRule::from_job(job, plaintext_subject.map(str::to_string));
    // A row without a tenant belongs to this job only when there is no other tenant.
    let untagged_is_ours =
        !super::service::other_tenants_exist(pool, &super::deployment_tenant_names()).await;

    let _ = barrier_tenant_gdpr_generation_locked(pool, &rule.tenant_id, true).await?;

    let has_receipts_table: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.nanostore_findings_delivery_receipts') IS NOT NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(false);

    let mut report = FindingsOutboxGdprScrubReport {
        table_present: true,
        scanned: 0,
        deleted: 0,
        redacted: 0,
        unclear: 0,
        verified_clean: false,
        pages_processed: 0,
        max_page_decoded_bytes: 0,
        oversized_single_rows: 0,
    };

    let finding_event_time_ms = |val: &serde_json::Value| -> i64 {
        val.get("time")
            .and_then(|v| v.as_i64())
            .or_else(|| val.get("event_time_ms").and_then(|v| v.as_i64()))
            .or_else(|| {
                val.get("unmapped")
                    .and_then(|u| u.get("event_time_ms"))
                    .and_then(|v| v.as_i64())
            })
            .unwrap_or(0)
    };

    let mut has_v427_cols = true;
    let mut last_id: i64 = 0;
    loop {
        let mut tx = pool.begin().await?;
        let rows = if has_v427_cols {
            sqlx::query("SAVEPOINT sp_outbox_gdpr_page")
                .execute(&mut *tx)
                .await?;
            match sqlx::query(
                "WITH page AS ( \
                     SELECT id, octet_length(finding::text)::bigint AS sz \
                     FROM nanostore_findings_outbox \
                     WHERE id > $2 \
                       AND delivered_at IS NULL \
                       AND lower(COALESCE(NULLIF(BTRIM(tenant_hdr), ''), CASE WHEN $6 THEN 'default' END)) = $1 \
                     ORDER BY id ASC \
                     LIMIT $3 \
                 ), bounded AS ( \
                     SELECT id, sz, \
                            ROW_NUMBER() OVER (ORDER BY id ASC) AS rn, \
                            SUM(sz) OVER (ORDER BY id ASC) AS cum_bytes \
                     FROM page \
                 ) \
                 SELECT o.id, \
                        CASE WHEN b.rn = 1 AND b.sz > $5 THEN NULL ELSE o.finding END AS finding, \
                        b.sz AS decoded_bytes, \
                        o.dedup_key, o.alert_id, o.created_at \
                 FROM nanostore_findings_outbox o \
                 JOIN bounded b ON b.id = o.id \
                 WHERE b.rn = 1 OR b.cum_bytes <= $4 \
                 ORDER BY o.id ASC \
                 FOR UPDATE OF o",
            )
            .bind(&rule.tenant_id)
            .bind(last_id)
            .bind(page_limit)
            .bind(page_max_bytes)
            .bind(single_row_max_bytes)
            .bind(untagged_is_ours)
            .fetch_all(&mut *tx)
            .await
            {
                Ok(r) => {
                    sqlx::query("RELEASE SAVEPOINT sp_outbox_gdpr_page")
                        .execute(&mut *tx)
                        .await?;
                    r
                }
                Err(err) if is_undefined_column_error(&err) => {
                    sqlx::query("ROLLBACK TO SAVEPOINT sp_outbox_gdpr_page")
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("RELEASE SAVEPOINT sp_outbox_gdpr_page")
                        .execute(&mut *tx)
                        .await?;
                    has_v427_cols = false;
                    sqlx::query(
                        "WITH page AS ( \
                             SELECT id, octet_length(finding::text)::bigint AS sz \
                             FROM nanostore_findings_outbox \
                             WHERE id > $2 \
                               AND lower(COALESCE(NULLIF(BTRIM(tenant_hdr), ''), CASE WHEN $6 THEN 'default' END)) = $1 \
                             ORDER BY id ASC \
                             LIMIT $3 \
                         ), bounded AS ( \
                             SELECT id, sz, \
                                    ROW_NUMBER() OVER (ORDER BY id ASC) AS rn, \
                                    SUM(sz) OVER (ORDER BY id ASC) AS cum_bytes \
                             FROM page \
                         ) \
                         SELECT o.id, \
                                CASE WHEN b.rn = 1 AND b.sz > $5 THEN NULL ELSE o.finding END AS finding, \
                                b.sz AS decoded_bytes, \
                                NULL::text AS dedup_key, NULL::uuid AS alert_id, o.created_at \
                         FROM nanostore_findings_outbox o \
                         JOIN bounded b ON b.id = o.id \
                         WHERE b.rn = 1 OR b.cum_bytes <= $4 \
                         ORDER BY o.id ASC \
                         FOR UPDATE OF o",
                    )
                    .bind(&rule.tenant_id)
                    .bind(last_id)
                    .bind(page_limit)
                    .bind(page_max_bytes)
                    .bind(single_row_max_bytes)
                    .bind(untagged_is_ours)
                    .fetch_all(&mut *tx)
                    .await?
                }
                Err(err) => return Err(err),
            }
        } else {
            sqlx::query(
                "WITH page AS ( \
                     SELECT id, octet_length(finding::text)::bigint AS sz \
                     FROM nanostore_findings_outbox \
                     WHERE id > $2 \
                       AND lower(COALESCE(NULLIF(BTRIM(tenant_hdr), ''), CASE WHEN $6 THEN 'default' END)) = $1 \
                     ORDER BY id ASC \
                     LIMIT $3 \
                 ), bounded AS ( \
                     SELECT id, sz, \
                            ROW_NUMBER() OVER (ORDER BY id ASC) AS rn, \
                            SUM(sz) OVER (ORDER BY id ASC) AS cum_bytes \
                     FROM page \
                 ) \
                 SELECT o.id, \
                        CASE WHEN b.rn = 1 AND b.sz > $5 THEN NULL ELSE o.finding END AS finding, \
                        b.sz AS decoded_bytes, \
                        NULL::text AS dedup_key, NULL::uuid AS alert_id, o.created_at \
                 FROM nanostore_findings_outbox o \
                 JOIN bounded b ON b.id = o.id \
                 WHERE b.rn = 1 OR b.cum_bytes <= $4 \
                 ORDER BY o.id ASC \
                 FOR UPDATE OF o",
            )
            .bind(&rule.tenant_id)
            .bind(last_id)
            .bind(page_limit)
            .bind(page_max_bytes)
            .bind(single_row_max_bytes)
            .bind(untagged_is_ours)
            .fetch_all(&mut *tx)
            .await?
        };

        if rows.is_empty() {
            tx.commit().await?;
            break;
        }

        report.pages_processed += 1;
        let mut page_decoded_bytes = 0u64;
        for row in rows {
            let id: i64 = row.try_get("id")?;
            let decoded_bytes: i64 = row.try_get("decoded_bytes")?;
            let decoded_u64 = u64::try_from(decoded_bytes.max(0)).unwrap_or(0);
            page_decoded_bytes = page_decoded_bytes.saturating_add(decoded_u64);
            last_id = last_id.max(id);
            let finding_opt: Option<serde_json::Value> = row.try_get("finding")?;
            let Some(mut finding) = finding_opt else {
                tracing::error!(
                    row_id = id,
                    decoded_bytes,
                    single_row_max_bytes,
                    "NEW-P2-04: nanostore_findings_outbox row decoded JSON exceeds hard single-row GDPR memory cap; failing closed without loading payload into RAM"
                );
                return Err(sqlx::Error::Protocol(format!(
                    "GDPR scrub row id={id} in nanostore_findings_outbox decoded size ({decoded_bytes} bytes) exceeds single-row cap ({single_row_max_bytes} bytes)"
                )));
            };
            if decoded_bytes > page_max_bytes {
                report.oversized_single_rows += 1;
                tracing::warn!(
                    row_id = id,
                    decoded_bytes,
                    page_max_bytes,
                    "NEW-P2-04: Processing oversized nanostore_findings_outbox row solo in 1-row GDPR scrub page"
                );
            }
            let dedup_key: Option<String> = row.try_get("dedup_key").ok().flatten();
            let alert_id: Option<Uuid> = row.try_get("alert_id").ok().flatten();
            let row_created_at: DateTime<Utc> = row.try_get("created_at")?;
            let ev_ms = finding_event_time_ms(&finding);
            if ev_ms > 0
                && rule.created_at_ms > 0
                && ev_ms > rule.created_at_ms
                && row_created_at > job.created_at
            {
                continue;
            }
            report.scanned += 1;
            match scrub_json_value_for_gdpr_rule(&mut finding, &rule) {
                GdprJsonScrubOutcome::Unchanged => {}
                GdprJsonScrubOutcome::DropRow => {
                    // NEW-P1-04: NEVER leave delivered `{}` placeholders in `nanostore_findings_outbox`
                    // (which rc.16/rc.17 workers select as pending work). Record the dedup receipt
                    // in `nanostore_findings_delivery_receipts` and DELETE the outbox row!
                    if has_receipts_table {
                        if let Some(ref key) = dedup_key {
                            sqlx::query(
                                "INSERT INTO nanostore_findings_delivery_receipts \
                                     (dedup_key, alert_id, tenant_id, delivered_at) \
                                 VALUES ($1, $2, $3, NOW()) \
                                 ON CONFLICT (dedup_key) DO NOTHING",
                            )
                            .bind(key)
                            .bind(alert_id)
                            .bind(&rule.tenant_id)
                            .execute(&mut *tx)
                            .await?;
                        }
                    }
                    sqlx::query("DELETE FROM nanostore_findings_outbox WHERE id = $1")
                        .bind(id)
                        .execute(&mut *tx)
                        .await?;
                    report.deleted += 1;
                }
                GdprJsonScrubOutcome::Redacted => {
                    sqlx::query("UPDATE nanostore_findings_outbox SET finding = $2 WHERE id = $1")
                        .bind(id)
                        .bind(&finding)
                        .execute(&mut *tx)
                        .await?;
                    report.redacted += 1;
                }
            }
        }
        report.max_page_decoded_bytes = report.max_page_decoded_bytes.max(page_decoded_bytes);
        tx.commit().await?;
    }

    // Barrier-lock tenant GDPR generation before keyset-paged verification pass.
    let _ = barrier_tenant_gdpr_generation_locked(pool, &rule.tenant_id, false).await?;

    let mut remaining_matches = 0u64;
    let mut verify_last_id: i64 = 0;
    loop {
        let verify_sql = if has_v427_cols {
            "WITH page AS ( \
                 SELECT id, octet_length(finding::text)::bigint AS sz \
                 FROM nanostore_findings_outbox \
                 WHERE id > $2 \
                   AND delivered_at IS NULL \
                   AND lower(COALESCE(NULLIF(BTRIM(tenant_hdr), ''), CASE WHEN $6 THEN 'default' END)) = $1 \
                 ORDER BY id ASC \
                 LIMIT $3 \
             ), bounded AS ( \
                 SELECT id, sz, \
                        ROW_NUMBER() OVER (ORDER BY id ASC) AS rn, \
                        SUM(sz) OVER (ORDER BY id ASC) AS cum_bytes \
                 FROM page \
             ) \
             SELECT o.id, \
                    CASE WHEN b.rn = 1 AND b.sz > $5 THEN NULL ELSE o.finding END AS finding, \
                    b.sz AS decoded_bytes, \
                    o.created_at \
             FROM nanostore_findings_outbox o \
             JOIN bounded b ON b.id = o.id \
             WHERE b.rn = 1 OR b.cum_bytes <= $4 \
             ORDER BY o.id ASC"
        } else {
            "WITH page AS ( \
                 SELECT id, octet_length(finding::text)::bigint AS sz \
                 FROM nanostore_findings_outbox \
                 WHERE id > $2 \
                   AND lower(COALESCE(NULLIF(BTRIM(tenant_hdr), ''), CASE WHEN $6 THEN 'default' END)) = $1 \
                 ORDER BY id ASC \
                 LIMIT $3 \
             ), bounded AS ( \
                 SELECT id, sz, \
                        ROW_NUMBER() OVER (ORDER BY id ASC) AS rn, \
                        SUM(sz) OVER (ORDER BY id ASC) AS cum_bytes \
                 FROM page \
             ) \
             SELECT o.id, \
                    CASE WHEN b.rn = 1 AND b.sz > $5 THEN NULL ELSE o.finding END AS finding, \
                    b.sz AS decoded_bytes, \
                    o.created_at \
             FROM nanostore_findings_outbox o \
             JOIN bounded b ON b.id = o.id \
             WHERE b.rn = 1 OR b.cum_bytes <= $4 \
             ORDER BY o.id ASC"
        };
        let verify_rows = sqlx::query(verify_sql)
            .bind(&rule.tenant_id)
            .bind(verify_last_id)
            .bind(page_limit)
            .bind(page_max_bytes)
            .bind(single_row_max_bytes)
            .bind(untagged_is_ours)
            .fetch_all(pool)
            .await?;

        if verify_rows.is_empty() {
            break;
        }
        let mut unclear_ids: Vec<i64> = Vec::new();
        for row in verify_rows {
            let id: i64 = row.try_get("id")?;
            let decoded_bytes: i64 = row.try_get("decoded_bytes")?;
            verify_last_id = verify_last_id.max(id);
            let finding_opt: Option<serde_json::Value> = row.try_get("finding")?;
            let Some(finding) = finding_opt else {
                return Err(sqlx::Error::Protocol(format!(
                    "GDPR verification row id={id} in nanostore_findings_outbox decoded size ({decoded_bytes} bytes) exceeds single-row cap ({single_row_max_bytes} bytes)"
                )));
            };
            let row_created_at: DateTime<Utc> = row.try_get("created_at")?;
            let ev_ms = finding_event_time_ms(&finding);
            if ev_ms > 0
                && rule.created_at_ms > 0
                && ev_ms > rule.created_at_ms
                && row_created_at > job.created_at
            {
                continue;
            }
            if json_value_matches_gdpr_rule(&finding, &rule) {
                remaining_matches += 1;
            }
            if json_has_unclear_gdpr_match(&finding, &rule, true) {
                unclear_ids.push(id);
            }
        }
        if !unclear_ids.is_empty() {
            report.unclear += unclear_ids.len() as u64;
            tracing::warn!(
                request_id = %rule.request_id,
                row_ids = ?unclear_ids,
                "GDPR: these rows of nanostore_findings_outbox may name the erased person or someone else; left as they are"
            );
        }
    }
    report.verified_clean = remaining_matches == 0;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wave 6C pull-in 2, against a throwaway Postgres: after the physical
    /// erasure is verified (`done`), no plaintext subject remains in `gdpr_erasure_tombstones`;
    /// before that, and for tombstones with no job, nothing changes.
    #[tokio::test]
    async fn w6c_tombstone_plaintext_is_scrubbed_after_physical_erasure_completes() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("gdpr").await else {
            eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
            return;
        };
        let url = test_db.url.clone();
        let pool = sqlx::postgres::PgPoolOptions::new().max_connections(2).connect(&url).await.unwrap();
        for t in ["nanostore_gdpr_erase_jobs", "gdpr_erasure_tombstones"] {
            sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE IF EXISTS {t}"))).execute(&pool).await.unwrap();
        }
        // No tombstones table yet: a no-op, not an error.
        ensure_jobs_table(&pool).await.unwrap();
        assert_eq!(scrub_erased_tombstone_subjects(&pool, 100).await.unwrap(), 0);
        for stmt in include_str!("../../../migrations/postgres/410_gdpr_erasure_tombstones.sql")
            .split(';')
            .map(|s| s.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n"))
            .filter(|s| !s.trim().is_empty())
        {
            sqlx::query(sqlx::AssertSqlSafe(stmt)).execute(&pool).await.unwrap();
        }

        let subject = "Erase.Me@Subject.Example";
        let other = "keep.me@clickhouse.example";
        let tomb = |req: Uuid, subj: &'static str, tenant: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO gdpr_erasure_tombstones \
                         (id, tenant_id, subject_identifier, subject_type, request_id, subject_hash, active) \
                     VALUES ($1, $2, $3, 'email', $4, 'salted-hash-of-subject', TRUE)",
                )
                .bind(Uuid::now_v7())
                .bind(tenant)
                .bind(subj)
                .bind(req)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        let req_done = Uuid::now_v7();
        let req_pending = Uuid::now_v7();
        let req_no_job = Uuid::now_v7();
        tomb(req_done, subject, "tenant-a").await;
        tomb(req_pending, "Pending.Subject@x.example", "tenant-a").await;
        tomb(req_no_job, other, "tenant-a").await;
        let mut tx = pool.begin().await.unwrap();
        enqueue_in_tx(&mut tx, req_done, "tenant-a", subject, "redact_fields").await.unwrap();
        enqueue_in_tx(&mut tx, req_pending, "tenant-a", "Pending.Subject@x.example", "redact_fields")
            .await
            .unwrap();
        tx.commit().await.unwrap();

        // Both jobs pending: plaintext stays (read-time redaction is all there is yet).
        assert_eq!(scrub_erased_tombstone_subjects(&pool, 100).await.unwrap(), 0);
        let plain: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM gdpr_erasure_tombstones WHERE subject_identifier <> ''",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(plain, 3);

        // The nodes verified one erasure.
        let job_id: Uuid = sqlx::query_scalar("SELECT id FROM nanostore_gdpr_erase_jobs WHERE request_id = $1")
            .bind(req_done)
            .fetch_one(&pool)
            .await
            .unwrap();
        mark_done(&pool, job_id, &serde_json::json!({ "nodes": [] })).await.unwrap();
        assert_eq!(scrub_erased_tombstone_subjects(&pool, 100).await.unwrap(), 1);
        assert_eq!(scrub_erased_tombstone_subjects(&pool, 100).await.unwrap(), 0, "idempotent");

        // Zero plaintext of the erased subject anywhere in the table.
        let rows: Vec<String> = sqlx::query_scalar("SELECT row_to_json(t)::text FROM gdpr_erasure_tombstones t")
            .fetch_all(&pool)
            .await
            .unwrap();
        for r in &rows {
            assert!(!r.to_ascii_lowercase().contains("erase.me"), "plaintext left: {r}");
        }
        let (ident, hash, active): (String, String, bool) = sqlx::query_as(
            "SELECT subject_identifier, subject_hash, active FROM gdpr_erasure_tombstones WHERE request_id = $1",
        )
        .bind(req_done)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(ident, "");
        assert_eq!(hash, "salted-hash-of-subject", "the hash-only read path keeps working");
        assert!(active);
        // Untouched: the pending job's tombstone and the one with no job.
        let kept: Vec<String> = sqlx::query_scalar(
            "SELECT subject_identifier FROM gdpr_erasure_tombstones WHERE subject_identifier <> '' ORDER BY subject_identifier COLLATE \"C\"",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(kept, vec!["Pending.Subject@x.example".to_string(), other.to_string()]);
        // The job records when, and still holds only digest + length.
        let (result, sha): (serde_json::Value, String) = sqlx::query_as(
            "SELECT result, subject_sha256 FROM nanostore_gdpr_erase_jobs WHERE id = $1",
        )
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(result.get("tombstone_subject_scrubbed_at").is_some(), "{result}");
        assert_eq!(sha, subject_sha256(subject));
    }

    #[test]
    fn digest_matches_nanostore_normalization() {
        // Same vector as nano-spool's gdpr_subject_hash: trimmed and ASCII-lowercased first.
        assert_eq!(subject_sha256("  Dan.Smith@Corp.Example "), subject_sha256("dan.smith@corp.example"));
        assert_eq!(
            subject_sha256("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(subject_len(" Dan@X.io "), 8);
    }

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff_secs(0), 30);
        assert_eq!(backoff_secs(1), 60);
        assert_eq!(backoff_secs(6), 1_920);
        assert_eq!(backoff_secs(7), MAX_BACKOFF_SECS);
        assert_eq!(backoff_secs(50), MAX_BACKOFF_SECS);
    }

    #[test]
    fn dead_letter_cap_bounds_claims_without_scrubbing_pending_jobs() {
        assert!(MAX_GDPR_ERASE_ATTEMPTS >= 10);
        assert!(!is_dead_letter_attempt(0));
        assert!(!is_dead_letter_attempt(MAX_GDPR_ERASE_ATTEMPTS - 1));
        assert!(is_dead_letter_attempt(MAX_GDPR_ERASE_ATTEMPTS));
        assert!(is_dead_letter_attempt(MAX_GDPR_ERASE_ATTEMPTS + 10));
        assert!(
            CLAIM_DUE_SQL.contains("NOT (attempts >= $3 AND COALESCE(last_error, '') LIKE '[poison]%')"),
            "claim_due SQL must keep retrying transient outages at capped 1h backoff while quarantining explicit [poison] rows"
        );
    }

    /// The rule of a request that still has its subject, and of a finished one (hash only).
    fn rules_for(subject: &str, mode: &str) -> [GdprJobSubjectRule; 2] {
        [Some(subject.to_string()), None].map(|plaintext_subject| GdprJobSubjectRule {
            job_id: Uuid::now_v7(),
            request_id: Uuid::now_v7(),
            tenant_id: "tenant-a".to_string(),
            subject_sha256: subject_sha256(subject),
            subject_len: subject_len(subject) as usize,
            plaintext_subject,
            mode: mode.to_string(),
            created_at_ms: Utc::now().timestamp_millis(),
            matcher: Default::default(),
        })
    }

    /// NAN-6331: the job deletes and rewrites stored records, so someone else's record must
    /// come through it unchanged, in both modes.
    #[test]
    fn an_erasure_leaves_other_people_alone() {
        for (subject, others) in [
            (
                "alice@corp.local",
                &[
                    "alice@corp.local.uk",
                    "mary.alice@corp.local",
                    "mary-alice@corp.local",
                    "mary+alice@corp.local",
                    "mary_alice@corp.local",
                    "o'alice@corp.local",
                    "xalice@corp.local",
                    "\u{e9}alice@corp.local",
                    "alice@corp.localhost",
                    "alice@corp.local-prod",
                    "alice@corp.local%2Euk",
                    "mary%2Ealice@corp.local",
                    "CORP\\nalice@corp.local",
                ][..],
            ),
            (
                "bob",
                &[
                    "bob.smith@corp.local",
                    "bob@corp.local",
                    "bob-admin",
                    "bob_2",
                    "bob$",
                    "mary.bob",
                    "mary-bob",
                    "mary+bob@corp.local",
                    "bobby",
                    "CORP\\nbob",
                    "C:\\Users\\nbob\\x",
                ],
            ),
            ("mar", &["mar\u{ed}a", "\u{e9}mar"]),
            ("brien", &["o'brien"]),
            (
                "10.0.0.1",
                &[
                    "110.0.0.1",
                    "10.0.0.12",
                    "10.0.0.1.5",
                    "1.10.0.0.1",
                    "10.0.0.1.in-addr.arpa",
                    "::ffff:10.0.0.12",
                ],
            ),
            (
                "2001:db8::1",
                &["2001:db8::12", "2001:db8::1:2", "a:2001:db8::1", "12001:db8::1"],
            ),
        ] {
            for mode in ["redact_fields", "drop_matching_rows"] {
                for rule in rules_for(subject, mode) {
                    for other in others {
                        for text in [
                            other.to_string(),
                            format!("Login by {other} from host-1."),
                            format!("user={other};x"),
                        ] {
                            let before = serde_json::json!({
                                "tenant_id": "tenant-a",
                                "matched_event": { "user": { "name": other }, "message": text },
                            });
                            let mut signal = before.clone();
                            assert_eq!(
                                scrub_tier0_signal_json_for_gdpr_rule(&mut signal, &rule),
                                GdprJsonScrubOutcome::Unchanged,
                                "{subject} in {text:?}, {mode}"
                            );
                            assert_eq!(signal, before);
                            let mut finding = before.clone();
                            assert_eq!(
                                scrub_json_value_for_gdpr_rule(&mut finding, &rule),
                                GdprJsonScrubOutcome::Unchanged,
                            );
                            assert_eq!(redact_string_for_gdpr_rule(&text, &rule), None);
                        }
                    }
                }
            }
        }
    }

    /// ... and the person's own records are still erased, and only the person in them.
    #[test]
    fn an_erasure_still_finds_the_person() {
        let p = GDPR_REDACTED_PLACEHOLDER;
        let around = [
            "{}",
            "Login by {} from host-1",
            "Failed for {}.",
            "To: <{}>, \"{}\"",
            "user={};Next=Line\nTwo  Spaces",
            "key:{}:val",
            "a/{}/b",
        ];
        for (subject, spellings) in [
            ("alice@corp.local", &["alice@corp.local", "ALICE@Corp.Local", "alice%40corp.local"][..]),
            ("bob", &["bob", "Bob"]),
            ("Jane Doe", &["jane doe", "JANE Doe"]),
            ("10.0.0.1", &["10.0.0.1"]),
        ] {
            for rule in rules_for(subject, "redact_fields") {
                for template in around {
                    for written in spellings {
                        let text = template.replace("{}", written);
                        let want = template.replace("{}", p);
                        assert_eq!(
                            redact_string_for_gdpr_rule(&text, &rule).as_deref(),
                            Some(want.as_str()),
                            "{text:?}, plain: {}",
                            rule.plaintext_subject.is_some()
                        );
                    }
                }
            }
        }
        // `drop_matching_rows` drops the record that names the person.
        for rule in rules_for("bob", "drop_matching_rows") {
            let mut signal = serde_json::json!({ "matched_event": { "message": "Login by bob." } });
            assert_eq!(
                scrub_tier0_signal_json_for_gdpr_rule(&mut signal, &rule),
                GdprJsonScrubOutcome::DropRow
            );
        }
    }

    /// What has to be decoded first is never erased. It is counted instead.
    #[test]
    fn an_erasure_counts_encoded_text() {
        for (subject, texts) in [
            ("alice@corp.local", &["alice\\u0040corp.local", "x%20alice@corp.local", "\\nalice@corp.local\\n"][..]),
            ("bob", &["b%6Fb", "{\\\"user\\\":\\\"bob\\\"}"]),
            ("Jane Doe", &["Jane%20Doe", "Jane  Doe"]),
            ("10.0.0.1", &["10%2E0.0.1"]),
            ("2001:db8::1", &["from 2001:0db8:0:0:0:0:0:1 to", "2001%3Adb8%3A%3A1"]),
        ] {
            for rule in rules_for(subject, "redact_fields") {
                for text in texts {
                    assert_eq!(redact_string_for_gdpr_rule(text, &rule), None, "{text}");
                    assert!(has_unclear_gdpr_match(text, &rule), "{text}, plain: {}", rule.plaintext_subject.is_some());
                }
            }
        }
    }

    /// Text that can be a line break or a login name stays: the erasure cannot be undone.
    #[test]
    fn an_erasure_leaves_unclear_text() {
        for rule in rules_for("bob", "drop_matching_rows") {
            for text in ["line one\\nbob", "corp\\nbob", "ssh bob@web-1", "bob.\u{e9}"] {
                assert_eq!(redact_string_for_gdpr_rule(text, &rule), None, "{text}");
            }
        }
    }

    #[test]
    fn astra_p0_09_hash_only_and_plaintext_gdpr_scrub_and_store_receipt_check() {
        let subject = "Victim.User@Corp.Example";
        let now_ms = Utc::now().timestamp_millis();

        // Hash-only rule (no plaintext!) MUST match & redact inside nested OCSF JSON string values
        // without renaming structural JSON object keys!
        let hash_only_redact = GdprJobSubjectRule {
            job_id: Uuid::now_v7(),
            request_id: Uuid::now_v7(),
            tenant_id: "tenant-a".to_string(),
            subject_sha256: subject_sha256(subject),
            subject_len: subject_len(subject) as usize,
            plaintext_subject: None,
            mode: "redact_fields".to_string(),
            created_at_ms: now_ms,
            matcher: Default::default(),
        };
        let mut signal_json = serde_json::json!({
            "tenant_id": "tenant-a",
            "ingest_time_ms": now_ms - 1_000,
            "matched_event": {
                "user": { "email_addr": "VICTIM.USER@CORP.EXAMPLE" },
                "message": "Login by victim.user@corp.example from 10.1.2.3",
                "unmapped": { "actor_email": "victim.user@corp.example" }
            }
        });
        assert!(json_value_matches_gdpr_rule(&signal_json, &hash_only_redact));
        assert_eq!(
            scrub_json_value_for_gdpr_rule(&mut signal_json, &hash_only_redact),
            GdprJsonScrubOutcome::Redacted
        );
        assert!(
            !json_value_matches_gdpr_rule(&signal_json, &hash_only_redact),
            "scrubbed payload must contain zero residual matches: {signal_json}"
        );
        let serialized = serde_json::to_string(&signal_json).unwrap().to_ascii_lowercase();
        assert!(!serialized.contains("victim.user@corp.example"), "{serialized}");
        assert!(serialized.contains("10.1.2.3"), "non-subject data preserved: {serialized}");

        // Drop mode drops matching rows without modifying non-matching rows.
        let drop_rule = GdprJobSubjectRule {
            mode: "drop_matching_rows".to_string(),
            ..hash_only_redact.clone()
        };
        let mut to_drop = serde_json::json!({
            "matched_event": { "message": "audit victim.user@corp.example" }
        });
        assert_eq!(
            scrub_json_value_for_gdpr_rule(&mut to_drop, &drop_rule),
            GdprJsonScrubOutcome::DropRow
        );
        let mut untouched = serde_json::json!({
            "matched_event": { "message": "audit other.user@corp.example" }
        });
        assert_eq!(
            scrub_json_value_for_gdpr_rule(&mut untouched, &drop_rule),
            GdprJsonScrubOutcome::Unchanged
        );

        // Post-erasure event timestamp (> created_at_ms) is skipped by `apply_gdpr_rules_to_json`.
        let mut post_event = serde_json::json!({
            "matched_event": { "message": "re-ingested victim.user@corp.example" }
        });
        assert_eq!(
            apply_gdpr_rules_to_json(&mut post_event, now_ms + 5_000, &[drop_rule]),
            GdprJsonScrubOutcome::Unchanged
        );

        // Receipt store-completion check requires ALL five stores including positive `otel_native`.
        assert!(!receipt_covers_required_stores(&serde_json::json!({ "nodes": [] })));
        assert!(!receipt_covers_required_stores(&serde_json::json!({
            "completed_stores": [
                "nanostore_segments_and_wal",
                "pg_tier0_signals",
                "pg_findings_outbox",
                "pg_forged_parsers"
            ]
        })), "missing otel_native must fail receipt completeness");
        assert!(receipt_covers_required_stores(&serde_json::json!({
            "completed_stores": [
                "nanostore_segments_and_wal",
                "otel_native",
                "pg_tier0_signals",
                "pg_findings_outbox",
                "pg_forged_parsers"
            ]
        })));
    }

    #[test]
    fn new_p1_05_gdpr_scrub_never_corrupts_tier0_signal_envelope_or_numeric_class_uid() {
        let now_ms = Utc::now().timestamp_millis();
        let make_rule = |subj: &str| GdprJobSubjectRule {
            job_id: Uuid::now_v7(),
            request_id: Uuid::now_v7(),
            tenant_id: "default".to_string(),
            subject_sha256: subject_sha256(subj),
            subject_len: subject_len(subj) as usize,
            plaintext_subject: Some(subj.to_string()),
            mode: "redact_fields".to_string(),
            created_at_ms: now_ms,
            matcher: Default::default(),
        };

        let make_signal = || {
            serde_json::json!({
                "seq": 42u64,
                "event_id": "evt-001",
                "tenant_id": "default",
                "source_type": "windows_security",
                "class_uid": 3002u32,
                "ocsf_version": "1.10.0",
                "event_time_ms": now_ms - 5_000,
                "ingest_time_ms": now_ms - 4_000,
                "rule_id": 7u32,
                "rule_uid": "00000000-0000-0000-0000-000000000007",
                "rule_name": "class_uid rule 3002",
                "severity": "high",
                "matched_event": {
                    "class_uid": 3002u32,
                    "tenant_id": "default",
                    "timestamp": "2026-12-11T00:00:00Z",
                    "user": { "name": "class_uid", "uid": "3002" },
                    "message": "auth failure for user class_uid with uid 3002"
                }
            })
        };

        // 1. Subject `"class_uid"` must redact subject-bearing strings inside `matched_event`
        //    while NEVER renaming the `"class_uid"` JSON key or corrupting `rule_name`!
        let mut sig = make_signal();
        let rule_key_collision = make_rule("class_uid");
        assert_eq!(
            scrub_tier0_signal_json_for_gdpr_rule(&mut sig, &rule_key_collision),
            GdprJsonScrubOutcome::Redacted
        );
        assert!(validate_tier0_signal_envelope(&sig), "envelope must remain valid: {sig}");
        assert_eq!(sig["class_uid"], serde_json::json!(3002u32));
        assert_eq!(sig["rule_name"], serde_json::json!("class_uid rule 3002"));
        assert_eq!(sig["matched_event"]["class_uid"], serde_json::json!(3002u32));
        assert_eq!(sig["matched_event"]["user"]["name"], serde_json::json!(GDPR_REDACTED_PLACEHOLDER));
        assert!(
            !sig["matched_event"]["message"]
                .as_str()
                .unwrap()
                .contains("class_uid"),
            "matched_event.message must be scrubbed: {sig}"
        );

        // 2. Numeric subject `"3002"` must redact string `"3002"` inside `matched_event` while
        //    NEVER replacing numeric `class_uid: 3002` with a string!
        let mut sig2 = make_signal();
        let rule_num_collision = make_rule("3002");
        assert_eq!(
            scrub_tier0_signal_json_for_gdpr_rule(&mut sig2, &rule_num_collision),
            GdprJsonScrubOutcome::Redacted
        );
        assert!(validate_tier0_signal_envelope(&sig2), "envelope must remain valid: {sig2}");
        assert_eq!(sig2["class_uid"], serde_json::json!(3002u32));
        assert_eq!(sig2["matched_event"]["class_uid"], serde_json::json!(3002u32));
        assert_eq!(sig2["matched_event"]["user"]["uid"], serde_json::json!(GDPR_REDACTED_PLACEHOLDER));
        assert!(
            !sig2["matched_event"]["message"]
                .as_str()
                .unwrap()
                .contains("3002"),
            "matched_event.message must be scrubbed: {sig2}"
        );

        // 3. Unrelated signal with numeric `class_uid: 3002` and NO `"3002"` subject string MUST
        //    be `Unchanged` (never dropped or corrupted!).
        let mut innocent = serde_json::json!({
            "seq": 99u64,
            "event_id": "evt-002",
            "tenant_id": "default",
            "source_type": "okta",
            "class_uid": 3002u32,
            "ocsf_version": "1.10.0",
            "event_time_ms": now_ms - 5_000,
            "ingest_time_ms": now_ms - 4_000,
            "rule_id": 8u32,
            "rule_uid": "00000000-0000-0000-0000-000000000008",
            "rule_name": "Okta brute force",
            "severity": "medium",
            "matched_event": {
                "class_uid": 3002u32,
                "user": { "name": "alice" },
                "message": "login succeeded for alice"
            }
        });
        assert_eq!(
            scrub_tier0_signal_json_for_gdpr_rule(&mut innocent, &rule_num_collision),
            GdprJsonScrubOutcome::Unchanged
        );
        assert_eq!(
            scrub_tier0_signal_json_for_gdpr_rule(&mut innocent, &rule_key_collision),
            GdprJsonScrubOutcome::Unchanged
        );
        assert!(validate_tier0_signal_envelope(&innocent));
    }

    /// R2-Track 5 `NEW-P2-04` + `NEW-P1-04` + `NEW-P1-05` + `P0-09`:
    /// Exercises keyset-paged bounded GDPR scrubbing of `nanostore_tier0_signals` and
    /// `nanostore_findings_outbox` across multiple small pages (`page_limit = 2`, `page_max_bytes = 2048`),
    /// verifying:
    /// 1. All matching Tier-0 signals are redacted across pages while keeping valid envelopes and
    ///    numeric `class_uid: 3002`.
    /// 2. Dropped keyed findings in `nanostore_findings_outbox` are DELETED (0 `{}` placeholders!)
    ///    and recorded in `nanostore_findings_delivery_receipts`.
    /// 3. `lock_and_verify_tenant_gdpr_generation_in_tx` (`FOR SHARE`) serializes against
    ///    `barrier_tenant_gdpr_generation_locked` (`FOR UPDATE`)!
    #[tokio::test]
    async fn r2_pg_new_p2_04_keyset_paged_gdpr_scrub_and_for_share_barrier() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("gdpr").await else {
            return;
        };
        let url = test_db.url.clone();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(6)
            .connect(&url)
            .await
            .unwrap();

        for stmt in [
            "DROP TABLE IF EXISTS nanostore_tier0_signals CASCADE",
            "DROP TABLE IF EXISTS nanostore_findings_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_findings_delivery_receipts CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_tenant_generations CASCADE",
        ] {
            let _ = sqlx::query(stmt).execute(&pool).await;
        }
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
            CREATE TABLE nanostore_findings_outbox (
                id BIGSERIAL PRIMARY KEY,
                tenant_hdr TEXT,
                finding JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                dedup_key TEXT,
                alert_id UUID,
                delivered_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_findings_delivery_receipts (
                dedup_key TEXT PRIMARY KEY,
                alert_id UUID,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                delivered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        ensure_tenant_generations_table(&pool).await.unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        // Insert 7 Tier-0 signals (5 matching `"3002"`, 2 innocent) -> forces >= 4 keyset pages at limit=2!
        for i in 0..7i64 {
            let matching = i < 5;
            let payload = serde_json::json!({
                "seq": i + 1,
                "event_id": format!("evt-{i}"),
                "tenant_id": "acme",
                "source_type": "windows_security",
                "class_uid": 3002u32,
                "ocsf_version": "1.10.0",
                "event_time_ms": now_ms - 10_000,
                "ingest_time_ms": now_ms - 9_000,
                "rule_id": 1u32,
                "rule_uid": "00000000-0000-0000-0000-000000000001",
                "rule_name": "class_uid rule 3002",
                "severity": "high",
                "matched_event": {
                    "class_uid": 3002u32,
                    "user": { "uid": if matching { "3002" } else { "9999" } },
                    "message": if matching { format!("match {i} for 3002") } else { format!("clean {i}") }
                }
            });
            sqlx::query(
                "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
                 VALUES ('node-1', 'b1', $1, FALSE, $2)",
            )
            .bind(i + 1)
            .bind(payload)
            .execute(&pool)
            .await
            .unwrap();
        }

        let redact_job = NanostoreGdprJob {
            id: Uuid::now_v7(),
            request_id: Uuid::now_v7(),
            tenant_id: "acme".to_string(),
            subject_sha256: subject_sha256("3002"),
            subject_len: subject_len("3002"),
            mode: "redact_fields".to_string(),
            attempts: 0,
            created_at: now + chrono::Duration::seconds(5),
        };
        let sig_rep = scrub_pg_tier0_signals_for_gdpr_job_with_page_bounds(
            &pool,
            &redact_job,
            Some("3002"),
            2,
            2048,
        )
        .await
        .unwrap();
        assert_eq!(sig_rep.scanned, 7);
        assert_eq!(sig_rep.redacted, 5);
        assert_eq!(sig_rep.deleted, 0);
        assert!(sig_rep.verified_clean, "keyset-paged verify must pass clean");

        // Verify ALL 7 Tier-0 signal envelopes remain valid with numeric `class_uid: 3002`!
        let rows: Vec<(serde_json::Value,)> =
            sqlx::query_as("SELECT payload_json FROM nanostore_tier0_signals ORDER BY id ASC")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows.len(), 7);
        for (idx, (val,)) in rows.iter().enumerate() {
            assert!(validate_tier0_signal_envelope(val), "row {idx} envelope corrupted: {val}");
            assert_eq!(val["class_uid"], serde_json::json!(3002u32));
            if idx < 5 {
                assert_eq!(val["matched_event"]["user"]["uid"], serde_json::json!(GDPR_REDACTED_PLACEHOLDER));
            } else {
                assert_eq!(val["matched_event"]["user"]["uid"], serde_json::json!("9999"));
            }
        }

        // Insert 6 outbox findings (4 matching `"erased@acme.test"`, 2 innocent) -> forces >= 3 keyset pages!
        for i in 0..6i64 {
            let matching = i < 4;
            let finding = serde_json::json!({
                "class_uid": 2004,
                "time": now_ms - 10_000,
                "evidences": [{ "user": { "email_addr": if matching { "erased@acme.test" } else { "keep@acme.test" } } }]
            });
            sqlx::query(
                "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id) \
                 VALUES ('acme', $1, $2, $3)",
            )
            .bind(finding)
            .bind(format!("alert:paged-{i}"))
            .bind(Uuid::now_v7())
            .execute(&pool)
            .await
            .unwrap();
        }

        let drop_job = NanostoreGdprJob {
            id: Uuid::now_v7(),
            request_id: Uuid::now_v7(),
            tenant_id: "acme".to_string(),
            subject_sha256: subject_sha256("erased@acme.test"),
            subject_len: subject_len("erased@acme.test"),
            mode: "drop_matching_rows".to_string(),
            attempts: 0,
            created_at: now + chrono::Duration::seconds(5),
        };
        let out_rep = scrub_findings_outbox_for_gdpr_job_with_page_bounds(
            &pool,
            &drop_job,
            Some("erased@acme.test"),
            2,
            2048,
        )
        .await
        .unwrap();
        assert_eq!(out_rep.scanned, 6);
        assert_eq!(out_rep.deleted, 4);
        assert!(out_rep.verified_clean);

        // Verify 0 `{}` placeholders in `nanostore_findings_outbox` (only the 2 innocent rows remain!)
        let outbox_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nanostore_findings_outbox")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(outbox_cnt, 2, "NEW-P1-04: dropped rows must be deleted, leaving 0 placeholders");
        let receipts_cnt: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM nanostore_findings_delivery_receipts")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(receipts_cnt, 4, "NEW-P1-04: dropped keyed rows must write receipts");

        // Verify `FOR SHARE` (`lock_and_verify_tenant_gdpr_generation_in_tx`) vs `FOR UPDATE`
        // (`barrier_tenant_gdpr_generation_locked`) serialization!
        let cur_gen = current_tenant_gdpr_generation(&pool, "acme").await.unwrap();
        let mut share_tx = pool.begin().await.unwrap();
        assert!(
            lock_and_verify_tenant_gdpr_generation_in_tx(&mut share_tx, "acme", cur_gen)
                .await
                .unwrap()
        );
        // Spawn a concurrent GDPR barrier bump (`FOR UPDATE`): it MUST block until `share_tx` commits!
        let pool2 = pool.clone();
        let barrier_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let barrier_done_c = std::sync::Arc::clone(&barrier_done);
        let barrier_task = tokio::spawn(async move {
            let next_gen = barrier_tenant_gdpr_generation_locked(&pool2, "acme", true)
                .await
                .unwrap();
            barrier_done_c.store(true, std::sync::atomic::Ordering::Release);
            next_gen
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert!(
            !barrier_done.load(std::sync::atomic::Ordering::Acquire),
            "P0-09: FOR UPDATE GDPR barrier must wait while signal tx holds FOR SHARE lock"
        );
        share_tx.commit().await.unwrap();
        let bumped_gen = barrier_task.await.unwrap();
        assert_eq!(bumped_gen, cur_gen + 1);

        // Now a stale `expected_gen = cur_gen` check MUST return Ok(false)!
        let mut stale_tx = pool.begin().await.unwrap();
        assert!(
            !lock_and_verify_tenant_gdpr_generation_in_tx(&mut stale_tx, "acme", cur_gen)
                .await
                .unwrap(),
            "P0-09: stale expected_gen must fail verification after GDPR barrier bump"
        );
        stale_tx.rollback().await.unwrap();
    }

    /// R2-04 (P0): Structural key exemption (`id`, `rule_id`, `tenant_id`, etc.) MUST apply ONLY
    /// at depth 0 (top-level `Tier0Signal` / `Finding` envelope). Inside `matched_event`,
    /// `evidence`, `raw`, `unmapped`, or ANY nested object (`depth >= 1`), `"id"` MUST NEVER be
    /// exempted — `"alice@example.test"` placed ONLY at `matched_event.unmapped.id` MUST be
    /// matched and scrubbed in BOTH drop and redact modes (and in live evidence scrubbing).
    #[test]
    fn astra_r3_r2_04_nested_id_inside_matched_event_unmapped_scrubbed_drop_and_redact() {
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let subject = "alice@example.test";
        let mk_rule = |mode: &str| {
            let job = NanostoreGdprJob {
                id: Uuid::now_v7(),
                request_id: Uuid::now_v7(),
                tenant_id: "default".to_string(),
                subject_sha256: subject_sha256(subject),
                subject_len: subject_len(subject),
                mode: mode.to_string(),
                attempts: 0,
                created_at: now + chrono::Duration::seconds(5),
            };
            GdprJobSubjectRule::from_job(&job, Some(subject.to_string()))
        };
        let drop_rule = mk_rule("drop_matching_rows");
        let redact_rule = mk_rule("redact_fields");

        let make_signal = || {
            serde_json::json!({
                "id": "sig-envelope-id",
                "seq": 42u64,
                "event_id": "evt-r2-04",
                "tenant_id": "default",
                "source_type": "okta",
                "class_uid": 3002u32,
                "ocsf_version": "1.10.0",
                "event_time_ms": now_ms - 5_000,
                "ingest_time_ms": now_ms - 4_000,
                "rule_id": 7u32,
                "rule_uid": "00000000-0000-0000-0000-000000000007",
                "rule_name": "Suspicious Login",
                "severity": "high",
                "matched_event": {
                    "class_uid": 3002u32,
                    "unmapped": {
                        "id": subject
                    }
                }
            })
        };

        // 1. Queued Tier-0 signal JSON: drop mode MUST match & drop!
        let mut sig_drop = make_signal();
        assert!(
            tier0_signal_json_matches_gdpr_rule(&sig_drop, &drop_rule),
            "R2-04: matched_event.unmapped.id MUST match GDPR rule"
        );
        assert_eq!(
            scrub_tier0_signal_json_for_gdpr_rule(&mut sig_drop, &drop_rule),
            GdprJsonScrubOutcome::DropRow
        );

        // 2. Queued Tier-0 signal JSON: redact mode MUST redact `matched_event.unmapped.id`
        //    while keeping depth-0 envelope intact!
        let mut sig_redact = make_signal();
        assert_eq!(
            scrub_tier0_signal_json_for_gdpr_rule(&mut sig_redact, &redact_rule),
            GdprJsonScrubOutcome::Redacted
        );
        assert!(validate_tier0_signal_envelope(&sig_redact));
        assert_eq!(
            sig_redact["matched_event"]["unmapped"]["id"],
            serde_json::json!(GDPR_REDACTED_PLACEHOLDER)
        );
        assert!(
            !sig_redact.to_string().contains(subject),
            "R2-04: redacted signal still contains subject: {sig_redact}"
        );
        assert_eq!(sig_redact["id"], serde_json::json!("sig-envelope-id"));

        // 3. Direct `matched_event.id` (depth 1) is ALSO scrubbed, never exempted!
        let mut sig_direct_id = make_signal();
        sig_direct_id["matched_event"] = serde_json::json!({
            "id": subject,
            "class_uid": 3002u32
        });
        assert_eq!(
            scrub_tier0_signal_json_for_gdpr_rule(&mut sig_direct_id, &redact_rule),
            GdprJsonScrubOutcome::Redacted
        );
        assert_eq!(
            sig_direct_id["matched_event"]["id"],
            serde_json::json!(GDPR_REDACTED_PLACEHOLDER)
        );

        // 4. Live Tier-0 signal evidence helper (`apply_gdpr_rules_to_evidence_json`) scrubs
        //    `matched_event.unmapped.id` AND `matched_event.id` in BOTH drop and redact modes!
        let mut live_drop = serde_json::json!({ "unmapped": { "id": subject } });
        assert_eq!(
            apply_gdpr_rules_to_evidence_json(&mut live_drop, now_ms - 1_000, &[drop_rule.clone()]),
            GdprJsonScrubOutcome::DropRow
        );
        let mut live_redact = serde_json::json!({ "id": subject, "unmapped": { "id": subject } });
        assert_eq!(
            apply_gdpr_rules_to_evidence_json(
                &mut live_redact,
                now_ms - 1_000,
                &[redact_rule.clone()]
            ),
            GdprJsonScrubOutcome::Redacted
        );
        assert_eq!(live_redact["id"], serde_json::json!(GDPR_REDACTED_PLACEHOLDER));
        assert_eq!(
            live_redact["unmapped"]["id"],
            serde_json::json!(GDPR_REDACTED_PLACEHOLDER)
        );

        // 5. Outbox Finding JSON (`scrub_json_value_for_gdpr_rule`): nested `evidences[0].unmapped.id`
        //    is scrubbed in drop & redact modes while top-level envelope `id` remains exempted!
        let make_finding = || {
            serde_json::json!({
                "id": "finding-envelope-id",
                "class_uid": 2004u32,
                "tenant_id": "default",
                "time": now_ms - 1_000,
                "evidences": [{ "unmapped": { "id": subject } }]
            })
        };
        let mut f_drop = make_finding();
        assert_eq!(
            scrub_json_value_for_gdpr_rule(&mut f_drop, &drop_rule),
            GdprJsonScrubOutcome::DropRow
        );
        let mut f_redact = make_finding();
        assert_eq!(
            scrub_json_value_for_gdpr_rule(&mut f_redact, &redact_rule),
            GdprJsonScrubOutcome::Redacted
        );
        assert_eq!(
            f_redact["evidences"][0]["unmapped"]["id"],
            serde_json::json!(GDPR_REDACTED_PLACEHOLDER)
        );
        assert_eq!(f_redact["id"], serde_json::json!("finding-envelope-id"));

        // 6. Depth-0 envelope routing keys (`id`, `rule_name`) remain exempted when subject
        //    appears ONLY in depth-0 metadata and NOT in any event/evidence payload.
        let mut envelope_only = serde_json::json!({
            "id": subject,
            "seq": 43u64,
            "event_id": "evt-env-only",
            "tenant_id": "default",
            "source_type": "okta",
            "class_uid": 3002u32,
            "ocsf_version": "1.10.0",
            "event_time_ms": now_ms - 5_000,
            "ingest_time_ms": now_ms - 4_000,
            "rule_id": 8u32,
            "rule_uid": "00000000-0000-0000-0000-000000000008",
            "rule_name": format!("Rule mentioning {subject}"),
            "severity": "low",
            "matched_event": { "user": { "name": "innocent" } }
        });
        assert_eq!(
            scrub_tier0_signal_json_for_gdpr_rule(&mut envelope_only, &redact_rule),
            GdprJsonScrubOutcome::Unchanged
        );
        assert_eq!(envelope_only["id"], serde_json::json!(subject));
    }

    /// NEW-P2-04 residual: Highly compressible 512 KiB JSON rows compress to ~6 KiB in PostgreSQL
    /// TOAST (`pg_column_size`), which previously bypassed the worker's page byte budget! Verify
    /// `octet_length(col::text)` bounds every page by DECODED JSON bytes across BOTH
    /// `nanostore_findings_outbox` and `nanostore_tier0_signals`, AND fails closed when a single
    /// row exceeds the hard single-row decoded byte limit.
    #[tokio::test]
    async fn astra_r3_new_p2_04_toast_compressed_512kib_decoded_byte_bound() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("gdpr").await else {
            return;
        };
        let url = test_db.url.clone();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .unwrap();

        for stmt in [
            "DROP TABLE IF EXISTS nanostore_tier0_signals CASCADE",
            "DROP TABLE IF EXISTS nanostore_findings_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_findings_delivery_receipts CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_tenant_generations CASCADE",
        ] {
            let _ = sqlx::query(stmt).execute(&pool).await;
        }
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
            CREATE TABLE nanostore_findings_outbox (
                id BIGSERIAL PRIMARY KEY,
                tenant_hdr TEXT,
                finding JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                dedup_key TEXT,
                alert_id UUID,
                delivered_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_findings_delivery_receipts (
                dedup_key TEXT PRIMARY KEY,
                alert_id UUID,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                delivered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        ensure_tenant_generations_table(&pool).await.unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let pad_512k = "A".repeat(512 * 1024);
        let subject = "erased-toast@acme.test";

        for i in 0..3i64 {
            let finding = serde_json::json!({
                "class_uid": 2004,
                "time": now_ms - 5_000,
                "evidences": [{
                    "unmapped": { "id": subject, "blob": pad_512k }
                }]
            });
            sqlx::query(
                "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id) \
                 VALUES ('acme', $1, $2, $3)",
            )
            .bind(finding)
            .bind(format!("alert:toast-{i}"))
            .bind(Uuid::now_v7())
            .execute(&pool)
            .await
            .unwrap();

            let sig = serde_json::json!({
                "seq": i + 1,
                "event_id": format!("evt-toast-{i}"),
                "tenant_id": "acme",
                "source_type": "okta",
                "class_uid": 3002u32,
                "ocsf_version": "1.10.0",
                "event_time_ms": now_ms - 5_000,
                "ingest_time_ms": now_ms - 4_000,
                "rule_id": 1u32,
                "rule_uid": "00000000-0000-0000-0000-000000000001",
                "rule_name": "Toast Test",
                "severity": "high",
                "matched_event": {
                    "unmapped": { "id": subject, "blob": pad_512k }
                }
            });
            sqlx::query(
                "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
                 VALUES ('node-1', 'b1', $1, FALSE, $2)",
            )
            .bind(i + 1)
            .bind(sig)
            .execute(&pool)
            .await
            .unwrap();
        }

        // Confirm PostgreSQL actually TOAST-compressed the 512 KiB JSON down to a few KiB on disk!
        let (toast_bytes, decoded_bytes): (i64, i64) = sqlx::query_as(
            "SELECT pg_column_size(finding)::bigint, octet_length(finding::text)::bigint \
             FROM nanostore_findings_outbox ORDER BY id ASC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            toast_bytes < 32 * 1024,
            "expected TOAST-compressed size < 32 KiB, got {toast_bytes}"
        );
        assert!(
            decoded_bytes >= 512 * 1024,
            "expected decoded JSON size >= 512 KiB, got {decoded_bytes}"
        );

        let redact_job = NanostoreGdprJob {
            id: Uuid::now_v7(),
            request_id: Uuid::now_v7(),
            tenant_id: "acme".to_string(),
            subject_sha256: subject_sha256(subject),
            subject_len: subject_len(subject),
            mode: "redact_fields".to_string(),
            attempts: 0,
            created_at: now + chrono::Duration::seconds(5),
        };

        // 1. Outbox scrub with page_limit=100, page_max_bytes=600 KiB: MUST load only 1 row per page
        //    (3 pages total) despite TOAST compression shrinking `pg_column_size` to ~6 KiB!
        let out_rep = scrub_findings_outbox_for_gdpr_job_with_page_bounds(
            &pool,
            &redact_job,
            Some(subject),
            100,
            600 * 1024,
        )
        .await
        .unwrap();
        assert_eq!(out_rep.scanned, 3);
        assert_eq!(out_rep.redacted, 3);
        assert!(out_rep.verified_clean);
        assert_eq!(
            out_rep.pages_processed, 3,
            "NEW-P2-04: 3x 512 KiB TOAST-compressed rows under 600 KiB cap MUST process 1 row/page (3 pages), got {}",
            out_rep.pages_processed
        );
        assert!(
            out_rep.max_page_decoded_bytes <= 600 * 1024,
            "decoded page bytes {} exceeded 600 KiB budget",
            out_rep.max_page_decoded_bytes
        );

        // 2. Queued Tier-0 signals scrub under identical 600 KiB decoded byte cap!
        let sig_rep = scrub_pg_tier0_signals_for_gdpr_job_with_page_bounds(
            &pool,
            &redact_job,
            Some(subject),
            100,
            600 * 1024,
        )
        .await
        .unwrap();
        assert_eq!(sig_rep.scanned, 3);
        assert_eq!(sig_rep.redacted, 3);
        assert!(sig_rep.verified_clean);
        assert_eq!(
            sig_rep.pages_processed, 3,
            "NEW-P2-04: 3x 512 KiB TOAST-compressed Tier-0 signals under 600 KiB cap MUST process 3 pages, got {}",
            sig_rep.pages_processed
        );
        assert!(sig_rep.max_page_decoded_bytes <= 600 * 1024);

        // 3. Hard single-row decoded byte limit: row exceeding `single_row_max_bytes` fails closed
        //    without loading the giant payload into Rust heap!
        let err = scrub_findings_outbox_for_gdpr_job_with_bounds(
            &pool,
            &redact_job,
            Some(subject),
            100,
            128 * 1024,
            256 * 1024,
        )
        .await
        .expect_err("oversized single row exceeding hard cap must fail closed");
        assert!(
            err.to_string().contains("exceeds single-row cap"),
            "unexpected oversized row error: {err}"
        );
    }
}

#[cfg(test)]
#[path = "nanostore_jobs_unclear_tests.rs"]
mod unclear_tests;

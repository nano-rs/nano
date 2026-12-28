// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6112: saved Add Feed wizard progress ("save and resume").
//!
//! One row per user per unfinished Add Feed wizard, in `add_feed_sessions`
//! (migration 406). Before the wizard creates a draft log source the row
//! stands alone; once it does, the row is attached to that draft
//! (`log_source_id`) and goes away with it.
//!
//! The wizard's state is an opaque JSON document the web client owns. Two
//! rules are enforced here, not trusted to the client:
//!
//! * **No secrets.** [`strip_secret_keys`] drops any object key that looks
//!   like it holds a token, password, key or credential, at any depth, before
//!   the row is written. A one-time ingest token must never be stored or shown
//!   again.
//! * **Owner only.** A row is written, read and resumed only by the user who
//!   made it. Admins list and discard rows (see the handler), never write them.
//!
//! Two tabs on the same session: last write wins. `revision` is bumped on
//! every write, and a writer that names the revision it last saw learns when
//! another tab wrote in between ([`SaveOutcome::conflict`]).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// Sessions not saved for this many days are deleted (they can hold pasted
/// log samples). Expired rows are hidden at once and removed by the jobs
/// service's hourly sweep ([`AddFeedSessionRepository::delete_expired`]).
pub const RETENTION_DAYS: i64 = 14;

/// Largest serialized `state` accepted (samples are the big part).
pub const MAX_STATE_BYTES: usize = 1024 * 1024;
/// Longest `title` kept (the list shows it).
pub const MAX_TITLE_CHARS: usize = 200;
/// Most rows one user may keep (oldest beyond this are pruned on save).
pub const MAX_SESSIONS_PER_USER: i64 = 50;
/// Most rows the admin list returns.
pub const ADMIN_LIST_LIMIT: i64 = 500;

/// The wizard steps a session can be on (the web client's stage names).
pub const STEPS: &[&str] = &["source", "details", "transport", "connect", "parse", "review"];

/// Substrings of an object key that mark it as secret-bearing. Matched on the
/// lowercased key with `_`, `-` and spaces removed, so `ingestToken`,
/// `ingest_token` and `Ingest-Token` all match.
const SECRET_KEY_MARKERS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "apikey",
    "privatekey",
    "authorization",
    "bearer",
    "cookie",
    "sessionkey",
    "accesskey",
    "clientkey",
    "signingkey",
    "pwd",
    "jwt",
    "dsn",
    "connectionstring",
    "licensekey",
    "licencekey",
];

/// True when an object key looks like it holds a secret.
pub fn is_secret_key(key: &str) -> bool {
    let folded: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' ' | '.'))
        .flat_map(char::to_lowercase)
        .collect();
    SECRET_KEY_MARKERS.iter().any(|m| folded.contains(m))
}

/// Remove every secret-looking key from `value`, at any depth, and redact
/// token-shaped text inside every string ([`redact_secret_text`]). Returns
/// the dotted paths that were removed or redacted (for logging; never their
/// values).
pub fn strip_secret_keys(value: &mut Value) -> Vec<String> {
    let mut removed = Vec::new();
    strip_into(value, "", &mut removed);
    removed
}

/// What a redacted secret is replaced with. Plain text, no quotes or
/// separators, so a JSON or key=value sample keeps its shape and still parses.
pub const REDACTED: &str = "REDACTED";

fn re(pattern: &str) -> regex::Regex {
    regex::Regex::new(pattern).expect("add feed session redaction regex")
}

/// High-confidence secret shapes, redacted wherever they appear in a string
/// (pasted samples, the parser, descriptions). Each keeps the text around it
/// untouched, so samples stay valid for parser tests.
static SECRET_VALUE_RULES: std::sync::LazyLock<Vec<(regex::Regex, &'static str)>> = std::sync::LazyLock::new(|| {
    vec![
        // nano ingest tokens (`nit_` + random), the one-time token above all.
        (re(r"\bnit_[A-Za-z0-9_-]{8,}"), "nit_REDACTED"),
        // PEM private keys.
        (
            re(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
            "REDACTED_PRIVATE_KEY",
        ),
        // JWTs.
        (re(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), "REDACTED_JWT"),
        // Authorization schemes followed by a credential.
        (re(r"(?i)\b(bearer|basic|splunk)\s+[A-Za-z0-9._~+/=-]{12,}"), "${1} REDACTED"),
        // URL userinfo with a password: scheme://user:pass@host.
        (re(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"), "${1}REDACTED@"),
        // Well-known vendor key formats.
        (re(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "REDACTED_AWS_KEY"),
        (re(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "REDACTED_GITHUB_TOKEN"),
        (re(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"), "REDACTED_GITHUB_TOKEN"),
        (re(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), "REDACTED_SLACK_TOKEN"),
        (re(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"), "REDACTED_API_KEY"),
        (re(r"\bAIza[0-9A-Za-z_-]{35}\b"), "REDACTED_API_KEY"),
    ]
});

/// `text` with high-confidence secrets redacted; everything else unchanged.
pub fn redact_secret_text(text: &str) -> std::borrow::Cow<'_, str> {
    let mut out = std::borrow::Cow::Borrowed(text);
    for (rule, replacement) in SECRET_VALUE_RULES.iter() {
        if rule.is_match(&out) {
            out = std::borrow::Cow::Owned(rule.replace_all(&out, *replacement).into_owned());
        }
    }
    out
}

/// A whole string value that looks like a bare credential: one word, long,
/// mixed letters and digits, high entropy, and not a UUID or plain hex hash
/// (hashes and ids are normal wizard and log data).
pub fn looks_like_bare_credential(text: &str) -> bool {
    let len = text.chars().count();
    if !(32..=512).contains(&len) || text.chars().any(char::is_whitespace) {
        return false;
    }
    if Uuid::parse_str(text).is_ok() || text.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    if !text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '/' | '=' | '.')) {
        return false;
    }
    let has_upper = text.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = text.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = text.chars().any(|c| c.is_ascii_digit());
    if !(has_upper && has_lower && has_digit) {
        return false;
    }
    shannon_entropy(text) >= 4.0
}

fn shannon_entropy(text: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut total = 0usize;
    for c in text.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        total += 1;
    }
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / total as f64;
            -p * p.log2()
        })
        .sum()
}

fn strip_into(value: &mut Value, path: &str, removed: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            if looks_like_bare_credential(text) {
                *text = REDACTED.to_string();
                removed.push(path.to_string());
            } else if let std::borrow::Cow::Owned(clean) = redact_secret_text(text) {
                if clean != *text {
                    *text = clean;
                    removed.push(path.to_string());
                }
            }
        }
        Value::Object(map) => {
            let secret: Vec<String> = map.keys().filter(|k| is_secret_key(k)).cloned().collect();
            for key in secret {
                map.remove(&key);
                removed.push(join_path(path, &key));
            }
            for (key, child) in map.iter_mut() {
                let child_path = join_path(path, key);
                strip_into(child, &child_path, removed);
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter_mut().enumerate() {
                let child_path = join_path(path, &i.to_string());
                strip_into(child, &child_path, removed);
            }
        }
        _ => {}
    }
}

fn join_path(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

/// Errors from the session repository.
#[derive(Debug, thiserror::Error)]
pub enum AddFeedSessionError {
    /// The input was refused (unknown step, too big, not an object, …).
    #[error("{0}")]
    Invalid(String),
    /// No such session for this caller (missing, or someone else's).
    #[error("add feed session not found")]
    NotFound,
    /// The log source the session names does not exist (deleted).
    #[error("that log source no longer exists")]
    SourceGone,
    /// The log source the session names is published (not a draft): its
    /// setup is finished, so there is nothing left to resume.
    #[error("that log source is already published")]
    SourcePublished,
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// A saved session with its full wizard state (owner view).
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct AddFeedSession {
    pub id: Uuid,
    pub user_id: Uuid,
    /// The draft log source this session is attached to, once one exists.
    #[serde(with = "crate::typeid::log_source::opt")]
    #[schema(value_type = Option<String>)]
    pub log_source_id: Option<Uuid>,
    /// The step the user was on.
    pub step: String,
    /// What the list shows (the source name the user typed, or empty).
    pub title: String,
    /// The wizard's own saved state (no secrets).
    #[schema(value_type = Object)]
    pub state: Value,
    /// Bumped on every save.
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Name of the attached log source, if any.
    pub log_source_name: Option<String>,
    /// `draft` or `active` for the attached log source, if any.
    pub log_source_lifecycle_status: Option<String>,
}

/// A saved session without its state (list view; admins see others' too).
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct AddFeedSessionSummary {
    pub id: Uuid,
    pub user_id: Uuid,
    /// Owner's display name, for the admin list.
    pub user_name: Option<String>,
    #[serde(with = "crate::typeid::log_source::opt")]
    #[schema(value_type = Option<String>)]
    pub log_source_id: Option<Uuid>,
    pub step: String,
    pub title: String,
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub log_source_name: Option<String>,
    pub log_source_lifecycle_status: Option<String>,
}

/// Body of a save.
#[derive(Debug, Clone, Deserialize, utoipa::ToSchema)]
pub struct SaveAddFeedSession {
    /// Attach to this draft log source. Once attached, a save without it keeps
    /// the attachment. A log source TypeID (`lsrc_…`) or UUID.
    #[serde(default, with = "crate::typeid::log_source::opt")]
    #[schema(value_type = Option<String>)]
    pub log_source_id: Option<Uuid>,
    /// One of `source`, `details`, `transport`, `connect`, `parse`, `review`.
    pub step: String,
    #[serde(default)]
    pub title: String,
    /// The wizard's state, a JSON object. Secret-looking keys are dropped.
    #[schema(value_type = Object)]
    pub state: Value,
    /// The revision this tab last saw. When another tab saved in between, the
    /// save still lands (last write wins) and the reply says `conflict: true`.
    #[serde(default)]
    pub base_revision: Option<i64>,
}

/// Result of a save.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct SaveOutcome {
    pub id: Uuid,
    pub revision: i64,
    pub updated_at: DateTime<Utc>,
    #[serde(with = "crate::typeid::log_source::opt")]
    #[schema(value_type = Option<String>)]
    pub log_source_id: Option<Uuid>,
    /// Another tab (or device) saved this session since `base_revision`, or
    /// discarded it. This save replaced that work.
    pub conflict: bool,
    /// Keys dropped because they looked secret (paths only, never values).
    pub stripped_keys: Vec<String>,
}

/// Validate and clean a save body. Returns the cleaned state and the paths of
/// any keys removed.
pub fn prepare_save(input: &SaveAddFeedSession) -> Result<(Value, String, Vec<String>), AddFeedSessionError> {
    if !STEPS.contains(&input.step.as_str()) {
        return Err(AddFeedSessionError::Invalid(format!("unknown step {:?}", input.step)));
    }
    if !input.state.is_object() {
        return Err(AddFeedSessionError::Invalid("state must be a JSON object".to_string()));
    }
    let mut state = input.state.clone();
    let stripped = strip_secret_keys(&mut state);
    let size = serde_json::to_vec(&state).map(|b| b.len()).unwrap_or(usize::MAX);
    if size > MAX_STATE_BYTES {
        return Err(AddFeedSessionError::Invalid(format!(
            "saved progress is too large ({size} bytes, the limit is {MAX_STATE_BYTES})"
        )));
    }
    let title: String = input.title.trim().chars().filter(|c| !c.is_control()).take(MAX_TITLE_CHARS).collect();
    Ok((state, title, stripped))
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    user_id: Uuid,
    log_source_id: Option<Uuid>,
    step: String,
    title: String,
    state: Value,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    log_source_name: Option<String>,
    log_source_lifecycle_status: Option<String>,
}

impl From<SessionRow> for AddFeedSession {
    fn from(r: SessionRow) -> Self {
        Self {
            id: r.id,
            user_id: r.user_id,
            log_source_id: r.log_source_id,
            step: r.step,
            title: r.title,
            state: r.state,
            revision: r.revision,
            created_at: r.created_at,
            updated_at: r.updated_at,
            log_source_name: r.log_source_name,
            log_source_lifecycle_status: r.log_source_lifecycle_status,
        }
    }
}

#[derive(sqlx::FromRow)]
struct SummaryRow {
    id: Uuid,
    user_id: Uuid,
    user_name: Option<String>,
    log_source_id: Option<Uuid>,
    step: String,
    title: String,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    log_source_name: Option<String>,
    log_source_lifecycle_status: Option<String>,
}

impl From<SummaryRow> for AddFeedSessionSummary {
    fn from(r: SummaryRow) -> Self {
        Self {
            id: r.id,
            user_id: r.user_id,
            user_name: r.user_name,
            log_source_id: r.log_source_id,
            step: r.step,
            title: r.title,
            revision: r.revision,
            created_at: r.created_at,
            updated_at: r.updated_at,
            log_source_name: r.log_source_name,
            log_source_lifecycle_status: r.log_source_lifecycle_status,
        }
    }
}

const SUMMARY_SELECT: &str = "SELECT s.id, s.user_id, u.name::text AS user_name, s.log_source_id, s.step, s.title,
        s.revision, s.created_at, s.updated_at,
        l.name::text AS log_source_name, l.lifecycle_status::text AS log_source_lifecycle_status
   FROM add_feed_sessions s
   LEFT JOIN users u ON u.id = s.user_id
   LEFT JOIN log_sources l ON l.id = s.log_source_id";

/// PostgreSQL-backed store for saved Add Feed sessions.
#[derive(Debug, Clone)]
pub struct AddFeedSessionRepository {
    pool: PgPool,
}

impl AddFeedSessionRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The caller's own sessions, newest first, optionally only the one(s)
    /// attached to `log_source_id`.
    pub async fn list_for_user(
        &self,
        user_id: Uuid,
        log_source_id: Option<Uuid>,
    ) -> Result<Vec<AddFeedSessionSummary>, AddFeedSessionError> {
        let sql = format!(
            "{SUMMARY_SELECT}
             WHERE s.user_id = $1 AND ($2::uuid IS NULL OR s.log_source_id = $2)
               AND s.updated_at > now() - make_interval(days => {RETENTION_DAYS})
             ORDER BY s.updated_at DESC
             LIMIT {MAX_SESSIONS_PER_USER}"
        );
        let rows: Vec<SummaryRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(user_id)
            .bind(log_source_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Every user's sessions, newest first (admin view, no state).
    pub async fn list_all(&self) -> Result<Vec<AddFeedSessionSummary>, AddFeedSessionError> {
        let sql = format!(
            "{SUMMARY_SELECT}
             WHERE s.updated_at > now() - make_interval(days => {RETENTION_DAYS})
             ORDER BY s.updated_at DESC LIMIT {ADMIN_LIST_LIMIT}"
        );
        let rows: Vec<SummaryRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql)).fetch_all(&self.pool).await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// One session with its state, only for its owner.
    pub async fn get_own(&self, id: Uuid, user_id: Uuid) -> Result<AddFeedSession, AddFeedSessionError> {
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT s.id, s.user_id, s.log_source_id, s.step, s.title, s.state, s.revision,
                    s.created_at, s.updated_at,
                    l.name::text AS log_source_name, l.lifecycle_status::text AS log_source_lifecycle_status
               FROM add_feed_sessions s
               LEFT JOIN log_sources l ON l.id = s.log_source_id
              WHERE s.id = $1 AND s.user_id = $2
                AND s.updated_at > now() - make_interval(days => $3::int)",
        )
        .bind(id)
        .bind(user_id)
        .bind(RETENTION_DAYS as i32)
        .fetch_optional(&self.pool)
        .await?;
        row.map(Into::into).ok_or(AddFeedSessionError::NotFound)
    }

    /// Delete sessions not saved for [`RETENTION_DAYS`] days. Returns how many.
    pub async fn delete_expired(&self) -> Result<u64, AddFeedSessionError> {
        let done = sqlx::query("DELETE FROM add_feed_sessions WHERE updated_at < now() - make_interval(days => $1::int)")
            .bind(RETENTION_DAYS as i32)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }

    /// Create or replace the caller's session `id`.
    ///
    /// Refused with [`AddFeedSessionError::NotFound`] when `id` belongs to
    /// another user (never overwritten, never revealed). Attaching to a draft
    /// drops the caller's other sessions on that same draft, so one draft has
    /// at most one saved session per user.
    pub async fn save(
        &self,
        id: Uuid,
        user_id: Uuid,
        input: &SaveAddFeedSession,
    ) -> Result<SaveOutcome, AddFeedSessionError> {
        let (state, title, stripped_keys) = prepare_save(input)?;
        let mut tx = self.pool.begin().await?;
        let row: Option<(i64, DateTime<Utc>, Option<Uuid>, bool)> = sqlx::query_as(
            "INSERT INTO add_feed_sessions (id, user_id, log_source_id, step, title, state)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (id) DO UPDATE SET
                 log_source_id = COALESCE(EXCLUDED.log_source_id, add_feed_sessions.log_source_id),
                 step = EXCLUDED.step,
                 title = EXCLUDED.title,
                 state = EXCLUDED.state,
                 revision = add_feed_sessions.revision + 1,
                 updated_at = now()
             WHERE add_feed_sessions.user_id = EXCLUDED.user_id
             RETURNING revision, updated_at, log_source_id, (xmax = 0) AS inserted",
        )
        .bind(id)
        .bind(user_id)
        .bind(input.log_source_id)
        .bind(&input.step)
        .bind(&title)
        .bind(&state)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.code().as_deref() == Some("23503") => {
                AddFeedSessionError::SourceGone
            }
            _ => AddFeedSessionError::Database(e),
        })?;
        let Some((revision, updated_at, log_source_id, inserted)) = row else {
            // The id exists and is someone else's.
            return Err(AddFeedSessionError::NotFound);
        };
        if let Some(source) = log_source_id {
            // Saved progress is for drafts only. A published source has no
            // setup left; dropping `tx` rolls the write back.
            let status: Option<String> =
                sqlx::query_scalar("SELECT lifecycle_status::text FROM log_sources WHERE id = $1 FOR SHARE")
                    .bind(source)
                    .fetch_optional(&mut *tx)
                    .await?;
            match status.as_deref() {
                None => return Err(AddFeedSessionError::SourceGone),
                Some("draft") => {}
                Some(_) => return Err(AddFeedSessionError::SourcePublished),
            }
            sqlx::query("DELETE FROM add_feed_sessions WHERE user_id = $1 AND log_source_id = $2 AND id <> $3")
                .bind(user_id)
                .bind(source)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        // Keep one user's pile bounded: drop the oldest beyond the cap.
        sqlx::query(
            "DELETE FROM add_feed_sessions WHERE id IN (
                 SELECT id FROM add_feed_sessions WHERE user_id = $1
                  ORDER BY updated_at DESC OFFSET $2)",
        )
        .bind(user_id)
        .bind(MAX_SESSIONS_PER_USER)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let conflict = match input.base_revision {
            None => false,
            // The row was gone (discarded elsewhere) and this save recreated it.
            Some(_) if inserted => true,
            Some(base) => base != revision - 1,
        };
        Ok(SaveOutcome { id, revision, updated_at, log_source_id, conflict, stripped_keys })
    }

    /// Delete a session. `any_owner` lets an admin discard someone else's.
    /// Returns the deleted row's summary, or `NotFound`.
    pub async fn delete(
        &self,
        id: Uuid,
        user_id: Uuid,
        any_owner: bool,
    ) -> Result<AddFeedSessionSummary, AddFeedSessionError> {
        let sql = format!(
            "WITH gone AS (
                 DELETE FROM add_feed_sessions WHERE id = $1 AND (user_id = $2 OR $3)
                 RETURNING *)
             {}",
            SUMMARY_SELECT.replace("FROM add_feed_sessions s", "FROM gone s")
        );
        let row: Option<SummaryRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(user_id)
            .bind(any_owner)
            .fetch_optional(&self.pool)
            .await?;
        row.map(Into::into).ok_or(AddFeedSessionError::NotFound)
    }

    /// NAN-6208: Clear any superseded Add Feed wizard sessions once Etch auto-heal
    /// activates or publishes a parser for `log_source_id`.
    ///
    /// Removes rows directly attached to `log_source_id` as well as abandoned early-step
    /// sessions (`log_source_id IS NULL`) that have been idle for at least 15 minutes
    /// (`updated_at < NOW() - INTERVAL '15 minutes'`) whose `title` matches one of
    /// `fallback_titles` (case-insensitive exact match on source name / route key, e.g.
    /// `github_webhook`) so live operator wizard sessions are never deleted mid-edit.
    pub async fn delete_for_log_source(
        &self,
        log_source_id: Uuid,
        fallback_titles: &[String],
    ) -> Result<u64, AddFeedSessionError> {
        let normalized_titles: Vec<String> = fallback_titles
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let done = if normalized_titles.is_empty() {
            sqlx::query(DELETE_FOR_LOG_SOURCE_ONLY_SQL)
                .bind(log_source_id)
                .execute(&self.pool)
                .await?
        } else {
            sqlx::query(DELETE_FOR_LOG_SOURCE_WITH_TITLES_SQL)
                .bind(log_source_id)
                .bind(&normalized_titles)
                .execute(&self.pool)
                .await?
        };
        Ok(done.rows_affected())
    }
}

const DELETE_FOR_LOG_SOURCE_ONLY_SQL: &str =
    "DELETE FROM add_feed_sessions WHERE log_source_id = $1";

const DELETE_FOR_LOG_SOURCE_WITH_TITLES_SQL: &str =
    "DELETE FROM add_feed_sessions
     WHERE log_source_id = $1
        OR (log_source_id IS NULL
            AND updated_at < NOW() - INTERVAL '15 minutes'
            AND lower(btrim(title)) = ANY($2::text[]))";

#[cfg(test)]
#[path = "add_feed_sessions_tests.rs"]
mod tests;

// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL slow-query warning configuration (`NANO_PG_SLOW_QUERY_WARN_MS`) and optional
//! `pg_stat_statements` headroom probe helper.
//!
//! Designed so slow PG joins and missing-index regressions surface weeks before approaching
//! the 20-second console query budget:
//! 1. Configures `sqlx::postgres::PgConnectOptions::log_slow_statements` on every pool created
//!    via [`super::Database::new`], [`super::DualPool::new`],
//!    [`super::DualPool::new_without_clickhouse`], and [`super::DualPool::new_lazy_standalone`]
//!    using `NANO_PG_SLOW_QUERY_WARN_MS` (default `2000ms`, `0` disables, positive values clamped
//!    `50ms..=300_000ms`), explicitly replacing `sqlx`'s built-in `1000ms` `INFO` threshold so
//!    pool logging and headroom probing share one consistent threshold.
//! 2. Provides [`probe_pg_stat_statements_headroom`] (and [`probe_pg_stat_statements_headroom_default`]),
//!    which queries `pg_stat_statements` scoped strictly to `current_database()`, computes
//!    per-`queryid` **delta** call/latency averages across consecutive probes (so historical
//!    one-time `max_exec_time` spikes never latch alerts forever), enforces a 15-minute warning
//!    log cooldown, and gracefully returns [`PgSlowQueryProbeStatus::ExtensionUnavailable`] or
//!    [`PgSlowQueryProbeStatus::PermissionDenied`] when the extension is absent, not preloaded,
//!    older than PG 13 (`42703`), or inaccessible.
//! 3. Sanitizes SQL previews via [`sanitize_query_preview`] using PostgreSQL's lexical rules
//!    (`standard_conforming_strings = on`, `E'...'` escape strings, double-quoted identifiers,
//!    dollar-quoted strings, nested comments, and bare numeric literals) so secrets or PII never
//!    leak into structured logs or telemetry.

use serde::{Deserialize, Serialize};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, PgPool};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Environment variable configuring the PostgreSQL slow-query warning threshold in milliseconds.
/// Defaults to [`DEFAULT_PG_SLOW_QUERY_WARN_MS`] (`2000ms`); set to `0` to disable.
pub const PG_SLOW_QUERY_WARN_MS_ENV: &str = "NANO_PG_SLOW_QUERY_WARN_MS";

/// Default slow-query warning threshold (`2000ms` = 10% of the 20s console timeout budget).
pub const DEFAULT_PG_SLOW_QUERY_WARN_MS: u64 = 2_000;

/// Minimum positive slow-query warning threshold (`50ms`) to prevent log storms from misconfiguration.
pub const MIN_PG_SLOW_QUERY_WARN_MS: u64 = 50;

/// Maximum positive slow-query warning threshold (`300_000ms` = 5 minutes).
pub const MAX_PG_SLOW_QUERY_WARN_MS: u64 = 300_000;

/// Default statement timeout / console latency budget (`20_000ms` = 20s) used to compute
/// headroom utilization percentage in [`PgSlowQueryHeadroomReport`].
pub const DEFAULT_PG_STATEMENT_BUDGET_MS: u64 = 20_000;

/// Default maximum slow statements returned by [`probe_pg_stat_statements_headroom`].
pub const DEFAULT_SLOW_QUERY_PROBE_LIMIT: usize = 10;

/// Maximum characters emitted in [`PgSlowQueryEntry::query_preview`].
pub const DEFAULT_QUERY_PREVIEW_MAX_CHARS: usize = 200;

/// Default cooldown between structured `tracing::warn!` slow-query headroom logs (`15m`).
/// Prometheus gauges still update on every probe (including recovering cleanly to `0`).
pub const DEFAULT_SLOW_QUERY_WARN_COOLDOWN: Duration = Duration::from_secs(900);

/// Hard upper bound on per-`queryid` baselines retained in [`PgStatDeltaTracker`] so memory
/// remains strictly `O(1)` across long-running processes.
const MAX_TRACKED_QUERY_IDS: usize = 4_096;

static GLOBAL_PG_STAT_DELTA_TRACKER: LazyLock<Mutex<PgStatDeltaTracker>> =
    LazyLock::new(|| Mutex::new(PgStatDeltaTracker::new()));

/// Parse [`PG_SLOW_QUERY_WARN_MS_ENV`].
///
/// - `None`, empty, or unparseable -> `Some(Duration::from_millis(2000))`
/// - `"0"` -> `None` (explicitly disables slow-query warning logging)
/// - Positive integer -> `Some(Duration::from_millis(v.clamp(50, 300_000)))`
pub fn parse_slow_query_warn_threshold(raw: Option<&str>) -> Option<Duration> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Some(Duration::from_millis(DEFAULT_PG_SLOW_QUERY_WARN_MS)),
        Some(s) => match s.parse::<u64>() {
            Ok(0) => None,
            Ok(ms) => Some(Duration::from_millis(
                ms.clamp(MIN_PG_SLOW_QUERY_WARN_MS, MAX_PG_SLOW_QUERY_WARN_MS),
            )),
            Err(_) => Some(Duration::from_millis(DEFAULT_PG_SLOW_QUERY_WARN_MS)),
        },
    }
}

/// Resolve the configured PostgreSQL slow-query warning threshold from
/// [`PG_SLOW_QUERY_WARN_MS_ENV`] (default `2000ms`).
pub fn configured_slow_query_warn_threshold() -> Option<Duration> {
    parse_slow_query_warn_threshold(std::env::var(PG_SLOW_QUERY_WARN_MS_ENV).ok().as_deref())
}

/// Apply the configured slow-query warning threshold to `PgConnectOptions`.
///
/// Explicitly replaces `sqlx`'s default `1000ms` `INFO` slow-statement log setting with `WARN`
/// at `NANO_PG_SLOW_QUERY_WARN_MS` (default `2000ms`, or `Off` when configured to `0`) so pool
/// slow-query logging and `pg_stat_statements` headroom probes enforce one unified threshold.
pub fn apply_slow_query_logging(
    opts: PgConnectOptions,
    warn_threshold: Option<Duration>,
) -> PgConnectOptions {
    match warn_threshold {
        Some(threshold) => opts.log_slow_statements(tracing::log::LevelFilter::Warn, threshold),
        None => opts.log_slow_statements(tracing::log::LevelFilter::Off, Duration::ZERO),
    }
}

/// Parse a PostgreSQL URL into [`PgConnectOptions`] with [`PG_SLOW_QUERY_WARN_MS_ENV`] slow-query
/// warning logging pre-applied.
pub fn pg_connect_options_from_url(url: &str) -> Result<PgConnectOptions, sqlx::Error> {
    let opts = PgConnectOptions::from_str(url)?;
    Ok(apply_slow_query_logging(
        opts,
        configured_slow_query_warn_threshold(),
    ))
}

/// Availability state of the optional `pg_stat_statements` headroom probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PgSlowQueryProbeStatus {
    /// `pg_stat_statements` is installed, preloaded, and readable.
    Available,
    /// Extension is not installed, not loaded via `shared_preload_libraries`, or predates PG 13
    /// column names (`mean_exec_time`/`max_exec_time`).
    ExtensionUnavailable,
    /// Database role lacks privileges to read `pg_stat_statements`.
    PermissionDenied,
}

/// Raw statement timing row fetched from `pg_stat_statements` (PG 13+/16+ columns).
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct PgStatStatementRow {
    pub query_id: String,
    pub query: String,
    pub calls: i64,
    pub mean_exec_time_ms: f64,
    pub max_exec_time_ms: f64,
    pub total_exec_time_ms: f64,
    pub rows: i64,
}

/// Sanitized slow-query summary entry returned by [`PgSlowQueryHeadroomReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PgSlowQueryEntry {
    pub query_id: String,
    pub query_preview: String,
    pub calls: i64,
    /// Calls observed since the previous probe (or cumulative `calls` on initial observation /
    /// after `pg_stat_statements_reset()`).
    pub delta_calls: i64,
    /// Per-call mean latency (ms) over `delta_calls` since the previous probe (`None` on initial
    /// observation or after stats reset, where `mean_exec_time_ms` is used instead).
    pub delta_mean_exec_time_ms: Option<f64>,
    pub mean_exec_time_ms: f64,
    /// Historical maximum single-call latency (diagnostic metadata; never latches alerts alone).
    pub max_exec_time_ms: f64,
    pub total_exec_time_ms: f64,
    pub rows: i64,
    /// Percentage of `statement_budget_ms` consumed by the active mean latency
    /// (`delta_mean_exec_time_ms.unwrap_or(mean_exec_time_ms) / statement_budget_ms * 100`).
    pub budget_utilization_pct: f64,
}

/// Headroom report over PostgreSQL slow queries from `pg_stat_statements`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PgSlowQueryHeadroomReport {
    pub status: PgSlowQueryProbeStatus,
    pub warn_threshold_ms: u64,
    pub statement_budget_ms: u64,
    pub total_slow_queries: usize,
    pub worst_mean_ms: f64,
    pub worst_max_ms: f64,
    pub worst_budget_utilization_pct: f64,
    pub slow_queries: Vec<PgSlowQueryEntry>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct PgStatBaseline {
    calls: i64,
    total_exec_time_ms: f64,
}

/// Stateful per-`query_id` delta tracker and log cooldown guard for periodic `pg_stat_statements`
/// headroom probes.
///
/// Eliminates false-positive latching from cumulative `pg_stat_statements` counters:
/// - On first observation of a `query_id` (or after `pg_stat_statements_reset()`, detected via
///   `calls < prev.calls`), evaluates cumulative `mean_exec_time_ms >= warn_threshold_ms` (never
///   latching on a one-time historical `max_exec_time_ms` outlier).
/// - On subsequent probes, requires `delta_calls > 0` and evaluates
///   `delta_mean_ms = delta_total_exec_time_ms / delta_calls >= warn_threshold_ms`, so fixed or
///   idle queries immediately clear on the next probe cycle.
#[derive(Debug, Default)]
pub struct PgStatDeltaTracker {
    baselines: HashMap<String, PgStatBaseline>,
    last_warn_at: Option<Instant>,
}

impl PgStatDeltaTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluate a batch of `pg_stat_statements` rows against prior baselines, updating tracked
    /// baselines and returning a bounded, sanitized [`PgSlowQueryHeadroomReport`].
    pub fn evaluate_rows(
        &mut self,
        rows: Vec<PgStatStatementRow>,
        warn_threshold_ms: u64,
        statement_budget_ms: u64,
        limit: usize,
    ) -> PgSlowQueryHeadroomReport {
        let warn_f = warn_threshold_ms.max(1) as f64;
        let budget_ms = statement_budget_ms.max(1);
        let budget_f = budget_ms as f64;
        let cap = limit.clamp(1, 50);

        // Aggregate rows sharing the same `query_id` (e.g. multiple `userid` or `toplevel` rows
        // in `pg_stat_statements`) BEFORE diffing against baselines so two rows for the same
        // `query_id` can never oscillate against each other and falsely report idle queries.
        let mut aggregated: HashMap<String, PgStatStatementRow> = HashMap::with_capacity(rows.len());
        for r in rows {
            if !r.mean_exec_time_ms.is_finite()
                || !r.max_exec_time_ms.is_finite()
                || !r.total_exec_time_ms.is_finite()
            {
                continue;
            }
            let calls = r.calls.max(0);
            let max_ms = r.max_exec_time_ms.max(0.0);
            let total_ms = r.total_exec_time_ms.max(0.0);
            let row_cnt = r.rows.max(0);
            aggregated
                .entry(r.query_id.clone())
                .and_modify(|acc| {
                    acc.calls = acc.calls.saturating_add(calls);
                    acc.total_exec_time_ms += total_ms;
                    acc.max_exec_time_ms = acc.max_exec_time_ms.max(max_ms);
                    acc.rows = acc.rows.saturating_add(row_cnt);
                    acc.mean_exec_time_ms = if acc.calls > 0 {
                        acc.total_exec_time_ms / (acc.calls as f64)
                    } else {
                        0.0
                    };
                })
                .or_insert_with(|| PgStatStatementRow {
                    query_id: r.query_id,
                    query: r.query,
                    calls,
                    mean_exec_time_ms: r.mean_exec_time_ms.max(0.0),
                    max_exec_time_ms: max_ms,
                    total_exec_time_ms: total_ms,
                    rows: row_cnt,
                });
        }

        let seen_ids: HashSet<String> = aggregated.keys().cloned().collect();
        if self.baselines.len().saturating_add(seen_ids.len()) > MAX_TRACKED_QUERY_IDS {
            self.baselines.retain(|k, _| seen_ids.contains(k));
            if self.baselines.len() >= MAX_TRACKED_QUERY_IDS {
                self.baselines.clear();
            }
        }

        let mut slow: Vec<(f64, PgSlowQueryEntry)> = Vec::new();
        for r in aggregated.into_values() {
            let calls = r.calls.max(0);
            let mean_ms = r.mean_exec_time_ms.max(0.0);
            let max_ms = r.max_exec_time_ms.max(0.0);
            let total_ms = r.total_exec_time_ms.max(0.0);

            let prev = self.baselines.get(&r.query_id).copied();
            if self.baselines.len() < MAX_TRACKED_QUERY_IDS
                || self.baselines.contains_key(&r.query_id)
            {
                self.baselines.insert(
                    r.query_id.clone(),
                    PgStatBaseline {
                        calls,
                        total_exec_time_ms: total_ms,
                    },
                );
            }

            let (effective_mean_ms, delta_calls, delta_mean_exec_time_ms) = match prev {
                Some(p) if calls >= p.calls && total_ms + 1e-6 >= p.total_exec_time_ms => {
                    let dc = calls - p.calls;
                    if dc <= 0 {
                        // Zero new executions since the last probe: cannot latch on historical data.
                        continue;
                    }
                    let d_total = (total_ms - p.total_exec_time_ms).max(0.0);
                    let d_mean = d_total / (dc as f64);
                    (d_mean, dc, Some(d_mean))
                }
                // Initial observation OR `pg_stat_statements_reset()` (`calls < p.calls`).
                _ => (mean_ms, calls, None),
            };

            if !effective_mean_ms.is_finite() || effective_mean_ms < warn_f {
                continue;
            }

            let entry = PgSlowQueryEntry {
                query_id: r.query_id,
                query_preview: sanitize_query_preview(&r.query, DEFAULT_QUERY_PREVIEW_MAX_CHARS),
                calls,
                delta_calls,
                delta_mean_exec_time_ms,
                mean_exec_time_ms: mean_ms,
                max_exec_time_ms: max_ms,
                total_exec_time_ms: total_ms,
                rows: r.rows.max(0),
                budget_utilization_pct: (effective_mean_ms / budget_f) * 100.0,
            };
            slow.push((effective_mean_ms, entry));
        }

        slow.sort_by(|(eff_a, a), (eff_b, b)| {
            eff_b
                .total_cmp(eff_a)
                .then_with(|| b.mean_exec_time_ms.total_cmp(&a.mean_exec_time_ms))
                .then_with(|| b.max_exec_time_ms.total_cmp(&a.max_exec_time_ms))
                .then_with(|| b.calls.cmp(&a.calls))
        });

        let total_slow_queries = slow.len();
        slow.truncate(cap);

        let worst_mean_ms = slow.iter().map(|(eff, _)| *eff).fold(0.0_f64, f64::max);
        let worst_max_ms = slow
            .iter()
            .map(|(_, e)| e.max_exec_time_ms)
            .fold(0.0_f64, f64::max);
        let worst_budget_utilization_pct = (worst_mean_ms / budget_f) * 100.0;
        let slow_queries: Vec<PgSlowQueryEntry> = slow.into_iter().map(|(_, e)| e).collect();

        PgSlowQueryHeadroomReport {
            status: PgSlowQueryProbeStatus::Available,
            warn_threshold_ms,
            statement_budget_ms: budget_ms,
            total_slow_queries,
            worst_mean_ms,
            worst_max_ms,
            worst_budget_utilization_pct,
            slow_queries,
            detail: None,
        }
    }

    /// Return `true` iff at least `cooldown` has elapsed since the previous emitted warn log
    /// (recording `now` when returning `true`).
    pub fn should_emit_warn_log(&mut self, now: Instant, cooldown: Duration) -> bool {
        match self.last_warn_at {
            None => {
                self.last_warn_at = Some(now);
                true
            }
            Some(prev) if now.saturating_duration_since(prev) >= cooldown => {
                self.last_warn_at = Some(now);
                true
            }
            Some(_) => false,
        }
    }

    /// Number of tracked per-`query_id` baselines currently retained.
    pub fn tracked_query_count(&self) -> usize {
        self.baselines.len()
    }
}

/// Collapse whitespace, scrub PostgreSQL string/escape/dollar-quoted/numeric literals and SQL
/// comments, and truncate SQL to `max_chars` so credentials, tokens, or PII can never leak into
/// slow-query logs or telemetry.
///
/// Strictly follows PostgreSQL `standard_conforming_strings = on` lexical rules:
/// - Ordinary `'...'`: ONLY doubled `''` escapes a quote (backslashes like `'C:\'` NEVER escape
///   the closing quote).
/// - Escape strings `E'...'` / `e'...'` (when not preceded by an identifier character): handles
///   `\` escapes and `''`.
/// - Double-quoted identifiers `"..."` (with `""` escapes): copied verbatim without toggling
///   string literal parsing.
/// - Dollar-quoted strings `$$...$$` / `$tag$...$tag$`: replaced with `$$***$$`.
/// - Line (`-- ...`) and nested block (`/* ... */`) comments: stripped.
/// - Positional bind parameters (`$1`, `$2`): preserved verbatim.
/// - Bare numeric literals (integers, decimals, scientific notation, `0x`/`0b`/`0o`): replaced
///   with `?`.
pub fn sanitize_query_preview(raw: &str, max_chars: usize) -> String {
    let mut scrubbed = String::with_capacity(raw.len().min(max_chars.saturating_mul(2) + 16));
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut prev_ws = true;
    let mut prev_is_ident_char = false;

    while i < bytes.len() {
        let b = bytes[i];

        // 1. Strip SQL line comments (`-- ...`).
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if !prev_ws {
                scrubbed.push(' ');
                prev_ws = true;
            }
            prev_is_ident_char = false;
            continue;
        }

        // 2. Strip SQL block comments (`/* ... */`, supporting PostgreSQL nested block comments).
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if !prev_ws {
                scrubbed.push(' ');
                prev_ws = true;
            }
            prev_is_ident_char = false;
            continue;
        }

        // 3. Copy double-quoted identifiers (`"..."`, supporting `""` escapes) verbatim without
        //    flipping single-quote or numeric literal state. A closed quoted identifier is a
        //    complete token, so an immediately following `E'...'` (e.g. `"a"E'x\' SECRET'`) is
        //    lexed by PostgreSQL as an escape string (`prev_is_ident_char = false`).
        if b == b'"' {
            scrubbed.push('"');
            prev_ws = false;
            prev_is_ident_char = false;
            i += 1;
            while i < bytes.len() {
                let ch = raw[i..].chars().next().unwrap();
                let ch_len = ch.len_utf8();
                scrubbed.push(ch);
                i += ch_len;
                if ch == '"' {
                    if i < bytes.len() && bytes[i] == b'"' {
                        scrubbed.push('"');
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            continue;
        }

        // 4. Handle PostgreSQL escape string literals (`E'...'` / `e'...'`), which DO honor `\`
        //    escapes as well as `''`, ONLY when not immediately following an identifier character.
        if !prev_is_ident_char
            && (b == b'E' || b == b'e')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'\''
        {
            scrubbed.push_str("'***'");
            prev_ws = false;
            prev_is_ident_char = false;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let next_ch = raw[i + 1..].chars().next().unwrap();
                    i += 1 + next_ch.len_utf8();
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        // 5. Handle standard single-quoted SQL literals (`'...'`) under PostgreSQL
        //    `standard_conforming_strings = on`: ONLY `''` escapes a quote, NEVER `\'`.
        if b == b'\'' {
            scrubbed.push_str("'***'");
            prev_ws = false;
            prev_is_ident_char = false;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        // 6. Handle positional bind parameters (`$1`, `$2`) verbatim and PostgreSQL dollar-quoted
        //    strings (`$$...$$` or `$tag$...$tag$`). A positional bind is a complete token, so
        //    reset `prev_is_ident_char = false` to allow an abutting `E'...'` (`$1E'...'`).
        if b == b'$' && !prev_is_ident_char {
            if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                scrubbed.push('$');
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    scrubbed.push(bytes[i] as char);
                    i += 1;
                }
                prev_ws = false;
                prev_is_ident_char = false;
                continue;
            }
            if let Some((_tag_len, close_end)) = match_dollar_quoted_literal(&raw[i..]) {
                scrubbed.push_str("$$***$$");
                prev_ws = false;
                prev_is_ident_char = false;
                i += close_end;
                continue;
            }
        }

        // 7. Scrub bare numeric literals (`12345`, `3.14`, `.5`, `1e-5`, `0xdeadbeef`) to `?`
        //    when not part of an identifier or positional bind parameter.
        if !prev_is_ident_char
            && (b.is_ascii_digit()
                || (b == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()))
        {
            if let Some(num_len) = match_sql_numeric_literal(&bytes[i..]) {
                scrubbed.push('?');
                prev_ws = false;
                prev_is_ident_char = false;
                i += num_len;
                continue;
            }
        }

        // 8. Decode next UTF-8 char safely.
        let ch = raw[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if ch.is_whitespace() {
            if !prev_ws {
                scrubbed.push(' ');
                prev_ws = true;
            }
            prev_is_ident_char = false;
        } else {
            scrubbed.push(ch);
            prev_ws = false;
            prev_is_ident_char = ch.is_alphanumeric() || ch == '_' || ch == '$';
        }
        i += ch_len;
    }

    let trimmed = scrubbed.trim();
    let max_c = max_chars.max(8);
    if trimmed.chars().count() <= max_c {
        return trimmed.to_string();
    }
    let keep = max_c.saturating_sub(3);
    let prefix: String = trimmed.chars().take(keep).collect();
    format!("{prefix}...")
}

fn is_ascii_ident_tail(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Match a bare PostgreSQL numeric literal at the start of `bytes` (hex `0x...`, binary `0b...`,
/// octal `0o...`, decimal integer/float, optional scientific exponent, PG 16 `_` digit separators).
fn match_sql_numeric_literal(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut j: usize;
    if bytes[0] == b'0' && bytes.len() >= 3 {
        match bytes[1] {
            b'x' | b'X' if bytes[2].is_ascii_hexdigit() => {
                j = 3;
                while j < bytes.len() && (bytes[j].is_ascii_hexdigit() || bytes[j] == b'_') {
                    j += 1;
                }
                return if j < bytes.len() && is_ascii_ident_tail(bytes[j]) {
                    None
                } else {
                    Some(j)
                };
            }
            b'b' | b'B' if matches!(bytes[2], b'0' | b'1') => {
                j = 3;
                while j < bytes.len() && matches!(bytes[j], b'0' | b'1' | b'_') {
                    j += 1;
                }
                return if j < bytes.len() && is_ascii_ident_tail(bytes[j]) {
                    None
                } else {
                    Some(j)
                };
            }
            b'o' | b'O' if matches!(bytes[2], b'0'..=b'7') => {
                j = 3;
                while j < bytes.len() && matches!(bytes[j], b'0'..=b'7' | b'_') {
                    j += 1;
                }
                return if j < bytes.len() && is_ascii_ident_tail(bytes[j]) {
                    None
                } else {
                    Some(j)
                };
            }
            _ => {}
        }
    }

    if bytes[0] == b'.' {
        if bytes.len() < 2 || !bytes[1].is_ascii_digit() {
            return None;
        }
        j = 2;
        while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'_') {
            j += 1;
        }
    } else if bytes[0].is_ascii_digit() {
        j = 1;
        while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'_') {
            j += 1;
        }
        // Decimal point (avoid swallowing `..` range tokens).
        if j < bytes.len() && bytes[j] == b'.' && !(j + 1 < bytes.len() && bytes[j + 1] == b'.') {
            j += 1;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'_') {
                j += 1;
            }
        }
    } else {
        return None;
    }

    // Optional scientific notation exponent (`e+10`, `E-3`, `e5`).
    if j < bytes.len() && matches!(bytes[j], b'e' | b'E') {
        let mut exp_i = j + 1;
        if exp_i < bytes.len() && matches!(bytes[exp_i], b'+' | b'-') {
            exp_i += 1;
        }
        if exp_i < bytes.len() && bytes[exp_i].is_ascii_digit() {
            exp_i += 1;
            while exp_i < bytes.len() && (bytes[exp_i].is_ascii_digit() || bytes[exp_i] == b'_') {
                exp_i += 1;
            }
            j = exp_i;
        }
    }

    if j < bytes.len() && is_ascii_ident_tail(bytes[j]) {
        return None;
    }
    Some(j)
}

/// If `s` starts with a PostgreSQL dollar-quoted literal (`$$...$$` or `$tag$...$tag$`, including
/// non-ASCII UTF-8 tag characters per PG `scan.l` `dolq_start`/`dolq_cont`), return
/// `(tag_len, byte_len_including_closing_tag)`. Never matches numeric placeholders like `$1`.
fn match_dollar_quoted_literal(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'$' {
        return None;
    }
    let j: usize;
    if bytes[1] == b'$' {
        j = 2;
    } else {
        let mut chars = s[1..].char_indices();
        let (_, first) = chars.next()?;
        if !(first.is_ascii_alphabetic() || first == '_' || !first.is_ascii()) {
            return None;
        }
        let mut close_idx: Option<usize> = None;
        for (rel_idx, ch) in chars {
            if ch == '$' {
                close_idx = Some(1 + rel_idx + 1);
                break;
            }
            if !(ch.is_ascii_alphanumeric() || ch == '_' || !ch.is_ascii()) {
                return None;
            }
        }
        j = close_idx?;
    }
    let tag = &s[..j];
    let rest = &s[j..];
    match rest.find(tag) {
        Some(pos) => Some((j, j + pos + j)),
        // Unterminated dollar-quoted literal in truncated `pg_stat_statements.query`: scrub tail.
        None => Some((j, s.len())),
    }
}

/// Classify a PostgreSQL SQLSTATE error from querying `pg_stat_statements` into a graceful
/// [`PgSlowQueryProbeStatus`] when possible (`None` for unexpected transport/connection errors).
pub fn classify_pg_stat_statements_sqlstate(sqlstate: Option<&str>) -> Option<PgSlowQueryProbeStatus> {
    match sqlstate {
        // 42P01 = undefined_table (extension not installed)
        // 42703 = undefined_column (pre-PG 13 `pg_stat_statements` lacking `mean_exec_time`/`max_exec_time`)
        // 55000 = object_not_in_prerequisite_state (extension created, not in shared_preload_libraries)
        Some("42P01") | Some("42703") | Some("55000") => {
            Some(PgSlowQueryProbeStatus::ExtensionUnavailable)
        }
        // 42501 = insufficient_privilege
        Some("42501") => Some(PgSlowQueryProbeStatus::PermissionDenied),
        _ => None,
    }
}

/// Stateless evaluator transforming raw `pg_stat_statements` rows into a bounded, sanitized
/// [`PgSlowQueryHeadroomReport`] using `mean_exec_time_ms >= warn_threshold_ms` (never latching
/// on a single historical `max_exec_time_ms` spike).
pub fn evaluate_slow_query_rows(
    rows: Vec<PgStatStatementRow>,
    warn_threshold_ms: u64,
    statement_budget_ms: u64,
    limit: usize,
) -> PgSlowQueryHeadroomReport {
    let mut tracker = PgStatDeltaTracker::new();
    tracker.evaluate_rows(rows, warn_threshold_ms, statement_budget_ms, limit)
}

/// Convenience wrapper invoking [`probe_pg_stat_statements_headroom`] with configured defaults
/// (`NANO_PG_SLOW_QUERY_WARN_MS`, 20s statement budget, top 10 statements). Intended for periodic
/// headroom/diagnostics callers (e.g. Track 3 headroom reporting).
pub async fn probe_pg_stat_statements_headroom_default(
    pool: &PgPool,
) -> Result<PgSlowQueryHeadroomReport, sqlx::Error> {
    probe_pg_stat_statements_headroom(pool, None, None, None).await
}

/// Probe PostgreSQL `pg_stat_statements` for queries currently exceeding `warn_threshold_ms`
/// (defaulting to `NANO_PG_SLOW_QUERY_WARN_MS` / `2000ms`), scoped strictly to `current_database()`.
///
/// - Tracks per-`queryid` deltas across consecutive calls so historical one-time `max_exec_time`
///   spikes never latch alerts once queries speed up or stop running.
/// - Gracefully returns `ExtensionUnavailable` if `pg_stat_statements` is not installed, not
///   loaded via `shared_preload_libraries`, or predates PG 13 column names (`42703`).
/// - Gracefully returns `PermissionDenied` if the connected DB role lacks `pg_read_all_stats`.
/// - Emits Prometheus gauges (`nano_pg_slow_query_count`, `nano_pg_slow_query_worst_mean_ms`,
///   `nano_pg_slow_query_worst_max_ms`, `nano_pg_slow_query_budget_utilization_pct`) on every
///   available probe and cooldown-throttled (`15m`) `tracing::warn!` entries when active slow
///   statements exceed `warn_threshold_ms`.
pub async fn probe_pg_stat_statements_headroom(
    pool: &PgPool,
    warn_threshold_ms: Option<u64>,
    statement_budget_ms: Option<u64>,
    limit: Option<usize>,
) -> Result<PgSlowQueryHeadroomReport, sqlx::Error> {
    let eff_warn_ms = warn_threshold_ms
        .unwrap_or_else(|| {
            configured_slow_query_warn_threshold()
                .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
                .unwrap_or(DEFAULT_PG_SLOW_QUERY_WARN_MS)
        })
        .max(1);
    let eff_budget_ms = statement_budget_ms
        .unwrap_or(DEFAULT_PG_STATEMENT_BUDGET_MS)
        .max(1);
    let eff_limit = limit.unwrap_or(DEFAULT_SLOW_QUERY_PROBE_LIMIT).clamp(1, 50);
    let fetch_limit = (eff_limit.saturating_mul(5)).clamp(50, 200);

    // Fast pre-check via `pg_extension` so absent extensions never emit PostgreSQL server error logs.
    let installed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_stat_statements')",
    )
    .fetch_one(pool)
    .await?;

    if !installed {
        return Ok(PgSlowQueryHeadroomReport {
            status: PgSlowQueryProbeStatus::ExtensionUnavailable,
            warn_threshold_ms: eff_warn_ms,
            statement_budget_ms: eff_budget_ms,
            total_slow_queries: 0,
            worst_mean_ms: 0.0,
            worst_max_ms: 0.0,
            worst_budget_utilization_pct: 0.0,
            slow_queries: Vec::new(),
            detail: Some("pg_stat_statements extension is not installed".to_string()),
        });
    }

    let query_res = sqlx::query_as::<_, PgStatStatementRow>(
        r#"
        SELECT
            COALESCE(queryid::text, md5(query)) AS query_id,
            MIN(query) AS query,
            SUM(calls)::bigint AS calls,
            (CASE WHEN SUM(calls) > 0 THEN SUM(total_exec_time) / SUM(calls) ELSE 0 END)::float8 AS mean_exec_time_ms,
            MAX(max_exec_time)::float8 AS max_exec_time_ms,
            SUM(total_exec_time)::float8 AS total_exec_time_ms,
            SUM(rows)::bigint AS rows
        FROM pg_stat_statements
        WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
          AND query NOT ILIKE '%pg_stat_statements%'
        GROUP BY COALESCE(queryid::text, md5(query))
        HAVING (CASE WHEN SUM(calls) > 0 THEN SUM(total_exec_time) / SUM(calls) ELSE 0 END) >= $1
            OR MAX(max_exec_time) >= $1
        ORDER BY mean_exec_time_ms DESC, total_exec_time_ms DESC
        LIMIT $2
        "#,
    )
    .bind(eff_warn_ms as f64)
    .bind(fetch_limit as i64)
    .fetch_all(pool)
    .await;

    let rows = match query_res {
        Ok(rows) => rows,
        Err(sqlx::Error::Database(db_err)) => {
            if let Some(status) = classify_pg_stat_statements_sqlstate(db_err.code().as_deref()) {
                let detail = match status {
                    PgSlowQueryProbeStatus::ExtensionUnavailable => {
                        "pg_stat_statements is not loaded via shared_preload_libraries or uses incompatible schema"
                            .to_string()
                    }
                    PgSlowQueryProbeStatus::PermissionDenied => {
                        "database role lacks privilege to read pg_stat_statements".to_string()
                    }
                    PgSlowQueryProbeStatus::Available => unreachable!(),
                };
                return Ok(PgSlowQueryHeadroomReport {
                    status,
                    warn_threshold_ms: eff_warn_ms,
                    statement_budget_ms: eff_budget_ms,
                    total_slow_queries: 0,
                    worst_mean_ms: 0.0,
                    worst_max_ms: 0.0,
                    worst_budget_utilization_pct: 0.0,
                    slow_queries: Vec::new(),
                    detail: Some(detail),
                });
            }
            return Err(sqlx::Error::Database(db_err));
        }
        Err(err) => return Err(err),
    };

    let (report, should_warn) = {
        let mut tracker = GLOBAL_PG_STAT_DELTA_TRACKER
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rep = tracker.evaluate_rows(rows, eff_warn_ms, eff_budget_ms, eff_limit);
        let warn = !rep.slow_queries.is_empty()
            && tracker.should_emit_warn_log(Instant::now(), DEFAULT_SLOW_QUERY_WARN_COOLDOWN);
        (rep, warn)
    };

    metrics::gauge!("nano_pg_slow_query_count").set(report.total_slow_queries as f64);
    metrics::gauge!("nano_pg_slow_query_worst_mean_ms").set(report.worst_mean_ms);
    metrics::gauge!("nano_pg_slow_query_worst_max_ms").set(report.worst_max_ms);
    metrics::gauge!("nano_pg_slow_query_budget_utilization_pct")
        .set(report.worst_budget_utilization_pct);

    if should_warn {
        if let Some(worst) = report.slow_queries.first() {
            tracing::warn!(
                slow_query_count = report.total_slow_queries,
                warn_threshold_ms = report.warn_threshold_ms,
                statement_budget_ms = report.statement_budget_ms,
                worst_mean_ms = report.worst_mean_ms,
                worst_max_ms = worst.max_exec_time_ms,
                worst_delta_calls = worst.delta_calls,
                worst_calls = worst.calls,
                budget_utilization_pct = worst.budget_utilization_pct,
                worst_query_preview = %worst.query_preview,
                "PostgreSQL slow-query headroom warning: active statements exceeded NANO_PG_SLOW_QUERY_WARN_MS"
            );
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_slow_query_warn_env_defaults_clamps_and_disables() {
        assert_eq!(
            parse_slow_query_warn_threshold(None),
            Some(Duration::from_millis(2_000))
        );
        assert_eq!(
            parse_slow_query_warn_threshold(Some("")),
            Some(Duration::from_millis(2_000))
        );
        assert_eq!(
            parse_slow_query_warn_threshold(Some("not-a-number")),
            Some(Duration::from_millis(2_000))
        );
        assert_eq!(parse_slow_query_warn_threshold(Some("0")), None);
        assert_eq!(
            parse_slow_query_warn_threshold(Some("10")),
            Some(Duration::from_millis(MIN_PG_SLOW_QUERY_WARN_MS))
        );
        assert_eq!(
            parse_slow_query_warn_threshold(Some("1500")),
            Some(Duration::from_millis(1_500))
        );
        assert_eq!(
            parse_slow_query_warn_threshold(Some("9999999")),
            Some(Duration::from_millis(MAX_PG_SLOW_QUERY_WARN_MS))
        );
    }

    #[test]
    fn pg_connect_options_from_url_applies_slow_query_logging() {
        let opts =
            pg_connect_options_from_url("postgres://nano_user:secret@127.0.0.1:5432/nanosiem")
                .expect("valid PG url must parse");
        assert_eq!(opts.get_host(), "127.0.0.1");
        assert_eq!(opts.get_port(), 5432);
        assert_eq!(opts.get_database(), Some("nanosiem"));

        // Explicit disable & custom threshold both compose cleanly.
        let _disabled = apply_slow_query_logging(opts.clone(), None);
        let _custom = apply_slow_query_logging(opts, Some(Duration::from_millis(750)));
    }

    #[test]
    fn sanitize_query_preview_handles_pg_lexer_rules_without_quote_desync_or_pii_leaks() {
        // 1. Standard conforming strings: trailing backslash in `'C:\'` MUST NOT escape the
        //    closing quote and leak the subsequent `'SUPERSECRET'` token!
        let backslash_trap = "SELECT * FROM files WHERE path = 'C:\\' AND token = 'SUPERSECRET'";
        let clean_bs = sanitize_query_preview(backslash_trap, 200);
        assert!(
            !clean_bs.contains("SUPERSECRET"),
            "trailing backslash in standard SQL string must not desync quotes: {clean_bs}"
        );
        assert!(
            !clean_bs.contains("C:\\"),
            "first literal must also be scrubbed: {clean_bs}"
        );
        assert_eq!(
            clean_bs,
            "SELECT * FROM files WHERE path = '***' AND token = '***'"
        );

        // 2. PostgreSQL `E'...'` escape strings DO honor `\'` and `\\` escapes.
        let escape_str = r"SELECT * FROM logs WHERE msg = E'it\'s \\ secret' AND api_key = 'KEY99'";
        let clean_esc = sanitize_query_preview(escape_str, 200);
        assert!(!clean_esc.contains("secret"));
        assert!(!clean_esc.contains("KEY99"));
        assert_eq!(
            clean_esc,
            "SELECT * FROM logs WHERE msg = '***' AND api_key = '***'"
        );

        // 3. Double-quoted identifiers containing apostrophes MUST NOT flip single-quote state!
        let dq_ident = r#"SELECT "it's", "col2" FROM "user's_tbl" WHERE secret = 'TOP_SECRET_42'"#;
        let clean_dq = sanitize_query_preview(dq_ident, 200);
        assert!(
            !clean_dq.contains("TOP_SECRET_42"),
            "double-quoted apostrophe must not desync single-quoted literal: {clean_dq}"
        );
        assert!(clean_dq.contains(r#""it's""#));
        assert!(clean_dq.contains(r#""col2""#));
        assert!(clean_dq.contains("secret = '***'"));

        // 4. Bare numeric literals (PII: SSN, phone, floats, hex, sci) -> `?`, while positional
        //    bind parameters (`$1`, `$12`) and identifiers containing digits (`col2`, `t1`) stay!
        let numeric_sql = "SELECT col2 FROM t1 WHERE ssn = 123456789 AND phone = 5551234567 AND score > 3.14e-2 AND flags = 0xdeadbeef AND tenant = $1 AND id = $12";
        let clean_num = sanitize_query_preview(numeric_sql, 250);
        assert!(!clean_num.contains("123456789"));
        assert!(!clean_num.contains("5551234567"));
        assert!(!clean_num.contains("3.14"));
        assert!(!clean_num.contains("deadbeef"));
        assert!(clean_num.contains("SELECT col2 FROM t1"));
        assert!(clean_num.contains("ssn = ? AND phone = ? AND score > ? AND flags = ?"));
        assert!(clean_num.contains("tenant = $1 AND id = $12"));

        // 5. Dollar-quoted strings (`$$...$$`, `$tag$...$tag$`, and non-ASCII UTF-8 `$é$...$é$`),
        //    abutting `E'...'` after quoted identifiers or bind params (`"a"E'...'`, `$1E'...'`),
        //    nested comments, and UTF-8 truncation.
        let tagged = "/* outer /* inner=topsecret */ */ UPDATE cfg -- user=admin\n SET val = $sec$my-oauth-token$sec$, b = $$bearer-xyz$$, c = $é$unicode-secret$é$ WHERE name = $1";
        let clean_tagged = sanitize_query_preview(tagged, 250);
        assert!(!clean_tagged.contains("topsecret"));
        assert!(!clean_tagged.contains("user=admin"));
        assert!(!clean_tagged.contains("my-oauth-token"));
        assert!(!clean_tagged.contains("bearer-xyz"));
        assert!(!clean_tagged.contains("unicode-secret"));
        assert!(clean_tagged.contains("SET val = $$***$$, b = $$***$$, c = $$***$$ WHERE name = $1"));

        let abut_dq = r#"SELECT "a"E'x\' SECRET_A', $1E'y\' SECRET_B' FROM t"#;
        let clean_abut = sanitize_query_preview(abut_dq, 200);
        assert!(
            !clean_abut.contains("SECRET_A") && !clean_abut.contains("SECRET_B"),
            "E'...' immediately after quoted ident or $1 must still parse as escape string: {clean_abut}"
        );
        assert_eq!(clean_abut, r#"SELECT "a"'***', $1'***' FROM t"#);

        let long = "SELECT ".to_string() + &"a".repeat(300);
        let trunc = sanitize_query_preview(&long, 32);
        assert_eq!(trunc.chars().count(), 32);
        assert!(trunc.ends_with("..."));
    }

    #[test]
    fn sqlstate_classifier_handles_missing_extension_older_pg_unloaded_and_permissions() {
        assert_eq!(
            classify_pg_stat_statements_sqlstate(Some("42P01")),
            Some(PgSlowQueryProbeStatus::ExtensionUnavailable)
        );
        assert_eq!(
            classify_pg_stat_statements_sqlstate(Some("42703")),
            Some(PgSlowQueryProbeStatus::ExtensionUnavailable)
        );
        assert_eq!(
            classify_pg_stat_statements_sqlstate(Some("55000")),
            Some(PgSlowQueryProbeStatus::ExtensionUnavailable)
        );
        assert_eq!(
            classify_pg_stat_statements_sqlstate(Some("42501")),
            Some(PgSlowQueryProbeStatus::PermissionDenied)
        );
        assert_eq!(classify_pg_stat_statements_sqlstate(Some("08006")), None);
        assert_eq!(classify_pg_stat_statements_sqlstate(None), None);
    }

    #[test]
    fn delta_tracker_prevents_historical_spike_latching_tracks_active_slow_deltas_and_cooldown() {
        let mut tracker = PgStatDeltaTracker::new();

        // Probe 1 (cold start):
        // - `q_fast_hist_spike` had ONE historical 17s spike weeks ago, but mean is 50ms -> MUST NOT alert!
        // - `q_slow` has sustained 4000ms mean (20% of 20s budget) -> alerts!
        let probe1_rows = vec![
            PgStatStatementRow {
                query_id: "q_fast_hist_spike".into(),
                query: "SELECT * FROM notifications WHERE token = 'secret' AND id = 999999".into(),
                calls: 500,
                mean_exec_time_ms: 50.0,
                max_exec_time_ms: 17_000.0,
                total_exec_time_ms: 25_000.0,
                rows: 500,
            },
            PgStatStatementRow {
                query_id: "q_slow".into(),
                query: "SELECT * FROM alerts WHERE rule_id = $1 ORDER BY created_at DESC".into(),
                calls: 10,
                mean_exec_time_ms: 4_000.0,
                max_exec_time_ms: 6_000.0,
                total_exec_time_ms: 40_000.0,
                rows: 5_000,
            },
        ];

        let rep1 = tracker.evaluate_rows(probe1_rows.clone(), 2_000, 20_000, 10);
        assert_eq!(rep1.status, PgSlowQueryProbeStatus::Available);
        assert_eq!(rep1.total_slow_queries, 1, "historical spike with low mean must not latch");
        assert_eq!(rep1.slow_queries[0].query_id, "q_slow");
        assert_eq!(rep1.slow_queries[0].delta_mean_exec_time_ms, None);
        assert!((rep1.worst_mean_ms - 4_000.0).abs() < 1e-6);
        assert!((rep1.worst_budget_utilization_pct - 20.0).abs() < 1e-6);

        // Probe 2 (identical counts -> delta_calls == 0): idle historical query MUST clear to 0!
        let rep2 = tracker.evaluate_rows(probe1_rows, 2_000, 20_000, 10);
        assert_eq!(
            rep2.total_slow_queries, 0,
            "idle queries with delta_calls == 0 must not latch across probes"
        );
        assert_eq!(rep2.worst_budget_utilization_pct, 0.0);

        // Probe 3: `q_fast_hist_spike` degrades NOW (10 new calls taking 50,000ms -> delta_mean = 5000ms),
        // while `q_slow` gets fixed by an index (100 new calls taking 1,000ms -> delta_mean = 10ms)!
        let probe3_rows = vec![
            PgStatStatementRow {
                query_id: "q_fast_hist_spike".into(),
                query: "SELECT * FROM notifications WHERE token = 'secret' AND id = 999999".into(),
                calls: 510,
                mean_exec_time_ms: 147.0, // cumulative mean still < 2000ms, but DELTA mean is 5000ms!
                max_exec_time_ms: 17_000.0,
                total_exec_time_ms: 75_000.0,
                rows: 510,
            },
            PgStatStatementRow {
                query_id: "q_slow".into(),
                query: "SELECT * FROM alerts WHERE rule_id = $1 ORDER BY created_at DESC".into(),
                calls: 110,
                mean_exec_time_ms: 372.7,
                max_exec_time_ms: 6_000.0,
                total_exec_time_ms: 41_000.0, // +1000ms over 100 calls -> 10ms delta_mean!
                rows: 5_100,
            },
        ];
        let rep3 = tracker.evaluate_rows(probe3_rows, 2_000, 20_000, 10);
        assert_eq!(rep3.total_slow_queries, 1);
        assert_eq!(rep3.slow_queries[0].query_id, "q_fast_hist_spike");
        assert_eq!(rep3.slow_queries[0].delta_calls, 10);
        assert!((rep3.slow_queries[0].delta_mean_exec_time_ms.unwrap() - 5_000.0).abs() < 1e-6);
        assert!((rep3.slow_queries[0].budget_utilization_pct - 25.0).abs() < 1e-6);
        assert!(!rep3.slow_queries[0].query_preview.contains("secret"));
        assert!(!rep3.slow_queries[0].query_preview.contains("999999"));

        // Probe 4: `pg_stat_statements_reset()` lowers `calls` -> treated cleanly as fresh observation!
        let probe4_rows = vec![PgStatStatementRow {
            query_id: "q_fast_hist_spike".into(),
            query: "SELECT * FROM notifications WHERE id = $1".into(),
            calls: 2,
            mean_exec_time_ms: 3_000.0,
            max_exec_time_ms: 3_500.0,
            total_exec_time_ms: 6_000.0,
            rows: 20,
        }];
        let rep4 = tracker.evaluate_rows(probe4_rows, 2_000, 20_000, 10);
        assert_eq!(rep4.total_slow_queries, 1);
        assert_eq!(rep4.slow_queries[0].delta_calls, 2);
        assert_eq!(rep4.slow_queries[0].delta_mean_exec_time_ms, None);

        // Probe 5: Duplicate `query_id` rows (e.g. different `userid`/`toplevel` rows in
        // `pg_stat_statements`) must aggregate cleanly so identical idle probes clear to 0!
        let mut dup_tracker = PgStatDeltaTracker::new();
        let dup_rows = vec![
            PgStatStatementRow {
                query_id: "q_shared".into(),
                query: "SELECT * FROM alerts WHERE rule_id = $1".into(),
                calls: 10,
                mean_exec_time_ms: 4_000.0,
                max_exec_time_ms: 6_000.0,
                total_exec_time_ms: 40_000.0,
                rows: 100,
            },
            PgStatStatementRow {
                query_id: "q_shared".into(),
                query: "SELECT * FROM alerts WHERE rule_id = $1".into(),
                calls: 5,
                mean_exec_time_ms: 3_000.0,
                max_exec_time_ms: 4_500.0,
                total_exec_time_ms: 15_000.0,
                rows: 50,
            },
        ];
        let dup_rep1 = dup_tracker.evaluate_rows(dup_rows.clone(), 2_000, 20_000, 10);
        assert_eq!(dup_rep1.total_slow_queries, 1);
        assert_eq!(dup_rep1.slow_queries[0].calls, 15);
        assert!((dup_rep1.slow_queries[0].total_exec_time_ms - 55_000.0).abs() < 1e-6);

        let dup_rep2 = dup_tracker.evaluate_rows(dup_rows, 2_000, 20_000, 10);
        assert_eq!(
            dup_rep2.total_slow_queries, 0,
            "duplicate query_id rows with zero new calls must clear cleanly instead of oscillating"
        );

        // Verify 15-minute warn log cooldown behavior.
        let t0 = Instant::now();
        assert!(tracker.should_emit_warn_log(t0, DEFAULT_SLOW_QUERY_WARN_COOLDOWN));
        assert!(!tracker.should_emit_warn_log(
            t0 + Duration::from_secs(60),
            DEFAULT_SLOW_QUERY_WARN_COOLDOWN
        ));
        assert!(tracker.should_emit_warn_log(
            t0 + DEFAULT_SLOW_QUERY_WARN_COOLDOWN,
            DEFAULT_SLOW_QUERY_WARN_COOLDOWN
        ));
    }

    #[test]
    fn scale_index_migrations_are_properly_split_idempotent_table_guarded_and_lock_bounded() {
        let core_sql =
            include_str!("../../../migrations/postgres/418_pg_scale_composite_indexes.sql");

        assert!(
            core_sql.contains("SET LOCAL lock_timeout = '5s';"),
            "core migration 418 must bound DDL lock waits"
        );

        for core_index in [
            "idx_alerts_rule_created",
            "idx_alerts_kind_created",
            "idx_detection_coverage_gaps_rule_recorded",
            "idx_notifications_created_at",
            "idx_system_health_outbox_terminal_updated",
            "idx_log_source_deployments_source_deployed",
            "idx_leader_lease_history_acquired_at",
            "idx_storage_migration_jobs_running",
        ] {
            assert!(
                core_sql.contains(&format!("CREATE INDEX IF NOT EXISTS {core_index}")),
                "core migration 418 must create idempotent index {core_index}"
            );
        }
        for core_table in [
            "alerts",
            "detection_coverage_gaps",
            "notifications",
            "system_health_outbox",
            "log_source_deployments",
            "leader_lease_history",
            "storage_migration_jobs",
        ] {
            assert!(
                core_sql.contains(&format!("IF to_regclass('public.{core_table}') IS NOT NULL")),
                "core migration 418 must guard open-core table {core_table}"
            );
        }
        assert!(
            !core_sql.contains("to_regclass('public.custom_enrichment_runs')")
                && !core_sql.contains("to_regclass('public.playbook_runs')"),
            "enterprise tables must live in migrations/postgres-enterprise/9000186, not core 418"
        );

        // Read enterprise migration at runtime so open-core mirror checkouts (where
        // `migrations/postgres-enterprise/` is stripped) still compile and pass
        // `scripts/release/check-mirror-includes.py`!
        let ent_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../migrations/postgres-enterprise/9000186_pg_scale_enterprise_composite_indexes.sql");
        let ent_sql = match std::fs::read_to_string(&ent_path) {
            Ok(sql) => sql,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => panic!("failed to read {}: {err}", ent_path.display()),
        };

        assert!(
            ent_sql.contains("SET LOCAL lock_timeout = '5s';"),
            "enterprise migration 9000186 must bound DDL lock waits"
        );
        for ent_index in [
            "idx_custom_enrichment_runs_enrichment_started",
            "idx_custom_enrichment_runs_cleanup",
            "idx_playbook_runs_case_started",
            "idx_playbook_runs_cleanup",
        ] {
            assert!(
                ent_sql.contains(&format!("CREATE INDEX IF NOT EXISTS {ent_index}")),
                "enterprise migration 9000186 must create idempotent index {ent_index}"
            );
        }
        for ent_table in ["custom_enrichment_runs", "playbook_runs"] {
            assert!(
                ent_sql.contains(&format!("IF to_regclass('public.{ent_table}') IS NOT NULL")),
                "enterprise migration 9000186 must guard enterprise table {ent_table}"
            );
        }
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection scheduler settings read from the environment.
//!
//! Kept apart from the scheduler itself because the rule repository needs the
//! stale-claim timeout to decide whether a claim is dead (NAN-5736).

/// Configuration for the distributed detection scheduler
#[derive(Debug, Clone)]
pub struct DistributedSchedulerConfig {
    /// How often to poll for due rules (seconds)
    pub poll_interval_secs: u64,
    /// Maximum rules to claim per poll cycle. Follows `max_concurrent_executions` unless
    /// `NRT_CLAIM_BATCH_SIZE` is set; see [`claim_batch_size`].
    pub batch_size: i64,
    /// Maximum concurrent rule executions per node
    pub max_concurrent_executions: usize,
    /// Seconds after which a claimed rule is considered stale (node crash recovery)
    pub stale_claim_timeout_secs: i64,
    /// Hard cap (seconds) on a rule's deterministic phase offset. Each
    /// scheduled rule fires at `cron tick + hash(rule id) mod min(interval/2,
    /// cap)`, spreading a large rule set across its interval while keeping the
    /// cron's wall-clock time (a daily 09:00 rule runs by 09:05 at the default
    /// 300 s). Real-time micro-batches always use 0. `NRT_PHASE_MAX_SECS`.
    pub phase_max_secs: u64,
    /// Default lookback period for first-run rules (minutes)
    pub default_lookback_minutes: i64,
    /// Upper bound on one catch-up slice derived from `last_run_at` (minutes).
    ///
    /// Bounds how much a long-dormant rule scans per execution (audit D22) so
    /// a multi-day backlog never builds one giant window that times out and
    /// retries forever. NAN-4910: the backlog is worked OLDEST-FIRST in slices
    /// of at most this size, starting at `last_run_at` — the older interval is
    /// never skipped (it used to be floored at `now - max_catchup_minutes`,
    /// silently dropping everything older after a > 24 h outage). Each
    /// successful slice is followed immediately by the next. A slice that
    /// fails for a size reason is retried smaller (see
    /// the scheduler's `catchup_chunk_minutes`). Explicit `lookback_minutes` rules are
    /// unaffected (their window is intentional).
    pub max_catchup_minutes: i64,
    /// Maximum seconds a single rule execution may run before being timed out (default: 300s)
    pub execution_timeout_secs: u64,
}

impl Default for DistributedSchedulerConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: 5,
            batch_size: claim_batch_size(None, 10),
            max_concurrent_executions: 10,
            stale_claim_timeout_secs: 300,
            phase_max_secs: DEFAULT_PHASE_CAP_SECS,
            default_lookback_minutes: 15,
            max_catchup_minutes: 1440,
            execution_timeout_secs: 300,
        }
    }
}

impl DistributedSchedulerConfig {
    /// Seconds after which a claim is treated as dead (its process crashed).
    ///
    /// Audit D21: never let another node reclaim a rule before the node
    /// executing it can plausibly finish AND release its claim. The stale and
    /// execution timeouts are independent knobs that both default to 300s, so
    /// a claim could be reclaimed at exactly the execution timeout → double
    /// execution (double-counted stats / detection_matches). Floor the stale
    /// timeout at `execution_timeout + buffer` (the buffer covers the permit
    /// wait + release round-trip) so reclaim only ever fires for a genuinely
    /// dead node.
    pub fn effective_stale_claim_timeout_secs(&self) -> i64 {
        const STALE_CLAIM_EXEC_BUFFER_SECS: i64 = 60;
        self.stale_claim_timeout_secs
            .max(self.execution_timeout_secs as i64 + STALE_CLAIM_EXEC_BUFFER_SECS)
    }

    /// How often to refresh claims that wait for other runs to finish (NAN-6181): four times
    /// per stale timeout, so a couple of failed refreshes do not cost the claim.
    pub fn claim_refresh_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs((self.effective_stale_claim_timeout_secs().max(4) / 4) as u64)
    }

    /// Load configuration from environment variables with defaults
    pub fn from_env() -> Self {
        let max_concurrent_executions = parse_env("NRT_MAX_CONCURRENT_RULES", 10) as usize;
        Self {
            poll_interval_secs: parse_env("NRT_CHECK_INTERVAL_SECS", 5),
            batch_size: claim_batch_size(
                std::env::var("NRT_CLAIM_BATCH_SIZE").ok().as_deref(),
                max_concurrent_executions,
            ),
            max_concurrent_executions,
            stale_claim_timeout_secs: parse_env("NRT_STALE_CLAIM_TIMEOUT_SECS", 300) as i64,
            phase_max_secs: configured_phase_cap_secs(),
            default_lookback_minutes: parse_env("NRT_DEFAULT_LOOKBACK_MINUTES", 15) as i64,
            max_catchup_minutes: parse_env("NRT_MAX_CATCHUP_MINUTES", 1440) as i64,
            execution_timeout_secs: parse_env("DETECTION_EXECUTION_TIMEOUT_SECS", 300),
        }
    }
}

/// Largest claim batch chosen by default. Shipped installs set `NRT_MAX_CONCURRENT_RULES=50`
/// but give the jobs process a far smaller PostgreSQL pool (16 connections on Compose), which
/// a larger batch could use up while also keeping that many queries open on ClickHouse.
/// Running more rules at once needs an explicit `NRT_CLAIM_BATCH_SIZE`.
pub const MAX_DEFAULT_CLAIM_BATCH_SIZE: usize = 10;

/// Rules claimed per poll cycle (NAN-6181).
///
/// By default as many as the node runs at once, up to [`MAX_DEFAULT_CLAIM_BATCH_SIZE`], so a
/// claimed rule starts immediately instead of ageing in a queue. The old fixed default of 5
/// kept any higher `NRT_MAX_CONCURRENT_RULES` from having an effect. A positive explicit
/// setting always wins.
pub fn claim_batch_size(explicit: Option<&str>, max_concurrent: usize) -> i64 {
    explicit
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(|| max_concurrent.clamp(1, MAX_DEFAULT_CLAIM_BATCH_SIZE) as i64)
}

/// Default hard cap on a rule's phase offset (seconds). Override with
/// `NRT_PHASE_MAX_SECS`. A daily 09:00 rule therefore runs by ~09:05: the cron
/// keeps both the cadence and the approximate wall-clock time; the offset only
/// spreads load.
pub const DEFAULT_PHASE_CAP_SECS: u64 = 300;

/// Process-wide phase cap: `NRT_PHASE_MAX_SECS`, else [`DEFAULT_PHASE_CAP_SECS`].
/// Rule create/update paths use this so a rule's first run lands on the same
/// phase grid the scheduler keeps it on afterwards.
pub fn configured_phase_cap_secs() -> u64 {
    static CAP: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        std::env::var("NRT_PHASE_MAX_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_PHASE_CAP_SECS)
    })
}

fn parse_env(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_batch_follows_concurrency_up_to_the_cap() {
        assert_eq!(claim_batch_size(None, 10), 10);
        assert_eq!(claim_batch_size(None, 4), 4);
        assert_eq!(claim_batch_size(None, 1), 1);
        assert_eq!(claim_batch_size(None, 0), 1);
        // The shipped compose and Helm setting.
        assert_eq!(claim_batch_size(None, 50), 10);
        assert_eq!(DistributedSchedulerConfig::default().batch_size, 10);
    }

    #[test]
    fn waiting_claims_are_refreshed_well_before_they_go_stale() {
        let config = DistributedSchedulerConfig::default();
        assert_eq!(config.effective_stale_claim_timeout_secs(), 360);
        assert_eq!(config.claim_refresh_interval().as_secs(), 90);
        let short = DistributedSchedulerConfig {
            stale_claim_timeout_secs: 0,
            execution_timeout_secs: 0,
            ..Default::default()
        };
        assert_eq!(short.claim_refresh_interval().as_secs(), 15);
    }

    #[test]
    fn explicit_claim_batch_wins_unless_unusable() {
        assert_eq!(claim_batch_size(Some("5"), 50), 5);
        assert_eq!(claim_batch_size(Some(" 80 "), 10), 80);
        for unusable in ["0", "-3", "", "many"] {
            assert_eq!(claim_batch_size(Some(unusable), 10), 10, "{unusable:?}");
        }
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! One alert per event (NAN-6342, NAN-6345).
//!
//! The same event is read many times: by every run whose lookback covers it, by the 72 hour late
//! check and by the gap catch-up. PostgreSQL keeps one alert per `(rule_id, event_hash)`. This
//! module holds the key of an alert and the question "does this match already have one?", which
//! is asked before a limit on new alerts is applied and before an alert is stored.
//!
//! The key of a grouped alert holds the start of its time window, and that depends on the rule's
//! lookback. So the same events can come back under another key: after somebody changes the
//! lookback, or when the late check reads one window at a time. For those the question is asked
//! by event id: a group whose events all have an alert of this rule is not new.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use nanosiem_core::db::repository::alerts::compute_event_hash_of;
use nanosiem_core::models::AlertMode;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use super::evaluator::NanoDetectionAlert;
use super::scope::compute_per_event_signal_dedup_hash;

/// Column that carries an event's id through a rule's query.
pub const EVENT_ID_COLUMN: &str = "_id";
/// Stamp nano adds to a row after its key was computed.
const SOURCE_STAMP: &str = "_nano_source_types";
/// An alert cannot be older than its event. The margin covers senders whose clock runs ahead.
const CLOCK_MARGIN_MS: i64 = 3_600_000;
/// Keys per query.
const KEYS_PER_QUERY: usize = 5_000;
pub(crate) const LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);
/// Time to look up groups by event id, which reads the stored events of a rule's alerts: for one
/// rule, and for all rules of a call.
const GROUPS_TIMEOUT_PER_RULE: Duration = Duration::from_secs(8);
const GROUPS_TIMEOUT: Duration = Duration::from_secs(12);

/// Deterministic SHA-256 alert dedup key:
/// `sha256(rule_id || tenant_id || entity_key || window_bucket_start_ms)` with length prefixes so
/// field boundaries can never collide.
pub fn compute_alert_dedup_hash(
    rule_id: &str,
    tenant_id: Option<&str>,
    entity_key: &str,
    window_bucket_start_ms: i64,
) -> String {
    let mut hasher = Sha256::new();
    let tenant = tenant_id.unwrap_or("");
    hasher.update((rule_id.len() as u64).to_le_bytes());
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\x00");
    hasher.update((tenant.len() as u64).to_le_bytes());
    hasher.update(tenant.as_bytes());
    hasher.update(b"\x00");
    hasher.update((entity_key.len() as u64).to_le_bytes());
    hasher.update(entity_key.as_bytes());
    hasher.update(b"\x00");
    hasher.update(window_bucket_start_ms.to_le_bytes());
    hex::encode(hasher.finalize())
}

/// Deterministic per-event SHA-256 dedup key for `AlertMode::PerEvent` Tier-1 alerts.
///
/// Prefers the canonical record UUID (`_id` or `id`) so re-evaluating the exact same event
/// produces a byte-identical hash while distinct events in the same window never collide.
pub fn compute_per_event_alert_dedup_hash(
    rule_id: &str,
    tenant_id: Option<&str>,
    event_id: Option<&str>,
    row: &BTreeMap<String, Value>,
) -> String {
    if let Some(eid) = event_id.map(str::trim).filter(|s| !s.is_empty()) {
        return compute_alert_dedup_hash(rule_id, tenant_id, &format!("_event_id={eid}"), 0);
    }
    let row_json = serde_json::to_string(row).unwrap_or_default();
    compute_alert_dedup_hash(rule_id, tenant_id, &format!("_event_row={row_json}"), 0)
}

/// Every key under which one match may already have an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertKey {
    /// Keys this version stores: from a scheduled run and from the real-time engine.
    current: Vec<String>,
    /// Keys v2.7.6 and older stored when a query path lost the event id, made from the row text.
    /// Without them an upgrade would alert again on events it already alerted on.
    earlier: Vec<String>,
    /// Event time, where known. An `earlier` key only counts for an alert made after the event.
    event_ms: Option<i64>,
    /// Events of a grouped alert, when they are enough to tell whether the group is new.
    events: Vec<String>,
    /// Key this alert will be stored under, when the insert itself checks it.
    own: Option<String>,
}

impl AlertKey {
    /// Key of a match known only by its event id.
    pub fn for_event(rule_id: &str, tenant_id: Option<&str>, event_id: &str) -> Self {
        let scheduled =
            compute_per_event_alert_dedup_hash(rule_id, tenant_id, Some(event_id), &BTreeMap::new());
        let realtime = Uuid::parse_str(rule_id).ok().map(|rule| {
            compute_per_event_signal_dedup_hash("alert", tenant_id, rule, Some(event_id), &[])
        });
        Self {
            current: std::iter::once(scheduled).chain(realtime).collect(),
            earlier: Vec::new(),
            event_ms: None,
            events: Vec::new(),
            own: None,
        }
    }

    fn of_group(alert: &NanoDetectionAlert) -> Self {
        let rows = || alert.matched_rows.iter().filter_map(Value::as_object);
        let ids: Vec<String> = rows()
            .filter_map(|r| Some(r.get(EVENT_ID_COLUMN)?.as_str()?.trim().to_string()))
            .filter(|id| !id.is_empty())
            .collect();
        // A group keeps only its first rows. In a normal run a new event may hide behind them, so
        // such a group counts as new. The late check reads a past window: if the rows it kept
        // have an alert, that window had one.
        let all_rows = alert.match_count <= alert.matched_rows.len() as u64;
        let complete = !ids.is_empty() && ids.len() == alert.matched_rows.len();
        let telling = complete && (all_rows || alert.is_late_arrival_backcheck);
        let first_event = rows().filter_map(|r| r.get("event_time_ms")?.as_i64()).min();
        Self {
            current: vec![alert.dedup_hash.clone()],
            earlier: Vec::new(),
            event_ms: first_event.or(Some(alert.window_start_ms)),
            events: if telling { ids } else { Vec::new() },
            own: None,
        }
    }

    pub fn of(alert: &NanoDetectionAlert, mode: AlertMode) -> Self {
        if mode == AlertMode::Grouped {
            return Self::of_group(alert);
        }
        let row = alert.matched_rows.first().and_then(Value::as_object);
        let event_id = row
            .and_then(|r| r.get(EVENT_ID_COLUMN))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (Some(row), Some(event_id)) = (row, event_id) else {
            return Self {
                current: vec![alert.dedup_hash.clone()],
                earlier: Vec::new(),
                event_ms: None,
                events: Vec::new(),
                own: None,
            };
        };
        let tenant = alert.tenant_id.as_deref();
        let mut key = Self::for_event(&alert.rule_id, tenant, event_id);
        let mut text: BTreeMap<String, Value> =
            row.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        text.remove(EVENT_ID_COLUMN);
        // The real-time engine hashed the row as stored, the scheduled runner before the stamp.
        let stored = Value::Object(text.clone().into_iter().collect());
        key.earlier.push(compute_event_hash_of(std::slice::from_ref(&stored)));
        text.remove(SOURCE_STAMP);
        key.earlier
            .push(compute_per_event_alert_dedup_hash(&alert.rule_id, tenant, None, &text));
        // `| table` can drop the event time. The event is never older than the window read.
        key.event_ms = row
            .get("event_time_ms")
            .and_then(Value::as_i64)
            .or(Some(alert.window_start_ms));
        key
    }
}

impl AlertKey {
    /// Every key, current ones first.
    pub fn hashes(&self) -> impl Iterator<Item = &str> {
        self.current.iter().chain(&self.earlier).map(String::as_str)
    }

    /// Everything but the key this alert will be stored under: the insert itself checks that one.
    /// What is left also covers a rule that was switched between scheduled and real-time.
    pub(crate) fn without_own(mut self, realtime: bool) -> Self {
        let own = usize::from(realtime && self.current.len() > 1);
        if own < self.current.len() {
            self.own = Some(self.current.remove(own));
        }
        self
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.current.is_empty() && self.earlier.is_empty() && self.events.is_empty()
    }
}

/// Tells which matches of a rule already have an alert. Called from blocking threads.
pub trait AlreadyAlerted: Send + Sync {
    /// One answer per key. `None` when the rule does not store alerts (it is not in alerting
    /// mode), so its matches cannot be told apart from new ones.
    fn already_alerted(&self, rule_id: &str, keys: &[AlertKey]) -> anyhow::Result<Option<Vec<bool>>>;
}

/// [`AlreadyAlerted`] over the `alerts` table.
pub struct PgAlreadyAlerted {
    pool: PgPool,
    runtime: tokio::runtime::Handle,
}

impl PgAlreadyAlerted {
    pub fn new(pool: PgPool, runtime: tokio::runtime::Handle) -> Self {
        Self { pool, runtime }
    }
}

impl AlreadyAlerted for PgAlreadyAlerted {
    fn already_alerted(&self, rule_id: &str, keys: &[AlertKey]) -> anyhow::Result<Option<Vec<bool>>> {
        let rule = Uuid::parse_str(rule_id)?;
        self.runtime.block_on(async {
            tokio::time::timeout(LOOKUP_TIMEOUT, async {
                let mode: Option<String> =
                    sqlx::query_scalar("SELECT mode::text FROM detection_rules WHERE id = $1")
                        .bind(rule)
                        .fetch_optional(&self.pool)
                        .await?;
                match mode.as_deref() {
                    Some("alerting") => {}
                    Some("live") => return find_live(&self.pool, rule, keys).await.map(Some),
                    _ => return Ok(None),
                }
                let keys: Vec<(Uuid, &AlertKey)> = keys.iter().map(|k| (rule, k)).collect();
                find_alerted(&self.pool, &keys).await.map(Some)
            })
            .await
            .map_err(|_| anyhow::anyhow!("looking up existing alerts timed out"))?
        })
    }
}

/// Which of these matches of a live rule are stored already.
async fn find_live(pool: &PgPool, rule: Uuid, keys: &[AlertKey]) -> anyhow::Result<Vec<bool>> {
    let hashes: Vec<&str> = keys.iter().flat_map(|k| &k.current).map(String::as_str).collect();
    let known: Vec<String> = sqlx::query_scalar(
        "SELECT event_hash FROM detection_matches WHERE rule_id = $1 AND event_hash = ANY($2)",
    )
    .bind(rule)
    .bind(&hashes)
    .fetch_all(pool)
    .await?;
    let known: HashSet<&str> = known.iter().map(String::as_str).collect();
    Ok(keys.iter().map(|k| k.current.iter().any(|h| known.contains(h.as_str()))).collect())
}

/// Which of these `(rule, key)` pairs already have an alert. A group that could not be looked up
/// in time counts as new: the caller only shares out a limit, and storing asks again.
pub async fn find_alerted(
    pool: &PgPool,
    keys: &[(Uuid, &AlertKey)],
) -> anyhow::Result<Vec<bool>> {
    Ok(look_up(pool, keys, &HashSet::new()).await?.found)
}

/// Result of [`look_up`].
#[derive(Debug, Default)]
pub(crate) struct Lookup {
    /// One answer per key.
    pub found: Vec<bool>,
    /// Keys without an answer, because the time was up.
    pub undecided: HashSet<usize>,
    /// Rules whose own lookup took too long.
    pub slow_rules: HashSet<Uuid>,
    /// Rules with groups whose lookup by event id was finished.
    pub finished_rules: HashSet<Uuid>,
    /// Rules with groups that went on without that lookup.
    pub bypassed_rules: HashSet<Uuid>,
}

/// Like [`find_alerted`], but says what it could not find out. Groups of the rules in
/// `without_groups` are only looked up by key.
pub(crate) async fn look_up(
    pool: &PgPool,
    keys: &[(Uuid, &AlertKey)],
    without_groups: &HashSet<Uuid>,
) -> anyhow::Result<Lookup> {
    let mut found = vec![false; keys.len()];
    // Groups that come again under the key they are stored with. The insert finds that out by
    // itself, so there is no need to read stored events for them.
    let mut same_key: HashSet<usize> = HashSet::new();
    for (chunk_no, chunk) in keys.chunks(KEYS_PER_QUERY).enumerate() {
        let mut idx: Vec<i64> = Vec::new();
        let mut rules: Vec<Uuid> = Vec::new();
        let mut hashes: Vec<&str> = Vec::new();
        let mut not_before_ms: Vec<Option<i64>> = Vec::new();
        for (i, (rule, key)) in chunk.iter().enumerate() {
            let earliest = key.event_ms.map(|ms| ms.saturating_sub(CLOCK_MARGIN_MS));
            let current = key.current.iter().map(|h| (h, None));
            let own = key.own.iter().filter(|_| !key.events.is_empty()).map(|h| (h, None));
            let earlier = key.earlier.iter().map(|h| (h, earliest));
            for (hash, since) in current.chain(earlier).chain(own) {
                idx.push((chunk_no * KEYS_PER_QUERY + i) as i64);
                rules.push(*rule);
                hashes.push(hash);
                not_before_ms.push(since);
            }
        }
        if hashes.is_empty() {
            continue;
        }
        let hits: Vec<(i64, String)> = sqlx::query_as(
            "SELECT DISTINCT k.idx, k.hash \
             FROM UNNEST($1::uuid[], $2::bigint[], $3::text[], $4::bigint[]) \
                  AS k(rule_id, idx, hash, not_before_ms) \
             JOIN alerts a ON a.rule_id = k.rule_id AND a.event_hash = k.hash \
             WHERE k.not_before_ms IS NULL \
                OR a.created_at >= to_timestamp(k.not_before_ms / 1000.0)",
        )
        .bind(&rules)
        .bind(&idx)
        .bind(&hashes)
        .bind(&not_before_ms)
        .fetch_all(pool)
        .await?;
        for (i, hash) in hits {
            let Some(i) = usize::try_from(i).ok().filter(|i| *i < keys.len()) else { continue };
            if keys[i].1.own.as_ref() == Some(&hash) {
                same_key.insert(i);
            } else {
                found[i] = true;
            }
        }
    }
    let mut out = Lookup { found, ..Default::default() };
    let mut by_rule: BTreeMap<Uuid, Vec<usize>> = BTreeMap::new();
    for (i, (rule, key)) in keys.iter().enumerate() {
        if !out.found[i]
            && !same_key.contains(&i)
            && !key.events.is_empty()
        {
            if without_groups.contains(rule) {
                out.bypassed_rules.insert(*rule);
            } else {
                by_rule.entry(*rule).or_default().push(i);
            }
        }
    }
    let started = Instant::now();
    for (rule, open) in by_rule {
        let left = GROUPS_TIMEOUT.saturating_sub(started.elapsed()).min(GROUPS_TIMEOUT_PER_RULE);
        if left < Duration::from_millis(100) {
            out.undecided.extend(open);
            continue;
        }
        let groups: Vec<(Uuid, &AlertKey)> = open.iter().map(|&i| keys[i]).collect();
        match find_groups_by_event(pool, &groups, left).await {
            Ok(hits) => {
                out.finished_rules.insert(rule);
                for (i, hit) in open.into_iter().zip(hits) {
                    out.found[i] = hit;
                }
            }
            Err(error) if is_timeout(&error) => {
                // Less than the full time says nothing about this rule.
                if left == GROUPS_TIMEOUT_PER_RULE {
                    out.slow_rules.insert(rule);
                }
                out.undecided.extend(open);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(out)
}

/// PostgreSQL stopped the statement (`query_canceled`).
fn is_timeout(error: &sqlx::Error) -> bool {
    error.as_database_error().and_then(|e| e.code()).as_deref() == Some("57014")
}

/// Rules whose lookup by event id takes too long. In memory only.
///
/// Their alerts wait for the next run. After [`SlowLookups::TRIES`] runs in a row they are stored
/// without that lookup: a second alert for the same events is better than none. The key of each
/// alert still keeps the same group from being stored twice.
#[derive(Debug, Default)]
pub(crate) struct SlowLookups(HashMap<Uuid, SlowRule>);

#[derive(Debug)]
struct SlowRule {
    timeouts: u32,
    last: Instant,
    /// A run has stored alerts without the lookup.
    bypassed: bool,
}

impl SlowLookups {
    const TRIES: u32 = 3;
    /// Then the lookup is tried again, but not before one run went on without it.
    const PAUSE: Duration = Duration::from_secs(3_600);
    /// How long a timeout counts. A rule may run only once a day.
    const REMEMBER: Duration = Duration::from_secs(72 * 3_600);

    /// Rules to look up without their groups now.
    pub(crate) fn skipped(&mut self, now: Instant) -> HashSet<Uuid> {
        self.0.retain(|_, rule| {
            let age = now.saturating_duration_since(rule.last);
            if rule.timeouts < Self::TRIES {
                age < Self::REMEMBER
            } else {
                !rule.bypassed || age < Self::PAUSE
            }
        });
        self.0.iter().filter(|(_, r)| r.timeouts >= Self::TRIES).map(|(id, _)| *id).collect()
    }

    pub(crate) fn note(&mut self, lookup: &Lookup, now: Instant) {
        for rule in &lookup.finished_rules {
            self.0.remove(rule);
        }
        for rule in &lookup.bypassed_rules {
            if let Some(slow) = self.0.get_mut(rule) {
                slow.bypassed = true;
            }
        }
        for rule in &lookup.slow_rules {
            let new = SlowRule { timeouts: 0, last: now, bypassed: false };
            let slow = self.0.entry(*rule).or_insert(new);
            slow.timeouts += 1;
            slow.last = now;
            if slow.timeouts == Self::TRIES {
                tracing::warn!(
                    rule_id = %rule,
                    "Looking up the earlier alerts of this rule takes too long; nano stores its alerts without it for an hour, at least for one run, so events can alert a second time"
                );
            }
        }
    }
}

/// Which of these groups hold only events that already have an alert of their rule. Alerts made
/// by an earlier query of the rule do not count: a new query may group the events another way.
async fn find_groups_by_event(
    pool: &PgPool,
    groups: &[(Uuid, &AlertKey)],
    timeout: Duration,
) -> Result<Vec<bool>, sqlx::Error> {
    let mut since: HashMap<Uuid, i64> = HashMap::new();
    let mut ids: HashSet<&str> = HashSet::new();
    for (rule, key) in groups {
        let first = key.event_ms.unwrap_or(0).saturating_sub(CLOCK_MARGIN_MS);
        since.entry(*rule).and_modify(|ms| *ms = first.min(*ms)).or_insert(first);
        ids.extend(key.events.iter().map(String::as_str));
    }
    let (rules, since): (Vec<Uuid>, Vec<i64>) = since.into_iter().unzip();
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(timeout.as_millis().to_string())
        .execute(&mut *tx)
        .await?;
    let rows: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT DISTINCT a.rule_id, e.event ->> '_id', a.event_hash \
         FROM UNNEST($1::uuid[], $2::bigint[]) AS q(rule_id, since_ms) \
         JOIN detection_rules r ON r.id = q.rule_id \
         JOIN alerts a ON a.rule_id = q.rule_id \
              AND a.created_at >= to_timestamp(q.since_ms / 1000.0) \
         CROSS JOIN LATERAL jsonb_array_elements( \
              CASE WHEN jsonb_typeof(a.matched_events) = 'array' \
                   THEN a.matched_events ELSE '[]'::jsonb END) AS e(event) \
         WHERE e.event ->> '_id' = ANY($3::text[]) \
           AND COALESCE((SELECT v.query FROM detection_rule_versions v \
                         WHERE v.rule_id = a.rule_id AND v.created_at <= a.created_at \
                         ORDER BY v.version_number DESC LIMIT 1), r.query) = r.query",
    )
    .bind(&rules)
    .bind(&since)
    .bind(ids.into_iter().collect::<Vec<_>>())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut alerted: HashMap<(Uuid, &str), HashSet<Option<&str>>> = HashMap::new();
    for (rule, id, hash) in &rows {
        alerted.entry((*rule, id)).or_default().insert(hash.as_deref());
    }
    Ok(groups
        .iter()
        .map(|(rule, key)| {
            key.events.iter().all(|id| {
                alerted.get(&(*rule, id.as_str())).is_some_and(|hashes| {
                    hashes.iter().any(|hash| hash.is_none() || *hash != key.own.as_deref())
                })
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nan_6345_a_slow_lookup_is_left_out_after_three_runs() {
        let (slow, fine) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let timed_out = Lookup {
            slow_rules: HashSet::from([slow]),
            finished_rules: HashSet::from([fine]),
            ..Default::default()
        };
        let now = Instant::now();
        let mut lookups = SlowLookups::default();
        for _ in 0..SlowLookups::TRIES {
            assert!(lookups.skipped(now).is_empty());
            lookups.note(&timed_out, now);
        }
        assert_eq!(lookups.skipped(now), HashSet::from([slow]));
        // In between, one lookup in time starts the count again.
        let mut lookups = SlowLookups::default();
        for _ in 0..5 {
            lookups.note(&timed_out, now);
            lookups.note(&timed_out, now);
            let finished = Lookup { finished_rules: HashSet::from([slow]), ..Default::default() };
            lookups.note(&finished, now);
            assert!(lookups.skipped(now).is_empty());
        }
    }

    /// Timeouts of a rule that runs every two hours or once a day add up too, and the run after
    /// the third one goes on without the lookup.
    #[test]
    fn nan_6345_a_slow_lookup_of_a_rule_that_runs_rarely_is_left_out_too() {
        let rule = Uuid::from_u128(1);
        let timed_out = Lookup { slow_rules: HashSet::from([rule]), ..Default::default() };
        let bypassed = Lookup { bypassed_rules: HashSet::from([rule]), ..Default::default() };
        for hours in [2, 24] {
            let mut now = Instant::now();
            let mut lookups = SlowLookups::default();
            for _ in 0..2 {
                for run in 1..=3 {
                    assert!(lookups.skipped(now).is_empty(), "every {hours} h, run {run}");
                    lookups.note(&timed_out, now);
                    now += Duration::from_secs(hours * 3_600);
                }
                // Runs of other rules in between do not use it up.
                assert_eq!(lookups.skipped(now), HashSet::from([rule]), "every {hours} h");
                lookups.note(&Lookup::default(), now);
                assert_eq!(lookups.skipped(now), HashSet::from([rule]), "every {hours} h");
                lookups.note(&bypassed, now);
                // Used once and older than an hour: the lookup is tried again.
                now += Duration::from_secs(hours * 3_600);
            }
        }
        let mut lookups = SlowLookups::default();
        let now = Instant::now();
        lookups.note(&timed_out, now);
        lookups.note(&timed_out, now);
        assert!(lookups.skipped(now + Duration::from_secs(73 * 3_600)).is_empty());
        assert!(lookups.0.is_empty(), "old timeouts are forgotten");
    }
}

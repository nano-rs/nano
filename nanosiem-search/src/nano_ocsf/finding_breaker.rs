// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-rule OCSF `class_uid = 2004` finding rate cap for SCHEDULED detection runs (Design 2A).
//!
//! Tier-0 real-time signals are already throttled at `600/min` per rule at ingest, but a
//! scheduled (Tier-1) or 72h back-check run had no ceiling: one noisy rule over a wide window
//! could flood `2004` findings into `nano/spool`, drowning `dataset=signals`, `dataset=risk`
//! and every risk rollup. [`FindingRateBreaker`] caps each rule's findings
//!
//! - per run (`NANO_DETECTION_MAX_FINDINGS_PER_RULE_PER_RUN`, default `500`), and
//! - per UTC hour (`NANO_DETECTION_MAX_FINDINGS_PER_RULE_PER_HOUR`, default `5000`),
//!
//! and replaces the suppressed tail with ONE summary `2004` warning finding per tripped
//! `(tenant, rule)` so the suppression is visible and searchable. Other rules are never
//! affected. PostgreSQL alerts are not touched (alert storms are governed separately by
//! `max_alerts_per_rule_per_tick`); only the `2004` emission is capped.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{json, Value};

/// Default per-rule cap on `2004` findings emitted by one scheduled run.
pub const DEFAULT_MAX_FINDINGS_PER_RULE_PER_RUN: usize = 500;
/// Default per-rule cap on `2004` findings emitted per UTC hour across scheduled runs.
pub const DEFAULT_MAX_FINDINGS_PER_RULE_PER_HOUR: usize = 5_000;
/// Env override for [`DEFAULT_MAX_FINDINGS_PER_RULE_PER_RUN`].
pub const MAX_FINDINGS_PER_RULE_PER_RUN_ENV: &str = "NANO_DETECTION_MAX_FINDINGS_PER_RULE_PER_RUN";
/// Env override for [`DEFAULT_MAX_FINDINGS_PER_RULE_PER_HOUR`].
pub const MAX_FINDINGS_PER_RULE_PER_HOUR_ENV: &str =
    "NANO_DETECTION_MAX_FINDINGS_PER_RULE_PER_HOUR";
/// `unmapped` key marking a summary finding emitted by the breaker.
pub const FINDING_RATE_CAP_MARKER: &str = "nano_finding_rate_cap";
/// `finding_info.types` / `metadata.labels` value of a breaker summary finding. Risk rollups
/// exclude findings carrying it (`not_live_bakein_finding_filter`).
pub const FINDING_RATE_CAP_TYPE: &str = "finding_rate_cap";

const HOUR_MS: i64 = 3_600_000;
/// Upper bound on tracked `(tenant, rule)` hourly counters (guards against rule-id churn).
/// Past it, rules not yet tracked this hour keep only the per-run cap.
pub const MAX_BREAKER_RULES: usize = 10_000;

/// Caps for [`FindingRateBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindingRateBreakerConfig {
    pub max_per_rule_per_run: usize,
    pub max_per_rule_per_hour: usize,
}

impl Default for FindingRateBreakerConfig {
    fn default() -> Self {
        Self {
            max_per_rule_per_run: DEFAULT_MAX_FINDINGS_PER_RULE_PER_RUN,
            max_per_rule_per_hour: DEFAULT_MAX_FINDINGS_PER_RULE_PER_HOUR,
        }
    }
}

impl FindingRateBreakerConfig {
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with<F: Fn(&str) -> Option<String>>(get: F) -> Self {
        let parse = |k: &str, d: usize| {
            get(k)
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(d)
        };
        let run = parse(MAX_FINDINGS_PER_RULE_PER_RUN_ENV, DEFAULT_MAX_FINDINGS_PER_RULE_PER_RUN);
        let hour = parse(MAX_FINDINGS_PER_RULE_PER_HOUR_ENV, DEFAULT_MAX_FINDINGS_PER_RULE_PER_HOUR);
        Self {
            max_per_rule_per_run: run,
            max_per_rule_per_hour: hour.max(run),
        }
    }
}

/// One `(tenant, rule)` whose findings were capped in a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressedRuleFindings {
    pub tenant_id: Option<String>,
    pub rule_id: String,
    pub rule_name: String,
    pub emitted: usize,
    pub suppressed: usize,
    /// `"run"` or `"hour"`: which ceiling bound the cut.
    pub cap_kind: &'static str,
    pub cap: usize,
}

/// Stateful per-rule `2004` finding circuit breaker (hourly counters survive across runs).
pub struct FindingRateBreaker {
    config: FindingRateBreakerConfig,
    /// `(tenant, rule_id) -> (hour_bucket_ms, emitted_in_hour)`.
    hourly: Mutex<HashMap<(Option<String>, String), (i64, usize)>>,
}

impl FindingRateBreaker {
    pub fn new(config: FindingRateBreakerConfig) -> Self {
        Self {
            config,
            hourly: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> FindingRateBreakerConfig {
        self.config
    }

    /// Cap `pending` (tenant -> findings) in place. Findings past a rule's run / hourly cap are
    /// dropped and ONE summary warning finding per tripped `(tenant, rule)` is appended.
    /// Findings without a rule id (and previous summaries) pass through uncapped.
    pub fn apply(
        &self,
        pending: &mut HashMap<Option<String>, Vec<Value>>,
        now_ms: i64,
    ) -> Vec<SuppressedRuleFindings> {
        let hour_bucket = now_ms.div_euclid(HOUR_MS) * HOUR_MS;
        let mut hourly = self.hourly.lock().unwrap_or_else(|e| e.into_inner());
        // Keep the current hour and anything newer: an NTP step backwards across an hour edge
        // must not wipe the counters (audit P2-3). Older buckets are reset on access.
        hourly.retain(|_, (bucket, _)| *bucket >= hour_bucket.saturating_sub(HOUR_MS));
        let mut untracked: usize = 0;
        let mut tripped: Vec<SuppressedRuleFindings> = Vec::new();

        let mut tenants: Vec<Option<String>> = pending.keys().cloned().collect();
        tenants.sort();
        for tenant in tenants {
            let Some(findings) = pending.get_mut(&tenant) else {
                continue;
            };
            let mut run_counts: HashMap<String, usize> = HashMap::new();
            let mut suppressed: HashMap<String, (usize, &'static str, usize, String)> =
                HashMap::new();
            let mut kept: Vec<Value> = Vec::with_capacity(findings.len());
            for finding in findings.drain(..) {
                let Some(rule_id) = finding_rule_id(&finding) else {
                    kept.push(finding);
                    continue;
                };
                let key = (tenant.clone(), rule_id.clone());
                if !hourly.contains_key(&key) && hourly.len() >= MAX_BREAKER_RULES {
                    hourly.retain(|_, (bucket, _)| *bucket >= hour_bucket);
                }
                let mut hour_entry = if hourly.contains_key(&key) || hourly.len() < MAX_BREAKER_RULES
                {
                    let e = hourly.entry(key).or_insert((hour_bucket, 0));
                    if e.0 < hour_bucket {
                        *e = (hour_bucket, 0);
                    }
                    Some(e)
                } else {
                    untracked += 1;
                    None
                };
                let run_count = run_counts.entry(rule_id.clone()).or_insert(0);
                let over_run = *run_count >= self.config.max_per_rule_per_run;
                let over_hour = hour_entry
                    .as_ref()
                    .is_some_and(|e| e.1 >= self.config.max_per_rule_per_hour);
                if over_run || over_hour {
                    let (kind, cap) = if over_hour {
                        ("hour", self.config.max_per_rule_per_hour)
                    } else {
                        ("run", self.config.max_per_rule_per_run)
                    };
                    let slot = suppressed
                        .entry(rule_id)
                        .or_insert((0, kind, cap, finding_rule_name(&finding)));
                    slot.0 += 1;
                    continue;
                }
                *run_count += 1;
                if let Some(e) = hour_entry.as_mut() {
                    e.1 += 1;
                }
                kept.push(finding);
            }
            let mut rules: Vec<_> = suppressed.into_iter().collect();
            rules.sort_by(|a, b| a.0.cmp(&b.0));
            for (rule_id, (count, kind, cap, rule_name)) in rules {
                let emitted = run_counts.get(&rule_id).copied().unwrap_or(0);
                let entry = SuppressedRuleFindings {
                    tenant_id: tenant.clone(),
                    rule_id,
                    rule_name,
                    emitted,
                    suppressed: count,
                    cap_kind: kind,
                    cap,
                };
                tracing::warn!(
                    rule_id = %entry.rule_id,
                    rule_name = %entry.rule_name,
                    tenant = entry.tenant_id.as_deref().unwrap_or("default"),
                    emitted = entry.emitted,
                    suppressed = entry.suppressed,
                    cap_kind = entry.cap_kind,
                    cap = entry.cap,
                    "Scheduled detection finding rate cap tripped; suppressed 2004 findings replaced by one summary finding"
                );
                metrics::counter!("nanosiem_detection_findings_rate_capped_total")
                    .increment(entry.suppressed as u64);
                kept.push(build_rate_cap_summary_finding(&entry, now_ms));
                tripped.push(entry);
            }
            *findings = kept;
        }
        if untracked > 0 {
            tracing::warn!(
                untracked,
                max_rules = MAX_BREAKER_RULES,
                "finding rate breaker rule table full; per-hour cap skipped for untracked rules (per-run cap still applies)"
            );
        }
        tripped
    }
}

/// Rule id of a `2004` finding (`finding_info.analytic.uid`), ignoring breaker summaries.
fn finding_rule_id(finding: &Value) -> Option<String> {
    if finding
        .get("unmapped")
        .and_then(|u| u.get(FINDING_RATE_CAP_MARKER))
        .is_some()
    {
        return None;
    }
    finding
        .get("finding_info")
        .and_then(|fi| fi.get("analytic"))
        .and_then(|a| a.get("uid"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn finding_rule_name(finding: &Value) -> String {
    finding
        .get("finding_info")
        .and_then(|fi| fi.get("analytic"))
        .and_then(|a| a.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// One OCSF `2004` warning finding summarizing a tripped breaker (risk score `0`, so it never
/// inflates entity risk).
pub fn build_rate_cap_summary_finding(entry: &SuppressedRuleFindings, now_ms: i64) -> Value {
    let uid = uuid::Uuid::now_v7().to_string();
    let title = format!(
        "Finding rate cap reached for rule {}",
        if entry.rule_name.is_empty() {
            entry.rule_id.as_str()
        } else {
            entry.rule_name.as_str()
        }
    );
    let message = format!(
        "{} more findings from this rule were not stored this {} (limit {} per {}). The alerts \
         were still evaluated; tune the rule or raise the limit to keep every finding.",
        entry.suppressed, entry.cap_kind, entry.cap, entry.cap_kind
    );
    let mut metadata = json!({
        "version": "1.10.0",
        "uid": uid,
        "log_source": "signals",
        "log_name": "signals",
        "product": { "name": "nano", "vendor_name": "nano" },
        "labels": [FINDING_RATE_CAP_TYPE],
    });
    if let Some(tid) = entry.tenant_id.as_deref().filter(|t| !t.trim().is_empty()) {
        metadata["tenant_uid"] = json!(tid);
    }
    json!({
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200401,
        "time": now_ms,
        "severity_id": 2,
        "severity": "Low",
        "status_id": 1,
        "status": "New",
        "is_alert": false,
        "risk_score": 0,
        "count": entry.suppressed,
        "source_type": "signals",
        "message": message,
        "metadata": metadata,
        "finding_info": {
            "uid": uid,
            "title": title,
            "types": [FINDING_RATE_CAP_TYPE],
            "analytic": {
                "uid": entry.rule_id,
                "name": entry.rule_name,
                "type_id": 1,
                "type": "Rule",
            },
        },
        "unmapped": {
            FINDING_RATE_CAP_MARKER: {
                "rule_id": entry.rule_id,
                "suppressed": entry.suppressed,
                "emitted": entry.emitted,
                "cap_kind": entry.cap_kind,
                "cap": entry.cap,
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(rule: &str, n: usize) -> Value {
        json!({
            "class_uid": 2004,
            "risk_score": 10,
            "finding_info": { "uid": format!("f-{rule}-{n}"), "analytic": { "uid": rule, "name": format!("Rule {rule}") } },
        })
    }

    fn count_rule(v: &[Value], rule: &str) -> usize {
        v.iter()
            .filter(|f| finding_rule_id(f).as_deref() == Some(rule))
            .count()
    }

    #[test]
    fn breaker_caps_noisy_rule_emits_one_summary_and_spares_other_rules() {
        let breaker = FindingRateBreaker::new(FindingRateBreakerConfig {
            max_per_rule_per_run: 500,
            max_per_rule_per_hour: 5_000,
        });
        let mut pending: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        let mut v: Vec<Value> = (0..2_000).map(|i| finding("noisy", i)).collect();
        v.extend((0..40).map(|i| finding("quiet", i)));
        v.push(json!({ "class_uid": 2004, "finding_info": { "uid": "no-rule" } }));
        pending.insert(None, v);

        let tripped = breaker.apply(&mut pending, 1_760_000_000_000);
        assert_eq!(tripped.len(), 1);
        assert_eq!(tripped[0].rule_id, "noisy");
        assert_eq!(tripped[0].suppressed, 1_500);
        assert_eq!(tripped[0].cap_kind, "run");

        let out = &pending[&None];
        assert_eq!(count_rule(out, "noisy"), 500, "capped at per-run limit");
        assert_eq!(count_rule(out, "quiet"), 40, "other rules untouched");
        let summaries: Vec<&Value> = out
            .iter()
            .filter(|f| f["unmapped"].get(FINDING_RATE_CAP_MARKER).is_some())
            .collect();
        assert_eq!(summaries.len(), 1, "exactly one summary warning finding");
        let s = summaries[0];
        assert_eq!(s["class_uid"], json!(2004));
        assert_eq!(s["risk_score"], json!(0), "summary never adds entity risk");
        assert_eq!(s["unmapped"][FINDING_RATE_CAP_MARKER]["suppressed"], json!(1_500));
        assert_eq!(s["finding_info"]["analytic"]["uid"], json!("noisy"));
        assert!(out.iter().any(|f| f["finding_info"]["uid"] == json!("no-rule")));
        assert_eq!(out.len(), 500 + 40 + 1 + 1);
    }

    #[test]
    fn hourly_ceiling_carries_across_runs_and_resets_next_hour_per_tenant() {
        let breaker = FindingRateBreaker::new(FindingRateBreakerConfig {
            max_per_rule_per_run: 300,
            max_per_rule_per_hour: 500,
        });
        let t0 = 1_760_000_400_000i64; // inside one hour
        let run = |n: usize, tenant: Option<&str>, at: i64| {
            let mut p: HashMap<Option<String>, Vec<Value>> = HashMap::new();
            p.insert(tenant.map(str::to_string), (0..n).map(|i| finding("r", i)).collect());
            let tripped = breaker.apply(&mut p, at);
            (count_rule(&p[&tenant.map(str::to_string)], "r"), tripped)
        };
        let (a, t) = run(300, None, t0);
        assert_eq!((a, t.len()), (300, 0));
        let (b, t) = run(300, None, t0 + 60_000);
        assert_eq!(b, 200, "hourly ceiling 500 leaves 200");
        assert_eq!(t[0].cap_kind, "hour");
        // A different tenant has its own budget.
        let (c, _) = run(300, Some("acme"), t0 + 60_000);
        assert_eq!(c, 300);
        // Next hour resets.
        let (d, t) = run(300, None, t0 + HOUR_MS);
        assert_eq!((d, t.len()), (300, 0));
    }

    /// Audit P2-3: a clock step backwards across an hour edge keeps the hourly counters.
    #[test]
    fn backwards_clock_step_across_hour_edge_keeps_hourly_counters() {
        let breaker = FindingRateBreaker::new(FindingRateBreakerConfig {
            max_per_rule_per_run: 300,
            max_per_rule_per_hour: 500,
        });
        let hour = 1_760_000_400_000i64.div_euclid(HOUR_MS) * HOUR_MS;
        let run = |n: usize, at: i64| {
            let mut p: HashMap<Option<String>, Vec<Value>> = HashMap::new();
            p.insert(None, (0..n).map(|i| finding("r", i)).collect());
            breaker.apply(&mut p, at);
            count_rule(&p[&None], "r")
        };
        assert_eq!(run(300, hour + 5), 300);
        // NTP steps the clock 10ms back, into the previous hour.
        assert_eq!(run(300, hour - 5), 200, "counters survive the step; hourly cap holds");
        // Forward again into the same hour: still capped.
        assert_eq!(run(300, hour + 10), 0);
        // A genuinely new hour resets.
        assert_eq!(run(300, hour + HOUR_MS), 300);
    }

    /// Audit P2-3: rule churn cannot grow the hourly table past `MAX_BREAKER_RULES`.
    #[test]
    fn hourly_table_is_bounded_under_rule_churn() {
        let breaker = FindingRateBreaker::new(FindingRateBreakerConfig::default());
        let t0 = 1_760_000_400_000i64;
        for batch in 0..3 {
            let mut p: HashMap<Option<String>, Vec<Value>> = HashMap::new();
            p.insert(
                None,
                (0..(MAX_BREAKER_RULES / 2 + 100))
                    .map(|i| finding(&format!("rule-{batch}-{i}"), 0))
                    .collect(),
            );
            breaker.apply(&mut p, t0 + batch as i64 * 60_000);
            assert!(breaker.hourly.lock().unwrap().len() <= MAX_BREAKER_RULES);
            // Untracked rules still pass (per-run cap only).
            assert_eq!(p[&None].len(), MAX_BREAKER_RULES / 2 + 100);
        }
        // Next hour: stale entries make room again for new rules.
        let mut p: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        p.insert(None, vec![finding("fresh", 0)]);
        breaker.apply(&mut p, t0 + 2 * HOUR_MS);
        let table = breaker.hourly.lock().unwrap();
        assert!(table.contains_key(&(None, "fresh".to_string())));
        assert!(table.len() <= MAX_BREAKER_RULES);
    }

    #[test]
    fn config_from_env_keeps_hour_at_least_run() {
        let cfg = FindingRateBreakerConfig::from_env_with(|k| match k {
            MAX_FINDINGS_PER_RULE_PER_RUN_ENV => Some("800".into()),
            MAX_FINDINGS_PER_RULE_PER_HOUR_ENV => Some("100".into()),
            _ => None,
        });
        assert_eq!(cfg.max_per_rule_per_run, 800);
        assert_eq!(cfg.max_per_rule_per_hour, 800);
        assert_eq!(
            FindingRateBreakerConfig::from_env_with(|_| None),
            FindingRateBreakerConfig::default()
        );
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later
//! FABLE Wave 2, Scenario D: a Redis (Valkey) outage against every component
//! nanosiem-api wires to `REDIS_URL` (`state/constructors.rs`):
//!
//! | component                 | policy while Redis is down                   |
//! |---------------------------|----------------------------------------------|
//! | PresenceTracker (ent.)    | degraded: local in-process mirror            |
//! | MarketplaceCoverageCache  | fail-open: cache miss, caller recomputes     |
//! | SearchResultCache         | fail-open: cache miss, caller runs the query |
//! | RuleTestAdmission         | fail-closed: `Unavailable` (HTTP 503)        |
//! | JWT JTI denylist (open)   | fail-open: token accepted unless revoked on  |
//! |                           | this pod (Postgres re-sync covers the rest)  |
//! | JWT JTI denylist (closed) | fail-closed: `RevocationUnavailable` (503)   |
//!
//! Each component runs operations in a loop from several concurrent workers
//! (like concurrent HTTP requests) while the Redis container is stopped for
//! 10 s and started again. The test asserts: no panic, no hang (every
//! operation returns within a stated bound), the documented degraded behavior
//! during the outage, and automatic recovery of the SAME component instance
//! after the restart, proven by a fresh client reading the write back.
//!
//! Env-gated (no `#[ignore]`):
//! - `R2FIX_REDIS_URL`, e.g. `redis://127.0.0.1:18449`
//! - `R2FIX_REDIS_CONTAINER`, the container name; must start with `r2fix-`
//!
//! ```text
//! docker run -d --name r2fix-redis -p 127.0.0.1:18449:6379 redis:7
//! R2FIX_REDIS_URL=redis://127.0.0.1:18449 R2FIX_REDIS_CONTAINER=r2fix-redis \
//!   cargo test --release -p nanosiem-api --features enterprise \
//!   --test fable2_redis_outage -- --nocapture
//! docker rm -f r2fix-redis
//! ```

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nanosiem_core::auth::ScopeSet;
use nanosiem_core::auth::token::{redis_denylist_from_url, TokenConfig, TokenError, TokenService};
use nanosiem_core::marketplace::{MarketplaceCoverage, MarketplaceCoverageCache};
use nanosiem_core::{SearchRequest, SearchResponse, TimeRangeInput};
use nanosiem_rules::{RuleTestAdmission, RuleTestAdmissionError};
use nanosiem_search::cache::SearchResultCache;
use uuid::Uuid;

/// How long the container stays stopped.
const OUTAGE: Duration = Duration::from_secs(10);
/// An operation still pending after this long counts as a hang (deadlock).
const OP_HANG_BOUND: Duration = Duration::from_secs(30);
/// Concurrent workers per component (concurrent requests on one replica).
const WORKERS: usize = 4;
/// Pause between operations of one worker.
const PACE: Duration = Duration::from_millis(50);
/// Every component must be healthy again this long after Redis answers PING.
const RECOVERY_BOUND: Duration = Duration::from_secs(15);

/// Max single-operation latency allowed while Redis is down, per component.
/// Measured worst cases are in the report printed by the test.
fn outage_latency_bound(component: &str) -> Duration {
    match component {
        // Retries 4 x 750 ms timeout + 3 x 250 ms delay = 3.75 s by design
        // (NAN-5214), paid by every request whose JTI misses the local map.
        "token_fail_open" | "token_fail_closed" => Duration::from_millis(4_500),
        // 2 s connect/command bound in RuleTestAdmission.
        "rule_test_admission" => Duration::from_millis(2_500),
        // Each Redis round trip is bounded at 750 ms; an op is heartbeat +
        // list page (presence), SETEX + GET (marketplace), or SETEX + GET +
        // PTTL (search cache). Plus 250 ms of slack.
        "presence" | "marketplace_cache" => Duration::from_millis(2 * 750 + 250),
        "search_result_cache" => Duration::from_millis(3 * 750 + 250),
        other => panic!("no latency bound for {other}"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    /// Normal Redis-backed behavior.
    Healthy,
    /// The documented outage behavior (local fallback, miss, or 503).
    Degraded,
    /// Anything else: a wrong answer.
    Broken(String),
    /// Did not return within `OP_HANG_BOUND`.
    Hung,
}

#[derive(Clone, Debug)]
struct Sample {
    start: Instant,
    end: Instant,
    /// Request-path latency (verifier-only reads excluded).
    latency: Duration,
    outcome: Outcome,
}

tokio::task_local! {
    /// Time an op spent in verifier-only reads (excluded from its latency).
    static VERIFY_NANOS: std::cell::Cell<u64>;
}

type OpFuture = Pin<Box<dyn Future<Output = Outcome> + Send>>;
type Op = Arc<dyn Fn(u64) -> OpFuture + Send + Sync>;

struct Component {
    name: &'static str,
    op: Op,
    samples: Arc<Mutex<Vec<Sample>>>,
}

fn env_gate() -> Option<(String, String)> {
    let url = std::env::var("R2FIX_REDIS_URL").ok().filter(|v| !v.is_empty());
    let container = std::env::var("R2FIX_REDIS_CONTAINER").ok().filter(|v| !v.is_empty());
    match (url, container) {
        (Some(url), Some(container)) => {
            assert!(
                container.starts_with("r2fix-"),
                "R2FIX_REDIS_CONTAINER must name an r2fix- container, got {container}"
            );
            Some((url, container))
        }
        _ => None,
    }
}

fn docker(args: &[&str]) -> std::process::Output {
    Command::new("docker").args(args).output().expect("docker CLI runs")
}

/// A fresh `redis-cli` inside the container: an independent client.
fn redis_cli(container: &str, args: &[&str]) -> String {
    let mut full = vec!["exec", container, "redis-cli"];
    full.extend_from_slice(args);
    let out = docker(&full);
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

async fn wait_for_ping(container: &str, bound: Duration) {
    let deadline = Instant::now() + bound;
    loop {
        if redis_cli(container, &["PING"]) == "PONG" {
            return;
        }
        assert!(Instant::now() < deadline, "Redis did not answer PING within {bound:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn token_config() -> TokenConfig {
    TokenConfig {
        jwt_secret: "fable2-redis-outage-test-secret-0123456789abcdef".to_string(),
        access_token_ttl: 900,
        refresh_token_ttl: 3600,
        issuer: "nanosiem".to_string(),
        audience: "nanosiem-api".to_string(),
    }
}

async fn token_service(url: &str, fail_closed: bool) -> TokenService {
    let service = TokenService::new(token_config());
    service.set_revocation_fail_closed(fail_closed);
    service.set_redis(redis_denylist_from_url(url).await.expect("denylist connects"));
    service
}

fn search_request(tag: &str) -> SearchRequest {
    let start = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    SearchRequest {
        query: format!("class_uid=3002 fable2_{tag}"),
        time_range: TimeRangeInput { start, end: start + chrono::Duration::hours(1) },
        limit: Some(10),
        offset: None,
        include_sql: None,
        skip_histogram: false,
        skip_field_stats: false,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: None,
        dataset: None,
        deep_scan: None,
    }
}

fn search_response(marker: u64) -> SearchResponse {
    SearchResponse {
        results: vec![serde_json::json!({ "marker": marker })],
        total_count: 1,
        execution_time_ms: 1,
        server_wall_ms: None,
        queue_wait_ms: None,
        fields: Vec::new(),
        generated_sql: None,
        histogram: None,
        warnings: None,
        cost_score: None,
        display_type: None,
        column_order: None,
        truncated: false,
        deep_scan: None,
    }
}

fn coverage(marker: i64) -> MarketplaceCoverage {
    MarketplaceCoverage {
        artifacts: vec![],
        computed_at: chrono::DateTime::from_timestamp(1_700_000_000 + marker, 0).unwrap(),
        telemetry_available: true,
    }
}

/// Set by the driver while the container is stopped; used only to label a
/// fail-open acceptance of a valid token, which looks the same either way.
static REDIS_DOWN: AtomicBool = AtomicBool::new(false);

fn is_redis_up() -> bool {
    !REDIS_DOWN.load(Ordering::SeqCst)
}

fn boxed<F: Future<Output = Outcome> + Send + 'static>(f: F) -> OpFuture {
    Box::pin(f)
}

fn spawn_workers(component: &Component, stop: Arc<AtomicBool>) -> Vec<tokio::task::JoinHandle<()>> {
    (0..WORKERS)
        .map(|worker| {
            let op = Arc::clone(&component.op);
            let samples = Arc::clone(&component.samples);
            let stop = Arc::clone(&stop);
            tokio::spawn(async move {
                let mut seq = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    let id = (worker as u64) << 32 | seq;
                    seq += 1;
                    let start = Instant::now();
                    let (outcome, verify) = VERIFY_NANOS
                        .scope(std::cell::Cell::new(0), async {
                            let outcome = match tokio::time::timeout(OP_HANG_BOUND, op(id)).await {
                                Ok(outcome) => outcome,
                                Err(_) => Outcome::Hung,
                            };
                            (outcome, Duration::from_nanos(VERIFY_NANOS.with(|v| v.get())))
                        })
                        .await;
                    let end = Instant::now();
                    let latency = (end - start).saturating_sub(verify);
                    samples.lock().unwrap().push(Sample { start, end, latency, outcome });
                    tokio::time::sleep(PACE).await;
                }
            })
        })
        .collect()
}

/// When the component first answered Healthy for an op started after `since`
/// and stayed healthy for every later op.
fn recovered_at(samples: &[Sample], since: Instant) -> Option<Instant> {
    let after: Vec<&Sample> = samples.iter().filter(|s| s.start >= since).collect();
    let last_bad = after.iter().rposition(|s| s.outcome != Outcome::Healthy);
    let first_good = match last_bad {
        Some(i) => after.get(i + 1)?,
        None => after.first()?,
    };
    Some(first_good.end)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn redis_outage_every_api_component_degrades_and_recovers() {
    let Some((url, container)) = env_gate() else {
        println!("skipped: set R2FIX_REDIS_URL and R2FIX_REDIS_CONTAINER (an r2fix- container) to run");
        return;
    };
    wait_for_ping(&container, Duration::from_secs(10)).await;
    assert_eq!(redis_cli(&container, &["FLUSHALL"]), "OK");

    // ---- Build every component exactly like constructors.rs does. ----
    #[cfg(feature = "enterprise")]
    let presence = nanosiem_enterprise::PresenceTracker::try_with_redis_url(&url).await;
    // A second replica's tracker: it only sees what reached Redis.
    #[cfg(feature = "enterprise")]
    let presence_peer = nanosiem_enterprise::PresenceTracker::try_with_redis_url(&url).await;
    let marketplace = MarketplaceCoverageCache::try_with_redis_url(&url).await;
    let search_cache = SearchResultCache::connect(&url).await.expect("search cache connects");
    let admission = RuleTestAdmission::try_with_redis_url(&url).await;
    let token_open = Arc::new(token_service(&url, false).await);
    let token_closed = Arc::new(token_service(&url, true).await);
    // Another API pod sharing the denylist: it revokes a token before the
    // outage so the fail-open pod can only learn of it through Redis.
    let token_peer = token_service(&url, false).await;

    let user = Uuid::now_v7();
    let valid_token = token_open
        .create_access_token_for_session(user, vec!["analyst".into()], Uuid::now_v7())
        .unwrap();
    let revoked_elsewhere = token_peer
        .create_access_token_for_session(user, vec!["analyst".into()], Uuid::now_v7())
        .unwrap();
    let revoked_claims = token_peer.decode_token_claims(&revoked_elsewhere).unwrap();
    token_peer
        .revoke_token_durable(revoked_claims.jti, revoked_claims.exp)
        .await
        .expect("peer revocation reaches Redis");
    let valid_closed = token_closed
        .create_access_token_for_session(user, vec!["analyst".into()], Uuid::now_v7())
        .unwrap();

    let mut components: Vec<Component> = Vec::new();
    let mut add = |name: &'static str, op: Op| {
        components.push(Component { name, op, samples: Arc::new(Mutex::new(Vec::new())) });
    };

    #[cfg(feature = "enterprise")]
    {
        // Heartbeat (POST /api/cases/:id/presence) + list-page count over 25
        // cases (GET /api/cases). Healthy: the peer replica sees the viewer
        // (Redis). Degraded: only this replica's local mirror counts it.
        let cases: Arc<Vec<Uuid>> = Arc::new((0..25).map(|_| Uuid::now_v7()).collect());
        let (tracker, peer) = (presence.clone(), presence_peer.clone());
        add(
            "presence",
            Arc::new(move |id| {
                let (tracker, peer, cases) = (tracker.clone(), peer.clone(), Arc::clone(&cases));
                boxed(async move {
                    let case = cases[(id % cases.len() as u64) as usize];
                    let viewer = Uuid::now_v7();
                    tracker.heartbeat(case, viewer).await;
                    let local = tracker.viewer_count_per_case(&cases, None).await;
                    // The peer read is the verifier, not part of the request
                    // path; its time is excluded from the measured latency.
                    let verify = Instant::now();
                    let seen_by_peer = peer.viewer_count(case, None).await;
                    VERIFY_NANOS.with(|v| v.set(verify.elapsed().as_nanos() as u64));
                    let mine = local.get(&case).copied().unwrap_or(0);
                    if mine == 0 {
                        Outcome::Broken("the heartbeat's own replica counts 0 viewers".into())
                    } else if seen_by_peer > 0 {
                        Outcome::Healthy
                    } else {
                        Outcome::Degraded
                    }
                })
            }),
        );
    }

    {
        let cache = marketplace.clone();
        add(
            "marketplace_cache",
            Arc::new(move |id| {
                let cache = cache.clone();
                boxed(async move {
                    let scope: BTreeSet<String> = [format!("src{}", id % 3)].into_iter().collect();
                    cache.set(&scope, &coverage(id as i64)).await;
                    match cache.get(&scope).await {
                        Some(_) => Outcome::Healthy,
                        None => Outcome::Degraded,
                    }
                })
            }),
        );
    }

    {
        let cache = search_cache.clone();
        add(
            "search_result_cache",
            Arc::new(move |id| {
                let cache = cache.clone();
                boxed(async move {
                    let scope = ScopeSet::unrestricted();
                    let request = search_request(&format!("w{}", id >> 32));
                    cache.set(&request, &search_response(id), &scope).await;
                    let hit = cache.get(&request, &scope).await;
                    let _age = cache.age_secs(&SearchResultCache::cache_key(&request, &scope)).await;
                    match hit {
                        Some(_) => Outcome::Healthy,
                        None => Outcome::Degraded,
                    }
                })
            }),
        );
    }

    {
        let admission = admission.clone();
        add(
            "rule_test_admission",
            Arc::new(move |_| {
                let admission = admission.clone();
                boxed(async move {
                    match admission.acquire(Uuid::now_v7()).await {
                        Ok(Some(permit)) => {
                            drop(permit);
                            Outcome::Healthy
                        }
                        Err(RuleTestAdmissionError::Unavailable) => Outcome::Degraded,
                        Ok(None) => Outcome::Broken("a fresh user was refused as busy".into()),
                    }
                })
            }),
        );
    }

    {
        let service = Arc::clone(&token_open);
        let (valid, revoked) = (valid_token.clone(), revoked_elsewhere.clone());
        add(
            "token_fail_open",
            Arc::new(move |id| {
                let (service, valid, revoked) = (Arc::clone(&service), valid.clone(), revoked.clone());
                boxed(async move {
                    // Alternate: even ops check a valid token (must always be
                    // accepted), odd ops the token revoked on another pod.
                    if id % 2 == 0 {
                        return match service.validate_access_token_async(&valid).await {
                            Ok(_) if is_redis_up() => Outcome::Healthy,
                            Ok(_) => Outcome::Degraded,
                            Err(e) => Outcome::Broken(format!("valid token refused in fail-open mode: {e}")),
                        };
                    }
                    match service.validate_access_token_async(&revoked).await {
                        // Redis consulted: the cross-pod revocation is enforced.
                        Err(TokenError::Invalid(msg)) if msg.contains("revoked") => Outcome::Healthy,
                        // Fail-open: Redis unreadable, cross-pod revocation unseen.
                        Ok(_) => Outcome::Degraded,
                        Err(e) => Outcome::Broken(format!("unexpected error: {e}")),
                    }
                })
            }),
        );
    }

    {
        let service = Arc::clone(&token_closed);
        let valid = valid_closed.clone();
        add(
            "token_fail_closed",
            Arc::new(move |_| {
                let (service, valid) = (Arc::clone(&service), valid.clone());
                boxed(async move {
                    match service.validate_access_token_async(&valid).await {
                        Ok(_) => Outcome::Healthy,
                        Err(TokenError::RevocationUnavailable) => Outcome::Degraded,
                        Err(e) => Outcome::Broken(format!("unexpected error: {e}")),
                    }
                })
            }),
        );
    }

    // ---- Run: baseline, outage, recovery. ----
    let stop = Arc::new(AtomicBool::new(false));
    let handles: Vec<_> = components.iter().flat_map(|c| spawn_workers(c, Arc::clone(&stop))).collect();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let outage_begin = Instant::now();
    REDIS_DOWN.store(true, Ordering::SeqCst);
    let stopped = docker(&["stop", "-t", "5", &container]);
    assert!(stopped.status.success(), "docker stop failed: {stopped:?}");
    let outage_confirmed = Instant::now();
    println!("redis stopped ({} ms to stop)", (outage_confirmed - outage_begin).as_millis());

    // One-off writes during the outage: logout on each token mode.
    let jti = Uuid::now_v7();
    let exp = chrono::Utc::now().timestamp() + 900;
    let t = Instant::now();
    let revoke_open = token_open.revoke_token_durable(jti, exp).await;
    let revoke_open_ms = t.elapsed().as_millis();
    let t = Instant::now();
    let revoke_closed = token_closed.revoke_token_durable(Uuid::now_v7(), exp).await;
    let revoke_closed_ms = t.elapsed().as_millis();
    assert!(revoke_open.is_ok(), "fail-open revoke must not error: {revoke_open:?}");
    assert!(
        matches!(revoke_closed, Err(TokenError::RevocationUnavailable)),
        "fail-closed revoke must report RevocationUnavailable: {revoke_closed:?}"
    );
    // The local denylist still enforces this pod's own logout.
    let own = token_open
        .create_access_token_for_session(user, vec![], Uuid::now_v7())
        .unwrap();
    let own_claims = token_open.decode_token_claims(&own).unwrap();
    token_open.revoke_token(own_claims.jti, own_claims.exp).await;
    assert!(
        token_open.validate_access_token_async(&own).await.is_err(),
        "a token revoked on this pod must stay revoked during the outage"
    );
    println!(
        "revoke during outage: fail-open Ok in {revoke_open_ms} ms, fail-closed RevocationUnavailable in {revoke_closed_ms} ms"
    );

    let remaining = OUTAGE.saturating_sub(outage_begin.elapsed());
    tokio::time::sleep(remaining).await;
    let started = docker(&["start", &container]);
    assert!(started.status.success(), "docker start failed: {started:?}");
    wait_for_ping(&container, Duration::from_secs(30)).await;
    let outage_end = Instant::now();
    REDIS_DOWN.store(false, Ordering::SeqCst);
    println!("redis back after {} ms", (outage_end - outage_begin).as_millis());

    // Let the same component instances recover on their own.
    let deadline = outage_end + RECOVERY_BOUND + Duration::from_secs(5);
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let all = components.iter().all(|c| {
            let samples = c.samples.lock().unwrap();
            recovered_at(&samples, outage_end)
                .is_some_and(|at| samples.iter().filter(|s| s.start > at).count() >= WORKERS * 2)
        });
        if all || Instant::now() > deadline {
            break;
        }
    }
    stop.store(true, Ordering::SeqCst);
    for handle in handles {
        tokio::time::timeout(OP_HANG_BOUND * 2, handle)
            .await
            .expect("worker did not stop: deadlock")
            .expect("worker panicked");
    }

    // ---- Analyze. ----
    let mut failures: Vec<String> = Vec::new();
    println!(
        "\n{:<22} {:>5} {:>8} {:>9} {:>9} {:>10} {:>11}",
        "component", "pre", "outage", "degraded", "max_ms", "p50_ms", "recover_ms"
    );
    for c in &components {
        let samples = c.samples.lock().unwrap().clone();
        for s in &samples {
            match &s.outcome {
                Outcome::Hung => failures.push(format!("{}: an operation hung > {OP_HANG_BOUND:?}", c.name)),
                Outcome::Broken(why) => failures.push(format!("{}: {why}", c.name)),
                _ => {}
            }
        }
        let pre: Vec<&Sample> = samples.iter().filter(|s| s.end < outage_begin).collect();
        if pre.is_empty() || pre.iter().any(|s| s.outcome != Outcome::Healthy) {
            failures.push(format!("{}: not healthy before the outage", c.name));
        }
        let during: Vec<&Sample> = samples
            .iter()
            .filter(|s| s.start >= outage_confirmed && s.end <= outage_end)
            .collect();
        let degraded = during.iter().filter(|s| s.outcome == Outcome::Degraded).count();
        if during.is_empty() {
            failures.push(format!("{}: no operation completed during the outage", c.name));
        }
        if degraded != during.len() {
            failures.push(format!(
                "{}: {} of {} outage operations did not show the degraded behavior",
                c.name,
                during.len() - degraded,
                during.len()
            ));
        }
        let mut overlap: Vec<u128> = samples
            .iter()
            .filter(|s| s.start < outage_end && s.end > outage_begin)
            .map(|s| s.latency.as_millis())
            .collect();
        overlap.sort_unstable();
        let max_ms = overlap.last().copied().unwrap_or(0);
        let p50_ms = overlap.get(overlap.len() / 2).copied().unwrap_or(0);
        let bound = outage_latency_bound(c.name);
        if max_ms > bound.as_millis() {
            failures.push(format!("{}: max op latency {max_ms} ms during the outage exceeds {bound:?}", c.name));
        }
        let recover = recovered_at(&samples, outage_end).map(|at| (at - outage_end).as_millis());
        match recover {
            Some(ms) if ms <= RECOVERY_BOUND.as_millis() => {}
            other => failures.push(format!("{}: did not recover within {RECOVERY_BOUND:?} ({other:?} ms)", c.name)),
        }
        println!(
            "{:<22} {:>5} {:>8} {:>9} {:>9} {:>10} {:>11}",
            c.name,
            pre.len(),
            during.len(),
            degraded,
            max_ms,
            p50_ms,
            recover.map_or("never".to_string(), |ms| ms.to_string())
        );
    }

    // ---- Prove writes reach Redis again, read back with fresh clients. ----
    #[cfg(feature = "enterprise")]
    {
        let case = Uuid::now_v7();
        let viewer = Uuid::now_v7();
        presence.heartbeat(case, viewer).await;
        let score = redis_cli(&container, &["ZSCORE", &format!("case:{case}:viewers"), &viewer.to_string()]);
        if score.is_empty() {
            failures.push("presence: heartbeat after recovery did not reach Redis".into());
        }
    }
    {
        let scope: BTreeSet<String> = ["fable2-proof".to_string()].into_iter().collect();
        marketplace.set(&scope, &coverage(4242)).await;
        let fresh = MarketplaceCoverageCache::try_with_redis_url(&url).await;
        if fresh.get(&scope).await.map(|c| c.computed_at) != Some(coverage(4242).computed_at) {
            failures.push("marketplace_cache: write after recovery not readable by a fresh client".into());
        }
    }
    {
        let scope = ScopeSet::unrestricted();
        let request = search_request("proof");
        search_cache.set(&request, &search_response(777), &scope).await;
        let fresh = SearchResultCache::connect(&url).await.expect("fresh search cache");
        let marker = fresh.get(&request, &scope).await.map(|r| r.results[0]["marker"].clone());
        if marker != Some(serde_json::json!(777)) {
            failures.push("search_result_cache: write after recovery not readable by a fresh client".into());
        }
    }
    {
        let owner_user = Uuid::now_v7();
        let permit = admission.acquire(owner_user).await;
        let stored = redis_cli(&container, &["GET", &format!("nanosiem:rule-test:v1:{owner_user}")]);
        if !matches!(permit, Ok(Some(_))) || stored.is_empty() {
            failures.push("rule_test_admission: lease after recovery not stored in Redis".into());
        }
        drop(permit);
    }
    {
        let token = token_open
            .create_access_token_for_session(user, vec![], Uuid::now_v7())
            .unwrap();
        let claims = token_open.decode_token_claims(&token).unwrap();
        let revoked = token_open.revoke_token_durable(claims.jti, claims.exp).await;
        let exists = redis_cli(&container, &["EXISTS", &format!("auth:revoked_jti:{}", claims.jti)]);
        // A pod with a fresh connection and an empty local denylist sees it.
        let fresh_pod = token_service(&url, true).await;
        let seen = fresh_pod.validate_access_token_async(&token).await;
        if revoked.is_err() || exists != "1" || !matches!(seen, Err(TokenError::Invalid(_))) {
            failures.push(format!(
                "token denylist: revocation after recovery not shared (revoke {revoked:?}, EXISTS {exists}, fresh pod {seen:?})"
            ));
        }
        if token_closed.validate_access_token_async(&valid_closed).await.is_err() {
            failures.push("token_fail_closed: still refusing after recovery".into());
        }
    }

    assert!(failures.is_empty(), "Redis outage failures:\n{}", failures.join("\n"));
    println!("\nall components degraded as documented and recovered without a restart");
}

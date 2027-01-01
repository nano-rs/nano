// SPDX-License-Identifier: AGPL-3.0-or-later
//! FABLE wave 1, scenario C: NanoStore ingest outage under audit traffic.
//!
//! Security-critical events go through the PostgreSQL outbox: while ingest is down they are
//! deferred, and the drainer delivers each exactly once when it is back, with both the ingest
//! token and the internal token on every retried request. An ingest that stalls past the
//! client timeout (the request landed, the ack was lost) must not lead to a second stored
//! copy: every send carries a body-derived `Idempotency-Key`, which NanoStore dedupes on.
//! Routine events have no outbox: what an outage costs is pinned here too.
//!
//! Needs a test Postgres in `NANOSIEM_TEST_DATABASE_URL` (skipped otherwise). The outage lasts
//! `FABLE1_OUTAGE_SECS` seconds (default 10).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use uuid::Uuid;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::{AuditEmitter, AuditEvent, AuditOutboxDrainer, AuditSource, DurableOutcome};
use crate::db::DualPool;

const INGEST_TOKEN: &str = "fable1-audit-ingest";
const INTERNAL_TOKEN: &str = "fable1-audit-internal";

async fn start_ingest(listener: std::net::TcpListener, stall_event: Option<Uuid>) -> MockServer {
    let server = MockServer::builder().listener(listener).start().await;
    if let Some(id) = stall_event {
        // The first delivery of this event is received and then answered after the client's
        // timeout: it landed, but the emitter never sees the ack.
        Mock::given(method("POST"))
            .and(path("/ingest"))
            .and(body_string_contains(id.to_string()))
            .respond_with(ResponseTemplate::new(200).set_delay(super::emitter::NANO_INGEST_HTTP_TIMEOUT + Duration::from_secs(2)))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/ingest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "accepted": 1 })))
        .with_priority(2)
        .mount(&server)
        .await;
    server
}

fn event_uids(req: &Request) -> Vec<String> {
    let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
    body.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|e| e["metadata"]["uid"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

async fn apply_outbox_migration(pool: &sqlx::PgPool) {
    // Drop comment lines first: the comments contain `;`.
    let sql: String = include_str!("../../../migrations/postgres/310_security_audit_events.sql")
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for stmt in sql.split(';').map(str::to_owned).filter(|s| !s.trim().is_empty()) {
        sqlx::query(sqlx::AssertSqlSafe(stmt)).execute(pool).await.unwrap();
    }
}

async fn make_due(pool: &sqlx::PgPool, ids: &[Uuid]) {
    sqlx::query("UPDATE security_audit_events SET next_attempt_at = NOW() WHERE event_id = ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
        .unwrap();
}

async fn pending(pool: &sqlx::PgPool, ids: &[Uuid]) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM security_audit_events WHERE event_id = ANY($1) AND delivered_at IS NULL",
    )
    .bind(ids)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn critical(n: usize) -> AuditEvent {
    AuditEvent::builder(AuditSource::Auth, "login_success")
        .actor(Some(Uuid::now_v7()), Some(format!("outage-user-{n}")))
        .success(true)
        .build()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fable1_audit_outbox_survives_ingest_outage_and_stall_without_drops_or_duplicates() {
    let Ok(test_db) = nanosiem_test_db::PgDatabase::create("outbox").await else {
        eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
        return;
    };
    let pg_url = test_db.url.clone();
    let outage = Duration::from_secs(
        std::env::var("FABLE1_OUTAGE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(10),
    );
    let dual = DualPool::new_lazy_standalone(&pg_url).unwrap();
    let pool = dual.postgres().clone();
    apply_outbox_migration(&pool).await;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/ingest");
    let emitter = std::sync::Arc::new(
        AuditEmitter::with_nano_ingest_url(dual.clone(), url)
            .with_nano_ingest_token(Some(INGEST_TOKEN.to_string()))
            .with_nano_internal_token(Some(INTERNAL_TOKEN.to_string())),
    );
    let drainer = AuditOutboxDrainer::new(std::sync::Arc::clone(&emitter), pool.clone()).with_batch_size(50);
    let mut all_requests: Vec<Request> = Vec::new();
    let mut ids: Vec<Uuid> = Vec::new();

    // 1. Ingest up: delivered inline.
    let server = start_ingest(listener, None).await;
    for n in 0..3 {
        let e = critical(n);
        ids.push(e.event_id);
        assert!(matches!(emitter.emit_durable(&e).await.unwrap(), DurableOutcome::Delivered));
    }

    // 2. Ingest down for `outage`: critical events are deferred, routine events are lost.
    all_requests.extend(server.received_requests().await.unwrap_or_default());
    drop(server);
    let mut routine_lost: Vec<Uuid> = Vec::new();
    let t0 = std::time::Instant::now();
    let mut n = 3;
    while t0.elapsed() < outage {
        let e = critical(n);
        ids.push(e.event_id);
        let out = emitter.emit_durable(&e).await.unwrap();
        assert!(matches!(out, DurableOutcome::Deferred { .. }), "{out:?}");
        let routine = AuditEvent::builder(AuditSource::Search, "search_executed").build();
        routine_lost.push(routine.event_id);
        emitter.emit(&routine).await.unwrap();
        // The drainer keeps failing (and rescheduling) during the outage.
        make_due(&pool, &ids).await;
        let o = drainer.drain_once().await.unwrap();
        assert_eq!(o.delivered, 0);
        n += 1;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(pending(&pool, &ids).await >= (n - 3) as i64);

    // 3. Ingest back on the same address; one more event whose first delivery stalls.
    let stalled = critical(9_999);
    let listener = std::net::TcpListener::bind(addr).unwrap();
    let server = start_ingest(listener, Some(stalled.event_id)).await;
    ids.push(stalled.event_id);
    let out = emitter.emit_durable(&stalled).await.unwrap();
    // The emitter gives up on the first request and retries it at once with the same key.
    assert!(matches!(out, DurableOutcome::Delivered), "the retry must deliver: {out:?}");

    // 4. Drain until every critical event is delivered.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while pending(&pool, &ids).await > 0 {
        assert!(std::time::Instant::now() < deadline, "outbox never drained");
        make_due(&pool, &ids).await;
        drainer.drain_once().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    all_requests.extend(server.received_requests().await.unwrap_or_default());

    // Every request: both tokens and an Idempotency-Key. Per event: at least one request, and
    // one distinct key (NanoStore stores a key once; a request without a key is a copy).
    let mut keys_per_event: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut requests_per_event: BTreeMap<String, usize> = BTreeMap::new();
    for req in &all_requests {
        assert_eq!(req.headers.get("x-nano-ingest-token").and_then(|v| v.to_str().ok()), Some(INGEST_TOKEN));
        assert_eq!(req.headers.get("x-nano-internal-token").and_then(|v| v.to_str().ok()), Some(INTERNAL_TOKEN));
        let key = req
            .headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("<no key #{}>", requests_per_event.len()));
        for uid in event_uids(req) {
            keys_per_event.entry(uid.clone()).or_default().insert(key.clone());
            *requests_per_event.entry(uid).or_default() += 1;
        }
    }
    for id in &ids {
        let id = id.to_string();
        let keys = keys_per_event.get(&id).unwrap_or_else(|| panic!("critical event {id} never delivered"));
        assert_eq!(keys.len(), 1, "critical event {id} would be stored more than once: {keys:?}");
    }
    assert!(
        requests_per_event.get(&stalled.event_id.to_string()).copied().unwrap_or(0) >= 2,
        "the stalled event must have been retried"
    );
    // Routine events have no outbox: the ones emitted during the outage never arrive.
    let delivered: HashSet<String> = keys_per_event.keys().cloned().collect();
    let lost = routine_lost.iter().filter(|r| !delivered.contains(&r.to_string())).count();
    // The emitter retries them for a few seconds, so the last ones may outlive the outage. The
    // first one cannot, and none is stored twice.
    assert!(!delivered.contains(&routine_lost[0].to_string()), "routine events are fire-and-forget (documented loss)");
    for (id, keys) in &keys_per_event {
        assert_eq!(keys.len(), 1, "event {id} would be stored more than once: {keys:?}");
    }
    eprintln!(
        "fable1 audit outage: {} critical events delivered once each over {} requests; {} routine events lost during a {:?} outage",
        ids.len(),
        all_requests.len(),
        lost,
        outage
    );
    sqlx::query("DELETE FROM security_audit_events WHERE event_id = ANY($1)")
        .bind(&ids)
        .execute(&pool)
        .await
        .unwrap();
}

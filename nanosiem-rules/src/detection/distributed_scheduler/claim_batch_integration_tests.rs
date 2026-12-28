// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6181: claim batches, the immediate re-claim and the batched counter
//! read, against a scratch PostgreSQL database and a stand-in ClickHouse that
//! records which rules' queries overlap. Needs `NANOSIEM_TEST_DATABASE_URL`
//! and `NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1`.

use super::*;
use crate::detection::scratch_db::{run, ScratchDb};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration as StdDuration;

use nanosiem_core::db::DualPool;
use nanosiem_core::lookup::{LookupService, PostgresLookupRepository};
use nanosiem_core::models::NewDetectionRule;
use nanosiem_core::prevalence::PrevalenceService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NODE: &str = "nan6181-node";

/// How long the stand-in ClickHouse holds each query open, unless [`Overlap::hold`] is set.
const QUERY_TIME: StdDuration = StdDuration::from_millis(150);

#[derive(Default)]
struct Overlap {
    /// Open queries per rule marker.
    open: HashMap<String, usize>,
    /// Markers that ever ran a query.
    seen: HashSet<String>,
    /// Markers whose query was open together with another rule's.
    overlapped: HashSet<String>,
    most_at_once: usize,
    hold: Option<StdDuration>,
}

/// A ClickHouse that fails every query after a short wait.
async fn stand_in_clickhouse() -> (String, Arc<Mutex<Overlap>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let overlap = Arc::new(Mutex::new(Overlap::default()));
    let shared = overlap.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let overlap = shared.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 16 * 1024];
                // The marker is in the SQL; stop once it arrived or the client paused.
                while marker(&request).is_none() {
                    match tokio::time::timeout(StdDuration::from_millis(500), socket.read(&mut buf)).await {
                        Ok(Ok(n)) if n > 0 => request.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let rule = marker(&request);
                if let Some(rule) = &rule {
                    let mut o = overlap.lock().unwrap();
                    *o.open.entry(rule.clone()).or_default() += 1;
                    o.seen.insert(rule.clone());
                    o.most_at_once = o.most_at_once.max(o.open.len());
                    if o.open.len() > 1 {
                        let together: Vec<String> = o.open.keys().cloned().collect();
                        o.overlapped.extend(together);
                    }
                }
                let hold = overlap.lock().unwrap().hold.unwrap_or(QUERY_TIME);
                tokio::time::sleep(hold).await;
                if let Some(rule) = &rule {
                    let mut o = overlap.lock().unwrap();
                    let left = o.open.get_mut(rule).map(|n| {
                        *n -= 1;
                        *n
                    });
                    if left == Some(0) {
                        o.open.remove(rule);
                    }
                }
                let body = "Code: 47. DB::Exception: stand-in failure. (UNKNOWN_IDENTIFIER)";
                let _ = socket
                    .write_all(
                        format!(
                            "HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: 47\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (url, overlap)
}

/// `nan6181_r<NN>` from a request, once complete.
fn marker(request: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(request);
    let at = text.find("nan6181_r")?;
    text.get(at..at + 11).map(str::to_string)
}

struct Fixture {
    db: ScratchDb,
    pg: PgPool,
    svc: DetectionService,
    overlap: Arc<Mutex<Overlap>>,
}

impl Fixture {
    async fn new() -> Self {
        let db = ScratchDb::create().await;
        let pg = db.pool.clone();
        // Shipped rules must not compete with the fixture's.
        sqlx::query("UPDATE detection_rules SET next_run_at = NULL").execute(&pg).await.unwrap();
        let (url, overlap) = stand_in_clickhouse().await;
        let client = clickhouse::Client::default().with_url(url).with_database("nanosiem");
        let pools = DualPool::for_live_tests(pg.clone(), client);
        let svc = DetectionService::with_dual_pool_prevalence_and_profile(
            &pools,
            LookupService::new(PostgresLookupRepository::new(pg.clone())),
            PrevalenceService::new(pools.clickhouse().clone(), pools.table_names()),
            nanosiem_core::schema::profile_for_id(nanosiem_core::schema::SchemaId::Ocsf),
        );
        Self { db, pg, svc, overlap }
    }

    /// `count` due rules, oldest first; returns their ids.
    async fn due_rules(&self, count: usize) -> Vec<Uuid> {
        let mut ids = Vec::new();
        for n in 0..count {
            let new: NewDetectionRule = serde_json::from_value(serde_json::json!({
                "name": format!("nan6181_rule_{n:02}"),
                "description": "NAN-6181 claim batch probe",
                "query": format!("metadata.log_source=\"nan6181_r{n:02}\""),
                "severity": "low",
                "mode": "live",
                "schedule_cron": "0 5 31 12 *",
            }))
            .expect("NewDetectionRule");
            let id = self.svc.create_rule(new).await.expect("create rule").id;
            sqlx::query("UPDATE detection_rules SET next_run_at = NOW() - make_interval(mins => $2) WHERE id = $1")
                .bind(id)
                .bind((count - n) as i32)
                .execute(&self.pg)
                .await
                .unwrap();
            ids.push(id);
        }
        ids
    }

    fn scheduler(&self, batch_size: i64) -> DistributedDetectionScheduler {
        let config = DistributedSchedulerConfig {
            batch_size,
            max_concurrent_executions: 10,
            // Far longer than the test: only the immediate re-claim can start a second batch.
            poll_interval_secs: 600,
            ..Default::default()
        };
        DistributedDetectionScheduler::new(self.svc.clone(), self.pg.clone(), config, NODE.to_string())
    }

    /// `(still due, still claimed, highest inflight count, highest failure count)`.
    async fn state(&self, ids: &[Uuid]) -> (i64, i64, i16, i16) {
        sqlx::query_as(
            "SELECT COUNT(*) FILTER (WHERE next_run_at <= NOW()), \
                    COUNT(*) FILTER (WHERE claimed_by IS NOT NULL), \
                    MAX(inflight_claims), MAX(consecutive_failures) \
             FROM detection_rules WHERE id = ANY($1)",
        )
        .bind(ids)
        .fetch_one(&self.pg)
        .await
        .unwrap()
    }
}

#[test]
#[ignore = "needs NANOSIEM_TEST_DATABASE_URL"]
fn a_backlog_drains_without_waiting_for_the_next_tick() {
    run(async {
        let f = Fixture::new().await;
        let ids = f.due_rules(25).await;
        let shutdown = ShutdownToken::new();
        let handle = Arc::new(f.scheduler(10)).start_with_shutdown(shutdown.clone());

        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(60);
        while f.state(&ids).await.0 > 0 || f.state(&ids).await.1 > 0 {
            assert!(tokio::time::Instant::now() < deadline, "backlog left: {:?}", f.state(&ids).await);
            tokio::time::sleep(StdDuration::from_millis(50)).await;
        }
        shutdown.cancel();
        tokio::time::timeout(StdDuration::from_secs(10), handle).await.expect("stops").unwrap();

        let (_, _, inflight, failures) = f.state(&ids).await;
        assert_eq!(inflight, 0, "every claim was released");
        assert_eq!(failures, 1, "every rule ran exactly once (the stand-in fails each run once)");
        let (seen, most) = {
            let o = f.overlap.lock().unwrap();
            (o.seen.len(), o.most_at_once)
        };
        assert_eq!(seen, 25);
        assert!((2..=10).contains(&most), "concurrency limit respected: {most}");
        f.db.drop().await;
    });
}

#[test]
#[ignore = "needs NANOSIEM_TEST_DATABASE_URL"]
fn crash_suspects_in_a_large_batch_still_run_alone() {
    run(async {
        let f = Fixture::new().await;
        let ids = f.due_rules(9).await;
        let suspects = [ids[1], ids[4], ids[7]];
        sqlx::query("UPDATE detection_rules SET crash_suspect = true WHERE id = ANY($1)")
            .bind(&suspects[..])
            .execute(&f.pg)
            .await
            .unwrap();

        let cycle = f.scheduler(20).poll_and_execute(&ShutdownToken::new()).await.unwrap();
        assert_eq!(cycle, PollCycle { executed: 9, more_due: false });

        let (seen, overlapped) = {
            let o = f.overlap.lock().unwrap();
            (o.seen.len(), o.overlapped.clone())
        };
        assert_eq!(seen, 9);
        for suspect in ["nan6181_r01", "nan6181_r04", "nan6181_r07"] {
            assert!(!overlapped.contains(suspect), "{suspect} ran alongside another rule: {overlapped:?}");
        }
        assert!(overlapped.contains("nan6181_r00"), "healthy rules run together: {overlapped:?}");
        assert_eq!(f.state(&ids).await.1, 0);
        f.db.drop().await;
    });
}

#[test]
#[ignore = "needs NANOSIEM_TEST_DATABASE_URL"]
fn batched_counter_and_refresh_statements_cover_only_held_claims() {
    run(async {
        let f = Fixture::new().await;
        let ids = f.due_rules(4).await;
        let repo = DetectionRuleRepository::new(f.pg.clone());
        assert_eq!(repo.claim_due_rules(4, NODE, 300).await.unwrap().len(), 4);
        sqlx::query(
            "UPDATE detection_rules SET crash_suspect = true, crash_streak = 2, consecutive_failures = 3, \
             inflight_claims = 3, failure_class = 'other', failing_since = NOW() WHERE id = $1",
        )
        .bind(ids[1])
        .execute(&f.pg)
        .await
        .unwrap();
        // Another node took this one over.
        sqlx::query("UPDATE detection_rules SET claimed_by = 'other-node' WHERE id = $1")
            .bind(ids[2])
            .execute(&f.pg)
            .await
            .unwrap();

        let batch = repo.get_claimed_failure_counters_batch(&ids, NODE).await.unwrap();
        assert_eq!(batch.len(), 3);
        for id in &ids {
            let single = repo.get_claimed_failure_counters(*id, NODE).await.unwrap();
            assert_eq!(format!("{:?}", batch.get(id)), format!("{:?}", single.as_ref()));
        }
        assert!(batch[&ids[1]].crash_suspected());
        assert_eq!(batch[&ids[1]].crashed_attempts, 2);

        sqlx::query("UPDATE detection_rules SET claimed_at = NOW() - interval '1 hour' WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&f.pg)
            .await
            .unwrap();
        assert_eq!(repo.refresh_claims(&ids, NODE).await.unwrap(), 3);
        let stale = repo.claim_due_rules(4, "third-node", 300).await.unwrap();
        assert_eq!(stale.iter().map(|r| r.id).collect::<Vec<_>>(), vec![ids[2]]);
        f.db.drop().await;
    });
}

/// Whether a waiting suspect's aged claim is refreshed while a healthy rule still runs.
async fn suspect_claim_survives_a_slow_healthy_run(refresh_every: StdDuration) -> bool {
    let f = Fixture::new().await;
    f.overlap.lock().unwrap().hold = Some(StdDuration::from_secs(2));
    let ids = f.due_rules(2).await;
    let suspect = ids[1];
    sqlx::query("UPDATE detection_rules SET crash_suspect = true WHERE id = $1")
        .bind(suspect)
        .execute(&f.pg)
        .await
        .unwrap();
    let mut scheduler = f.scheduler(10);
    scheduler.claim_refresh_interval = refresh_every;

    let healthy_running = || f.overlap.lock().unwrap().open.contains_key("nan6181_r00");
    let watch = async {
        while !healthy_running() {
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
        let aged = sqlx::query(
            "UPDATE detection_rules SET claimed_at = NOW() - interval '1 hour' WHERE id = $1 AND claimed_by = $2",
        )
        .bind(suspect)
        .bind(NODE)
        .execute(&f.pg)
        .await
        .unwrap();
        assert_eq!(aged.rows_affected(), 1, "the suspect is claimed and waiting");
        loop {
            let fresh: bool =
                sqlx::query_scalar("SELECT claimed_at > NOW() - interval '1 minute' FROM detection_rules WHERE id = $1")
                    .bind(suspect)
                    .fetch_one(&f.pg)
                    .await
                    .unwrap();
            // Checked after the read, so a refresh made after the healthy run never counts.
            if !healthy_running() {
                return false;
            }
            if fresh {
                return true;
            }
            tokio::time::sleep(StdDuration::from_millis(20)).await;
        }
    };
    let shutdown = ShutdownToken::new();
    let (cycle, survived) = tokio::join!(scheduler.poll_and_execute(&shutdown), watch);
    assert_eq!(cycle.unwrap().executed, 2);
    let (_, claimed, inflight, _) = f.state(&ids).await;
    assert_eq!((claimed, inflight), (0, 0), "both rules ran and were released");
    assert!(f.overlap.lock().unwrap().overlapped.is_empty(), "the suspect still ran alone");
    f.db.drop().await;
    survived
}

#[test]
#[ignore = "needs NANOSIEM_TEST_DATABASE_URL"]
fn waiting_suspects_keep_their_claims_during_a_slow_healthy_run() {
    run(async {
        assert!(suspect_claim_survives_a_slow_healthy_run(StdDuration::from_millis(50)).await);
        // Control: without a refresh in that time the claim stays stale.
        assert!(!suspect_claim_survives_a_slow_healthy_run(StdDuration::from_secs(3600)).await);
    });
}

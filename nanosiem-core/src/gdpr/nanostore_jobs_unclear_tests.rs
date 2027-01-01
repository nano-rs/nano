//! NAN-6331: what an erasure leaves alone is counted and shown on its request.

use super::*;

const P: &str = GDPR_REDACTED_PLACEHOLDER;

#[tokio::test]
async fn unclear_matches_are_counted_and_shown_on_the_request() {
    let Ok(test_db) = nanosiem_test_db::PgDatabase::create("gdpr").await else {
        eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
        return;
    };
    let url = test_db.url.clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .connect(&url)
        .await
        .unwrap();
    for stmt in [
        "DROP TABLE IF EXISTS nanostore_tier0_signals, nanostore_findings_outbox, nanostore_gdpr_erase_jobs, \
             nanostore_findings_delivery_receipts, gdpr_anonymization_requests, gdpr_erasure_tombstones CASCADE",
        "CREATE TABLE gdpr_erasure_tombstones (tenant_id TEXT, subject_identifier TEXT, subject_hash TEXT, \
             subject_type TEXT, request_id UUID, active BOOLEAN, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        "CREATE TABLE nanostore_tier0_signals (id BIGSERIAL PRIMARY KEY, is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE, \
             payload_json JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        "CREATE TABLE nanostore_findings_outbox (id BIGSERIAL PRIMARY KEY, tenant_hdr TEXT, finding JSONB NOT NULL, \
             created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), dedup_key TEXT, alert_id UUID, delivered_at TIMESTAMPTZ)",
        "CREATE TABLE gdpr_anonymization_requests (id UUID PRIMARY KEY, mutation_ids JSONB, error_message TEXT)",
    ] {
        sqlx::query(stmt).execute(&pool).await.unwrap();
    }
    ensure_jobs_table(&pool).await.unwrap();
    let messages = [
        "Login by bob.",
        "ssh bob@web-1",
        "bob and bob-admin",
        "bobby",
        "CORP\\nbob",
    ];
    for message in messages {
        let event = serde_json::json!({ "tenant_id": "acme", "rule_name": "bob@x", "matched_event": { "message": message } });
        sqlx::query("INSERT INTO nanostore_tier0_signals (payload_json) VALUES ($1)")
            .bind(&event)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding) VALUES ('acme', $1)",
        )
        .bind(&event)
        .execute(&pool)
        .await
        .unwrap();
    }

    // One request with a job for each of the tenant's two names, and one without unclear matches.
    let (request, clean) = (Uuid::now_v7(), Uuid::now_v7());
    for id in [request, clean] {
        sqlx::query("INSERT INTO gdpr_anonymization_requests VALUES ($1, '[\"x\"]', $2)")
            .bind(id)
            .bind(ERASURE_RUNNING_NOTE)
            .execute(&pool)
            .await
            .unwrap();
    }
    let mut tx = pool.begin().await.unwrap();
    enqueue_in_tx(&mut tx, request, "acme", "bob", "redact_fields")
        .await
        .unwrap();
    enqueue_in_tx(&mut tx, Uuid::now_v7(), "acme-read", "bob", "redact_fields")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    enqueue_in_tx(&mut tx, clean, "acme", "carol", "redact_fields")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let jobs = claim_due(&pool, 10, 60).await.unwrap();
    assert_eq!(jobs.len(), 3);
    for (done, job) in jobs.iter().enumerate() {
        let signals = scrub_pg_tier0_signals_for_gdpr_job(&pool, job, None)
            .await
            .unwrap();
        let findings = scrub_findings_outbox_for_gdpr_job(&pool, job, None)
            .await
            .unwrap();
        let is_main = job.request_id == request;
        let want = if is_main { (2, 3, true) } else { (0, 0, true) };
        assert_eq!(
            (signals.redacted, signals.unclear, signals.verified_clean),
            want
        );
        assert_eq!(
            (findings.redacted, findings.unclear, findings.verified_clean),
            want
        );
        // The job for the tenant's other name found something in a parser.
        let parsers = u64::from(job.tenant_id == "acme-read");
        let events = if is_main { serde_json::json!(2) } else { serde_json::Value::Null };
        let result = serde_json::json!({ "nodes": [{ "rows_unclear": events, "values_unclear": events, "otel_rows_unclear": events }, {}], "store_checks": {
            "pg_tier0_signals": { "unclear_matches": signals.unclear },
            "pg_findings_outbox": { "unclear_matches": findings.unclear },
            "pg_forged_parsers": { "unclear_matches": parsers },
        }});
        // A worker whose lease ran out reports late, and changes nothing.
        for _ in 0..2 {
            mark_done(&pool, job.id, &result).await.unwrap();
        }
        mark_retry(&pool, job.id, 0, "late", &serde_json::json!({})).await.unwrap();
        defer_awaiting_acks(&pool, job.id, 5, "late", &serde_json::json!({})).await.unwrap();
        let after: (String, i32, Option<String>, serde_json::Value) = sqlx::query_as(
            "SELECT status, attempts, last_error, result FROM nanostore_gdpr_erase_jobs WHERE id = $1",
        )
        .bind(job.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        // The sentence stays until the last of the request's two jobs is done.
        let running: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM gdpr_anonymization_requests WHERE position($1 in error_message) > 0",
        )
        .bind(ERASURE_RUNNING_NOTE)
        .fetch_all(&pool)
        .await
        .unwrap();
        let waits = |id: Uuid| {
            jobs[done + 1..].iter().any(|job| match id == clean {
                true => job.request_id == clean,
                false => job.request_id != clean,
            })
        };
        assert_eq!(running.contains(&request), waits(request));
        assert_eq!(running.contains(&clean), waits(clean));
        assert_eq!(after, ("done".to_string(), 1, None, result));
    }
    let row =
        |id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_as::<_, (serde_json::Value, Option<String>)>(
                "SELECT mutation_ids, error_message FROM gdpr_anonymization_requests WHERE id = $1",
            )
            .bind(id).fetch_one(&pool).await.unwrap()
            }
        };
    let (markers, note) = row(request).await;
    let note = note.unwrap();
    assert!(
        note.contains("12 record(s)")
            && note.contains("stored events: 2, traces and metrics: 2, summary values: 2, queued signals: 3, undelivered findings: 3"),
        "{note}"
    );
    assert!(
        note.contains("1 record(s)") && note.contains("stored parsers: 1"),
        "{note}"
    );
    assert!(!note.contains("bob"), "{note}");
    let markers: Vec<String> = serde_json::from_value(markers).unwrap();
    assert_eq!(markers.len(), 3);
    assert!(markers.contains(&"unclear_matches_skipped:12".to_string()));
    assert!(markers.contains(&"unclear_matches_skipped:1".to_string()));
    assert_eq!(row(clean).await, (serde_json::json!(["x"]), None));

    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json->'matched_event'->>'message' FROM nanostore_tier0_signals ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        kept,
        [
            &format!("Login by {P}."),
            "ssh bob@web-1",
            &format!("{P} and bob-admin"),
            "bobby",
            "CORP\\nbob"
        ]
    );

    // The finished erasure has only a hash left, and a search still hides the name.
    sqlx::query("INSERT INTO gdpr_erasure_tombstones VALUES ('acme', '', 'salted', 'username', $1, TRUE)")
        .bind(request)
        .execute(&pool)
        .await
        .unwrap();
    let cache = crate::search::external_executor::GdprRedactionCache::new(std::time::Duration::from_secs(30));
    cache.install_pool(pool.clone());
    let tombstones = cache.tombstones_for_tenant("acme").await;
    assert_eq!(tombstones.len(), 1);
    let shown = crate::search::external_executor::redact_string("ssh bob@web-1", &tombstones, None);
    assert_eq!(shown, format!("ssh {P}@web-1"));
}

#[test]
fn the_running_sentence_goes_away() {
    let running = ERASURE_RUNNING_NOTE;
    for (note, is_done, add, want) in [
        (running.to_string(), true, None, None),
        (running.to_string(), true, Some("Left: 1"), Some("Left: 1".to_string())),
        (running.to_string(), false, Some("Left: 1"), Some(format!("{running}. Left: 1"))),
        (format!("A. {running}"), true, None, Some("A".to_string())),
        (format!("A. {running}. B"), true, Some("C"), Some("A. B. C".to_string())),
        (String::new(), true, None, None),
    ] {
        assert_eq!(finished_note(&note, is_done, add), want, "{note}");
    }
}

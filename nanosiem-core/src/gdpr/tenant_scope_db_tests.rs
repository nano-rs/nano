// SPDX-License-Identifier: AGPL-3.0-or-later

//! Two-tenant erasure tests against a real PostgreSQL
//! (`NANOSIEM_TEST_DATABASE_URL`). The erasure SQL names the `public` schema,
//! so each test gets its own throwaway database.

use sqlx::PgPool;
use uuid::Uuid;

use super::super::nanostore_jobs;
use super::*;

const SUBJECT: &str = "alice@example.com";
const SALT: &str = "salt";

/// The deployment writes as `own` and reads as `own-read`.
fn scope(tenant: &str, other_tenants: bool) -> ErasureScope {
    ErasureScope::new(tenant, false, &["own".into(), "own-read".into()], other_tenants)
}

async fn throwaway_db(tables: &str) -> (PgPool, PgPool, String) {
    let admin = PgPool::connect(&nanosiem_test_db::require_pg_url()).await.expect("connect");
    let name = format!("nano_gdpr_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.unwrap();
    let options = (*admin.connect_options()).clone().database(&name);
    let pool = PgPool::connect_with(options).await.expect("connect to throwaway database");
    sqlx::raw_sql(sqlx::AssertSqlSafe(tables)).execute(&pool).await.expect("tables");
    (admin, pool, name)
}

async fn drop_db(admin: PgPool, pool: PgPool, name: String) {
    pool.close().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE {name}"))).execute(&admin).await.unwrap();
}

fn email_request() -> AnonymizationRequest {
    AnonymizationRequest {
        id: Uuid::now_v7(),
        identifier_type: IdentifierType::Email,
        identifier_hash: AnonymizationService::salted_hash(SUBJECT, SALT),
        status: AnonymizationStatus::Running,
        logs_affected: 0,
        identity_observations_affected: 0,
        cloud_activity_affected: 0,
        user_registry_affected: 0,
        mutation_ids: serde_json::json!([]),
        justification: None,
        error_message: None,
        requested_by: None,
        created_at: Utc::now(),
        started_at: None,
        completed_at: None,
    }
}

/// The user directory has no tenant column: it is the deployment's own. A
/// request of another tenant neither counts nor changes it.
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn user_directory_is_erased_only_for_the_deployment_tenant() {
    let (admin, pool, name) = throwaway_db(
        "CREATE TABLE public.user_registry (username TEXT, upn TEXT, email TEXT, display_name TEXT, \
             first_name TEXT, last_name TEXT, phone TEXT, account_status TEXT, updated_at TIMESTAMPTZ);
         INSERT INTO public.user_registry (username, upn, email, display_name, account_status) VALUES \
             ('alice', 'alice', 'Alice@Example.com', 'Alice', 'active'), \
             ('bob', 'bob', 'bob@example.com', 'Bob', 'active');",
    )
    .await;
    let (own, other) = (scope("own-read", true), scope("customer", true));
    let service = AnonymizationService::new(
        pool.clone(),
        DualPool::new_lazy_standalone("postgres://127.0.0.1:1/unused").unwrap(),
    );
    let store = PgNanostoreErasureStore { pool: &pool };
    let emails = || async {
        sqlx::query_scalar::<_, String>("SELECT email FROM public.user_registry ORDER BY username")
            .fetch_all(&pool)
            .await
            .unwrap()
    };
    let estimate = |tenant: ErasureScope| {
        let service = service.clone();
        async move { service.estimate_pg_user_registry(&tenant, IdentifierType::Email, SUBJECT).await.unwrap() }
    };
    let request = email_request();

    assert_eq!(estimate(other.clone()).await, 0);
    assert_eq!(store.anonymize_pg_user_registry(&other, SALT, &request).await.unwrap(), 0);
    let mut before = emails().await;
    before.sort();
    assert_eq!(before, ["Alice@Example.com", "bob@example.com"]);

    assert_eq!(estimate(own.clone()).await, 1);
    assert_eq!(store.anonymize_pg_user_registry(&own, SALT, &request).await.unwrap(), 1);
    let mut after = emails().await;
    after.sort();
    assert!(after.contains(&request.identifier_hash) && after.contains(&"bob@example.com".to_string()), "{after:?}");
    drop_db(admin, pool, name).await;
}

/// The tables that tell whether there are other tenants.
const TENANT_TABLES: &str = "CREATE TABLE IF NOT EXISTS public.roles (name TEXT);
     CREATE TABLE IF NOT EXISTS public.baseline_definitions (id UUID, tenant_id TEXT, name TEXT, description TEXT, \
         origin TEXT, updated_by TEXT, enabled BOOLEAN, spec_json JSONB, updated_at TIMESTAMPTZ);
     CREATE TABLE IF NOT EXISTS public.baseline_episodes (id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, \
         primary_subject TEXT NOT NULL, title TEXT, triage_summary TEXT, triage_packet_json JSONB, \
         front_door_attribution_json JSONB, benign_checks_json JSONB NOT NULL DEFAULT '[]', \
         measurements_json JSONB NOT NULL DEFAULT '[]', updated_at TIMESTAMPTZ);
     CREATE TABLE IF NOT EXISTS public.nanostore_gdpr_erase_jobs (tenant_id TEXT);
     CREATE TABLE IF NOT EXISTS public.cases (id TEXT PRIMARY KEY, baseline_packet_json JSONB, updated_at TIMESTAMPTZ);
     CREATE TABLE IF NOT EXISTS public.nanostore_findings_outbox (id BIGSERIAL PRIMARY KEY, tenant_hdr TEXT, \
         finding JSONB NOT NULL, dedup_key TEXT, alert_id UUID, delivered_at TIMESTAMPTZ, \
         created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());";

/// Every place that names a tenant counts, and what cannot be checked counts as another tenant.
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn another_tenant_is_found_wherever_it_left_a_trace() {
    let (admin, pool, name) = throwaway_db(TENANT_TABLES).await;
    let deployment = ["own".to_string()];
    let run = |sql: &'static str| sqlx::raw_sql(sql).execute(&pool);
    // A single node has no table of segments.
    assert!(!other_tenants_exist(&pool, &deployment).await);
    run("CREATE TABLE public.nanostore_segments (tenant_ids TEXT[])").await.unwrap();
    run("INSERT INTO public.nanostore_segments VALUES ('{own,default}'), ('{}');
         INSERT INTO public.nanostore_gdpr_erase_jobs VALUES ('Own'), ('default');
         INSERT INTO public.nanostore_findings_outbox (tenant_hdr, finding) VALUES (NULL, '{}'), ('own', '{}')")
        .await
        .unwrap();
    assert!(!other_tenants_exist(&pool, &deployment).await);
    for (add, remove) in [
        ("INSERT INTO public.nanostore_segments VALUES ('{own,beta}')", "DELETE FROM public.nanostore_segments"),
        ("INSERT INTO public.nanostore_gdpr_erase_jobs VALUES ('beta')", "DELETE FROM public.nanostore_gdpr_erase_jobs"),
        (
            "INSERT INTO public.nanostore_findings_outbox (tenant_hdr, finding) VALUES ('beta', '{}')",
            "DELETE FROM public.nanostore_findings_outbox",
        ),
        // Cannot be checked: a changed table of segments, and a missing table.
        (
            "ALTER TABLE public.nanostore_segments RENAME COLUMN tenant_ids TO other",
            "ALTER TABLE public.nanostore_segments RENAME COLUMN other TO tenant_ids",
        ),
        ("DROP TABLE public.nanostore_gdpr_erase_jobs", "CREATE TABLE public.nanostore_gdpr_erase_jobs (tenant_id TEXT)"),
    ] {
        run(add).await.unwrap();
        assert!(other_tenants_exist(&pool, &deployment).await, "{add}");
        run(remove).await.unwrap();
        assert!(!other_tenants_exist(&pool, &deployment).await, "{remove}");
    }
    drop_db(admin, pool, name).await;
}

/// `hunt_suppressions` has no tenant column. One without a tenant in its fingerprint goes only
/// when there is one tenant, and the tenant's name in the fingerprint is not the subject.
#[cfg(feature = "enterprise")]
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn suppressions_go_only_for_their_tenant_and_not_for_its_name() {
    let (admin, pool, name) = throwaway_db(
        "CREATE TABLE public.hunt_suppressions (id SERIAL PRIMARY KEY, fingerprint TEXT, entity_value TEXT, \
             reason TEXT, suppressed_behaviors_json JSONB);",
    )
    .await;
    let erase = async |tenant: &str, deployment: &str, others: bool, subject: &str| -> Vec<i32> {
        sqlx::raw_sql(
            "TRUNCATE public.hunt_suppressions RESTART IDENTITY;
             INSERT INTO public.hunt_suppressions (fingerprint, entity_value, suppressed_behaviors_json) VALUES \
                 ('baseline_noise:t:acme:0a1b', 'web-1', '[]'), ('baseline_noise:t:acme:0a1c', 'acme', '[]'), \
                 ('hunt:0a1d', 'acme', '[]'), ('hunt:0a1e', 'web-1', '[\"acme\"]')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let scope = ErasureScope::new(tenant, false, &[deployment.to_string()], others);
        let hash = AnonymizationService::salted_hash(subject, SALT);
        erase_pg_baselines_on_pool(&pool, &scope, subject, SALT, &hash).await.unwrap();
        sqlx::query_scalar("SELECT id FROM public.hunt_suppressions ORDER BY id").fetch_all(&pool).await.unwrap()
    };
    // The user `acme` of the tenant `acme`: only the records about that user.
    assert_eq!(erase("acme", "acme", false, "acme").await, [1]);
    assert_eq!(erase("acme", "acme", true, "acme").await, [1, 3, 4]);
    // The tenant `default` of a shared installation does not own the records without a tenant.
    assert_eq!(erase("default", "default", true, "acme").await, [1, 2, 3, 4]);
    assert_eq!(erase("default", "default", false, "acme").await, [1, 2]);
    drop_db(admin, pool, name).await;
}

#[cfg(feature = "enterprise")]
const PACKET_TABLES: &str = "CREATE TABLE public.baseline_episodes (id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, \
         primary_subject TEXT NOT NULL, title TEXT, triage_summary TEXT, triage_packet_json JSONB, \
         front_door_attribution_json JSONB, benign_checks_json JSONB NOT NULL DEFAULT '[]', \
         measurements_json JSONB NOT NULL DEFAULT '[]', updated_at TIMESTAMPTZ);
     CREATE TABLE public.roles (name TEXT);
     CREATE TABLE public.cases (id TEXT PRIMARY KEY, baseline_packet_json JSONB, updated_at TIMESTAMPTZ);";

#[cfg(feature = "enterprise")]
async fn add_case(pool: &PgPool, id: &str, tenant: &str, stamped: bool, episode_exists: bool, subject: &str) {
    let episode = Uuid::now_v7();
    if episode_exists {
        sqlx::query("INSERT INTO public.baseline_episodes (id, tenant_id, primary_subject) VALUES ($1, $2, $3)")
            .bind(episode).bind(tenant).bind(subject).execute(pool).await.unwrap();
    }
    let mut packet = serde_json::json!({"episode_id": episode, "packet": {"subject": subject}});
    if stamped {
        packet["tenant_id"] = serde_json::json!(tenant.to_uppercase());
    }
    sqlx::query("INSERT INTO public.cases (id, baseline_packet_json) VALUES ($1, $2)")
        .bind(id).bind(packet).execute(pool).await.unwrap();
}

#[cfg(feature = "enterprise")]
async fn cases_with_packet(pool: &PgPool) -> Vec<String> {
    let mut ids = sqlx::query_scalar::<_, String>("SELECT id FROM public.cases WHERE baseline_packet_json IS NOT NULL")
        .fetch_all(pool).await.unwrap();
    ids.sort();
    ids
}

/// Several tenants: each erases all of its own packets, under every name it
/// has, and none of another tenant's. A packet without a known owner is
/// erased for nobody, and counted for everybody.
#[cfg(feature = "enterprise")]
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn case_packets_are_erased_only_for_their_own_tenant() {
    let (admin, pool, name) = throwaway_db(PACKET_TABLES).await;
    let hash = AnonymizationService::salted_hash(SUBJECT, SALT);
    let mut owned = Vec::new();
    let mut unknown = vec!["bob".to_string()];
    for tenant in ["own", "own-read", "customer"] {
        for (stamped, episode_exists) in [(true, true), (true, false), (false, true), (false, false)] {
            let id = format!("{tenant}/{stamped}/{episode_exists}");
            add_case(&pool, &id, tenant, stamped, episode_exists, SUBJECT).await;
            if stamped || episode_exists {
                owned.push((id, tenant));
            } else {
                unknown.push(id);
            }
        }
    }
    add_case(&pool, "bob", "own", false, true, "bob@example.com").await;

    assert!(other_tenants_exist(&pool, &["own".into(), "own-read".into()]).await);
    for caller in ["customer", "own"] {
        let scope = scope(caller, true);
        let previewed = case_packets_without_owner(&pool, &scope, SUBJECT, SALT, &hash).await.unwrap();
        assert_eq!(previewed.len(), 3, "{previewed:?}");
        let outcome = erase_pg_baselines_on_pool(&pool, &scope, SUBJECT, SALT, &hash).await.unwrap();
        assert_eq!(outcome.packets_without_owner, 3);
        owned.retain(|(_, tenant)| !scope.covers(tenant));
        let mut want: Vec<String> = owned.iter().map(|(id, _)| id.clone()).chain(unknown.clone()).collect();
        want.sort();
        assert_eq!(cases_with_packet(&pool).await, want, "after erasure for {caller}");
    }
    assert!(owned.is_empty());
    drop_db(admin, pool, name).await;
}

/// One tenant: everything that names the subject goes, also packets whose
/// episode is long gone.
#[cfg(feature = "enterprise")]
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn a_single_tenant_install_erases_every_matching_packet() {
    for tenant in ["own", "own-read"] {
        let (admin, pool, name) = throwaway_db(PACKET_TABLES).await;
        sqlx::raw_sql(TENANT_TABLES).execute(&pool).await.unwrap();
        let hash = AnonymizationService::salted_hash(SUBJECT, SALT);
        for (stamped, episode_exists) in [(true, true), (true, false), (false, true), (false, false)] {
            add_case(&pool, &format!("{stamped}/{episode_exists}"), tenant, stamped, episode_exists, SUBJECT).await;
        }
        let deployment = ["own".to_string(), "own-read".to_string()];
        assert!(!other_tenants_exist(&pool, &deployment).await);
        let outcome =
            erase_pg_baselines_on_pool(&pool, &scope("own", false), SUBJECT, SALT, &hash).await.unwrap();
        assert_eq!(outcome.packets_without_owner, 0);
        assert!(cases_with_packet(&pool).await.is_empty());
        let episodes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM public.baseline_episodes")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(episodes, 0, "{tenant}");
        // A role for another tenant is enough to make it a shared install.
        sqlx::query("INSERT INTO public.roles VALUES ('Tenant:Customer')").execute(&pool).await.unwrap();
        assert!(other_tenants_exist(&pool, &deployment).await);
        drop_db(admin, pool, name).await;
    }
}

/// The owner is written down while the episode can still tell it.
#[cfg(feature = "enterprise")]
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn packets_get_their_owner_before_the_episode_goes() {
    let (admin, pool, name) = throwaway_db(PACKET_TABLES).await;
    add_case(&pool, "old", "Customer", false, true, SUBJECT).await;
    add_case(&pool, "gone", "customer", false, false, SUBJECT).await;
    add_case(&pool, "stamped", "own", true, true, SUBJECT).await;
    assert_eq!(stamp_case_packet_owners(&pool).await.unwrap(), 1);
    assert_eq!(stamp_case_packet_owners(&pool).await.unwrap(), 0);
    sqlx::query("DELETE FROM public.baseline_episodes").execute(&pool).await.unwrap();
    let hash = AnonymizationService::salted_hash(SUBJECT, SALT);
    let outcome = erase_pg_baselines_on_pool(&pool, &scope("customer", true), SUBJECT, SALT, &hash).await.unwrap();
    assert_eq!((outcome.erased, outcome.packets_without_owner), (1, 1));
    assert_eq!(cases_with_packet(&pool).await, ["gone", "stamped"]);
    drop_db(admin, pool, name).await;
}

/// The stored record of a finished request: one tombstone and one physical
/// job per name of the tenant, and what was left alone.
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn a_finished_request_covers_every_name_and_tells_what_it_skipped() {
    let (admin, pool, name) = throwaway_db(
        "CREATE TABLE public.gdpr_anonymization_requests (id UUID PRIMARY KEY, identifier_type TEXT NOT NULL, \
             identifier_hash TEXT NOT NULL, status TEXT NOT NULL, logs_affected BIGINT NOT NULL DEFAULT 0, \
             identity_observations_affected BIGINT NOT NULL DEFAULT 0, cloud_activity_affected BIGINT NOT NULL DEFAULT 0, \
             user_registry_affected BIGINT NOT NULL DEFAULT 0, mutation_ids JSONB NOT NULL DEFAULT '[]', \
             justification TEXT, error_message TEXT, requested_by UUID, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
             started_at TIMESTAMPTZ, completed_at TIMESTAMPTZ);",
    )
    .await;
    let service = AnonymizationService::new(
        pool.clone(),
        DualPool::new_lazy_standalone("postgres://127.0.0.1:1/unused").unwrap(),
    );
    let store = PgNanostoreErasureStore { pool: &pool };
    store.ensure_tombstones_table().await.unwrap();
    // The last request was staged under the tenant's other name.
    for (scope, names, skipped, staged) in [
        (scope("own", true), vec!["own", "own-read"], false, None),
        (scope("customer", true), vec!["customer"], true, None),
        (scope("own", true), vec!["own", "own-read"], false, Some("own-read")),
        // One tenant: data without a tenant is its own, stored as `default`.
        (scope("own", false), vec!["default", "own", "own-read"], false, None),
    ] {
        let request = email_request();
        sqlx::query("INSERT INTO public.gdpr_anonymization_requests (id, identifier_type, identifier_hash, status) \
                     VALUES ($1, 'email', $2, 'running')")
            .bind(request.id).bind(&request.identifier_hash).execute(&pool).await.unwrap();
        if let Some(staged) = staged {
            sqlx::query("INSERT INTO gdpr_erasure_tombstones \
                         (id, tenant_id, subject_identifier, subject_type, request_id, subject_hash, active) \
                         VALUES ($1, $2, $3, 'email', $4, $5, FALSE)")
                .bind(Uuid::now_v7()).bind(staged).bind(SUBJECT).bind(request.id).bind(&request.identifier_hash)
                .execute(&pool).await.unwrap();
        }
        let main_name = staged.unwrap_or(scope.tenant());
        let done = service
            .execute_nanostore_erasure_with_store(&store, &scope, &request, SALT, Some(SUBJECT))
            .await
            .unwrap();
        let ids: Vec<Uuid> =
            names.iter().map(|name| erasure_record_id(request.id, main_name, name)).collect();
        assert!(ids.contains(&request.id));
        // The job reads its subject through the tombstone with the same id and name.
        let paired: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM nanostore_gdpr_erase_jobs j JOIN gdpr_erasure_tombstones t \
               ON t.request_id = j.request_id AND t.tenant_id = j.tenant_id WHERE j.request_id = ANY($1)",
        )
        .bind(&ids).fetch_one(&pool).await.unwrap();
        assert_eq!(paired, names.len() as i64);
        for table in ["gdpr_erasure_tombstones", "nanostore_gdpr_erase_jobs"] {
            let mut got: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT tenant_id FROM {table} WHERE request_id = ANY($1)"
            )))
            .bind(&ids).fetch_all(&pool).await.unwrap();
            got.sort();
            assert_eq!(got, names, "{table}");
        }
        let marked = done.mutation_ids.to_string().contains("pg_user_registry_skipped:not_this_tenant");
        assert_eq!(marked, skipped, "{}", done.mutation_ids);
        assert_eq!(done.error_message.is_some_and(|m| m.contains("user directory")), skipped);
    }
    let inactive: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM gdpr_erasure_tombstones WHERE NOT active")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(inactive, 0, "no staged row is left behind");
    drop_db(admin, pool, name).await;
}

const TEXT_TABLES: &str = "CREATE TABLE public.baseline_entity_tags (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), \
         tenant_id TEXT NOT NULL, entity_value TEXT NOT NULL, notes TEXT, updated_at TIMESTAMPTZ);
     CREATE TABLE public.baseline_episode_rulings (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), \
         tenant_id TEXT NOT NULL, primary_subject TEXT NOT NULL, reason TEXT, ruled_behaviors_json JSONB);
     CREATE TABLE public.risk_signal_outbox (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), \
         tenant_id TEXT NOT NULL, entity TEXT NOT NULL, payload_json JSONB NOT NULL);";

/// The rule for text runs in SQL. Every shared example has to give the same answer there, as
/// plain text and inside JSON, and what stays is counted.
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn baseline_records_go_only_when_they_certainly_name_the_subject() {
    let (admin, pool, name) = throwaway_db(TEXT_TABLES).await;
    let cases = super::super::subject_fit::tests::examples();
    let mut wrong = Vec::new();
    for (subject, text, level) in &cases {
        // An IPv6 address in another notation is compared as an address only in events.
        if text.contains("0:0:0") || text.contains("%3A") {
            continue;
        }
        let sure = level == "sure";
        sqlx::raw_sql("TRUNCATE public.baseline_entity_tags, public.baseline_episode_rulings, public.risk_signal_outbox")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO public.baseline_entity_tags (tenant_id, entity_value, notes) VALUES ('own', 'x', $1)")
            .bind(text).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO public.baseline_episode_rulings (tenant_id, primary_subject, reason) VALUES ('own', 'x', $1)")
            .bind(text).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO public.risk_signal_outbox (tenant_id, entity, payload_json) VALUES ('own', 'x', $1)")
            .bind(serde_json::json!({ "note": text })).execute(&pool).await.unwrap();
        let hash = AnonymizationService::salted_hash(subject, SALT);
        let outcome = erase_pg_baselines_on_pool(&pool, &scope("own", true), subject, SALT, &hash).await.unwrap();
        let tag_kept: bool = sqlx::query_scalar("SELECT notes = $1 FROM public.baseline_entity_tags")
            .bind(text).fetch_one(&pool).await.unwrap();
        let ruling_kept: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM public.baseline_episode_rulings)")
            .fetch_one(&pool).await.unwrap();
        let signal_kept: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM public.risk_signal_outbox)")
            .fetch_one(&pool).await.unwrap();
        let left = if level == "unclear" { 3 } else { 0 };
        if (tag_kept, ruling_kept, signal_kept) != (!sure, !sure, !sure) || outcome.unclear != left {
            wrong.push((subject, text, tag_kept, ruling_kept, signal_kept, outcome.unclear));
        }
    }
    drop_db(admin, pool, name).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Findings of the tenant `default` wait for delivery without a tenant.
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn findings_without_a_tenant_go_only_when_there_is_one_tenant() {
    let (admin, pool, name) = throwaway_db(TENANT_TABLES).await;
    sqlx::raw_sql(
        "CREATE TABLE public.nanostore_tier0_signals (id BIGSERIAL PRIMARY KEY, is_gap_marker BOOLEAN NOT NULL \
             DEFAULT FALSE, payload_json JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (tenant, text) in [
        (None, format!("login by {SUBJECT}")),
        (None, "login by bob@example.com".to_string()),
        (Some("customer"), format!("login by {SUBJECT}")),
    ] {
        sqlx::query("INSERT INTO public.nanostore_findings_outbox (tenant_hdr, finding) VALUES ($1, $2)")
            .bind(tenant).bind(serde_json::json!({ "message": text })).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO public.nanostore_tier0_signals (payload_json) VALUES ($1)")
            .bind(serde_json::json!({ "tenant_id": tenant, "message": text })).execute(&pool).await.unwrap();
    }
    let hash = AnonymizationService::salted_hash(SUBJECT, SALT);

    // Several tenants: it could be anyone's, so it stays, and everybody is told.
    for tenant in ["own", "customer"] {
        let scope = scope(tenant, true);
        assert!(!scope.covers("default"), "{tenant}");
        let outcome = erase_pg_baselines_on_pool(&pool, &scope, SUBJECT, SALT, &hash).await.unwrap();
        assert_eq!(outcome.findings_without_owner, 1, "{tenant}");
        let gaps = ErasureGaps::new(&scope, IdentifierType::Email, true, outcome);
        assert!(gaps.markers().contains(&"findings_skipped_unknown_owner:1".to_string()));
        assert!(gaps.notes().iter().any(|n| n.contains("wait for delivery")));
    }

    // The tenant `default` of a shared installation does not own them either.
    let shared_default = ErasureScope::new("default", false, &["default".into()], true);
    let outcome = erase_pg_baselines_on_pool(&pool, &shared_default, SUBJECT, SALT, &hash).await.unwrap();
    assert_eq!(outcome.findings_without_owner, 1);
    let scrub = async |tenant: &str| {
        let job = nanostore_jobs::NanostoreGdprJob {
            id: Uuid::now_v7(),
            request_id: Uuid::now_v7(),
            tenant_id: tenant.to_string(),
            subject_sha256: nanostore_jobs::subject_sha256(SUBJECT),
            subject_len: SUBJECT.len() as i32,
            mode: "drop_matching_rows".into(),
            attempts: 0,
            created_at: Utc::now() + Duration::minutes(1),
        };
        let findings = nanostore_jobs::scrub_findings_outbox_for_gdpr_job(&pool, &job, Some(SUBJECT)).await.unwrap();
        let signals = nanostore_jobs::scrub_pg_tier0_signals_for_gdpr_job(&pool, &job, Some(SUBJECT)).await.unwrap();
        assert!(findings.verified_clean && signals.verified_clean, "{tenant}");
        (findings.deleted, signals.deleted)
    };
    assert_eq!(scrub("default").await, (0, 0), "the tenant `customer` exists");
    sqlx::raw_sql(
        "DELETE FROM public.nanostore_findings_outbox WHERE tenant_hdr = 'customer';
         DELETE FROM public.nanostore_tier0_signals WHERE payload_json->>'tenant_id' = 'customer'",
    )
    .execute(&pool)
    .await
    .unwrap();

    // One tenant: the scope has a job for the name `default`, and that job takes the finding.
    let single = scope("own", false);
    assert_eq!(single.names(), ["own", "own-read", "default"]);
    let outcome = erase_pg_baselines_on_pool(&pool, &single, SUBJECT, SALT, &hash).await.unwrap();
    assert_eq!(outcome.findings_without_owner, 0);
    for tenant in single.names() {
        let want = if tenant == "default" { (1, 1) } else { (0, 0) };
        assert_eq!(scrub(tenant).await, want, "{tenant}");
    }
    for sql in [
        "SELECT finding->>'message' FROM public.nanostore_findings_outbox",
        "SELECT payload_json->>'message' FROM public.nanostore_tier0_signals",
    ] {
        let left: Vec<String> = sqlx::query_scalar(sql).fetch_all(&pool).await.unwrap();
        assert_eq!(left, ["login by bob@example.com"]);
    }
    drop_db(admin, pool, name).await;
}

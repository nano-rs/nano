// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6316: who gets what from the routes that check a caller's log sources and permissions on
//! the target, through HTTP against a real PostgreSQL. A hidden object must answer like a missing
//! one, and callers without source restrictions must notice nothing. Callers without `audit:view`
//! (every editor) are restricted only on audit rows, so they count as unrestricted here.
//!
//! Tenant-scoped callers never reach most of these handlers: `tenant_routes` answers 403 first,
//! and has its own tests.
//!
//! `LOOKUP_STORAGE_BACKEND=postgres JWT_SECRET=<any 32 characters> NANOSIEM_ALLOW_DEFAULT_KEYS=true NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-api --lib -- source_scope_route --ignored`

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    routing::{get, post},
    Extension, Router,
};
use nanosiem_core::audit::ClientContext;
use nanosiem_core::auth::permissions as perm;
use nanosiem_core::db::DualPool;
use nanosiem_core::typeid;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use super::test_callers::caller;
use crate::middleware::AuthContext;
use crate::state::AppState;

struct TestApp {
    admin_pool: PgPool,
    name: String,
    pool: PgPool,
    app: Router,
}

impl TestApp {
    async fn new(routes: Router<AppState>) -> Self {
        let base = nanosiem_test_db::require_pg_url();
        let admin_pool = PgPool::connect(&base).await.unwrap();
        let name = format!("nano_source_scope_{}", Uuid::new_v4().simple());
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&admin_pool)
            .await
            .unwrap();
        let dual_pool =
            DualPool::new_lazy_standalone(&nanosiem_test_db::with_database(&base, &name)).unwrap();
        let pool = dual_pool.postgres().clone();
        sqlx::migrate!("../migrations/postgres").run(&pool).await.unwrap();
        #[cfg(feature = "enterprise")]
        {
            let mut overlay = sqlx::migrate!("../migrations/postgres-enterprise");
            overlay.set_ignore_missing(true);
            overlay.run(&pool).await.unwrap();
        }
        let state =
            AppState::new_with_dual_pool(dual_pool, crate::config::ApiConfig::default()).await;
        Self { admin_pool, name, pool, app: routes.with_state(state) }
    }

    async fn send(&self, auth: &AuthContext, request: Request<Body>) -> (StatusCode, String) {
        // Rows name the user that made them.
        sqlx::query(
            "INSERT INTO users (id, email, name, password_hash, status) \
             VALUES ($1, $1::text || '@example.com', 'Test', 'x', 'active') ON CONFLICT DO NOTHING",
        )
        .bind(auth.user_id())
        .execute(&self.pool)
        .await
        .unwrap();
        let app = self
            .app
            .clone()
            .layer(Extension(auth.clone()))
            .layer(Extension(ClientContext::default()));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn json(&self, auth: &AuthContext, method: Method, uri: &str, body: Value) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send(auth, request).await
    }

    async fn close(self) {
        drop(self.app);
        self.pool.close().await;
        let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE {} WITH (FORCE)", self.name)))
            .execute(&self.admin_pool)
            .await;
    }
}

/// f016 and f194.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL, JWT_SECRET, NANOSIEM_ALLOW_DEFAULT_KEYS=true and LOOKUP_STORAGE_BACKEND=postgres"]
async fn source_scope_route_lookup_tables_need_edit_and_credentials_use() {
    use nanosiem_core::scheduler::{NewScheduledJob, SchedulerService};
    use nanosiem_core::UploadDestination;

    let test = TestApp::new(
        Router::new()
            .route("/api/lookup-tables", post(super::create_lookup_table))
            .route("/api/lookup-tables/{name}/ingestion/enable", post(super::enable_lookup_ingestion))
            .route("/api/lookup-tables/{name}/ingestion/disable", post(super::disable_lookup_ingestion)),
    )
    .await;
    let upload = |name: &str, mode: &str| {
        let config = json!({"name": name, "format": "csv", "has_header": true, "mode": mode});
        let body = format!(
            "--X\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n{config}\r\n\
             --X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"t.csv\"\r\n\r\nhost,owner\nweb1,ops\n\r\n--X--\r\n"
        );
        Request::post("/api/lookup-tables")
            .header("content-type", "multipart/form-data; boundary=X")
            .body(Body::from(body))
            .unwrap()
    };

    let credential: Uuid = sqlx::query_scalar(
        "INSERT INTO cloud_credentials (name, provider, credentials_encrypted, nonce) \
         VALUES ('vault', 'aws_s3', '\\x01', 'n') RETURNING id",
    )
    .fetch_one(&test.pool)
    .await
    .unwrap();
    let scheduler = SchedulerService::new(test.pool.clone());
    let admin = caller(&["admin"], &[perm::LOOKUP_CREATE, perm::LOOKUP_EDIT], &[]);
    for (table, connection_id) in [("vaulted", Some(credential)), ("plain", None)] {
        let (status, body) = test.send(&admin, upload(table, "replace")).await;
        assert_eq!(status, StatusCode::OK, "fixture: {body}");
        scheduler
            .create_job(NewScheduledJob {
                name: table.into(),
                description: None,
                cron_expression: "0 0 * * * *".into(),
                url: "https://vendor.example/list.csv".into(),
                auth_headers: None,
                connection_id,
                destination: UploadDestination::LookupTable {
                    table_name: table.into(),
                    primary_key: None,
                    mode: nanosiem_core::LookupMode::Replace,
                },
                parser_config: Default::default(),
                retry_policy: Default::default(),
                enabled: false,
            })
            .await
            .unwrap();
    }

    let (create, edit, use_) = (perm::LOOKUP_CREATE, perm::LOOKUP_EDIT, perm::CREDENTIALS_USE);
    // caller, new table, existing table, enable a job with a stored credential, enable one without
    for (i, (who, auth, may_create, may_replace, may_enable_vaulted, may_enable)) in [
        ("admin", caller(&["admin"], &[create, edit, use_], &[]), true, true, true, true),
        ("editor", caller(&["editor"], &[create, edit, use_], &[]), true, true, true, true),
        ("create only", caller(&["custom"], &[create], &[]), true, false, false, false),
        ("edit without credentials:use", caller(&["custom"], &[edit], &[]), false, false, false, true),
        ("view only", caller(&["viewer"], &[perm::LOOKUP_VIEW], &[]), false, false, false, false),
        ("source-restricted", caller(&["editor"], &[create, edit, use_], &["hr_audit"]), true, true, true, true),
    ]
    .into_iter()
    .enumerate()
    {
        let want = |allowed: bool| if allowed { StatusCode::OK } else { StatusCode::FORBIDDEN };
        let (status, body) = test.send(&auth, upload(&format!("fresh_{i}"), "replace")).await;
        assert_eq!(status, want(may_create), "{who}: new table: {body}");

        let existing = format!("existing_{i}");
        let (status, body) = test.send(&admin, upload(&existing, "replace")).await;
        assert_eq!(status, StatusCode::OK, "fixture: {body}");
        for (mode, rows) in [("append", 2_i64), ("replace", 1)] {
            let (status, body) = test.send(&auth, upload(&existing, mode)).await;
            assert_eq!(status, want(may_replace), "{who}: {mode}: {body}");
            let now: i64 =
                sqlx::query_scalar("SELECT row_count FROM lookup_tables_registry WHERE name = $1")
                    .bind(&existing)
                    .fetch_one(&test.pool)
                    .await
                    .unwrap();
            assert_eq!(now, if may_replace { rows } else { 1 }, "{who}: {mode}");
        }

        for (table, allowed) in [("vaulted", may_enable_vaulted), ("plain", may_enable)] {
            sqlx::query("UPDATE scheduled_jobs SET enabled = FALSE").execute(&test.pool).await.unwrap();
            let uri = format!("/api/lookup-tables/{table}/ingestion/enable");
            let (status, body) = test.json(&auth, Method::POST, &uri, json!({})).await;
            assert_eq!(status, want(allowed), "{who}: enable {table}: {body}");
            let enabled: bool =
                sqlx::query_scalar("SELECT enabled FROM scheduled_jobs WHERE lookup_table_name = $1")
                    .bind(table)
                    .fetch_one(&test.pool)
                    .await
                    .unwrap();
            assert_eq!(enabled, allowed, "{who}: enable {table}");
            // Stopping a job never needs the credential.
            let uri = format!("/api/lookup-tables/{table}/ingestion/disable");
            let (status, body) = test.json(&auth, Method::POST, &uri, json!({})).await;
            assert_eq!(status, want(may_enable), "{who}: disable {table}: {body}");
        }
    }
    test.close().await;
}

/// f034.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL, JWT_SECRET and NANOSIEM_ALLOW_DEFAULT_KEYS=true"]
async fn source_scope_route_connector_feeds_hide_denied_lanes() {
    use super::connector_feeds as feeds;
    use nano_connector::first_party;
    use nano_connector::service::{admin::NewFeed, pg::PgFeedStore};

    let test = TestApp::new(
        Router::new()
            .route("/api/connector-feeds", get(feeds::list_connector_feeds).post(feeds::create_connector_feed))
            .route("/api/connector-feeds/plan", post(feeds::plan_connector_feed))
            .route(
                "/api/connector-feeds/{id}",
                get(feeds::get_connector_feed)
                    .patch(feeds::set_connector_feed_enabled)
                    .delete(feeds::delete_connector_feed),
            )
            .route("/api/connector-feeds/{id}/reset", post(feeds::reset_connector_feed_stream))
            .route("/api/connector-feeds/{id}/adopt-spec", post(feeds::adopt_connector_feed_spec)),
    )
    .await;
    let credential: Uuid = sqlx::query_scalar(
        "INSERT INTO cloud_credentials (name, provider, credentials_encrypted, nonce) \
         VALUES ('vault', 'aws_s3', '\\x01', 'n') RETURNING id",
    )
    .fetch_one(&test.pool)
    .await
    .unwrap();
    let store = PgFeedStore::new(
        test.pool.clone(),
        nanosiem_core::crypto::EncryptionService::from_env(),
    );
    let okta_config = json!({"OKTA_DOMAIN": "fixture.okta.com"});
    let netskope_config = json!({"TENANT_HOST": "fixture.goskope.com", "STREAMS": "alert"});

    let edit_all =
        [perm::LOG_SOURCES_VIEW, perm::LOG_SOURCES_CREATE, perm::LOG_SOURCES_EDIT, perm::LOG_SOURCES_DELETE, perm::LOG_SOURCES_DEPLOY, perm::CREDENTIALS_USE];
    // caller, sees the okta feed, sees the netskope feed (its lane is `netskope_alert`), may change feeds
    for (who, auth, okta, netskope, may_edit) in [
        ("admin", caller(&["admin"], &edit_all, &[]), true, true, true),
        ("editor", caller(&["editor"], &edit_all, &[]), true, true, true),
        ("view only", caller(&["viewer"], &[perm::LOG_SOURCES_VIEW], &[]), true, true, false),
        ("other source denied", caller(&["editor"], &edit_all, &["hr_audit"]), true, true, true),
        ("okta denied", caller(&["editor"], &edit_all, &["okta"]), false, true, true),
        ("one lane denied", caller(&["editor"], &edit_all, &["netskope_alert"]), true, false, true),
        ("view only, okta denied", caller(&["viewer"], &[perm::LOG_SOURCES_VIEW], &["okta"]), false, true, false),
    ] {
        sqlx::query("DELETE FROM connector_feeds").execute(&test.pool).await.unwrap();
        let mut feeds = Vec::new();
        for (slug, config, visible) in
            [("okta_system_log", &okta_config, okta), ("netskope", &netskope_config, netskope)]
        {
            let feed = NewFeed {
                name: slug.into(),
                config: config.as_object().unwrap().clone(),
                credential_id: Some(credential),
                schedule: None,
                max_run_secs: None,
                enabled: true,
            };
            let id = store.create_feed(&first_party::plan(slug).unwrap(), &feed, None).await.unwrap();
            feeds.push((slug, config, id, visible));
        }

        let (status, list) = test.json(&auth, Method::GET, "/api/connector-feeds", json!({})).await;
        assert_eq!(status, StatusCode::OK, "{who}: {list}");
        for (slug, config, id, visible) in feeds {
            let id = typeid::encode(typeid::connector_feed::PREFIX, &id);
            assert_eq!(list.contains(&id), visible, "{who}: list, {slug}");
            let uri = format!("/api/connector-feeds/{id}");
            let missing = format!(
                "/api/connector-feeds/{}",
                typeid::encode(typeid::connector_feed::PREFIX, &Uuid::now_v7())
            );
            let steps = [
                (Method::GET, "", json!({}), false),
                (Method::POST, "/reset", json!({"stream": "no_such_stream"}), true),
                (Method::POST, "/adopt-spec", json!({}), true),
                (Method::PATCH, "", json!({"enabled": false}), true),
                (Method::DELETE, "", json!({}), true),
            ];
            for (method, suffix, body, is_edit) in steps {
                let label = format!("{who}: {method} {slug}{suffix}");
                let (status, answer) =
                    test.json(&auth, method.clone(), &format!("{uri}{suffix}"), body.clone()).await;
                if is_edit && !may_edit {
                    assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {answer}");
                } else if visible {
                    assert!(
                        status != StatusCode::NOT_FOUND && status != StatusCode::FORBIDDEN && !status.is_server_error(),
                        "{label}: {status} {answer}"
                    );
                } else {
                    let gone = test.json(&auth, method, &format!("{missing}{suffix}"), body).await;
                    assert_eq!((status, &answer), (StatusCode::NOT_FOUND, &gone.1), "{label}");
                    assert_eq!(gone.0, StatusCode::NOT_FOUND, "{label}");
                }
            }
            let left: Option<bool> = sqlx::query_scalar("SELECT enabled FROM connector_feeds WHERE name = $1")
                .bind(slug)
                .fetch_optional(&test.pool)
                .await
                .unwrap();
            assert_eq!(left, (!may_edit || !visible).then_some(true), "{who}: {slug} after the edits");

            let body = json!({"connector": slug, "config": config});
            let (status, answer) =
                test.json(&auth, Method::POST, "/api/connector-feeds/plan", body.clone()).await;
            assert_eq!(status == StatusCode::FORBIDDEN, !may_edit || !visible, "{who}: plan {slug}: {status} {answer}");
            let mut body = body;
            body["name"] = json!(format!("second {slug}"));
            body["credential_id"] = json!(typeid::encode(typeid::cloud_credential::PREFIX, &credential));
            let (status, answer) = test.json(&auth, Method::POST, "/api/connector-feeds", body).await;
            assert_eq!(answer.contains("log source lanes"), may_edit && !visible, "{who}: create {slug}: {status} {answer}");
        }
    }
    test.close().await;
}

/// f191.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL, JWT_SECRET and NANOSIEM_ALLOW_DEFAULT_KEYS=true"]
async fn source_scope_route_parser_repositories_skip_denied_log_sources() {
    use super::parser_repositories as repos;

    let test = TestApp::new(
        Router::new()
            .route("/api/parser-repositories/{id}/upstream-updates", get(repos::get_parser_upstream_updates))
            .route("/api/parser-repositories/{id}/apply-all-upstream-updates", post(repos::apply_all_upstream_updates))
            .route("/api/parser-repositories/{id}/fixup-match-values", post(repos::fixup_match_values))
            .route("/api/parser-repositories/{id}/parsers/remove-all-imported", post(repos::remove_all_imported_parsers))
            .route("/api/log-sources/{id}/upstream-diff", get(repos::get_log_source_upstream_diff))
            .route("/api/log-sources/{id}/upstream-diff/dismiss", post(repos::dismiss_parser_upstream_changes))
            .route("/api/log-sources/{id}/apply-upstream-update", post(repos::apply_upstream_update)),
    )
    .await;

    let all = [
        perm::PARSER_REPOSITORIES_VIEW,
        perm::PARSER_REPOSITORIES_MANAGE,
        perm::PARSER_REPOSITORIES_SYNC,
        perm::PARSER_REPOSITORIES_IMPORT,
        perm::PARSERS_VIEW,
        perm::PARSERS_EDIT,
        perm::LOG_SOURCES_VIEW,
        perm::LOG_SOURCES_EDIT,
        perm::LOG_SOURCES_DELETE,
    ];
    let mut everything = all.to_vec();
    everything.push(perm::AUDIT_VIEW);
    let view = [perm::PARSER_REPOSITORIES_VIEW, perm::LOG_SOURCES_VIEW];
    // caller, sees the HR log source, may change things
    for (who, auth, sees_hr, may_edit) in [
        ("admin", caller(&["admin"], &everything, &[]), true, true),
        ("editor", caller(&["editor"], &all, &[]), true, true),
        ("view only", caller(&["viewer"], &view, &[]), true, false),
        ("other source denied", caller(&["editor"], &all, &["netflow"]), true, true),
        ("hr denied", caller(&["editor"], &all, &["hr_audit"]), false, true),
        ("view only, hr denied", caller(&["viewer"], &view, &["hr_audit"]), false, false),
    ] {
        sqlx::raw_sql("DELETE FROM parser_repositories; DELETE FROM log_sources")
            .execute(&test.pool)
            .await
            .unwrap();
        let repo: Uuid = sqlx::query_scalar(
            "INSERT INTO parser_repositories (name, slug, url) \
             VALUES ('fixture', 'fixture/parsers', 'https://github.com/nano-rs/parsers') RETURNING id",
        )
        .fetch_one(&test.pool)
        .await
        .unwrap();
        // The denied source is only in `match_values`: the display name does not say it.
        let mut ids = Vec::new();
        for (display, lane) in [("People Team Events", "hr_audit"), ("Okta Events", "okta")] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO log_sources (name, source_type, parser_vrl, match_values) \
                 VALUES ($1, 'routed', '.old = true', ARRAY[$2]) RETURNING id",
            )
            .bind(display)
            .bind(lane)
            .fetch_one(&test.pool)
            .await
            .unwrap();
            sqlx::query(
                "WITH p AS (INSERT INTO repository_parsers (repository_id, file_path, raw_content, name, parser_vrl) \
                            VALUES ($1, $2 || '/parser.yaml', $3, $2, '.new = true') RETURNING id) \
                 INSERT INTO parser_imports (repository_parser_id, log_source_id, import_type, upstream_changed) \
                 SELECT id, $4, 'linked', TRUE FROM p",
            )
            .bind(repo)
            .bind(lane)
            .bind(format!(
                "name: {lane}\nversion: 1.0.0\nmatch_values:\n  - {lane}\n  - {lane}_v2\nparser_vrl: |\n  .new = true\n"
            ))
            .bind(id)
            .execute(&test.pool)
            .await
            .unwrap();
            ids.push(id);
        }
        let (hr, okta) = (ids[0], ids[1]);
        let snapshot = |id: Uuid| {
            let pool = test.pool.clone();
            async move {
                sqlx::query_as::<_, (String, Vec<String>, bool)>(
                    "SELECT l.parser_vrl, l.match_values, i.upstream_changed FROM log_sources l \
                     JOIN parser_imports i ON i.log_source_id = l.id WHERE l.id = $1",
                )
                .bind(id)
                .fetch_optional(&pool)
                .await
                .unwrap()
            }
        };
        let hr_before = snapshot(hr).await;
        let repo_uri = format!("/api/parser-repositories/{repo}");
        // As a client reads it: the typed id or the plain one.
        let names = |body: &str, id: Uuid| {
            body.contains(&id.to_string())
                || body.contains(&typeid::encode(typeid::log_source::PREFIX, &id))
        };

        let (status, body) =
            test.json(&auth, Method::GET, &format!("{repo_uri}/upstream-updates"), json!({})).await;
        assert_eq!(status, StatusCode::OK, "{who}: {body}");
        assert!(names(&body, okta), "{who}: {body}");
        assert_eq!(names(&body, hr), sees_hr, "{who}: {body}");

        for (method, suffix, is_edit) in [
            (Method::GET, "upstream-diff", false),
            (Method::POST, "apply-upstream-update", true),
            (Method::POST, "upstream-diff/dismiss", true),
        ] {
            for (id, visible) in [(okta, true), (hr, sees_hr), (Uuid::now_v7(), false)] {
                let uri = format!("/api/log-sources/{id}/{suffix}");
                let (status, body) = test.json(&auth, method.clone(), &uri, json!({})).await;
                let label = format!("{who}: {method} {suffix} visible={visible}: {status} {body}");
                if is_edit && !may_edit {
                    assert_eq!(status, StatusCode::FORBIDDEN, "{label}");
                } else if visible {
                    assert!(status.is_success(), "{label}");
                } else if auth.effective_viewer_scope().is_restricted() {
                    assert_eq!(status, StatusCode::NOT_FOUND, "{label}");
                    assert!(body.contains("Log source not found"), "{label}");
                }
            }
        }
        if !sees_hr {
            assert_eq!(snapshot(hr).await, hr_before, "{who}: single routes");
        }

        for suffix in ["apply-all-upstream-updates", "fixup-match-values", "parsers/remove-all-imported"] {
            sqlx::query("UPDATE parser_imports SET upstream_changed = TRUE").execute(&test.pool).await.unwrap();
            let (status, body) =
                test.json(&auth, Method::POST, &format!("{repo_uri}/{suffix}"), json!({})).await;
            let want = if may_edit { StatusCode::OK } else { StatusCode::FORBIDDEN };
            assert_eq!(status, want, "{who}: {suffix}: {body}");
            if !sees_hr {
                assert!(!names(&body, hr), "{who}: {suffix}: {body}");
                assert_eq!(snapshot(hr).await, hr_before, "{who}: {suffix}");
            }
        }
        assert_eq!(snapshot(okta).await.is_none(), may_edit, "{who}: remove-all, okta");
        assert_eq!(snapshot(hr).await.is_none(), may_edit && sees_hr, "{who}: remove-all, hr");
    }
    test.close().await;
}

/// f193.
#[cfg(feature = "enterprise")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL, JWT_SECRET and NANOSIEM_ALLOW_DEFAULT_KEYS=true"]
async fn source_scope_route_sweep_writes_belong_to_the_sweeps_runner() {
    use super::hunts;
    use nanosiem_core::auth::api_key::ApiKeyInfo;

    let test = TestApp::new(
        Router::new()
            .route("/api/hunts/suppressions", post(hunts::record_suppression))
            .route("/api/hunts/knowledge", post(hunts::record_knowledge)),
    )
    .await;
    let pool = &test.pool;
    let mut keys = Vec::new();
    for name in ["runner key", "another key"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO api_keys (name, key_hash, key_prefix, permissions) \
             VALUES ($1, $1, 'nk_test', ARRAY['hunts:report']) RETURNING id",
        )
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap();
        keys.push(id);
    }
    // One sweep per runner: the first runner is bound to `runner key`, the second to no key yet.
    let mut sweeps = Vec::new();
    for (host, key) in [("bound", Some(keys[0])), ("unbound", None)] {
        let hunt: Uuid = sqlx::query_scalar(
            "INSERT INTO playbooks (title, category, doc, kind, status) \
             VALUES ('nan6316', 'identity', 'x', 'hunt', 'draft') RETURNING id",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO hunt_specs (playbook_id, sweep_query) VALUES ($1, 'metadata.log_source=x')")
            .bind(hunt)
            .execute(pool)
            .await
            .unwrap();
        let runner: Uuid =
            sqlx::query_scalar("INSERT INTO hunt_runners (label, api_key_id) VALUES ($1, $2) RETURNING id")
                .bind(host)
                .bind(key)
                .fetch_one(pool)
                .await
                .unwrap();
        let sweep: Uuid = sqlx::query_scalar(
            "INSERT INTO hunt_sweeps (playbook_id, playbook_version, trigger, status, runner_id, runner_fence, \
                                      lease_expires_at, started_at) \
             SELECT id, current_version, 'manual', 'running', $2, 1, NOW() + INTERVAL '1 hour', NOW() \
               FROM playbooks WHERE id = $1 RETURNING id",
        )
        .bind(hunt)
        .bind(runner)
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO hunt_leads (sweep_id, playbook_id, playbook_version, entity_type, entity_value, \
                                     window_start, window_end, score, fingerprint, class) \
             SELECT id, playbook_id, playbook_version, 'host', 'srv-a', NOW() - INTERVAL '1 hour', NOW(), 0.1, \
                    'fp-' || id, 'benign' FROM hunt_sweeps WHERE id = $1",
        )
        .bind(sweep)
        .execute(pool)
        .await
        .unwrap();
        sweeps.push(sweep);
    }

    let api_key = |id: Uuid, held: &[&str]| {
        AuthContext::from_api_key(&ApiKeyInfo {
            id,
            user_id: Some(Uuid::now_v7()),
            name: "runner".into(),
            permissions: held.iter().map(ToString::to_string).collect(),
            agent_lane: false,
        })
    };
    let report = [perm::HUNTS_REPORT];
    // caller, sweep, permission held, may write for the sweep
    let cases = [
        ("its own runner", api_key(keys[0], &report), sweeps[0], true, true),
        ("another runner", api_key(keys[1], &report), sweeps[0], true, false),
        ("no permission", api_key(keys[0], &[perm::HUNTS_VIEW]), sweeps[0], false, false),
        ("runner without a bound key", api_key(keys[1], &report), sweeps[1], true, true),
        ("session", caller(&["admin"], &report, &[]), sweeps[0], true, true),
        ("view-only session", caller(&["viewer"], &[perm::HUNTS_VIEW], &[]), sweeps[0], false, false),
        ("unknown sweep", api_key(keys[0], &report), Uuid::now_v7(), true, false),
    ];
    for (who, auth, sweep, permitted, allowed) in &cases {
        let sweep = typeid::encode(typeid::hunt_sweep::PREFIX, sweep);
        let body = json!({"category": "host", "subject": "srv-a", "fact": format!("seen by {who}"), "sweep_id": sweep});
        let (status, body) = test.json(auth, Method::POST, "/api/hunts/knowledge", body).await;
        let want = match (permitted, allowed) {
            (false, _) => StatusCode::FORBIDDEN,
            (true, false) => StatusCode::CONFLICT,
            (true, true) => StatusCode::OK,
        };
        assert_eq!(status, want, "{who}: knowledge: {body}");
    }
    // Runners send suppressions after the report, which ends the lease.
    sqlx::query("UPDATE hunt_sweeps SET status = 'finished', finished_at = NOW(), lease_expires_at = NULL")
        .execute(pool)
        .await
        .unwrap();
    for (who, auth, sweep, permitted, allowed) in &cases {
        sqlx::query("DELETE FROM hunt_suppressions").execute(pool).await.unwrap();
        let sweep = typeid::encode(typeid::hunt_sweep::PREFIX, sweep);
        let body = json!({"entity_type": "host", "entity_value": "srv-a", "sweep_id": sweep, "reason": "known scanner"});
        let (status, body) = test.json(auth, Method::POST, "/api/hunts/suppressions", body).await;
        let want = match (permitted, allowed) {
            (false, _) => StatusCode::FORBIDDEN,
            (true, false) => StatusCode::NOT_FOUND,
            (true, true) => StatusCode::OK,
        };
        assert_eq!(status, want, "{who}: suppression: {body}");
        let stored: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM hunt_suppressions").fetch_one(pool).await.unwrap();
        assert_eq!(stored, i64::from(*allowed), "{who}");
    }
    test.close().await;
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6112: saved Add Feed sessions. Pure tests for the secret filter and
//! input checks, plus DB tests for migration 406 and the repository. The DB
//! tests need `NANOSIEM_TEST_DATABASE_URL` (see `nanosiem-test-db`) and skip
//! cleanly when it is unset.

use serde_json::json;
use uuid::Uuid;

use super::*;

const MIGRATION: &str = include_str!("../../../migrations/postgres/406_add_feed_sessions.sql");

fn save_body(step: &str, state: Value) -> SaveAddFeedSession {
    SaveAddFeedSession { log_source_id: None, step: step.to_string(), title: "Okta".into(), state, base_revision: None }
}

#[test]
fn secret_keys_are_recognized_in_any_spelling() {
    for key in [
        "token",
        "ingestToken",
        "ingest_token",
        "Ingest-Token",
        "oneTimeSecret",
        "password",
        "api_key",
        "apiKey",
        "private_key",
        "Authorization",
        "credentialValue",
        "aws_secret_access_key",
        "accessKeyId",
        // NAN-6112 review P2-1
        "pwd",
        "jwt",
        "dsn",
        "connectionString",
        "license_key",
    ] {
        assert!(is_secret_key(key), "{key} should count as secret");
    }
    for key in ["feedId", "vrl", "sampleText", "sourceConfigId", "step", "transport", "protocol", "description", "nsPrefix"] {
        assert!(!is_secret_key(key), "{key} is wizard state, not a secret");
    }
}

#[test]
fn secrets_are_stripped_at_any_depth_and_reported_by_path() {
    let mut state = json!({
        "feedId": "okta",
        "token": "nit_AbCdEf123456",
        "connect": { "ingestToken": "nit_ZyXwVu987654", "protocol": "hec" },
        "extras": [ { "password": "hunter2", "name": "x" } ],
        "vrl": ". = parse_json!(.message) # token in a comment stays"
    });
    let removed = strip_secret_keys(&mut state);
    assert_eq!(removed, vec!["token", "connect.ingestToken", "extras.0.password"]);
    let text = state.to_string();
    for secret in ["nit_AbCdEf123456", "nit_ZyXwVu987654", "hunter2"] {
        assert!(!text.contains(secret), "{secret} must not survive: {text}");
    }
    assert_eq!(state["connect"]["protocol"], "hec");
    assert_eq!(state["extras"][0]["name"], "x");
    assert!(state["vrl"].as_str().unwrap().contains("token in a comment"), "values are never rewritten");
}

#[test]
fn prepare_save_checks_step_shape_and_size() {
    assert!(matches!(prepare_save(&save_body("nope", json!({}))), Err(AddFeedSessionError::Invalid(_))));
    assert!(matches!(prepare_save(&save_body("parse", json!([1, 2]))), Err(AddFeedSessionError::Invalid(_))));
    let huge = "x".repeat(MAX_STATE_BYTES + 1);
    assert!(matches!(prepare_save(&save_body("parse", json!({ "sampleText": huge }))), Err(AddFeedSessionError::Invalid(_))));
    let mut body = save_body("review", json!({ "vrl": ".", "secret": "s" }));
    body.title = format!("  {}\n", "a".repeat(MAX_TITLE_CHARS + 20));
    let (state, title, stripped) = prepare_save(&body).unwrap();
    assert_eq!(title.chars().count(), MAX_TITLE_CHARS);
    assert!(!title.contains('\n'));
    assert_eq!(stripped, vec!["secret"]);
    assert!(state.get("secret").is_none());
    for step in STEPS {
        assert!(prepare_save(&save_body(step, json!({}))).is_ok());
    }
}

// ----------------------------------------------------------------------------
// DB tests
// ----------------------------------------------------------------------------

/// A throwaway schema with minimal `users` / `log_sources` and migration 406.
async fn schema() -> Option<nanosiem_test_db::PgSchema> {
    let schema = nanosiem_test_db::PgSchema::create("nan6112", 2).await.ok()?;
    sqlx::raw_sql(
        "CREATE TABLE users (id UUID PRIMARY KEY, name VARCHAR(255) NOT NULL);
         CREATE TABLE log_sources (id UUID PRIMARY KEY, name VARCHAR(255) NOT NULL,
             lifecycle_status TEXT NOT NULL DEFAULT 'active');",
    )
    .execute(&schema.pool)
    .await
    .expect("base tables");
    // Twice: the migration is idempotent.
    for _ in 0..2 {
        sqlx::raw_sql(MIGRATION).execute(&schema.pool).await.expect("migration 406");
    }
    Some(schema)
}

async fn user(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, name) VALUES ($1, $2)").bind(id).bind(name).execute(pool).await.unwrap();
    id
}

async fn draft(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO log_sources (id, name, lifecycle_status) VALUES ($1, $2, 'draft')")
        .bind(id)
        .bind(name)
        .execute(pool)
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn save_get_list_and_delete_own_session() {
    let Some(schema) = schema().await else { return };
    let repo = AddFeedSessionRepository::new(schema.pool.clone());
    let alice = user(&schema.pool, "Alice").await;
    let id = Uuid::now_v7();

    let first = repo
        .save(id, alice, &save_body("details", json!({ "feedId": "okta", "ingestToken": "nit_QwErTy111111" })))
        .await
        .unwrap();
    assert_eq!(first.revision, 1);
    assert!(!first.conflict);
    assert_eq!(first.stripped_keys, vec!["ingestToken"]);

    let got = repo.get_own(id, alice).await.unwrap();
    assert_eq!(got.step, "details");
    assert_eq!(got.state["feedId"], "okta");
    assert!(got.state.get("ingestToken").is_none(), "secret never reaches the row");
    let stored: String = sqlx::query_scalar("SELECT state::text FROM add_feed_sessions WHERE id = $1")
        .bind(id)
        .fetch_one(&schema.pool)
        .await
        .unwrap();
    assert!(!stored.contains("nit_QwErTy111111"));

    let mut body = save_body("transport", json!({ "feedId": "okta", "transport": "push" }));
    body.base_revision = Some(1);
    let second = repo.save(id, alice, &body).await.unwrap();
    assert_eq!(second.revision, 2);
    assert!(!second.conflict);

    let list = repo.list_for_user(alice, None).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].step, "transport");
    assert_eq!(list[0].user_name.as_deref(), Some("Alice"));

    let gone = repo.delete(id, alice, false).await.unwrap();
    assert_eq!(gone.id, id);
    assert!(matches!(repo.get_own(id, alice).await, Err(AddFeedSessionError::NotFound)));
    schema.drop().await;
}

#[tokio::test]
async fn other_users_cannot_read_overwrite_or_delete_a_session() {
    let Some(schema) = schema().await else { return };
    let repo = AddFeedSessionRepository::new(schema.pool.clone());
    let alice = user(&schema.pool, "Alice").await;
    let bob = user(&schema.pool, "Bob").await;
    let id = Uuid::now_v7();
    repo.save(id, alice, &save_body("parse", json!({ "vrl": "alice's parser" }))).await.unwrap();

    assert!(matches!(repo.get_own(id, bob).await, Err(AddFeedSessionError::NotFound)));
    assert!(matches!(
        repo.save(id, bob, &save_body("parse", json!({ "vrl": "bob's" }))).await,
        Err(AddFeedSessionError::NotFound)
    ));
    assert!(matches!(repo.delete(id, bob, false).await, Err(AddFeedSessionError::NotFound)));
    assert!(repo.list_for_user(bob, None).await.unwrap().is_empty());
    assert_eq!(repo.get_own(id, alice).await.unwrap().state["vrl"], "alice's parser", "untouched");

    // An admin (any_owner) sees it in the full list and may discard it.
    assert_eq!(repo.list_all().await.unwrap().len(), 1);
    let gone = repo.delete(id, bob, true).await.unwrap();
    assert_eq!(gone.user_id, alice);
    assert!(repo.list_all().await.unwrap().is_empty());
    schema.drop().await;
}

#[tokio::test]
async fn a_second_tab_is_told_it_overwrote_newer_work() {
    let Some(schema) = schema().await else { return };
    let repo = AddFeedSessionRepository::new(schema.pool.clone());
    let alice = user(&schema.pool, "Alice").await;
    let id = Uuid::now_v7();
    repo.save(id, alice, &save_body("source", json!({}))).await.unwrap(); // rev 1, both tabs saw it
    let mut tab_a = save_body("details", json!({ "tab": "a" }));
    tab_a.base_revision = Some(1);
    assert!(!repo.save(id, alice, &tab_a).await.unwrap().conflict); // rev 2
    let mut tab_b = save_body("details", json!({ "tab": "b" }));
    tab_b.base_revision = Some(1);
    let b = repo.save(id, alice, &tab_b).await.unwrap();
    assert!(b.conflict, "tab B saved over tab A's revision 2");
    assert_eq!(repo.get_own(id, alice).await.unwrap().state["tab"], "b", "last write wins");

    // Discarded in one tab, then saved from another: recreated, flagged.
    repo.delete(id, alice, false).await.unwrap();
    let mut late = save_body("details", json!({}));
    late.base_revision = Some(b.revision);
    let recreated = repo.save(id, alice, &late).await.unwrap();
    assert!(recreated.conflict);
    assert_eq!(recreated.revision, 1);
    schema.drop().await;
}

#[tokio::test]
async fn attaching_to_a_draft_dedupes_and_follows_its_lifecycle() {
    let Some(schema) = schema().await else { return };
    let repo = AddFeedSessionRepository::new(schema.pool.clone());
    let alice = user(&schema.pool, "Alice").await;
    let source = draft(&schema.pool, "okta").await;

    let (old, new) = (Uuid::now_v7(), Uuid::now_v7());
    let mut body = save_body("connect", json!({}));
    body.log_source_id = Some(source);
    repo.save(old, alice, &body).await.unwrap();
    repo.save(new, alice, &body).await.unwrap();
    let mine = repo.list_for_user(alice, Some(source)).await.unwrap();
    assert_eq!(mine.len(), 1, "one saved session per user per draft");
    assert_eq!(mine[0].id, new);
    assert_eq!(mine[0].log_source_name.as_deref(), Some("okta"));
    assert_eq!(mine[0].log_source_lifecycle_status.as_deref(), Some("draft"));

    // A save without log_source_id keeps the attachment.
    let kept = repo.save(new, alice, &save_body("parse", json!({}))).await.unwrap();
    assert_eq!(kept.log_source_id, Some(source));

    assert_eq!(repo.get_own(new, alice).await.unwrap().log_source_lifecycle_status.as_deref(), Some("draft"));

    // Deleted: the session goes with it, and attaching to a gone source is refused.
    sqlx::query("DELETE FROM log_sources WHERE id = $1").bind(source).execute(&schema.pool).await.unwrap();
    assert!(repo.list_for_user(alice, None).await.unwrap().is_empty());
    let mut stale = save_body("parse", json!({}));
    stale.log_source_id = Some(source);
    assert!(matches!(repo.save(Uuid::now_v7(), alice, &stale).await, Err(AddFeedSessionError::SourceGone)));
    schema.drop().await;
}

#[tokio::test]
async fn one_user_keeps_at_most_the_cap() {
    let Some(schema) = schema().await else { return };
    let repo = AddFeedSessionRepository::new(schema.pool.clone());
    let alice = user(&schema.pool, "Alice").await;
    for _ in 0..(MAX_SESSIONS_PER_USER + 3) {
        repo.save(Uuid::now_v7(), alice, &save_body("source", json!({}))).await.unwrap();
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM add_feed_sessions WHERE user_id = $1")
        .bind(alice)
        .fetch_one(&schema.pool)
        .await
        .unwrap();
    assert_eq!(count, MAX_SESSIONS_PER_USER);
    schema.drop().await;
}

// ----------------------------------------------------------------------------
// NAN-6112 review fixes
// ----------------------------------------------------------------------------

/// P2-1: token-shaped values are redacted wherever they are, under any key,
/// while samples keep their shape (a JSON sample still parses).
#[test]
fn token_shaped_values_are_redacted_and_samples_still_parse() {
    let sample = r#"{"user":"bob","header":"Authorization: Bearer abcdefghijklmnop12345","tok":"nit_AbCdEf123456GhIj"}"#;
    let mut state = json!({
        "sampleText": format!("{sample}\n<134>Apr 26 host app: connecting to postgres://app:hunter2@db:5432/x"),
        "value": "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0LmNb",
        "description": "send with curl -H 'Authorization: Bearer nit_AAAABBBBCCCCDDDD'",
        "vrl": ". = parse_json!(.message)\n.k = \"-----BEGIN PRIVATE KEY-----\\nMIIE\\n-----END PRIVATE KEY-----\"",
        "sourceConfigId": "0193c2a1-7a7b-7c3d-9e2f-0123456789ab",
        "hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "draftId": "lsrc_01jdx3y4z5a6b7c8d9e0f1g2h3",
        "feedId": "palo_alto_traffic_with_a_rather_long_route_key_name"
    });
    let removed = strip_secret_keys(&mut state);
    let text = state.to_string();
    for secret in ["abcdefghijklmnop12345", "nit_AbCdEf123456GhIj", "hunter2", "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0LmNb", "nit_AAAABBBBCCCCDDDD", "MIIE"] {
        assert!(!text.contains(secret), "{secret} must not survive: {text}");
    }
    let first_line = state["sampleText"].as_str().unwrap().lines().next().unwrap().to_string();
    let parsed: Value = serde_json::from_str(&first_line).expect("redacted JSON sample still parses");
    assert_eq!(parsed["user"], "bob");
    assert_eq!(parsed["tok"], "nit_REDACTED");
    assert_eq!(state["value"], REDACTED);
    // Ids, hashes and slugs are normal data, never redacted.
    assert_eq!(state["sourceConfigId"], "0193c2a1-7a7b-7c3d-9e2f-0123456789ab");
    assert_eq!(state["hash"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(state["draftId"], "lsrc_01jdx3y4z5a6b7c8d9e0f1g2h3");
    assert_eq!(state["feedId"], "palo_alto_traffic_with_a_rather_long_route_key_name");
    assert!(removed.contains(&"sampleText".to_string()) && removed.contains(&"value".to_string()));
    // Saving again reports nothing new: redaction is stable.
    assert!(strip_secret_keys(&mut state).is_empty());
}

/// P1-2: saved progress is for drafts only.
#[tokio::test]
async fn saving_against_a_published_source_is_refused_and_publishing_drops_sessions() {
    let Some(schema) = schema().await else { return };
    let repo = AddFeedSessionRepository::new(schema.pool.clone());
    let alice = user(&schema.pool, "Alice").await;
    let bob = user(&schema.pool, "Bob").await;
    let source = draft(&schema.pool, "okta").await;
    let mut body = save_body("parse", json!({ "sampleText": "x" }));
    body.log_source_id = Some(source);
    let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
    repo.save(a, alice, &body).await.unwrap();
    repo.save(b, bob, &body).await.unwrap();

    // Publishing (any path that flips lifecycle_status) drops every user's session.
    sqlx::query("UPDATE log_sources SET lifecycle_status = 'active' WHERE id = $1").bind(source).execute(&schema.pool).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM add_feed_sessions").fetch_one(&schema.pool).await.unwrap();
    assert_eq!(left, 0);

    // And a late save from an open tab is refused, writing nothing.
    assert!(matches!(repo.save(a, alice, &body).await, Err(AddFeedSessionError::SourcePublished)));
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM add_feed_sessions").fetch_one(&schema.pool).await.unwrap();
    assert_eq!(left, 0, "the refused save rolled back");

    // An unrelated update (not lifecycle_status) leaves a draft's sessions alone.
    let other = draft(&schema.pool, "zscaler").await;
    body.log_source_id = Some(other);
    repo.save(Uuid::now_v7(), alice, &body).await.unwrap();
    sqlx::query("UPDATE log_sources SET name = 'renamed' WHERE id = $1").bind(other).execute(&schema.pool).await.unwrap();
    assert_eq!(repo.list_for_user(alice, Some(other)).await.unwrap().len(), 1);
    schema.drop().await;
}

/// P2-3: sessions not saved for RETENTION_DAYS are hidden and swept.
#[tokio::test]
async fn stale_sessions_expire() {
    let Some(schema) = schema().await else { return };
    let repo = AddFeedSessionRepository::new(schema.pool.clone());
    let alice = user(&schema.pool, "Alice").await;
    let (old, fresh) = (Uuid::now_v7(), Uuid::now_v7());
    repo.save(old, alice, &save_body("details", json!({}))).await.unwrap();
    repo.save(fresh, alice, &save_body("details", json!({}))).await.unwrap();
    sqlx::query("UPDATE add_feed_sessions SET updated_at = now() - make_interval(days => $2::int) WHERE id = $1")
        .bind(old)
        .bind((RETENTION_DAYS + 1) as i32)
        .execute(&schema.pool)
        .await
        .unwrap();
    assert!(matches!(repo.get_own(old, alice).await, Err(AddFeedSessionError::NotFound)), "expired is hidden at once");
    let ids: Vec<Uuid> = repo.list_for_user(alice, None).await.unwrap().into_iter().map(|s| s.id).collect();
    assert_eq!(ids, vec![fresh]);
    assert!(repo.list_all().await.unwrap().iter().all(|s| s.id != old));
    assert_eq!(repo.delete_expired().await.unwrap(), 1);
    assert_eq!(repo.delete_expired().await.unwrap(), 0);
    assert!(repo.get_own(fresh, alice).await.is_ok());
    schema.drop().await;
}

/// NAN-6208 P2-1: orphaned `log_source_id IS NULL` fallback cleanup MUST guard on
/// `updated_at < NOW() - INTERVAL '15 minutes'` so active operator wizard tabs are
/// never deleted mid-edit.
#[test]
fn delete_for_log_source_title_fallback_requires_15m_inactivity_recency_guard() {
    let sql = super::DELETE_FOR_LOG_SOURCE_WITH_TITLES_SQL
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        sql.contains("WHERE log_source_id = $1 OR (log_source_id IS NULL AND updated_at < NOW() - INTERVAL '15 minutes' AND lower(btrim(title)) = ANY($2::text[]))"),
        "title fallback clause must require >= 15m inactivity: {sql}"
    );
}

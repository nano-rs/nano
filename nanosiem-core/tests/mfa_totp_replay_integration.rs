// SPDX-License-Identifier: AGPL-3.0-or-later

//! Postgres-backed concurrency and atomicity tests for MFA TOTP step replay
//! protection, pending-secret race protection, and backup-code CAS consumption.
//!
//! Gated like the other DB suites (`#[ignore]`d); run against a throwaway
//! Postgres with `NANOSIEM_TEST_DATABASE_URL=... NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1`.

mod common;

use std::sync::Arc;

use nanosiem_core::auth::repository::{UserRepository, UserRepositoryError};
use nanosiem_core::auth::hash_password;
use sqlx::{PgPool, Row};
use tokio::sync::Barrier;
use uuid::Uuid;

async fn create_active_user(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    let email = format!("mfa-replay-{id}@example.com");
    let hash = hash_password("correct-horse-battery-staple").expect("hash password");
    sqlx::query(
        r#"INSERT INTO users (id, email, name, password_hash, status, created_at, updated_at)
           VALUES ($1, $2, 'MFA Replay Test', $3, 'active', NOW(), NOW())"#,
    )
    .bind(id)
    .bind(&email)
    .bind(&hash)
    .execute(pool)
    .await
    .expect("create active user");
    id
}

#[tokio::test]
#[ignore = "requires Postgres (NANOSIEM_TEST_DATABASE_URL + NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1)"]
async fn concurrent_totp_step_consumption_allows_exactly_one_winner() {
    let pool = common::migrated_pool().await;
    let repo = UserRepository::new(pool.clone());
    let user_id = create_active_user(&pool).await;

    let secret_ct = b"secret-v1-ciphertext";
    let secret_nonce = "nonce-v1";
    let backup_ct = b"backup-v1-ciphertext";
    let backup_nonce = "bnonce-v1";

    repo.store_pending_totp_secret(user_id, secret_ct, secret_nonce)
        .await
        .expect("store pending totp secret");

    // 1. Activate MFA with initial confirmation step 100.
    assert!(
        repo.enable_mfa_with_step(user_id, secret_ct, secret_nonce, backup_ct, backup_nonce, 100)
            .await
            .expect("enable_mfa_with_step"),
        "first enable_mfa_with_step must succeed"
    );

    // 2. Replaying `enable_mfa_with_step` on the same or newer step must return false.
    assert!(
        !repo
            .enable_mfa_with_step(user_id, secret_ct, secret_nonce, backup_ct, backup_nonce, 100)
            .await
            .expect("replay enable_mfa_with_step"),
        "second enable_mfa_with_step must be rejected"
    );

    // 3. Replaying the confirmation step (100) or an earlier skew step (99) on login must fail.
    assert!(
        !repo.consume_totp_step(user_id, 100).await.expect("consume step 100"),
        "replaying confirmation step 100 must fail"
    );
    assert!(
        !repo.consume_totp_step(user_id, 99).await.expect("consume step 99"),
        "replaying older skew step 99 must fail"
    );

    // 4. 8 concurrent callers racing to spend the next valid step (101): EXACTLY ONE wins!
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let r = UserRepository::new(pool.clone());
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            r.consume_totp_step(user_id, 101)
                .await
                .expect("concurrent consume_totp_step")
        }));
    }
    let mut winners = 0usize;
    for h in handles {
        if h.await.expect("join worker") {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "exactly 1 of 8 concurrent TOTP replays may succeed");

    // 5. Subsequent replay of step 101 fails; next step 102 succeeds once.
    assert!(!repo.consume_totp_step(user_id, 101).await.unwrap());
    assert!(repo.consume_totp_step(user_id, 102).await.unwrap());
    assert!(!repo.consume_totp_step(user_id, 102).await.unwrap());

    let _ = sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&pool).await;
}

#[tokio::test]
#[ignore = "requires Postgres (NANOSIEM_TEST_DATABASE_URL + NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1)"]
async fn store_pending_totp_secret_refuses_to_overwrite_enabled_mfa() {
    let pool = common::migrated_pool().await;
    let repo = UserRepository::new(pool.clone());
    let user_id = create_active_user(&pool).await;

    let original_secret = b"active-secret-ciphertext".to_vec();
    let original_nonce = "active-nonce".to_string();
    let backup_ct = b"backup-ciphertext";
    let backup_nonce = "backup-nonce";

    repo.store_pending_totp_secret(user_id, &original_secret, &original_nonce)
        .await
        .expect("initial pending store");
    assert!(repo
        .enable_mfa_with_step(
            user_id,
            &original_secret,
            &original_nonce,
            backup_ct,
            backup_nonce,
            500,
        )
        .await
        .expect("enable MFA"));

    // Concurrent/late `setup_mfa` call must be refused with `MfaAlreadyEnabled`.
    let err = repo
        .store_pending_totp_secret(user_id, b"attacker-secret", "attacker-nonce")
        .await
        .expect_err("store_pending_totp_secret must fail when MFA is already enabled");
    assert!(
        matches!(err, UserRepositoryError::MfaAlreadyEnabled),
        "expected MfaAlreadyEnabled, got {err:?}"
    );

    // Original active secret, nonce, enabled flag, and last_totp_step must be untouched.
    let row = sqlx::query(
        "SELECT mfa_enabled, mfa_setup_pending, totp_secret_encrypted, totp_secret_nonce, last_totp_step \
         FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("read user row");
    assert!(row.get::<bool, _>("mfa_enabled"));
    assert!(!row.get::<bool, _>("mfa_setup_pending"));
    assert_eq!(row.get::<Vec<u8>, _>("totp_secret_encrypted"), original_secret);
    assert_eq!(row.get::<String, _>("totp_secret_nonce"), original_nonce);
    assert_eq!(row.get::<Option<i64>, _>("last_totp_step"), Some(500));

    let _ = sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&pool).await;
}

#[tokio::test]
#[ignore = "requires Postgres (NANOSIEM_TEST_DATABASE_URL + NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1)"]
async fn concurrent_backup_code_cas_allows_exactly_one_winner() {
    let pool = common::migrated_pool().await;
    let repo = UserRepository::new(pool.clone());
    let user_id = create_active_user(&pool).await;

    let secret_ct = b"secret-ct";
    let secret_nonce = "secret-nonce";
    let initial_backup_ct = b"initial-backup-set".to_vec();
    let initial_backup_nonce = "initial-backup-nonce".to_string();

    repo.store_pending_totp_secret(user_id, secret_ct, secret_nonce)
        .await
        .expect("store pending");
    assert!(repo
        .enable_mfa_with_step(
            user_id,
            secret_ct,
            secret_nonce,
            &initial_backup_ct,
            &initial_backup_nonce,
            200,
        )
        .await
        .expect("enable MFA"));

    // 8 concurrent callers racing to consume the same single-use backup code: EXACTLY ONE wins!
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for idx in 0..8usize {
        let r = UserRepository::new(pool.clone());
        let b = Arc::clone(&barrier);
        let exp_ct = initial_backup_ct.clone();
        let exp_nonce = initial_backup_nonce.clone();
        handles.push(tokio::spawn(async move {
            let next_ct = format!("remaining-after-{idx}").into_bytes();
            let next_nonce = format!("nonce-after-{idx}");
            b.wait().await;
            r.consume_backup_codes_cas(user_id, &exp_ct, &exp_nonce, &next_ct, &next_nonce)
                .await
                .expect("concurrent consume_backup_codes_cas")
        }));
    }
    let mut winners = 0usize;
    for h in handles {
        if h.await.expect("join worker") {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "exactly 1 of 8 concurrent backup-code spends may succeed");

    // Stale CAS attempt with original ciphertext/nonce must now fail.
    assert!(
        !repo
            .consume_backup_codes_cas(
                user_id,
                &initial_backup_ct,
                &initial_backup_nonce,
                b"late-write",
                "late-nonce",
            )
            .await
            .expect("stale CAS"),
        "stale backup-code CAS must return false"
    );

    let _ = sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&pool).await;
}

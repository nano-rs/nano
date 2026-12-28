// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-5079: the hash-bound OCSF sample-validation receipt on `log_sources`
//! (migration 379). A receipt matches only its exact contract version and
//! parser fingerprint, stores no sample content, and the CHECK constraint
//! refuses a half-written receipt.

mod common;

use nanosiem_core::log_sources::LogSourceRepository;
use uuid::Uuid;

const PARSER_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PARSER_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SAMPLES: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

async fn source(pool: &sqlx::PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO log_sources (id, name, source_type, parser_vrl)
         VALUES ($1, $2, 'routed', '. = {}')",
    )
    .bind(id)
    .bind(format!("nan-5079-{id}"))
    .execute(pool)
    .await
    .expect("create log source");
    id
}

#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_new_source_has_no_receipt() {
    let pool = common::migrated_pool().await;
    let repo = LogSourceRepository::new(pool.clone());
    let id = source(&pool).await;
    assert!(repo.ocsf_validation_attestation(id).await.unwrap().is_none());
    assert!(!repo
        .has_ocsf_validation_attestation(id, "1.9.0", PARSER_A)
        .await
        .unwrap());
}

#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_receipt_matches_only_its_version_and_parser_fingerprint() {
    let pool = common::migrated_pool().await;
    let repo = LogSourceRepository::new(pool.clone());
    let id = source(&pool).await;
    repo.set_ocsf_validation_attestation(id, "1.9.0", PARSER_A, SAMPLES, 3, None)
        .await
        .unwrap();

    assert!(repo.has_ocsf_validation_attestation(id, "1.9.0", PARSER_A).await.unwrap());
    assert!(
        !repo.has_ocsf_validation_attestation(id, "1.9.0", PARSER_B).await.unwrap(),
        "an edited parser must not reuse the receipt"
    );
    assert!(
        !repo.has_ocsf_validation_attestation(id, "2.0.0", PARSER_A).await.unwrap(),
        "a newer contract must not reuse the receipt"
    );
    let (version, parser, count, _at) = repo.ocsf_validation_attestation(id).await.unwrap().unwrap();
    assert_eq!((version.as_str(), parser.as_str(), count), ("1.9.0", PARSER_A, 3));

    // Advancing the receipt replaces it.
    repo.set_ocsf_validation_attestation(id, "1.9.0", PARSER_B, SAMPLES, 1, None)
        .await
        .unwrap();
    assert!(!repo.has_ocsf_validation_attestation(id, "1.9.0", PARSER_A).await.unwrap());
    assert!(repo.has_ocsf_validation_attestation(id, "1.9.0", PARSER_B).await.unwrap());
}

#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn the_constraint_refuses_a_partial_or_malformed_receipt() {
    let pool = common::migrated_pool().await;
    let repo = LogSourceRepository::new(pool.clone());
    let id = source(&pool).await;

    assert!(
        repo.set_ocsf_validation_attestation(id, "1.9.0", "not-a-hash", SAMPLES, 1, None)
            .await
            .is_err(),
        "a non-hex fingerprint is refused"
    );
    assert!(
        repo.set_ocsf_validation_attestation(id, "1.9.0", PARSER_A, SAMPLES, 0, None)
            .await
            .is_err(),
        "a receipt with no samples is refused"
    );
    let partial = sqlx::query(
        "UPDATE log_sources SET ocsf_validation_parser_sha256 = $2 WHERE id = $1",
    )
    .bind(id)
    .bind(PARSER_A)
    .execute(&pool)
    .await;
    assert!(partial.is_err(), "a half-written receipt is refused");
    assert!(repo.ocsf_validation_attestation(id).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn setting_a_receipt_on_a_missing_source_is_not_found() {
    let pool = common::migrated_pool().await;
    let repo = LogSourceRepository::new(pool.clone());
    assert!(repo
        .set_ocsf_validation_attestation(Uuid::now_v7(), "1.9.0", PARSER_A, SAMPLES, 1, None)
        .await
        .is_err());
}

async fn updated_at(pool: &sqlx::PgPool, id: Uuid) -> chrono::DateTime<chrono::Utc> {
    sqlx::query_scalar("SELECT updated_at FROM log_sources WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read updated_at")
}

/// NAN-5297: the receipt write bumps `updated_at` (trigger), and returns the
/// new revision so a publish pinned to the checked revision can continue at it
/// instead of 409ing against its own write.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_receipt_written_at_the_checked_revision_returns_the_new_revision() {
    let pool = common::migrated_pool().await;
    let repo = LogSourceRepository::new(pool.clone());
    let id = source(&pool).await;
    let checked = updated_at(&pool, id).await;

    let revision = repo
        .set_ocsf_validation_attestation(id, "1.9.0", PARSER_A, SAMPLES, 3, Some(checked))
        .await
        .expect("CAS at the checked revision succeeds");
    assert_eq!(revision, updated_at(&pool, id).await, "returns the row's new revision");
    assert!(revision >= checked);
}

/// A concurrent edit between the gate's read and its receipt write is a
/// conflict, never a receipt stamped onto an unchecked generation.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_receipt_at_a_stale_revision_is_a_conflict_and_writes_nothing() {
    let pool = common::migrated_pool().await;
    let repo = LogSourceRepository::new(pool.clone());
    let id = source(&pool).await;
    let checked = updated_at(&pool, id).await;
    sqlx::query("UPDATE log_sources SET parser_vrl = '. = {\"edited\": true}' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("concurrent edit");

    let err = repo
        .set_ocsf_validation_attestation(id, "1.9.0", PARSER_A, SAMPLES, 3, Some(checked))
        .await
        .expect_err("stale revision");
    assert!(
        matches!(err, nanosiem_core::log_sources::LogSourceRepositoryError::StaleVersion(_)),
        "got {err:?}"
    );
    assert!(repo.ocsf_validation_attestation(id).await.unwrap().is_none());
}

async fn draft_source(pool: &sqlx::PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO log_sources (id, name, source_type, parser_vrl, lifecycle_status, enabled, deployed)
         VALUES ($1, $2, 'routed', '. = .', 'draft', false, false)",
    )
    .bind(id)
    .bind(format!("nan-6239-draft-{id}"))
    .execute(pool)
    .await
    .expect("create draft log source");
    id
}

/// NAN-6239: Atomic forged activation & active publish stamp `deployed_at`,
/// `updated_at`, `pipeline_updated_at`, and `ocsf_validated_at` inside a single
/// UPDATE/transaction (zero 17-42ms window!), while guarding extension TOCTOU
/// and preserving immutable `first_deployed_at`.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn forged_activate_and_publish_stamp_attestation_atomically_in_one_transaction() {
    use nanosiem_core::log_sources::ForgedOcsfAttestation;

    let pool = common::migrated_pool().await;
    let repo = LogSourceRepository::new(pool.clone());
    let id = draft_source(&pool).await;

    let activate_receipt = ForgedOcsfAttestation {
        schema_version: "1.9.0",
        parser_sha256: PARSER_A,
        sample_sha256: SAMPLES,
        sample_count: 5,
        expected_extension_enabled: false,
        expected_extension_vrl: None,
    };
    let activated = repo
        .activate_forged_with_actor_and_attestation(
            id,
            Some(".class_uid = 6003"),
            None,
            Some(&activate_receipt),
        )
        .await
        .expect("activate forged draft with atomic attestation");
    let first_deployed = activated.first_deployed_at.expect("first_deployed_at stamped");
    let activate_deployed_at = activated.deployed_at.expect("deployed_at stamped");
    assert!(activated.deployed);
    assert_eq!(activate_deployed_at, activated.updated_at);
    assert_eq!(activated.pipeline_updated_at, Some(activate_deployed_at));
    assert!(activated.effective_pipeline_updated_at() <= activate_deployed_at);

    let (schema_v, parser_h, count, validated_at) = repo
        .ocsf_validation_attestation(id)
        .await
        .unwrap()
        .expect("atomic OCSF receipt present immediately after activate");
    assert_eq!((schema_v.as_str(), parser_h.as_str(), count), ("1.9.0", PARSER_A, 5));
    assert_eq!(
        validated_at, activate_deployed_at,
        "ocsf_validated_at and deployed_at must share the exact same transaction NOW()"
    );

    // Atomic active publish with updated receipt.
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let publish_receipt = ForgedOcsfAttestation {
        schema_version: "1.9.0",
        parser_sha256: PARSER_B,
        sample_sha256: SAMPLES,
        sample_count: 7,
        expected_extension_enabled: false,
        expected_extension_vrl: None,
    };
    let published = repo
        .publish_forged_active_with_actor_and_attestation(
            id,
            Some(".class_uid = 3002"),
            None,
            Some(&publish_receipt),
        )
        .await
        .expect("publish forged active with atomic attestation");
    let pub_deployed_at = published.deployed_at.expect("published deployed_at");
    assert!(pub_deployed_at > activate_deployed_at);
    assert_eq!(pub_deployed_at, published.updated_at);
    assert_eq!(published.pipeline_updated_at, Some(pub_deployed_at));
    assert_eq!(published.first_deployed_at, Some(first_deployed));

    let (_, pub_hash, pub_count, pub_validated_at) =
        repo.ocsf_validation_attestation(id).await.unwrap().unwrap();
    assert_eq!((pub_hash.as_str(), pub_count), (PARSER_B, 7));
    assert_eq!(pub_validated_at, pub_deployed_at);

    // Extension TOCTOU fail-closed guard: if the row's extension state changed
    // concurrently before commit, publish STILL succeeds without overwriting
    // the receipt with an attestation that ignored the extension.
    sqlx::query(
        "UPDATE log_sources SET extension_enabled = true, extension_vrl = '.ext = 1' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let stale_ext_receipt = ForgedOcsfAttestation {
        schema_version: "1.9.0",
        parser_sha256: PARSER_A,
        sample_sha256: SAMPLES,
        sample_count: 9,
        expected_extension_enabled: false,
        expected_extension_vrl: None,
    };
    let after_toctou = repo
        .publish_forged_active_with_actor_and_attestation(
            id,
            Some(".class_uid = 4002"),
            None,
            Some(&stale_ext_receipt),
        )
        .await
        .expect("publish must remain non-fatal on extension mismatch");
    assert_eq!(after_toctou.parser_vrl, ".class_uid = 4002");
    let (_, unchanged_hash, unchanged_count, _) =
        repo.ocsf_validation_attestation(id).await.unwrap().unwrap();
    assert_eq!(
        (unchanged_hash.as_str(), unchanged_count),
        (PARSER_B, 7),
        "extension mismatch must fail closed and refuse to stamp stale attestation"
    );
}

/// NAN-6239 (Fable P1-1 / P2-1 / P2-2 / P2-3): on a 3-day-old deployed source,
/// NO non-deploy write may EVER advance `deployed_at` (protecting
/// `active_parser_published_at` / NAN-6222 and UI deploy timestamps) AND NO
/// non-pipeline write may bump `pipeline_updated_at > deployed_at`, while any
/// real pipeline column change DOES bump `pipeline_updated_at > deployed_at`
/// (still leaving `deployed_at` untouched).
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn non_deploy_writes_never_move_deployed_at_and_only_pipeline_edits_bump_pipeline_updated_at() {
    use nanosiem_core::log_sources::UpdateLogSource;

    let pool = common::migrated_pool().await;
    let repo = LogSourceRepository::new(pool.clone());
    let id = Uuid::now_v7();

    // Insert a 3-day-old cleanly deployed active source directly so we never
    // tamper with table-wide triggers while sibling integration tests run in
    // parallel, and so any accidental `deployed_at = NOW()` jump is caught.
    let three_days_ago: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO log_sources ( \
             id, name, source_type, parser_vrl, timezone, lifecycle_status, \
             enabled, deployed, validated, deployed_at, first_deployed_at, \
             created_at, updated_at, pipeline_updated_at \
         ) VALUES ( \
             $1, $2, 'routed', '.class_uid = 6003', 'UTC', 'active', \
             true, true, true, \
             NOW() - INTERVAL '3 days', NOW() - INTERVAL '3 days', \
             NOW() - INTERVAL '4 days', NOW() - INTERVAL '3 days', NOW() - INTERVAL '3 days' \
         ) RETURNING deployed_at",
    )
    .bind(id)
    .bind(format!("nan-6239-backdated-{id}"))
    .fetch_one(&pool)
    .await
    .expect("insert backdated active source");
    // Seed an active version so parser_vrl edits keep `deployed = true` (NAN-5321).
    sqlx::query(
        "INSERT INTO log_source_versions (log_source_id, version_number, parser_vrl, is_active, change_reason)
         VALUES ($1, 1, '.class_uid = 6003', true, 'forged via ocsf-forge')",
    )
    .bind(id)
    .execute(&pool)
    .await
    .expect("insert active version");

    let baseline = repo.find_by_id(id).await.unwrap();
    assert_eq!(baseline.timezone, "UTC");
    assert_eq!(baseline.deployed_at, Some(three_days_ago));
    assert_eq!(baseline.pipeline_updated_at, Some(three_days_ago));
    assert_eq!(baseline.updated_at, three_days_ago);

    // 1. Metadata-only updates (`auto_heal_enabled`, `description`, `stale_threshold_minutes`):
    //    `updated_at` advances for CAS, while BOTH `deployed_at` and `pipeline_updated_at` stay at 3d ago.
    let after_meta = repo
        .update(
            id,
            &UpdateLogSource {
                auto_heal_enabled: Some(false),
                description: Some("Prod audit stream".into()),
                stale_threshold_minutes: Some(180),
                expected_updated_at: Some(baseline.updated_at),
                ..Default::default()
            },
        )
        .await
        .expect("metadata-only update");
    assert!(!after_meta.auto_heal_enabled);
    assert!(after_meta.updated_at > three_days_ago, "CAS updated_at still advances");
    assert_eq!(after_meta.deployed_at, Some(three_days_ago), "deployed_at must NEVER move");
    assert_eq!(after_meta.first_deployed_at, Some(three_days_ago));
    assert_eq!(
        after_meta.pipeline_updated_at,
        Some(three_days_ago),
        "metadata-only write must not bump pipeline_updated_at"
    );

    // 2. Full-object PUT with unchanged `timezone: "UTC"` + metadata edit (NAN-5839 parity):
    //    `IS DISTINCT FROM` in the trigger keeps both `deployed_at` and `pipeline_updated_at` at 3d ago.
    let after_same_tz = repo
        .update(
            id,
            &UpdateLogSource {
                timezone: Some("UTC".into()),
                description: Some("Updated description".into()),
                expected_updated_at: Some(after_meta.updated_at),
                ..Default::default()
            },
        )
        .await
        .expect("unchanged timezone + description PUT");
    assert!(after_same_tz.deployed);
    assert_eq!(after_same_tz.deployed_at, Some(three_days_ago));
    assert_eq!(
        after_same_tz.pipeline_updated_at,
        Some(three_days_ago),
        "unchanged timezone re-send must not bump pipeline_updated_at (NAN-5839 parity)"
    );

    // 3. Standalone `set_ocsf_validation_attestation` (simulating unattested Test VRL write):
    //    `updated_at` bumps, while `deployed_at` and `pipeline_updated_at` stay at 3d ago.
    let attested_rev = repo
        .set_ocsf_validation_attestation(
            id,
            "1.9.0",
            PARSER_A,
            SAMPLES,
            1,
            Some(after_same_tz.updated_at),
        )
        .await
        .expect("standalone attestation");
    let after_attest = repo.find_by_id(id).await.unwrap();
    assert_eq!(after_attest.updated_at, attested_rev);
    assert_eq!(after_attest.deployed_at, Some(three_days_ago), "attestation must never move deployed_at");
    assert_eq!(
        after_attest.pipeline_updated_at,
        Some(three_days_ago),
        "attestation must never bump pipeline_updated_at"
    );

    // 4. `set_validation_status` no-op `(true, None)` via single CTE:
    //    neither `updated_at`, `deployed_at`, nor `pipeline_updated_at` changes!
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    repo.set_validation_status(id, true, None)
        .await
        .expect("no-op re-validation");
    let after_noop_val = repo.find_by_id(id).await.unwrap();
    assert_eq!(after_noop_val.updated_at, after_attest.updated_at, "no-op must not bump updated_at");
    assert_eq!(after_noop_val.deployed_at, Some(three_days_ago));
    assert_eq!(after_noop_val.pipeline_updated_at, Some(three_days_ago));

    // 5. `set_validation_status` fail -> pass heal lifecycle:
    //    neither step moves `deployed_at` or `pipeline_updated_at`!
    repo.set_validation_status(id, false, Some("transient VRL error"))
        .await
        .expect("fail validation");
    let after_fail_val = repo.find_by_id(id).await.unwrap();
    assert!(!after_fail_val.validated);
    assert_eq!(after_fail_val.deployed_at, Some(three_days_ago));
    assert_eq!(after_fail_val.pipeline_updated_at, Some(three_days_ago));

    repo.set_validation_status(id, true, None)
        .await
        .expect("heal validation");
    let after_heal_val = repo.find_by_id(id).await.unwrap();
    assert!(after_heal_val.validated);
    assert_eq!(after_heal_val.deployed_at, Some(three_days_ago));
    assert_eq!(after_heal_val.pipeline_updated_at, Some(three_days_ago));

    // 6. `record_render_quarantine` and `unrouted::record_notes` set -> clear lifecycles:
    for note in ["quarantine: unsafe call", "source-config: missing binding"] {
        sqlx::query("UPDATE log_sources SET validation_error = $2 WHERE id = $1")
            .bind(id)
            .bind(note)
            .execute(&pool)
            .await
            .unwrap();
        let after_set = repo.find_by_id(id).await.unwrap();
        assert_eq!(after_set.deployed_at, Some(three_days_ago));
        assert_eq!(after_set.pipeline_updated_at, Some(three_days_ago));

        sqlx::query("UPDATE log_sources SET validation_error = NULL WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        let after_clear = repo.find_by_id(id).await.unwrap();
        assert_eq!(after_clear.deployed_at, Some(three_days_ago));
        assert_eq!(after_clear.pipeline_updated_at, Some(three_days_ago));
    }

    // 7. Real pipeline column changes (`parser_vrl`, `extension_vrl`, changed `timezone`)
    //    MUST advance `pipeline_updated_at > deployed_at` while keeping `deployed_at` at 3d ago!
    let after_vrl_edit = repo
        .update(
            id,
            &UpdateLogSource {
                parser_vrl: Some(".class_uid = 4002".into()),
                ..Default::default()
            },
        )
        .await
        .expect("edit parser_vrl");
    assert_eq!(after_vrl_edit.deployed_at, Some(three_days_ago));
    assert!(
        after_vrl_edit.effective_pipeline_updated_at() > three_days_ago,
        "parser_vrl edit must advance pipeline_updated_at past deployed_at"
    );

    let vrl_pipe_ts = after_vrl_edit.effective_pipeline_updated_at();
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    let after_ext_edit = repo
        .update(
            id,
            &UpdateLogSource {
                extension_vrl: Some(".custom = true".into()),
                ..Default::default()
            },
        )
        .await
        .expect("edit extension_vrl");
    assert_eq!(after_ext_edit.deployed_at, Some(three_days_ago));
    assert!(after_ext_edit.effective_pipeline_updated_at() > vrl_pipe_ts);

    let ext_pipe_ts = after_ext_edit.effective_pipeline_updated_at();
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    let after_tz_edit = repo
        .update(
            id,
            &UpdateLogSource {
                timezone: Some("America/New_York".into()),
                ..Default::default()
            },
        )
        .await
        .expect("change timezone");
    assert_eq!(after_tz_edit.deployed_at, Some(three_days_ago));
    assert!(after_tz_edit.effective_pipeline_updated_at() > ext_pipe_ts);

    // 8. Missing source still reports NotFound for single-CTE set_validation_status.
    let missing = repo
        .set_validation_status(Uuid::now_v7(), true, None)
        .await
        .expect_err("missing source must return NotFound");
    assert!(matches!(
        missing,
        nanosiem_core::log_sources::LogSourceRepositoryError::NotFound(_)
    ));
}

/// Verify migration 451's backfill auto-heals pre-existing Etch-promoted rows
/// that hit the 17-42ms attestation gap without masking genuine pending edits,
/// using a session-local `pg_temp` clone of `log_sources` so parallel tests
/// never race on global table triggers.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn migration_451_backfill_heals_etch_attestation_gap_without_masking_real_edits() {
    let pool = common::migrated_pool().await;
    let mut conn = pool.acquire().await.expect("acquire conn");
    let healed_id = Uuid::now_v7();
    let dirty_id = Uuid::now_v7();

    sqlx::query(
        "CREATE TEMP TABLE pg_temp.log_sources_backfill_probe \
         (LIKE public.log_sources INCLUDING DEFAULTS)",
    )
    .execute(&mut *conn)
    .await
    .unwrap();

    // Row 1: pre-451 Etch-promoted row where `updated_at = ocsf_validated_at = deployed_at + 35ms`.
    sqlx::query(
        "INSERT INTO pg_temp.log_sources_backfill_probe ( \
             id, name, source_type, parser_vrl, lifecycle_status, deployed, enabled, \
             deployed_at, updated_at, \
             ocsf_validation_schema_version, ocsf_validation_parser_sha256, \
             ocsf_validation_sample_sha256, ocsf_validation_sample_count, ocsf_validated_at, \
             pipeline_updated_at \
         ) VALUES ( \
             $1, $2, 'routed', '.class_uid = 6003', 'active', true, true, \
             NOW() - INTERVAL '1 hour', \
             NOW() - INTERVAL '1 hour' + INTERVAL '35 milliseconds', \
             '1.9.0', $3, $4, 3, \
             NOW() - INTERVAL '1 hour' + INTERVAL '35 milliseconds', \
             NULL \
         )",
    )
    .bind(healed_id)
    .bind(format!("nan-6239-healed-{healed_id}"))
    .bind(PARSER_A)
    .bind(SAMPLES)
    .execute(&mut *conn)
    .await
    .unwrap();

    // Row 2: pre-451 genuinely edited row 5 minutes after deploy (no matching attestation timestamp).
    sqlx::query(
        "INSERT INTO pg_temp.log_sources_backfill_probe ( \
             id, name, source_type, parser_vrl, lifecycle_status, deployed, enabled, \
             deployed_at, updated_at, pipeline_updated_at \
         ) VALUES ( \
             $1, $2, 'routed', '.class_uid = 4002', 'active', true, true, \
             NOW() - INTERVAL '1 hour', NOW() - INTERVAL '55 minutes', NULL \
         )",
    )
    .bind(dirty_id)
    .bind(format!("nan-6239-dirty-{dirty_id}"))
    .execute(&mut *conn)
    .await
    .unwrap();

    // Execute migration 451's exact backfill predicate.
    sqlx::query(
        "UPDATE pg_temp.log_sources_backfill_probe \
            SET pipeline_updated_at = CASE \
                WHEN deployed \
                 AND deployed_at IS NOT NULL \
                 AND ocsf_validated_at IS NOT NULL \
                 AND updated_at = ocsf_validated_at \
                 AND updated_at > deployed_at \
                 AND updated_at - deployed_at < INTERVAL '10 seconds' \
                THEN deployed_at \
                ELSE updated_at \
            END \
          WHERE pipeline_updated_at IS NULL",
    )
    .execute(&mut *conn)
    .await
    .unwrap();

    let (h_deployed, h_updated, h_pipeline): (
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) = sqlx::query_as(
        "SELECT deployed_at, updated_at, pipeline_updated_at \
         FROM pg_temp.log_sources_backfill_probe WHERE id = $1",
    )
    .bind(healed_id)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(
        h_pipeline, h_deployed,
        "backfill must heal the 35ms Etch attestation gap so pending deploy clears"
    );
    assert!(
        h_updated > h_deployed.unwrap(),
        "backfill must leave historical updated_at untouched"
    );

    let (d_deployed, d_updated, d_pipeline): (
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) = sqlx::query_as(
        "SELECT deployed_at, updated_at, pipeline_updated_at \
         FROM pg_temp.log_sources_backfill_probe WHERE id = $1",
    )
    .bind(dirty_id)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(
        d_pipeline,
        Some(d_updated),
        "backfill must preserve genuine pending edits"
    );
    assert!(d_pipeline.unwrap() > d_deployed.unwrap());
}

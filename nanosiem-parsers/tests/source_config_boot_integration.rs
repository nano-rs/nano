// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6314 (f086) against a real, fully migrated PostgreSQL: a boot starts the
//! source configurations somebody deployed, with no caller to check, so it may
//! not start one that was only saved or enabled.
//!
//! `NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1 NANOSIEM_ALLOW_DEFAULT_KEYS=true cargo test -p nanosiem-parsers \
//!     --test source_config_boot_integration -- --ignored --test-threads=1`

#[path = "../../nanosiem-core/tests/common/mod.rs"]
mod common;

use nanosiem_core::auth::CredentialUseGrant;
use nanosiem_parsers::source_configs::{
    SourceConfigService, SourceConfigServiceError, UpdateSourceConfiguration,
};
use sqlx::PgPool;
use tempfile::TempDir;
use uuid::Uuid;

fn unique(prefix: &str) -> String {
    format!("{prefix}_{}", &Uuid::new_v4().simple().to_string()[..8])
}

async fn insert_config(pool: &PgPool, deployed: bool, last_status: Option<&str>) -> (Uuid, String) {
    let name = unique("nan6314cfg");
    let id = sqlx::query_scalar(
        "INSERT INTO source_configurations (name, config_type, connection_config, enabled, deployed) \
         VALUES ($1, 'kafka', $2, TRUE, $3) RETURNING id",
    )
    .bind(&name)
    .bind(serde_json::json!({"bootstrap_servers": "broker.invalid:9092", "group_id": "nano", "topics": ["t"]}))
    .bind(deployed)
    .fetch_one(pool)
    .await
    .unwrap();
    if let Some(status) = last_status {
        sqlx::query(
            "INSERT INTO source_configuration_deployments (source_configuration_id, action, status) \
             VALUES ($1, 'deploy', $2)",
        )
        .bind(id)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
    }
    (id, name)
}

/// f086: a boot starts what was deployed, and tries a quarantined source again,
/// but does not start a source somebody only enabled. An explicit deploy-all
/// does.
#[tokio::test]
#[ignore = "requires live Postgres"]
async fn a_boot_starts_only_deployed_source_configurations() {
    let pool = common::migrated_pool().await;
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("sources/configs")).unwrap();
    let service = SourceConfigService::with_vector_config_dir(pool.clone(), dir.path());
    let (deployed, _) = insert_config(&pool, true, None).await;
    let (quarantined, _) = insert_config(&pool, false, Some("quarantined")).await;
    let (only_enabled, name) = insert_config(&pool, false, None).await;
    let (failed, _) = insert_config(&pool, false, Some("failure")).await;

    let handled = |results: Vec<nanosiem_parsers::source_configs::DeploymentResult>| {
        results.into_iter().map(|r| r.source_configuration_id).collect::<Vec<_>>()
    };
    let at_boot = handled(service.reconcile_on_boot(CredentialUseGrant::system()).await.unwrap());
    assert!(at_boot.contains(&deployed) && at_boot.contains(&quarantined), "{at_boot:?}");
    assert!(!at_boot.contains(&only_enabled) && !at_boot.contains(&failed), "{at_boot:?}");
    assert!(!dir.path().join("sources/configs").join(format!("{name}.toml")).exists());

    // The quarantined source comes back at the next start, so a change to it
    // is a deploy.
    let (quarantined_again, _) = insert_config(&pool, false, Some("quarantine_unconfirmed")).await;
    let change = || UpdateSourceConfiguration { name: Some(unique("renamed")), ..Default::default() };
    let refused = service.update(quarantined_again, change(), CredentialUseGrant::none(), false).await;
    assert!(matches!(refused, Err(SourceConfigServiceError::DeployPermissionRequired)), "{refused:?}");
    service.update(quarantined_again, change(), CredentialUseGrant::none(), true).await.expect("allowed with source_configs:deploy");
    service.update(only_enabled, change(), CredentialUseGrant::none(), false).await.unwrap();

    for id in [deployed, quarantined, only_enabled, failed, quarantined_again] {
        sqlx::query("DELETE FROM source_configurations WHERE id = $1").bind(id).execute(&pool).await.unwrap();
    }
}

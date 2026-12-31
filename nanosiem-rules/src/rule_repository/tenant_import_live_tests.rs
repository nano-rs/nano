// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6308 live PostgreSQL test: a caller limited to one tenant may import from
//! the shared catalog. The rule it gets is pinned to its tenant, and nothing
//! another tenant or the deployment has is read or changed.
//!
//! ```text
//! NANOSIEM_TEST_DATABASE_URL=... cargo test -p nanosiem-rules --lib -- \
//!   tenant_import_live_tests --ignored --test-threads=1
//! ```

use std::sync::Arc;

use sqlx::PgPool;
use uuid::Uuid;

use super::service::{RuleImportAction, RuleRepositoryService};
use super::{
    ImportOutcome, ImportRequest, LiveInventoryAccess, RepositoryRulesRepository, RuleImportsRepository,
    RuleRepositoryError,
};
use crate::detection::materialized_view::MaterializedViewGenerator;
use crate::detection::DetectionService;
use nanosiem_core::auth::{TargetEffect, TargetGrants};
use nanosiem_core::db::DualPool;
use nanosiem_core::lookup::{LookupService, PostgresLookupRepository};
use nanosiem_core::prevalence::PrevalenceService;

const PATH: &str = "identity/failed_logon.npl";
/// Two later versions of [`RULE`].
const CHANGED: &str = "---\ntitle: Failed logon\nseverity: low\nmode: staging\n---\nclass_uid=3002 status_id=1\n";
const NEWEST: &str = "---\ntitle: Failed logon\nseverity: low\nmode: staging\n---\nclass_uid=3002 activity_id=2\n";
const RULE: &str = "---\ntitle: Failed logon\nseverity: low\nmode: staging\n---\nclass_uid=3002 status_id=2\n";

struct Setup {
    pool: PgPool,
    service: RuleRepositoryService,
    views: MaterializedViewGenerator,
    slug: String,
    repo: Uuid,
    catalog_rule: Uuid,
}

/// The catalog's version of the rule is `content`.
async fn catalog(pool: &PgPool, repo: Uuid, content: &str) -> Uuid {
    RepositoryRulesRepository::new(pool.clone())
        .upsert(repo, PATH, None, content, Some("Failed logon"), None, Some("low"), None, None, None,
                None, None, Some("success"))
        .await
        .unwrap()
        .id
}

async fn setup() -> Setup {
    let pool = nanosiem_test_db::require_pg_pool(4).await;
    nanosiem_core::db::run_postgres_migrations(&pool).await.unwrap();
    // Nothing here reaches ClickHouse.
    let dual = DualPool::for_live_tests(pool.clone(), clickhouse::Client::default());
    let profile = nanosiem_core::schema::profile_for_id(nanosiem_core::schema::SchemaId::Ocsf);
    let detections = DetectionService::with_dual_pool_prevalence_and_profile(
        &dual,
        LookupService::new(PostgresLookupRepository::new(pool.clone())),
        PrevalenceService::new(dual.clickhouse().clone(), dual.table_names()),
        profile,
    );
    let service =
        RuleRepositoryService::with_dual_pool(&dual).with_detection_service(Arc::new(detections));
    let views = MaterializedViewGenerator::new(clickhouse::Client::default());

    let slug = format!("nan-6308-{}", Uuid::new_v4().simple());
    // Only an approved URL can be imported from, and it is unique: clear an earlier run.
    sqlx::query("DELETE FROM rule_repositories WHERE slug LIKE 'nan-6308-%'")
        .execute(&pool)
        .await
        .unwrap();
    let repo: Uuid = sqlx::query_scalar(
        "INSERT INTO rule_repositories (name, slug, url, rule_format) \
         VALUES ($1, $1, 'https://github.com/nano-rs/rules', 'nanosiem') RETURNING id",
    )
    .bind(&slug)
    .fetch_one(&pool)
    .await
    .unwrap();
    // An import is marked as up to date with the commit of the last sync.
    sqlx::query("UPDATE rule_repositories SET last_sync_commit = 'abc' WHERE id = $1")
        .bind(repo)
        .execute(&pool)
        .await
        .unwrap();
    let catalog_rule = catalog(&pool, repo, RULE).await;
    Setup { pool, service, views, slug, repo, catalog_rule }
}

/// Every column of the rules and import links in `repo`, except those of `own`.
async fn others(pool: &PgPool, repo: Uuid, own: Option<Uuid>) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT to_jsonb(d)::text FROM detection_rules d \
          WHERE source_repository_id = $1 AND id IS DISTINCT FROM $2 \
         UNION ALL \
         SELECT to_jsonb(i)::text FROM rule_imports i \
           JOIN repository_rules r ON r.id = i.repository_rule_id \
          WHERE r.repository_id = $1 AND detection_rule_id IS DISTINCT FROM $2 \
         ORDER BY 1",
    )
    .bind(repo)
    .bind(own)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn a_tenant_import_makes_its_own_rule_and_changes_nothing_shared() {
    let Setup { pool, service, views, slug, repo, catalog_rule } = setup().await;

    // The deployment imported it already, and the catalog has moved on since: the
    // state in which an import rewrites the existing rule in place.
    let (shared, _) = service
        .import_rule(repo, PATH, ImportRequest::default(), None, &TargetGrants::system(), &views)
        .await
        .unwrap();
    RuleImportsRepository::new(pool.clone()).mark_upstream_changed(catalog_rule).await.unwrap();
    let before = others(&pool, repo, None).await;
    assert_eq!(before.len(), 2);

    let acme = TargetGrants::from_effects([TargetEffect::DetectionCreate, TargetEffect::DetectionEdit])
        .with_caller_tenant(Some("acme".into()));
    let same_name = ImportRequest::default();
    let refused = |error: RuleRepositoryError| {
        let text = error.to_string();
        assert!(matches!(error, RuleRepositoryError::ConversionFailed(_)), "{text}");
        assert!(text.contains("already in use") && !text.contains(&shared.to_string()), "{text}");
    };
    refused(service.plan_import(repo, PATH, &same_name, &acme).await.unwrap_err());
    refused(service.import_rule(repo, PATH, same_name, None, &acme, &views).await.unwrap_err());

    let renamed = ImportRequest { name: Some(format!("acme {slug}")), ..Default::default() };
    let plan = service.plan_import(repo, PATH, &renamed, &acme).await.unwrap();
    assert_eq!(plan.action, RuleImportAction::Create);
    let (own, outcome) =
        service.import_rule(repo, PATH, renamed.clone(), None, &acme, &views).await.unwrap();
    assert!(matches!(outcome, ImportOutcome::Created));
    let tags: Vec<String> = sqlx::query_scalar("SELECT tags FROM detection_rules WHERE id = $1")
        .bind(own)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(tags.contains(&"tenant:acme".to_string()), "{tags:?}");
    let own_name = imported(&pool, own).await.0;
    assert_eq!(others(&pool, repo, Some(own)).await, before, "the shared rule and link are untouched");

    // A second tenant is not told that the first has it.
    let globex = TargetGrants::from_effects([TargetEffect::DetectionCreate])
        .with_caller_tenant(Some("globex".into()));
    let another = ImportRequest { name: Some(format!("globex {slug}")), ..Default::default() };
    let plan = service.plan_import(repo, PATH, &another, &globex).await.unwrap();
    assert_eq!(plan.action, RuleImportAction::Create);
    // The first is told about its own.
    let plan = service.plan_import(repo, PATH, &renamed, &acme).await.unwrap();
    assert_eq!(plan.action, RuleImportAction::Skip);

    // The catalog moves on: the update finds the tenant's rule by its import, not
    // by the catalog name, which the shared rule has.
    RuleImportsRepository::new(pool.clone()).mark_upstream_changed(catalog_rule).await.unwrap();
    let before = others(&pool, repo, Some(own)).await;
    let plan = service.plan_import(repo, PATH, &ImportRequest::default(), &acme).await.unwrap();
    assert_eq!(plan.action, RuleImportAction::Update);
    assert_eq!(plan.resolved_name, own_name);
    let (updated, outcome) = service
        .import_rule(repo, PATH, ImportRequest::default(), None, &acme, &views)
        .await
        .unwrap();
    assert!(matches!(outcome, ImportOutcome::Updated));
    assert_eq!(updated, own);
    let name: String = sqlx::query_scalar("SELECT name FROM detection_rules WHERE id = $1")
        .bind(own)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(name, own_name, "a renamed rule keeps its name");
    assert_eq!(others(&pool, repo, Some(own)).await, before, "the shared rule and link are untouched");

    // The deployment's own update goes to its own rule.
    let tenants = others(&pool, repo, Some(shared)).await;
    let (updated, outcome) = service
        .import_rule(repo, PATH, ImportRequest::default(), None, &TargetGrants::system(), &views)
        .await
        .unwrap();
    assert!(matches!(outcome, ImportOutcome::Updated));
    assert_eq!(updated, shared);
    assert_eq!(others(&pool, repo, Some(shared)).await, tenants, "the tenant's rule is untouched");
}

/// Name, query and "has an update waiting" of the imported rules, by id.
async fn imported(pool: &PgPool, rule: Uuid) -> (String, String, bool) {
    sqlx::query_as(
        "SELECT d.name, d.query, i.upstream_changed FROM detection_rules d \
           JOIN rule_imports i ON i.detection_rule_id = d.id WHERE d.id = $1",
    )
    .bind(rule)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The tenant was first. The deployment's import is separate from the tenant's,
/// whatever name that has, before and after the catalog changed.
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn the_deployment_and_a_tenant_each_import_and_update_their_own_rule() {
    let admin = TargetGrants::system();
    let acme = TargetGrants::from_effects([TargetEffect::DetectionCreate, TargetEffect::DetectionEdit])
        .with_caller_tenant(Some("acme".into()));
    // What the batch route sends for each item, and the single route by default.
    let plain = ImportRequest::default;
    for (own_name, late) in [(false, false), (false, true), (true, false), (true, true)] {
        let what = format!("own name: {own_name}, after a change: {late}");
        let Setup { pool, service, views, slug, repo, catalog_rule } = setup().await;
        let named = |name: &str| ImportRequest { name: Some(format!("{name} {slug}")), ..plain() };
        let import = async |request: ImportRequest, grants: &TargetGrants| {
            let plan = service.plan_import(repo, PATH, &request, grants).await;
            let done = service.import_rule(repo, PATH, request, None, grants, &views).await;
            (plan.map(|plan| plan.action), done)
        };
        let preview = async || {
            let access = LiveInventoryAccess::Denied;
            service.preview_import(repo, PATH, &access).await.unwrap()
        };

        let request = if own_name { named("acme") } else { plain() };
        let (tenants, outcome) = import(request, &acme).await.1.unwrap();
        assert!(matches!(outcome, ImportOutcome::Created), "{what}");
        if late {
            catalog(&pool, repo, CHANGED).await;
            RuleImportsRepository::new(pool.clone()).mark_upstream_changed(catalog_rule).await.unwrap();
        }
        let theirs = others(&pool, repo, None).await;

        // The deployment has not imported it, and says so.
        let shown = preview().await;
        assert!(!shown.already_imported, "{what}");
        assert_eq!(shown.existing_detection_rule_id, None, "{what}");
        let taken = shown.conversion_warnings.iter().any(|w| w.contains("already in use"));
        assert_eq!(taken, !own_name, "{what}: {:?}", shown.conversion_warnings);
        let request = if own_name {
            plain()
        } else {
            // The tenant has the catalog name: refused, never overwritten.
            let (plan, done) = import(plain(), &admin).await;
            for error in [plan.unwrap_err(), done.unwrap_err()] {
                assert!(error.to_string().contains("already in use"), "{what}: {error}");
            }
            assert_eq!(others(&pool, repo, None).await, theirs, "{what}");
            named("shared")
        };
        let (plan, done) = import(request, &admin).await;
        assert_eq!(plan.unwrap(), RuleImportAction::Create, "{what}");
        let (shared, outcome) = done.unwrap();
        assert!(matches!(outcome, ImportOutcome::Created), "{what}");
        assert_ne!(shared, tenants, "{what}");
        assert_eq!(others(&pool, repo, Some(shared)).await, theirs, "{what}: the tenant's is untouched");
        let shown = preview().await;
        assert_eq!(shown.existing_detection_rule_id, Some(shared), "{what}");

        // Nothing new for the deployment: a second import does nothing.
        let (plan, done) = import(plain(), &admin).await;
        assert_eq!(plan.unwrap(), RuleImportAction::Skip, "{what}");
        assert!(matches!(done, Err(RuleRepositoryError::AlreadyImported { .. })), "{what}");

        // Both have an update waiting. Each import takes only its own.
        catalog(&pool, repo, NEWEST).await;
        RuleImportsRepository::new(pool.clone()).mark_upstream_changed(catalog_rule).await.unwrap();
        let (shared_name, tenant_name) =
            (imported(&pool, shared).await.0, imported(&pool, tenants).await.0);
        for (own, grants, name) in [(shared, &admin, shared_name), (tenants, &acme, tenant_name)] {
            let rest = others(&pool, repo, Some(own)).await;
            let (plan, done) = import(plain(), grants).await;
            assert_eq!(plan.unwrap(), RuleImportAction::Update, "{what}");
            let (updated, outcome) = done.unwrap();
            assert!(matches!(outcome, ImportOutcome::Updated), "{what}");
            assert_eq!(updated, own, "{what}");
            let (now, query, waiting) = imported(&pool, own).await;
            assert_eq!(now, name, "{what}");
            assert!(query.contains("activity_id=2") && !waiting, "{what}: {query}");
            assert_eq!(others(&pool, repo, Some(own)).await, rest, "{what}: the other is untouched");
        }
    }
}

/// An install without tenants, as in v2.7.6.
#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn an_install_without_tenants_imports_and_updates_as_before() {
    let Setup { pool, service, views, repo, catalog_rule, .. } = setup().await;
    let admin = TargetGrants::system();
    let import = async || {
        service.import_rule(repo, PATH, ImportRequest::default(), None, &admin, &views).await
    };
    let changed = async |content: &str| {
        catalog(&pool, repo, content).await;
        RuleImportsRepository::new(pool.clone()).mark_upstream_changed(catalog_rule).await.unwrap();
    };
    let (rule, outcome) = import().await.unwrap();
    assert!(matches!(outcome, ImportOutcome::Created));
    assert!(matches!(import().await, Err(RuleRepositoryError::AlreadyImported { .. })));
    changed(CHANGED).await;
    let (updated, outcome) = import().await.unwrap();
    assert!(matches!(outcome, ImportOutcome::Updated));
    assert_eq!(updated, rule);
    let (name, query, waiting) = imported(&pool, rule).await;
    assert_eq!((name.as_str(), query.trim(), waiting), ("failed_logon", "class_uid=3002 status_id=1", false));

    // A rule that no longer belongs to the repository was never updated by an
    // import: a new one is made and the old one stays as it is.
    sqlx::query("UPDATE detection_rules SET source_repository_id = NULL WHERE id = $1")
        .bind(rule)
        .execute(&pool)
        .await
        .unwrap();
    changed(NEWEST).await;
    let before = imported(&pool, rule).await;
    let (new, outcome) = import().await.unwrap();
    assert!(matches!(outcome, ImportOutcome::Created));
    assert_ne!(new, rule);
    assert_eq!(imported(&pool, rule).await, before);
    // From then on the new one is the import, also with the old link still there.
    assert!(matches!(import().await, Err(RuleRepositoryError::AlreadyImported { .. })));
    changed(CHANGED).await;
    let (updated, outcome) = import().await.unwrap();
    assert!(matches!(outcome, ImportOutcome::Updated));
    assert_eq!(updated, new);
    let (_, query, waiting) = imported(&pool, new).await;
    assert_eq!((query.trim(), waiting), ("class_uid=3002 status_id=1", false));
    assert_eq!(imported(&pool, rule).await, before);
}

#[tokio::test]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL"]
async fn an_update_by_name_clears_the_flag_of_that_rule_only() {
    let Setup { pool, service, views, repo, catalog_rule, .. } = setup().await;
    let admin = TargetGrants::system();
    let import = async |name: Option<&str>| {
        let request = ImportRequest { name: name.map(str::to_string), ..Default::default() };
        service.import_rule(repo, PATH, request, None, &admin, &views).await.unwrap()
    };
    let changed = async |content: &str| {
        catalog(&pool, repo, content).await;
        RuleImportsRepository::new(pool.clone()).mark_upstream_changed(catalog_rule).await.unwrap();
    };
    let (first, _) = import(None).await;
    changed(CHANGED).await;
    let (second, outcome) = import(Some("failed_logon_strict")).await;
    assert!(matches!(outcome, ImportOutcome::Created));
    changed(NEWEST).await;
    let before = imported(&pool, first).await;
    assert!(before.2, "the first has an update waiting");
    let (updated, outcome) = import(Some("failed_logon_strict")).await;
    assert!(matches!(outcome, ImportOutcome::Updated));
    assert_eq!(updated, second);
    let (_, query, waiting) = imported(&pool, second).await;
    assert_eq!((query.trim(), waiting), ("class_uid=3002 activity_id=2", false));
    assert_eq!(imported(&pool, first).await, before);
}

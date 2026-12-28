// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6182 live PostgreSQL test: a list without rule bodies is the full list
//! with exactly the three body fields blank. Needs a disposable database (see
//! `import_drift_live_tests`).

use uuid::Uuid;

use super::{RepositoryRuleFilter, RepositoryRulesRepository};

#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL"]
async fn a_list_without_bodies_differs_only_in_the_bodies() {
    let schema = nanosiem_test_db::PgSchema::create("repo_rules_summary", 2).await.unwrap();
    schema.clone_public_tables(&["repository_rules"]).await;
    let pool = &schema.pool;
    let repo_id = Uuid::now_v7();
    for (i, npl) in [Some("class_uid=3002"), None].into_iter().enumerate() {
        sqlx::query(
            "INSERT INTO repository_rules (id, repository_id, file_path, raw_content, title, severity, tags, \
                 conversion_status, converted_npl, conversion_field_mappings, conversion_warnings) \
             VALUES ($1, $2, $3, 'title: a rule', 'A rule', 'high', '{nano}', 'success', $4, '{\"a\":\"b\"}', '{w}')",
        )
        .bind(Uuid::now_v7())
        .bind(repo_id)
        .bind(format!("rules/{i}.yml"))
        .bind(npl)
        .execute(pool)
        .await
        .unwrap();
    }
    let repo = RepositoryRulesRepository::new(pool.clone());
    let list = |without_bodies, has_npl| {
        let filter = RepositoryRuleFilter { without_bodies, has_npl, ..Default::default() };
        let repo = &repo;
        async move { serde_json::to_value(repo.list(repo_id, &filter).await.unwrap()).unwrap() }
    };
    for (has_npl, rows) in [(None, 2), (Some(true), 1)] {
        let mut full = list(false, has_npl).await;
        let light = list(true, has_npl).await;
        assert_eq!(light.as_array().unwrap().len(), rows, "the filters read the stored body");
        assert_eq!(full[0]["raw_content"], "title: a rule");
        for rule in full.as_array_mut().unwrap() {
            rule["raw_content"] = "".into();
            rule["converted_npl"] = serde_json::Value::Null;
            rule["conversion_field_mappings"] = serde_json::Value::Null;
        }
        assert_eq!(light, full);
    }
    schema.drop().await;
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6182 — `get_coverage_summary` reports the numbers `get_coverage` does,
//! for every filter, without the per-technique detail.
//!
//! `NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-core --lib -- coverage_summary_live --ignored`

use nanosiem_test_db::PgSchema;

use super::*;

#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn the_summary_matches_the_full_coverage_for_every_filter() {
    let schema = PgSchema::create("nan6182_mitre", 2).await.unwrap();
    schema
        .clone_public_tables(&["mitre_tactics", "mitre_techniques", "mitre_technique_tactics", "detection_rules"])
        .await;
    // T3 sits in two tactics, T5 in none, T6 is retired; TA4 has no technique.
    // Rules: two on T1, one on a retired and an unknown id, an archived one, a
    // staging one, and ones with an empty or absent mapping.
    sqlx::raw_sql(
        "INSERT INTO mitre_tactics (id, name, short_name) SELECT 'TA' || g, 'Tactic ' || g, 't' || g FROM generate_series(1, 4) g;
         INSERT INTO mitre_techniques (id, name, is_subtechnique, deprecated)
         SELECT 'T' || g, 'Technique ' || g, g = 4, g = 6 FROM generate_series(1, 6) g;
         INSERT INTO mitre_technique_tactics (technique_id, tactic_id)
         VALUES ('T1','TA1'),('T2','TA1'),('T3','TA1'),('T3','TA2'),('T4','TA3'),('T6','TA3');
         INSERT INTO detection_rules (name, description, query, severity, mode, archived, mitre_techniques) VALUES
         ('r1', 'd', 'metadata.log_source=okta', 'high', 'alerting', false, ARRAY['T1','T3']),
         ('r2', 'd', 'q', 'critical', 'live', false, ARRAY['T1']),
         ('r3', 'd', 'q', 'low', 'live', false, ARRAY['T6','T999']),
         ('r4', 'd', 'q', 'high', 'alerting', true, ARRAY['T2']),
         ('r5', 'd', 'q', 'medium', 'staging', false, ARRAY['T2','T4']),
         ('r6', 'd', 'q', 'high', 'alerting', false, ARRAY[]::text[]),
         ('r7', 'd', 'q', 'high', 'alerting', false, NULL)",
    )
    .execute(&schema.pool)
    .await
    .unwrap();
    let repo = MitreRepository::new(schema.pool.clone());
    let telemetry = TelemetryReadinessSnapshot::unavailable(Default::default(), chrono::Utc::now());
    let list = |values: &[&str]| Some(values.iter().map(|v| v.to_string()).collect::<Vec<_>>());
    let mut covered = std::collections::BTreeSet::new();
    for severity in [None, list(&[]), list(&["high"]), list(&["critical", "low"]), list(&["nope"])] {
        for mode in [None, list(&["staging"]), list(&["alerting", "live", "staging"])] {
            let full = repo.get_coverage(severity.as_deref(), mode.as_deref(), None, &telemetry).await.unwrap();
            let summary = repo.get_coverage_summary(severity.as_deref(), mode.as_deref(), None).await.unwrap();
            let json = |v: &MitreCoverageResponse| {
                (serde_json::to_value(&v.tactics).unwrap(), serde_json::to_value(&v.summary).unwrap())
            };
            assert_eq!(json(&summary), json(&full), "severity={severity:?} mode={mode:?}");
            assert!(summary.techniques.is_empty());
            let gaps = full.techniques.iter().filter(|t| t.rule_count == 0).count() as i32;
            assert_eq!(gaps, summary.summary.total_techniques - summary.summary.covered_techniques);
            covered.insert(summary.summary.covered_techniques);
        }
    }
    assert!(covered.len() >= 3, "the filters must change the result: {covered:?}");
    schema.drop().await;
}

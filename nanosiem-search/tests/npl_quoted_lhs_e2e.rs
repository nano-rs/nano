// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6244: End-to-end search execution test proving double-quoted LHS field names
//! in nPL search comparisons (`source_type=gcp_audit "actor.user.email_addr"="alice@example.com"`)
//! return the exact matching OCSF rows via BOTH the live `nanosiem-search` adapter
//! (`compile_core_query` + `QueryEngine::execute_plan`) and `nano-spool`'s native
//! `QueryEngine::execute_npl`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use nanosiem_search::nano_ocsf::adapter::compile_core_query;
use serde_json::json;

const BASE_TS_MS: i64 = 1_790_000_000_000;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sorted_uids(rows: &[BTreeMap<String, serde_json::Value>]) -> Vec<String> {
    let mut out: Vec<String> = rows
        .iter()
        .map(|row| {
            row.get("metadata.uid")
                .and_then(|v| v.as_str())
                .expect("row must carry metadata.uid")
                .to_string()
        })
        .collect();
    out.sort();
    out
}

#[test]
fn nan6244_double_quoted_lhs_field_names_return_matching_ocsf_rows() {
    let dir = TempDirGuard::new("nan6244_qlhs_e2e");

    let make_gcp_audit =
        |i: usize, uid: &str, email: &str, name: &str, op: &str, ip: &str, status_id: i64| {
            let t = BASE_TS_MS + i as i64 * 1000;
            let payload = json!({
                "class_uid": 6003,
                "category_uid": 6,
                "activity_id": 1,
                "status_id": status_id,
                "time": t,
                "metadata": { "uid": uid, "version": "1.10.0", "log_source": "gcp_audit" },
                "actor": { "user": { "email_addr": email, "name": name } },
                "api": { "operation": op },
                "src_endpoint": { "ip": ip }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(t, 6003, 1, 0x6244 + i as u64),
                event_time_ms: t,
                ingest_time_ms: t + 5,
                class_uid: 6003,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 7,
                source_type: "gcp_audit".into(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

    let recs = vec![
        make_gcp_audit(
            1,
            "evt-alice-1",
            "alice@example.com",
            "alice",
            "CreateServiceAccountKey",
            "1.2.3.4",
            2,
        ),
        make_gcp_audit(
            2,
            "evt-alice-2",
            "alice@example.com",
            "alice",
            "CreateRole",
            "5.6.7.8",
            2,
        ),
        make_gcp_audit(
            3,
            "evt-bob-1",
            "bob@example.com",
            "bob",
            "GetProject",
            "9.9.9.9",
            1,
        ),
    ];
    let seg_path = dir.path().join("gcp_audit.seg");
    write_segment_atomic_with_sidecar(
        &seg_path,
        recs,
        WriterConfig {
            segment_id: "gcp-audit-1".into(),
            tenant_id: "acme".into(),
            ..WriterConfig::default()
        },
    )
    .expect("write segment");
    let segs = vec![Arc::new(SegmentReader::open_local(&seg_path).unwrap())];
    let rbac = RbacScope {
        tenant_id: Some("acme".into()),
        allowed_source_type_ids: None,
        denied_source_type_ids: Vec::new(),
        segment_row_masks: None,
    };
    let engine = QueryEngine::new(DuckDbConfig {
        memory_limit: "256MB".into(),
        threads: 2,
        ..DuckDbConfig::default()
    });
    let now = BASE_TS_MS + 1_000_000;

    let run_both = |q: &str| -> (Vec<String>, Vec<String>) {
        let (npl_res, _) = engine
            .execute_npl(q, &segs, &rbac)
            .unwrap_or_else(|e| panic!("execute_npl failed for `{q}`: {e:#}"));
        let npl_uids = sorted_uids(&npl_res.rows);

        let compiled = compile_core_query(q, None, now)
            .unwrap_or_else(|e| panic!("compile_core_query failed for `{q}`: {e}"));
        assert!(
            compiled.post_stages.is_empty() && compiled.duckdb_stages.is_empty(),
            "expected pure native plan for `{q}`"
        );
        let (adapter_res, _) = engine
            .execute_plan(&compiled.plan, &segs, &rbac)
            .unwrap_or_else(|e| panic!("execute_plan failed for `{q}`: {e:#}"));
        let adapter_uids = sorted_uids(&adapter_res.rows);

        (npl_uids, adapter_uids)
    };

    let expected = vec!["evt-alice-1".to_string(), "evt-alice-2".to_string()];
    for (quoted, unquoted) in [
        (
            r#"source_type=gcp_audit "actor.user.email_addr"="alice@example.com""#,
            r#"source_type=gcp_audit actor.user.email_addr="alice@example.com""#,
        ),
        (
            r#"class_uid=6003 source_type=gcp_audit "src_endpoint.ip" IN ("1.2.3.4", "5.6.7.8")"#,
            r#"class_uid=6003 source_type=gcp_audit src_endpoint.ip IN ("1.2.3.4", "5.6.7.8")"#,
        ),
        (
            r#"source_type=gcp_audit "api.operation" CONTAINS "Create""#,
            r#"source_type=gcp_audit api.operation CONTAINS "Create""#,
        ),
        (
            r#"source_type=gcp_audit "actor.user.name"!="bob""#,
            r#"source_type=gcp_audit actor.user.name!="bob""#,
        ),
        (
            r#"source_type=gcp_audit "actor.user.name"<>"bob""#,
            r#"source_type=gcp_audit actor.user.name!="bob""#,
        ),
        (
            r#"source_type=gcp_audit "actor.user.name" <> /bob|charlie/"#,
            r#"source_type=gcp_audit actor.user.name != /bob|charlie/"#,
        ),
        (
            r#"source_type=gcp_audit | where "actor.user.email_addr" CONTAINS "alice""#,
            r#"source_type=gcp_audit | where actor.user.email_addr CONTAINS "alice""#,
        ),
        (
            r#"source_type=gcp_audit | where "status_id" > 1"#,
            r#"source_type=gcp_audit | where status_id > 1"#,
        ),
        (
            r#"source_type=gcp_audit | where "actor.user.email_addr" IN ("alice@example.com", "carol@example.com")"#,
            r#"source_type=gcp_audit | where actor.user.email_addr IN ("alice@example.com", "carol@example.com")"#,
        ),
        (
            r#"source_type=gcp_audit | where "actor.user.email_addr" =~ "^alice""#,
            r#"source_type=gcp_audit | where actor.user.email_addr =~ "^alice""#,
        ),
    ] {
        let (npl_q, adapter_q) = run_both(quoted);
        let (npl_u, adapter_u) = run_both(unquoted);
        assert_eq!(npl_q, expected, "nano-spool mismatch for `{quoted}`");
        assert_eq!(adapter_q, expected, "adapter mismatch for `{quoted}`");
        assert_eq!(npl_q, npl_u, "quoted vs unquoted npl mismatch for `{quoted}`");
        assert_eq!(adapter_q, adapter_u, "quoted vs unquoted adapter mismatch for `{quoted}`");
    }

    // Piped stats aggregation with double-quoted field names on LHS filter, `<> /a|b/`, and `by`.
    for stats_q in [
        r#"class_uid=6003 source_type=gcp_audit "actor.user.email_addr"="alice@example.com" | stats count by "actor.user.email_addr""#,
        r#"source_type=gcp_audit "actor.user.name" <> /bob|charlie/ | stats count"#,
    ] {
        let (npl_stats, _) = engine.execute_npl(stats_q, &segs, &rbac).unwrap();
        let compiled_stats = compile_core_query(stats_q, None, now).unwrap();
        let (adapter_stats, _) = engine.execute_plan(&compiled_stats.plan, &segs, &rbac).unwrap();
        assert_eq!(npl_stats.rows.len(), 1, "npl stats row count for `{stats_q}`");
        assert_eq!(adapter_stats.rows.len(), 1, "adapter stats row count for `{stats_q}`");
        assert_eq!(
            npl_stats.rows[0].get("count").and_then(|v| v.as_u64()),
            Some(2),
            "npl stats count for `{stats_q}`"
        );
        assert_eq!(
            adapter_stats.rows[0].get("count").and_then(|v| v.as_u64()),
            Some(2),
            "adapter stats count for `{stats_q}`"
        );
    }

    // Piped `| fields "actor.user.email_addr", "api.operation"` parity across both parsers.
    let fields_q = r#"source_type=gcp_audit "actor.user.email_addr"="alice@example.com" | fields "actor.user.email_addr", "api.operation""#;
    let (npl_fields, _) = engine.execute_npl(fields_q, &segs, &rbac).unwrap();
    let compiled_fields = compile_core_query(fields_q, None, now).unwrap();
    let (adapter_fields, _) = engine.execute_plan(&compiled_fields.plan, &segs, &rbac).unwrap();
    assert_eq!(npl_fields.rows.len(), 2);
    assert_eq!(adapter_fields.rows.len(), 2);
    for row in &npl_fields.rows {
        assert_eq!(
            row.get("actor.user.email_addr").and_then(|v| v.as_str()),
            Some("alice@example.com")
        );
    }
    for row in &adapter_fields.rows {
        assert_eq!(
            row.get("actor.user.email_addr").and_then(|v| v.as_str()),
            Some("alice@example.com")
        );
    }

    // Single-quoted `| where 'unmapped.foo'="bar"` evaluates as constant false in both paths.
    let (npl_lit, adapter_lit) = run_both(r#"source_type=gcp_audit | where 'unmapped.foo'="bar""#);
    assert!(npl_lit.is_empty(), "npl literal comparison must return 0 rows");
    assert!(adapter_lit.is_empty(), "adapter literal comparison must return 0 rows");

    // Standalone quoted free-text keyword search remains a keyword search.
    let (kw_npl, kw_adapter) = run_both(r#"source_type=gcp_audit "CreateServiceAccountKey""#);
    assert_eq!(kw_npl, vec!["evt-alice-1".to_string()]);
    assert_eq!(kw_adapter, vec!["evt-alice-1".to_string()]);
}

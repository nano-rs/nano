// SPDX-License-Identifier: AGPL-3.0-or-later

//! FABLE wave 1, scenario A: the ingest node refuses forged-parser writes that are older
//! than what it already holds, so two API replicas racing promote / delete / reconcile can
//! never leave an older revision or a deleted parser live. Runs against the real ingest
//! HTTP server with a persisted `auto_parsers_dir`, including an ingest restart.

use std::path::Path;
use std::sync::Arc;

use nano_spool::ingest::{
    serve_with_config, ForgeAutoSynthesizer, IngestServerConfig, IngestServerHandle, ParserRegistry,
};
use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use serde_json::{json, Value};

const TOKEN: &str = "fable1-guard-token";
const TENANT: &str = "tenant-fable1";

fn samples() -> Vec<String> {
    vec![
        r#"{"timestamp":"2026-11-20T12:00:01Z","client_ip":"10.20.1.5","method":"GET","host":"api.example.com","path":"/v1/users","full_url":"https://api.example.com/v1/users","status_code":200,"user_agent":"curl/8.5.0","bytes_out":512}"#.to_string(),
        r#"{"timestamp":"2026-11-20T12:00:02Z","client_ip":"10.20.1.9","method":"POST","host":"auth.example.com","path":"/v1/login","full_url":"https://auth.example.com/v1/login","status_code":403,"user_agent":"python-requests/2.31","bytes_out":128}"#.to_string(),
        r#"{"timestamp":"2026-11-20T12:00:03Z","client_ip":"10.20.1.12","method":"DELETE","host":"files.example.com","path":"/v1/doc/9","full_url":"https://files.example.com/v1/doc/9","status_code":204,"user_agent":"Mozilla/5.0","bytes_out":64}"#.to_string(),
    ]
}

async fn start(dir: &Path) -> IngestServerHandle {
    let cfg = IngestServerConfig {
        auto_parsers_dir: Some(dir.to_path_buf()),
        forge: Some(Arc::new(ForgeAutoSynthesizer::offline())),
        internal_control_token: Some(TOKEN.to_string()),
        ..IngestServerConfig::default()
    };
    serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        cfg,
    )
    .await
    .expect("bind ingest")
}

async fn promote(
    c: &reqwest::Client,
    base: &str,
    yaml: &str,
    revision: Option<u64>,
    replaces: Option<u64>,
) -> (u16, Value) {
    let mut body = json!({ "parser_yaml": yaml, "tenant_id": TENANT, "samples": samples() });
    if let Some(r) = revision {
        body["revision"] = json!(r);
    }
    if let Some(r) = replaces {
        body["replaces_revision"] = json!(r);
    }
    let r = c
        .post(format!("{base}/internal/parsers/forge/promote"))
        .header("x-nano-internal-token", TOKEN)
        .header("x-tenant-id", TENANT)
        .json(&body)
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn delete(c: &reqwest::Client, base: &str, name: &str, revision: Option<u64>) -> (u16, Value) {
    let mut req = c
        .delete(format!("{base}/internal/parsers/forge/{name}"))
        .header("x-nano-internal-token", TOKEN)
        .header("x-tenant-id", TENANT);
    if let Some(r) = revision {
        req = req.header("x-nano-forge-revision", r.to_string());
    }
    let r = req.send().await.unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// The YAML the node currently has active for `name` (from its persisted parser.yaml), or
/// `None` when the parser is not active.
async fn active_yaml(c: &reqwest::Client, base: &str, dir: &Path, name: &str) -> Option<String> {
    let st: Value = c
        .get(format!("{base}/internal/parsers/forge/status"))
        .header("x-nano-internal-token", TOKEN)
        .header("x-tenant-id", TENANT)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let listed = st["auto_forged_parsers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["parser_name"] == name && p["disabled"] != true);
    if !listed {
        return None;
    }
    let tenant_dir = nano_spool::ingest::forge_bridge::sanitize_tenant_dir(TENANT).unwrap();
    std::fs::read_to_string(dir.join(tenant_dir).join(name).join("parser.yaml")).ok()
}

async fn forged_yaml() -> (String, String) {
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let art = engine.forge(&samples(), Some("fable1_guard")).await.unwrap();
    assert!(art.verification.passed);
    (art.parser_name, art.parser_yaml)
}

#[tokio::test]
async fn fable1_older_revision_never_overwrites_newer_and_delete_tombstone_survives_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("auto_parsers");
    let (name, base_yaml) = forged_yaml().await;
    let v2 = format!("{base_yaml}\n# revision 2\n");
    let v3 = format!("{base_yaml}\n# revision 3\n");
    let v5 = format!("{base_yaml}\n# revision 5\n");
    let c = reqwest::Client::new();

    let h = start(&dir).await;
    let base = h.base_url();

    // Replica B promotes revision 3; replica A's slower push of revision 2 lands afterwards.
    assert_eq!(promote(&c, &base, &v3, Some(3), None).await.0, 200);
    let (st, body) = promote(&c, &base, &v2, Some(2), None).await;
    assert_eq!(st, 409, "{body}");
    assert_eq!(body["stale_revision"], true);
    assert_eq!(body["active_revision"], 3);
    assert_eq!(active_yaml(&c, &base, &dir, &name).await.as_deref(), Some(v3.as_str()));

    // An equal revision is an idempotent re-push.
    assert_eq!(promote(&c, &base, &v3, Some(3), None).await.0, 200);
    // Compare-and-set: only a write naming the active revision may lower it.
    assert_eq!(promote(&c, &base, &v2, Some(2), Some(9)).await.0, 409);
    assert_eq!(promote(&c, &base, &v2, Some(2), Some(3)).await.0, 200);
    assert_eq!(active_yaml(&c, &base, &dir, &name).await.as_deref(), Some(v2.as_str()));
    assert_eq!(promote(&c, &base, &v3, Some(3), None).await.0, 200);

    // A stale delete (revision older than the active one) is refused and changes nothing.
    let (st, body) = delete(&c, &base, &name, Some(2)).await;
    assert_eq!(st, 409, "{body}");
    assert_eq!(active_yaml(&c, &base, &dir, &name).await.as_deref(), Some(v3.as_str()));

    // Delete at revision 4 (Postgres archives the delete one above the current revision).
    let (st, body) = delete(&c, &base, &name, Some(4)).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(active_yaml(&c, &base, &dir, &name).await, None);
    // A reconcile pass that read revision 3 before the delete cannot bring it back.
    let (st, body) = promote(&c, &base, &v3, Some(3), None).await;
    assert_eq!(st, 409, "{body}");
    assert_eq!(body["tombstone_revision"], 4);
    assert_eq!(active_yaml(&c, &base, &dir, &name).await, None);

    // Restart the ingest node on the same data dir: the tombstone is still enforced.
    h.shutdown().await;
    let h = start(&dir).await;
    let base = h.base_url();
    assert_eq!(active_yaml(&c, &base, &dir, &name).await, None);
    let (st, body) = promote(&c, &base, &v3, Some(3), None).await;
    assert_eq!(st, 409, "tombstone lost across restart: {body}");
    assert_eq!(active_yaml(&c, &base, &dir, &name).await, None);

    // Re-creating the parser gets a higher Postgres revision and is accepted.
    assert_eq!(promote(&c, &base, &v5, Some(5), None).await.0, 200);
    assert_eq!(active_yaml(&c, &base, &dir, &name).await.as_deref(), Some(v5.as_str()));
    h.shutdown().await;

    // ...and the active revision is enforced after another restart.
    let h = start(&dir).await;
    let base = h.base_url();
    assert_eq!(active_yaml(&c, &base, &dir, &name).await.as_deref(), Some(v5.as_str()));
    assert_eq!(promote(&c, &base, &v3, Some(3), None).await.0, 409);
    assert_eq!(active_yaml(&c, &base, &dir, &name).await.as_deref(), Some(v5.as_str()));
    h.shutdown().await;
}

/// A revisioned delete for a parser this node never loaded (it missed the create) still
/// leaves a tombstone, and the not-found answer is 404 (the API reconciler treats 404 on an
/// unload as already done).
#[tokio::test]
async fn fable1_delete_of_unknown_parser_is_404_and_still_tombstones() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("auto_parsers");
    let (name, yaml) = forged_yaml().await;
    let c = reqwest::Client::new();
    let h = start(&dir).await;
    let base = h.base_url();
    let (st, body) = delete(&c, &base, &name, Some(7)).await;
    assert_eq!(st, 404, "{body}");
    let (st, body) = promote(&c, &base, &yaml, Some(6), None).await;
    assert_eq!(st, 409, "{body}");
    assert_eq!(promote(&c, &base, &yaml, Some(8), None).await.0, 200);
    h.shutdown().await;
}

/// N-1: an older API sends no revision. Its promotes and deletes behave exactly as before,
/// and a legacy promote clears the remembered revision rather than being blocked by it.
#[tokio::test]
async fn fable1_requests_without_revision_keep_legacy_behavior() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("auto_parsers");
    let (name, yaml) = forged_yaml().await;
    let v_old = format!("{yaml}\n# legacy\n");
    let c = reqwest::Client::new();
    let h = start(&dir).await;
    let base = h.base_url();

    assert_eq!(promote(&c, &base, &yaml, None, None).await.0, 200);
    assert_eq!(promote(&c, &base, &v_old, None, None).await.0, 200);
    assert_eq!(active_yaml(&c, &base, &dir, &name).await.as_deref(), Some(v_old.as_str()));
    assert_eq!(promote(&c, &base, &yaml, Some(4), None).await.0, 200);
    assert_eq!(promote(&c, &base, &v_old, None, None).await.0, 200, "legacy promote is never refused");
    assert_eq!(promote(&c, &base, &yaml, Some(1), None).await.0, 200, "guard reset by legacy write");
    let (st, _) = delete(&c, &base, &name, None).await;
    assert_eq!(st, 200);
    assert_eq!(active_yaml(&c, &base, &dir, &name).await, None);
    h.shutdown().await;
}

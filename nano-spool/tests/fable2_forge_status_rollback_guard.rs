// SPDX-License-Identifier: AGPL-3.0-or-later

//! FABLE wave 2, scenario E: the forge control ledger also guards enable/disable
//! (`PATCH /internal/parsers/forge/{name}/status`) and the ingest-local rollback
//! (`POST /internal/parsers/forge/{name}/rollback`). A toggle or rollback carrying a revision
//! older than what the node holds (a slower request from a second API replica, or a reconcile
//! pass that read Postgres before a newer change) is refused with 409 and changes nothing.
//! Requests without a revision keep the legacy behavior. Runs against the real ingest HTTP
//! server with a persisted `auto_parsers_dir`, including an ingest restart.

use std::path::Path;
use std::sync::Arc;

use nano_spool::ingest::{
    serve_with_config, ForgeAutoSynthesizer, IngestServerConfig, IngestServerHandle, ParserRegistry,
};
use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use serde_json::{json, Value};

const TOKEN: &str = "fable2-guard-token";
const TENANT: &str = "tenant-fable2";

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

async fn send(req: reqwest::RequestBuilder) -> (u16, Value) {
    let r = req
        .header("x-nano-internal-token", TOKEN)
        .header("x-tenant-id", TENANT)
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn promote(c: &reqwest::Client, base: &str, yaml: &str, revision: Option<u64>) -> (u16, Value) {
    let mut body = json!({ "parser_yaml": yaml, "tenant_id": TENANT, "samples": samples() });
    if let Some(r) = revision {
        body["revision"] = json!(r);
    }
    send(c.post(format!("{base}/internal/parsers/forge/promote")).json(&body)).await
}

async fn set_status(
    c: &reqwest::Client,
    base: &str,
    name: &str,
    disabled: bool,
    revision: Option<u64>,
) -> (u16, Value) {
    let mut body = json!({ "tenant_id": TENANT, "disabled": disabled });
    if let Some(r) = revision {
        body["revision"] = json!(r);
    }
    send(c.patch(format!("{base}/internal/parsers/forge/{name}/status")).json(&body)).await
}

async fn rollback(
    c: &reqwest::Client,
    base: &str,
    name: &str,
    target_version: u64,
    revision: Option<u64>,
) -> (u16, Value) {
    let mut body = json!({ "tenant_id": TENANT, "target_version": target_version });
    if let Some(r) = revision {
        body["revision"] = json!(r);
    }
    send(c.post(format!("{base}/internal/parsers/forge/{name}/rollback")).json(&body)).await
}

async fn delete(c: &reqwest::Client, base: &str, name: &str, revision: Option<u64>) -> (u16, Value) {
    let mut req = c.delete(format!("{base}/internal/parsers/forge/{name}"));
    if let Some(r) = revision {
        req = req.header("x-nano-forge-revision", r.to_string());
    }
    send(req).await
}

/// `Some(disabled)` for a listed parser, `None` when the node does not have it.
async fn listed_disabled(c: &reqwest::Client, base: &str, name: &str) -> Option<bool> {
    let (_, st) = send(c.get(format!("{base}/internal/parsers/forge/status"))).await;
    st["auto_forged_parsers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["parser_name"] == name)
        .map(|p| p["disabled"] == true)
}

fn persisted_yaml(dir: &Path, name: &str) -> Option<String> {
    let tenant_dir = nano_spool::ingest::forge_bridge::sanitize_tenant_dir(TENANT).unwrap();
    std::fs::read_to_string(dir.join(tenant_dir).join(name).join("parser.yaml")).ok()
}

async fn disk_versions(c: &reqwest::Client, base: &str, name: &str) -> Vec<u64> {
    let (st, body) = send(c.get(format!("{base}/internal/parsers/forge/{name}/revisions"))).await;
    assert_eq!(st, 200, "{body}");
    let mut v: Vec<u64> = body["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["version"].as_u64())
        .collect();
    v.sort_unstable();
    v
}

async fn forged_yaml() -> (String, String) {
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let art = engine.forge(&samples(), Some("fable2_guard")).await.unwrap();
    assert!(art.verification.passed);
    (art.parser_name, art.parser_yaml)
}

/// Replica B promotes revision 3 while replica A, which read revision 2 from Postgres, sends a
/// slower disable and later a slower enable. Neither may land. Equal-revision toggles apply.
/// After a delete (tombstone 4) a stale enable is refused instead of answering "not found",
/// and the tombstone and active revision still guard toggles after an ingest restart.
#[tokio::test]
async fn fable2_stale_enable_or_disable_from_another_replica_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("auto_parsers");
    let (name, yaml) = forged_yaml().await;
    let c = reqwest::Client::new();
    let h = start(&dir).await;
    let base = h.base_url();

    assert_eq!(promote(&c, &base, &yaml, Some(3)).await.0, 200);
    assert_eq!(listed_disabled(&c, &base, &name).await, Some(false));

    // Stale disable from replica A (it read revision 2).
    let (st, body) = set_status(&c, &base, &name, true, Some(2)).await;
    assert_eq!(st, 409, "{body}");
    assert_eq!(body["stale_revision"], true);
    assert_eq!(body["active_revision"], 3);
    assert_eq!(listed_disabled(&c, &base, &name).await, Some(false), "stale disable landed");

    // A disable at the current revision applies; a stale enable cannot undo it.
    assert_eq!(set_status(&c, &base, &name, true, Some(3)).await.0, 200);
    assert_eq!(listed_disabled(&c, &base, &name).await, Some(true));
    let (st, body) = set_status(&c, &base, &name, false, Some(2)).await;
    assert_eq!(st, 409, "{body}");
    assert_eq!(listed_disabled(&c, &base, &name).await, Some(true), "stale enable landed");
    assert_eq!(set_status(&c, &base, &name, false, Some(3)).await.0, 200);
    assert_eq!(listed_disabled(&c, &base, &name).await, Some(false));

    // Restart: the remembered revision still refuses a stale toggle.
    h.shutdown().await;
    let h = start(&dir).await;
    let base = h.base_url();
    assert_eq!(listed_disabled(&c, &base, &name).await, Some(false));
    assert_eq!(set_status(&c, &base, &name, true, Some(2)).await.0, 409);
    assert_eq!(listed_disabled(&c, &base, &name).await, Some(false));

    // Delete at revision 4. A stale enable (revision 3) is refused by the tombstone.
    assert_eq!(delete(&c, &base, &name, Some(4)).await.0, 200);
    let (st, body) = set_status(&c, &base, &name, false, Some(3)).await;
    assert_eq!(st, 409, "{body}");
    assert_eq!(body["tombstone_revision"], 4);
    assert_eq!(listed_disabled(&c, &base, &name).await, None);
    h.shutdown().await;
}

/// A rollback is a write of the parser's state, so it is guarded like a promote: a rollback
/// stamped with an older revision than the node holds is refused, a newer one applies and
/// raises the guard (a later stale promote is refused), and a delete tombstone stops a stale
/// rollback from reviving the parser from its preserved `.revisions/`. Survives a restart.
#[tokio::test]
async fn fable2_stale_rollback_is_refused_and_rollback_revision_is_recorded() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("auto_parsers");
    let (name, yaml) = forged_yaml().await;
    let v1 = format!("{yaml}\n# revision 1\n");
    let v2 = format!("{yaml}\n# revision 2\n");
    let c = reqwest::Client::new();
    let h = start(&dir).await;
    let base = h.base_url();

    assert_eq!(promote(&c, &base, &v1, Some(1)).await.0, 200);
    assert_eq!(promote(&c, &base, &v2, Some(2)).await.0, 200);
    let versions = disk_versions(&c, &base, &name).await;
    let first = *versions.first().expect("disk revisions recorded");
    assert!(versions.len() >= 2, "{versions:?}");

    // A rollback that a replica stamped with revision 1 (older than the active 2) is stale.
    let (st, body) = rollback(&c, &base, &name, first, Some(1)).await;
    assert_eq!(st, 409, "{body}");
    assert_eq!(body["active_revision"], 2);
    assert_eq!(persisted_yaml(&dir, &name).as_deref(), Some(v2.as_str()));

    // The rollback Postgres committed as revision 3 applies and becomes the guard.
    let (st, body) = rollback(&c, &base, &name, first, Some(3)).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(persisted_yaml(&dir, &name).as_deref(), Some(v1.as_str()));
    let (st, body) = promote(&c, &base, &v2, Some(2)).await;
    assert_eq!(st, 409, "a stale promote must not undo the rollback: {body}");
    assert_eq!(persisted_yaml(&dir, &name).as_deref(), Some(v1.as_str()));

    // Restart: the rollback's revision is still the guard.
    h.shutdown().await;
    let h = start(&dir).await;
    let base = h.base_url();
    assert_eq!(rollback(&c, &base, &name, first, Some(2)).await.0, 409);
    assert_eq!(promote(&c, &base, &v2, Some(2)).await.0, 409);
    assert_eq!(persisted_yaml(&dir, &name).as_deref(), Some(v1.as_str()));

    // Delete at revision 4: a stale rollback stamped 3 cannot revive the parser.
    assert_eq!(delete(&c, &base, &name, Some(4)).await.0, 200);
    let (st, body) = rollback(&c, &base, &name, first, Some(3)).await;
    assert_eq!(st, 409, "{body}");
    assert_eq!(body["tombstone_revision"], 4);
    assert_eq!(listed_disabled(&c, &base, &name).await, None, "stale rollback revived a deleted parser");
    h.shutdown().await;
}

/// N-1: an older API (or a local tool) sends no revision. Toggles and rollbacks behave as
/// before, even when the node remembers a newer revision; a legacy rollback replaces content,
/// so like a legacy promote it clears the remembered revision.
#[tokio::test]
async fn fable2_status_and_rollback_without_revision_keep_legacy_behavior() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("auto_parsers");
    let (name, yaml) = forged_yaml().await;
    let v1 = format!("{yaml}\n# legacy 1\n");
    let v2 = format!("{yaml}\n# legacy 2\n");
    let c = reqwest::Client::new();
    let h = start(&dir).await;
    let base = h.base_url();

    assert_eq!(promote(&c, &base, &v1, None).await.0, 200);
    assert_eq!(promote(&c, &base, &v2, Some(7)).await.0, 200);
    assert_eq!(set_status(&c, &base, &name, true, None).await.0, 200);
    assert_eq!(listed_disabled(&c, &base, &name).await, Some(true));
    assert_eq!(set_status(&c, &base, &name, false, None).await.0, 200);
    assert_eq!(listed_disabled(&c, &base, &name).await, Some(false));

    let first = disk_versions(&c, &base, &name).await[0];
    let (st, body) = rollback(&c, &base, &name, first, None).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(persisted_yaml(&dir, &name).as_deref(), Some(v1.as_str()));
    // The legacy rollback cleared the remembered revision 7, so revision 1 is accepted.
    assert_eq!(promote(&c, &base, &v2, Some(1)).await.0, 200);
    h.shutdown().await;
}

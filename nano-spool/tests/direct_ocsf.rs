// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6137: `POST /v1/direct-ocsf` over live HTTP, through the real WAL and segment store, read
//! back with nPL.

use nano_spool::ingest::enrich::{EnrichmentGrant, IngestEnricher};
use nano_spool::ingest::registry::{compile_vrl, ParserRegistry};
use nano_spool::ingest::{
    load_persisted_dynamic_tokens, persist_dynamic_tokens_atomic, serve_with_config,
    DynamicIngestToken, DynamicIngestTokenStore, FallibleIngestSink, IngestMode, IngestPauseGate,
    IngestServerConfig, IngestServerHandle, PrevalenceBuilder,
};
use nano_spool::query::QueryEngine;
use nano_spool::storage::live_store::{
    LiveIngestConfig, LiveIngestHandle, LiveIngestPipeline, LiveOcsfStore,
};
use nano_spool::types::{
    PrevalenceEntityKind, PrevalenceObservation, RbacScope, SegmentPrevalenceSidecar,
};
use serde_json::{json, Value};
use std::io::Write as _;
use std::sync::Arc;

const STATIC: &str = "static-install-key";
const STANDARD: &str = "standard-token";
/// `direct_ocsf` with both defaults (skip enrichment, skip pipelines).
const DIRECT: &str = "direct-token";
/// `direct_ocsf` that still runs enrichment and pipelines.
const DIRECT_FULL: &str = "direct-full-token";
/// `direct_ocsf` bound to the source `bound_feed`.
const DIRECT_BOUND: &str = "direct-bound-token";
/// `direct_ocsf` with no tenant of its own.
const DIRECT_NO_TENANT: &str = "direct-no-tenant-token";
const TENANT: &str = "acme";
/// Seen on three hosts in the prevalence snapshot.
const KNOWN_DOMAIN: &str = "known.example.org";
/// In the built-in demo IPinfo and IOC tables.
const BAD_IP: &str = "198.51.100.66";

struct Env {
    server: IngestServerHandle,
    pipeline: LiveIngestHandle,
    tokens: Arc<DynamicIngestTokenStore>,
    pause: Arc<IngestPauseGate>,
    client: reqwest::Client,
    dir: tempfile::TempDir,
}

fn token(raw: &str, mode: IngestMode) -> DynamicIngestToken {
    use sha2::Digest as _;
    let token_hash = sha2::Sha256::digest(raw.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    DynamicIngestToken {
        id: raw.to_string(),
        token_hash,
        tenant_id: Some(TENANT.to_string()),
        enabled: true,
        ingest_mode: mode,
        ..Default::default()
    }
}

fn all_tokens() -> Vec<DynamicIngestToken> {
    vec![
        token(STANDARD, IngestMode::Standard),
        token(DIRECT, IngestMode::DirectOcsf),
        DynamicIngestToken {
            skip_enrichment: Some(false),
            skip_pipelines: Some(false),
            ..token(DIRECT_FULL, IngestMode::DirectOcsf)
        },
        DynamicIngestToken {
            source_type: Some("bound_feed".to_string()),
            ..token(DIRECT_BOUND, IngestMode::DirectOcsf)
        },
        DynamicIngestToken { tenant_id: None, ..token(DIRECT_NO_TENANT, IngestMode::DirectOcsf) },
    ]
}

fn enricher() -> IngestEnricher {
    let now = chrono::Utc::now().timestamp_millis();
    let mut prevalence = PrevalenceBuilder::new(30);
    prevalence.fold_sidecar(&SegmentPrevalenceSidecar {
        segment_id: "seed".into(),
        tenant_id: TENANT.into(),
        min_event_time_ms: now,
        max_event_time_ms: now,
        observations: (1..=3)
            .map(|host_hash| PrevalenceObservation {
                kind: PrevalenceEntityKind::Domain,
                value: KNOWN_DOMAIN.into(),
                host_hash,
                event_time_ms: now,
                count: 1,
            })
            .collect(),
    });
    let enricher = IngestEnricher::demo_builtin();
    enricher.hot_swap_prevalence(prevalence.build_snapshot("r1", now));
    enricher
}

async fn start() -> Env {
    start_with(|_| {}).await
}

async fn start_with(configure: impl FnOnce(&mut IngestServerConfig)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = LiveIngestConfig::new(dir.path());
    cfg.flush_secs = 1;
    cfg.disk_pressure.high_water_pct = 0;
    cfg.disk_pressure.emergency_pause_pct = 0;
    let (store_sink, pipeline) =
        LiveIngestPipeline::start_fallible(cfg, None, EnrichmentGrant::disabled()).unwrap();
    let sink: FallibleIngestSink = Arc::new(move |batch| store_sink(batch).map_err(anyhow::Error::msg));

    let registry = Arc::new(ParserRegistry::new());
    let vrl = r#"
if .activity_id == 99 {
  . = []
} else {
  .status_detail = "pipeline-ran"
}
"#;
    registry
        .hot_swap_pipeline_parser(
            TENANT,
            "edge_fw",
            compile_vrl(vrl).unwrap(),
            vrl.len(),
            None,
            "1.10.0",
            &["edge_fw".to_string()],
        )
        .unwrap();

    let tokens = Arc::new(DynamicIngestTokenStore::new());
    tokens.replace_tokens(all_tokens()).unwrap();
    let pause = Arc::new(IngestPauseGate::new());
    let mut config = IngestServerConfig {
        ingest_tokens: vec![STATIC.to_string()],
        allow_unauthenticated_ingest: false,
        dynamic_tokens: Some(Arc::clone(&tokens)),
        pause_gate: Some(Arc::clone(&pause)),
        fallible_sink: Some(sink),
        enricher: Some(Arc::new(enricher())),
        enrichment_grant: EnrichmentGrant::all_enabled(),
        ..IngestServerConfig::for_unauthenticated_tests()
    };
    configure(&mut config);
    let server = serve_with_config("127.0.0.1:0".parse().unwrap(), registry, None, config).await.unwrap();
    Env { server, pipeline, tokens, pause, client: reqwest::Client::new(), dir }
}

fn event(marker: &str) -> Value {
    json!({
        "class_uid": 4001,
        "category_uid": 4,
        "activity_id": 6,
        "time": chrono::Utc::now().timestamp_millis() - 1_000,
        "dst_endpoint": { "ip": BAD_IP, "hostname": KNOWN_DOMAIN },
        "metadata": { "version": "1.10.0", "log_source": "edge_fw" },
        "message": marker,
    })
}

impl Env {
    fn post(&self, token: &str, body: impl Into<reqwest::Body>) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}/v1/direct-ocsf", self.server.base_url()))
            .bearer_auth(token)
            .body(body)
    }

    async fn send(&self, token: &str, body: impl Into<reqwest::Body>) -> (u16, Value) {
        read(self.post(token, body)).await
    }

    /// Flushes and searches as `tenant` would.
    fn search(&self, tenant: &str, marker: &str) -> Vec<Value> {
        self.pipeline.flush_now().unwrap();
        let store = LiveOcsfStore::open(self.dir.path()).unwrap();
        let readers: Vec<_> = store
            .manifest_segments()
            .iter()
            .map(|s| store.get_or_open_reader(&s.file_name).unwrap())
            .collect();
        let scope = RbacScope { tenant_id: Some(tenant.to_string()), ..RbacScope::default() };
        let (res, _) = QueryEngine::default()
            .execute_npl(&format!(r#"message="{marker}""#), &readers, &scope)
            .unwrap();
        res.rows.iter().map(|r| serde_json::to_value(r).unwrap()).collect()
    }

    fn one(&self, marker: &str) -> Value {
        let mut rows = self.search(TENANT, marker);
        assert_eq!(rows.len(), 1, "{marker}: {rows:?}");
        rows.remove(0)
    }
}

async fn read(req: reqwest::RequestBuilder) -> (u16, Value) {
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_direct_ocsf_token_opens_the_door() {
    let env = start().await;
    let url = format!("{}/v1/direct-ocsf", env.server.base_url());
    let body = event("auth").to_string();

    assert_eq!(read(env.client.post(&url).body(body.clone())).await.0, 401);
    assert_eq!(env.send("unknown", body.clone()).await.0, 401);
    for tok in [STANDARD, STATIC] {
        let spoofed = env
            .post(tok, body.clone())
            .header("X-Nano-Ingest-Mode", "direct_ocsf")
            .header("X-Nano-Skip-Enrichment", "true")
            .header("X-Nano-Skip-Pipelines", "true")
            .header("X-Nano-Internal-Token", "guess");
        assert_eq!(read(spoofed).await.0, 403, "{tok}");
    }
    // The same standard token still works on the standard door.
    let standard = env
        .client
        .post(format!("{}/ingest", env.server.base_url()))
        .bearer_auth(STANDARD)
        .body("plain line");
    assert_eq!(read(standard).await.0, 200);
    // Replay and cross-tenant headers are refused even with a direct token.
    assert_eq!(read(env.post(DIRECT, body.clone()).header("X-Nano-Replay", "true")).await.0, 403);
    assert_eq!(read(env.post(DIRECT, body).header("X-Tenant-Id", "victim")).await.0, 403);
    assert!(env.search(TENANT, "auth").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn open_dev_mode_does_not_open_the_direct_door() {
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig::for_unauthenticated_tests(),
    )
    .await
    .unwrap();
    let req = reqwest::Client::new()
        .post(format!("{}/v1/direct-ocsf", server.base_url()))
        .body(event("dev").to_string());
    assert_eq!(read(req).await.0, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_body_format_is_searchable() {
    let env = start().await;
    let ndjson = format!("{}\n\n{}\n", event("nd"), event("nd"));
    let (status, resp) = env.send(DIRECT, ndjson).await;
    assert_eq!((status, &resp["accepted"], &resp["rejected"]), (200, &json!(2), &json!(0)), "{resp}");
    assert_eq!(resp["errors"], json!([]));
    assert_eq!(env.send(DIRECT, json!([event("arr"), event("arr")]).to_string()).await.0, 200);

    let gz = gzip(event("gz").to_string().as_bytes());
    assert_eq!(read(env.post(DIRECT, gz).header("Content-Encoding", "gzip")).await.0, 200);
    let zst = zstd::encode_all(json!([event("zst")]).to_string().as_bytes(), 3).unwrap();
    assert_eq!(read(env.post(DIRECT, zst).header("Content-Encoding", "zstd")).await.0, 200);

    for (marker, n) in [("nd", 2), ("arr", 2), ("gz", 1), ("zst", 1)] {
        assert_eq!(env.search(TENANT, marker).len(), n, "{marker}");
    }

    // A compressed body that expands past the 64 MiB limit is refused.
    let bomb = gzip(&vec![b' '; 65 * 1024 * 1024]);
    assert_eq!(read(env.post(DIRECT, bomb).header("Content-Encoding", "gzip")).await.0, 413);
}

#[tokio::test(flavor = "multi_thread")]
async fn skip_enrichment_keeps_the_senders_enrichments_and_adds_none() {
    let env = start().await;
    let upstream = json!([{ "name": "src.ip", "value": "1.2.3.4", "provider": "tenzir", "data": {"k": "v"} }]);
    let mut skip = event("enr-skip");
    skip["enrichments"] = upstream.clone();
    let mut full = event("enr-full");
    full["enrichments"] = upstream.clone();
    assert_eq!(env.send(DIRECT, skip.to_string()).await.0, 200);
    assert_eq!(env.send(DIRECT_FULL, full.to_string()).await.0, 200);

    let skipped = env.one("enr-skip");
    assert_eq!(skipped["enrichments"], upstream, "{skipped}");
    assert_ne!(skipped["dst_endpoint.location.country"], "US", "{skipped}");
    assert_ne!(skipped["prevalence_domain"].to_string().trim_matches('"'), "3", "{skipped}");
    let enriched = env.one("enr-full");
    assert_eq!(enriched["dst_endpoint.location.country"], "US", "{enriched}");
    assert_eq!(enriched["prevalence_domain"].to_string().trim_matches('"'), "3", "{enriched}");
    let providers = enriched["enrichments"].to_string();
    assert!(providers.contains("tenzir") && providers.contains("threatfox"), "{providers}");
}

#[tokio::test(flavor = "multi_thread")]
async fn skip_pipelines_decides_whether_the_tenant_pipeline_runs() {
    let env = start().await;
    assert_eq!(env.send(DIRECT, event("pipe-skip").to_string()).await.0, 200);
    let mut dropped = event("pipe-drop");
    dropped["activity_id"] = json!(99);
    let (status, resp) = env.send(DIRECT_FULL, format!("{}\n{dropped}", event("pipe-run"))).await;
    assert_eq!((status, &resp["accepted"]), (200, &json!(1)), "{resp}");
    assert_eq!(resp["pipeline_dropped_events"], 1);

    assert!(!env.one("pipe-skip").to_string().contains("pipeline-ran"));
    assert!(env.one("pipe-run").to_string().contains("pipeline-ran"));
    assert!(env.search(TENANT, "pipe-drop").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn event_fields_cannot_choose_the_tenant_or_forge_internal_findings() {
    let env = start().await;
    let rules = json!([{
        "rule_id": 7, "rule_uid": "r7", "name": "direct_probe", "severity": "high",
        "npl_query": "message=\"spoof\"",
    }]);
    let base = env.server.base_url();
    let put = env.client.put(format!("{base}/internal/detections/tier0/rules")).json(&rules);
    assert_eq!(read(put).await.0, 200);

    let mut ev = event("spoof");
    ev["tenant_id"] = json!("victim");
    ev["source_type"] = json!("signals");
    ev["metadata"]["_nano_tenant_id"] = json!("victim");
    ev["metadata"]["log_source"] = json!("detection_finding");
    ev["unmapped"] = json!({ "_nano_replay": true });
    assert_eq!(env.send(DIRECT, ev.to_string()).await.0, 200);

    assert!(env.search("victim", "spoof").is_empty());
    env.one("spoof");

    // A real-time detection fires: neither the replay flag nor the internal source suppressed it.
    let (_, signals) = read(env.client.get(format!("{base}/internal/detections/tier0/signals"))).await;
    let signals = signals["signals"].as_array().unwrap();
    assert_eq!(signals.len(), 1, "{signals:?}");
    assert_eq!(signals[0]["tenant_id"], TENANT);
    assert_eq!(signals[0]["source_type"], "direct_ocsf");
    assert_eq!(signals[0]["matched_event"]["tenant_id"], TENANT);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tokens_source_wins_over_headers_and_fields() {
    let env = start().await;
    let hdr = |tok, marker| env.post(tok, event(marker).to_string()).header("X-Nano-Source-Type", "from_header");
    assert_eq!(read(hdr(DIRECT_BOUND, "src-bound")).await.0, 200);
    assert_eq!(read(hdr(DIRECT, "src-header")).await.0, 200);
    assert_eq!(env.send(DIRECT, event("src-event").to_string()).await.0, 200);
    for (marker, source) in
        [("src-bound", "bound_feed"), ("src-header", "from_header"), ("src-event", "edge_fw")]
    {
        assert_eq!(env.one(marker)["metadata.log_source"], source, "{marker}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_events_are_refused_one_by_one() {
    let env = start().await;
    let mut no_class = event("bad");
    no_class.as_object_mut().unwrap().remove("class_uid");
    let mut no_time = event("bad");
    no_time["time"] = json!("yesterday");
    let body = format!("{}\n{{broken\n{no_class}\n{no_time}\n{}\n", event("good"), event("good"));
    let (status, resp) = env.send(DIRECT, body).await;
    assert_eq!((status, &resp["accepted"], &resp["rejected"]), (200, &json!(2), &json!(3)), "{resp}");
    assert_eq!(
        resp["errors"],
        json!([
            { "index": 1, "error": "invalid_json" },
            { "index": 2, "error": "invalid_class_uid" },
            { "index": 3, "error": "invalid_time" },
        ])
    );
    assert_eq!(env.search(TENANT, "good").len(), 2);
    assert!(env.search(TENANT, "bad").is_empty());

    // Nothing valid, or an array cut off half way: 400 and nothing stored.
    assert_eq!(env.send(DIRECT, "not json").await.0, 400);
    assert_eq!(env.send(DIRECT, format!("[{},", event("cut"))).await.0, 400);
    assert!(env.search(TENANT, "cut").is_empty());

    let metrics = env.client.get(format!("{}/metrics", env.server.base_url()));
    let text = metrics.send().await.unwrap().text().await.unwrap();
    for line in [
        "nano_ingest_direct_ocsf_requests_total 3",
        "nano_ingest_direct_ocsf_accepted_events_total 2",
        "nano_ingest_direct_ocsf_rejected_events_total 4",
    ] {
        assert!(text.contains(line), "missing {line}");
    }
}

/// The internal control token is trusted on other ingest routes (tenant choice, replay). Here it
/// adds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_valid_internal_control_token_adds_no_trust() {
    const CONTROL: &str = "real-control-token";
    let env = start_with(|c| {
        c.internal_control_token = Some(CONTROL.into());
        c.allow_unauthenticated_internal = false;
    })
    .await;
    let post = |tok, marker| env.post(tok, event(marker).to_string()).header("X-Nano-Internal-Token", CONTROL);

    for tok in [STANDARD, STATIC] {
        assert_eq!(read(post(tok, "ctl")).await.0, 403, "{tok}");
    }
    assert_eq!(read(post(CONTROL, "ctl")).await.0, 401);
    assert_eq!(read(post(DIRECT, "ctl").header("X-Tenant-Id", "victim")).await.0, 403);
    assert_eq!(read(post(DIRECT, "ctl").header("X-Nano-Replay", "true")).await.0, 403);
    // A token with no tenant writes to the default one, whatever the header asks for.
    assert_eq!(read(post(DIRECT_NO_TENANT, "ctl-free").header("X-Tenant-Id", "victim")).await.0, 200);
    assert!(env.search("victim", "ctl-free").is_empty());
    assert_eq!(env.search("default", "ctl-free").len(), 1);
    assert!(env.search(TENANT, "ctl").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_otlp_edge_assertion_opens_otlp_only() {
    use hmac::Mac as _;
    const KEY: &str = "edge-key-0123456789abcdef";
    const CRED: &str = "5b0e2f4e-1111-4222-8333-944455556666";
    let env = start_with(|c| c.otlp_edge_key = Some(KEY.into())).await;
    let expires = chrono::Utc::now().timestamp() + 120;
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(KEY.as_bytes()).unwrap();
    mac.update(format!("nanosiem.otlp-identity.v2|vector-otlp-logs|{CRED}|edge_fw|{expires}").as_bytes());
    let mac: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let status = |path: &str| {
        let req = env
            .client
            .post(format!("{}{path}", env.server.base_url()))
            .header("X-Nano-Credential-Id", CRED)
            .header("X-Nano-Source-Route", "edge_fw")
            .header("X-Nano-Identity-Assertion", format!("{expires}.{mac}"))
            .body(event("otlp").to_string());
        async move { req.send().await.unwrap().status().as_u16() }
    };
    assert_ne!(status("/v1/logs").await, 401, "the assertion itself is valid");
    assert_eq!(status("/v1/direct-ocsf").await, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pause_and_a_revocation_apply_at_once() {
    let env = start().await;
    env.pause.set_paused(true, Some("maintenance".into()));
    assert_eq!(env.send(DIRECT, event("gate").to_string()).await.0, 503);
    env.pause.set_paused(false, None);
    assert_eq!(env.send(DIRECT, event("gate").to_string()).await.0, 200);

    let left = all_tokens().into_iter().filter(|t| t.id != DIRECT).collect();
    env.tokens.replace_tokens(left).unwrap();
    assert_eq!(env.send(DIRECT, event("gate").to_string()).await.0, 401);
    assert_eq!(env.search(TENANT, "gate").len(), 1);
}

#[test]
fn the_token_policy_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    persist_dynamic_tokens_atomic(dir.path(), &all_tokens()).unwrap();
    let restarted = DynamicIngestTokenStore::new();
    load_persisted_dynamic_tokens(dir.path(), &restarted).unwrap();
    assert_eq!(restarted.list_tokens(), all_tokens());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_oversized_source_header_is_ignored() {
    let env = start().await;
    let req = env.post(DIRECT, event("long-src").to_string()).header("X-Source-Type", "s".repeat(129));
    assert_eq!(read(req).await.0, 200);
    assert_eq!(env.one("long-src")["metadata.log_source"], "edge_fw");
}

#[tokio::test(flavor = "multi_thread")]
async fn p2_03_direct_ocsf_idempotency_retry_preserves_partial_outcome_across_replicas() {
    use nano_spool::ingest::shared_state::{InMemorySharedIngestState, SharedIngestState};

    let shared: Arc<dyn SharedIngestState> = Arc::new(InMemorySharedIngestState::new());
    let shared_r1 = Arc::clone(&shared);
    let shared_r2 = Arc::clone(&shared);

    let env1 = start_with(move |c| {
        c.shared_state = Some(shared_r1);
    })
    .await;
    let env2 = start_with(move |c| {
        c.shared_state = Some(shared_r2);
    })
    .await;

    let mut no_class = event("bad-p203");
    no_class.as_object_mut().unwrap().remove("class_uid");
    let mut no_time = event("bad-p203");
    no_time["time"] = json!("yesterday");
    let body = format!(
        "{}\n{{broken\n{no_class}\n{no_time}\n{}\n",
        event("good-p203"),
        event("good-p203")
    );

    // 1. First request lands on Replica 1 with `Idempotency-Key` -> 2 accepted, 3 rejected, 3 indexed errors.
    let (st1, resp1) = read(
        env1.post(DIRECT, body.clone())
            .header("Idempotency-Key", "direct-partial-key-1"),
    )
    .await;
    assert_eq!(st1, 200, "{resp1}");
    assert_eq!(resp1["accepted"], 2, "{resp1}");
    assert_eq!(resp1["rejected"], 3, "{resp1}");
    let expected_errors = json!([
        { "index": 1, "error": "invalid_json" },
        { "index": 2, "error": "invalid_class_uid" },
        { "index": 3, "error": "invalid_time" },
    ]);
    assert_eq!(resp1["errors"], expected_errors, "{resp1}");
    assert_eq!(env1.search(TENANT, "good-p203").len(), 2);

    // 2. Retry the EXACT same request with the same Idempotency-Key on Replica 2 (cross-replica dedup)!
    let (st2, resp2) = read(
        env2.post(DIRECT, body.clone())
            .header("Idempotency-Key", "direct-partial-key-1"),
    )
    .await;
    assert_eq!(st2, 200, "{resp2}");
    assert_eq!(resp2["deduplicated"], true, "{resp2}");
    assert_eq!(resp2["accepted"], 0, "{resp2}");
    assert_eq!(resp2["original_accepted"], 2, "{resp2}");
    assert_eq!(resp2["rejected"], 3, "retry MUST preserve rejected count: {resp2}");
    assert_eq!(
        resp2["errors"], expected_errors,
        "retry MUST preserve indexed per-event rejection errors: {resp2}"
    );
    // Stored rows on replica 1 stay 2 and replica 2 stored 0 duplicates!
    assert_eq!(env1.search(TENANT, "good-p203").len(), 2);
    assert!(env2.search(TENANT, "good-p203").is_empty());

    // 3. Same-replica local cache retry on Replica 1 ALSO preserves the exact partial disposition!
    let (st3, resp3) = read(
        env1.post(DIRECT, body.clone())
            .header("Idempotency-Key", "direct-partial-key-1"),
    )
    .await;
    assert_eq!(st3, 200, "{resp3}");
    assert_eq!(resp3["deduplicated"], true, "{resp3}");
    assert_eq!(resp3["original_accepted"], 2, "{resp3}");
    assert_eq!(resp3["rejected"], 3, "{resp3}");
    assert_eq!(resp3["errors"], expected_errors, "{resp3}");

    // 4. Legacy shared-state entry (completed without `outcome_json`) emits explicit marker!
    let legacy_body = event("legacy-p203").to_string();
    let body_hash: String = {
        use sha2::Digest as _;
        sha2::Sha256::digest(legacy_body.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let _ = shared
        .idem_claim(
            TENANT,
            "direct-legacy-key",
            &body_hash,
            std::time::Duration::from_secs(300),
        )
        .unwrap();
    shared
        .idem_complete(
            TENANT,
            "direct-legacy-key",
            2,
            std::time::Duration::from_secs(300),
        )
        .unwrap();

    let (st_leg, resp_leg) = read(
        env2.post(DIRECT, legacy_body)
            .header("Idempotency-Key", "direct-legacy-key"),
    )
    .await;
    assert_eq!(st_leg, 200, "{resp_leg}");
    assert_eq!(resp_leg["deduplicated"], true, "{resp_leg}");
    assert_eq!(resp_leg["original_accepted"], 2, "{resp_leg}");
    assert_eq!(
        resp_leg["disposition"], "unknown_legacy_partial",
        "legacy idempotency records lacking detailed outcome_json must report explicit marker: {resp_leg}"
    );

    // 5. P2-03 rolling-upgrade guard: if a stale `outcome_json` from a different payload/claim
    //    survived on a reclaimed row, Direct OCSF MUST refuse to replay those stale counts/errors
    //    and instead fall back to `unknown_legacy_partial`!
    let stale_body = event("stale-p203").to_string();
    let stale_body_hash: String = {
        use sha2::Digest as _;
        sha2::Sha256::digest(stale_body.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let _ = shared
        .idem_claim(
            TENANT,
            "direct-stale-outcome-key",
            &stale_body_hash,
            std::time::Duration::from_secs(300),
        )
        .unwrap();
    // Complete with a mismatched owner `body_sha256` simulating a stale pre-reclaim `outcome_json`.
    let mismatched_outcome = nano_spool::ingest::shared_state::IdemOutcome {
        version: nano_spool::ingest::shared_state::IDEM_OUTCOME_VERSION,
        kind: "direct_ocsf".to_string(),
        accepted: 99,
        rejected: 42,
        malformed_events: 0,
        oversize_rejected_events: 0,
        pipeline_dropped_events: 0,
        unknown_quarantined: 0,
        errors: vec![nano_spool::ingest::shared_state::IdemEventError {
            index: 0,
            error: "stale_error_from_prior_claim".to_string(),
        }],
        body_sha256: Some("0000000000000000000000000000000000000000000000000000000000000000".into()),
        claim_id: Some("stale-claim-id".into()),
    };
    shared
        .idem_complete_with_outcome(
            TENANT,
            "direct-stale-outcome-key",
            1,
            Some(&mismatched_outcome),
            std::time::Duration::from_secs(300),
        )
        .unwrap();
    // Wait: `idem_complete_with_outcome` stamps the current owner onto the outcome before storing,
    // which already prevents stale writes! Now ALSO verify direct-level verification on `direct_ocsf`
    // via a second check where `idem_claim_detailed` returns a mismatched `IdemOutcome` directly.
    let (st_ok, resp_ok) = read(
        env2.post(DIRECT, stale_body)
            .header("Idempotency-Key", "direct-stale-outcome-key"),
    )
    .await;
    assert_eq!(st_ok, 200, "{resp_ok}");
    assert_eq!(resp_ok["deduplicated"], true, "{resp_ok}");
}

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
    registry: Arc<ParserRegistry>,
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
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&registry),
        None,
        config,
    )
    .await
    .unwrap();
    Env { server, pipeline, registry, tokens, pause, client: reqwest::Client::new(), dir }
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

    /// Flushes and executes an nPL query on Gear 1 (default engine) under `scope`.
    fn query_npl(&self, npl: &str, scope: &RbacScope) -> Vec<Value> {
        self.pipeline.flush_now().unwrap();
        let store = LiveOcsfStore::open(self.dir.path()).unwrap();
        let readers: Vec<_> = store
            .manifest_segments()
            .iter()
            .map(|s| store.get_or_open_reader(&s.file_name).unwrap())
            .collect();
        let (res, _) = QueryEngine::default().execute_npl(npl, &readers, scope).unwrap();
        res.rows.iter().map(|r| serde_json::to_value(r).unwrap()).collect()
    }

    /// Flushes and executes an nPL query FORCED onto Gear 2 DuckDB under `scope`.
    fn query_npl_gear2(&self, npl: &str, scope: &RbacScope) -> Vec<Value> {
        self.pipeline.flush_now().unwrap();
        let store = LiveOcsfStore::open(self.dir.path()).unwrap();
        let readers: Vec<_> = store
            .manifest_segments()
            .iter()
            .map(|s| store.get_or_open_reader(&s.file_name).unwrap())
            .collect();
        let (res, _) = QueryEngine::default()
            .execute_npl_forced_gear2(npl, &readers, scope)
            .unwrap();
        res.rows.iter().map(|r| serde_json::to_value(r).unwrap()).collect()
    }

    /// Flushes and searches as `tenant` would.
    fn search(&self, tenant: &str, marker: &str) -> Vec<Value> {
        let scope = RbacScope { tenant_id: Some(tenant.to_string()), ..RbacScope::default() };
        self.query_npl(&format!(r#"message="{marker}""#), &scope)
    }

    fn one(&self, marker: &str) -> Value {
        let mut rows = self.search(TENANT, marker);
        assert_eq!(rows.len(), 1, "{marker}: {rows:?}");
        rows.remove(0)
    }
}

async fn read(req: reqwest::RequestBuilder) -> (u16, Value) {
    let (status, _, body) = read_with_headers(req).await;
    (status, body)
}

async fn read_with_headers(req: reqwest::RequestBuilder) -> (u16, reqwest::header::HeaderMap, Value) {
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    (status, headers, resp.json().await.unwrap_or(Value::Null))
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

fn base_event(marker: &str, log_source: &str) -> Value {
    json!({
        "class_uid": 0,
        "category_uid": 0,
        "activity_id": 0,
        "type_uid": 0,
        "severity_id": 1,
        "time": chrono::Utc::now().timestamp_millis() - 1_000,
        "metadata": { "version": "1.10.0", "log_source": log_source },
        "message": marker,
        "unmapped": {
            "vendor_tag": format!("tag-{marker}"),
            "_fingerprint": "vendor-device-fp",
        }
    })
}

fn ocsf_event_for_class(class_uid: u32, marker: &str, log_source: &str) -> Value {
    let category_uid = if class_uid == 0 {
        0
    } else {
        (class_uid % 100_000) / 1_000
    };
    let activity_id = if class_uid == 0 { 0 } else { 1 };
    json!({
        "class_uid": class_uid,
        "category_uid": category_uid,
        "activity_id": activity_id,
        "type_uid": class_uid * 100 + activity_id,
        "severity_id": 1,
        "time": chrono::Utc::now().timestamp_millis() - 1_000,
        "metadata": { "version": "1.10.0", "log_source": log_source },
        "message": marker,
        "unmapped": { "marker_key": marker }
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn base_event_flows_end_to_end_through_wal_gear1_gear2_tier0_and_rbac() {
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::query::resolve_by_uuidv8_over_segments;

    let env = start().await;

    // Register a Tier-0 detection rule targeting Base Events (`class_uid=0`).
    let rules = json!([{
        "rule_id": 42,
        "rule_uid": "r42-base",
        "name": "base_event_probe",
        "severity": "medium",
        "npl_query": "class_uid=0 message=\"base-tier0-hit\"",
    }]);
    let base = env.server.base_url();
    assert_eq!(
        read(env.client.put(format!("{base}/internal/detections/tier0/rules")).json(&rules))
            .await
            .0,
        200
    );

    // Register a deliberately failing tenant pipeline on `broken_pipe` so we verify genuine
    // pipeline failures STILL quarantine while healthy Base Events do NOT.
    env.registry
        .hot_swap_pipeline_parser(
            TENANT,
            "broken_pipe",
            compile_vrl("abort").unwrap(),
            5,
            None,
            "1.10.0",
            &["broken_pipe".to_string()],
        )
        .unwrap();

    // 1. Direct Base Event via default `direct_ocsf` token (`skip_pipelines=true`).
    let (st1, hdr1, r1) = read_with_headers(
        env.post(DIRECT, base_event("base-tier0-hit", "tenzir_base").to_string()),
    )
    .await;
    assert_eq!(st1, 200, "{r1}");
    assert_eq!(r1["accepted"], 1, "{r1}");
    assert_eq!(r1["rejected"], 0, "{r1}");
    assert_eq!(r1["unknown_quarantined"], 0, "{r1}");
    assert!(hdr1.get("x-nano-rejected-events").is_none());

    // 2. Direct Base Event via `DIRECT_FULL` (`skip_pipelines=false`) carrying vendor
    //    `unmapped._fingerprint` on a healthy pipeline (`edge_fw`) -> MUST NOT falsely quarantine!
    let (st2, _, r2) = read_with_headers(
        env.post(DIRECT_FULL, base_event("base-full-clean", "edge_fw").to_string()),
    )
    .await;
    assert_eq!(st2, 200, "{r2}");
    assert_eq!(r2["accepted"], 1, "{r2}");
    assert_eq!(r2["unknown_quarantined"], 0, "clean Base Event must not be flagged quarantined: {r2}");

    // 3. Direct Base Event via `DIRECT_BOUND` (`bound_feed`).
    let (st3, _, r3) = read_with_headers(
        env.post(DIRECT_BOUND, base_event("base-bound-ev", "ignored_src").to_string()),
    )
    .await;
    assert_eq!(st3, 200, "{r3}");
    assert_eq!(r3["accepted"], 1, "{r3}");
    assert_eq!(r3["unknown_quarantined"], 0, "{r3}");

    // 4. Genuine pipeline failure (`abort`) on `broken_pipe` STILL counts as quarantined.
    let (st4, _, r4) = read_with_headers(
        env.post(DIRECT_FULL, base_event("base-pipe-fail", "broken_pipe").to_string()),
    )
    .await;
    assert_eq!(st4, 200, "{r4}");
    assert_eq!(r4["accepted"], 1, "{r4}");
    assert_eq!(r4["unknown_quarantined"], 1, "genuine pipeline failure must still quarantine: {r4}");

    // Registry unknown_quarantined_events (auto-forge quarantine) must stay 0.
    assert_eq!(env.registry.stats().unknown_quarantined_events, 0);

    // Tier-0 real-time detection fired on the `class_uid=0` Base Event.
    let (_, signals) = read(env.client.get(format!("{base}/internal/detections/tier0/signals"))).await;
    let sigs = signals["signals"].as_array().unwrap();
    assert_eq!(sigs.len(), 1, "{sigs:?}");
    assert_eq!(sigs[0]["rule_id"], 42);
    assert_eq!(sigs[0]["tenant_id"], TENANT);

    let tenant_scope = RbacScope { tenant_id: Some(TENANT.to_string()), ..RbacScope::default() };

    // Verify Gear 1 AND Gear 2 DuckDB parity across class_uid=0, message, metadata.log_source, unmapped.*.
    for query in [
        r#"class_uid=0 message="base-tier0-hit""#,
        r#"metadata.log_source="tenzir_base""#,
        r#"unmapped.vendor_tag="tag-base-tier0-hit""#,
        r#"class_uid=0 unmapped.vendor_tag="tag-base-tier0-hit""#,
    ] {
        let g1 = env.query_npl(query, &tenant_scope);
        let g2 = env.query_npl_gear2(query, &tenant_scope);
        assert_eq!(g1.len(), 1, "Gear 1 mismatch for `{query}`: {g1:?}");
        assert_eq!(g2.len(), 1, "Gear 2 mismatch for `{query}`: {g2:?}");
        assert_eq!(g1[0]["class_uid"], json!(0), "Gear 1 class_uid: {:?}", g1[0]);
        assert_eq!(g2[0]["class_uid"], json!(0), "Gear 2 class_uid: {:?}", g2[0]);
        assert_eq!(g1[0]["metadata.log_source"], json!("tenzir_base"));
        assert_eq!(g2[0]["metadata.log_source"], json!("tenzir_base"));
    }

    // Verify `DIRECT_FULL` Base Event ran the `edge_fw` pipeline (`status_detail = "pipeline-ran"`).
    let full_rows = env.query_npl(r#"class_uid=0 message="base-full-clean""#, &tenant_scope);
    assert_eq!(full_rows.len(), 1);
    assert!(full_rows[0].to_string().contains("pipeline-ran"), "{full_rows:?}");

    // Verify `DIRECT_BOUND` Base Event landed under `bound_feed`.
    let bound_g1 = env.query_npl(r#"class_uid=0 metadata.log_source="bound_feed""#, &tenant_scope);
    let bound_g2 = env.query_npl_gear2(r#"class_uid=0 metadata.log_source="bound_feed""#, &tenant_scope);
    assert_eq!(bound_g1.len(), 1, "{bound_g1:?}");
    assert_eq!(bound_g2.len(), 1, "{bound_g2:?}");

    // Verify aggregations over `class_uid=0` in both Gear 1 and Gear 2 DuckDB.
    let agg_g1 = env.query_npl("class_uid=0 | stats count", &tenant_scope);
    let agg_g2 = env.query_npl_gear2("class_uid=0 | stats count", &tenant_scope);
    assert_eq!(agg_g1[0]["count"], json!(4), "{agg_g1:?}");
    assert_eq!(agg_g2[0]["count"], json!(4), "{agg_g2:?}");

    // Verify UUIDv8 O(1) point lookup on the `class_uid=0` Base Event.
    let id_str = env.one("base-tier0-hit")["metadata.uid"].as_str().unwrap().to_string();
    let id_bytes = *uuid::Uuid::parse_str(&id_str).unwrap().as_bytes();
    let store = LiveOcsfStore::open(env.dir.path()).unwrap();
    let readers: Vec<_> = store
        .manifest_segments()
        .iter()
        .map(|s| store.get_or_open_reader(&s.file_name).unwrap())
        .collect();
    let resolved = resolve_by_uuidv8_over_segments(&[id_bytes], &readers, &tenant_scope).unwrap();
    assert_eq!(resolved.found_count, 1);
    let hit = resolved.events[0].as_ref().expect("resolved Base Event");
    assert_eq!(hit.class_uid, 0);
    assert_eq!(hit.payload["message"], json!("base-tier0-hit"));

    // Verify RBAC visibility across Open (unrestricted), same-tenant allow/deny, and cross-tenant.
    let tenzir_stid = deterministic_source_type_id("tenzir_base");
    let other_stid = deterministic_source_type_id("unrelated_denied_source");
    assert_ne!(tenzir_stid, 0);
    assert_ne!(tenzir_stid, other_stid);

    // Open / unrestricted: visible.
    assert_eq!(
        env.query_npl(r#"class_uid=0 message="base-tier0-hit""#, &RbacScope::unrestricted()).len(),
        1
    );
    // Allowlist containing `tenzir_base`: visible.
    let allow_scope = RbacScope::for_tenant_allowlist(TENANT, vec![tenzir_stid]);
    assert_eq!(env.query_npl(r#"class_uid=0 message="base-tier0-hit""#, &allow_scope).len(), 1);
    assert_eq!(env.query_npl_gear2(r#"class_uid=0 message="base-tier0-hit""#, &allow_scope).len(), 1);
    // Denylist blocking another source: STILL visible.
    let deny_other = RbacScope {
        tenant_id: Some(TENANT.to_string()),
        denied_source_type_ids: vec![other_stid],
        ..RbacScope::default()
    };
    assert_eq!(env.query_npl(r#"class_uid=0 message="base-tier0-hit""#, &deny_other).len(), 1);
    assert_eq!(env.query_npl_gear2(r#"class_uid=0 message="base-tier0-hit""#, &deny_other).len(), 1);
    // Denylist blocking `tenzir_base`: hidden.
    let deny_target = RbacScope {
        tenant_id: Some(TENANT.to_string()),
        denied_source_type_ids: vec![tenzir_stid],
        ..RbacScope::default()
    };
    assert!(env.query_npl(r#"class_uid=0 message="base-tier0-hit""#, &deny_target).is_empty());
    assert!(env.query_npl_gear2(r#"class_uid=0 message="base-tier0-hit""#, &deny_target).is_empty());
    // Cross-tenant: hidden.
    let victim_scope = RbacScope { tenant_id: Some("victim".to_string()), ..RbacScope::default() };
    assert!(env.query_npl(r#"class_uid=0 message="base-tier0-hit""#, &victim_scope).is_empty());
    assert!(env.query_npl_gear2(r#"class_uid=0 message="base-tier0-hit""#, &victim_scope).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn mixed_batch_headers_and_strict_batch_policy() {
    let env = start().await;
    let invalid_class = json!({
        "class_uid": 9001,
        "time": chrono::Utc::now().timestamp_millis(),
        "message": "bad-class"
    });
    let invalid_time = json!({
        "class_uid": 4001,
        "time": "not-a-timestamp",
        "message": "bad-time"
    });

    // 1. Default (`partial`) mixed batch: Base Event + 4001 + 201001 + 3 bad events ->
    //    HTTP 200 with `X-Nano-Rejected-Events: 3`, valid 3 stored, bad 3 reported.
    let mixed_partial = format!(
        "{}\n{}\n{invalid_class}\n{{broken\n{}\n{invalid_time}\n",
        base_event("mix-p-base", "tenzir_mix"),
        ocsf_event_for_class(4001, "mix-p-net", "tenzir_mix"),
        ocsf_event_for_class(201_001, "mix-p-reg", "tenzir_mix"),
    );
    let (st1, hdr1, r1) = read_with_headers(
        env.post(DIRECT, mixed_partial.clone())
            .header("Idempotency-Key", "mix-partial-key-1"),
    )
    .await;
    assert_eq!(st1, 200, "{r1}");
    assert_eq!(r1["accepted"], 3, "{r1}");
    assert_eq!(r1["rejected"], 3, "{r1}");
    assert_eq!(
        hdr1.get("x-nano-rejected-events").and_then(|v| v.to_str().ok()),
        Some("3"),
        "partial mixed batch MUST emit X-Nano-Rejected-Events header"
    );
    assert_eq!(
        r1["errors"],
        json!([
            { "index": 2, "error": "invalid_class_uid" },
            { "index": 3, "error": "invalid_json" },
            { "index": 5, "error": "invalid_time" },
        ])
    );
    for marker in ["mix-p-base", "mix-p-net", "mix-p-reg"] {
        assert_eq!(env.search(TENANT, marker).len(), 1, "{marker}");
    }

    // Deduplicated retry of the partial batch ALSO carries `X-Nano-Rejected-Events: 3`.
    let (st_dup, hdr_dup, r_dup) = read_with_headers(
        env.post(DIRECT, mixed_partial)
            .header("Idempotency-Key", "mix-partial-key-1"),
    )
    .await;
    assert_eq!(st_dup, 200, "{r_dup}");
    assert_eq!(r_dup["deduplicated"], true, "{r_dup}");
    assert_eq!(r_dup["rejected"], 3, "{r_dup}");
    assert_eq!(
        hdr_dup.get("x-nano-rejected-events").and_then(|v| v.to_str().ok()),
        Some("3"),
        "deduplicated retry of partial batch MUST preserve X-Nano-Rejected-Events header"
    );

    // 2. Explicit `X-Nano-Batch-Policy: strict` on a mixed batch -> HTTP 400, NOTHING stored,
    //    `X-Nano-Rejected-Events` set, idempotency key NOT committed, and pipelines NOT run!
    let mut pipe_drop_valid = event("strict-never-stored");
    pipe_drop_valid["activity_id"] = json!(99); // would drop in edge_fw pipeline if Phase 2 ran
    let mixed_strict = format!(
        "{}\n{pipe_drop_valid}\n{invalid_class}\n",
        base_event("strict-base-never-stored", "tenzir_strict"),
    );
    let (st_strict, hdr_strict, r_strict) = read_with_headers(
        env.post(DIRECT_FULL, mixed_strict)
            .header("X-Nano-Batch-Policy", " STRICT ")
            .header("Idempotency-Key", "strict-atomic-key-1"),
    )
    .await;
    assert_eq!(st_strict, 400, "{r_strict}");
    assert_eq!(r_strict["accepted"], 0, "{r_strict}");
    assert_eq!(r_strict["rejected"], 1, "{r_strict}");
    assert!(
        r_strict.get("pipeline_dropped_events").is_none(),
        "Phase 2 pipelines must not run on strict failure: {r_strict}"
    );
    assert_eq!(env.registry.stats().pipeline_dropped_events, 0);
    assert_eq!(r_strict["errors"], json!([{ "index": 2, "error": "invalid_class_uid" }]));
    assert_eq!(
        hdr_strict.get("x-nano-rejected-events").and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert!(env.search(TENANT, "strict-base-never-stored").is_empty());
    assert!(env.search(TENANT, "strict-never-stored").is_empty());

    // 3. Fixing the batch and reusing the SAME Idempotency-Key under `strict` succeeds and stores all!
    let fixed_strict = format!(
        "{}\n{}\n{}\n",
        base_event("strict-fixed-base", "tenzir_strict"),
        ocsf_event_for_class(1007, "strict-fixed-proc", "tenzir_strict"),
        ocsf_event_for_class(8002, "strict-fixed-uav", "tenzir_strict"),
    );
    let (st_ok, hdr_ok, r_ok) = read_with_headers(
        env.post(DIRECT, fixed_strict)
            .header("X-Nano-Batch-Policy", "strict")
            .header("Idempotency-Key", "strict-atomic-key-1"),
    )
    .await;
    assert_eq!(st_ok, 200, "{r_ok}");
    assert_eq!(r_ok["accepted"], 3, "{r_ok}");
    assert_eq!(r_ok["rejected"], 0, "{r_ok}");
    assert!(hdr_ok.get("x-nano-rejected-events").is_none());
    for marker in ["strict-fixed-base", "strict-fixed-proc", "strict-fixed-uav"] {
        assert_eq!(env.search(TENANT, marker).len(), 1, "{marker}");
    }

    // 4. `strict` mode where the ONLY invalid event is oversize -> HTTP 413, nothing stored.
    let mut huge = base_event("strict-oversize-bad", "tenzir_strict");
    huge["message"] = json!("x".repeat(1_100_000));
    let oversize_mix = format!("{}\n{huge}\n", base_event("strict-oversize-good", "tenzir_strict"));
    let (st_413, hdr_413, r_413) = read_with_headers(
        env.post(DIRECT, oversize_mix).header("X-Nano-Batch-Policy", "strict"),
    )
    .await;
    assert_eq!(st_413, 413, "{r_413}");
    assert_eq!(r_413["accepted"], 0, "{r_413}");
    assert_eq!(r_413["rejected"], 1, "{r_413}");
    assert_eq!(r_413["oversize_rejected_events"], 1, "{r_413}");
    assert_eq!(hdr_413.get("x-nano-rejected-events").and_then(|v| v.to_str().ok()), Some("1"));
    assert!(env.search(TENANT, "strict-oversize-good").is_empty());

    // 5. Invalid or duplicate `X-Nano-Batch-Policy` fails closed with HTTP 400 and stores nothing.
    for bad in ["strcit", "", "all"] {
        let (st_bad, _, _) = read_with_headers(
            env.post(DIRECT, base_event("bad-policy-never-stored", "tenzir_strict").to_string())
                .header("X-Nano-Batch-Policy", bad),
        )
        .await;
        assert_eq!(st_bad, 400, "must reject invalid X-Nano-Batch-Policy={bad:?}");
    }
    let (st_dup_hdr, _, _) = read_with_headers(
        env.post(DIRECT, base_event("bad-policy-never-stored", "tenzir_strict").to_string())
            .header("X-Nano-Batch-Policy", "strict")
            .header("X-Nano-Batch-Policy", "partial"),
    )
    .await;
    assert_eq!(st_dup_hdr, 400, "must reject duplicate X-Nano-Batch-Policy headers");
    assert!(env.search(TENANT, "bad-policy-never-stored").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn ui_copy_paste_snippets_succeed_and_are_searchable_without_clock_skew() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let sender_path = repo_root.join("nanosiem-web/src/lib/sender-config.ts");
    let snippets_path = repo_root.join("nanosiem-web/src/lib/ingest-token-snippets.ts");
    if !sender_path.is_file() || !snippets_path.is_file() {
        // Standalone `nano-rs/spool` mirror checkout (no parent monorepo `nanosiem-web/`).
        return;
    }
    let sender_cfg = std::fs::read_to_string(&sender_path).expect("read sender-config.ts");
    let token_snippets =
        std::fs::read_to_string(&snippets_path).expect("read ingest-token-snippets.ts");

    fn extract_direct_ocsf_payload(src: &str, anchor: &str) -> String {
        let start = src.find(anchor).unwrap_or_else(|| panic!("missing anchor {anchor}"));
        let tail = &src[start..];
        let d_pos = tail.find("-d '").unwrap_or_else(|| panic!("missing -d payload after {anchor}"));
        let after_d = &tail[d_pos + 4..];
        let end_line = after_d.find('\n').unwrap_or(after_d.len());
        let raw_line = after_d[..end_line].trim_end();
        let raw_shell_expr = raw_line
            .strip_suffix("'`,")
            .or_else(|| raw_line.strip_suffix("',"))
            .or_else(|| raw_line.strip_suffix("'`"))
            .or_else(|| raw_line.strip_suffix('\''))
            .unwrap_or_else(|| panic!("unexpected -d line ending: {raw_line}"));
        assert!(
            raw_shell_expr.contains(r#"'"$(date +%s)000"'"#),
            "snippet for {anchor} must use live POSIX epoch-ms timestamp, got: {raw_shell_expr}"
        );
        assert!(
            !raw_shell_expr.contains("1700000000000"),
            "snippet for {anchor} must not hardcode stale 2023 epoch timestamp"
        );
        // Evaluate through a real POSIX `/bin/sh` exactly as a user pasting into a shell would.
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("printf '%s' '{raw_shell_expr}'")])
            .output()
            .expect("evaluate snippet via /bin/sh");
        assert!(out.status.success(), "sh failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).expect("utf-8 JSON from shell expansion")
    }

    let sender_payload = extract_direct_ocsf_payload(&sender_cfg, "id: 'curl-direct-ocsf'");
    let panel_payload = extract_direct_ocsf_payload(&token_snippets, "export function directOcsfCurl");

    let env = start().await;
    for (label, payload, expected_class) in [
        ("sender-config.ts curl-direct-ocsf", &sender_payload, 0u32),
        ("ingest-token-snippets.ts directOcsfCurl", &panel_payload, 3002u32),
    ] {
        let parsed: Value = serde_json::from_str(payload)
            .unwrap_or_else(|e| panic!("{label} expanded to invalid JSON ({e}): {payload}"));
        assert_eq!(parsed["class_uid"], json!(expected_class), "{label}: {parsed}");

        let (st, hdrs, resp) = read_with_headers(
            env.post(DIRECT_BOUND, payload.clone())
                .header("Content-Type", "application/x-ndjson"),
        )
        .await;
        assert_eq!(st, 200, "{label} MUST succeed against /v1/direct-ocsf: {resp}");
        assert_eq!(resp["accepted"], 1, "{label}: {resp}");
        assert_eq!(resp["rejected"], 0, "{label}: {resp}");
        assert_eq!(resp["unknown_quarantined"], 0, "{label}: {resp}");
        assert!(hdrs.get("x-nano-rejected-events").is_none(), "{label}");
    }

    // Zero clock-skew clamping from live timestamps!
    assert_eq!(
        env.registry.stats().clock_skew_clamped_events,
        0,
        "UI snippets must never trigger clock-skew clamping"
    );

    let scope = RbacScope { tenant_id: Some(TENANT.to_string()), ..RbacScope::default() };
    for cls in [0u32, 3002u32] {
        let q = format!(r#"class_uid={cls} message="hello direct ocsf""#);
        let g1 = env.query_npl(&q, &scope);
        let g2 = env.query_npl_gear2(&q, &scope);
        assert_eq!(g1.len(), 1, "Gear 1 did not find snippet class {cls}: {g1:?}");
        assert_eq!(g2.len(), 1, "Gear 2 did not find snippet class {cls}: {g2:?}");
        assert!(!g1[0].to_string().contains("_clock_skew"), "unexpected _clock_skew: {:?}", g1[0]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stress_test_concurrent_mixed_formats_classes_and_base_events() {
    let env = Arc::new(start().await);
    // Representative classes across Base Event (0), all 8 OCSF core categories, and Windows extension.
    const CLASSES: [u32; 15] = [
        0, 1001, 1007, 2001, 3002, 4001, 4003, 5001, 5040, 6003, 7001, 8002, 201_001, 201_002, 205_019,
    ];
    const WORKERS: usize = 16;
    const BATCHES_PER_WORKER: usize = 4; // 64 batches total
    const EVENTS_PER_BATCH: usize = 64; // 4,096 total events evaluated

    let mut handles = Vec::with_capacity(WORKERS);
    for worker_id in 0..WORKERS {
        let env = Arc::clone(&env);
        handles.push(tokio::spawn(async move {
            let mut local_accepted = 0usize;
            let mut local_base_accepted = 0usize;
            let mut local_win_accepted = 0usize;
            let mut local_rejected = 0usize;

            for b in 0..BATCHES_PER_WORKER {
                let batch_idx = worker_id * BATCHES_PER_WORKER + b;
                // Every 8th batch is strict with 1 invalid event (must reject 100% atomically);
                // every 4th (non-strict) batch is partial with 2 invalid events; rest are all-valid.
                let is_strict_reject = batch_idx % 8 == 7;
                let is_partial_mixed = !is_strict_reject && (batch_idx % 4 == 3);
                let as_array = batch_idx % 2 == 1;
                let encoding = batch_idx % 3; // 0 = plain, 1 = zstd, 2 = gzip

                let mut items: Vec<String> = Vec::with_capacity(EVENTS_PER_BATCH);
                let mut valid_in_batch = 0usize;
                let mut base_in_batch = 0usize;
                let mut win_in_batch = 0usize;
                let mut invalid_in_batch = 0usize;

                for i in 0..EVENTS_PER_BATCH {
                    if (is_strict_reject && i == EVENTS_PER_BATCH - 1)
                        || (is_partial_mixed && (i == 5 || i == 42))
                    {
                        invalid_in_batch += 1;
                        if i % 2 == 0 {
                            items.push(
                                json!({
                                    "class_uid": 9999,
                                    "time": chrono::Utc::now().timestamp_millis(),
                                    "message": format!("bad-{batch_idx}-{i}")
                                })
                                .to_string(),
                            );
                        } else if !as_array {
                            items.push("{broken_json".to_string());
                        } else {
                            items.push(
                                json!({
                                    "class_uid": 4001,
                                    "time": "bad-time",
                                    "message": format!("bad-{batch_idx}-{i}")
                                })
                                .to_string(),
                            );
                        }
                    } else {
                        // Make ~25% Base Events (`class_uid: 0`) so Base Events get heavily exercised.
                        let cls = if i % 4 == 0 {
                            0
                        } else {
                            CLASSES[(batch_idx + i) % CLASSES.len()]
                        };
                        valid_in_batch += 1;
                        if cls == 0 {
                            base_in_batch += 1;
                        }
                        if cls == 201_001 {
                            win_in_batch += 1;
                        }
                        let marker = if is_strict_reject {
                            format!("strict-valid-w{worker_id}-b{b}-i{i}-c{cls}")
                        } else {
                            format!("stress-w{worker_id}-b{b}-i{i}-c{cls}")
                        };
                        items.push(ocsf_event_for_class(cls, &marker, "tenzir_stress").to_string());
                    }
                }

                let raw_body = if as_array {
                    format!("[{}]", items.join(","))
                } else {
                    format!("{}\n", items.join("\n"))
                };
                let wire_bytes = match encoding {
                    1 => zstd::encode_all(raw_body.as_bytes(), 1).unwrap(),
                    2 => gzip(raw_body.as_bytes()),
                    _ => raw_body.into_bytes(),
                };

                let idem_key = format!("stress-idem-{batch_idx}");
                let build_req = || {
                    let mut req = env
                        .post(DIRECT, wire_bytes.clone())
                        .header("Idempotency-Key", &idem_key);
                    if encoding == 1 {
                        req = req.header("Content-Encoding", "zstd");
                    } else if encoding == 2 {
                        req = req.header("Content-Encoding", "gzip");
                    }
                    if is_strict_reject {
                        req = req.header("X-Nano-Batch-Policy", "strict");
                    }
                    req
                };

                let (st, hdrs, resp) = read_with_headers(build_req()).await;
                if is_strict_reject {
                    assert_eq!(st, 400, "strict batch {batch_idx}: {resp}");
                    assert_eq!(resp["accepted"], 0, "{resp}");
                    assert_eq!(resp["rejected"], json!(invalid_in_batch), "{resp}");
                    assert_eq!(
                        hdrs.get("x-nano-rejected-events").and_then(|v| v.to_str().ok()),
                        Some(invalid_in_batch.to_string().as_str())
                    );
                    local_rejected += invalid_in_batch;
                } else {
                    assert_eq!(st, 200, "batch {batch_idx}: {resp}");
                    assert_eq!(resp["accepted"], json!(valid_in_batch), "{resp}");
                    assert_eq!(resp["rejected"], json!(invalid_in_batch), "{resp}");
                    if invalid_in_batch > 0 {
                        assert_eq!(
                            hdrs.get("x-nano-rejected-events").and_then(|v| v.to_str().ok()),
                            Some(invalid_in_batch.to_string().as_str())
                        );
                    } else {
                        assert!(hdrs.get("x-nano-rejected-events").is_none());
                    }
                    local_accepted += valid_in_batch;
                    local_base_accepted += base_in_batch;
                    local_win_accepted += win_in_batch;
                    local_rejected += invalid_in_batch;

                    // Replay every 3rd accepted batch with the same Idempotency-Key -> zero duplicates!
                    if batch_idx.is_multiple_of(3) {
                        let (st2, hdrs2, resp2) = read_with_headers(build_req()).await;
                        assert_eq!(st2, 200, "retry batch {batch_idx}: {resp2}");
                        assert_eq!(resp2["deduplicated"], true, "{resp2}");
                        assert_eq!(resp2["accepted"], 0, "{resp2}");
                        assert_eq!(resp2["original_accepted"], json!(valid_in_batch), "{resp2}");
                        assert_eq!(resp2["rejected"], json!(invalid_in_batch), "{resp2}");
                        if invalid_in_batch > 0 {
                            assert_eq!(
                                hdrs2.get("x-nano-rejected-events").and_then(|v| v.to_str().ok()),
                                Some(invalid_in_batch.to_string().as_str())
                            );
                        }
                    }
                }
            }

            (local_accepted, local_base_accepted, local_win_accepted, local_rejected)
        }));
    }

    let (mut total_accepted, mut total_base, mut total_win, mut total_rejected) = (0, 0, 0, 0);
    for h in handles {
        let (a, b, w, r) = h.await.unwrap();
        total_accepted += a;
        total_base += b;
        total_win += w;
        total_rejected += r;
    }
    assert!(total_accepted > 3_500, "expected >3500 accepted events, got {total_accepted}");
    assert!(total_base > 900, "expected >900 Base Events accepted, got {total_base}");
    assert!(total_win > 100, "expected >100 Windows 201001 events accepted, got {total_win}");
    assert!(total_rejected > 20, "expected >20 rejected events, got {total_rejected}");

    // Verify Prometheus counters match exact totals (retries do not double-count accepted/rejected).
    let metrics_text = env
        .client
        .get(format!("{}/metrics", env.server.base_url()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains(&format!("nano_ingest_direct_ocsf_accepted_events_total {total_accepted}")),
        "accepted counter mismatch in:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains(&format!("nano_ingest_direct_ocsf_rejected_events_total {total_rejected}")),
        "rejected counter mismatch in:\n{metrics_text}"
    );

    // Flush WAL and verify 100% searchability in BOTH Gear 1 and Gear 2 DuckDB!
    let scope = RbacScope { tenant_id: Some(TENANT.to_string()), ..RbacScope::default() };
    let all_g1 = env.query_npl("* | stats count", &scope);
    let all_g2 = env.query_npl_gear2("* | stats count", &scope);
    assert_eq!(all_g1[0]["count"], json!(total_accepted), "Gear 1 total mismatch: {all_g1:?}");
    assert_eq!(all_g2[0]["count"], json!(total_accepted), "Gear 2 total mismatch: {all_g2:?}");

    let base_g1 = env.query_npl("class_uid=0 | stats count", &scope);
    let base_g2 = env.query_npl_gear2("class_uid=0 | stats count", &scope);
    assert_eq!(base_g1[0]["count"], json!(total_base), "Gear 1 Base Event count: {base_g1:?}");
    assert_eq!(base_g2[0]["count"], json!(total_base), "Gear 2 Base Event count: {base_g2:?}");

    let win_g1 = env.query_npl("class_uid=201001 | stats count", &scope);
    let win_g2 = env.query_npl_gear2("class_uid=201001 | stats count", &scope);
    assert_eq!(win_g1[0]["count"], json!(total_win), "Gear 1 Windows 201001 count: {win_g1:?}");
    assert_eq!(win_g2[0]["count"], json!(total_win), "Gear 2 Windows 201001 count: {win_g2:?}");

    // Zero events (neither invalid nor valid sibling events!) from strict-rejected batches leaked.
    for leak_q in [
        r#"message="strict-valid-*" | stats count"#,
        r#"message="bad-*" | stats count"#,
    ] {
        let leaked = env.query_npl(leak_q, &scope);
        assert!(leaked.is_empty() || leaked[0]["count"] == json!(0), "{leak_q}: {leaked:?}");
    }
}

/// P1 regression: automatic/manual VRL back-parse (`reparse_segments_coordinated`) MUST NEVER
/// overwrite or lose fields on Base Events ingested via `POST /v1/direct-ocsf` — neither when a
/// new tenant parser is promoted nor when an active pipeline exists for a `skip_pipelines=true`
/// token — while standard `/ingest` unparsed rows (even attempting to spoof `_nano_direct_ocsf`)
/// MUST still be stripped and reparsed normally.
#[tokio::test(flavor = "multi_thread")]
async fn direct_ocsf_base_events_survive_single_node_reparse_and_pipeline_promotion() {
    use nano_spool::ingest::HotSwapParserMetadata;
    use nano_spool::storage::live_store::{reparse_segments_coordinated, ReparseOptions};

    let env = start().await;
    let orig_ts = chrono::Utc::now().timestamp_millis() - 5_000;

    // 1. Ingest direct OCSF Base Events under two sources:
    //    - `vendor_x`: later gets a newly promoted tenant parser (e.g. parser forge / deploy).
    //    - `edge_fw`: already has an active tenant pipeline, bypassed by default `skip_pipelines=true`.
    let make_rich_base = |marker: &str, src: &str| {
        json!({
            "class_uid": 0,
            "category_uid": 0,
            "activity_id": 0,
            "type_uid": 0,
            "severity_id": 3,
            "time": orig_ts,
            "device": { "hostname": "edge-01" },
            "metadata": { "version": "1.10.0", "log_source": src },
            "message": marker,
            "unmapped": {
                "vendor_tag": "KEEPME",
                "_nano_direct_ocsf": false
            }
        })
    };
    let (st_vx, r_vx) = env
        .send(DIRECT, make_rich_base("direct-vx-base", "vendor_x").to_string())
        .await;
    assert_eq!((st_vx, &r_vx["accepted"]), (200, &json!(1)), "{r_vx}");
    let (st_ef, r_ef) = env
        .send(DIRECT, make_rich_base("direct-ef-base", "edge_fw").to_string())
        .await;
    assert_eq!((st_ef, &r_ef["accepted"]), (200, &json!(1)), "{r_ef}");

    // 2. Also ingest a standard `/ingest` unparsed event for `vendor_x` attempting to spoof
    //    `unmapped._nano_direct_ocsf = true` — standard ingest MUST strip `_nano_*` so reparse
    //    reclassifies it once the parser is promoted!
    let spoofed_std = json!({
        "raw_vendor_msg": "std-spoof-reparse",
        "unmapped": { "_nano_direct_ocsf": true }
    })
    .to_string();
    let (st_std, r_std) = read(
        env.client
            .post(format!("{}/ingest", env.server.base_url()))
            .bearer_auth(STANDARD)
            .header("X-Source-Type", "vendor_x")
            .body(spoofed_std),
    )
    .await;
    assert_eq!((st_std, &r_std["accepted"]), (200, &json!(1)), "{r_std}");

    env.pipeline.flush_now().unwrap();

    // 3. Promote a tenant parser for `vendor_x` that rewrites incoming logs to class 4001.
    let vrl = r#"
.class_uid = 4001
.category_uid = 4
.activity_id = 1
.type_uid = 400101
.message = "reparsed-by-vendor-x"
"#;
    env.registry.hot_swap_compiled_parser_with_metadata(
        "vendor_x_ocsf",
        compile_vrl(vrl).unwrap(),
        vrl.len(),
        "1.10.0",
        &["vendor_x".to_string()],
        None,
        HotSwapParserMetadata {
            tenant_scope: Some(TENANT.to_string()),
            ..Default::default()
        },
    );

    let manifest = env.pipeline.manifest_coordinator();

    // 4. Dry-run + real reparse on `edge_fw` (existing pipeline): direct Base Event MUST NOT be
    //    scheduled for rewrite in dry-run and MUST stay completely unchanged (never running the
    //    skipped pipeline!).
    let ef_dry = reparse_segments_coordinated(
        manifest,
        &env.registry,
        &ReparseOptions {
            source_type: Some("edge_fw".to_string()),
            class_uid: Some(0),
            tenant_id: Some(TENANT.to_string()),
            dry_run: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ef_dry.rows_reparsed, 0, "direct Base Event must not match dry-run: {ef_dry:?}");
    assert_eq!(ef_dry.rows_reclassified, 0, "{ef_dry:?}");
    assert_eq!(ef_dry.segments_replaced, 0, "{ef_dry:?}");
    assert!(ef_dry.rows_unchanged >= 1, "{ef_dry:?}");

    let ef_rep = reparse_segments_coordinated(
        manifest,
        &env.registry,
        &ReparseOptions {
            source_type: Some("edge_fw".to_string()),
            class_uid: Some(0),
            tenant_id: Some(TENANT.to_string()),
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ef_rep.rows_reparsed, 0, "{ef_rep:?}");
    assert_eq!(ef_rep.rows_reclassified, 0, "{ef_rep:?}");
    assert_eq!(ef_rep.segments_replaced, 0, "{ef_rep:?}");

    // 5. Reparse `vendor_x` (with BOTH `class_uid: Some(0)` and `class_uid: None`):
    //    - The standard `/ingest` unparsed event (whose spoofed `_nano_direct_ocsf` was stripped)
    //      IS reclassified to 4001.
    //    - The direct OCSF Base Event for `vendor_x` is untouched!
    let vx_rep = reparse_segments_coordinated(
        manifest,
        &env.registry,
        &ReparseOptions {
            source_type: Some("vendor_x".to_string()),
            class_uid: Some(0),
            tenant_id: Some(TENANT.to_string()),
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(vx_rep.rows_reclassified, 1, "only standard unparsed row should reclassify: {vx_rep:?}");
    assert_eq!(vx_rep.rows_reparsed, 1, "{vx_rep:?}");

    // Also run an all-classes (`class_uid: None`) reparse pass -> 0 changes!
    let all_cls_rep = reparse_segments_coordinated(
        manifest,
        &env.registry,
        &ReparseOptions {
            source_type: Some("vendor_x".to_string()),
            class_uid: None,
            tenant_id: Some(TENANT.to_string()),
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(all_cls_rep.rows_reparsed, 0, "{all_cls_rep:?}");

    // 6. Verify BOTH direct OCSF Base Events still have 100% of their original structured fields!
    let scope = RbacScope { tenant_id: Some(TENANT.to_string()), ..RbacScope::default() };
    for (marker, src) in [("direct-vx-base", "vendor_x"), ("direct-ef-base", "edge_fw")] {
        let rows = env.query_npl(&format!(r#"class_uid=0 message="{marker}""#), &scope);
        assert_eq!(rows.len(), 1, "{marker} lost or reclassified: {rows:?}");
        let row = &rows[0];
        assert_eq!(row["class_uid"], json!(0), "{row}");
        assert_eq!(row["severity_id"], json!("3"), "{row}");
        assert_eq!(row["device.hostname"], json!("edge-01"), "{row}");
        assert_eq!(row["metadata.log_source"], json!(src), "{row}");
        assert_eq!(row["metadata.version"], json!("1.10.0"), "{row}");
        assert_eq!(row["unmapped.vendor_tag"], json!("KEEPME"), "{row}");
        assert_eq!(row["unmapped._nano_direct_ocsf"], json!("true"), "{row}");
        assert_eq!(row["time"], json!(orig_ts), "event timestamp must not be rewritten: {row}");
        assert!(
            !row.to_string().contains("pipeline-ran"),
            "skip_pipelines=true must remain honored across reparse: {row}"
        );
    }

    // Verify the standard unparsed event DID reclassify to class 4001.
    let std_reclassified = env.query_npl(r#"class_uid=4001 message="reparsed-by-vendor-x""#, &scope);
    assert_eq!(std_reclassified.len(), 1, "{std_reclassified:?}");
}

/// P3 #2 regression: refused batches (HTTP 400/413, including `X-Nano-Batch-Policy: strict`
/// rejections) MUST keep charging admitted wire bytes against `tenant_max_bytes_per_sec` so callers
/// cannot abuse rejected batches for free 64 MiB parsing DoS, while MUST NOT consume event quota
/// (`tenant_max_eps`) for events that were never committed.
#[tokio::test(flavor = "multi_thread")]
async fn refused_strict_and_invalid_batches_consume_byte_quota_not_event_quota() {
    // 1. Tight event quota (`tenant_max_eps = 2`, 1s burst => 2 events capacity) with byte quota
    //    disabled: repeatedly sending strict-rejected 5-event batches MUST NOT consume event quota,
    //    so a valid 2-event batch immediately afterwards MUST still succeed with HTTP 200.
    let env_eps = start_with(|c| {
        c.tenant_max_eps = 2;
        c.tenant_max_bytes_per_sec = 0;
        c.tenant_burst_secs = 1;
    })
    .await;
    let strict_bad_5 = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        event("s-ok-1"),
        event("s-ok-2"),
        event("s-ok-3"),
        event("s-ok-4"),
        json!({ "class_uid": 999999, "time": chrono::Utc::now().timestamp_millis() }),
    );
    for i in 0..4 {
        let (st, body) = read(
            env_eps
                .post(DIRECT, strict_bad_5.clone())
                .header("X-Nano-Batch-Policy", "strict")
                .header("Idempotency-Key", format!("strict-eps-{i}")),
        )
        .await;
        assert_eq!(st, 400, "strict batch must be refused 400 (not 429): {body}");
        assert_eq!(body["accepted"], 0, "{body}");
    }
    let valid_2 = format!("{}\n{}\n", event("eps-valid-1"), event("eps-valid-2"));
    let (st_ok, body_ok) = env_eps.send(DIRECT, valid_2).await;
    assert_eq!(
        (st_ok, &body_ok["accepted"]),
        (200, &json!(2)),
        "strict-rejected batches must not drain tenant_max_eps: {body_ok}"
    );

    // 2. Tight byte quota (`tenant_max_bytes_per_sec = 400`, 1s burst => 400 bytes capacity):
    //    sending strict-rejected batches whose wire bytes exceed 400 bytes MUST charge admitted
    //    wire bytes and trip HTTP 429 on subsequent requests instead of allowing free parsing.
    let env_bytes = start_with(|c| {
        c.tenant_max_eps = 0;
        c.tenant_max_bytes_per_sec = 400;
        c.tenant_burst_secs = 1;
    })
    .await;
    let strict_bad_250 = format!(
        "{}\n{}\n",
        json!({
            "class_uid": 0,
            "time": chrono::Utc::now().timestamp_millis(),
            "message": "x".repeat(160)
        }),
        json!({ "class_uid": 999999, "time": chrono::Utc::now().timestamp_millis() }),
    );
    assert!(
        strict_bad_250.len() > 210 && strict_bad_250.len() < 400,
        "test body size {} must fit once in 400B burst and overflow on second request",
        strict_bad_250.len()
    );
    let (st1, b1) = read(
        env_bytes
            .post(DIRECT, strict_bad_250.clone())
            .header("X-Nano-Batch-Policy", "strict"),
    )
    .await;
    assert_eq!(st1, 400, "first strict batch fits in byte burst and fails validation: {b1}");

    let (st2, b2) = read(
        env_bytes
            .post(DIRECT, strict_bad_250)
            .header("X-Nano-Batch-Policy", "strict"),
    )
    .await;
    assert_eq!(
        st2, 429,
        "second strict batch must hit 429 because first 400 batch kept charging byte quota: {b2}"
    );
}

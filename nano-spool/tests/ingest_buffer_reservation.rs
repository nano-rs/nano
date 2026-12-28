// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6178: a log request reserves room in the flusher's buffer before it is parsed. Through a
//! real server: the room must come back however the request ends, a full buffer must refuse before
//! any work is done, and internal audit events and signals must still get through.

use nano_spool::ingest::server::{
    serve_with_config, IngestInflightLimiter, IngestServerConfig, IngestServerHandle,
};
use nano_spool::ingest::{DynamicIngestToken, DynamicIngestTokenStore, IngestMode, ParserRegistry};
use nano_spool::storage::buffer_budget::IngestBufferBudget;
use nano_spool::storage::otel_store::OtelStore;
use nano_spool::types::OcsfRecord;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const CAP: usize = 1024 * 1024;
const INFLIGHT: usize = 64 * CAP;

struct Rig {
    server: IngestServerHandle,
    budget: Arc<IngestBufferBudget>,
    buffered: Arc<AtomicUsize>,
    sink_calls: Arc<AtomicUsize>,
    limiter: Arc<IngestInflightLimiter>,
    client: reqwest::Client,
    _otel_dir: tempfile::TempDir,
}

impl Rig {
    async fn start(sink: impl Fn(Vec<OcsfRecord>) -> anyhow::Result<()> + Send + Sync + 'static) -> Self {
        Self::start_with_quota(0, sink).await
    }

    /// `tenant_bytes`: what one tenant may send during the whole test, 0 = no limit.
    async fn start_with_quota(
        tenant_bytes: u64,
        sink: impl Fn(Vec<OcsfRecord>) -> anyhow::Result<()> + Send + Sync + 'static,
    ) -> Self {
        let buffered = Arc::new(AtomicUsize::new(0));
        let budget = IngestBufferBudget::new(CAP, Arc::clone(&buffered), Arc::default());
        let sink_calls = Arc::new(AtomicUsize::new(0));
        let (calls, seen) = (Arc::clone(&sink_calls), Arc::clone(&budget));
        let limiter =
            Arc::new(IngestInflightLimiter::new(8, INFLIGHT).with_sink_buffer(Arc::clone(&budget)));
        let otel_dir = tempfile::tempdir().unwrap();
        let tokens = Arc::new(DynamicIngestTokenStore::new());
        let direct = DynamicIngestToken {
            id: "direct".into(),
            token_hash: Sha256::digest(b"direct").iter().map(|b| format!("{b:02x}")).collect(),
            tenant_id: Some("acme".into()),
            enabled: true,
            ingest_mode: IngestMode::DirectOcsf,
            ..Default::default()
        };
        tokens.replace_tokens(vec![direct]).unwrap();
        let cfg = IngestServerConfig {
            ingest_tokens: vec!["ext".into()],
            internal_control_token: Some("int".into()),
            allow_unauthenticated_ingest: false,
            allow_unauthenticated_internal: false,
            tenant_max_bytes_per_sec: tenant_bytes / 60,
            tenant_burst_secs: 60,
            inflight_limiter: Some(Arc::clone(&limiter)),
            dynamic_tokens: Some(tokens),
            otel_store: Some(Arc::new(OtelStore::open_under_data_dir(otel_dir.path()).unwrap())),
            fallible_sink: Some(Arc::new(move |batch| {
                calls.fetch_add(1, Ordering::SeqCst);
                assert!(seen.reserved_bytes() > 0, "the reservation must cover the sink call");
                sink(batch)
            })),
            ..IngestServerConfig::default()
        };
        let server = serve_with_config("127.0.0.1:0".parse().unwrap(), Arc::new(ParserRegistry::new()), None, cfg)
            .await
            .unwrap();
        Self { server, budget, buffered, sink_calls, limiter, client: reqwest::Client::new(), _otel_dir: otel_dir }
    }

    fn post(&self, body: impl Into<reqwest::Body>) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}/ingest", self.server.base_url()))
            .header("authorization", "Bearer ext")
            .body(body)
    }

    async fn status(&self, body: impl Into<reqwest::Body>) -> u16 {
        self.post(body).send().await.unwrap().status().as_u16()
    }

    fn calls(&self) -> usize {
        self.sink_calls.load(Ordering::SeqCst)
    }

    async fn wait_released(&self) {
        for _ in 0..500 {
            if self.budget.reserved_bytes() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} bytes were never released", self.budget.reserved_bytes());
    }
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(bytes).unwrap();
    enc.finish().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn room_comes_back_after_success_sink_error_and_panic() {
    let outcome = Arc::new(AtomicUsize::new(0));
    let o = Arc::clone(&outcome);
    let rig = Rig::start(move |_| match o.load(Ordering::SeqCst) {
        0 => Ok(()),
        1 => anyhow::bail!("disk full"),
        _ => panic!("sink panic (expected by this test)"),
    })
    .await;
    for (mode, ok) in [(0, true), (1, false), (2, false), (0, true)] {
        outcome.store(mode, Ordering::SeqCst);
        assert_eq!(rig.status("hello world").await == 200, ok, "sink outcome {mode}");
        rig.wait_released().await;
    }
    assert_eq!(rig.calls(), 4);
    rig.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disconnected_client_keeps_its_room_until_the_work_is_over() {
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let rig = Rig::start(move |_| {
        let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(20));
        Ok(())
    })
    .await;
    let gone = rig.post("hello world").timeout(Duration::from_millis(500)).send().await;
    assert!(gone.unwrap_err().is_timeout());
    assert_eq!(rig.calls(), 1);
    assert!(rig.budget.reserved_bytes() > 0, "the batch is still being written");
    release.send(()).unwrap();
    rig.wait_released().await;
    rig.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn compressed_bodies_reserve_what_they_expand_to() {
    let largest = Arc::new(AtomicUsize::new(0));
    let slot: Arc<Mutex<Option<Arc<IngestBufferBudget>>>> = Arc::default();
    let (l, s) = (Arc::clone(&largest), Arc::clone(&slot));
    let rig = Rig::start(move |_| {
        let reserved = s.lock().unwrap().as_ref().unwrap().reserved_bytes();
        l.fetch_max(reserved, Ordering::SeqCst);
        Ok(())
    })
    .await;
    *slot.lock().unwrap() = Some(Arc::clone(&rig.budget));
    let line = "x".repeat(50_000);
    let gz = |body: Vec<u8>| rig.post(body).header("content-encoding", "gzip");

    assert_eq!(gz(gzip(line.as_bytes())).send().await.unwrap().status().as_u16(), 200);
    assert!(largest.load(Ordering::SeqCst) >= 50_000, "reserved {}", largest.load(Ordering::SeqCst));
    rig.wait_released().await;

    let mut broken = gzip(line.as_bytes());
    broken.truncate(broken.len() / 2);
    assert_eq!(gz(broken).send().await.unwrap().status().as_u16(), 400);
    rig.wait_released().await;

    // While another request holds room, a body that expands past what is left is refused.
    let other = rig.budget.try_reserve(CAP / 16, false).unwrap();
    let held = rig.budget.reserved_bytes();
    let calls = rig.calls();
    assert_eq!(gz(gzip(&vec![b'x'; CAP])).send().await.unwrap().status().as_u16(), 429);
    assert_eq!((rig.calls(), rig.budget.reserved_bytes()), (calls, held));
    drop(other);
    rig.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_buffer_refuses_before_parsing_but_lets_internal_events_through() {
    let rig = Rig::start(|_| Ok(())).await;
    rig.buffered.store(CAP, Ordering::SeqCst);
    let refused = rig.post("hello world").send().await.unwrap();
    assert_eq!(refused.status().as_u16(), 429);
    assert_eq!(refused.headers()["retry-after"], "1");
    assert_eq!((rig.calls(), rig.budget.refused_total()), (0, 1));

    let internal = rig.post("audit event").header("x-nano-internal-token", "int").send().await.unwrap();
    assert_eq!((internal.status().as_u16(), rig.calls()), (200, 1));

    rig.buffered.store(0, Ordering::SeqCst);
    assert_eq!(rig.status("hello world").await, 200);
    rig.wait_released().await;
    rig.server.shutdown().await;
}

/// A compressed body the server had no room to expand is not charged to the tenant's byte quota,
/// on any endpoint; a broken one is.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_refused_while_expanding_is_not_charged_to_the_tenant() {
    // Hardly compressible, so the compressed size counts, yet it expands past the free room.
    let mut x = 1u64;
    let noise: Vec<u8> = std::iter::repeat_with(|| {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        b"0123456789abcdef"[(x >> 60) as usize]
    })
    .take(CAP / 8)
    .collect();
    let body = gzip(&noise);
    let mut broken = body.clone();
    broken.truncate(body.len() - 1_000);
    // Each tenant may send one and a half of these bodies.
    let quota = body.len() as u64 * 3 / 2;
    let mut wrong = Vec::new();
    for (path, token, content_type) in [
        ("/ingest", "ext", "text/plain"),
        ("/services/collector/event", "ext", "application/json"),
        ("/services/collector/raw", "ext", "text/plain"),
        ("/v1/direct-ocsf", "direct", "application/x-ndjson"),
        ("/v1/logs", "ext", "application/json"),
        ("/v1/traces", "ext", "application/json"),
        ("/v1/metrics", "ext", "application/json"),
    ] {
        let rig = Rig::start_with_quota(quota, |_| Ok(())).await;
        let send = |body: &Vec<u8>| {
            let request = rig
                .client
                .post(format!("{}{path}", rig.server.base_url()))
                .bearer_auth(token)
                .header("content-type", content_type)
                .header("content-encoding", "gzip")
                .body(body.clone());
            async { request.send().await.unwrap().status().as_u16() }
        };
        // Another request leaves room for the compressed bytes, but not for what they expand to.
        let other = rig.limiter.try_acquire_for("other", INFLIGHT - body.len() - 1_000).unwrap();
        let mut seen = Vec::new();
        for _ in 0..3 {
            seen.push(send(&body).await);
        }
        drop(other);
        // With the quota untouched the first broken body is read, and charged; the second is not.
        seen.push(send(&broken).await);
        seen.push(send(&broken).await);
        if seen != [429, 429, 429, 400, 429] {
            wrong.push((path, seen));
        }
        assert_eq!(rig.calls(), 0, "{path}");
        rig.server.shutdown().await;
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

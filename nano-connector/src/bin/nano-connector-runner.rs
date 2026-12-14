// SPDX-License-Identifier: AGPL-3.0-or-later

//! `nano-connector-runner`: the pull-feed runner service (NAN-4914 phase 4).
//!
//! Its own process / container, not a task inside nano-jobs: the VRL worker
//! sandbox re-execs this binary (`vrl-worker`) with rlimits, seccomp and an
//! optional cgroup, so the runner wants its own process tree without jobs'
//! secrets (AI keys). It needs PostgreSQL, the credential key and the local
//! Vector HEC endpoint; identity feeds (`kind: identity`, G22) also need the
//! ClickHouse user directory, so `CLICKHOUSE_URL` is optional and only
//! identity feeds fail without it. Lease fencing makes N replicas safe without
//! leader election.
//!
//! ```text
//!   nano-connector-runner              serve (default)
//!   nano-connector-runner serve
//!   nano-connector-runner vrl-worker   internal: VRL sandbox child
//! ```
//!
//! Environment:
//!
//! | variable | default | meaning |
//! |---|---|---|
//! | `DATABASE_URL` | required | PostgreSQL (migrations 293 + 298 applied) |
//! | `NANOSIEM_ENCRYPTION_KEY` (or `_FILE`) | required | the API's credential key or key ring JSON (opens bound credentials; keep it in step with the API during a rotation) |
//! | `CONNECTOR_HEC_URL` | `http://vector:8088` | Vector HEC base URL |
//! | `NANO_PLATFORM_INGEST_TOKEN` (or `CONNECTOR_HEC_TOKEN[_FILE]`) | required | the platform multiplex ingest credential; the install token is refused |
//! | `CONNECTOR_ALLOW_HTTP_INGEST` | `1` | allow `http://` to a loopback / private / in-cluster host |
//! | `CONNECTOR_POLL_INTERVAL_SECS` | 30 | scheduler tick |
//! | `CONNECTOR_MAX_CONCURRENT` | 4 | runs in flight |
//! | `CONNECTOR_DEFAULT_MAX_RUN_SECS` / `CONNECTOR_MAX_RUN_SECS` | 600 / 3600 | run wall clock |
//! | `CONNECTOR_VRL_MAX_WORKERS` / `CONNECTOR_VRL_WORKER_AS_BYTES` | 8 / 256 MiB | VRL worker pool |
//! | `CONNECTOR_EGRESS_DENY_CIDRS` / `CONNECTOR_EGRESS_DENY_HOSTS` | none | extra vendor egress deny |
//! | `CONNECTOR_EGRESS_PROXY_URL` | none | operator egress proxy for vendor calls |
//! | `CONNECTOR_HEALTH_FILE` | none | touched after every tick (container health check) |
//! | `NANO_CONNECTOR_METRICS_ADDR` | none (disabled) | bind address (e.g. `0.0.0.0:9095`) exposing Prometheus `/metrics` & `/healthz` |
//! | `CLICKHOUSE_URL` (+ `CLICKHOUSE_USER` / `CLICKHOUSE_PASSWORD` / `CLICKHOUSE_DATABASE`) | none | identity feeds: the `user_registry` directory (unset: identity feeds fail, collectors run) |
//! | `CONNECTOR_TEST_MODE=1` + `CONNECTOR_TEST_MOCK_URL` | off | lab only: route vendor requests to a loopback mock |
//! | `NANO_CONNECTOR_SECCOMP` / `NANO_CONNECTOR_CGROUP` | require | sandbox policy (`prefer` on hosts without them) |

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use nano_connector::engine::EngineConfig;
use nano_connector::sandbox::SandboxPolicy;
use nano_connector::service::pg::PgFeedStore;
use nano_connector::service::runner::platform_egress_deny;
use nano_connector::service::{Runner, RunnerConfig, Secret, StaticIngest};
use nano_connector::vrl_exec::PoolConfig;
use nanosiem_core::crypto::EncryptionService;
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn env_num<T: FromStr>(name: &str, default: T) -> Result<T, String> {
    match env(name) {
        None => Ok(default),
        Some(v) => v.trim().parse().map_err(|_| format!("{name} is invalid")),
    }
}

/// PostgreSQL pool size and the feed concurrency it supports (NAN-5822).
///
/// Each running feed holds one connection and the runner needs two more for
/// claims and bookkeeping, capped at 32. `PG_MAX_CONNECTIONS` (sized from the
/// PostgreSQL memory budget) caps the pool too, and the concurrency comes
/// down with it so runs never wait on connections the cap took away.
fn connector_pool_size(requested_concurrent: usize, pg_cap: Option<u32>) -> (u32, usize) {
    let wanted = (requested_concurrent.max(1) as u32 + 2).min(32);
    let pool = match pg_cap {
        Some(cap) => wanted.min(cap.max(3)),
        None => wanted,
    };
    (pool, requested_concurrent.max(1).min(pool as usize - 2))
}

const MAX_METRICS_SERIES: usize = 4_096;
const MAX_CONCURRENT_METRICS_CONNS: usize = 64;

#[derive(Debug, Default)]
struct AtomicCounterSlot(AtomicU64);

impl CounterFn for AtomicCounterSlot {
    fn increment(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }
    fn absolute(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }
}

#[derive(Debug, Default)]
struct AtomicGaugeSlot(AtomicU64);

impl AtomicGaugeSlot {
    fn get(&self) -> f64 {
        f64::from_bits(self.0.load(Ordering::Relaxed))
    }
}

impl GaugeFn for AtomicGaugeSlot {
    fn increment(&self, value: f64) {
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let next = (f64::from_bits(cur) + value).to_bits();
            match self
                .0
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
    fn decrement(&self, value: f64) {
        self.increment(-value);
    }
    fn set(&self, value: f64) {
        self.0.store(value.to_bits(), Ordering::Relaxed);
    }
}

#[derive(Debug, Default)]
struct AtomicHistogramSlot {
    count: AtomicU64,
    sum_bits: AtomicU64,
}

impl HistogramFn for AtomicHistogramSlot {
    fn record(&self, value: f64) {
        if !value.is_finite() {
            return;
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        let mut cur = self.sum_bits.load(Ordering::Relaxed);
        loop {
            let next = (f64::from_bits(cur) + value).to_bits();
            match self.sum_bits.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MetricSeriesKey {
    name: String,
    labels: Vec<(String, String)>,
}

impl MetricSeriesKey {
    fn from_key(key: &Key) -> Self {
        let name = sanitize_prom_name(key.name());
        let mut labels: Vec<(String, String)> = key
            .labels()
            .map(|l| (sanitize_prom_name(l.key()), l.value().to_string()))
            .collect();
        labels.sort();
        Self { name, labels }
    }

    fn format_labels(&self) -> String {
        if self.labels.is_empty() {
            return String::new();
        }
        let mut out = String::from("{");
        for (idx, (k, v)) in self.labels.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "{k}=\"{}\"", escape_prom_label(v));
        }
        out.push('}');
        out
    }
}

fn sanitize_prom_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (idx, ch) in raw.chars().enumerate() {
        let valid = if idx == 0 {
            ch.is_ascii_alphabetic() || ch == '_' || ch == ':'
        } else {
            ch.is_ascii_alphanumeric() || ch == '_' || ch == ':'
        };
        out.push(if valid { ch } else { '_' });
    }
    if out.is_empty() {
        "unnamed_metric".to_string()
    } else {
        out
    }
}

fn escape_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => out.push('_'),
            c => out.push(c),
        }
    }
    out
}

#[derive(Default)]
struct RunnerMetricsState {
    counters: BTreeMap<MetricSeriesKey, Arc<AtomicCounterSlot>>,
    gauges: BTreeMap<MetricSeriesKey, Arc<AtomicGaugeSlot>>,
    histograms: BTreeMap<MetricSeriesKey, Arc<AtomicHistogramSlot>>,
    descriptions: BTreeMap<String, String>,
}

/// Zero-dependency Prometheus text-exposition `metrics::Recorder` capturing all `nano-connector`
/// counters, gauges, and histograms for `GET /metrics` (D12).
#[derive(Default)]
struct RunnerMetricsRegistry {
    state: Mutex<RunnerMetricsState>,
}

impl RunnerMetricsRegistry {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn render_prometheus(&self) -> String {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# HELP nano_connector_runner_up Always 1 while nano-connector-runner is alive.\n\
             # TYPE nano_connector_runner_up gauge\n\
             nano_connector_runner_up 1"
        );

        let mut last_name: Option<&str> = None;
        for (k, slot) in &guard.counters {
            if last_name != Some(k.name.as_str()) {
                if let Some(desc) = guard.descriptions.get(&k.name) {
                    let _ = writeln!(out, "# HELP {} {}", k.name, desc.replace('\n', " "));
                }
                let _ = writeln!(out, "# TYPE {} counter", k.name);
                last_name = Some(k.name.as_str());
            }
            let _ = writeln!(
                out,
                "{}{} {}",
                k.name,
                k.format_labels(),
                slot.0.load(Ordering::Relaxed)
            );
        }

        last_name = None;
        for (k, slot) in &guard.gauges {
            if last_name != Some(k.name.as_str()) {
                if let Some(desc) = guard.descriptions.get(&k.name) {
                    let _ = writeln!(out, "# HELP {} {}", k.name, desc.replace('\n', " "));
                }
                let _ = writeln!(out, "# TYPE {} gauge", k.name);
                last_name = Some(k.name.as_str());
            }
            let val = slot.get();
            if val.is_finite() {
                let _ = writeln!(out, "{}{} {}", k.name, k.format_labels(), val);
            }
        }

        last_name = None;
        for (k, slot) in &guard.histograms {
            if last_name != Some(k.name.as_str()) {
                if let Some(desc) = guard.descriptions.get(&k.name) {
                    let _ = writeln!(out, "# HELP {} {}", k.name, desc.replace('\n', " "));
                }
                let _ = writeln!(out, "# TYPE {} summary", k.name);
                last_name = Some(k.name.as_str());
            }
            let labels = k.format_labels();
            let count = slot.count.load(Ordering::Relaxed);
            let sum = f64::from_bits(slot.sum_bits.load(Ordering::Relaxed));
            let _ = writeln!(out, "{}_sum{labels} {sum}", k.name);
            let _ = writeln!(out, "{}_count{labels} {count}", k.name);
        }
        out
    }
}

struct SharedMetricsRecorder(Arc<RunnerMetricsRegistry>);

impl Recorder for SharedMetricsRecorder {
    fn describe_counter(&self, key: KeyName, _unit: Option<Unit>, description: SharedString) {
        let mut g = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.descriptions.len() < MAX_METRICS_SERIES {
            g.descriptions
                .insert(sanitize_prom_name(key.as_str()), description.to_string());
        }
    }

    fn describe_gauge(&self, key: KeyName, _unit: Option<Unit>, description: SharedString) {
        let mut g = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.descriptions.len() < MAX_METRICS_SERIES {
            g.descriptions
                .insert(sanitize_prom_name(key.as_str()), description.to_string());
        }
    }

    fn describe_histogram(&self, key: KeyName, _unit: Option<Unit>, description: SharedString) {
        let mut g = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.descriptions.len() < MAX_METRICS_SERIES {
            g.descriptions
                .insert(sanitize_prom_name(key.as_str()), description.to_string());
        }
    }

    fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
        let sk = MetricSeriesKey::from_key(key);
        let mut g = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.counters.get(&sk) {
            return Counter::from_arc(Arc::clone(existing));
        }
        if g.counters.len() >= MAX_METRICS_SERIES {
            return Counter::noop();
        }
        let slot = Arc::new(AtomicCounterSlot::default());
        g.counters.insert(sk, Arc::clone(&slot));
        Counter::from_arc(slot)
    }

    fn register_gauge(&self, key: &Key, _metadata: &Metadata<'_>) -> Gauge {
        let sk = MetricSeriesKey::from_key(key);
        let mut g = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.gauges.get(&sk) {
            return Gauge::from_arc(Arc::clone(existing));
        }
        if g.gauges.len() >= MAX_METRICS_SERIES {
            return Gauge::noop();
        }
        let slot = Arc::new(AtomicGaugeSlot::default());
        g.gauges.insert(sk, Arc::clone(&slot));
        Gauge::from_arc(slot)
    }

    fn register_histogram(&self, key: &Key, _metadata: &Metadata<'_>) -> Histogram {
        let sk = MetricSeriesKey::from_key(key);
        let mut g = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.histograms.get(&sk) {
            return Histogram::from_arc(Arc::clone(existing));
        }
        if g.histograms.len() >= MAX_METRICS_SERIES {
            return Histogram::noop();
        }
        let slot = Arc::new(AtomicHistogramSlot::default());
        g.histograms.insert(sk, Arc::clone(&slot));
        Histogram::from_arc(slot)
    }
}

/// Bind a lightweight, zero-dependency HTTP/1.1 `/metrics` & `/healthz` listener on `addr` (D12).
async fn spawn_metrics_server(
    addr: SocketAddr,
    registry: Arc<RunnerMetricsRegistry>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind NANO_CONNECTOR_METRICS_ADDR ({addr}): {e}"))?;
    let bound = listener
        .local_addr()
        .map_err(|e| format!("metrics listener local_addr: {e}"))?;
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_METRICS_CONNS));

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut stream, _peer)) = accepted else {
                        continue;
                    };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let reg = Arc::clone(&registry);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let mut buf = [0u8; 4096];
                        let n = match tokio::time::timeout(
                            Duration::from_secs(5),
                            stream.read(&mut buf),
                        )
                        .await
                        {
                            Ok(Ok(n)) if n > 0 => n,
                            _ => return,
                        };
                        let req_line = String::from_utf8_lossy(&buf[..n])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string();
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts
                            .next()
                            .unwrap_or("")
                            .split('?')
                            .next()
                            .unwrap_or("");

                        let (status, content_type, body) = match (method, path) {
                            ("GET", "/metrics") => (
                                "200 OK",
                                "text/plain; version=0.0.4; charset=utf-8",
                                reg.render_prometheus(),
                            ),
                            ("GET", "/healthz") | ("GET", "/health") => (
                                "200 OK",
                                "text/plain; charset=utf-8",
                                "ok\n".to_string(),
                            ),
                            ("GET", _) => (
                                "404 Not Found",
                                "text/plain; charset=utf-8",
                                "not found\n".to_string(),
                            ),
                            _ => (
                                "405 Method Not Allowed",
                                "text/plain; charset=utf-8",
                                "method not allowed\n".to_string(),
                            ),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            stream.write_all(resp.as_bytes()),
                        )
                        .await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        }
    });
    Ok((bound, handle))
}

fn main() -> ExitCode {
    // NAN-5214: one rustls provider for PostgreSQL TLS (see tls_provider).
    nanosiem_core::db::tls_provider::install_default_crypto_provider();
    // Before anything else: the host process holds credentials, so it must
    // not be dumpable or ptrace-able by a same-uid worker that escaped a
    // degraded sandbox, nor write a core file.
    if let Err(e) = nano_connector::sandbox::harden_host_process() {
        eprintln!("nano-connector-runner: refusing to start: host process hardening failed: {e}");
        return ExitCode::from(3);
    }
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("vrl-worker") => {
            return match nano_connector::vrl_exec::worker_main(&args[2..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        None | Some("serve") => {}
        Some(other) => {
            eprintln!("usage: nano-connector-runner [serve | vrl-worker]   (unknown: {other})");
            return ExitCode::from(2);
        }
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .json()
        .init();
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("nano-connector-runner: tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(serve()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "nano-connector-runner refused to start");
            eprintln!("nano-connector-runner: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The API's credential cipher: the same key ring loader as the API and jobs
/// (plain key, ring JSON, or `NANOSIEM_ENCRYPTION_KEY_FILE`; NAN-4933), so the
/// runner opens credentials re-wrapped onto a rotated key. Refused (not
/// panicking) when the key is missing or invalid.
fn credential_cipher() -> Result<EncryptionService, String> {
    EncryptionService::try_from_env().map_err(|error| error.to_string())
}

/// The runner's ingest token: the platform multiplex credential, never the
/// install token (see `service::ingest`).
fn ingest_token() -> Result<Secret, String> {
    nano_connector::service::ingest::resolve_ingest_token(&env, &|path| {
        std::fs::read_to_string(path).map_err(|e| e.to_string())
    })
}

async fn serve() -> Result<(), String> {
    let cipher = credential_cipher()?;
    let token = ingest_token()?;
    let database_url = env("DATABASE_URL").ok_or("DATABASE_URL is required")?;

    let policy = SandboxPolicy::from_env()?;
    let pool_cfg = PoolConfig {
        max_workers: env_num("CONNECTOR_VRL_MAX_WORKERS", 8usize)?.max(1),
        max_per_tenant: env_num("CONNECTOR_VRL_MAX_PER_FEED", 4usize)?.max(1),
        acquire_timeout: Duration::from_secs(env_num("CONNECTOR_VRL_ACQUIRE_SECS", 60u64)?),
    };
    let worker_as: u64 = env_num("CONNECTOR_VRL_WORKER_AS_BYTES", 256u64 << 20)?;
    if worker_as < 64 << 20 {
        return Err("CONNECTOR_VRL_WORKER_AS_BYTES must be at least 64 MiB".into());
    }
    let worker = match env("CONNECTOR_VRL_WORKER_EXE") {
        Some(p) => p.into(),
        None => std::env::current_exe().map_err(|e| e.to_string())?,
    };
    let mut engine = EngineConfig::with_sandbox(worker, policy, pool_cfg);
    nano_connector::egress::configure_from_env(&mut engine.broker, nano_connector::egress::CONNECTOR_PROXY_ENV)
        .map_err(|e| format!("{}: {e}", nano_connector::egress::CONNECTOR_PROXY_ENV))?;
    engine.worker_address_space = worker_as;
    engine.platform_deny =
        platform_egress_deny(env("CONNECTOR_EGRESS_DENY_CIDRS").as_deref(), env("CONNECTOR_EGRESS_DENY_HOSTS").as_deref())?;
    // Operator-only loopback transport for lab validation with recorded
    // vendor responses. A spec still passes its exact vendor host policy.
    if let Some(mock_url) = env("CONNECTOR_TEST_MOCK_URL") {
        if env("CONNECTOR_TEST_MODE").as_deref() != Some("1") {
            return Err("CONNECTOR_TEST_MOCK_URL requires CONNECTOR_TEST_MODE=1".into());
        }
        engine.transport = Some(Arc::new(nano_connector::loopback::LoopbackTransport::new(&mock_url)?));
        tracing::warn!("connector test mode: vendor requests route to the operator's loopback mock");
    }
    // Boot self-test: one real worker under the configured policy. A host
    // that cannot provide a required layer fails here.
    let report = engine.sandbox_self_test().await.map_err(|e| format!("VRL sandbox self-test failed: {e}"))?;
    if report.degraded() {
        tracing::warn!(seccomp = %report.seccomp, cgroup = %report.cgroup, "VRL sandbox self-test passed with DEGRADED isolation");
    } else {
        tracing::info!(seccomp = %report.seccomp, cgroup = %report.cgroup, "VRL sandbox self-test passed");
    }

    let (ingest_urls, nano_ocsf_mode) =
        nano_connector::service::ingest::resolve_ingest_endpoints(&env);
    let ingest_url = ingest_urls
        .first()
        .cloned()
        .unwrap_or_else(|| "http://vector:8088".to_string());
    let cloud_pull_enabled = match env("NANO_CLOUD_PULL_ENABLED").as_deref() {
        Some("1") | Some("true") | Some("TRUE") | Some("yes") => true,
        Some("0") | Some("false") | Some("FALSE") | Some("no") => false,
        _ => nano_ocsf_mode,
    };

    let requested_concurrent: usize = env_num("CONNECTOR_MAX_CONCURRENT", 4usize)?.max(1);
    let pg_cap: Option<u32> = env("PG_MAX_CONNECTIONS")
        .map(|v| v.trim().parse::<u32>().map_err(|_| "PG_MAX_CONNECTIONS is invalid".to_string()))
        .transpose()?;
    let (base_pool_size, max_concurrent) = connector_pool_size(requested_concurrent, pg_cap);
    let pool_size = if cloud_pull_enabled {
        let boosted = base_pool_size.saturating_add(4).min(32);
        match pg_cap {
            Some(cap) => boosted.min(cap.max(3)),
            None => boosted,
        }
    } else {
        base_pool_size
    };
    if max_concurrent < requested_concurrent {
        tracing::warn!(
            requested = requested_concurrent,
            max_concurrent,
            pool_size,
            "CONNECTOR_MAX_CONCURRENT exceeds what PG_MAX_CONNECTIONS allows; running fewer feeds at once"
        );
    }
    let pool = PgPoolOptions::new()
        .min_connections(0)
        .max_connections(pool_size)
        .acquire_timeout(Duration::from_secs(30))
        .connect(&database_url)
        .await
        .map_err(|e| format!("database: {e}"))?;
    nanosiem_core::system_health::install_global_health_pool(pool.clone());
    let store = Arc::new(PgFeedStore::new(pool.clone(), cipher.clone()));

    let ingest = Arc::new(StaticIngest {
        url: ingest_url.clone(),
        token: token.clone(),
    });
    let node = env("HOSTNAME").unwrap_or_else(|| "nano-connector-runner".into());
    let mut cfg = RunnerConfig::new(node.clone(), engine, ingest);
    cfg.health_pool = Some(pool.clone());
    cfg.poll_interval = Duration::from_secs(env_num("CONNECTOR_POLL_INTERVAL_SECS", 30u64)?.max(1));
    cfg.max_concurrent = max_concurrent;
    cfg.default_max_run_secs = env_num("CONNECTOR_DEFAULT_MAX_RUN_SECS", 600u64)?;
    cfg.max_run_secs_ceiling = env_num("CONNECTOR_MAX_RUN_SECS", 3600u64)?;
    // Nanostore durably acknowledges synchronously on /services/collector/event
    // (no separate /services/collector/ack poll); Vector requires ack polling by default.
    cfg.hec.require_ack = match env("CONNECTOR_HEC_REQUIRE_ACK").as_deref() {
        Some("0") => false,
        Some("1") => true,
        _ => !nano_ocsf_mode,
    };
    cfg.hec.allow_http = env("CONNECTOR_ALLOW_HTTP_INGEST").as_deref() != Some("0");
    cfg.health_file = env("CONNECTOR_HEALTH_FILE").map(Into::into);
    // G22 / NAN-6104: identity feeds write ClickHouse `user_registry` when
    // `CLICKHOUSE_URL` is configured, or Postgres-native `public.user_registry`
    // in pure `nanostore` mode (zero ClickHouse).
    match env("CLICKHOUSE_URL") {
        Some(url) => {
            let ch = nanosiem_core::db::clickhouse_transport::client()
                .with_url(url)
                .with_user(env("CLICKHOUSE_USER").unwrap_or_else(|| "nanosiem".into()))
                .with_password(env("CLICKHOUSE_PASSWORD").unwrap_or_default())
                .with_database(env("CLICKHOUSE_DATABASE").unwrap_or_else(|| "nanosiem".into()));
            cfg.identity = Some(Arc::new(nano_connector::service::directory::ClickHouseDirectories::new(pool.clone(), ch)));
        }
        None if nano_ocsf_mode => {
            tracing::info!("nanostore mode: identity directory feeds (okta_users, entra_directory) writing natively to PostgreSQL user_registry");
            cfg.identity = Some(Arc::new(nano_connector::service::directory::PgDirectories::new(pool.clone())));
        }
        None => tracing::info!("CLICKHOUSE_URL is not set: identity feeds are refused (collectors run)"),
    }
    if !cfg.hec.require_ack && !nano_ocsf_mode {
        tracing::warn!("CONNECTOR_HEC_REQUIRE_ACK=0: cursors advance on HEC 200, before Vector delivered the events");
    }

    let runner = Runner::new(store, cfg);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    // D12: Optional zero-dependency Prometheus `/metrics` listener (`NANO_CONNECTOR_METRICS_ADDR`).
    let metrics_task = if let Some(raw_addr) = env("NANO_CONNECTOR_METRICS_ADDR") {
        let addr: SocketAddr = raw_addr
            .trim()
            .parse()
            .map_err(|_| format!("NANO_CONNECTOR_METRICS_ADDR is invalid: {raw_addr}"))?;
        let metrics_registry = RunnerMetricsRegistry::new();
        let _ = metrics::set_global_recorder(SharedMetricsRecorder(Arc::clone(&metrics_registry)));
        metrics::gauge!(
            "nano_connector_runner_info",
            "node" => node.clone(),
            "cloud_pull_enabled" => if cloud_pull_enabled { "true" } else { "false" },
        )
        .set(1.0);
        metrics::gauge!("nano_connector_runner_max_concurrent").set(max_concurrent as f64);
        let (bound_addr, task) =
            spawn_metrics_server(addr, metrics_registry, shutdown_rx.clone()).await?;
        tracing::info!(
            addr = %bound_addr,
            "nano-connector-runner Prometheus /metrics listener started"
        );
        Some(task)
    } else {
        None
    };

    // Spawn a single signal listener that broadcasts graceful shutdown to both
    // the declarative SaaS pull runner and the native cloud pull supervisor.
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(s) => s,
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                    let _ = shutdown_tx.send(true);
                    return;
                }
            };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
    });

    if cloud_pull_enabled {
        let mut sup_cfg = nano_connector::cloud_pull::CloudPullSupervisorConfig::new(
            node,
            ingest_url,
            token,
        )
        .with_ingest_urls(ingest_urls)
        .with_health_file(env("CONNECTOR_HEALTH_FILE").map(Into::into));
        sup_cfg.tenant_id = env("NANO_CLOUD_PULL_TENANT_ID");
        sup_cfg.poll_interval = Duration::from_secs(env_num("NANO_CLOUD_PULL_POLL_SECS", 5u64)?.max(1));
        sup_cfg.lease_ttl = Duration::from_secs(env_num("NANO_CLOUD_PULL_LEASE_TTL_SECS", 45u64)?.max(15));
        let supervisor = nano_connector::cloud_pull::CloudPullSupervisor::new(pool.clone(), sup_cfg)
            .with_crypto(cipher);
        let sup_shutdown = shutdown_rx.clone();
        let runner_shutdown = async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        };
        tokio::join!(
            runner.run_until(runner_shutdown),
            supervisor.run(sup_shutdown),
        );
    } else {
        let runner_shutdown = async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        };
        runner.run_until(runner_shutdown).await;
    }
    if let Some(task) = metrics_task {
        let _ = task.await;
    }
    Ok(())
}

#[cfg(test)]
mod pool_size_tests {
    use super::*;

    #[test]
    fn pg_max_connections_caps_the_pool_and_the_concurrency() {
        // No cap: concurrency + 2, at most 32.
        assert_eq!(connector_pool_size(2, None), (4, 2));
        assert_eq!(connector_pool_size(64, None), (32, 30));
        // The sized cap wins over a raised CONNECTOR_MAX_CONCURRENT.
        assert_eq!(connector_pool_size(30, Some(4)), (4, 2));
        assert_eq!(connector_pool_size(2, Some(20)), (4, 2));
        // A cap too small for one run still leaves one run and its two extras.
        assert_eq!(connector_pool_size(8, Some(1)), (3, 1));
        assert_eq!(connector_pool_size(0, Some(2)), (3, 1));
    }

    #[tokio::test]
    async fn d12_connector_runner_prometheus_metrics_endpoint_exports_counters_and_gauges() {
        let registry = RunnerMetricsRegistry::new();
        let recorder = SharedMetricsRecorder(Arc::clone(&registry));
        metrics::with_local_recorder(&recorder, || {
            metrics::counter!("nano_cloud_pull_events_total", "driver" => "aws_s3").increment(42);
            metrics::gauge!("nano_connector_runner_active_sources").set(3.0);
            metrics::histogram!("nano_cloud_pull_batch_seconds", "driver" => "aws_s3").record(0.25);
        });

        let (stop_tx, stop_rx) = watch::channel(false);
        let (addr, task) =
            spawn_metrics_server("127.0.0.1:0".parse().unwrap(), registry, stop_rx)
                .await
                .unwrap();

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp: {resp}");
        assert!(resp.contains("nano_connector_runner_up 1"), "resp: {resp}");
        assert!(
            resp.contains("nano_cloud_pull_events_total{driver=\"aws_s3\"} 42"),
            "resp: {resp}"
        );
        assert!(
            resp.contains("nano_connector_runner_active_sources 3"),
            "resp: {resp}"
        );
        assert!(
            resp.contains("nano_cloud_pull_batch_seconds_count{driver=\"aws_s3\"} 1"),
            "resp: {resp}"
        );

        let _ = stop_tx.send(true);
        let _ = task.await;
    }
}

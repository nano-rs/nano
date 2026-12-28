// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared tracing/telemetry initialization for all nano services
//!
//! Provides a single `init_tracing` function that both nanosiem-api and nanosiem-search
//! call at startup. Supports plaintext (default) and JSON log formats, and injects
//! deployment identity into every log line for centralized collection.
//!
//! When `SIEM_FORWARD_URL` is set, a background layer forwards log events as gzip'd
//! NDJSON to the org SIEM for operational monitoring. Zero overhead when not configured.

use std::io::Write as IoWrite;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

/// Guard that keeps the root tracing span alive for the process lifetime.
/// Drop this to close the root span (typically held in main).
pub struct TracingGuard {
    _root_span_guard: tracing::span::EnteredSpan,
    // NAN-5798: declared after the span guard so it drops (and flushes)
    // after the root span closes. `None` unless `NANO_SENTRY_DSN` is set.
    _error_tracking: Option<crate::error_tracking::ErrorTracking>,
    // NAN-6099: declared after the span guard so Envelope v7 Sentry telemetry
    // flushes queued error events on drop. `None` unless `SENTRY_DSN` is set.
    _sentry_telemetry: Option<crate::sentry_telemetry::SentryGuard>,
}

/// Initialize the tracing subscriber for a nano service.
///
/// - `service_name`: identifies the binary (e.g. "nanosiem-api", "nanosiem-search")
///
/// Environment variables:
/// - `RUST_LOG`: standard tracing filter (default: `info,sqlx::query=warn`)
/// - `LOG_FORMAT`: set to `json` for structured JSON output, anything else for plaintext
/// - `NANO_DEPLOYMENT_ID`: deployment identifier for centralized log collection
/// - `SIEM_FORWARD_URL`: HTTP endpoint to forward logs to (disabled if unset)
/// - `SIEM_FORWARD_TOKEN`: Bearer token for the forwarding endpoint
/// - `NANO_SENTRY_DSN` / `SENTRY_DSN`: opt-in error tracking (`NANO_SENTRY_DSN` via
///   [`crate::error_tracking`] and `SENTRY_DSN` via [`crate::sentry_telemetry`]);
///   nothing is initialized when unset
///
/// Returns a guard that must be held for the process lifetime to keep the root span active.
pub fn init_tracing(service_name: &str) -> TracingGuard {
    // NAN-3080: release panics unwind; log and count every panic through
    // tracing (installed once, chains the default stderr hook).
    crate::process_supervision::install_panic_hook();
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,sqlx::query=warn".into());

    let log_format = std::env::var("LOG_FORMAT").unwrap_or_default();

    let forwarding_layer = SiemForwardingLayer::from_env(service_name);

    // NAN-5798: after the panic hook above, so Sentry's panic hook chains it.
    let error_tracking = crate::error_tracking::init_from_env(service_name);
    // NAN-6099 / NAN-6208: opt-in Envelope v7 Sentry telemetry (`SENTRY_DSN` ONLY).
    // Strictly skipped whenever `error_tracking` is active OR `NANO_SENTRY_DSN` is set
    // so we NEVER spawn a duplicate background thread or second panic hook.
    let sentry_telemetry = if should_init_sentry_telemetry(error_tracking.is_some(), |k| {
        std::env::var(k).ok()
    }) {
        crate::sentry_telemetry::init_from_env(service_name)
    } else {
        None
    };

    if log_format.eq_ignore_ascii_case("json") {
        build_json_subscriber(forwarding_layer, &error_tracking, env_filter).init();
    } else {
        build_plaintext_subscriber(forwarding_layer, &error_tracking, env_filter).init();
    }

    let deployment_id = std::env::var("NANO_DEPLOYMENT_ID").unwrap_or_default();

    let version = env!("CARGO_PKG_VERSION");

    // Create a root span that all subsequent logs inherit
    let root_span = tracing::info_span!(
        // NAN-5798: error_tracking::ROOT_SPAN_NAME (never sent as a trace).
        "service",
        service.name = service_name,
        deployment_id = %deployment_id,
        version = version,
    );
    // NAN-5102 audit: this is the one entered guard held across `.await` that
    // is sound. Every caller holds it in the future passed to the runtime's
    // `block_on`, which polls only on the calling thread and never migrates,
    // and the span outlives every request. Do NOT copy this into a spawned or
    // per-request future: there, use `.instrument(span)`.
    let guard = root_span.entered();

    if let Some(tracking) = &error_tracking {
        tracing::info!("error tracking enabled (Sentry)");
        tracking.emit_boot_test_error(service_name);
    }

    TracingGuard {
        _root_span_guard: guard,
        _error_tracking: error_tracking,
        _sentry_telemetry: sentry_telemetry,
    }
}

/// Build the JSON tracing subscriber stack with deduplicated Sentry error forwarding.
fn build_json_subscriber(
    forwarding_layer: SiemForwardingLayer,
    error_tracking: &Option<crate::error_tracking::ErrorTracking>,
    env_filter: tracing_subscriber::EnvFilter,
) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_target(true)
                .with_current_span(true),
        )
        .with(forwarding_layer)
        .with(sentry_layer(error_tracking))
        .with(sentry_telemetry_tracing_layer(error_tracking))
        .with(env_filter)
}

/// Build the plaintext (`OneLineStdout`) tracing subscriber stack with deduplicated
/// Sentry error forwarding.
fn build_plaintext_subscriber(
    forwarding_layer: SiemForwardingLayer,
    error_tracking: &Option<crate::error_tracking::ErrorTracking>,
    env_filter: tracing_subscriber::EnvFilter,
) -> impl tracing::Subscriber + Send + Sync {
    // NAN-5432: plaintext keeps one event per line, whatever the fields
    // carry (see `OneLineStdout`). JSON escapes on its own.
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(OneLineStdout))
        .with(forwarding_layer)
        .with(sentry_layer(error_tracking))
        .with(sentry_telemetry_tracing_layer(error_tracking))
        .with(env_filter)
}

/// NAN-6208: Return `true` only when `sentry_telemetry` should initialize (`SENTRY_DSN`-only
/// deploys). Whenever `error_tracking` is active OR `NANO_SENTRY_DSN` is non-empty,
/// `error_tracking` owns Sentry exclusively so neither tracing errors nor panics double-post.
fn should_init_sentry_telemetry(
    error_tracking_active: bool,
    lookup: impl Fn(&str) -> Option<String>,
) -> bool {
    if error_tracking_active {
        return false;
    }
    let nano_dsn_set = lookup(crate::error_tracking::DSN_VAR)
        .is_some_and(|v| !v.trim().is_empty());
    !nano_dsn_set
}

/// NAN-6208: Deduplicate tracing ERROR forwarding when `error_tracking` (`NANO_SENTRY_DSN`)
/// is already active. `error_tracking` attaches `sentry::integrations::tracing::ErrorLayer`
/// (plus breadcrumbs, spans, and logs); because `sentry_telemetry` also reads `NANO_SENTRY_DSN`
/// as a fallback, attaching both tracing layers caused every `tracing::error!` to double-post
/// twin Sentry issues (`platform: native` + `platform: other`). When `error_tracking` is off
/// (`SENTRY_DSN`-only deploys), `sentry_telemetry::tracing_layer()` remains active.
fn sentry_telemetry_tracing_layer(
    error_tracking: &Option<crate::error_tracking::ErrorTracking>,
) -> crate::sentry_telemetry::SentryTracingLayer {
    if error_tracking.is_some() {
        crate::sentry_telemetry::SentryTracingLayer::disabled()
    } else {
        crate::sentry_telemetry::tracing_layer()
    }
}

/// NAN-5798: the Sentry tracing layer, or a no-op `Identity` layer when error
/// tracking is off. Not `Option`: a `None` layer reports a max level of OFF.
pub(crate) fn sentry_layer<S>(
    tracking: &Option<crate::error_tracking::ErrorTracking>,
) -> Box<dyn tracing_subscriber::Layer<S> + Send + Sync + 'static>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a> + Send + Sync,
{
    match tracking {
        Some(t) => t.tracing_layer(),
        None => Box::new(tracing_subscriber::layer::Identity::new()),
    }
}

// ---------------------------------------------------------------------------
// One event, one line (plaintext)
// ---------------------------------------------------------------------------

/// Stdout for the plaintext log format, one event per line (NAN-5432).
///
/// Field values can carry event bytes: ClickHouse error messages quote the
/// value that failed to parse, byte for byte. A line break in a value would
/// start a forged log line, and a NUL can truncate or confuse log shippers.
/// tracing-subscriber already escapes ESC / BEL / BS / FF / DEL in field
/// values, so the only raw ESC left is its own ANSI coloring; this writer
/// escapes the remaining C0 controls (except tab) and every line break but
/// the one that ends the event. The fmt layer writes each event with one
/// `write_all` of the whole formatted line, which is what makes "the final
/// byte" mean "the end of the event".
#[derive(Debug, Clone, Copy, Default)]
struct OneLineStdout;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for OneLineStdout {
    type Writer = OneLineWriter<std::io::Stdout>;

    fn make_writer(&'a self) -> Self::Writer {
        OneLineWriter(std::io::stdout())
    }
}

/// See [`OneLineStdout`].
pub(crate) struct OneLineWriter<W>(pub(crate) W);

impl<W: IoWrite> IoWrite for OneLineWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write_all(&escape_log_line(buf))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// `line` with every control byte that could break or forge a log line
/// escaped (`\n`, `\r`, `\0`, `\xNN`). Tab and ESC (ANSI coloring) pass,
/// and so does a final `\n`. Borrows when nothing needs escaping.
pub(crate) fn escape_log_line(line: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let (body, end) = match line.split_last() {
        Some((b'\n', body)) => (body, &b"\n"[..]),
        _ => (line, &b""[..]),
    };
    let needs = |b: u8| (b < 0x20 && b != b'\t' && b != 0x1b) || b == 0x7f;
    if !body.iter().copied().any(needs) {
        return std::borrow::Cow::Borrowed(line);
    }
    let mut out = Vec::with_capacity(line.len() + 16);
    for &b in body {
        match b {
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            0 => out.extend_from_slice(b"\\0"),
            b if needs(b) => out.extend_from_slice(format!("\\x{b:02x}").as_bytes()),
            b => out.push(b),
        }
    }
    out.extend_from_slice(end);
    std::borrow::Cow::Owned(out)
}

// ---------------------------------------------------------------------------
// SIEM Forwarding Layer
// ---------------------------------------------------------------------------

/// A tracing layer that forwards log events to an org SIEM endpoint.
///
/// When `SIEM_FORWARD_URL` is not set, this is a true no-op — the `on_event`
/// implementation returns immediately with zero allocations.
///
/// When configured, events are serialized to JSON and sent through a bounded
/// mpsc channel to a background tokio task that batches, gzip-compresses, and
/// POSTs them as NDJSON.
struct SiemForwardingLayer {
    tx: Option<tokio::sync::mpsc::Sender<String>>,
    service_name: String,
    deployment_id: String,
}

impl SiemForwardingLayer {
    fn from_env(service_name: &str) -> Self {
        let url = std::env::var("SIEM_FORWARD_URL").unwrap_or_default();
        let token = std::env::var("SIEM_FORWARD_TOKEN").unwrap_or_default();
        let deployment_id = std::env::var("NANO_DEPLOYMENT_ID").unwrap_or_default();

        if url.is_empty() {
            return Self {
                tx: None,
                service_name: service_name.to_owned(),
                deployment_id,
            };
        }

        // Bounded channel — if the background flusher falls behind we drop events
        // rather than applying backpressure to the service.
        let (tx, rx) = tokio::sync::mpsc::channel::<String>(4096);

        tokio::spawn(siem_flush_task(rx, url, token));

        Self {
            tx: Some(tx),
            service_name: service_name.to_owned(),
            deployment_id,
        }
    }
}

impl<S> tracing_subscriber::Layer<S> for SiemForwardingLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_event(&self, event: &tracing::Event<'_>, ctx: tracing_subscriber::layer::Context<'_, S>) {
        let tx = match &self.tx {
            Some(tx) => tx,
            None => return, // no-op
        };

        // Build a JSON object from the event fields + span context
        let mut fields = serde_json::Map::new();

        // Metadata
        let meta = event.metadata();
        fields.insert(
            "level".into(),
            serde_json::Value::String(meta.level().to_string()),
        );
        fields.insert(
            "target".into(),
            serde_json::Value::String(meta.target().to_string()),
        );
        fields.insert(
            "service.name".into(),
            serde_json::Value::String(self.service_name.clone()),
        );
        if !self.deployment_id.is_empty() {
            fields.insert(
                "deployment_id".into(),
                serde_json::Value::String(self.deployment_id.clone()),
            );
        }

        // Timestamp
        fields.insert(
            "timestamp".into(),
            serde_json::Value::String(chrono::Utc::now().to_rfc3339()),
        );

        // Event fields (message, etc.)
        let mut visitor = JsonVisitor(&mut fields);
        event.record(&mut visitor);

        // Span fields — walk the scope and collect span fields
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope {
                let exts = span.extensions();
                if let Some(storage) = exts.get::<SpanFieldStorage>() {
                    for (k, v) in &storage.0 {
                        fields.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
            }
        }

        let json = serde_json::Value::Object(fields).to_string();

        // Fire-and-forget — try_send so we never block the service
        let _ = tx.try_send(json);
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if self.tx.is_none() {
            return;
        }
        let span = ctx.span(id).expect("span not found");
        let mut fields = serde_json::Map::new();
        let mut visitor = JsonVisitor(&mut fields);
        attrs.record(&mut visitor);
        let mut exts = span.extensions_mut();
        exts.insert(SpanFieldStorage(fields));
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if self.tx.is_none() {
            return;
        }
        let span = ctx.span(id).expect("span not found");
        let mut exts = span.extensions_mut();
        if let Some(storage) = exts.get_mut::<SpanFieldStorage>() {
            let mut visitor = JsonVisitor(&mut storage.0);
            values.record(&mut visitor);
        }
    }
}

/// Storage for span fields attached to span extensions.
struct SpanFieldStorage(serde_json::Map<String, serde_json::Value>);

/// Visitor that records tracing fields into a serde_json Map.
struct JsonVisitor<'a>(&'a mut serde_json::Map<String, serde_json::Value>);

impl<'a> tracing::field::Visit for JsonVisitor<'a> {
    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.0
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.0
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.0
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(
            field.name().to_string(),
            serde_json::Value::from(format!("{:?}", value)),
        );
    }
}

// ---------------------------------------------------------------------------
// Background flush task
// ---------------------------------------------------------------------------

const BATCH_SIZE: usize = 100;
const FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

async fn siem_flush_task(mut rx: tokio::sync::mpsc::Receiver<String>, url: String, token: String) {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("failed to build reqwest client for SIEM forwarding");

    let mut buffer: Vec<String> = Vec::with_capacity(BATCH_SIZE);
    let mut interval = tokio::time::interval(FLUSH_INTERVAL);
    // Don't let missed ticks pile up — just skip them
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            // Receive events from the channel
            msg = rx.recv() => {
                match msg {
                    Some(json) => {
                        buffer.push(json);
                        if buffer.len() >= BATCH_SIZE {
                            flush_batch(&client, &url, &token, &mut buffer).await;
                        }
                    }
                    None => {
                        // Channel closed (service shutting down) — flush remaining
                        if !buffer.is_empty() {
                            flush_batch(&client, &url, &token, &mut buffer).await;
                        }
                        return;
                    }
                }
            }
            // Periodic flush for low-volume periods
            _ = interval.tick() => {
                if !buffer.is_empty() {
                    flush_batch(&client, &url, &token, &mut buffer).await;
                }
            }
        }
    }
}

pub(crate) async fn flush_batch(client: &reqwest::Client, url: &str, token: &str, buffer: &mut Vec<String>) {
    // Build NDJSON body
    let ndjson = buffer.join("\n");
    buffer.clear();

    // NAN-5441: the forwarding client honors the env proxy. Under "proxy
    // required" with none for the URL's scheme, drop the batch rather than
    // send it direct. Reported once on stderr: a tracing event here would be
    // forwarded back into this same layer.
    if let Err(e) = crate::egress_proxy::require_env_proxy(url) {
        static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!("SIEM forwarding disabled: {e}");
        }
        return;
    }

    // Gzip compress
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    if encoder.write_all(ndjson.as_bytes()).is_err() {
        return; // silently drop on compression failure
    }
    let compressed = match encoder.finish() {
        Ok(data) => data,
        Err(_) => return,
    };

    // POST to org SIEM — fire-and-forget, errors are silently ignored
    let mut req = client
        .post(url)
        .header("Content-Encoding", "gzip")
        .header("Content-Type", "application/x-ndjson")
        .header("X-Source-Type", "nano_operational")
        .body(compressed);

    if !token.is_empty() {
        req = req.header("Authorization", format!("Bearer {}", token));
    }

    let _ = req.send().await;
}

#[cfg(test)]
#[path = "telemetry_one_line_tests.rs"]
mod one_line_tests;

#[cfg(test)]
mod sentry_wiring_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::Duration;

    fn noop_forwarding_layer(service_name: &str) -> SiemForwardingLayer {
        SiemForwardingLayer {
            tx: None,
            service_name: service_name.to_owned(),
            deployment_id: String::new(),
        }
    }

    fn spawn_loopback_sentry_server() -> (String, mpsc::Receiver<String>, std::thread::JoinHandle<()>)
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback sentry server");
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel::<String>();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept sentry connection");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).unwrap();
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"id\":\"accepted\"}",
            );
            let _ = stream.flush();
            let _ = tx.send(String::from_utf8_lossy(&body).into_owned());
        });
        let dsn = format!("http://test_pub_key@127.0.0.1:{port}/9001");
        (dsn, rx, handle)
    }

    #[test]
    fn both_json_and_plaintext_subscribers_deliver_tracing_errors_to_sentry() {
        let _lock = crate::sentry_telemetry::TEST_GLOBAL_SENTRY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        for branch in ["json", "plaintext"] {
            let (dsn, rx, server) = spawn_loopback_sentry_server();
            let guard = crate::sentry_telemetry::init_from_lookup("nanosiem-api", |k| {
                (k == crate::sentry_telemetry::ENV_SENTRY_DSN).then(|| dsn.clone())
            })
            .expect("sentry guard initialized");
            assert!(crate::sentry_telemetry::is_enabled());

            let filter = tracing_subscriber::EnvFilter::new("info");
            if branch == "json" {
                let subscriber =
                    build_json_subscriber(noop_forwarding_layer("nanosiem-api"), &None, filter);
                tracing::subscriber::with_default(subscriber, || {
                    tracing::info!(target: "nanosiem_api::test", "info ignored by sentry");
                    tracing::error!(
                        target: "nanosiem_api::test",
                        "json branch failure NANO_INGEST_TOKEN=secret_json_val"
                    );
                });
            } else {
                let subscriber = build_plaintext_subscriber(
                    noop_forwarding_layer("nanosiem-search"),
                    &None,
                    filter,
                );
                tracing::subscriber::with_default(subscriber, || {
                    tracing::warn!(target: "nanosiem_search::test", "warn ignored by sentry");
                    tracing::error!(
                        target: "nanosiem_search::test",
                        "plaintext branch failure NANO_INTERNAL_CONTROL_TOKEN=secret_plain_val"
                    );
                });
            }

            assert!(guard.flush(Duration::from_secs(3)));
            assert_eq!(guard.client().stats().enqueued, 1);
            drop(guard);
            assert!(!crate::sentry_telemetry::is_enabled());

            let body = rx
                .recv_timeout(Duration::from_secs(3))
                .expect("loopback server received envelope");
            server.join().unwrap();

            assert!(body.contains(branch), "missing branch marker in {body}");
            assert!(
                !body.contains("secret_json_val") && !body.contains("secret_plain_val"),
                "leaked token in envelope: {body}"
            );
            assert!(body.contains(crate::sentry_telemetry::REDACTED));
        }
    }

    #[test]
    fn unset_sentry_dsn_is_zero_overhead_noop_on_both_subscriber_branches() {
        let _lock = crate::sentry_telemetry::TEST_GLOBAL_SENTRY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        assert!(crate::sentry_telemetry::init_from_lookup("nanosiem-api", |_| None).is_none());
        assert!(!crate::sentry_telemetry::is_enabled());

        let json_sub = build_json_subscriber(
            noop_forwarding_layer("nanosiem-api"),
            &None,
            tracing_subscriber::EnvFilter::new("info"),
        );
        tracing::subscriber::with_default(json_sub, || {
            tracing::error!(target: "nanosiem_api::noop_test", "no-op error json");
        });

        let plain_sub = build_plaintext_subscriber(
            noop_forwarding_layer("nanosiem-jobs"),
            &None,
            tracing_subscriber::EnvFilter::new("info"),
        );
        tracing::subscriber::with_default(plain_sub, || {
            tracing::error!(target: "nanosiem_jobs::noop_test", "no-op error plaintext");
        });

        assert!(!crate::sentry_telemetry::is_enabled());
    }

    #[test]
    fn both_error_tracking_and_sentry_telemetry_capture_single_tracing_error_once() {
        use std::sync::{Arc, Mutex as StdMutex};

        #[derive(Default)]
        struct CaptureTransport(StdMutex<Vec<sentry::Envelope>>);

        impl sentry::Transport for CaptureTransport {
            fn send_envelope(&self, envelope: sentry::Envelope) {
                self.0.lock().unwrap().push(envelope);
            }
        }

        impl sentry::TransportFactory for CaptureTransport {
            fn create_transport_with_options(
                &self,
                _: sentry::TransportOptions,
            ) -> Arc<dyn sentry::Transport> {
                unreachable!("wrapped in Arc<CaptureTransport>")
            }
        }

        struct ArcFactory(Arc<CaptureTransport>);
        impl sentry::TransportFactory for ArcFactory {
            fn create_transport_with_options(
                &self,
                _: sentry::TransportOptions,
            ) -> Arc<dyn sentry::Transport> {
                self.0.clone()
            }
        }

        let _lock = crate::sentry_telemetry::TEST_GLOBAL_SENTRY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        for branch in ["json", "plaintext"] {
            // Configure BOTH `sentry_telemetry` (global client enabled) AND `error_tracking`
            // (scoped Hub with in-memory capturing transport so `Hub::main()` stays untouched).
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind dummy loopback");
            let port = listener.local_addr().unwrap().port();
            let dsn = format!("http://test_pub_key@127.0.0.1:{port}/9001");
            let sentry_guard = crate::sentry_telemetry::init_from_lookup("nanosiem-api", |k| {
                (k == crate::sentry_telemetry::ENV_SENTRY_DSN).then(|| dsn.clone())
            })
            .expect("sentry_telemetry guard initialized");
            assert!(crate::sentry_telemetry::is_enabled());

            let transport = Arc::new(CaptureTransport::default());
            let settings = crate::error_tracking::Settings::from_lookup("nanosiem-api", |k| {
                (k == crate::error_tracking::DSN_VAR)
                    .then(|| "https://public@example.invalid/1".to_string())
            })
            .expect("error_tracking settings");
            let mut options = crate::error_tracking::client_options(
                &settings,
                Arc::new(ArcFactory(Arc::clone(&transport))),
            )
            .expect("client options");
            options.default_integrations = false;
            let client = Arc::new(sentry::Client::from(options));
            let hub = Arc::new(sentry::Hub::new(Some(client.clone()), Arc::new(Default::default())));
            let error_tracking = Some(crate::error_tracking::ErrorTracking::test_stub_without_global_hub(
                false,
                None,
            ));

            sentry::Hub::run(hub, || {
                let filter = tracing_subscriber::EnvFilter::new("info");
                if branch == "json" {
                    let subscriber = build_json_subscriber(
                        noop_forwarding_layer("nanosiem-api"),
                        &error_tracking,
                        filter,
                    );
                    tracing::subscriber::with_default(subscriber, || {
                        tracing::error!(target: "nanosiem_api::dedup_test", "single json error");
                    });
                } else {
                    let subscriber = build_plaintext_subscriber(
                        noop_forwarding_layer("nanosiem-api"),
                        &error_tracking,
                        filter,
                    );
                    tracing::subscriber::with_default(subscriber, || {
                        tracing::error!(target: "nanosiem_api::dedup_test", "single plaintext error");
                    });
                }
            });

            client.flush(Some(Duration::from_secs(1)));
            let captured_error_tracking = transport
                .0
                .lock()
                .unwrap()
                .iter()
                .filter_map(|env| env.event())
                .count();
            let enqueued_sentry_telemetry = sentry_guard.client().stats().enqueued;

            drop(sentry_guard);
            drop(listener);
            assert!(!crate::sentry_telemetry::is_enabled());

            assert_eq!(
                captured_error_tracking, 1,
                "{branch}: error_tracking must capture the tracing::error! exactly once"
            );
            assert_eq!(
                enqueued_sentry_telemetry, 0,
                "{branch}: sentry_telemetry must NOT double-post when error_tracking is active"
            );
            assert_eq!(
                captured_error_tracking as u64 + enqueued_sentry_telemetry,
                1,
                "{branch}: total Sentry captures across both layers must be exactly 1"
            );
        }
    }

    #[test]
    fn nano_sentry_dsn_skips_sentry_telemetry_init_completely() {
        // When `error_tracking` is active, sentry_telemetry MUST NOT initialize.
        assert!(!should_init_sentry_telemetry(true, |_| None));
        // Even if error_tracking failed to initialize (e.g. bad DSN or proxy refusal),
        // `NANO_SENTRY_DSN` still prevents sentry_telemetry from spawning a second worker/hook.
        assert!(!should_init_sentry_telemetry(false, |k| {
            (k == crate::error_tracking::DSN_VAR)
                .then(|| "https://pub@o1.ingest.sentry.io/1".to_string())
        }));
        assert!(!should_init_sentry_telemetry(false, |k| match k {
            crate::error_tracking::DSN_VAR => {
                Some("https://pub@o1.ingest.sentry.io/1".to_string())
            }
            crate::sentry_telemetry::ENV_SENTRY_DSN => {
                Some("https://other@o2.ingest.sentry.io/2".to_string())
            }
            _ => None,
        }));
        // SENTRY_DSN-only deploys (NANO_SENTRY_DSN unset/blank) allow sentry_telemetry.
        assert!(should_init_sentry_telemetry(false, |k| {
            (k == crate::sentry_telemetry::ENV_SENTRY_DSN)
                .then(|| "https://pub@o1.ingest.sentry.io/1".to_string())
        }));
        assert!(should_init_sentry_telemetry(false, |k| {
            (k == crate::error_tracking::DSN_VAR).then(|| "   ".to_string())
        }));
    }
}

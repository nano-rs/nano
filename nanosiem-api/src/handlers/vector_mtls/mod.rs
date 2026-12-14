// SPDX-License-Identifier: AGPL-3.0-or-later

//! Vector native (`:6000`) mutual-TLS client certificate lifecycle API.
//!
//! Endpoints:
//! - `GET  /api/vector-native/status`          — Live ingest listener status & server CA metadata
//! - `GET  /api/vector-native/certs`           — List issued/revoked client certificates (never private keys)
//! - `POST /api/vector-native/certs`           — Mint a new per-sender CA + client cert (generated or CSR)
//! - `POST /api/vector-native/certs/{id}/renew`  — Renew a leaf cert under the SAME sender CA (zero-downtime)
//! - `POST /api/vector-native/certs/{id}/revoke` — Revoke a sender cert & exclude its CA from all ingest nodes
//! - `POST /api/vector-native/sync`            — Push the active client CA bundle to all ingest nodes
//!
//! RBAC mirrors `ingest_tokens.rs`:
//! - Read endpoints require `log_sources:view`.
//! - Mutating/sync endpoints require `settings:system` (admin).
//!
//! Cluster topology note:
//! `NANO_OCSF_INGEST_URLS` MUST enumerate per-pod / per-node ingest endpoints (rather than a single
//! load-balanced Service VIP) so status queries, hot-swaps, and revocations reach every ingest node
//! deterministically.

pub mod pki;

use std::sync::OnceLock;
use std::time::Duration;

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use futures::future::join_all;
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, VECTOR_MTLS_CA_SYNCED, VECTOR_MTLS_CERT_CREATED,
    VECTOR_MTLS_CERT_RENEWED, VECTOR_MTLS_CERT_REVOKED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::enrichment::nano_feeds;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::error::ApiError;
use crate::handlers::log_source_health_series::{
    derive_ingest_endpoint, IngestEndpointConfig, RequestOrigin,
};
use crate::handlers::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

use pki::{
    assemble_active_ca_bundle, build_vector_toml, mint_sender_cert, open_ca_key, parse_listen_port,
    renew_sender_cert, seal_ca_key, validate_description, validate_sender_name,
    validate_source_slug, validate_validity_days, PkiError, EXPIRING_SOON_DAYS,
};

/// Serializes read-active-CAs + fan-out push so concurrent mint/revoke requests never publish a
/// stale CA bundle out of order.
fn ca_sync_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn pki_error_to_api(err: PkiError) -> ApiError {
    match err {
        PkiError::InvalidInput(msg) => ApiError::BadRequest(msg),
        PkiError::Conflict(msg) => ApiError::Conflict(msg),
        PkiError::Crypto(msg) => {
            tracing::error!(error = %msg, "Vector native mTLS PKI operation failed");
            ApiError::InternalError("Certificate PKI operation failed".into())
        }
    }
}

/// Sanitize an ingest base URL for UI/API display (strip any credentials/query).
fn redact_node_url(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string().trim_end_matches('/').to_string()
        }
        Err(_) => raw.trim_end_matches('/').to_string(),
    }
}

fn build_internal_http_client() -> reqwest::Client {
    nanosiem_core::internal_tls_client::nanostore_client_builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_default()
}

// ============================================================================
// Wire / OpenAPI Types
// ============================================================================

/// Status of a single ingest node's Vector native (`:6000`) mTLS listener.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct VectorNativeNodeStatus {
    pub url: String,
    pub reachable: bool,
    pub enabled: bool,
    pub listen_addr: Option<String>,
    pub client_ca_count: usize,
    pub ui_client_ca_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregated Vector native (`:6000`) listener status returned by `GET /api/vector-native/status`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct VectorNativeStatusResponse {
    pub enabled: bool,
    pub listen_addr: Option<String>,
    /// Public listener CA certificate PEM (or server leaf PEM when self-signed) that Vector senders
    /// place in `tls.ca_file = "/etc/nano/ca.crt"`.
    pub server_ca_pem: Option<String>,
    pub server_not_after: Option<String>,
    pub client_ca_count: usize,
    pub ui_client_ca_count: usize,
    pub ingest_nodes_total: usize,
    pub ingest_nodes_enabled: usize,
    pub ingest_nodes_reachable: usize,
    pub nodes: Vec<VectorNativeNodeStatus>,
}

impl VectorNativeStatusResponse {
    pub fn empty() -> Self {
        Self {
            enabled: false,
            listen_addr: None,
            server_ca_pem: None,
            server_not_after: None,
            client_ca_count: 0,
            ui_client_ca_count: 0,
            ingest_nodes_total: 0,
            ingest_nodes_enabled: 0,
            ingest_nodes_reachable: 0,
            nodes: Vec::new(),
        }
    }
}

/// Result of pushing the active client CA bundle across configured `NANO_OCSF_INGEST_URLS`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct VectorMtlsSyncReport {
    pub active_certs: usize,
    pub total_nodes: usize,
    pub synced_nodes: usize,
    pub disabled_nodes: usize,
    pub failed_nodes: usize,
    pub errors: Vec<String>,
}

/// Public metadata for a single Vector native mTLS client certificate (NEVER includes any private key).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct VectorMtlsCertSummary {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub source_slug: Option<String>,
    pub leaf_cert_pem: String,
    pub serial_hex: String,
    pub fingerprint_sha256: String,
    pub mode: String,
    pub status: String,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub days_remaining: i64,
    pub expired: bool,
    pub expiring_soon: bool,
    pub renewed_count: i32,
    pub last_renewed_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_by_user_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// `GET /api/vector-native/certs`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct VectorMtlsCertListResponse {
    pub certs: Vec<VectorMtlsCertSummary>,
    pub active_count: usize,
    pub expiring_soon_count: usize,
    pub revoked_count: usize,
    pub listener: VectorNativeStatusResponse,
}

/// `POST /api/vector-native/certs`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateVectorMtlsCertRequest {
    /// Sender slug matching `^[a-z0-9][a-z0-9._-]{0,62}$`.
    pub name: String,
    /// Optional operator description (max 500 chars).
    #[serde(default)]
    pub description: Option<String>,
    /// Optional log source slug used to prefill the ready-to-paste `vector.toml` transform.
    #[serde(default)]
    pub source_slug: Option<String>,
    /// Leaf certificate lifetime in days (`1..=1095`, default `365`).
    #[serde(default)]
    pub validity_days: Option<u32>,
    /// Optional PEM-encoded PKCS#10 CSR (`<= 32 KiB`). When omitted, nano generates a fresh
    /// ECDSA P-256 keypair and returns `client_key_pem` once without storing it.
    #[serde(default)]
    pub csr_pem: Option<String>,
}

/// `POST /api/vector-native/certs/{id}/renew`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RenewVectorMtlsCertRequest {
    /// Renewed leaf certificate lifetime in days (`1..=1095`, default `365`).
    #[serde(default)]
    pub validity_days: Option<u32>,
    /// Optional new PEM-encoded PKCS#10 CSR (`<= 32 KiB`). When omitted, nano generates a fresh
    /// ECDSA P-256 keypair and returns `client_key_pem` once.
    #[serde(default)]
    pub csr_pem: Option<String>,
}

/// One-time response returned by `POST /api/vector-native/certs` and
/// `POST /api/vector-native/certs/{id}/renew`.
///
/// `client_key_pem` is returned ONCE when `mode == "generated"`, NEVER persisted, and NEVER logged.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct IssuedVectorMtlsCertResponse {
    pub cert: VectorMtlsCertSummary,
    /// Public listener CA PEM (for the sender's `ca.crt`), fetched live from ingest when enabled.
    pub server_ca_pem: Option<String>,
    /// Signed client leaf certificate PEM (for the sender's `<name>.crt`).
    pub client_cert_pem: String,
    /// One-time ECDSA P-256 client private key PEM (for `<name>.key`), `null` in CSR mode.
    pub client_key_pem: Option<String>,
    /// Public per-sender trust anchor PEM installed in nano's ingest `RootCertStore`.
    pub sender_ca_cert_pem: String,
    /// Ready-to-paste Vector v2 sink configuration snippet.
    pub vector_toml: String,
    /// Live hot-swap sync result across configured ingest nodes.
    pub sync: VectorMtlsSyncReport,
}

impl std::fmt::Debug for IssuedVectorMtlsCertResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedVectorMtlsCertResponse")
            .field("cert", &self.cert)
            .field("has_server_ca_pem", &self.server_ca_pem.is_some())
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "<redacted>"),
            )
            .field("sync", &self.sync)
            .finish()
    }
}

/// `POST /api/vector-native/certs/{id}/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevokedVectorMtlsCertResponse {
    pub cert: VectorMtlsCertSummary,
    pub sync: VectorMtlsSyncReport,
}

// ============================================================================
// Internal Ingest Node HTTP Client (Status + Client-CA Hot-Swap Fan-Out)
// ============================================================================

#[derive(Debug, Deserialize)]
struct IngestVectorNativeStatusWire {
    enabled: bool,
    listen_addr: Option<String>,
    server_ca_pem: Option<String>,
    server_not_after: Option<String>,
    #[serde(default)]
    client_ca_count: usize,
    #[serde(default)]
    ui_client_ca_count: usize,
}

#[derive(Debug, Serialize)]
struct IngestClientCaPushWire<'a> {
    client_ca_bundle_pem: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
}

/// Query `GET /internal/vector-native/status` across all configured ingest nodes in parallel.
pub async fn fetch_vector_native_status(
    http: &reqwest::Client,
    base_urls: &[String],
    internal_token: Option<&str>,
) -> VectorNativeStatusResponse {
    if base_urls.is_empty() {
        return VectorNativeStatusResponse::empty();
    }

    let token_clean = internal_token.map(str::trim).filter(|t| !t.is_empty());
    let per_node_results = join_all(base_urls.iter().map(|base| async move {
        let display_url = redact_node_url(base);
        let url = format!(
            "{}/internal/vector-native/status",
            base.trim_end_matches('/')
        );
        let mut req = http.get(&url).timeout(Duration::from_secs(5));
        if let Some(tok) = token_clean {
            req = req.header(nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER, tok);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                match resp.json::<IngestVectorNativeStatusWire>().await {
                    Ok(body) => (display_url, Ok(body)),
                    Err(err) => (display_url, Err(format!("invalid status payload: {err}"))),
                }
            }
            Ok(resp) => (display_url, Err(format!("HTTP {}", resp.status()))),
            Err(err) => (display_url, Err(err.to_string())),
        }
    }))
    .await;

    let mut nodes = Vec::with_capacity(base_urls.len());
    let mut enabled_any = false;
    let mut listen_addr = None;
    let mut server_ca_pem = None;
    let mut server_not_after = None;
    let mut client_ca_count = 0usize;
    let mut ui_client_ca_count = 0usize;
    let mut ingest_nodes_enabled = 0usize;
    let mut ingest_nodes_reachable = 0usize;

    for (display_url, result) in per_node_results {
        match result {
            Ok(body) => {
                ingest_nodes_reachable += 1;
                if body.enabled {
                    enabled_any = true;
                    ingest_nodes_enabled += 1;
                    if listen_addr.is_none() {
                        listen_addr = body.listen_addr.clone();
                    }
                    // Strictly use `server_ca_pem` from ingest (sibling `server-ca.crt`,
                    // fullchain CA, or self-signed server cert) — NEVER fall back to a bare
                    // CA-signed leaf cert, which OpenSSL rejects as a trust anchor.
                    if server_ca_pem.is_none() {
                        server_ca_pem = body.server_ca_pem.clone();
                    }
                    if server_not_after.is_none() {
                        server_not_after = body.server_not_after.clone();
                    }
                    client_ca_count = client_ca_count.max(body.client_ca_count);
                    ui_client_ca_count = ui_client_ca_count.max(body.ui_client_ca_count);
                }
                nodes.push(VectorNativeNodeStatus {
                    url: display_url,
                    reachable: true,
                    enabled: body.enabled,
                    listen_addr: body.listen_addr,
                    client_ca_count: body.client_ca_count,
                    ui_client_ca_count: body.ui_client_ca_count,
                    error: None,
                });
            }
            Err(err_msg) => {
                nodes.push(VectorNativeNodeStatus {
                    url: display_url,
                    reachable: false,
                    enabled: false,
                    listen_addr: None,
                    client_ca_count: 0,
                    ui_client_ca_count: 0,
                    error: Some(err_msg),
                });
            }
        }
    }

    VectorNativeStatusResponse {
        enabled: enabled_any,
        listen_addr,
        server_ca_pem,
        server_not_after,
        client_ca_count,
        ui_client_ca_count,
        ingest_nodes_total: base_urls.len(),
        ingest_nodes_enabled,
        ingest_nodes_reachable,
        nodes,
    }
}

#[derive(Debug, Deserialize)]
struct IngestClientCaPushResponseWire {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    stale_ignored: bool,
    #[serde(default)]
    applied_generation: u64,
}

/// Push an assembled active client CA PEM bundle to every configured ingest node in parallel via
/// `POST {base_url}/internal/vector-native/client-ca`.
///
/// Inspects each node's JSON response so `stale_ignored: true` (for example after a PostgreSQL
/// backup restore whose generation fell behind an ingest node's persisted overlay) is surfaced as
/// a sync failure rather than falsely counted as synced.
pub async fn push_client_ca_bundle_to_nanostore(
    http: &reqwest::Client,
    base_urls: &[String],
    internal_token: Option<&str>,
    active_certs: usize,
    bundle_pem: &str,
    generation: Option<u64>,
) -> VectorMtlsSyncReport {
    push_client_ca_bundle_detailed(
        http,
        base_urls,
        internal_token,
        active_certs,
        bundle_pem,
        generation,
    )
    .await
    .0
}

async fn push_client_ca_bundle_detailed(
    http: &reqwest::Client,
    base_urls: &[String],
    internal_token: Option<&str>,
    active_certs: usize,
    bundle_pem: &str,
    generation: Option<u64>,
) -> (VectorMtlsSyncReport, Option<u64>) {
    enum PushOutcome {
        Synced,
        Disabled,
        StaleIgnored {
            applied_generation: u64,
            detail: String,
        },
        Failed(String),
    }

    let token_clean = internal_token.map(str::trim).filter(|t| !t.is_empty());
    let outcomes = join_all(base_urls.iter().map(|base| async move {
        let display_url = redact_node_url(base);
        let url = format!(
            "{}/internal/vector-native/client-ca",
            base.trim_end_matches('/')
        );
        let payload = IngestClientCaPushWire {
            client_ca_bundle_pem: bundle_pem,
            generation,
        };
        let mut req = http
            .post(&url)
            .timeout(Duration::from_secs(5))
            .json(&payload);
        if let Some(tok) = token_clean {
            req = req.header(nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER, tok);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                match resp.json::<IngestClientCaPushResponseWire>().await {
                    Ok(body) if body.stale_ignored => PushOutcome::StaleIgnored {
                        applied_generation: body.applied_generation,
                        detail: format!(
                            "{display_url}: generation regression or conflict (node at {}, pushed {})",
                            body.applied_generation,
                            generation.unwrap_or(0)
                        ),
                    },
                    Ok(body) if body.ok => PushOutcome::Synced,
                    Ok(_) => PushOutcome::Failed(format!(
                        "{display_url}: ingest reported ok=false for client CA update"
                    )),
                    Err(err) => PushOutcome::Failed(format!(
                        "{display_url}: invalid client CA update response: {err}"
                    )),
                }
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                // Node has Vector native (:6000) disabled — treat distinctly from transient failures.
                PushOutcome::Disabled
            }
            Ok(resp) => {
                let status = resp.status();
                let detail = resp.text().await.unwrap_or_default();
                let snippet: String = detail.chars().take(160).collect();
                PushOutcome::Failed(
                    format!("{display_url}: HTTP {status} {snippet}")
                        .trim()
                        .to_string(),
                )
            }
            Err(err) => PushOutcome::Failed(format!("{display_url}: {err}")),
        }
    }))
    .await;

    let mut synced_nodes = 0usize;
    let mut disabled_nodes = 0usize;
    let mut failed_nodes = 0usize;
    let mut errors = Vec::new();
    let mut max_stale_node_gen: Option<u64> = None;
    for outcome in outcomes {
        match outcome {
            PushOutcome::Synced => synced_nodes += 1,
            PushOutcome::Disabled => disabled_nodes += 1,
            PushOutcome::StaleIgnored {
                applied_generation,
                detail,
            } => {
                failed_nodes += 1;
                errors.push(detail);
                max_stale_node_gen = Some(
                    max_stale_node_gen
                        .map(|prev| prev.max(applied_generation))
                        .unwrap_or(applied_generation),
                );
            }
            PushOutcome::Failed(msg) => {
                failed_nodes += 1;
                errors.push(msg);
            }
        }
    }

    (
        VectorMtlsSyncReport {
            active_certs,
            total_nodes: base_urls.len(),
            synced_nodes,
            disabled_nodes,
            failed_nodes,
            errors,
        },
        max_stale_node_gen,
    )
}

fn sync_error_report(err: String) -> VectorMtlsSyncReport {
    let total_nodes = nano_feeds::resolve_nano_ocsf_base_urls().len();
    VectorMtlsSyncReport {
        active_certs: 0,
        total_nodes,
        synced_nodes: 0,
        disabled_nodes: 0,
        failed_nodes: total_nodes.max(1),
        errors: vec![err],
    }
}

/// Load a consistent `(generation, active_cas)` snapshot from PostgreSQL (`REPEATABLE READ`) and
/// fan the assembled client CA bundle out in parallel to every configured `NANO_OCSF_INGEST_URLS`
/// node.
///
/// If any ingest node reports `stale_ignored: true` (either due to a concurrent API replica race
/// or because PostgreSQL was restored from backup with a lower generation than the ingest node's
/// persisted overlay), this function re-reads PostgreSQL and, if PostgreSQL actually regressed or
/// diverged, atomically fast-forwards `vector_native_ca_generation` past the node's highest
/// reported generation (`GREATEST(gen, node_max) + 1`) and retries once so revocations self-heal
/// automatically instead of silently failing open.
///
/// Exposed publicly for the leader startup/periodic reconciliation loop (`state/lifecycle.rs`) so
/// newly started or scaled `nano-spool` pods automatically receive the active client CA bundle.
async fn sync_vector_mtls_cas_to_nanostore_inner(
    state: &AppState,
    notify_pg: bool,
) -> Result<VectorMtlsSyncReport, String> {
    if notify_pg {
        nanosiem_core::nanostore_control_plane::notify_control_plane(
            &state.pool,
            nanosiem_core::nanostore_control_plane::DOMAIN_VECTOR_MTLS,
        )
        .await;
    }
    let base_urls =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool).await;
    let _guard = ca_sync_lock().lock().await;
    let (generation, active_cas) = load_active_ca_snapshot(&state.pool)
        .await
        .map_err(|e| format!("reading active Vector mTLS client CAs: {e}"))?;
    let active_certs = active_cas.len();
    if base_urls.is_empty() {
        return Ok(VectorMtlsSyncReport {
            active_certs,
            total_nodes: 0,
            synced_nodes: 0,
            disabled_nodes: 0,
            failed_nodes: 0,
            errors: Vec::new(),
        });
    }
    let bundle_pem = assemble_active_ca_bundle(&active_cas);
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = build_internal_http_client();
    let (report, stale_node_gen) = push_client_ca_bundle_detailed(
        &http,
        &base_urls,
        token.as_deref(),
        active_certs,
        &bundle_pem,
        Some(generation),
    )
    .await;

    let Some(mut observed_node_gen) = stale_node_gen else {
        return Ok(report);
    };

    // Distinguish a benign concurrent API-replica race from a PostgreSQL generation regression
    // (e.g. PG backup restore while ingest kept its persisted overlay).
    let (fresh_gen, fresh_cas) = load_active_ca_snapshot(&state.pool)
        .await
        .map_err(|e| format!("re-reading active Vector mTLS client CAs: {e}"))?;
    if fresh_gen > generation && fresh_gen >= observed_node_gen {
        let fresh_bundle = assemble_active_ca_bundle(&fresh_cas);
        let (retry_report, retry_stale) = push_client_ca_bundle_detailed(
            &http,
            &base_urls,
            token.as_deref(),
            fresh_cas.len(),
            &fresh_bundle,
            Some(fresh_gen),
        )
        .await;
        match retry_stale {
            None => return Ok(retry_report),
            Some(higher_node_gen) => {
                observed_node_gen = observed_node_gen.max(higher_node_gen);
            }
        }
    }

    // PostgreSQL's generation regressed behind or diverged from an ingest node's persisted
    // `# nano-generation` counter. Atomically advance `vector_native_ca_generation` past
    // `observed_node_gen` under its row lock and push a fresh REPEATABLE READ snapshot once so
    // revocations take effect immediately.
    tracing::warn!(
        pg_generation = fresh_gen,
        ingest_node_generation = observed_node_gen,
        "Vector mTLS CA generation regressed behind ingest node; fast-forwarding PostgreSQL counter to self-heal"
    );
    fast_forward_ca_generation(&state.pool, observed_node_gen)
        .await
        .map_err(|e| format!("fast-forwarding vector_native_ca_generation: {e}"))?;
    let (healed_gen, healed_cas) = load_active_ca_snapshot(&state.pool)
        .await
        .map_err(|e| format!("reading healed Vector mTLS client CA snapshot: {e}"))?;
    let healed_bundle = assemble_active_ca_bundle(&healed_cas);
    let (healed_report, _) = push_client_ca_bundle_detailed(
        &http,
        &base_urls,
        token.as_deref(),
        healed_cas.len(),
        &healed_bundle,
        Some(healed_gen),
    )
    .await;
    Ok(healed_report)
}

/// Periodic / startup leader reconcile (skips redundant `pg_notify` on no-op 30s ticks).
pub async fn sync_vector_mtls_cas_to_nanostore(
    state: &AppState,
) -> Result<VectorMtlsSyncReport, String> {
    sync_vector_mtls_cas_to_nanostore_inner(state, false).await
}

/// Mutating-handler sync that immediately wakes all HPA ingest pods via `pg_notify` + direct push.
async fn sync_vector_mtls_cas_to_nanostore_and_notify(
    state: &AppState,
) -> Result<VectorMtlsSyncReport, String> {
    sync_vector_mtls_cas_to_nanostore_inner(state, true).await
}

fn sync_error_report_for_count(err: String, total_nodes: usize) -> VectorMtlsSyncReport {
    VectorMtlsSyncReport {
        active_certs: 0,
        total_nodes,
        synced_nodes: 0,
        disabled_nodes: 0,
        failed_nodes: total_nodes.max(1),
        errors: vec![err],
    }
}

// ============================================================================
// Database Queries (NEVER select or return `ca_key_enc` in list/summary paths)
// ============================================================================

/// Increment the single-row `vector_native_ca_generation` counter inside a write transaction.
/// Taking the row lock first establishes a global lock order (`vector_native_ca_generation` ->
/// `vector_native_client_certs`) so concurrent mint/renew/revoke calls across multiple API replicas
/// serialize cleanly without deadlock and commit in strict generation order.
async fn bump_ca_generation(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO vector_native_ca_generation (id, gen) VALUES (TRUE, 1) \
         ON CONFLICT (id) DO UPDATE SET gen = vector_native_ca_generation.gen + 1 \
         RETURNING gen",
    )
    .fetch_one(&mut **tx)
    .await
}

/// Atomically advance `vector_native_ca_generation` strictly past `floor_gen` (`GREATEST(gen, floor) + 1`)
/// under the single-row lock so a PostgreSQL backup restore self-heals against ingest nodes whose
/// persisted overlay holds a higher generation.
async fn fast_forward_ca_generation(pool: &PgPool, floor_gen: u64) -> Result<u64, sqlx::Error> {
    let floor_i64 = i64::try_from(floor_gen).unwrap_or(i64::MAX.saturating_sub(1));
    let next_gen = sqlx::query_scalar::<_, i64>(
        "INSERT INTO vector_native_ca_generation (id, gen) VALUES (TRUE, $1 + 1) \
         ON CONFLICT (id) DO UPDATE \
         SET gen = GREATEST(vector_native_ca_generation.gen, $1) + 1 \
         RETURNING gen",
    )
    .bind(floor_i64)
    .fetch_one(pool)
    .await?;
    Ok(u64::try_from(next_gen).unwrap_or(0))
}

async fn load_active_ca_snapshot(pool: &PgPool) -> Result<(u64, Vec<String>), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let gen_val: i64 = sqlx::query_scalar(
        "SELECT COALESCE((SELECT gen FROM vector_native_ca_generation WHERE id = TRUE), 0)::BIGINT",
    )
    .fetch_one(&mut *tx)
    .await?;
    let active_cas: Vec<String> = sqlx::query_scalar(
        "SELECT ca_cert_pem FROM vector_native_client_certs WHERE status = 'active' ORDER BY created_at ASC, id ASC",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((u64::try_from(gen_val).unwrap_or(0), active_cas))
}

fn row_to_summary(row: &sqlx::postgres::PgRow, now: DateTime<Utc>) -> Result<VectorMtlsCertSummary, sqlx::Error> {
    let status: String = row.try_get("status")?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
    let expired = expires_at <= now;
    let days_remaining = (expires_at - now).num_days();
    let expiring_soon = status == "active" && !expired && days_remaining <= EXPIRING_SOON_DAYS;

    Ok(VectorMtlsCertSummary {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        source_slug: row.try_get("source_slug")?,
        leaf_cert_pem: row.try_get("leaf_cert_pem")?,
        serial_hex: row.try_get("serial_hex")?,
        fingerprint_sha256: row.try_get("fingerprint_sha256")?,
        mode: row.try_get("mode")?,
        status,
        not_before: row.try_get("not_before")?,
        expires_at,
        days_remaining,
        expired,
        expiring_soon,
        renewed_count: row.try_get("renewed_count")?,
        last_renewed_at: row.try_get("last_renewed_at")?,
        revoked_at: row.try_get("revoked_at")?,
        created_by_user_id: row.try_get("created_by_user_id")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505")
    )
}

async fn emit_durable_audit(
    state: &AppState,
    auth: &AuthContext,
    client: &ClientContext,
    action: &str,
    id: Option<Uuid>,
    name: Option<String>,
    details: serde_json::Value,
) {
    state
        .emit_audit_durable(
            AuditEvent::builder(AuditSource::Settings, action)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("vector_native_client_cert", id, name)
                .details(details)
                .client_context(client)
                .build(),
        )
        .await;
}

fn resolve_public_hostname(state: &AppState, headers: &HeaderMap) -> String {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let req_origin = RequestOrigin {
        host: header("host"),
        forwarded_host: header("x-forwarded-host"),
        forwarded_proto: header("x-forwarded-proto"),
    };
    derive_ingest_endpoint(
        &IngestEndpointConfig::from_env(),
        &req_origin,
        state.ingest_token_service.delivery(),
    )
    .hostname
}

// ============================================================================
// Axum Handlers
// ============================================================================

/// Get live Vector native (`:6000`) mTLS listener status across configured ingest nodes.
#[utoipa::path(
    get,
    path = "/api/vector-native/status",
    tag = "vector_native",
    responses(
        (status = 200, description = "Vector native mTLS listener status", body = VectorNativeStatusResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_vector_native_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<VectorNativeStatusResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let base_urls =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool).await;
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = build_internal_http_client();
    let status = fetch_vector_native_status(&http, &base_urls, token.as_deref()).await;
    Ok(Json(status))
}

/// List all Vector native (`:6000`) mTLS client certificates (metadata + public leaf PEM only).
#[utoipa::path(
    get,
    path = "/api/vector-native/certs",
    tag = "vector_native",
    responses(
        (status = 200, description = "Vector native mTLS client certificates (never contains private keys)", body = VectorMtlsCertListResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_vector_native_certs(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<VectorMtlsCertListResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let rows = sqlx::query(
        "SELECT id, name, description, source_slug, leaf_cert_pem, serial_hex, fingerprint_sha256, \
                mode, status, not_before, expires_at, renewed_count, last_renewed_at, revoked_at, \
                created_by_user_id, created_at, updated_at \
         FROM vector_native_client_certs \
         ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, created_at DESC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "Failed listing vector_native_client_certs");
        ApiError::InternalError("Failed to list Vector native mTLS certificates".into())
    })?;

    let now = Utc::now();
    let mut certs = Vec::with_capacity(rows.len());
    let mut active_count = 0usize;
    let mut expiring_soon_count = 0usize;
    let mut revoked_count = 0usize;
    for row in &rows {
        let item = row_to_summary(row, now).map_err(|e| {
            tracing::error!(error = %e, "Failed decoding vector_native_client_certs row");
            ApiError::InternalError("Failed to decode Vector native mTLS certificate row".into())
        })?;
        if item.status == "active" {
            active_count += 1;
            if item.expiring_soon {
                expiring_soon_count += 1;
            }
        } else if item.status == "revoked" {
            revoked_count += 1;
        }
        certs.push(item);
    }

    let base_urls =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool).await;
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = build_internal_http_client();
    let listener = fetch_vector_native_status(&http, &base_urls, token.as_deref()).await;

    Ok(Json(VectorMtlsCertListResponse {
        certs,
        active_count,
        expiring_soon_count,
        revoked_count,
        listener,
    }))
}

/// Mint a new per-sender ECDSA P-256 CA and client certificate (generated keypair or CSR),
/// encrypt the sender CA key at rest, and hot-swap the active client CA bundle onto all ingest nodes.
#[utoipa::path(
    post,
    path = "/api/vector-native/certs",
    tag = "vector_native",
    request_body = CreateVectorMtlsCertRequest,
    responses(
        (status = 201, description = "Minted; client_key_pem is returned once when mode=generated and never stored", body = IssuedVectorMtlsCertResponse),
        (status = 400, description = "Invalid sender name, validity_days, source_slug, or CSR"),
        (status = 403, description = "Forbidden (admins only)"),
        (status = 409, description = "A certificate with this sender name already exists"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn create_vector_native_cert(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    headers: HeaderMap,
    Json(req): Json<CreateVectorMtlsCertRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let name = validate_sender_name(&req.name).map_err(pki_error_to_api)?;
    let description = validate_description(req.description.as_deref()).map_err(pki_error_to_api)?;
    let source_slug = validate_source_slug(req.source_slug.as_deref()).map_err(pki_error_to_api)?;
    let validity_days = validate_validity_days(req.validity_days).map_err(pki_error_to_api)?;
    let csr_pem = req.csr_pem;

    // Fast-fail duplicate name check before CPU-bound key generation.
    if let Some(existing_status) = sqlx::query_scalar::<_, String>(
        "SELECT status FROM vector_native_client_certs WHERE name = $1",
    )
    .bind(&name)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "Failed checking duplicate Vector mTLS sender name");
        ApiError::InternalError("Certificate storage unavailable".into())
    })? {
        let msg = if existing_status == "revoked" {
            format!(
                "A revoked Vector mTLS certificate named '{name}' already exists; choose a new sender name (for example '{name}-v2')"
            )
        } else {
            format!(
                "An active Vector mTLS certificate named '{name}' already exists; renew it or revoke it first"
            )
        };
        return Err(ApiError::Conflict(msg));
    }

    let now = Utc::now();
    let mint_name = name.clone();
    let minted = tokio::task::spawn_blocking(move || {
        mint_sender_cert(&mint_name, validity_days, csr_pem.as_deref(), now)
    })
    .await
    .map_err(|_| ApiError::InternalError("Certificate generation worker failed".into()))?
    .map_err(pki_error_to_api)?;

    let ca_key_enc = seal_ca_key(&minted.ca_key_pem).map_err(pki_error_to_api)?;

    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, sender = %name, "Failed opening transaction for vector_native_client_certs insert");
        ApiError::InternalError("Certificate storage unavailable".into())
    })?;
    let _gen = bump_ca_generation(&mut tx).await.map_err(|e| {
        tracing::error!(error = %e, sender = %name, "Failed advancing vector_native_ca_generation");
        ApiError::InternalError("Failed to advance Vector native CA generation".into())
    })?;

    let inserted = sqlx::query(
        "INSERT INTO vector_native_client_certs \
            (name, description, source_slug, ca_cert_pem, ca_key_enc, leaf_cert_pem, \
             serial_hex, fingerprint_sha256, mode, status, not_before, expires_at, created_by_user_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', $10, $11, $12) \
         RETURNING id, name, description, source_slug, leaf_cert_pem, serial_hex, fingerprint_sha256, \
                   mode, status, not_before, expires_at, renewed_count, last_renewed_at, revoked_at, \
                   created_by_user_id, created_at, updated_at",
    )
    .bind(&name)
    .bind(&description)
    .bind(&source_slug)
    .bind(&minted.ca_cert_pem)
    .bind(&ca_key_enc)
    .bind(&minted.leaf_cert_pem)
    .bind(&minted.serial_hex)
    .bind(&minted.fingerprint_sha256)
    .bind(minted.mode.as_str())
    .bind(minted.not_before)
    .bind(minted.expires_at)
    .bind(auth.user_id())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            ApiError::Conflict(format!(
                "A Vector mTLS certificate named '{name}' already exists"
            ))
        } else {
            tracing::error!(error = %e, sender = %name, "Failed inserting vector_native_client_certs row");
            ApiError::InternalError("Failed to persist Vector native mTLS certificate".into())
        }
    })?;

    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, sender = %name, "Failed committing vector_native_client_certs insert");
        ApiError::InternalError("Failed to commit Vector native mTLS certificate".into())
    })?;

    let summary = row_to_summary(&inserted, Utc::now()).map_err(|e| {
        tracing::error!(error = %e, "Failed decoding inserted vector_native_client_certs row");
        ApiError::InternalError("Failed to decode minted certificate".into())
    })?;

    emit_durable_audit(
        &state,
        &auth,
        &client,
        VECTOR_MTLS_CERT_CREATED,
        Some(summary.id),
        Some(summary.name.clone()),
        serde_json::json!({
            "mode": summary.mode,
            "serial_hex": summary.serial_hex,
            "fingerprint_sha256": summary.fingerprint_sha256,
            "expires_at": summary.expires_at,
            "source_slug": summary.source_slug,
        }),
    )
    .await;

    let sync = match sync_vector_mtls_cas_to_nanostore_and_notify(&state).await {
        Ok(rep) => rep,
        Err(err) => {
            tracing::warn!(error = %err, cert_id = %summary.id, "Failed hot-swapping minted Vector mTLS CA to ingest nodes");
            let total = nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool)
                .await
                .len();
            sync_error_report_for_count(err, total)
        }
    };

    let base_urls =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool).await;
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = build_internal_http_client();
    let status = fetch_vector_native_status(&http, &base_urls, token.as_deref()).await;

    let hostname = resolve_public_hostname(&state, &headers);
    let port = parse_listen_port(status.listen_addr.as_deref());
    let vector_toml = build_vector_toml(&hostname, port, &summary.name, summary.source_slug.as_deref());

    let client_key_pem = minted.client_key_pem.as_ref().map(|z| z.as_str().to_owned());
    let body = IssuedVectorMtlsCertResponse {
        cert: summary,
        server_ca_pem: status.server_ca_pem,
        client_cert_pem: minted.leaf_cert_pem,
        client_key_pem,
        sender_ca_cert_pem: minted.ca_cert_pem,
        vector_toml,
        sync,
    };

    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// Renew an active sender's client certificate under the SAME per-sender CA (zero-downtime rollover;
/// previous leaf stays valid until expiry — use `/revoke` instead if a key was compromised).
#[utoipa::path(
    post,
    path = "/api/vector-native/certs/{id}/renew",
    tag = "vector_native",
    params(("id" = Uuid, Path, description = "Vector native client certificate ID")),
    request_body(content = Option<RenewVectorMtlsCertRequest>, description = "Optional validity_days and/or CSR PEM"),
    responses(
        (status = 200, description = "Renewed under the same sender CA (previous leaf stays valid until expiry; revoke instead if key was compromised); client_key_pem returned once when mode=generated", body = IssuedVectorMtlsCertResponse),
        (status = 400, description = "Invalid validity_days or CSR"),
        (status = 403, description = "Forbidden (admins only)"),
        (status = 404, description = "Certificate not found"),
        (status = 409, description = "Certificate is revoked or its per-sender CA has expired"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn renew_vector_native_cert(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<RenewVectorMtlsCertRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let validity_days = validate_validity_days(req.validity_days).map_err(pki_error_to_api)?;
    let csr_pem = req.csr_pem;

    let row = sqlx::query(
        "SELECT id, name, source_slug, ca_cert_pem, ca_key_enc, status \
         FROM vector_native_client_certs WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, %id, "Failed loading vector_native_client_certs row for renewal");
        ApiError::InternalError("Certificate storage unavailable".into())
    })?
    .ok_or_else(|| ApiError::NotFound("Vector native client certificate not found".into()))?;

    let status_str: String = row.try_get("status").map_err(|_| {
        ApiError::InternalError("Failed decoding certificate status".into())
    })?;
    if status_str != "active" {
        return Err(ApiError::Conflict(
            "Revoked certificates cannot be renewed; mint a new sender certificate instead".into(),
        ));
    }

    let name: String = row.try_get("name").map_err(|_| {
        ApiError::InternalError("Failed decoding certificate name".into())
    })?;
    let ca_cert_pem: String = row.try_get("ca_cert_pem").map_err(|_| {
        ApiError::InternalError("Failed decoding sender CA certificate".into())
    })?;
    let ca_key_enc: Vec<u8> = row.try_get("ca_key_enc").map_err(|_| {
        ApiError::InternalError("Failed decoding encrypted sender CA key".into())
    })?;

    let ca_key_pem = open_ca_key(&ca_key_enc).map_err(pki_error_to_api)?;
    let now = Utc::now();
    let renew_name = name.clone();
    let renew_ca_cert = ca_cert_pem.clone();
    let renewed = tokio::task::spawn_blocking(move || {
        renew_sender_cert(
            &renew_name,
            &renew_ca_cert,
            &ca_key_pem,
            validity_days,
            csr_pem.as_deref(),
            now,
        )
    })
    .await
    .map_err(|_| ApiError::InternalError("Certificate renewal worker failed".into()))?
    .map_err(pki_error_to_api)?;

    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, %id, "Failed opening transaction for vector_native_client_certs renewal");
        ApiError::InternalError("Certificate storage unavailable".into())
    })?;
    let _gen = bump_ca_generation(&mut tx).await.map_err(|e| {
        tracing::error!(error = %e, %id, "Failed advancing vector_native_ca_generation on renewal");
        ApiError::InternalError("Failed to advance Vector native CA generation".into())
    })?;

    let updated = sqlx::query(
        "UPDATE vector_native_client_certs \
         SET leaf_cert_pem = $2, \
             serial_hex = $3, \
             fingerprint_sha256 = $4, \
             mode = $5, \
             not_before = $6, \
             expires_at = $7, \
             renewed_count = renewed_count + 1, \
             last_renewed_at = now(), \
             updated_at = now() \
         WHERE id = $1 AND status = 'active' \
         RETURNING id, name, description, source_slug, leaf_cert_pem, serial_hex, fingerprint_sha256, \
                   mode, status, not_before, expires_at, renewed_count, last_renewed_at, revoked_at, \
                   created_by_user_id, created_at, updated_at",
    )
    .bind(id)
    .bind(&renewed.leaf_cert_pem)
    .bind(&renewed.serial_hex)
    .bind(&renewed.fingerprint_sha256)
    .bind(renewed.mode.as_str())
    .bind(renewed.not_before)
    .bind(renewed.expires_at)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, %id, "Failed updating renewed vector_native_client_certs row");
        ApiError::InternalError("Failed to save renewed certificate".into())
    })?
    .ok_or_else(|| {
        ApiError::Conflict("Certificate was revoked concurrently and could not be renewed".into())
    })?;

    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, %id, "Failed committing vector_native_client_certs renewal");
        ApiError::InternalError("Failed to commit renewed certificate".into())
    })?;

    let summary = row_to_summary(&updated, Utc::now()).map_err(|e| {
        tracing::error!(error = %e, "Failed decoding renewed certificate row");
        ApiError::InternalError("Failed to decode renewed certificate".into())
    })?;

    emit_durable_audit(
        &state,
        &auth,
        &client,
        VECTOR_MTLS_CERT_RENEWED,
        Some(summary.id),
        Some(summary.name.clone()),
        serde_json::json!({
            "mode": summary.mode,
            "serial_hex": summary.serial_hex,
            "fingerprint_sha256": summary.fingerprint_sha256,
            "expires_at": summary.expires_at,
            "renewed_count": summary.renewed_count,
        }),
    )
    .await;

    let sync = match sync_vector_mtls_cas_to_nanostore_and_notify(&state).await {
        Ok(rep) => rep,
        Err(err) => {
            tracing::warn!(error = %err, cert_id = %summary.id, "Failed syncing active Vector mTLS CAs after renewal");
            let total = nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool)
                .await
                .len();
            sync_error_report_for_count(err, total)
        }
    };

    let base_urls =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool).await;
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = build_internal_http_client();
    let status = fetch_vector_native_status(&http, &base_urls, token.as_deref()).await;

    let hostname = resolve_public_hostname(&state, &headers);
    let port = parse_listen_port(status.listen_addr.as_deref());
    let vector_toml = build_vector_toml(&hostname, port, &summary.name, summary.source_slug.as_deref());

    let client_key_pem = renewed.client_key_pem.as_ref().map(|z| z.as_str().to_owned());
    let body = IssuedVectorMtlsCertResponse {
        cert: summary,
        server_ca_pem: status.server_ca_pem,
        client_cert_pem: renewed.leaf_cert_pem,
        client_key_pem,
        sender_ca_cert_pem: ca_cert_pem,
        vector_toml,
        sync,
    };

    let mut response = (StatusCode::OK, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// Revoke a sender's certificate and immediately remove its per-sender CA from all configured
/// ingest nodes. Note: `NANO_OCSF_INGEST_URLS` must list per-pod/per-node endpoints (not a
/// load-balanced Service VIP) for deterministic cluster-wide revocation coverage.
#[utoipa::path(
    post,
    path = "/api/vector-native/certs/{id}/revoke",
    tag = "vector_native",
    params(("id" = Uuid, Path, description = "Vector native client certificate ID")),
    responses(
        (status = 200, description = "Revoked and active CA bundle pushed to all per-node NANO_OCSF_INGEST_URLS endpoints (requires per-pod URLs rather than a load-balanced VIP for cluster-wide revocation coverage)", body = RevokedVectorMtlsCertResponse),
        (status = 403, description = "Forbidden (admins only)"),
        (status = 404, description = "Certificate not found"),
        (status = 409, description = "Certificate is already revoked"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn revoke_vector_native_cert(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<RevokedVectorMtlsCertResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let existing_status = sqlx::query_scalar::<_, String>(
        "SELECT status FROM vector_native_client_certs WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, %id, "Failed querying vector_native_client_certs for revoke");
        ApiError::InternalError("Certificate storage unavailable".into())
    })?
    .ok_or_else(|| ApiError::NotFound("Vector native client certificate not found".into()))?;

    if existing_status == "revoked" {
        return Err(ApiError::Conflict(
            "Vector native client certificate is already revoked".into(),
        ));
    }

    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, %id, "Failed opening transaction for vector_native_client_certs revoke");
        ApiError::InternalError("Certificate storage unavailable".into())
    })?;
    let _gen = bump_ca_generation(&mut tx).await.map_err(|e| {
        tracing::error!(error = %e, %id, "Failed advancing vector_native_ca_generation on revoke");
        ApiError::InternalError("Failed to advance Vector native CA generation".into())
    })?;

    let updated = sqlx::query(
        "UPDATE vector_native_client_certs \
         SET status = 'revoked', revoked_at = now(), updated_at = now() \
         WHERE id = $1 AND status = 'active' \
         RETURNING id, name, description, source_slug, leaf_cert_pem, serial_hex, fingerprint_sha256, \
                   mode, status, not_before, expires_at, renewed_count, last_renewed_at, revoked_at, \
                   created_by_user_id, created_at, updated_at",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, %id, "Failed revoking vector_native_client_certs row");
        ApiError::InternalError("Failed to revoke Vector native client certificate".into())
    })?
    .ok_or_else(|| {
        ApiError::Conflict("Vector native client certificate is already revoked".into())
    })?;

    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, %id, "Failed committing vector_native_client_certs revoke");
        ApiError::InternalError("Failed to commit certificate revocation".into())
    })?;

    let summary = row_to_summary(&updated, Utc::now()).map_err(|e| {
        tracing::error!(error = %e, "Failed decoding revoked certificate row");
        ApiError::InternalError("Failed to decode revoked certificate".into())
    })?;

    emit_durable_audit(
        &state,
        &auth,
        &client,
        VECTOR_MTLS_CERT_REVOKED,
        Some(summary.id),
        Some(summary.name.clone()),
        serde_json::json!({
            "serial_hex": summary.serial_hex,
            "fingerprint_sha256": summary.fingerprint_sha256,
        }),
    )
    .await;

    let sync = match sync_vector_mtls_cas_to_nanostore_and_notify(&state).await {
        Ok(rep) => rep,
        Err(err) => {
            tracing::warn!(error = %err, cert_id = %summary.id, "Failed pushing post-revoke Vector mTLS CA bundle to ingest nodes");
            let total = nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool)
                .await
                .len();
            sync_error_report_for_count(err, total)
        }
    };

    Ok(Json(RevokedVectorMtlsCertResponse {
        cert: summary,
        sync,
    }))
}

/// Push all active per-sender client CA anchors from PostgreSQL to every configured ingest node.
/// Note: `NANO_OCSF_INGEST_URLS` must list per-pod/per-node endpoints (not a load-balanced VIP)
/// so every ingest pod receives the active client CA bundle deterministically.
#[utoipa::path(
    post,
    path = "/api/vector-native/sync",
    tag = "vector_native",
    responses(
        (status = 200, description = "Sync report across configured per-node NANO_OCSF_INGEST_URLS endpoints (requires per-pod URLs rather than a load-balanced VIP for cluster-wide fan-out)", body = VectorMtlsSyncReport),
        (status = 403, description = "Forbidden (admins only)"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn sync_vector_native_certs(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
) -> Result<Json<VectorMtlsSyncReport>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let report = sync_vector_mtls_cas_to_nanostore_and_notify(&state)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Vector mTLS CA sync failed");
            ApiError::InternalError(e)
        })?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, VECTOR_MTLS_CA_SYNCED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("vector_native_client_ca", None, None)
            .details(serde_json::json!({
                "active_certs": report.active_certs,
                "total_nodes": report.total_nodes,
                "synced_nodes": report.synced_nodes,
                "disabled_nodes": report.disabled_nodes,
                "failed_nodes": report.failed_nodes,
            }))
            .client_context(&client)
            .build(),
    );

    Ok(Json(report))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        get_vector_native_status,
        list_vector_native_certs,
        create_vector_native_cert,
        renew_vector_native_cert,
        revoke_vector_native_cert,
        sync_vector_native_certs,
    ),
    components(schemas(
        VectorNativeNodeStatus,
        VectorNativeStatusResponse,
        VectorMtlsSyncReport,
        VectorMtlsCertSummary,
        VectorMtlsCertListResponse,
        CreateVectorMtlsCertRequest,
        RenewVectorMtlsCertRequest,
        IssuedVectorMtlsCertResponse,
        RevokedVectorMtlsCertResponse,
    )),
    tags((name = "vector_native", description = "Vector native (:6000) mutual-TLS client certificate lifecycle"))
)]
pub struct VectorMtlsApiDoc;

#[cfg(test)]
mod tests;

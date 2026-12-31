// SPDX-License-Identifier: AGPL-3.0-or-later

//! Live NanoStore bridge for Nano Pipe & Log Source publish / deploy / undeploy / revert /
//! delete / deploy-all / startup reconciliation (`state.nano_ocsf.is_some()` / zero-Vector mode).
//!
//! When NanoSIEM runs in NanoStore mode, editing and publishing/deploying/undeploying/reverting
//! a Pipeline or Log Source compiles `# nano-pipe-v2` plans via [`lower_pipeline_to_vrl`] and
//! fans out the compiled VRL directly to every configured `nano-spool` ingest node over
//! `/internal/parsers/pipeline/*` — without staging Vector `.toml` files or calling `reload_vector`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::stream::{self, StreamExt as _};
use nano_spool::ingest::pipeline_control::{
    sha256_hex, PipelinePromoteRequest, PipelineStatusItem, PipelineStatusResponse,
    MAX_PIPELINE_VRL_BYTES,
};
use nano_spool::ingest::registry::is_privileged_internal_source_type;
use nanosiem_core::auth::ScopeSet;
use nanosiem_parsers::log_sources::connect::source_route_key;
use nanosiem_parsers::log_sources::health_series::source_route_keys;
use nanosiem_parsers::log_sources::deploy_jobs::{DeployPhase, DeployProgress};
use nanosiem_parsers::log_sources::{
    DeploymentAction, DeploymentResult, LogSource, LogSourceRepositoryError, LogSourceService,
    LogSourceServiceError, LogSourceVersion, NanostorePipelineBatchLockGuard,
    NanostorePipelineLockGuard, FORGED_VERSION_CHANGE_REASON,
};
use nanosiem_parsers::parsers::pipe;
use nanosiem_parsers::parsers::test_sandbox::CompileCheck;
use nanosiem_parsers::parsers::VrlValidator;
use nanosiem_core::typeid;
use nanosiem_core::vector_naming::safe_name;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use uuid::Uuid;

use crate::error::ApiError;
use crate::handlers::parsers_forge::{
    log_source_allowed_for_scope, resolve_deployment_tenant_id,
    resolve_internal_control_token, NodeSyncFailure, INTERNAL_CONTROL_TOKEN_HEADER,
};
use crate::handlers::pipelines::lower_pipeline_to_vrl;

const PIPELINE_SYNC_HTTP_TIMEOUT_SECS: u64 = 15;
/// Bounded concurrency for multi-node ingest fanout (P2-4).
const FANOUT_CONCURRENCY: usize = 8;
/// Maximum HTTP error body bytes persisted to `log_source_deployments.error_message` (P2-4).
const MAX_INGEST_ERROR_BODY_BYTES: usize = 2048;

/// Error code returned (HTTP 422) when a non-`log` source kind (e.g. `enrichment`) is deployed,
/// published, undeployed, or reverted in zero-Vector NanoStore mode (P1-11).
pub(crate) const NANOSTORE_UNSUPPORTED_SOURCE_KIND_CODE: &str = "NANOSTORE_UNSUPPORTED_SOURCE_KIND";

/// Generic transport names excluded from automatic pipeline `match_values` unless no more specific
/// route key or explicit match value exists (mirrors `backparse_jobs::GENERIC_TRANSPORT_SOURCE_TYPES`).
const GENERIC_TRANSPORT_NAMES: &[&str] = &[
    "custom",
    "routed",
    "splunk_hec",
    "hec",
    "http",
    "http_json",
    "http_server",
    "syslog",
    "vector",
    "webhook",
    "otlp",
    "kafka",
    "aws_s3",
    "gcp_pubsub",
    "azure_event_hubs",
];

/// Single authoritative `tenant_id` used by BOTH interactive NanoStore pipeline operations and
/// background startup/periodic reconciliation (P1-12).
///
/// PostgreSQL `log_sources` is deployment-scoped (no per-row `tenant_id` column), so interactive
/// publish/deploy/undeploy/revert/delete/deploy-all and the reconciler MUST agree on one canonical
/// deployment tenant to prevent duplicate copies or undeploy/cleanup misses.
pub(crate) fn nanostore_pipeline_tenant_id() -> String {
    resolve_deployment_tenant_id()
}

/// Fail-closed HTTP 422 helper for non-`log` source kinds (e.g. `enrichment`) in NanoStore mode.
pub(crate) fn ensure_nanostore_supported_source_kind(source: &LogSource) -> Result<(), ApiError> {
    if source.kind == "log" {
        return Ok(());
    }
    Err(ApiError::UnprocessableWithDetails {
        code: NANOSTORE_UNSUPPORTED_SOURCE_KIND_CODE,
        message: format!(
            "Log source kind '{}' requires Vector and is not supported in NanoStore mode",
            source.kind
        ),
        details: serde_json::json!({
            "engine": "nanostore",
            "kind": source.kind,
            "supported_kinds": ["log"],
        }),
    })
}

/// Canonical pipeline identity derived from a PostgreSQL [`LogSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PipelineIdentity {
    /// Sanitized lowercased pipeline name accepted by `nano-spool` `/internal/parsers/pipeline/*`.
    pub name: String,
    /// Deduplicated lowercased `match_values` aliases matching ingest `source_type`/`source_hint`.
    pub match_values: Vec<String>,
}

/// Per-node fanout summary for pipeline promote/delete calls.
#[derive(Debug, Clone, Default)]
pub(crate) struct PipelineFanoutOutcome {
    pub synced_nodes: Vec<String>,
    pub failed_nodes: Vec<NodeSyncFailure>,
}

/// Summary returned by [`reconcile_nanostore_pipelines_to_ingest`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PipelineReconcileReport {
    pub total_enabled_sources: usize,
    pub eligible_pipelines: usize,
    pub skipped_sources: usize,
    pub skipped_in_flight: usize,
    pub unchanged_operations: usize,
    pub synced_operations: usize,
    pub pruned_stray_pipelines: usize,
    pub failed_operations: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Process-local per-`log_source_id` async lock paired with the PostgreSQL advisory lock so
/// intra-process tasks serialize cleanly without exhausting pool connections.
fn process_pipeline_source_lock(id: Uuid) -> Arc<AsyncMutex<()>> {
    static LOCKS: OnceLock<StdMutex<HashMap<Uuid, Weak<AsyncMutex<()>>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.get(&id).and_then(Weak::upgrade) {
        return existing;
    }
    if guard.len() >= 256 {
        guard.retain(|_, w| w.strong_count() > 0);
    }
    let lock = Arc::new(AsyncMutex::new(()));
    guard.insert(id, Arc::downgrade(&lock));
    lock
}

fn is_generic_transport(raw: &str) -> bool {
    let lc = raw.trim().to_ascii_lowercase();
    GENERIC_TRANSPORT_NAMES.contains(&lc.as_str())
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...(truncated)", &s[..end])
}

/// Sanitize a candidate string into a safe pipeline identifier matching `validate_pipeline_name`:
/// starts with ASCII alphanumeric, contains only `[a-z0-9._-]`, no `..`, max 128 bytes.
fn sanitize_pipeline_name(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(128));
    let mut prev_dot = false;
    for ch in raw.trim().chars() {
        let lc = ch.to_ascii_lowercase();
        let mapped = if lc.is_ascii_alphanumeric() || matches!(lc, '_' | '-' | '.') {
            lc
        } else {
            '_'
        };
        if mapped == '.' && prev_dot {
            continue;
        }
        prev_dot = mapped == '.';
        if out.is_empty() && !mapped.is_ascii_alphanumeric() {
            continue;
        }
        out.push(mapped);
        if out.len() >= 128 {
            break;
        }
    }
    let trimmed = out.trim_end_matches('.').to_string();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        None
    } else {
        Some(trimmed)
    }
}

/// Derive canonical `(name, match_values)` for a [`LogSource`] consistent with
/// `source_route_key(&source)`, `collect_log_source_backparse_types(&source)`, and
/// `parsers_forge::align_canonical_source_type_with_log_source`.
pub(crate) fn resolve_pipeline_identity(source: &LogSource) -> PipelineIdentity {
    let mut explicit_matches: Vec<String> = Vec::new();
    if let Some(ref vals) = source.match_values {
        for v in vals {
            let lc = v.trim().to_ascii_lowercase();
            if !lc.is_empty() {
                explicit_matches.push(lc);
            }
        }
    }

    let route_key = source_route_key(source).trim().to_ascii_lowercase();
    let st = source.source_type.trim().to_ascii_lowercase();

    let mut seen = HashSet::new();
    let mut match_values = Vec::new();
    let push_unique = |target: &mut Vec<String>, seen: &mut HashSet<String>, val: String| {
        if !val.is_empty() && seen.insert(val.clone()) {
            target.push(val);
        }
    };

    // 1. Explicit `match_values` entries. Prefer non-generic entries when present alongside
    //    generic transport labels; keep generic if it is the only explicit match.
    let has_non_generic_explicit = explicit_matches.iter().any(|v| !is_generic_transport(v));
    for v in &explicit_matches {
        if !is_generic_transport(v) || !has_non_generic_explicit {
            push_unique(&mut match_values, &mut seen, v.clone());
        }
    }

    // 2. Canonical `source_route_key(&source)` (when non-generic or when nothing else exists).
    if !route_key.is_empty() && (!is_generic_transport(&route_key) || match_values.is_empty()) {
        push_unique(&mut match_values, &mut seen, route_key.clone());
    }

    // 3. `source.source_type` when non-generic (or as last-resort fallback when empty).
    if !st.is_empty() && (!is_generic_transport(&st) || match_values.is_empty()) {
        push_unique(&mut match_values, &mut seen, st.clone());
    }

    // Canonical pipeline `name`: first valid sanitized candidate from match_values -> route_key ->
    // non-generic source_type -> safe_name(name) -> deterministic id fallback.
    // P2-1: Rewrite reserved control-plane route segments (`status`, `promote`) so DELETE
    // `/internal/parsers/pipeline/{name}` can never collide with fixed routes and return 405.
    let raw_name = match_values
        .iter()
        .find_map(|c| sanitize_pipeline_name(c))
        .or_else(|| sanitize_pipeline_name(&route_key))
        .or_else(|| (!is_generic_transport(&st)).then(|| sanitize_pipeline_name(&st)).flatten())
        .or_else(|| sanitize_pipeline_name(&safe_name(&source.name)))
        .unwrap_or_else(|| format!("ls_{}", source.id.simple()));
    let name = if matches!(raw_name.as_str(), "status" | "promote") {
        format!("pipe_{raw_name}")
    } else {
        raw_name
    };

    if seen.insert(name.clone()) {
        match_values.push(name.clone());
    }

    PipelineIdentity { name, match_values }
}

/// Reject privileged internal source types (`detection_finding`, `signals`, `findings`, `audit`,
/// `synthetics` and `_ocsf` variants) on the API side with HTTP 400 (P1-13).
pub(crate) fn validate_pipeline_identity_non_privileged(
    identity: &PipelineIdentity,
) -> Result<(), ApiError> {
    if is_privileged_internal_source_type(&identity.name) {
        return Err(ApiError::BadRequest(format!(
            "Pipeline name '{}' cannot claim a privileged internal source type",
            identity.name
        )));
    }
    for mv in &identity.match_values {
        if is_privileged_internal_source_type(mv) {
            return Err(ApiError::BadRequest(format!(
                "Pipeline match value '{mv}' cannot claim a privileged internal source type"
            )));
        }
    }
    Ok(())
}

fn indent_vrl(code: &str) -> String {
    code.lines()
        .map(|line| format!("  {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `parser_vrl` + `extension_vrl` as one program: its text, and what a worker has to check before
/// this process or an ingest node compiles it.
struct LoweredSource {
    program: String,
    checks: Vec<(&'static str, CompileCheck)>,
}

/// Fails closed with HTTP `422` (`NANOSTORE_UNSUPPORTED_PIPE_STAGE`) whenever an enabled step in
/// a `# nano-pipe-v2` plan requires a Vector-only stage (`dedupe`, `combine`, `route`, `split`).
fn lower_source(
    parser_vrl: &str,
    extension_enabled: bool,
    extension_vrl: Option<&str>,
) -> Result<LoweredSource, ApiError> {
    let ext = extension_enabled
        .then_some(extension_vrl)
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_parser = !parser_vrl.trim().is_empty();
    let mut checks = Vec::new();
    // Lowers `# nano-pipe-v2` plans and passes plain VRL through.
    let parser = has_parser.then(|| lower_pipeline_to_vrl(parser_vrl)).transpose()?;
    if parser_vrl.starts_with(pipe::HEADER) {
        checks.push(("Pipeline step", CompileCheck::Plan(parser_vrl.to_string())));
    }
    // On its own first, so that an error says which of the two it is in.
    if let (Some(_), Some(ext)) = (&parser, ext) {
        checks.push(("Extension VRL compilation failed", CompileCheck::PlanProgram(ext.to_string())));
    }
    let program = match (parser, ext) {
        (None, None) => {
            return Err(ApiError::BadRequest(
                "Log source has no parser or extension VRL to deploy".to_string(),
            ))
        }
        (None, Some(ext)) => ext.to_string(),
        (Some(parser), None) => parser,
        (Some(parser), Some(ext)) if parser.trim().is_empty() => ext.to_string(),
        (Some(parser), Some(ext)) => {
            format!("{parser}\nif is_object(.) {{\n{}\n}}", indent_vrl(ext))
        }
    };
    if program.len() > MAX_PIPELINE_VRL_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Compiled pipeline VRL exceeds {MAX_PIPELINE_VRL_BYTES} bytes"
        )));
    }
    checks.push(("Pipeline VRL compilation failed", CompileCheck::PlanProgram(program.clone())));
    Ok(LoweredSource { program, checks })
}

/// Digests of the programs that passed [`compile_source_to_nanostore_vrl`]. A publish compiles
/// before and again under its lock, and the reconciler goes through every source each time.
const COMPILED_REMEMBERED: usize = 1024;

/// The oldest digest makes room for a new one. Dropping all of them at once would compile every
/// source again in one go.
#[derive(Default)]
struct CompiledPrograms {
    known: HashSet<String>,
    order: std::collections::VecDeque<String>,
}

impl CompiledPrograms {
    fn contains(&self, digest: &str) -> bool {
        self.known.contains(digest)
    }

    fn remember(&mut self, digest: String) {
        if !self.known.insert(digest.clone()) {
            return;
        }
        self.order.push_back(digest);
        if self.order.len() > COMPILED_REMEMBERED {
            if let Some(oldest) = self.order.pop_front() {
                self.known.remove(&oldest);
            }
        }
    }
}

fn compiled_programs() -> std::sync::MutexGuard<'static, CompiledPrograms> {
    static COMPILED: std::sync::LazyLock<std::sync::Mutex<CompiledPrograms>> =
        std::sync::LazyLock::new(Default::default);
    COMPILED.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Compile a log source's `parser_vrl` (either a `# nano-pipe-v2` plan or plain VRL) plus any
/// enabled `extension_vrl` into a single validated native VRL program for `nano-spool`.
///
/// A worker process compiles it first and measures the memory that takes (NAN-6314). Only then is
/// it compiled in this process, against nano-spool's exact ingest compiler, before any fanout.
pub(crate) async fn compile_source_to_nanostore_vrl(
    parser_vrl: &str,
    extension_enabled: bool,
    extension_vrl: Option<&str>,
) -> Result<String, ApiError> {
    let LoweredSource { program, checks } = lower_source(parser_vrl, extension_enabled, extension_vrl)?;
    // The plan as well: two plans can lower to the same text, and only one of them be valid.
    let digest = sha256_hex(format!("{checks:?}").as_bytes());
    if compiled_programs().contains(&digest) {
        return Ok(program);
    }
    let (labels, checks): (Vec<_>, Vec<_>) = checks.into_iter().unzip();
    VrlValidator::new()
        .check_compiles(checks)
        .await
        .map_err(|not_checked| ApiError::ServiceUnavailable(not_checked.to_string()))?
        .map_err(|refusal| {
            let label = refusal.index.and_then(|i| labels.get(i)).unwrap_or(&"Pipeline VRL refused");
            ApiError::BadRequest(format!("{label}: {}", refusal.reason))
        })?;
    let program = tokio::task::spawn_blocking(move || {
        nano_spool::ingest::registry::compile_vrl(&program).map(|_| program)
    })
    .await
    .map_err(|err| ApiError::InternalError(format!("pipeline compile worker failed: {err}")))?
    .map_err(|err| ApiError::BadRequest(format!("NanoStore ingest VRL compilation failed: {err}")))?;
    compiled_programs().remember(digest);
    Ok(program)
}

/// The worker's limit and the one of nano-spool's own worker are the same.
const _: () = assert!(
    nanosiem_parsers::parsers::test_sandbox::MAX_INSTALL_BYTES == ocsf_forge::vrl_sandbox::MAX_INSTALL_BYTES
);

fn build_ingest_client() -> Result<reqwest::Client, String> {
    nanosiem_core::internal_tls_client::nanostore_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(PIPELINE_SYNC_HTTP_TIMEOUT_SECS))
        .build()
        .map_err(|e| format!("failed to build pipeline sync HTTP client: {e}"))
}

fn dedupe_urls(urls: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in urls {
        let norm = raw.trim().trim_end_matches('/');
        if !norm.is_empty() && seen.insert(norm.to_string()) {
            out.push(norm.to_string());
        }
    }
    out
}

/// Fan out `POST /internal/parsers/pipeline/promote` in parallel (bounded concurrency) to every
/// configured ingest node (P2-4).
pub(crate) async fn fanout_promote_pipeline_to_ingest(
    ingest_base_urls: &[String],
    request: &PipelinePromoteRequest,
    internal_token: Option<&str>,
) -> PipelineFanoutOutcome {
    let nodes = dedupe_urls(ingest_base_urls);
    let mut outcome = PipelineFanoutOutcome::default();
    if nodes.is_empty() {
        return outcome;
    }
    let client = match build_ingest_client() {
        Ok(c) => c,
        Err(err) => {
            for node in nodes {
                outcome.failed_nodes.push(NodeSyncFailure {
                    node,
                    status: None,
                    error: err.clone(),
                });
            }
            return outcome;
        }
    };

    let token_clean = internal_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let results: Vec<(String, Result<(), (Option<u16>, String)>)> = stream::iter(nodes)
        .map(|node| {
            let client = client.clone();
            let req_body = request.clone();
            let token_clean = token_clean.clone();
            async move {
                let url = format!("{node}/internal/parsers/pipeline/promote");
                let mut builder = client.post(&url).json(&req_body);
                if let Some(ref tok) = token_clean {
                    builder = builder.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
                }
                match builder.send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        if status.is_success() {
                            (node, Ok(()))
                        } else {
                            let body_text = resp.text().await.unwrap_or_default();
                            let detail = if body_text.trim().is_empty() {
                                format!("HTTP {}", status.as_u16())
                            } else {
                                truncate_utf8_bytes(body_text.trim(), MAX_INGEST_ERROR_BODY_BYTES)
                            };
                            (node, Err((Some(status.as_u16()), detail)))
                        }
                    }
                    Err(err) => (
                        node,
                        Err((
                            None,
                            truncate_utf8_bytes(&err.to_string(), MAX_INGEST_ERROR_BODY_BYTES),
                        )),
                    ),
                }
            }
        })
        .buffer_unordered(FANOUT_CONCURRENCY)
        .collect()
        .await;

    for (node, res) in results {
        match res {
            Ok(()) => outcome.synced_nodes.push(node),
            Err((status, error)) => outcome.failed_nodes.push(NodeSyncFailure {
                node,
                status,
                error,
            }),
        }
    }
    outcome
}

/// Fan out `DELETE /internal/parsers/pipeline/{name}?tenant_id=...[&log_source_id=...]` in
/// parallel (bounded concurrency) to every configured ingest node (P1-5, P2-4).
pub(crate) async fn fanout_delete_pipeline_from_ingest(
    ingest_base_urls: &[String],
    tenant_id: &str,
    pipeline_name: &str,
    expected_log_source_id: Option<&str>,
    internal_token: Option<&str>,
) -> PipelineFanoutOutcome {
    let nodes = dedupe_urls(ingest_base_urls);
    let mut outcome = PipelineFanoutOutcome::default();
    if nodes.is_empty() {
        return outcome;
    }
    let client = match build_ingest_client() {
        Ok(c) => c,
        Err(err) => {
            for node in nodes {
                outcome.failed_nodes.push(NodeSyncFailure {
                    node,
                    status: None,
                    error: err.clone(),
                });
            }
            return outcome;
        }
    };

    let token_clean = internal_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let tenant_owned = tenant_id.to_string();
    let name_owned = pipeline_name.to_string();
    let owner_owned = expected_log_source_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let results: Vec<(String, Result<(), (Option<u16>, String)>)> = stream::iter(nodes)
        .map(|node| {
            let client = client.clone();
            let token_clean = token_clean.clone();
            let tenant_owned = tenant_owned.clone();
            let name_owned = name_owned.clone();
            let owner_owned = owner_owned.clone();
            async move {
                let mut url = match reqwest::Url::parse(&node) {
                    Ok(u) => u,
                    Err(err) => {
                        return (node, Err((None, format!("invalid ingest base URL: {err}"))));
                    }
                };
                {
                    let Ok(mut segs) = url.path_segments_mut() else {
                        return (
                            node,
                            Err((None, "ingest base URL cannot be a base".to_string())),
                        );
                    };
                    segs.pop_if_empty();
                    segs.extend(["internal", "parsers", "pipeline", name_owned.as_str()]);
                }
                {
                    let mut qp = url.query_pairs_mut();
                    qp.append_pair("tenant_id", &tenant_owned);
                    if let Some(ref owner) = owner_owned {
                        qp.append_pair("log_source_id", owner);
                    }
                }

                let mut builder = client.delete(url).header("X-Tenant-Id", &tenant_owned);
                if let Some(ref tok) = token_clean {
                    builder = builder.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
                }
                match builder.send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        if status.is_success() {
                            (node, Ok(()))
                        } else if status == reqwest::StatusCode::CONFLICT && owner_owned.is_some() {
                            // P2-2: An owner-mismatch 409 on DELETE means this pipeline name on
                            // this node belongs to a different `log_source_id` ("not ours,
                            // nothing to do") — do NOT fail undeploy/delete!
                            tracing::debug!(
                                node = %node,
                                pipeline = %name_owned,
                                expected_owner = ?owner_owned,
                                "Skipping DELETE of NanoStore pipeline owned by another log source (HTTP 409)"
                            );
                            (node, Ok(()))
                        } else {
                            let body_text = resp.text().await.unwrap_or_default();
                            let detail = if body_text.trim().is_empty() {
                                format!("HTTP {}", status.as_u16())
                            } else {
                                truncate_utf8_bytes(body_text.trim(), MAX_INGEST_ERROR_BODY_BYTES)
                            };
                            (node, Err((Some(status.as_u16()), detail)))
                        }
                    }
                    Err(err) => (
                        node,
                        Err((
                            None,
                            truncate_utf8_bytes(&err.to_string(), MAX_INGEST_ERROR_BODY_BYTES),
                        )),
                    ),
                }
            }
        })
        .buffer_unordered(FANOUT_CONCURRENCY)
        .collect()
        .await;

    for (node, res) in results {
        match res {
            Ok(()) => outcome.synced_nodes.push(node),
            Err((status, error)) => outcome.failed_nodes.push(NodeSyncFailure {
                node,
                status,
                error,
            }),
        }
    }
    outcome
}

/// Fetch `GET /internal/parsers/pipeline/status?tenant_id=...` from every ingest node in parallel.
/// Returns `(status_by_node, deduplicated_node_warnings)`.
async fn fanout_fetch_pipeline_status_with_warnings(
    ingest_base_urls: &[String],
    tenant_id: &str,
    internal_token: Option<&str>,
) -> (HashMap<String, Vec<PipelineStatusItem>>, Vec<String>) {
    let nodes = dedupe_urls(ingest_base_urls);
    let mut by_node = HashMap::new();
    let mut warnings = Vec::new();
    if nodes.is_empty() {
        return (by_node, warnings);
    }
    let Ok(client) = build_ingest_client() else {
        return (by_node, warnings);
    };
    let token_clean = internal_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let tenant_owned = tenant_id.to_string();

    let results: Vec<(String, Option<(Vec<PipelineStatusItem>, Vec<String>)>)> = stream::iter(nodes)
        .map(|node| {
            let client = client.clone();
            let token_clean = token_clean.clone();
            let tenant_owned = tenant_owned.clone();
            async move {
                let Ok(mut url) = reqwest::Url::parse(&node) else {
                    return (node, None);
                };
                {
                    let Ok(mut segs) = url.path_segments_mut() else {
                        return (node, None);
                    };
                    segs.pop_if_empty();
                    segs.extend(["internal", "parsers", "pipeline", "status"]);
                }
                url.query_pairs_mut().append_pair("tenant_id", &tenant_owned);
                let mut builder = client.get(url).header("X-Tenant-Id", &tenant_owned);
                if let Some(ref tok) = token_clean {
                    builder = builder.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
                }
                match builder.send().await {
                    Ok(resp) if resp.status().is_success() => {
                        match resp.json::<PipelineStatusResponse>().await {
                            Ok(parsed) => (node, Some((parsed.pipelines, parsed.warnings))),
                            Err(_) => (node, None),
                        }
                    }
                    _ => (node, None),
                }
            }
        })
        .buffer_unordered(FANOUT_CONCURRENCY)
        .collect()
        .await;

    let mut seen_warnings = HashSet::new();
    for (node, payload) in results {
        if let Some((list, node_warns)) = payload {
            by_node.insert(node, list);
            for w in node_warns {
                if seen_warnings.insert(w.clone()) {
                    warnings.push(w);
                }
            }
        }
    }
    (by_node, warnings)
}

/// Fetch `GET /internal/parsers/pipeline/status?tenant_id=...` from every ingest node in parallel.
/// Returns a map from node base URL -> live [`PipelineStatusItem`] list (only for nodes that
/// answered 200 OK).
async fn fanout_fetch_pipeline_status(
    ingest_base_urls: &[String],
    tenant_id: &str,
    internal_token: Option<&str>,
) -> HashMap<String, Vec<PipelineStatusItem>> {
    fanout_fetch_pipeline_status_with_warnings(ingest_base_urls, tenant_id, internal_token)
        .await
        .0
}

/// Discover all currently deployed pipeline names owned by `log_source_tid` across `status_by_node`.
fn deployed_names_for_source(
    status_by_node: &HashMap<String, Vec<PipelineStatusItem>>,
    tenant_id: &str,
    log_source_tid: &str,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    for items in status_by_node.values() {
        for item in items {
            if item.tenant_id == tenant_id
                && item.log_source_id.as_deref() == Some(log_source_tid)
                && seen.insert(item.name.clone())
            {
                names.push(item.name.clone());
            }
        }
    }
    names.sort();
    names
}

/// Find the most authoritative live [`PipelineStatusItem`] currently deployed for `log_source_tid`
/// (preferring items matching `preferred_name`, otherwise most recently updated, breaking ties by
/// name) so rollback restores the exact prior `name` and `match_values`.
fn deployed_item_for_source<'a>(
    status_by_node: &'a HashMap<String, Vec<PipelineStatusItem>>,
    tenant_id: &str,
    log_source_tid: &str,
    preferred_name: &str,
) -> Option<&'a PipelineStatusItem> {
    let mut best: Option<&'a PipelineStatusItem> = None;
    for items in status_by_node.values() {
        for item in items {
            if item.tenant_id != tenant_id
                || item.log_source_id.as_deref() != Some(log_source_tid)
            {
                continue;
            }
            best = match best {
                None => Some(item),
                Some(cur) => {
                    let cur_pref = cur.name == preferred_name;
                    let item_pref = item.name == preferred_name;
                    if item_pref && !cur_pref {
                        Some(item)
                    } else if cur_pref && !item_pref {
                        Some(cur)
                    } else if item.updated_at_ms > cur.updated_at_ms
                        || (item.updated_at_ms == cur.updated_at_ms && item.name < cur.name)
                    {
                        Some(item)
                    } else {
                        Some(cur)
                    }
                }
            };
        }
    }
    best
}

/// Return the live deployed [`PipelineIdentity`] already serving `active_revision` for
/// `log_source_tid` across `status_by_node`, if any node reports it (P1-D).
///
/// Pinning the reconciler to the already-deployed identity for `active_revision` prevents
/// unpublished working-copy edits to `log_sources.match_values` / `source_type` from hijacking
/// traffic or pruning the live pipeline before the operator explicitly publishes a new revision.
fn live_deployed_identity_for_revision(
    status_by_node: &HashMap<String, Vec<PipelineStatusItem>>,
    tenant_id: &str,
    log_source_tid: &str,
    active_revision: i64,
    preferred_name: &str,
) -> Option<PipelineIdentity> {
    let mut best: Option<&PipelineStatusItem> = None;
    for items in status_by_node.values() {
        for item in items {
            if item.tenant_id != tenant_id
                || item.log_source_id.as_deref() != Some(log_source_tid)
                || item.revision != Some(active_revision)
            {
                continue;
            }
            best = match best {
                None => Some(item),
                Some(cur) => {
                    let cur_pref = cur.name == preferred_name;
                    let item_pref = item.name == preferred_name;
                    if item_pref && !cur_pref {
                        Some(item)
                    } else if cur_pref && !item_pref {
                        Some(cur)
                    } else if item.updated_at_ms > cur.updated_at_ms
                        || (item.updated_at_ms == cur.updated_at_ms && item.name < cur.name)
                    {
                        Some(item)
                    } else {
                        Some(cur)
                    }
                }
            };
        }
    }
    best.map(|item| PipelineIdentity {
        name: item.name.clone(),
        match_values: item.match_values.clone(),
    })
}

fn format_fanout_failures(action: &str, failed: &[NodeSyncFailure]) -> String {
    let details: Vec<String> = failed
        .iter()
        .map(|f| match f.status {
            Some(code) => format!("{} (HTTP {code}): {}", f.node, f.error),
            None => format!("{}: {}", f.node, f.error),
        })
        .collect();
    let msg = format!(
        "NanoStore ingest {action} failed on {} node(s): {}",
        failed.len(),
        details.join("; ")
    );
    truncate_utf8_bytes(&msg, MAX_INGEST_ERROR_BODY_BYTES)
}

/// Three-way state for a source's prior live pipeline so rollback NEVER collapses an uncompilable
/// previous active version into a destructive `DELETE` (P1-6, P1-9).
enum PriorPipelineState {
    /// Source was not previously active as a NanoStore pipeline.
    Absent,
    /// Source was previously active under `prior_name` and can be restored cleanly with `force: true`.
    Restorable {
        prior_name: String,
        request: PipelinePromoteRequest,
    },
    /// Source WAS previously active under `prior_name`, but its prior version failed to compile
    /// — NEVER send a destructive `DELETE` for `prior_name` on rollback!
    Uncompilable { prior_name: String, reason: String },
}

struct PriorPipelineSnapshot {
    state: PriorPipelineState,
    tenant_id: String,
    log_source_tid: String,
    new_name: String,
}

impl PriorPipelineSnapshot {
    async fn from_source(
        source: &LogSource,
        active_version: Option<&LogSourceVersion>,
        prior_deployed_item: Option<&PipelineStatusItem>,
        new_identity: &PipelineIdentity,
        tenant_id: &str,
    ) -> Self {
        let log_source_tid = typeid::encode(typeid::log_source::PREFIX, &source.id);
        let prior_name = prior_deployed_item
            .map(|item| item.name.clone())
            .unwrap_or_else(|| new_identity.name.clone());

        // P1-7: ONLY build restorable rollback snapshots from an active `log_source_versions` row
        // (never from unversioned working-copy `source.parser_vrl`).
        let state = if let Some(v) = active_version {
            if source.enabled && should_reconcile_as_nanostore_pipeline(source, Some(v)) {
                match compile_source_to_nanostore_vrl(
                    &v.parser_vrl,
                    v.extension_enabled,
                    v.extension_vrl.as_deref(),
                )
                .await
                {
                    Ok(compiled) => {
                        // Preserve exact prior `match_values` when available on live ingest (P1-6).
                        let mut prior_matches = if let Some(item) = prior_deployed_item {
                            if !item.match_values.is_empty() {
                                item.match_values.clone()
                            } else {
                                vec![prior_name.clone()]
                            }
                        } else if prior_name == new_identity.name {
                            new_identity.match_values.clone()
                        } else {
                            vec![prior_name.clone()]
                        };
                        if !prior_matches.iter().any(|m| m == &prior_name) {
                            prior_matches.push(prior_name.clone());
                        }
                        PriorPipelineState::Restorable {
                            prior_name: prior_name.clone(),
                            request: PipelinePromoteRequest {
                                tenant_id: tenant_id.to_string(),
                                name: prior_name,
                                match_values: prior_matches,
                                vrl_source: compiled,
                                ocsf_version: Some("1.10.0".to_string()),
                                revision: Some(v.version_number as i64),
                                log_source_id: Some(log_source_tid.clone()),
                                force: true,
                            },
                        }
                    }
                    Err(err) => PriorPipelineState::Uncompilable {
                        prior_name,
                        reason: err.to_string(),
                    },
                }
            } else {
                PriorPipelineState::Absent
            }
        } else {
            PriorPipelineState::Absent
        };

        Self {
            state,
            tenant_id: tenant_id.to_string(),
            log_source_tid,
            new_name: new_identity.name.clone(),
        }
    }

    /// Compensate `synced_nodes` after a partial fanout failure or post-fanout PG commit failure.
    async fn compensate_promote(&self, nodes: &[String], internal_token: Option<&str>) {
        if nodes.is_empty() {
            return;
        }
        match &self.state {
            PriorPipelineState::Restorable {
                prior_name,
                request,
            } => {
                let comp = fanout_promote_pipeline_to_ingest(nodes, request, internal_token).await;
                if !comp.failed_nodes.is_empty() {
                    tracing::error!(
                        tenant_id = %self.tenant_id,
                        pipeline = %prior_name,
                        failed = ?comp.failed_nodes,
                        "Failed to restore previous NanoStore pipeline on compensated node(s)"
                    );
                }
                // P1-6: If the failed publish also renamed the pipeline, unload the stray new name!
                if prior_name != &self.new_name {
                    let del = fanout_delete_pipeline_from_ingest(
                        nodes,
                        &self.tenant_id,
                        &self.new_name,
                        Some(&self.log_source_tid),
                        internal_token,
                    )
                    .await;
                    if !del.failed_nodes.is_empty() {
                        tracing::error!(
                            tenant_id = %self.tenant_id,
                            new_pipeline = %self.new_name,
                            failed = ?del.failed_nodes,
                            "Failed to clean up renamed NanoStore pipeline on rollback"
                        );
                    }
                }
            }
            PriorPipelineState::Absent => {
                let comp = fanout_delete_pipeline_from_ingest(
                    nodes,
                    &self.tenant_id,
                    &self.new_name,
                    Some(&self.log_source_tid),
                    internal_token,
                )
                .await;
                if !comp.failed_nodes.is_empty() {
                    tracing::error!(
                        tenant_id = %self.tenant_id,
                        pipeline = %self.new_name,
                        failed = ?comp.failed_nodes,
                        "Failed to unload aborted NanoStore pipeline on compensated node(s)"
                    );
                }
            }
            PriorPipelineState::Uncompilable { prior_name, reason } => {
                // P1-9: NEVER send destructive DELETE for `prior_name` when the prior active
                // version failed to compile — doing so would strip active redaction/filtering!
                tracing::error!(
                    tenant_id = %self.tenant_id,
                    prior_pipeline = %prior_name,
                    reason = %reason,
                    "Prior active NanoStore pipeline could not be recompiled for rollback; skipping destructive DELETE to preserve fail-closed posture"
                );
                if prior_name != &self.new_name {
                    let _ = fanout_delete_pipeline_from_ingest(
                        nodes,
                        &self.tenant_id,
                        &self.new_name,
                        Some(&self.log_source_tid),
                        internal_token,
                    )
                    .await;
                }
            }
        }
    }

    /// Compensate `synced_nodes` when the post-fanout PG commit returned `NotFound` (the source
    /// was concurrently deleted): unload both `new_name` and `prior_name` instead of re-promoting
    /// a deleted source's prior pipeline as a ghost (P2-3).
    async fn compensate_deleted(&self, nodes: &[String], internal_token: Option<&str>) {
        if nodes.is_empty() {
            return;
        }
        let mut names = vec![self.new_name.clone()];
        match &self.state {
            PriorPipelineState::Restorable { prior_name, .. }
            | PriorPipelineState::Uncompilable { prior_name, .. } => {
                if prior_name != &self.new_name {
                    names.push(prior_name.clone());
                }
            }
            PriorPipelineState::Absent => {}
        }
        for pname in names {
            let del = fanout_delete_pipeline_from_ingest(
                nodes,
                &self.tenant_id,
                &pname,
                Some(&self.log_source_tid),
                internal_token,
            )
            .await;
            if !del.failed_nodes.is_empty() {
                tracing::warn!(
                    tenant_id = %self.tenant_id,
                    pipeline = %pname,
                    failed = ?del.failed_nodes,
                    "Failed to unload concurrently deleted NanoStore pipeline during rollback"
                );
            }
        }
    }

    /// Compensate `synced_nodes` after a partial undeploy failure or post-delete PG commit failure.
    async fn compensate_undeploy(&self, nodes: &[String], internal_token: Option<&str>) {
        if nodes.is_empty() {
            return;
        }
        match &self.state {
            PriorPipelineState::Restorable {
                prior_name,
                request,
            } => {
                let comp = fanout_promote_pipeline_to_ingest(nodes, request, internal_token).await;
                if !comp.failed_nodes.is_empty() {
                    tracing::error!(
                        tenant_id = %self.tenant_id,
                        pipeline = %prior_name,
                        failed = ?comp.failed_nodes,
                        "Failed to restore NanoStore pipeline after aborted undeploy"
                    );
                }
            }
            PriorPipelineState::Uncompilable { prior_name, reason } => {
                tracing::error!(
                    tenant_id = %self.tenant_id,
                    prior_pipeline = %prior_name,
                    reason = %reason,
                    "Cannot restore NanoStore pipeline after aborted undeploy because prior version is uncompilable"
                );
            }
            PriorPipelineState::Absent => {}
        }
    }
}

/// Acquire cross-replica NanoStore pipeline locks for a batch of log source IDs on **one**
/// PostgreSQL connection in canonical sorted ascending UUID order (deadlock-free, O(1) pool
/// connections even for `BULK_DELETE_MAX` = 500 so bulk deletes never exhaust `PG_MAX_CONNECTIONS`).
pub(crate) async fn acquire_nanostore_pipeline_locks(
    service: &LogSourceService,
    ids: &[Uuid],
) -> Result<Box<dyn PipelineLockHandle>, LogSourceServiceError> {
    let store = ServicePipelineSyncStore::new(service);
    store.acquire_batch_lock(ids).await
}

/// Abstract cross-replica lock handle released explicitly after fanout + PG commit.
#[async_trait]
pub(crate) trait PipelineLockHandle: Send + Sync {
    async fn release(self: Box<Self>);
}

struct ServicePipelineLockHandle {
    pg_guard: NanostorePipelineLockGuard,
    _local_guard: OwnedMutexGuard<()>,
}

#[async_trait]
impl PipelineLockHandle for ServicePipelineLockHandle {
    async fn release(self: Box<Self>) {
        self.pg_guard.release().await;
    }
}

struct ServicePipelineBatchLockHandle {
    pg_guard: NanostorePipelineBatchLockGuard,
    _local_guards: Vec<OwnedMutexGuard<()>>,
}

#[async_trait]
impl PipelineLockHandle for ServicePipelineBatchLockHandle {
    async fn release(self: Box<Self>) {
        self.pg_guard.release().await;
    }
}

/// Store abstraction enabling deterministic unit & HTTP tests for NanoStore publish / deploy /
/// undeploy / revert / reconcile without a live PostgreSQL instance.
#[async_trait]
pub(crate) trait PipelineSyncStore: Send + Sync {
    async fn acquire_lock(
        &self,
        id: Uuid,
    ) -> Result<Box<dyn PipelineLockHandle>, LogSourceServiceError>;
    async fn acquire_batch_lock(
        &self,
        ids: &[Uuid],
    ) -> Result<Box<dyn PipelineLockHandle>, LogSourceServiceError>;
    async fn try_acquire_lock(
        &self,
        id: Uuid,
    ) -> Result<Option<Box<dyn PipelineLockHandle>>, LogSourceServiceError>;
    async fn get(&self, id: Uuid) -> Result<LogSource, LogSourceServiceError>;
    async fn get_active_version(
        &self,
        id: Uuid,
    ) -> Result<Option<LogSourceVersion>, LogSourceServiceError>;
    async fn get_version(
        &self,
        version_id: i32,
    ) -> Result<LogSourceVersion, LogSourceServiceError>;
    async fn next_version_number(&self, id: Uuid) -> Result<i32, LogSourceServiceError>;
    async fn commit_publish(
        &self,
        id: Uuid,
        expected_updated_at: Option<DateTime<Utc>>,
        user_id: Option<Uuid>,
    ) -> Result<(LogSourceVersion, DeploymentResult), LogSourceServiceError>;
    async fn commit_deploy(
        &self,
        id: Uuid,
        expected_updated_at: Option<DateTime<Utc>>,
        user_id: Option<Uuid>,
    ) -> Result<DeploymentResult, LogSourceServiceError>;
    async fn commit_undeploy(&self, id: Uuid) -> Result<DeploymentResult, LogSourceServiceError>;
    async fn revert_to_version(
        &self,
        id: Uuid,
        version_id: i32,
        user_id: Option<Uuid>,
    ) -> Result<LogSourceVersion, LogSourceServiceError>;
    async fn record_failure(
        &self,
        id: Uuid,
        action: DeploymentAction,
        error_msg: &str,
        mark_invalid: bool,
    ) -> Result<DeploymentResult, LogSourceServiceError>;
    async fn list_enabled_with_active_versions(
        &self,
    ) -> Result<Vec<(LogSource, Option<LogSourceVersion>)>, LogSourceServiceError>;
}

pub(crate) struct ServicePipelineSyncStore<'a> {
    service: &'a LogSourceService,
}

impl<'a> ServicePipelineSyncStore<'a> {
    pub(crate) fn new(service: &'a LogSourceService) -> Self {
        Self { service }
    }
}

#[async_trait]
impl PipelineSyncStore for ServicePipelineSyncStore<'_> {
    async fn acquire_lock(
        &self,
        id: Uuid,
    ) -> Result<Box<dyn PipelineLockHandle>, LogSourceServiceError> {
        let local_guard = process_pipeline_source_lock(id).lock_owned().await;
        let pg_guard = self.service.acquire_nanostore_pipeline_lock(id).await?;
        Ok(Box::new(ServicePipelineLockHandle {
            pg_guard,
            _local_guard: local_guard,
        }))
    }

    async fn acquire_batch_lock(
        &self,
        ids: &[Uuid],
    ) -> Result<Box<dyn PipelineLockHandle>, LogSourceServiceError> {
        let mut sorted: Vec<Uuid> = ids.to_vec();
        sorted.sort();
        sorted.dedup();
        let mut local_guards = Vec::with_capacity(sorted.len());
        for &id in &sorted {
            local_guards.push(process_pipeline_source_lock(id).lock_owned().await);
        }
        let pg_guard = self
            .service
            .acquire_nanostore_pipeline_batch_lock(&sorted)
            .await?;
        Ok(Box::new(ServicePipelineBatchLockHandle {
            pg_guard,
            _local_guards: local_guards,
        }))
    }

    async fn try_acquire_lock(
        &self,
        id: Uuid,
    ) -> Result<Option<Box<dyn PipelineLockHandle>>, LogSourceServiceError> {
        let Ok(local_guard) = process_pipeline_source_lock(id).try_lock_owned() else {
            return Ok(None);
        };
        let Some(pg_guard) = self.service.try_acquire_nanostore_pipeline_lock(id).await? else {
            return Ok(None);
        };
        Ok(Some(Box::new(ServicePipelineLockHandle {
            pg_guard,
            _local_guard: local_guard,
        })))
    }

    async fn get(&self, id: Uuid) -> Result<LogSource, LogSourceServiceError> {
        self.service.get(id).await
    }

    async fn get_active_version(
        &self,
        id: Uuid,
    ) -> Result<Option<LogSourceVersion>, LogSourceServiceError> {
        self.service.get_active_version(id).await
    }

    async fn get_version(
        &self,
        version_id: i32,
    ) -> Result<LogSourceVersion, LogSourceServiceError> {
        self.service.get_version(version_id).await
    }

    async fn next_version_number(&self, id: Uuid) -> Result<i32, LogSourceServiceError> {
        self.service.next_version_number(id).await
    }

    async fn commit_publish(
        &self,
        id: Uuid,
        expected_updated_at: Option<DateTime<Utc>>,
        user_id: Option<Uuid>,
    ) -> Result<(LogSourceVersion, DeploymentResult), LogSourceServiceError> {
        self.service
            .commit_nanostore_publish(id, expected_updated_at, user_id)
            .await
    }

    async fn commit_deploy(
        &self,
        id: Uuid,
        expected_updated_at: Option<DateTime<Utc>>,
        user_id: Option<Uuid>,
    ) -> Result<DeploymentResult, LogSourceServiceError> {
        self.service
            .commit_nanostore_deploy(id, expected_updated_at, user_id)
            .await
    }

    async fn commit_undeploy(&self, id: Uuid) -> Result<DeploymentResult, LogSourceServiceError> {
        self.service.commit_nanostore_undeploy(id).await
    }

    async fn revert_to_version(
        &self,
        id: Uuid,
        version_id: i32,
        user_id: Option<Uuid>,
    ) -> Result<LogSourceVersion, LogSourceServiceError> {
        self.service.revert_to_version(id, version_id, user_id).await
    }

    async fn record_failure(
        &self,
        id: Uuid,
        action: DeploymentAction,
        error_msg: &str,
        mark_invalid: bool,
    ) -> Result<DeploymentResult, LogSourceServiceError> {
        self.service
            .record_nanostore_deployment_failure(id, action, error_msg, mark_invalid)
            .await
    }

    async fn list_enabled_with_active_versions(
        &self,
    ) -> Result<Vec<(LogSource, Option<LogSourceVersion>)>, LogSourceServiceError> {
        self.service.list_enabled_with_active_versions().await
    }
}

/// Collect all nodes that require rollback compensation after a failed fanout: every node that
/// definitely succeeded PLUS any node with an indeterminate failure (timeout/connection reset
/// `status == None` or `5xx` where the node may have applied the write before timing out, P1-A).
fn compensation_target_nodes(fanout: &PipelineFanoutOutcome) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(fanout.synced_nodes.len() + fanout.failed_nodes.len());
    for node in &fanout.synced_nodes {
        if seen.insert(node.clone()) {
            out.push(node.clone());
        }
    }
    for fail in &fanout.failed_nodes {
        let indeterminate = fail.status.is_none() || fail.status.is_some_and(|c| c >= 500);
        if indeterminate && seen.insert(fail.node.clone()) {
            out.push(fail.node.clone());
        }
    }
    out
}

/// Fail closed with HTTP `409 Conflict` if another enabled `kind == "log"` source already owns
/// `identity.name` OR shares any alias in `identity.match_values` (P1-5, P2-5).
async fn ensure_no_pipeline_identity_conflict(
    store: &dyn PipelineSyncStore,
    id: Uuid,
    identity: &PipelineIdentity,
) -> Result<(), ApiError> {
    let enabled = store.list_enabled_with_active_versions().await?;
    for (other, _) in enabled {
        if other.id == id || other.kind != "log" {
            continue;
        }
        let other_id = resolve_pipeline_identity(&other);
        if other_id.name == identity.name {
            return Err(ApiError::Conflict(format!(
                "NanoStore pipeline identity '{}' is already owned by enabled log source '{}' ({})",
                identity.name,
                other.name,
                typeid::encode(typeid::log_source::PREFIX, &other.id)
            )));
        }
        if let Some(overlap) = identity
            .match_values
            .iter()
            .find(|alias| other_id.match_values.contains(alias))
        {
            return Err(ApiError::Conflict(format!(
                "NanoStore pipeline match alias '{}' overlaps with enabled log source '{}' ({})",
                overlap,
                other.name,
                typeid::encode(typeid::log_source::PREFIX, &other.id)
            )));
        }
    }
    Ok(())
}

/// After a successful promote + PG commit, clean up any prior pipeline names that belonged to this
/// `log_source_id` before an identity rename (`match_values`/`source_type` change) (P1-6).
async fn cleanup_renamed_prior_pipelines(
    ingest_nodes: &[String],
    tenant_id: &str,
    log_source_tid: &str,
    new_name: &str,
    prior_names: &[String],
    internal_token: Option<&str>,
) {
    for old_name in prior_names {
        if old_name == new_name {
            continue;
        }
        let del = fanout_delete_pipeline_from_ingest(
            ingest_nodes,
            tenant_id,
            old_name,
            Some(log_source_tid),
            internal_token,
        )
        .await;
        if !del.failed_nodes.is_empty() {
            tracing::warn!(
                tenant_id = %tenant_id,
                log_source_id = %log_source_tid,
                old_pipeline = %old_name,
                new_pipeline = %new_name,
                failed = ?del.failed_nodes,
                "Post-rename cleanup of old NanoStore pipeline encountered failures (reconciler will retry)"
            );
        }
    }
}

/// Zero-Vector NanoStore publish:
/// 1. Acquires cross-replica PostgreSQL advisory lock for `id`.
/// 2. Compiles `# nano-pipe-v2` (failing closed 422 on Vector-only stages) + optional extension.
/// 3. Validates non-privileged identity (400) and unique ownership across enabled sources (409).
/// 4. Fans out `POST /internal/parsers/pipeline/promote` in parallel to ALL configured ingest nodes.
/// 5. Compensates partial successes (restoring prior deployed name, never deleting uncompilable
///    prior versions) on fanout or PG commit failure.
/// 6. Atomically commits the new active `log_source_versions` row & `enabled/deployed` flags in PG
///    and cleans up any stale prior name after identity rename.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_nanostore_pipeline(
    store: &dyn PipelineSyncStore,
    id: Uuid,
    tenant_id: &str,
    user_id: Option<Uuid>,
    expected_updated_at: Option<DateTime<Utc>>,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    progress: &dyn DeployProgress,
) -> Result<DeploymentResult, ApiError> {
    progress.phase(DeployPhase::WaitingForLock);
    let lock = store.acquire_lock(id).await?;
    let outcome = publish_nanostore_pipeline_locked(
        store,
        id,
        tenant_id,
        user_id,
        expected_updated_at,
        ingest_base_urls,
        internal_token,
        progress,
    )
    .await;
    lock.release().await;
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn publish_nanostore_pipeline_locked(
    store: &dyn PipelineSyncStore,
    id: Uuid,
    tenant_id: &str,
    user_id: Option<Uuid>,
    expected_updated_at: Option<DateTime<Utc>>,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    progress: &dyn DeployProgress,
) -> Result<DeploymentResult, ApiError> {
    progress.phase(DeployPhase::Validating);
    let source = store.get(id).await?;
    ensure_nanostore_supported_source_kind(&source)?;
    if let Some(expected) = expected_updated_at {
        if source.updated_at != expected {
            return Err(LogSourceServiceError::RepositoryError(
                nanosiem_parsers::log_sources::LogSourceRepositoryError::StaleVersion(id),
            )
            .into());
        }
    }

    let identity = resolve_pipeline_identity(&source);
    validate_pipeline_identity_non_privileged(&identity)?;

    let compiled_vrl = compile_source_to_nanostore_vrl(
        &source.parser_vrl,
        source.extension_enabled,
        source.extension_vrl.as_deref(),
    )
    .await?;

    ensure_no_pipeline_identity_conflict(store, id, &identity).await?;

    let ingest_nodes = dedupe_urls(ingest_base_urls);
    if ingest_nodes.is_empty() {
        let msg = "No NanoStore ingest nodes configured (NANO_OCSF_INGEST_URLS / NANO_OCSF_INGEST_URL)".to_string();
        return Ok(store
            .record_failure(id, DeploymentAction::Deploy, &msg, false)
            .await?);
    }

    let log_source_tid = typeid::encode(typeid::log_source::PREFIX, &source.id);
    let live_status = fanout_fetch_pipeline_status(&ingest_nodes, tenant_id, internal_token).await;
    let prior_deployed_names = deployed_names_for_source(&live_status, tenant_id, &log_source_tid);
    let prior_deployed_item =
        deployed_item_for_source(&live_status, tenant_id, &log_source_tid, &identity.name);

    let prior_version = store.get_active_version(id).await?;
    let next_rev = store.next_version_number(id).await? as i64;
    let prior = PriorPipelineSnapshot::from_source(
        &source,
        prior_version.as_ref(),
        prior_deployed_item,
        &identity,
        tenant_id,
    )
    .await;

    let promote_req = PipelinePromoteRequest {
        tenant_id: tenant_id.to_string(),
        name: identity.name.clone(),
        match_values: identity.match_values.clone(),
        vrl_source: compiled_vrl,
        ocsf_version: Some("1.10.0".to_string()),
        revision: Some(next_rev),
        log_source_id: Some(log_source_tid.clone()),
        force: false,
    };

    progress.phase(DeployPhase::Promoting);
    let fanout = fanout_promote_pipeline_to_ingest(&ingest_nodes, &promote_req, internal_token).await;
    if !fanout.failed_nodes.is_empty() {
        progress.phase(DeployPhase::RollingBack);
        let comp_nodes = compensation_target_nodes(&fanout);
        prior
            .compensate_promote(&comp_nodes, internal_token)
            .await;
        let msg = format_fanout_failures("promote", &fanout.failed_nodes);
        let mark_invalid = fanout.failed_nodes.iter().any(|f| f.status == Some(400));
        return Ok(store
            .record_failure(id, DeploymentAction::Deploy, &msg, mark_invalid)
            .await?);
    }

    progress.phase(DeployPhase::Activating);
    match store
        .commit_publish(id, expected_updated_at.or(Some(source.updated_at)), user_id)
        .await
    {
        Ok((_version, result)) => {
            cleanup_renamed_prior_pipelines(
                &ingest_nodes,
                tenant_id,
                &log_source_tid,
                &identity.name,
                &prior_deployed_names,
                internal_token,
            )
            .await;
            Ok(result)
        }
        Err(err) => {
            progress.phase(DeployPhase::RollingBack);
            if matches!(
                err,
                LogSourceServiceError::RepositoryError(LogSourceRepositoryError::NotFound(_))
            ) {
                prior
                    .compensate_deleted(&fanout.synced_nodes, internal_token)
                    .await;
            } else {
                prior
                    .compensate_promote(&fanout.synced_nodes, internal_token)
                    .await;
            }
            Err(err.into())
        }
    }
}

/// Return `true` when `source`'s working-copy parser/extension fields diverge from
/// its committed `active` version. Normalizes `extension_vrl` (`None` == `Some("")`)
/// so clearing/saving an empty extension editor never triggers a false-positive 409.
pub(crate) fn working_copy_has_unpublished_parser_edits(
    source: &LogSource,
    active: &LogSourceVersion,
) -> bool {
    let working_ext = source.extension_vrl.as_deref().unwrap_or("");
    let active_ext = active.extension_vrl.as_deref().unwrap_or("");
    source.parser_vrl != active.parser_vrl
        || source.extension_enabled != active.extension_enabled
        || working_ext != active_ext
}

/// NAN-6432: Refuse `POST /api/log-sources/{id}/deploy` with `409 Conflict` whenever
/// an active version already exists and the working copy has unpublished parser/extension
/// edits, preserving P1-7 OCSF attestation while eliminating silent stale re-deploys.
pub(crate) fn ensure_no_unpublished_parser_edits(
    source: &LogSource,
    active: Option<&LogSourceVersion>,
    is_nanostore: bool,
) -> Result<(), ApiError> {
    if let Some(v) = active {
        if working_copy_has_unpublished_parser_edits(source, v) {
            let source_tid = typeid::encode(typeid::log_source::PREFIX, &source.id);
            let target = if is_nanostore { "nano/spool" } else { "Vector" };
            return Err(ApiError::Conflict(format!(
                "Log source '{}' has unpublished working-copy parser changes compared to active version v{}. \
                 Call POST /api/log-sources/{source_tid}/publish to publish and deploy your changes to {target}.",
                source.name, v.version_number
            )));
        }
    }
    Ok(())
}

/// Compare working-copy routing (`name` / normalized `match_values`) against a live
/// deployed pipeline for `active` revision and fail closed with `409 Conflict` on drift.
///
/// Note: `log_source_versions` snapshots parser/extension VRL but does not persist
/// `match_values`, so when `live_identity` is `None` (e.g. after undeploy or cold restart)
/// there is no separate live identity on ingest and clean re-deploy converges onto
/// `working_identity`.
fn ensure_no_unpublished_routing_edits(
    source: &LogSource,
    active: &LogSourceVersion,
    log_source_tid: &str,
    working_identity: &PipelineIdentity,
    live_identity: Option<&PipelineIdentity>,
) -> Result<(), ApiError> {
    let Some(live) = live_identity else {
        return Ok(());
    };
    let mut working_matches: Vec<String> = working_identity
        .match_values
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    working_matches.sort();
    working_matches.dedup();

    let live_name_lc = live.name.to_ascii_lowercase();
    let mut live_matches: Vec<String> = if live.match_values.is_empty() {
        vec![live_name_lc.clone()]
    } else {
        live.match_values
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    };
    if !live_matches.iter().any(|m| m == &live_name_lc) {
        live_matches.push(live_name_lc);
    }
    live_matches.sort();
    live_matches.dedup();

    if working_identity.name != live.name || working_matches != live_matches {
        return Err(ApiError::Conflict(format!(
            "Log source '{}' has unpublished working-copy routing changes (match_values/identity) compared to live deployed version v{}. \
             Call POST /api/log-sources/{log_source_tid}/publish to publish and deploy your changes to nano/spool.",
            source.name, active.version_number
        )));
    }
    Ok(())
}

/// Pre-job helper used by `deploy_log_source` (before `run_deploy_job`) so `?wait=false`
/// immediately rejects unpublished live routing drift with `409 Conflict` without creating
/// a doomed `deploy_jobs` row.
pub(crate) async fn ensure_no_unpublished_live_routing_edits(
    source: &LogSource,
    active: &LogSourceVersion,
    tenant_id: &str,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
) -> Result<(), ApiError> {
    let ingest_nodes = dedupe_urls(ingest_base_urls);
    if ingest_nodes.is_empty() {
        return Ok(());
    }
    let log_source_tid = typeid::encode(typeid::log_source::PREFIX, &source.id);
    let working_identity = resolve_pipeline_identity(source);
    let live_status = fanout_fetch_pipeline_status(&ingest_nodes, tenant_id, internal_token).await;
    let live_identity = live_deployed_identity_for_revision(
        &live_status,
        tenant_id,
        &log_source_tid,
        active.version_number as i64,
        &working_identity.name,
    );
    ensure_no_unpublished_routing_edits(
        source,
        active,
        &log_source_tid,
        &working_identity,
        live_identity.as_ref(),
    )
}

/// Mirror `nanosiem_parsers::log_sources::service::ocsf_attestation::source_parser_sha256` so
/// `deploy_nanostore_pipeline_locked` can verify the exact attested parser generation under the
/// deployment lock before compiling or fanning out (`P1-07`).
fn compute_source_parser_sha256(source: &LogSource) -> String {
    use sha2::{Digest, Sha256};

    fn hash_part(digest: &mut Sha256, value: &[u8]) {
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value);
    }

    let mut digest = Sha256::new();
    hash_part(&mut digest, b"nano.log-source.ocsf-parser-attestation.v1");
    hash_part(
        &mut digest,
        nanosiem_parsers::parsers::ocsf_validation_version().as_bytes(),
    );
    hash_part(&mut digest, source.parser_vrl.as_bytes());
    hash_part(&mut digest, &[u8::from(source.extension_enabled)]);
    if source.extension_enabled {
        hash_part(
            &mut digest,
            source.extension_vrl.as_deref().unwrap_or("").as_bytes(),
        );
    }
    hex::encode(digest.finalize())
}

/// Zero-Vector NanoStore deploy: compiles the effective VRL (active version when published, else
/// working copy — snapshotting it as an active version in PG on first deploy so working-copy edits
/// never leak via reconciliation), pushes in parallel to every NanoStore ingest node, and commits
/// PG state only on full multi-node success.
///
/// P1-07: Carries `expected_updated_at` and optional `expected_parser_sha256` from the OCSF
/// attestation precheck and verifies BOTH under the deployment lock before compiling or fanning
/// out (matching `publish_nanostore_pipeline`), returning `409 Conflict` (`StaleVersion`) with
/// zero ingest deployment calls if the parser changed in between.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn deploy_nanostore_pipeline(
    store: &dyn PipelineSyncStore,
    id: Uuid,
    tenant_id: &str,
    user_id: Option<Uuid>,
    expected_updated_at: Option<DateTime<Utc>>,
    expected_parser_sha256: Option<&str>,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    progress: &dyn DeployProgress,
) -> Result<DeploymentResult, ApiError> {
    progress.phase(DeployPhase::WaitingForLock);
    let lock = store.acquire_lock(id).await?;
    let outcome = deploy_nanostore_pipeline_locked(
        store,
        id,
        tenant_id,
        user_id,
        expected_updated_at,
        expected_parser_sha256,
        ingest_base_urls,
        internal_token,
        progress,
    )
    .await;
    lock.release().await;
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn deploy_nanostore_pipeline_locked(
    store: &dyn PipelineSyncStore,
    id: Uuid,
    tenant_id: &str,
    user_id: Option<Uuid>,
    expected_updated_at: Option<DateTime<Utc>>,
    expected_parser_sha256: Option<&str>,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    progress: &dyn DeployProgress,
) -> Result<DeploymentResult, ApiError> {
    progress.phase(DeployPhase::Validating);
    let source = store.get(id).await?;
    ensure_nanostore_supported_source_kind(&source)?;

    let active_version = store.get_active_version(id).await?;

    // P1-07: Verify attested revision & parser hash under the deployment lock BEFORE compiling or
    // fanning out. On first deploy (no active version yet) or whenever an attested hash was
    // required, any intervening save MUST fail closed with 409 StaleVersion and zero fanout calls.
    if let Some(expected) = expected_updated_at {
        if (active_version.is_none() || expected_parser_sha256.is_some())
            && source.updated_at != expected
        {
            return Err(LogSourceServiceError::RepositoryError(
                nanosiem_parsers::log_sources::LogSourceRepositoryError::StaleVersion(id),
            )
            .into());
        }
    }
    if let Some(expected_sha) = expected_parser_sha256 {
        if compute_source_parser_sha256(&source) != expected_sha {
            return Err(LogSourceServiceError::RepositoryError(
                nanosiem_parsers::log_sources::LogSourceRepositoryError::StaleVersion(id),
            )
            .into());
        }
    }
    let commit_expected_updated_at = expected_updated_at
        .filter(|_| active_version.is_none() || expected_parser_sha256.is_some())
        .or(Some(source.updated_at));
    let log_source_tid = typeid::encode(typeid::log_source::PREFIX, &source.id);

    // NAN-6432: Preserve P1-7 OCSF attestation without silently lying. When an active version
    // already exists and the working copy has unpublished parser/extension edits, refuse `/deploy`
    // with 409 Conflict (zero ingest calls) and direct the caller to `/publish`.
    ensure_no_unpublished_parser_edits(&source, active_version.as_ref(), true)?;

    let ingest_nodes = dedupe_urls(ingest_base_urls);
    let working_identity = resolve_pipeline_identity(&source);

    // P2-3: Align deploy eligibility with `should_reconcile_as_nanostore_pipeline` so deploying a
    // pure-Forge source (active version has `change_reason == "forged"` and no Nano Pipe plan or
    // enabled extension) does NOT push a pipeline override that the next reconcile tick would
    // immediately prune as a stray (flapping).
    // NAN-6432: Check live routing (`match_values` / identity) drift BEFORE this early return so
    // a pure-Forge source with a live override cannot silently succeed when working-copy routing
    // diverged from the live deployed revision.
    if let Some(ref v) = active_version {
        let prospective_enabled = LogSource {
            enabled: true,
            ..source.clone()
        };
        if !should_reconcile_as_nanostore_pipeline(&prospective_enabled, Some(v)) {
            if !ingest_nodes.is_empty() {
                let live_status =
                    fanout_fetch_pipeline_status(&ingest_nodes, tenant_id, internal_token).await;
                let live_identity = live_deployed_identity_for_revision(
                    &live_status,
                    tenant_id,
                    &log_source_tid,
                    v.version_number as i64,
                    &working_identity.name,
                );
                ensure_no_unpublished_routing_edits(
                    &source,
                    v,
                    &log_source_tid,
                    &working_identity,
                    live_identity.as_ref(),
                )?;
            }
            progress.phase(DeployPhase::Activating);
            return Ok(store
                .commit_deploy(id, commit_expected_updated_at, user_id)
                .await?);
        }
    }

    let (eff_parser, eff_ext_en, eff_ext_vrl, eff_rev) = match &active_version {
        Some(v) => (
            v.parser_vrl.clone(),
            v.extension_enabled,
            v.extension_vrl.clone(),
            v.version_number as i64,
        ),
        None => (
            source.parser_vrl.clone(),
            source.extension_enabled,
            source.extension_vrl.clone(),
            store.next_version_number(id).await? as i64,
        ),
    };

    // Compile effective VRL BEFORE making any ingest network calls so refused/uncompilable
    // programs always fail closed on the VRL gate first.
    let compiled_vrl =
        compile_source_to_nanostore_vrl(&eff_parser, eff_ext_en, eff_ext_vrl.as_deref()).await?;

    let live_status = if ingest_nodes.is_empty() {
        HashMap::new()
    } else {
        fanout_fetch_pipeline_status(&ingest_nodes, tenant_id, internal_token).await
    };

    // NAN-6432 + P2-1 (Round 3): When an active version already exists and a live pipeline is
    // serving that revision, refuse `/deploy` with 409 Conflict (zero promote fanout calls) if the
    // working copy's `match_values` / pipeline identity diverged from the live deployed identity.
    let live_identity = active_version.as_ref().and_then(|v| {
        live_deployed_identity_for_revision(
            &live_status,
            tenant_id,
            &log_source_tid,
            v.version_number as i64,
            &working_identity.name,
        )
    });
    if let Some(ref v) = active_version {
        ensure_no_unpublished_routing_edits(
            &source,
            v,
            &log_source_tid,
            &working_identity,
            live_identity.as_ref(),
        )?;
    }

    let identity = live_identity.unwrap_or(working_identity);
    validate_pipeline_identity_non_privileged(&identity)?;
    ensure_no_pipeline_identity_conflict(store, id, &identity).await?;

    if ingest_nodes.is_empty() {
        let msg = "No NanoStore ingest nodes configured (NANO_OCSF_INGEST_URLS / NANO_OCSF_INGEST_URL)".to_string();
        return Ok(store
            .record_failure(id, DeploymentAction::Deploy, &msg, false)
            .await?);
    }

    let prior_deployed_names = deployed_names_for_source(&live_status, tenant_id, &log_source_tid);
    let prior_deployed_item =
        deployed_item_for_source(&live_status, tenant_id, &log_source_tid, &identity.name);

    let prior = PriorPipelineSnapshot::from_source(
        &source,
        active_version.as_ref(),
        prior_deployed_item,
        &identity,
        tenant_id,
    )
    .await;

    let promote_req = PipelinePromoteRequest {
        tenant_id: tenant_id.to_string(),
        name: identity.name.clone(),
        match_values: identity.match_values.clone(),
        vrl_source: compiled_vrl,
        ocsf_version: Some("1.10.0".to_string()),
        revision: Some(eff_rev),
        log_source_id: Some(log_source_tid.clone()),
        // Re-deploying an already committed active version uses `force: true` so compiler upgrades
        // or drifted nodes can converge cleanly (ownership is STILL strictly enforced on ingest).
        force: active_version.is_some(),
    };

    progress.phase(DeployPhase::Promoting);
    let fanout = fanout_promote_pipeline_to_ingest(&ingest_nodes, &promote_req, internal_token).await;
    if !fanout.failed_nodes.is_empty() {
        progress.phase(DeployPhase::RollingBack);
        let comp_nodes = compensation_target_nodes(&fanout);
        prior
            .compensate_promote(&comp_nodes, internal_token)
            .await;
        let msg = format_fanout_failures("promote", &fanout.failed_nodes);
        let mark_invalid = fanout.failed_nodes.iter().any(|f| f.status == Some(400));
        return Ok(store
            .record_failure(id, DeploymentAction::Deploy, &msg, mark_invalid)
            .await?);
    }

    progress.phase(DeployPhase::Activating);
    match store
        .commit_deploy(id, commit_expected_updated_at, user_id)
        .await
    {
        Ok(result) => {
            cleanup_renamed_prior_pipelines(
                &ingest_nodes,
                tenant_id,
                &log_source_tid,
                &identity.name,
                &prior_deployed_names,
                internal_token,
            )
            .await;
            Ok(result)
        }
        Err(err) => {
            progress.phase(DeployPhase::RollingBack);
            if matches!(
                err,
                LogSourceServiceError::RepositoryError(LogSourceRepositoryError::NotFound(_))
            ) {
                prior
                    .compensate_deleted(&fanout.synced_nodes, internal_token)
                    .await;
            } else {
                prior
                    .compensate_promote(&fanout.synced_nodes, internal_token)
                    .await;
            }
            Err(err.into())
        }
    }
}

/// Zero-Vector NanoStore undeploy: acquires cross-replica advisory lock, fans out ownership-checked
/// `DELETE /internal/parsers/pipeline/{name}` to all ingest nodes, compensates synced nodes if any
/// node or PG commit fails, and disables/undeploys the source in PG only once every node succeeded.
pub(crate) async fn undeploy_nanostore_pipeline(
    store: &dyn PipelineSyncStore,
    id: Uuid,
    tenant_id: &str,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    progress: &dyn DeployProgress,
) -> Result<DeploymentResult, ApiError> {
    progress.phase(DeployPhase::WaitingForLock);
    let lock = store.acquire_lock(id).await?;
    let outcome = undeploy_nanostore_pipeline_locked(
        store,
        id,
        tenant_id,
        ingest_base_urls,
        internal_token,
        progress,
    )
    .await;
    lock.release().await;
    outcome
}

async fn undeploy_nanostore_pipeline_locked(
    store: &dyn PipelineSyncStore,
    id: Uuid,
    tenant_id: &str,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    progress: &dyn DeployProgress,
) -> Result<DeploymentResult, ApiError> {
    progress.phase(DeployPhase::Rendering);
    let source = store.get(id).await?;
    ensure_nanostore_supported_source_kind(&source)?;

    let ingest_nodes = dedupe_urls(ingest_base_urls);
    if ingest_nodes.is_empty() {
        let msg = "No NanoStore ingest nodes configured (NANO_OCSF_INGEST_URLS / NANO_OCSF_INGEST_URL)".to_string();
        return Ok(store
            .record_failure(id, DeploymentAction::Undeploy, &msg, false)
            .await?);
    }

    let identity = resolve_pipeline_identity(&source);
    let log_source_tid = typeid::encode(typeid::log_source::PREFIX, &source.id);
    let live_status = fanout_fetch_pipeline_status(&ingest_nodes, tenant_id, internal_token).await;
    let mut names_to_delete = deployed_names_for_source(&live_status, tenant_id, &log_source_tid);
    if !names_to_delete.iter().any(|n| n == &identity.name) {
        names_to_delete.push(identity.name.clone());
    }

    let active_version = store.get_active_version(id).await?;
    let prior_deployed_item =
        deployed_item_for_source(&live_status, tenant_id, &log_source_tid, &identity.name);
    let prior = PriorPipelineSnapshot::from_source(
        &source,
        active_version.as_ref(),
        prior_deployed_item,
        &identity,
        tenant_id,
    )
    .await;

    progress.phase(DeployPhase::Promoting);
    let mut comp_nodes_set: HashSet<String> = HashSet::new();
    let mut all_failed: Vec<NodeSyncFailure> = Vec::new();
    for pname in &names_to_delete {
        let fanout = fanout_delete_pipeline_from_ingest(
            &ingest_nodes,
            tenant_id,
            pname,
            Some(&log_source_tid),
            internal_token,
        )
        .await;
        comp_nodes_set.extend(compensation_target_nodes(&fanout));
        all_failed.extend(fanout.failed_nodes);
    }
    let comp_nodes: Vec<String> = comp_nodes_set.into_iter().collect();

    if !all_failed.is_empty() {
        progress.phase(DeployPhase::RollingBack);
        prior
            .compensate_undeploy(&comp_nodes, internal_token)
            .await;
        let msg = format_fanout_failures("undeploy", &all_failed);
        return Ok(store
            .record_failure(id, DeploymentAction::Undeploy, &msg, false)
            .await?);
    }

    progress.phase(DeployPhase::Activating);
    match store.commit_undeploy(id).await {
        Ok(result) => Ok(result),
        Err(err) => {
            // P2-3: If the source was concurrently deleted (`NotFound`), do NOT re-promote it!
            if !matches!(
                err,
                LogSourceServiceError::RepositoryError(LogSourceRepositoryError::NotFound(_))
            ) {
                progress.phase(DeployPhase::RollingBack);
                prior
                    .compensate_undeploy(&comp_nodes, internal_token)
                    .await;
            }
            Err(err.into())
        }
    }
}

/// Zero-Vector NanoStore revert: acquires cross-replica advisory lock; when `source.enabled`,
/// compiles the target version's VRL (failing closed 422 if it uses Vector-only stages) and fans
/// out `POST /internal/parsers/pipeline/promote` with `force: true` BEFORE committing the reverted
/// version in PG so ingest immediately runs the restored pipeline (and PG/ingest never drift).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn revert_nanostore_pipeline(
    store: &dyn PipelineSyncStore,
    id: Uuid,
    version_id: i32,
    tenant_id: &str,
    user_id: Option<Uuid>,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
) -> Result<(LogSourceVersion, bool), ApiError> {
    let lock = store.acquire_lock(id).await?;
    let outcome = revert_nanostore_pipeline_locked(
        store,
        id,
        version_id,
        tenant_id,
        user_id,
        ingest_base_urls,
        internal_token,
    )
    .await;
    lock.release().await;
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn revert_nanostore_pipeline_locked(
    store: &dyn PipelineSyncStore,
    id: Uuid,
    version_id: i32,
    tenant_id: &str,
    user_id: Option<Uuid>,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
) -> Result<(LogSourceVersion, bool), ApiError> {
    let source = store.get(id).await?;
    ensure_nanostore_supported_source_kind(&source)?;
    let target = store.get_version(version_id).await?;
    if target.log_source_id != id {
        return Err(LogSourceServiceError::DeploymentFailed(
            "Version does not belong to this log source".to_string(),
        )
        .into());
    }

    if !source.enabled {
        let version = store.revert_to_version(id, version_id, user_id).await?;
        return Ok((version, false));
    }

    let compiled_vrl = compile_source_to_nanostore_vrl(
        &target.parser_vrl,
        target.extension_enabled,
        target.extension_vrl.as_deref(),
    )
    .await?;

    let ingest_nodes = dedupe_urls(ingest_base_urls);
    if ingest_nodes.is_empty() {
        return Err(ApiError::ServiceUnavailable(
            "No NanoStore ingest nodes configured (NANO_OCSF_INGEST_URLS / NANO_OCSF_INGEST_URL)"
                .to_string(),
        ));
    }

    let log_source_tid = typeid::encode(typeid::log_source::PREFIX, &source.id);
    let live_status = fanout_fetch_pipeline_status(&ingest_nodes, tenant_id, internal_token).await;
    let prior_version = store.get_active_version(id).await?;

    // P2-1 (Round 3): Revert restores the target version's VRL under the source's currently
    // deployed identity (never adopting unpublished working-copy `match_values` / `source_type`).
    let working_identity = resolve_pipeline_identity(&source);
    let identity = prior_version
        .as_ref()
        .and_then(|pv| {
            live_deployed_identity_for_revision(
                &live_status,
                tenant_id,
                &log_source_tid,
                pv.version_number as i64,
                &working_identity.name,
            )
        })
        .or_else(|| {
            deployed_item_for_source(&live_status, tenant_id, &log_source_tid, &working_identity.name)
                .map(|item| PipelineIdentity {
                    name: item.name.clone(),
                    match_values: item.match_values.clone(),
                })
        })
        .unwrap_or(working_identity);
    validate_pipeline_identity_non_privileged(&identity)?;
    ensure_no_pipeline_identity_conflict(store, id, &identity).await?;

    let prior_deployed_names = deployed_names_for_source(&live_status, tenant_id, &log_source_tid);
    let prior_deployed_item =
        deployed_item_for_source(&live_status, tenant_id, &log_source_tid, &identity.name);

    let next_rev = store.next_version_number(id).await? as i64;
    let prior = PriorPipelineSnapshot::from_source(
        &source,
        prior_version.as_ref(),
        prior_deployed_item,
        &identity,
        tenant_id,
    )
    .await;

    let promote_req = PipelinePromoteRequest {
        tenant_id: tenant_id.to_string(),
        name: identity.name.clone(),
        match_values: identity.match_values.clone(),
        vrl_source: compiled_vrl,
        ocsf_version: Some("1.10.0".to_string()),
        revision: Some(next_rev),
        log_source_id: Some(log_source_tid.clone()),
        force: true,
    };

    let fanout = fanout_promote_pipeline_to_ingest(&ingest_nodes, &promote_req, internal_token).await;
    if !fanout.failed_nodes.is_empty() {
        let comp_nodes = compensation_target_nodes(&fanout);
        prior
            .compensate_promote(&comp_nodes, internal_token)
            .await;
        return Err(ApiError::ServiceUnavailable(format_fanout_failures(
            "revert promote",
            &fanout.failed_nodes,
        )));
    }

    match store.revert_to_version(id, version_id, user_id).await {
        Ok(version) => {
            cleanup_renamed_prior_pipelines(
                &ingest_nodes,
                tenant_id,
                &log_source_tid,
                &identity.name,
                &prior_deployed_names,
                internal_token,
            )
            .await;
            Ok((version, true))
        }
        Err(err) => {
            if matches!(
                err,
                LogSourceServiceError::RepositoryError(LogSourceRepositoryError::NotFound(_))
            ) {
                prior
                    .compensate_deleted(&fanout.synced_nodes, internal_token)
                    .await;
            } else {
                prior
                    .compensate_promote(&fanout.synced_nodes, internal_token)
                    .await;
            }
            Err(err.into())
        }
    }
}

/// Best-effort cleanup of tenant pipeline overrides after deleting log source(s) in NanoStore mode
/// so no ghost pipeline stays loaded in memory or on disk. (Any transient failure is also healed
/// automatically by the periodic reconciler's stray-pipeline cleanup pass.)
pub(crate) async fn cleanup_deleted_nanostore_pipelines(
    deleted_sources: &[LogSource],
    tenant_id: &str,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
) {
    let nodes = dedupe_urls(ingest_base_urls);
    if nodes.is_empty() {
        return;
    }
    let live_status = fanout_fetch_pipeline_status(&nodes, tenant_id, internal_token).await;
    for source in deleted_sources {
        if source.kind != "log" {
            continue;
        }
        let log_source_tid = typeid::encode(typeid::log_source::PREFIX, &source.id);
        let identity = resolve_pipeline_identity(source);
        let mut names = deployed_names_for_source(&live_status, tenant_id, &log_source_tid);
        if !names.iter().any(|n| n == &identity.name) {
            names.push(identity.name);
        }
        for pname in names {
            let fanout = fanout_delete_pipeline_from_ingest(
                &nodes,
                tenant_id,
                &pname,
                Some(&log_source_tid),
                internal_token,
            )
            .await;
            if !fanout.failed_nodes.is_empty() {
                tracing::warn!(
                    log_source_id = %source.id,
                    pipeline = %pname,
                    tenant_id = %tenant_id,
                    failed = ?fanout.failed_nodes,
                    "Best-effort NanoStore pipeline delete after log source removal encountered failures"
                );
            }
        }
    }
}

/// Decide whether an enabled `kind == "log"` source should be pushed as a NanoStore pipeline
/// override during startup / periodic reconciliation.
///
/// P1-7 invariant: ONLY sources with an active `log_source_versions` snapshot (`Some(v)`) are
/// eligible — unpublished working-copy edits in `log_sources.parser_vrl` are NEVER reconciled live!
///
/// Reconciles ONLY active versions that have been authored/published as pipelines or customized:
/// - Active version contains a `# nano-pipe-v2` stored plan, OR
/// - Active version has an enabled non-empty `extension_vrl`, OR
/// - Active version has a non-Forge `change_reason != FORGED_VERSION_CHANGE_REASON`.
///
/// Skips unedited built-in/repository imports without a published version and skips pure
/// Forge-managed rows (reconciled by `reconcile_forged_parsers_to_ingest`).
pub(crate) fn should_reconcile_as_nanostore_pipeline(
    source: &LogSource,
    active_version: Option<&LogSourceVersion>,
) -> bool {
    if !source.enabled || source.kind != "log" {
        return false;
    }
    let Some(v) = active_version else {
        return false;
    };
    if v.parser_vrl.starts_with(pipe::HEADER) {
        return true;
    }
    if v.extension_enabled && v.extension_vrl.as_deref().is_some_and(|e| !e.trim().is_empty()) {
        return true;
    }
    v.change_reason != FORGED_VERSION_CHANGE_REASON
}

fn node_already_matches(
    live_items: Option<&Vec<PipelineStatusItem>>,
    tenant_id: &str,
    name: &str,
    revision: Option<i64>,
    vrl_sha256: &str,
    match_values: &[String],
    log_source_tid: &str,
) -> bool {
    let Some(items) = live_items else {
        return false;
    };
    items.iter().any(|item| {
        item.tenant_id == tenant_id
            && item.name == name
            && item.revision == revision
            && item.vrl_sha256 == vrl_sha256
            && item.match_values == match_values
            && item.log_source_id.as_deref() == Some(log_source_tid)
    })
}

/// Reconcile all enabled customized/pipeline `log_sources` in PostgreSQL to every configured
/// NanoStore ingest node:
/// - Acquires non-blocking cross-replica advisory locks (`try_acquire_lock`) per source.
/// - Queries `/internal/parsers/pipeline/status` to skip no-op pushes when `(revision, vrl_sha256,
///   match_values, log_source_id)` already match (P2-3: zero disk writes / generation bumps).
/// - When `scope_filter` is `None` (or unrestricted), runs a stray-pipeline cleanup pass that
///   DELETEs any `log_source_id`-owned live pipeline on ingest that no longer maps to an eligible
///   enabled PG source (P1-4, P1-6), skipping any `log_source_id` currently in-flight.
pub(crate) async fn reconcile_nanostore_pipelines_to_ingest(
    store: &dyn PipelineSyncStore,
    tenant_id: &str,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    scope_filter: Option<&ScopeSet>,
) -> Result<PipelineReconcileReport, ApiError> {
    reconcile_nanostore_pipelines_to_ingest_with_pool(
        store,
        tenant_id,
        ingest_base_urls,
        internal_token,
        scope_filter,
        None,
    )
    .await
}

pub(crate) async fn reconcile_nanostore_pipelines_to_ingest_with_pool(
    store: &dyn PipelineSyncStore,
    tenant_id: &str,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    scope_filter: Option<&ScopeSet>,
    pg_pool: Option<&sqlx::PgPool>,
) -> Result<PipelineReconcileReport, ApiError> {
    let ingest_nodes = dedupe_urls(ingest_base_urls);
    if ingest_nodes.is_empty() && pg_pool.is_none() {
        return Ok(PipelineReconcileReport::default());
    }

    let (live_status_by_node, mut status_warnings) = if ingest_nodes.is_empty() {
        (HashMap::new(), Vec::new())
    } else {
        fanout_fetch_pipeline_status_with_warnings(&ingest_nodes, tenant_id, internal_token).await
    };

    // P2-2 (Round 3): Surface a clear warning whenever pipelines are deployed to a non-"default"
    // `NANO_TENANT_ID` (static-key ingest traffic routes to "default" unless
    // `allow_static_key_tenant_header` is enabled or tenant-bound ingest tokens are used).
    if tenant_id != "default" {
        let note = format!(
            "NanoStore pipelines are scoped to tenant '{tenant_id}' (NANO_TENANT_ID); static-key ingest traffic routes to tenant 'default' unless allow_static_key_tenant_header is enabled or tenant-bound ingest tokens are used"
        );
        if !status_warnings.iter().any(|w| w == &note) {
            status_warnings.push(note.clone());
        }
        tracing::warn!(tenant_id = %tenant_id, "{note}");
    }

    let enabled = store.list_enabled_with_active_versions().await?;
    let mut report = PipelineReconcileReport {
        total_enabled_sources: enabled.len(),
        warnings: status_warnings,
        ..Default::default()
    };

    let mut expected_owner_by_name: HashMap<String, String> = HashMap::new();
    let mut expected_owner_by_alias: HashMap<String, String> = HashMap::new();
    let mut canonical_pipelines: Vec<PipelinePromoteRequest> = Vec::new();
    let mut in_flight_tids: HashSet<String> = HashSet::new();
    let mut skipped_for_incomplete_snapshot = false;

    for (source, active_version) in enabled {
        if let Some(scope) = scope_filter {
            if !log_source_allowed_for_scope(&source, scope) {
                report.skipped_sources += 1;
                continue;
            }
        }
        if !should_reconcile_as_nanostore_pipeline(&source, active_version.as_ref()) {
            report.skipped_sources += 1;
            continue;
        }

        let log_source_tid = typeid::encode(typeid::log_source::PREFIX, &source.id);
        let lock = match store.try_acquire_lock(source.id).await? {
            Some(l) => l,
            None => {
                report.skipped_in_flight += 1;
                in_flight_tids.insert(log_source_tid);
                continue;
            }
        };

        // Re-read under cross-replica lock so we never push stale pre-mutation state!
        // P1-B: Only treat `NotFound` as a deleted source; any transient DB error marks the
        // source in-flight & failed so the stray-pruning pass NEVER deletes its live pipeline!
        let fresh_source = match store.get(source.id).await {
            Ok(s) => s,
            Err(LogSourceServiceError::RepositoryError(LogSourceRepositoryError::NotFound(_))) => {
                lock.release().await;
                report.skipped_sources += 1;
                continue;
            }
            Err(err) => {
                lock.release().await;
                in_flight_tids.insert(log_source_tid);
                report.failed_operations += ingest_nodes.len();
                tracing::warn!(
                    log_source_id = %source.id,
                    error = %err,
                    "Transient PostgreSQL error reading log source during NanoStore reconciliation; preserving live pipeline"
                );
                continue;
            }
        };
        let fresh_active = match store.get_active_version(source.id).await {
            Ok(av) => av,
            Err(err) => {
                lock.release().await;
                in_flight_tids.insert(log_source_tid);
                report.failed_operations += ingest_nodes.len();
                tracing::warn!(
                    log_source_id = %source.id,
                    error = %err,
                    "Transient PostgreSQL error reading active version during NanoStore reconciliation; preserving live pipeline"
                );
                continue;
            }
        };
        if !should_reconcile_as_nanostore_pipeline(&fresh_source, fresh_active.as_ref()) {
            lock.release().await;
            report.skipped_sources += 1;
            continue;
        }
        let Some(active_ver) = fresh_active else {
            lock.release().await;
            report.skipped_sources += 1;
            continue;
        };

        // P1-D: Pin the reconciler to the live deployed `(name, match_values)` already serving
        // `active_ver.version_number` so unpublished working-copy edits to `match_values` or
        // `source_type` never hijack traffic or prune the active pipeline before publish.
        let working_identity = resolve_pipeline_identity(&fresh_source);
        let identity = live_deployed_identity_for_revision(
            &live_status_by_node,
            tenant_id,
            &log_source_tid,
            active_ver.version_number as i64,
            &working_identity.name,
        )
        .unwrap_or(working_identity);

        if let Err(err) = validate_pipeline_identity_non_privileged(&identity) {
            lock.release().await;
            skipped_for_incomplete_snapshot = true;
            report.failed_operations += ingest_nodes.len();
            tracing::warn!(
                log_source_id = %fresh_source.id,
                name = %fresh_source.name,
                error = %err,
                "Skipping privileged pipeline identity during NanoStore reconciliation"
            );
            continue;
        }

        // P2-5: Detect BOTH duplicate canonical pipeline names AND overlapping match_values aliases.
        if let Some(existing_owner) = expected_owner_by_name.get(&identity.name) {
            if existing_owner != &log_source_tid {
                lock.release().await;
                skipped_for_incomplete_snapshot = true;
                report.failed_operations += ingest_nodes.len();
                tracing::warn!(
                    log_source_id = %fresh_source.id,
                    pipeline = %identity.name,
                    existing_owner = %existing_owner,
                    "Duplicate NanoStore pipeline identity detected during reconciliation; skipping conflicting source"
                );
                continue;
            }
        }
        if let Some((alias, existing_owner)) = identity.match_values.iter().find_map(|alias| {
            expected_owner_by_alias
                .get(alias)
                .filter(|owner| *owner != &log_source_tid)
                .map(|owner| (alias.as_str(), owner.as_str()))
        }) {
            lock.release().await;
            skipped_for_incomplete_snapshot = true;
            report.failed_operations += ingest_nodes.len();
            tracing::warn!(
                log_source_id = %fresh_source.id,
                pipeline = %identity.name,
                alias = %alias,
                existing_owner = %existing_owner,
                "Overlapping NanoStore pipeline match alias detected during reconciliation; skipping conflicting source"
            );
            continue;
        }
        expected_owner_by_name.insert(identity.name.clone(), log_source_tid.clone());
        for alias in &identity.match_values {
            expected_owner_by_alias.insert(alias.clone(), log_source_tid.clone());
        }
        report.eligible_pipelines += 1;

        let compiled_vrl = match compile_source_to_nanostore_vrl(
            &active_ver.parser_vrl,
            active_ver.extension_enabled,
            active_ver.extension_vrl.as_deref(),
        )
        .await
        {
            Ok(vrl) => vrl,
            Err(err) => {
                lock.release().await;
                // NAN-6314: the snapshot keeps what it has for this source, so that this source
                // does not hold up changes to the others. Without an entry it stays incomplete:
                // publishing it would remove the pipeline from the nodes.
                let published = match pg_pool {
                    Some(pool) => published_pipeline(pool, tenant_id, &log_source_tid).await,
                    None => None,
                };
                let published = published.filter(|entry| {
                    let is_ours = |owner: Option<&String>| owner.is_none_or(|o| *o == log_source_tid);
                    is_ours(expected_owner_by_name.get(&entry.name))
                        && entry.match_values.iter().all(|v| is_ours(expected_owner_by_alias.get(v)))
                });
                if let Some(entry) = published {
                    expected_owner_by_name.insert(entry.name.clone(), log_source_tid.clone());
                    for alias in &entry.match_values {
                        expected_owner_by_alias.insert(alias.clone(), log_source_tid.clone());
                    }
                    canonical_pipelines.push(entry);
                } else {
                    skipped_for_incomplete_snapshot = true;
                }
                report.failed_operations += ingest_nodes.len();
                tracing::warn!(
                    log_source_id = %fresh_source.id,
                    name = %fresh_source.name,
                    error = %err,
                    "Skipping uncompilable pipeline during NanoStore reconciliation"
                );
                continue;
            }
        };

        let eff_rev = Some(active_ver.version_number as i64);
        let vrl_sha = sha256_hex(compiled_vrl.as_bytes());
        let promote_req = PipelinePromoteRequest {
            tenant_id: tenant_id.to_string(),
            name: identity.name.clone(),
            match_values: identity.match_values.clone(),
            vrl_source: compiled_vrl,
            ocsf_version: Some("1.10.0".to_string()),
            revision: eff_rev,
            log_source_id: Some(log_source_tid.clone()),
            force: true,
        };
        if pg_pool.is_some() {
            canonical_pipelines.push(promote_req.clone());
        }
        let mut nodes_needing_push = Vec::new();
        for node in &ingest_nodes {
            if node_already_matches(
                live_status_by_node.get(node),
                tenant_id,
                &identity.name,
                eff_rev,
                &vrl_sha,
                &identity.match_values,
                &log_source_tid,
            ) {
                report.unchanged_operations += 1;
            } else {
                nodes_needing_push.push(node.clone());
            }
        }

        if !nodes_needing_push.is_empty() {
            let fanout = fanout_promote_pipeline_to_ingest(
                &nodes_needing_push,
                &promote_req,
                internal_token,
            )
            .await;
            report.synced_operations += fanout.synced_nodes.len();
            // P1-A: Count EVERY failed node (including HTTP 409 ownership conflicts) as a real
            // failure — NEVER mask drift or conflicts as synced!
            report.failed_operations += fanout.failed_nodes.len();
            if !fanout.failed_nodes.is_empty() {
                tracing::warn!(
                    log_source_id = %fresh_source.id,
                    pipeline = %identity.name,
                    failed = ?fanout.failed_nodes,
                    "NanoStore pipeline reconciliation encountered node failures"
                );
            }
        }

        lock.release().await;
    }

    // P1-4, P1-6 & LC-2: Stray-pipeline cleanup pass. Uses `artifact_deny_set()` rather than
    // `deny_set()` so callers with only the row-filter-only `audit` deny (NAN-2219; privileged
    // `audit` can never be a NanoStore pipeline) still prune strays on `deploy-all`, while
    // per-source RBAC-scoped callers never prune pipelines outside their scope.
    let can_prune_strays = scope_filter.is_none_or(|s| s.artifact_deny_set().is_empty());
    if can_prune_strays {
        for (node, items) in &live_status_by_node {
            for item in items {
                if item.tenant_id != tenant_id {
                    continue;
                }
                let Some(ref ls_tid) = item.log_source_id else {
                    // Unmanaged/manual pipeline without a log_source_id — leave untouched.
                    continue;
                };
                if in_flight_tids.contains(ls_tid) {
                    continue;
                }
                if expected_owner_by_name.get(&item.name) == Some(ls_tid) {
                    continue;
                }
                let Ok(uuid) = typeid::decode(typeid::log_source::PREFIX, ls_tid) else {
                    // Non-log_source TypeID — leave untouched.
                    continue;
                };
                // Try locking the stray source ID so we never prune a pipeline being concurrently
                // published on another replica!
                let stray_lock = match store.try_acquire_lock(uuid).await {
                    Ok(Some(guard)) => guard,
                    Ok(None) => {
                        report.skipped_in_flight += 1;
                        continue;
                    }
                    Err(err) => {
                        report.failed_operations += 1;
                        tracing::warn!(
                            node = %node,
                            pipeline = %item.name,
                            log_source_id = %ls_tid,
                            error = %err,
                            "Transient PostgreSQL error acquiring lock before stray prune; preserving live pipeline"
                        );
                        continue;
                    }
                };
                // P1-B: Confirm deletion or confirmed disabled/ineligible/stale state under lock!
                // On ANY transient PostgreSQL error, skip pruning and record a failure so a DB
                // blip can NEVER strip an active redaction/filter pipeline!
                match store.get(uuid).await {
                    Err(LogSourceServiceError::RepositoryError(
                        LogSourceRepositoryError::NotFound(_),
                    )) => {
                        // Confirmed deleted in PostgreSQL -> safe to prune!
                    }
                    Err(err) => {
                        stray_lock.release().await;
                        report.failed_operations += 1;
                        tracing::warn!(
                            node = %node,
                            pipeline = %item.name,
                            log_source_id = %ls_tid,
                            error = %err,
                            "Transient PostgreSQL error reading source during stray prune; preserving live pipeline"
                        );
                        continue;
                    }
                    Ok(s) => match store.get_active_version(uuid).await {
                        Err(err) => {
                            stray_lock.release().await;
                            report.failed_operations += 1;
                            tracing::warn!(
                                node = %node,
                                pipeline = %item.name,
                                log_source_id = %ls_tid,
                                error = %err,
                                "Transient PostgreSQL error reading active version during stray prune; preserving live pipeline"
                            );
                            continue;
                        }
                        Ok(av) => {
                            let still_active_identity =
                                should_reconcile_as_nanostore_pipeline(&s, av.as_ref())
                                    && (resolve_pipeline_identity(&s).name == item.name
                                        || av.as_ref().is_some_and(|v| {
                                            item.revision == Some(v.version_number as i64)
                                        }));
                            if still_active_identity {
                                stray_lock.release().await;
                                continue;
                            }
                        }
                    },
                }

                let del = fanout_delete_pipeline_from_ingest(
                    std::slice::from_ref(node),
                    tenant_id,
                    &item.name,
                    Some(ls_tid),
                    internal_token,
                )
                .await;
                stray_lock.release().await;
                if del.failed_nodes.is_empty() {
                    report.pruned_stray_pipelines += 1;
                } else {
                    report.failed_operations += del.failed_nodes.len();
                    tracing::warn!(
                        node = %node,
                        pipeline = %item.name,
                        log_source_id = %ls_tid,
                        failed = ?del.failed_nodes,
                        "Failed to prune stray NanoStore pipeline during reconciliation"
                    );
                }
            }
        }
    }

    // Publish canonical compiled pipelines snapshot into PostgreSQL `nanostore_control_state`
    // ONLY when the pass is unrestricted AND complete (zero skipped/in-flight/failed sources),
    // so an incomplete pass can NEVER cause HPA pods to delete active redaction/filter pipelines.
    // `publish_control_state` is SQL-idempotent (`IS DISTINCT FROM`), eliminating process-local
    // cache drift across multi-replica API deployments.
    if let Some(pool) = pg_pool {
        if can_prune_strays && in_flight_tids.is_empty() && !skipped_for_incomplete_snapshot {
            let payload = serde_json::json!({ "pipelines": &canonical_pipelines });
            if let Err(err) = nanosiem_core::nanostore_control_plane::publish_control_state(
                pool,
                nanosiem_core::nanostore_control_plane::DOMAIN_PIPELINES,
                &payload,
            )
            .await
            {
                tracing::warn!(
                    error = %err,
                    "Failed publishing pipelines snapshot to nanostore_control_state"
                );
            }
        }
    }

    Ok(report)
}

/// What the last published snapshot has for this log source.
async fn published_pipeline(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    log_source_tid: &str,
) -> Option<PipelinePromoteRequest> {
    use nanosiem_core::nanostore_control_plane::{read_control_state, DOMAIN_PIPELINES};
    let mut snapshot = match read_control_state(pool, DOMAIN_PIPELINES).await {
        Ok(snapshot) => snapshot?,
        Err(err) => {
            tracing::warn!(error = %err, "Failed reading the published pipelines snapshot");
            return None;
        }
    };
    let entries: Vec<PipelinePromoteRequest> =
        serde_json::from_value(snapshot.get_mut("pipelines")?.take()).ok()?;
    entries.into_iter().find(|entry| {
        entry.tenant_id == tenant_id && entry.log_source_id.as_deref() == Some(log_source_tid)
    })
}

/// Convenience entrypoint reconciling PostgreSQL `log_sources` pipelines against all active
/// Multi-VM ingest nodes (`nanostore_ingest_nodes`, falling back to `resolve_forge_ingest_base_urls()`)
/// and publishing the canonical compiled snapshot into `nanostore_control_state.pipelines`.
pub(crate) async fn reconcile_pg_nanostore_pipelines_to_ingest(
    pool: &sqlx::PgPool,
    service: &LogSourceService,
) -> Result<PipelineReconcileReport, ApiError> {
    let ingest_urls =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(pool).await;
    let tenant_id = nanostore_pipeline_tenant_id();
    let token = resolve_internal_control_token();
    let store = ServicePipelineSyncStore::new(service);
    reconcile_nanostore_pipelines_to_ingest_with_pool(
        &store,
        &tenant_id,
        &ingest_urls,
        token.as_deref(),
        None,
        Some(pool),
    )
    .await
}

/// Best-effort wrapper around [`reconcile_pg_nanostore_pipelines_to_ingest`] used after Etch
/// forged parser promotion so stale `.pipelines/` entries are removed from PostgreSQL
/// `nanostore_control_state.pipelines` too, logging warnings explicitly instead of swallowing
/// reconciliation errors (`NAN-6222`).
pub(crate) async fn reconcile_pg_nanostore_pipelines_best_effort(
    pool: &sqlx::PgPool,
    service: &LogSourceService,
    context: &str,
) {
    if let Err(err) = reconcile_pg_nanostore_pipelines_to_ingest(pool, service).await {
        tracing::warn!(
            context = %context,
            error = %format!("{err:#}"),
            "failed reconciling NanoStore .pipelines/ control state after forged parser promotion (non-fatal)"
        );
    }
}

fn normalize_pipeline_match_slug(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let base = trimmed.strip_suffix("_ocsf").unwrap_or(&trimmed);
    let mut out = String::with_capacity(base.len());
    let mut prev_us = false;
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    out.trim_end_matches('_').to_string()
}

/// Eliminate `.pipelines/` shadowing on `nano-spool` nodes after an `ocsf-forge` (`auto_parsers/`)
/// parser is promoted (`NAN-6222`).
///
/// Because `nano-spool`'s `ParserRegistry` gives `.pipelines/` highest precedence over
/// `auto_parsers/`, any stale `.pipelines/<tenant>/<route>.json` override (from an earlier manual
/// deploy or generated-library VRL) would shadow the freshly promoted Etch parser forever.
///
/// - If the linked `LogSource` is in Manual mode (`!auto_heal_enabled`) with a non-forged active
///   version, leaves its `.pipelines/` entry strictly untouched.
/// - If the linked `LogSource` (evaluated from `active_version` snapshot per P1-7, NEVER
///   unpublished working-copy edits) carries an enabled `extension_vrl` or a `# nano-pipe-v2`
///   visual plan, re-syncs the `.pipelines/` entry using that active snapshot so PII redaction /
///   pipe plans are never dropped.
/// - Otherwise deletes every `.pipelines/` entry in `tenant_id` whose `log_source_id`, pipeline
///   `name`, or any `match_values` overlaps the promoted parser / `LogSource`, NEVER deleting a
///   pipeline owned by a different `log_source_id` (or any owned pipeline when `log_source` is
///   `None` / uninspected).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn clear_shadowing_nanostore_pipelines_for_forged_parser(
    ingest_base_urls: &[String],
    tenant_id: &str,
    internal_token: Option<&str>,
    log_source: Option<&LogSource>,
    active_version: Option<&LogSourceVersion>,
    promoted_source_type: &str,
    source_hint: Option<&str>,
    parser_name: &str,
) -> usize {
    let nodes = dedupe_urls(ingest_base_urls);
    if nodes.is_empty() {
        return 0;
    }

    if let Some(ls) = log_source {
        // P1-3: Manual mode with a non-forged active version (or unversioned custom VRL) must
        // NEVER have its `.pipelines/` override deleted by an Etch promotion/repair.
        if !ls.auto_heal_enabled
            && active_version.is_none_or(|v| v.change_reason != FORGED_VERSION_CHANGE_REASON)
        {
            return 0;
        }
        // P1-7 invariant: evaluate extension / `# nano-pipe-v2` strictly from the active
        // `log_source_versions` snapshot when available, NEVER the unversioned working copy!
        let (effective_vrl, effective_ext_enabled, effective_ext_vrl) = match active_version {
            Some(ver) => (
                ver.parser_vrl.as_str(),
                ver.extension_enabled,
                ver.extension_vrl.as_deref(),
            ),
            None => (
                ls.parser_vrl.as_str(),
                ls.extension_enabled,
                ls.extension_vrl.as_deref(),
            ),
        };
        let has_extension =
            effective_ext_enabled && effective_ext_vrl.is_some_and(|e| !e.trim().is_empty());
        let is_pipe_plan = effective_vrl.starts_with(pipe::HEADER);
        if ls.enabled && ls.kind == "log" && (has_extension || is_pipe_plan) {
            let identity = resolve_pipeline_identity(ls);
            let log_source_tid = typeid::encode(typeid::log_source::PREFIX, &ls.id);
            let ext_vrl = has_extension.then_some(effective_ext_vrl).flatten();
            match compile_source_to_nanostore_vrl(
                effective_vrl,
                has_extension,
                ext_vrl,
            )
            .await
            {
                Ok(compiled_vrl) => {
                    let req = PipelinePromoteRequest {
                        tenant_id: tenant_id.to_string(),
                        name: identity.name.clone(),
                        match_values: identity.match_values,
                        vrl_source: compiled_vrl,
                        ocsf_version: Some("1.10.0".to_string()),
                        revision: active_version.map(|v| v.version_number as i64),
                        log_source_id: Some(log_source_tid),
                        force: true,
                    };
                    let outcome =
                        fanout_promote_pipeline_to_ingest(&nodes, &req, internal_token).await;
                    if !outcome.failed_nodes.is_empty() {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            pipeline = %identity.name,
                            failed_nodes = outcome.failed_nodes.len(),
                            "Re-syncing extension-backed .pipelines/ override after forge promote had node failures"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        pipeline = %identity.name,
                        error = %format!("{err:#}"),
                        "Failed compiling extension-backed active_version while preserving .pipelines/ override"
                    );
                }
            }
            return 0;
        }
    }

    let status_by_node = fanout_fetch_pipeline_status(&nodes, tenant_id, internal_token).await;
    if status_by_node.is_empty() {
        return 0;
    }

    let log_source_tid = log_source.map(|ls| typeid::encode(typeid::log_source::PREFIX, &ls.id));
    let mut exact_keys: HashSet<String> = HashSet::new();
    let mut slug_keys: HashSet<String> = HashSet::new();
    let mut add_key = |raw: &str| {
        let lc = raw.trim().to_ascii_lowercase();
        if lc.is_empty() || GENERIC_TRANSPORT_NAMES.contains(&lc.as_str()) {
            return;
        }
        exact_keys.insert(lc.clone());
        if let Some(stripped) = lc.strip_suffix("_ocsf") {
            if !stripped.is_empty() {
                exact_keys.insert(stripped.to_string());
            }
        }
        let slug = normalize_pipeline_match_slug(&lc);
        if !slug.is_empty() && !GENERIC_TRANSPORT_NAMES.contains(&slug.as_str()) {
            slug_keys.insert(slug);
        }
    };

    add_key(promoted_source_type);
    add_key(parser_name);
    if let Some(hint) = source_hint {
        add_key(hint);
    }
    if let Some(ls) = log_source {
        add_key(&ls.name);
        add_key(&safe_name(&ls.name));
        add_key(&ls.source_type);
        add_key(&source_route_key(ls));
        let identity = resolve_pipeline_identity(ls);
        add_key(&identity.name);
        for mv in &identity.match_values {
            add_key(mv);
        }
        if let Some(mvs) = ls.match_values.as_deref() {
            for mv in mvs {
                add_key(mv);
            }
        }
        for rk in source_route_keys(ls) {
            add_key(&rk);
        }
    }

    let mut to_delete: Vec<String> = Vec::new();
    let mut seen_delete: HashSet<String> = HashSet::new();
    for items in status_by_node.values() {
        for item in items {
            if item.tenant_id != tenant_id {
                continue;
            }
            // P1-3: Fail closed on ownership!
            // - If we have a linked `LogSource`, NEVER delete a pipeline owned by a DIFFERENT
            //   `log_source_id` even if match_values overlap.
            // - If `log_source` is `None` (uninspected), NEVER delete a pipeline that carries ANY
            //   `log_source_id` because it may belong to an extension-backed, `# nano-pipe-v2`,
            //   or Manual-mode `LogSource`.
            match (&log_source_tid, item.log_source_id.as_deref()) {
                (Some(expected_tid), Some(owner_tid)) if owner_tid != expected_tid => {
                    continue;
                }
                (None, Some(_)) => {
                    continue;
                }
                _ => {}
            }
            let by_id = log_source_tid
                .as_deref()
                .is_some_and(|tid| item.log_source_id.as_deref() == Some(tid));
            let name_lc = item.name.trim().to_ascii_lowercase();
            let name_slug = normalize_pipeline_match_slug(&name_lc);
            let by_name = exact_keys.contains(&name_lc)
                || (!name_slug.is_empty() && slug_keys.contains(&name_slug));
            let by_match_val = item.match_values.iter().any(|mv| {
                let mv_lc = mv.trim().to_ascii_lowercase();
                let mv_slug = normalize_pipeline_match_slug(&mv_lc);
                exact_keys.contains(&mv_lc)
                    || (!mv_slug.is_empty() && slug_keys.contains(&mv_slug))
            });
            if (by_id || by_name || by_match_val) && seen_delete.insert(item.name.clone()) {
                to_delete.push(item.name.clone());
            }
        }
    }

    let mut cleared = 0usize;
    for name in to_delete {
        let outcome =
            fanout_delete_pipeline_from_ingest(&nodes, tenant_id, &name, None, internal_token)
                .await;
        if !outcome.synced_nodes.is_empty() || outcome.failed_nodes.is_empty() {
            cleared += 1;
            tracing::info!(
                tenant_id = %tenant_id,
                pipeline = %name,
                parser_name = %parser_name,
                deleted_nodes = outcome.synced_nodes.len(),
                "Cleared shadowing .pipelines/ override after ocsf-forge parser promotion (NAN-6222)"
            );
        } else {
            tracing::warn!(
                tenant_id = %tenant_id,
                pipeline = %name,
                parser_name = %parser_name,
                failed_nodes = outcome.failed_nodes.len(),
                "Failed clearing shadowing .pipelines/ override on one or more ingest nodes"
            );
        }
    }
    cleared
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::pipelines::NANOSTORE_UNSUPPORTED_PIPE_STAGE_CODE;
    use axum::http::StatusCode;
    use axum::routing::{delete as axum_delete, post as axum_post};
    use axum::Router;
    use nano_spool::ingest::registry::{compile_vrl, HotSwapParserMetadata, ParserRegistry};
    use nano_spool::ingest::server::{serve_with_config, IngestServerConfig, IngestSink};
    use nano_spool::types::OcsfRecord;
    use nanosiem_parsers::log_sources::deploy_jobs::NoProgress;
    use nanosiem_parsers::log_sources::LogSourceRepositoryError;
    use nanosiem_parsers::parsers::pipe::{Plan, Step};
    use serde_json::{json, Map, Value as JsonValue};
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};

    const TEST_TOKEN: &str = "nanostore-pipeline-sync-test-token-42";

    fn make_step(id: &str, name: &str, kind: &str, enabled: bool, config: JsonValue) -> Step {
        Step {
            id: id.to_string(),
            name: name.to_string(),
            kind: kind.to_string(),
            enabled,
            condition: None,
            config: config.as_object().cloned().unwrap_or_else(Map::new),
        }
    }

    fn builtin_okta_vrl() -> &'static str {
        r#"
parsed = parse_json!(.message)
. = {
    "class_uid": 3002,
    "category_uid": 3,
    "activity_id": 1,
    "time": 1700000000000,
    "metadata": {
        "version": "1.10.0",
        "log_source": "okta",
        "product": { "name": "Okta Builtin" }
    },
    "user": { "name": string!(parsed.actor_name) },
    "unmapped": { "origin": "builtin", "secret": to_string(parsed.secret) ?? "" }
}
"#
    }

    fn make_log_source(
        name: &str,
        source_type: &str,
        match_values: Option<Vec<String>>,
        parser_vrl: &str,
    ) -> LogSource {
        let now = Utc::now();
        LogSource {
            id: Uuid::new_v4(),
            name: name.to_string(),
            description: None,
            namespace: "default".to_string(),
            timezone: "UTC".to_string(),
            source_type: source_type.to_string(),
            dispatch_source_config_id: None,
            dispatch_source_config_type: None,
            parser_vrl: parser_vrl.to_string(),
            output_fields: None,
            extension_vrl: None,
            extension_enabled: false,
            category: Some("identity".to_string()),
            vendor: Some("Okta".to_string()),
            product: Some("Okta".to_string()),
            icon: None,
            color: None,
            match_field: None,
            match_pattern: None,
            match_values,
            validated: true,
            validation_error: None,
            deployed: false,
            deployed_at: None,
            first_deployed_at: None,
            enabled: false,
            auto_heal_enabled: true,
            lifecycle_status: "draft".to_string(),
            stale_alert_enabled: false,
            stale_threshold_minutes: 60,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            source_parser_repository_id: None,
            source_parser_path: None,
            source_parser_linked: false,
            created_at: now,
            updated_at: now,
            pipeline_updated_at: None,
        }
    }

    struct MockLockHandle {
        _guards: Vec<OwnedMutexGuard<()>>,
        _pool_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    }

    #[async_trait]
    impl PipelineLockHandle for MockLockHandle {
        async fn release(self: Box<Self>) {}
    }

    #[derive(Default)]
    struct MockStoreState {
        sources: HashMap<Uuid, LogSource>,
        versions: HashMap<Uuid, Vec<LogSourceVersion>>,
        locks: HashMap<Uuid, Arc<AsyncMutex<()>>>,
        pool_slots: Option<Arc<tokio::sync::Semaphore>>,
        next_version_id: i32,
        failed_deployments: Vec<(Uuid, String, String, bool)>,
        fail_commit_publish: bool,
        fail_commit_publish_not_found: bool,
        fail_commit_undeploy: bool,
        fail_get_transient: bool,
        fail_get_active_version_transient: bool,
        /// Optional one-shot mutation triggered right before `commit_deploy` validates CAS
        /// (simulates a concurrent working-copy edit arriving during fanout, P1-C).
        mutate_on_commit_deploy: Option<(Uuid, String)>,
    }

    /// NAN-6314: a full memory of compiled programs forgets the oldest, not all of them.
    #[test]
    fn a_new_program_replaces_only_the_oldest() {
        let mut compiled = CompiledPrograms::default();
        for i in 0..=COMPILED_REMEMBERED {
            compiled.remember(i.to_string());
            compiled.remember(i.to_string());
        }
        assert!(!compiled.contains("0"));
        assert!((1..=COMPILED_REMEMBERED).all(|i| compiled.contains(&i.to_string())));
        assert_eq!((compiled.known.len(), compiled.order.len()), (COMPILED_REMEMBERED, COMPILED_REMEMBERED));
    }

    /// A test process has no compile worker (NAN-6314). Every test that compiles
    /// a pipeline needs this; without it the result depends on which test ran first.
    fn permit_compiling() {
        nanosiem_parsers::parsers::test_sandbox::permit_in_process_for_test_harness();
        ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    }

    struct MockPipelineSyncStore {
        inner: StdMutex<MockStoreState>,
    }

    impl MockPipelineSyncStore {
        fn new() -> Self {
            permit_compiling();
            Self {
                inner: StdMutex::new(MockStoreState {
                    next_version_id: 1,
                    ..Default::default()
                }),
            }
        }

        fn with_max_pool_connections(max_conns: usize) -> Self {
            Self {
                inner: StdMutex::new(MockStoreState {
                    next_version_id: 1,
                    pool_slots: Some(Arc::new(tokio::sync::Semaphore::new(max_conns))),
                    ..Default::default()
                }),
            }
        }

        fn pool_slots(&self) -> Option<Arc<tokio::sync::Semaphore>> {
            self.inner.lock().unwrap().pool_slots.clone()
        }

        fn lock_for(&self, id: Uuid) -> Arc<AsyncMutex<()>> {
            let mut g = self.inner.lock().unwrap();
            Arc::clone(
                g.locks
                    .entry(id)
                    .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
            )
        }

        fn insert_source(&self, source: LogSource) {
            self.inner.lock().unwrap().sources.insert(source.id, source);
        }

        fn insert_version(&self, version: LogSourceVersion) {
            let mut g = self.inner.lock().unwrap();
            if version.id >= g.next_version_id {
                g.next_version_id = version.id + 1;
            }
            let list = g.versions.entry(version.log_source_id).or_default();
            if version.is_active {
                for v in list.iter_mut() {
                    v.is_active = false;
                }
            }
            list.push(version);
        }

        fn update_working_copy(
            &self,
            id: Uuid,
            parser_vrl: &str,
            ext_en: bool,
            ext_vrl: Option<&str>,
        ) {
            let mut g = self.inner.lock().unwrap();
            let src = g.sources.get_mut(&id).expect("source exists");
            src.parser_vrl = parser_vrl.to_string();
            src.extension_enabled = ext_en;
            src.extension_vrl = ext_vrl.map(str::to_string);
            src.updated_at = src.updated_at.max(Utc::now()) + chrono::Duration::milliseconds(10);
        }

        fn update_match_values(&self, id: Uuid, match_values: Vec<String>) {
            let mut g = self.inner.lock().unwrap();
            let src = g.sources.get_mut(&id).expect("source exists");
            src.match_values = Some(match_values);
            src.updated_at = src.updated_at.max(Utc::now()) + chrono::Duration::milliseconds(10);
        }

        fn snapshot_source(&self, id: Uuid) -> LogSource {
            self.inner.lock().unwrap().sources.get(&id).unwrap().clone()
        }

        fn snapshot_active_version(&self, id: Uuid) -> Option<LogSourceVersion> {
            self.inner
                .lock()
                .unwrap()
                .versions
                .get(&id)
                .and_then(|vs| vs.iter().find(|v| v.is_active).cloned())
        }

        fn failed_deployments(&self) -> Vec<(Uuid, String, String, bool)> {
            self.inner.lock().unwrap().failed_deployments.clone()
        }

        fn set_fail_commit_publish(&self, fail: bool) {
            self.inner.lock().unwrap().fail_commit_publish = fail;
        }

        fn set_fail_commit_publish_not_found(&self, fail: bool) {
            self.inner.lock().unwrap().fail_commit_publish_not_found = fail;
        }

        fn set_fail_get_transient(&self, fail: bool) {
            self.inner.lock().unwrap().fail_get_transient = fail;
        }

        fn set_fail_get_active_version_transient(&self, fail: bool) {
            self.inner.lock().unwrap().fail_get_active_version_transient = fail;
        }

        fn set_mutate_on_commit_deploy(&self, id: Uuid, new_vrl: &str) {
            self.inner.lock().unwrap().mutate_on_commit_deploy = Some((id, new_vrl.to_string()));
        }

        fn remove_source(&self, id: Uuid) {
            let mut g = self.inner.lock().unwrap();
            g.sources.remove(&id);
            g.versions.remove(&id);
        }
    }

    fn not_found_err(msg: String) -> LogSourceServiceError {
        LogSourceServiceError::RepositoryError(LogSourceRepositoryError::NotFound(msg))
    }

    #[async_trait]
    impl PipelineSyncStore for MockPipelineSyncStore {
        async fn acquire_lock(
            &self,
            id: Uuid,
        ) -> Result<Box<dyn PipelineLockHandle>, LogSourceServiceError> {
            let guard = self.lock_for(id).lock_owned().await;
            let permit = match self.pool_slots() {
                Some(sem) => Some(sem.acquire_owned().await.map_err(|_| {
                    LogSourceServiceError::DeploymentFailed("mock pool closed".to_string())
                })?),
                None => None,
            };
            Ok(Box::new(MockLockHandle {
                _guards: vec![guard],
                _pool_permit: permit,
            }))
        }

        async fn acquire_batch_lock(
            &self,
            ids: &[Uuid],
        ) -> Result<Box<dyn PipelineLockHandle>, LogSourceServiceError> {
            let mut sorted: Vec<Uuid> = ids.to_vec();
            sorted.sort();
            sorted.dedup();
            let mut guards = Vec::with_capacity(sorted.len());
            for &id in &sorted {
                guards.push(self.lock_for(id).lock_owned().await);
            }
            // Mirrors `acquire_nanostore_pipeline_batch_lock`: ALL locks share ONE pool connection!
            let permit = if sorted.is_empty() {
                None
            } else {
                match self.pool_slots() {
                    Some(sem) => Some(sem.acquire_owned().await.map_err(|_| {
                        LogSourceServiceError::DeploymentFailed("mock pool closed".to_string())
                    })?),
                    None => None,
                }
            };
            Ok(Box::new(MockLockHandle {
                _guards: guards,
                _pool_permit: permit,
            }))
        }

        async fn try_acquire_lock(
            &self,
            id: Uuid,
        ) -> Result<Option<Box<dyn PipelineLockHandle>>, LogSourceServiceError> {
            match self.lock_for(id).try_lock_owned() {
                Ok(guard) => {
                    let permit = match self.pool_slots() {
                        Some(sem) => Some(sem.acquire_owned().await.map_err(|_| {
                            LogSourceServiceError::DeploymentFailed("mock pool closed".to_string())
                        })?),
                        None => None,
                    };
                    Ok(Some(Box::new(MockLockHandle {
                        _guards: vec![guard],
                        _pool_permit: permit,
                    })))
                }
                Err(_) => Ok(None),
            }
        }

        async fn get(&self, id: Uuid) -> Result<LogSource, LogSourceServiceError> {
            let g = self.inner.lock().unwrap();
            if g.fail_get_transient {
                return Err(LogSourceServiceError::DeploymentFailed(
                    "simulated transient PostgreSQL connection error".to_string(),
                ));
            }
            g.sources
                .get(&id)
                .cloned()
                .ok_or_else(|| not_found_err(id.to_string()))
        }

        async fn get_active_version(
            &self,
            id: Uuid,
        ) -> Result<Option<LogSourceVersion>, LogSourceServiceError> {
            let g = self.inner.lock().unwrap();
            if g.fail_get_active_version_transient {
                return Err(LogSourceServiceError::DeploymentFailed(
                    "simulated transient PostgreSQL version query timeout".to_string(),
                ));
            }
            Ok(g.versions
                .get(&id)
                .and_then(|vs| vs.iter().find(|v| v.is_active).cloned()))
        }

        async fn get_version(
            &self,
            version_id: i32,
        ) -> Result<LogSourceVersion, LogSourceServiceError> {
            let g = self.inner.lock().unwrap();
            for list in g.versions.values() {
                if let Some(v) = list.iter().find(|v| v.id == version_id) {
                    return Ok(v.clone());
                }
            }
            Err(not_found_err(format!("version {version_id}")))
        }

        async fn next_version_number(&self, id: Uuid) -> Result<i32, LogSourceServiceError> {
            let g = self.inner.lock().unwrap();
            let max_num = g
                .versions
                .get(&id)
                .and_then(|vs| vs.iter().map(|v| v.version_number).max())
                .unwrap_or(0);
            Ok(max_num + 1)
        }

        async fn commit_publish(
            &self,
            id: Uuid,
            expected_updated_at: Option<DateTime<Utc>>,
            user_id: Option<Uuid>,
        ) -> Result<(LogSourceVersion, DeploymentResult), LogSourceServiceError> {
            let mut g = self.inner.lock().unwrap();
            if g.fail_commit_publish_not_found {
                return Err(not_found_err(id.to_string()));
            }
            if g.fail_commit_publish {
                return Err(LogSourceServiceError::RepositoryError(
                    LogSourceRepositoryError::StaleVersion(id),
                ));
            }
            let src = g
                .sources
                .get(&id)
                .cloned()
                .ok_or_else(|| not_found_err(id.to_string()))?;
            if let Some(expected) = expected_updated_at {
                if src.updated_at != expected {
                    return Err(LogSourceServiceError::RepositoryError(
                        LogSourceRepositoryError::StaleVersion(id),
                    ));
                }
            }
            let next_id = g.next_version_id;
            g.next_version_id += 1;
            let list = g.versions.entry(id).or_default();
            let next_num = list.iter().map(|v| v.version_number).max().unwrap_or(0) + 1;
            for v in list.iter_mut() {
                v.is_active = false;
            }
            let now = Utc::now();
            let ver = LogSourceVersion {
                id: next_id,
                log_source_id: id,
                version_number: next_num,
                parser_vrl: src.parser_vrl.clone(),
                output_fields: src.output_fields.clone(),
                is_active: true,
                created_at: now,
                created_by: user_id,
                change_reason: "publish".to_string(),
                reverted_from_version: None,
                extension_vrl: src.extension_vrl.clone(),
                extension_enabled: src.extension_enabled,
            };
            list.push(ver.clone());
            if let Some(s) = g.sources.get_mut(&id) {
                s.validated = true;
                s.validation_error = None;
                s.enabled = true;
                s.deployed = true;
                s.deployed_at = Some(now);
                s.lifecycle_status = "active".to_string();
                s.updated_at = now;
            }
            Ok((
                ver,
                DeploymentResult {
                    success: true,
                    log_source_id: id,
                    action: "deploy".to_string(),
                    message: "Published and promoted to NanoStore ingest".to_string(),
                    validation_result: None,
                    deployment_id: Some(Uuid::new_v4()),
                    delivery: None,
                },
            ))
        }

        async fn commit_deploy(
            &self,
            id: Uuid,
            expected_updated_at: Option<DateTime<Utc>>,
            user_id: Option<Uuid>,
        ) -> Result<DeploymentResult, LogSourceServiceError> {
            let mut g = self.inner.lock().unwrap();
            if let Some((mut_id, new_vrl)) = g.mutate_on_commit_deploy.take() {
                if mut_id == id {
                    if let Some(s) = g.sources.get_mut(&id) {
                        s.parser_vrl = new_vrl;
                        s.updated_at =
                            s.updated_at.max(Utc::now()) + chrono::Duration::milliseconds(10);
                    }
                }
            }
            let src = g
                .sources
                .get(&id)
                .cloned()
                .ok_or_else(|| not_found_err(id.to_string()))?;
            if let Some(expected) = expected_updated_at {
                if src.updated_at != expected {
                    return Err(LogSourceServiceError::RepositoryError(
                        LogSourceRepositoryError::StaleVersion(id),
                    ));
                }
            }
            let has_active = g
                .versions
                .get(&id)
                .is_some_and(|vs| vs.iter().any(|v| v.is_active));
            let now = Utc::now();
            if !has_active {
                let next_id = g.next_version_id;
                g.next_version_id += 1;
                let list = g.versions.entry(id).or_default();
                let next_num = list.iter().map(|v| v.version_number).max().unwrap_or(0) + 1;
                list.push(LogSourceVersion {
                    id: next_id,
                    log_source_id: id,
                    version_number: next_num,
                    parser_vrl: src.parser_vrl.clone(),
                    output_fields: src.output_fields.clone(),
                    is_active: true,
                    created_at: now,
                    created_by: user_id,
                    change_reason: "deploy".to_string(),
                    reverted_from_version: None,
                    extension_vrl: src.extension_vrl.clone(),
                    extension_enabled: src.extension_enabled,
                });
            }
            if let Some(s) = g.sources.get_mut(&id) {
                s.validated = true;
                s.validation_error = None;
                s.enabled = true;
                s.deployed = true;
                s.deployed_at = Some(now);
                s.lifecycle_status = "active".to_string();
                s.updated_at = now;
            }
            Ok(DeploymentResult {
                success: true,
                log_source_id: id,
                action: "deploy".to_string(),
                message: "Deployed to NanoStore ingest".to_string(),
                validation_result: None,
                deployment_id: Some(Uuid::new_v4()),
                delivery: None,
            })
        }

        async fn commit_undeploy(&self, id: Uuid) -> Result<DeploymentResult, LogSourceServiceError> {
            let mut g = self.inner.lock().unwrap();
            if g.fail_commit_undeploy {
                return Err(LogSourceServiceError::DeploymentFailed(
                    "simulated PG undeploy failure".to_string(),
                ));
            }
            let s = g
                .sources
                .get_mut(&id)
                .ok_or_else(|| not_found_err(id.to_string()))?;
            s.enabled = false;
            s.deployed = false;
            s.updated_at = Utc::now();
            Ok(DeploymentResult {
                success: true,
                log_source_id: id,
                action: "undeploy".to_string(),
                message: "Undeployed from NanoStore ingest".to_string(),
                validation_result: None,
                deployment_id: Some(Uuid::new_v4()),
                delivery: None,
            })
        }

        async fn revert_to_version(
            &self,
            id: Uuid,
            version_id: i32,
            user_id: Option<Uuid>,
        ) -> Result<LogSourceVersion, LogSourceServiceError> {
            let target = self.get_version(version_id).await?;
            if target.log_source_id != id {
                return Err(LogSourceServiceError::DeploymentFailed(
                    "Version does not belong to this log source".to_string(),
                ));
            }
            let mut g = self.inner.lock().unwrap();
            let next_id = g.next_version_id;
            g.next_version_id += 1;
            let list = g.versions.entry(id).or_default();
            let next_num = list.iter().map(|v| v.version_number).max().unwrap_or(0) + 1;
            for v in list.iter_mut() {
                v.is_active = false;
            }
            let now = Utc::now();
            let new_ver = LogSourceVersion {
                id: next_id,
                log_source_id: id,
                version_number: next_num,
                parser_vrl: target.parser_vrl.clone(),
                output_fields: target.output_fields.clone(),
                is_active: true,
                created_at: now,
                created_by: user_id,
                change_reason: "revert".to_string(),
                reverted_from_version: Some(target.version_number),
                extension_vrl: target.extension_vrl.clone(),
                extension_enabled: target.extension_enabled,
            };
            list.push(new_ver.clone());
            if let Some(s) = g.sources.get_mut(&id) {
                s.parser_vrl = target.parser_vrl;
                s.extension_enabled = target.extension_enabled;
                s.extension_vrl = target.extension_vrl;
                s.updated_at = now;
            }
            Ok(new_ver)
        }

        async fn record_failure(
            &self,
            id: Uuid,
            action: DeploymentAction,
            error_msg: &str,
            mark_invalid: bool,
        ) -> Result<DeploymentResult, LogSourceServiceError> {
            let mut g = self.inner.lock().unwrap();
            g.failed_deployments.push((
                id,
                action.as_str().to_string(),
                error_msg.to_string(),
                mark_invalid,
            ));
            Ok(DeploymentResult {
                success: false,
                log_source_id: id,
                action: action.as_str().to_string(),
                message: error_msg.to_string(),
                validation_result: None,
                deployment_id: Some(Uuid::new_v4()),
                delivery: None,
            })
        }

        async fn list_enabled_with_active_versions(
            &self,
        ) -> Result<Vec<(LogSource, Option<LogSourceVersion>)>, LogSourceServiceError> {
            let g = self.inner.lock().unwrap();
            let mut out = Vec::new();
            for s in g.sources.values() {
                if s.enabled {
                    let active = g
                        .versions
                        .get(&s.id)
                        .and_then(|vs| vs.iter().find(|v| v.is_active).cloned());
                    out.push((s.clone(), active));
                }
            }
            Ok(out)
        }
    }

    async fn spawn_real_ingest_node() -> (
        nano_spool::ingest::server::IngestServerHandle,
        Arc<ParserRegistry>,
        Arc<StdMutex<Vec<OcsfRecord>>>,
        tempfile::TempDir,
    ) {
        permit_compiling();
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = Arc::new(ParserRegistry::new());
        let prog = compile_vrl(builtin_okta_vrl()).expect("compile builtin okta");
        reg.try_hot_swap_compiled_parser_with_metadata(
            "okta_ocsf",
            prog,
            builtin_okta_vrl().len(),
            "1.10.0",
            &["okta".to_string(), "okta_system_log".to_string()],
            None,
            HotSwapParserMetadata {
                tenant_scope: None,
                auto_forged: false,
                is_pipeline: false,
                ..Default::default()
            },
        )
        .expect("register builtin okta");

        let captured: Arc<StdMutex<Vec<OcsfRecord>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink_cap = Arc::clone(&captured);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_cap.lock().unwrap().extend(batch);
        });
        let cfg = IngestServerConfig {
            auto_parsers_dir: Some(dir.path().to_path_buf()),
            internal_control_token: Some(TEST_TOKEN.to_string()),
            allow_unauthenticated_internal: false,
            allow_unauthenticated_ingest: true,
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(sink),
            cfg,
        )
        .await
        .expect("bind real ingest node");
        (handle, reg, captured, dir)
    }

    async fn spawn_failing_ingest_node(status: StatusCode) -> (String, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_promote = Arc::clone(&hits);
        let hits_delete = Arc::clone(&hits);
        let huge_err = "E".repeat(10_000);
        let err_p = huge_err.clone();
        let err_d = huge_err;
        let router = Router::new()
            .route(
                "/internal/parsers/pipeline/promote",
                axum_post(move || {
                    let h = Arc::clone(&hits_promote);
                    let e = err_p.clone();
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        (status, e)
                    }
                }),
            )
            .route(
                "/internal/parsers/pipeline/{name}",
                axum_delete(move || {
                    let h = Arc::clone(&hits_delete);
                    let e = err_d.clone();
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        (status, e)
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind failing mock");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://{addr}"), hits)
    }

    fn make_okta_pipe_plan(product_label: &str) -> String {
        let plan = Plan {
            version: 2,
            revision: 1,
            steps: vec![
                make_step(
                    "s1",
                    "Parse JSON",
                    "parse",
                    true,
                    json!({ "format": "json", "field": "message" }),
                ),
                make_step(
                    "s2",
                    "Drop noise",
                    "filter",
                    true,
                    json!({ "action": "drop", "predicate": ".actor_name == \"drop_me\"" }),
                ),
                make_step(
                    "s3",
                    "Redact secret",
                    "redact",
                    true,
                    json!({ "fields": ["secret"], "replacement": "[REDACTED]" }),
                ),
                make_step(
                    "s4",
                    "Set OCSF class",
                    "vrl",
                    true,
                    json!({
                        "code": format!(
                            ".class_uid = 3002\n.category_uid = 3\n.activity_id = 1\n.time = 1700000000000\n.metadata = {{ \"version\": \"1.10.0\", \"log_source\": \"okta\", \"product\": {{ \"name\": \"{product_label}\" }} }}\n.user = {{ \"name\": string!(.actor_name) }}\n.unmapped = {{ \"secret\": .secret }}"
                        )
                    }),
                ),
            ],
        };
        plan.stored().expect("serialize okta pipe plan")
    }

    fn make_active_version(source: &LogSource, version_number: i32, change_reason: &str) -> LogSourceVersion {
        LogSourceVersion {
            id: version_number,
            log_source_id: source.id,
            version_number,
            parser_vrl: source.parser_vrl.clone(),
            output_fields: None,
            is_active: true,
            created_at: Utc::now(),
            created_by: None,
            change_reason: change_reason.to_string(),
            reverted_from_version: None,
            extension_vrl: source.extension_vrl.clone(),
            extension_enabled: source.extension_enabled,
        }
    }

    #[test]
    fn resolve_pipeline_identity_prefers_non_generic_matches_and_rejects_privileged() {
        let src = make_log_source(
            "Okta System Log",
            "routed",
            Some(vec!["okta".to_string(), "http".to_string(), "okta_sys".to_string()]),
            ".",
        );
        let id = resolve_pipeline_identity(&src);
        assert_eq!(id.name, "okta");
        assert!(id.match_values.contains(&"okta".to_string()));
        assert!(id.match_values.contains(&"okta_sys".to_string()));
        assert!(!id.match_values.contains(&"http".to_string()));
        assert!(validate_pipeline_identity_non_privileged(&id).is_ok());

        let generic_only =
            make_log_source("Raw Syslog", "syslog", Some(vec!["syslog".to_string()]), ".");
        let gid = resolve_pipeline_identity(&generic_only);
        assert_eq!(gid.name, "syslog");
        assert_eq!(gid.match_values, vec!["syslog".to_string()]);

        // P1-13: privileged source types rejected with HTTP 400!
        for bad in ["signals", "audit", "detection_finding", "findings", "synthetics", "audit_ocsf"] {
            let bad_src = make_log_source("Evil", "routed", Some(vec![bad.to_string()]), ".");
            let bad_id = resolve_pipeline_identity(&bad_src);
            let err = validate_pipeline_identity_non_privileged(&bad_id)
                .expect_err(&format!("must reject privileged {bad}"));
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        }

        // P1-12: interactive helper and reconciler share identical tenant_id source of truth!
        assert_eq!(nanostore_pipeline_tenant_id(), resolve_deployment_tenant_id());
    }

    #[test]
    fn should_reconcile_requires_active_version_and_skips_forge_and_enrichment() {
        let mut pipe_src = make_log_source(
            "Okta Pipe",
            "routed",
            Some(vec!["okta".into()]),
            &make_okta_pipe_plan("V1"),
        );
        pipe_src.enabled = true;
        pipe_src.deployed = true;

        // P1-7: WITHOUT an active version row, working copy MUST NOT be reconciled!
        assert!(!should_reconcile_as_nanostore_pipeline(&pipe_src, None));

        // WITH an active published version row -> reconcile!
        let pub_ver = make_active_version(&pipe_src, 1, "publish");
        assert!(should_reconcile_as_nanostore_pipeline(&pipe_src, Some(&pub_ver)));

        // Disabled source -> skip!
        let mut disabled = pipe_src.clone();
        disabled.enabled = false;
        assert!(!should_reconcile_as_nanostore_pipeline(&disabled, Some(&pub_ver)));

        // Enrichment source -> skip!
        let mut enrich = pipe_src.clone();
        enrich.kind = "enrichment".to_string();
        assert!(!should_reconcile_as_nanostore_pipeline(&enrich, Some(&pub_ver)));
        assert_eq!(
            ensure_nanostore_supported_source_kind(&enrich)
                .unwrap_err()
                .status_code(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        // Pure-Forge active version (plain VRL, no extension) -> skip!
        let mut forge_src = make_log_source("Forged", "routed", Some(vec!["f1".into()]), builtin_okta_vrl());
        forge_src.enabled = true;
        forge_src.deployed = true;
        let forge_ver = make_active_version(&forge_src, 1, FORGED_VERSION_CHANGE_REASON);
        assert!(!should_reconcile_as_nanostore_pipeline(&forge_src, Some(&forge_ver)));

        // Forged source WITH an enabled extension -> reconcile!
        let mut forge_ext_ver = forge_ver.clone();
        forge_ext_ver.extension_enabled = true;
        forge_ext_ver.extension_vrl = Some(".unmapped.ext = true".to_string());
        assert!(should_reconcile_as_nanostore_pipeline(&forge_src, Some(&forge_ext_ver)));
    }

    #[tokio::test]
    async fn end_to_end_publish_compile_push_live_ingest_undeploy_and_revert() {
        let (node, _reg, captured, _dir) = spawn_real_ingest_node().await;
        let base = node.base_url();
        let nodes = vec![base.clone()];
        let store = MockPipelineSyncStore::new();

        let mut src = make_log_source(
            "Okta Pipeline",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("PipeV1"),
        );
        src.extension_enabled = true;
        src.extension_vrl = Some(".unmapped.ext_tag = \"v1_ext\"".to_string());
        let src_id = src.id;
        store.insert_source(src);

        // 1. Publish v1 -> compiles # nano-pipe-v2 + extension, pushes to real nano-spool, commits PG.
        let pub1 = publish_nanostore_pipeline(
            &store,
            src_id,
            "default",
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("publish v1");
        assert!(pub1.success, "publish v1 must succeed: {}", pub1.message);
        let s1 = store.snapshot_source(src_id);
        assert!(s1.enabled && s1.deployed && s1.lifecycle_status == "active");
        let v1 = store.snapshot_active_version(src_id).expect("v1 active");
        assert_eq!(v1.version_number, 1);

        // 2. Live HTTP /ingest verifies filter drop + redact + set + extension all ran live!
        let client = reqwest::Client::new();
        let ndjson = "{\"actor_name\":\"drop_me\",\"secret\":\"top-secret\"}\n{\"actor_name\":\"alice\",\"secret\":\"top-secret\"}\n";
        let resp: JsonValue = client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body(ndjson)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp["accepted"], 1);
        assert_eq!(resp["pipeline_dropped_events"], 1);
        assert_eq!(resp["unknown_quarantined"], 0);
        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 1);
            assert_eq!(recs[0].payload["user"]["name"], "alice");
            assert_eq!(recs[0].payload["unmapped"]["secret"], "[REDACTED]");
            assert_eq!(recs[0].payload["unmapped"]["ext_tag"], "v1_ext");
            assert_eq!(recs[0].payload["metadata"]["product"]["name"], "PipeV1");
        }
        captured.lock().unwrap().clear();

        // 3. Edit & publish v2 -> live ingest switches immediately to PipeV2!
        store.update_working_copy(src_id, &make_okta_pipe_plan("PipeV2"), false, None);
        let pub2 = publish_nanostore_pipeline(
            &store,
            src_id,
            "default",
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("publish v2");
        assert!(pub2.success);
        client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"bob\",\"secret\":\"pw\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 1);
            assert_eq!(recs[0].payload["metadata"]["product"]["name"], "PipeV2");
            assert!(recs[0].payload["unmapped"].get("ext_tag").is_none());
        }
        captured.lock().unwrap().clear();

        // 4. Revert back to v1 on enabled source -> pushes v1 live with force: true!
        let (reverted, promoted_live) = revert_nanostore_pipeline(
            &store,
            src_id,
            v1.id,
            "default",
            None,
            &nodes,
            Some(TEST_TOKEN),
        )
        .await
        .expect("revert to v1");
        assert!(promoted_live);
        assert_eq!(reverted.version_number, 3);
        assert_eq!(reverted.reverted_from_version, Some(1));
        client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"carol\",\"secret\":\"pw\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 1);
            assert_eq!(recs[0].payload["metadata"]["product"]["name"], "PipeV1");
            assert_eq!(recs[0].payload["unmapped"]["ext_tag"], "v1_ext");
        }
        captured.lock().unwrap().clear();

        // 5. Undeploy -> DELETEs tenant pipeline override, restores built-in Okta parser!
        let undep = undeploy_nanostore_pipeline(
            &store,
            src_id,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("undeploy");
        assert!(undep.success);
        let s_after = store.snapshot_source(src_id);
        assert!(!s_after.enabled && !s_after.deployed);

        let resp_after: JsonValue = client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"drop_me\",\"secret\":\"plain-secret\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp_after["accepted"], 1);
        assert!(resp_after.get("pipeline_dropped_events").is_none());
        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 1);
            assert_eq!(recs[0].payload["metadata"]["product"]["name"], "Okta Builtin");
            assert_eq!(recs[0].payload["unmapped"]["secret"], "plain-secret");
        }
    }

    #[tokio::test]
    async fn publish_rejects_vector_only_stages_with_422_without_calling_ingest_or_enabling() {
        let (fail_url, hits) = spawn_failing_ingest_node(StatusCode::INTERNAL_SERVER_ERROR).await;
        let nodes = vec![fail_url];

        for (kind, cfg) in [
            ("dedupe", json!({ "fields": ["message"], "cacheEvents": 100 })),
            ("combine", json!({ "keys": ["message"] })),
            (
                "route",
                json!({
                    "mode": "first",
                    "routes": [{ "label": "hi", "predicate": ".severity_id == 4" }]
                }),
            ),
            ("split", json!({ "field": "items", "as": "item", "max": 10 })),
        ] {
            let plan = Plan {
                version: 2,
                revision: 1,
                steps: vec![make_step("bad", "Vector Only", kind, true, cfg)],
            };
            let stored = plan.stored().expect("store plan");
            let store = MockPipelineSyncStore::new();
            let src = make_log_source("Bad Pipe", "routed", Some(vec!["bad_src".into()]), &stored);
            let src_id = src.id;
            store.insert_source(src);

            let err = publish_nanostore_pipeline(
                &store,
                src_id,
                "default",
                None,
                None,
                &nodes,
                Some(TEST_TOKEN),
                &NoProgress,
            )
            .await
            .expect_err(&format!("kind={kind} must return 422"));
            assert_eq!(err.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(err.code(), NANOSTORE_UNSUPPORTED_PIPE_STAGE_CODE);

            let after = store.snapshot_source(src_id);
            assert!(!after.enabled, "draft must NOT be enabled on 422");
            assert!(store.snapshot_active_version(src_id).is_none());
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn multi_node_partial_failure_compensates_truncates_errors_and_handles_uncompilable_prior() {
        let (node_a, _reg, captured, _dir) = spawn_real_ingest_node().await;
        let (node_b_url, _) = spawn_failing_ingest_node(StatusCode::INTERNAL_SERVER_ERROR).await;
        let base_a = node_a.base_url();
        let two_nodes = vec![base_a.clone(), node_b_url.clone()];
        let store = MockPipelineSyncStore::new();
        let client = reqwest::Client::new();

        // Case A: First publish of draft fails on Node B -> Node A compensated (DELETE), error
        // message truncated <= 2 KiB + suffix (P2-4), draft stays disabled!
        let src = make_log_source(
            "Okta MultiNode",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("AbortedDraft"),
        );
        let src_id = src.id;
        store.insert_source(src);

        let res_a = publish_nanostore_pipeline(
            &store,
            src_id,
            "default",
            None,
            None,
            &two_nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("partial failure returns structured DeploymentResult");
        assert!(!res_a.success);
        assert_eq!(store.failed_deployments().len(), 1);
        assert!(
            res_a.message.len() <= MAX_INGEST_ERROR_BODY_BYTES + 32,
            "error body must be bounded (got {} bytes)",
            res_a.message.len()
        );
        assert!(!store.snapshot_source(src_id).enabled);

        client
            .post(format!("{base_a}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"clear\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["metadata"]["product"]["name"],
            "Okta Builtin"
        );
        captured.lock().unwrap().clear();

        // Case B: Publish v1 cleanly on Node A, then try publishing v2 across [Node A, Node B] ->
        // Node A restored to LiveV1, PG active version remains v1!
        store.update_working_copy(src_id, &make_okta_pipe_plan("LiveV1"), false, None);
        let ok_v1 = publish_nanostore_pipeline(
            &store,
            src_id,
            "default",
            None,
            None,
            std::slice::from_ref(&base_a),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("v1 on node A");
        assert!(ok_v1.success);

        store.update_working_copy(src_id, &make_okta_pipe_plan("BrokenV2"), false, None);
        let fail_v2 = publish_nanostore_pipeline(
            &store,
            src_id,
            "default",
            None,
            None,
            &two_nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("v2 partial failure");
        assert!(!fail_v2.success);
        assert_eq!(
            store.snapshot_active_version(src_id).unwrap().version_number,
            1
        );
        client
            .post(format!("{base_a}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"s\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["metadata"]["product"]["name"],
            "LiveV1"
        );
        captured.lock().unwrap().clear();

        // Case C: Partial undeploy failure across [Node A, Node B] -> Node A compensated back to LiveV1!
        let fail_undep = undeploy_nanostore_pipeline(
            &store,
            src_id,
            "default",
            &two_nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("partial undeploy");
        assert!(!fail_undep.success);
        assert!(store.snapshot_source(src_id).enabled);
        client
            .post(format!("{base_a}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"s\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["metadata"]["product"]["name"],
            "LiveV1"
        );
        captured.lock().unwrap().clear();

        // Case D: PG commit fails AFTER Node A succeeded -> Node A compensated back to LiveV1!
        store.set_fail_commit_publish(true);
        store.update_working_copy(src_id, &make_okta_pipe_plan("PgFailedV2"), false, None);
        let pg_err = publish_nanostore_pipeline(
            &store,
            src_id,
            "default",
            None,
            None,
            std::slice::from_ref(&base_a),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await;
        assert!(pg_err.is_err());
        store.set_fail_commit_publish(false);
        client
            .post(format!("{base_a}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"s\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["metadata"]["product"]["name"],
            "LiveV1"
        );
        captured.lock().unwrap().clear();

        // Case E (P1-9): Prior active version is UNCOMPILABLE (corrupt/legacy VRL in PG) while
        // Node A still has a live pipeline. Failed publish across [Node A, Node B] MUST NOT send a
        // destructive DELETE that would fall back to unredacted built-in Okta!
        let mut corrupt_active = store.snapshot_active_version(src_id).unwrap();
        corrupt_active.id = 99;
        corrupt_active.version_number = 5;
        corrupt_active.parser_vrl = "if (unclosed {{{".to_string();
        store.insert_version(corrupt_active);
        store.update_working_copy(src_id, &make_okta_pipe_plan("NewAttempt"), false, None);
        let fail_corrupt = publish_nanostore_pipeline(
            &store,
            src_id,
            "default",
            None,
            None,
            &two_nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("partial failure with uncompilable prior");
        assert!(!fail_corrupt.success);
        // Verify Node A STILL has an active pipeline (did NOT fall back to unredacted Okta Builtin)!
        client
            .post(format!("{base_a}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"top-secret\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["unmapped"]["secret"],
            "[REDACTED]",
            "uncompilable prior version rollback must NEVER send destructive DELETE"
        );
    }

    #[tokio::test]
    async fn duplicate_identity_conflict_and_identity_rename_cleanup_and_rollback() {
        let (node_a, _reg, captured, _dir) = spawn_real_ingest_node().await;
        let (node_b_url, _) = spawn_failing_ingest_node(StatusCode::INTERNAL_SERVER_ERROR).await;
        let base_a = node_a.base_url();
        let store = MockPipelineSyncStore::new();
        let client = reqwest::Client::new();

        // Source 1 owns "okta"
        let src1 = make_log_source(
            "Okta Primary",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("OwnerOne"),
        );
        let id1 = src1.id;
        store.insert_source(src1);
        let ok1 = publish_nanostore_pipeline(
            &store,
            id1,
            "default",
            None,
            None,
            std::slice::from_ref(&base_a),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("publish owner 1");
        assert!(ok1.success);

        // P1-5: Second log source resolving to the SAME "okta" identity MUST fail with 409 Conflict!
        let src2 = make_log_source(
            "Okta Conflicting",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("OwnerTwo"),
        );
        let id2 = src2.id;
        store.insert_source(src2);
        let conflict_err = publish_nanostore_pipeline(
            &store,
            id2,
            "default",
            None,
            None,
            std::slice::from_ref(&base_a),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect_err("duplicate pipeline identity must return 409 Conflict");
        assert_eq!(conflict_err.status_code(), StatusCode::CONFLICT);
        assert!(!store.snapshot_source(id2).enabled);

        // P1-6: Rename Source 1's match_values from ["okta"] -> ["okta_v2"].
        // First test FAILED rename across [Node A, Node B]: rollback MUST restore "okta" AND delete "okta_v2"!
        store.update_match_values(id1, vec!["okta_v2".to_string()]);
        store.update_working_copy(id1, &make_okta_pipe_plan("RenamedFail"), false, None);
        let fail_rename = publish_nanostore_pipeline(
            &store,
            id1,
            "default",
            None,
            None,
            &[base_a.clone(), node_b_url],
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("failed rename");
        assert!(!fail_rename.success);
        let status_after_fail: PipelineStatusResponse = client
            .get(format!("{base_a}/internal/parsers/pipeline/status?tenant_id=default"))
            .header(INTERNAL_CONTROL_TOKEN_HEADER, TEST_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let names_after_fail: Vec<&str> = status_after_fail
            .pipelines
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            names_after_fail,
            vec!["okta"],
            "failed rename rollback must keep 'okta' and clean up 'okta_v2'"
        );

        // Now SUCCEED rename on Node A: "okta_v2" becomes active AND old "okta" is cleaned up!
        store.update_working_copy(id1, &make_okta_pipe_plan("RenamedOk"), false, None);
        let ok_rename = publish_nanostore_pipeline(
            &store,
            id1,
            "default",
            None,
            None,
            std::slice::from_ref(&base_a),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("succeeded rename");
        assert!(ok_rename.success);
        let status_after_ok: PipelineStatusResponse = client
            .get(format!("{base_a}/internal/parsers/pipeline/status?tenant_id=default"))
            .header(INTERNAL_CONTROL_TOKEN_HEADER, TEST_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let names_after_ok: Vec<&str> = status_after_ok
            .pipelines
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            names_after_ok,
            vec!["okta_v2"],
            "successful rename must unload old 'okta' and activate 'okta_v2'"
        );

        // Old "okta" traffic falls back to Okta Builtin while "okta_v2" hits RenamedOk!
        client
            .post(format!("{base_a}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"plain\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["metadata"]["product"]["name"],
            "Okta Builtin"
        );
    }

    /// NAN-6314: publish, deploy and revert all ask the compile check, which refuses too large
    /// programs (`tenant_vrl_compiles_in_worker.rs`) as it does this one. What is live stays.
    #[tokio::test]
    async fn a_refused_program_changes_nothing_on_publish_deploy_or_revert() {
        let (node, _reg, _captured, _dir) = spawn_real_ingest_node().await;
        let nodes = vec![node.base_url()];
        let store = MockPipelineSyncStore::new();
        let mut source =
            make_log_source("Okta", "routed", Some(vec!["okta".to_string()]), &make_okta_pipe_plan("V1"));
        let id = source.id;
        store.insert_source(source.clone());
        let token = Some(TEST_TOKEN);
        publish_nanostore_pipeline(&store, id, "default", None, None, &nodes, token, &NoProgress).await.unwrap();
        let live = || async {
            let (status, _) = fanout_fetch_pipeline_status_with_warnings(&nodes, "default", token).await;
            let items = status.into_values().flatten();
            items.map(|item| (item.revision, item.vrl_sha256)).collect::<Vec<_>>()
        };
        let before = live().await;
        assert_eq!(before.len(), 1);

        let refused = r#". = parse_groks!(string!(.message), patterns: ["%{A}"], alias_sources: ["/etc/hosts"])"#;
        // An older version from before the limit, and an edit.
        source.parser_vrl = refused.to_string();
        let mut old = make_active_version(&source, 7, "publish");
        old.is_active = false;
        let old_id = old.id;
        store.insert_version(old);
        store.update_working_copy(id, refused, false, None);
        let published =
            publish_nanostore_pipeline(&store, id, "default", None, None, &nodes, token, &NoProgress).await;
        let reverted = revert_nanostore_pipeline(&store, id, old_id, "default", None, &nodes, token).await;
        for error in [published.err().unwrap(), reverted.err().unwrap()] {
            assert!(format!("{error:?}").contains("alias_sources"), "{error:?}");
        }
        assert_eq!(live().await, before);

        // A deploy takes the active version.
        let other = MockPipelineSyncStore::new();
        source.name = "Duo".to_string();
        source.match_values = Some(vec!["duo".to_string()]);
        other.insert_source(source.clone());
        other.insert_version(make_active_version(&source, 1, "publish"));
        let deployed =
            deploy_nanostore_pipeline(&other, id, "default", None, None, None, &nodes, token, &NoProgress).await;
        assert!(format!("{:?}", deployed.err().unwrap()).contains("alias_sources"));
        assert_eq!(live().await, before);
    }

    /// NAN-6314: needs a test database (`NANOSIEM_TEST_DATABASE_URL`).
    #[tokio::test]
    async fn a_source_that_does_not_compile_does_not_hold_up_the_published_snapshot() {
        // One connection, so that the temporary table hides the real one.
        let Ok(pool) = nanosiem_test_db::pg_pool(1).await else { return };
        sqlx::query(
            "CREATE TEMP TABLE nanostore_control_state (domain TEXT PRIMARY KEY, version BIGINT NOT NULL,
             payload_json JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let store = MockPipelineSyncStore::new();
        let mut sources = ["okta", "duo"].map(|slug| {
            let mut source = make_log_source(
                slug,
                "routed",
                Some(vec![slug.to_string()]),
                &make_okta_pipe_plan("V1"),
            );
            source.enabled = true;
            source.deployed = true;
            source.lifecycle_status = "active".to_string();
            source
        });
        let publish = |source: &LogSource, number: i32| {
            store.insert_source(source.clone());
            store.insert_version(make_active_version(source, number, "publish"));
        };
        let snapshot = || async {
            reconcile_nanostore_pipelines_to_ingest_with_pool(&store, "default", &[], None, None, Some(&pool))
                .await
                .unwrap();
            let state = nanosiem_core::nanostore_control_plane::read_control_state(&pool, "pipelines");
            let state = state.await.unwrap()?;
            let entries: Vec<PipelinePromoteRequest> =
                serde_json::from_value(state["pipelines"].clone()).unwrap();
            Some(entries.into_iter().map(|e| (e.name.clone(), e)).collect::<HashMap<_, _>>())
        };

        // Never published and broken: there is nothing to keep, so nothing is published.
        let good_vrl = sources[0].parser_vrl.clone();
        sources[0].parser_vrl = "# nano-pipe-v2\nif (unclosed {{{".to_string();
        publish(&sources[0], 1);
        publish(&sources[1], 1);
        assert!(snapshot().await.is_none());

        sources[0].parser_vrl = good_vrl.clone();
        publish(&sources[0], 2);
        let first = snapshot().await.unwrap();
        assert_eq!(first.len(), 2);

        // okta stops compiling while duo changes.
        sources[0].parser_vrl = "# nano-pipe-v2\nif (unclosed {{{".to_string();
        publish(&sources[0], 3);
        sources[1].parser_vrl = make_okta_pipe_plan("V2");
        publish(&sources[1], 2);
        let second = snapshot().await.unwrap();
        assert_eq!(second["okta"].revision, Some(2));
        assert_eq!(second["okta"].vrl_source, first["okta"].vrl_source);
        assert_eq!(second["duo"].revision, Some(2));
        assert_ne!(second["duo"].vrl_source, first["duo"].vrl_source);

        // The repaired source is published again.
        sources[0].parser_vrl = make_okta_pipe_plan("V4");
        publish(&sources[0], 4);
        assert_eq!(snapshot().await.unwrap()["okta"].revision, Some(4));
    }

    #[tokio::test]
    async fn reconcile_skips_unchanged_prunes_strays_respects_locks_and_scope() {
        let (node, reg, captured, _dir) = spawn_real_ingest_node().await;
        let base = node.base_url();
        let nodes = vec![base.clone()];
        let store = MockPipelineSyncStore::new();

        // Source 1: enabled # nano-pipe-v2 with active version (eligible!)
        let mut pipe_src = make_log_source(
            "Okta Reconciled",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("ReconciledV1"),
        );
        pipe_src.enabled = true;
        pipe_src.deployed = true;
        pipe_src.lifecycle_status = "active".to_string();
        let pipe_src_id = pipe_src.id;
        store.insert_source(pipe_src.clone());
        store.insert_version(make_active_version(&pipe_src, 1, "publish"));

        // Source 2: enabled built-in repo import without active version -> skipped!
        let mut repo_src = make_log_source(
            "Builtin Skip",
            "routed",
            Some(vec!["aws_cloudtrail".to_string()]),
            builtin_okta_vrl(),
        );
        repo_src.enabled = true;
        repo_src.deployed = true;
        repo_src.source_parser_repository_id = Some(Uuid::new_v4());
        store.insert_source(repo_src);

        // Source 3: enabled pure-Forge source -> skipped!
        let mut forge_src = make_log_source(
            "Forged Skip",
            "routed",
            Some(vec!["custom_forged".to_string()]),
            builtin_okta_vrl(),
        );
        forge_src.enabled = true;
        forge_src.deployed = true;
        store.insert_source(forge_src.clone());
        store.insert_version(make_active_version(
            &forge_src,
            1,
            FORGED_VERSION_CHANGE_REASON,
        ));

        // First reconcile pushes okta once.
        let rep1 = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile 1");
        assert_eq!(rep1.total_enabled_sources, 3);
        assert_eq!(rep1.eligible_pipelines, 1);
        assert_eq!(rep1.skipped_sources, 2);
        assert_eq!(rep1.synced_operations, 1);
        assert_eq!(rep1.unchanged_operations, 0);
        assert_eq!(rep1.failed_operations, 0);
        let gen_after_first = reg.generation();

        // P2-3: Second reconcile tick skips no-op push (unchanged_operations=1, synced=0, ZERO generation bump!)
        let rep2 = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile 2");
        assert_eq!(rep2.unchanged_operations, 1);
        assert_eq!(rep2.synced_operations, 0);
        assert_eq!(
            reg.generation(),
            gen_after_first,
            "periodic reconcile tick must NOT bump registry generation when nothing changed"
        );

        // P1-4: Simulate cross-replica race! Replica A holds lock on `pipe_src_id` (e.g. mid-undeploy),
        // Replica B's reconciler runs concurrently -> skips `pipe_src_id` as in-flight AND does NOT prune it!
        let held_lock = store.acquire_lock(pipe_src_id).await.unwrap();
        let rep_race = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile during in-flight undeploy");
        assert_eq!(rep_race.skipped_in_flight, 1);
        assert_eq!(rep_race.pruned_stray_pipelines, 0);
        // Replica A finishes committing disabled in PG (simulating an orphaned pipeline still on node)
        store.commit_undeploy(pipe_src_id).await.unwrap();
        held_lock.release().await;

        // Next reconcile sees `pipe_src_id` is disabled in PG, so its stray-pipeline cleanup pass
        // automatically prunes the ghost "okta" pipeline from ingest!
        let rep_prune = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile stray cleanup");
        assert_eq!(rep_prune.pruned_stray_pipelines, 1, "reconciler must prune orphaned disabled pipeline");

        // Verify ingest reverted to Okta Builtin!
        let client = reqwest::Client::new();
        client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"shh\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["metadata"]["product"]["name"],
            "Okta Builtin"
        );
        captured.lock().unwrap().clear();

        // P1-7 & P2-7: Deploy a draft creates an active version snapshot; scoped deploy-all skips
        // denied sources and does NOT prune out-of-scope pipelines!
        let draft = make_log_source(
            "Direct Deploy",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("DirectDeployV1"),
        );
        let draft_id = draft.id;
        store.insert_source(draft);
        let dep_res = deploy_nanostore_pipeline(
            &store,
            draft_id,
            "default",
            None,
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("deploy draft");
        assert!(dep_res.success);
        assert!(
            store.snapshot_active_version(draft_id).is_some(),
            "deploy must snapshot an active version row so working copy never leaks on reconcile"
        );

        let deny_okta = ScopeSet::from_denied(BTreeSet::from(["okta".to_string()]));
        let rep_scoped = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            Some(&deny_okta),
        )
        .await
        .expect("scoped deploy-all");
        assert_eq!(rep_scoped.eligible_pipelines, 0);
        assert_eq!(
            rep_scoped.pruned_stray_pipelines, 0,
            "scoped deploy-all must NEVER prune pipelines outside its scope"
        );
    }

    #[tokio::test]
    async fn round2_reconciler_heals_drift_reports_409_and_compensates_indeterminate_nodes() {
        let (node, _reg, captured, _dir) = spawn_real_ingest_node().await;
        let base = node.base_url();
        let nodes = vec![base.clone()];
        let store = MockPipelineSyncStore::new();
        let client = reqwest::Client::new();

        // Publish v1 ("AuthoritativeV1") for Source 1 on "okta".
        let src1 = make_log_source(
            "Okta Drift Test",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("AuthoritativeV1"),
        );
        let id1 = src1.id;
        let tid1 = typeid::encode(typeid::log_source::PREFIX, &id1);
        store.insert_source(src1);
        let pub1 = publish_nanostore_pipeline(
            &store,
            id1,
            "default",
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("publish v1");
        assert!(pub1.success);

        // P1-A scenario 1: Simulate a timed-out uncommitted rev 2 promote landing on the ingest
        // node while PG stayed at rev 1. Reconciler MUST heal the node back to PG's rev 1 with
        // `force: true` instead of masking 409 as synced!
        let drifted_vrl =
            compile_source_to_nanostore_vrl(&make_okta_pipe_plan("DriftedUncommittedV2"), false, None)
                .await
                .unwrap();
        let drift_req = PipelinePromoteRequest {
            tenant_id: "default".to_string(),
            name: "okta".to_string(),
            match_values: vec!["okta".to_string()],
            vrl_source: drifted_vrl,
            ocsf_version: Some("1.10.0".to_string()),
            revision: Some(2),
            log_source_id: Some(tid1.clone()),
            force: false,
        };
        let drift_out =
            fanout_promote_pipeline_to_ingest(&nodes, &drift_req, Some(TEST_TOKEN)).await;
        assert!(drift_out.failed_nodes.is_empty());

        let rep_heal = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile heal");
        assert_eq!(rep_heal.synced_operations, 1);
        assert_eq!(rep_heal.failed_operations, 0);

        client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"pw\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["metadata"]["product"]["name"],
            "AuthoritativeV1",
            "reconciler must restore PG authoritative rev 1 over uncommitted rev 2"
        );
        captured.lock().unwrap().clear();

        // P1-A scenario 2: HTTP 409 ownership conflict on ingest MUST be counted as a real failure,
        // NEVER masked as synced!
        let foreign_owner_src = make_log_source(
            "Foreign Okta",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("ForeignPipe"),
        );
        let foreign_id = foreign_owner_src.id;
        let foreign_store = MockPipelineSyncStore::new();
        let mut enabled_foreign = foreign_owner_src.clone();
        enabled_foreign.enabled = true;
        enabled_foreign.deployed = true;
        foreign_store.insert_source(enabled_foreign.clone());
        foreign_store.insert_version(make_active_version(&enabled_foreign, 1, "publish"));
        // Note: ingest node is owned by `tid1`, NOT `foreign_id`, so force-promote returns 409!
        let rep_conflict = reconcile_nanostore_pipelines_to_ingest(
            &foreign_store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile conflict");
        assert_eq!(rep_conflict.synced_operations, 0);
        assert_eq!(
            rep_conflict.failed_operations, 1,
            "HTTP 409 ownership conflict must be reported in failed_operations (never masked as synced)"
        );
        let _ = foreign_id;

        // P1-A scenario 3: `compensation_target_nodes` includes synced + indeterminate (None / 5xx)
        // failures, while excluding deterministic 4xx rejections.
        let sample_outcome = PipelineFanoutOutcome {
            synced_nodes: vec!["http://node-synced".to_string()],
            failed_nodes: vec![
                NodeSyncFailure {
                    node: "http://node-timeout".to_string(),
                    status: None,
                    error: "timed out".to_string(),
                },
                NodeSyncFailure {
                    node: "http://node-503".to_string(),
                    status: Some(503),
                    error: "unavailable".to_string(),
                },
                NodeSyncFailure {
                    node: "http://node-400".to_string(),
                    status: Some(400),
                    error: "bad request".to_string(),
                },
                NodeSyncFailure {
                    node: "http://node-409".to_string(),
                    status: Some(409),
                    error: "conflict".to_string(),
                },
            ],
        };
        let targets = compensation_target_nodes(&sample_outcome);
        assert_eq!(
            targets,
            vec![
                "http://node-synced".to_string(),
                "http://node-timeout".to_string(),
                "http://node-503".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn round2_transient_pg_errors_never_prune_live_pipelines_and_audit_row_scope_still_prunes() {
        let (node, _reg, captured, _dir) = spawn_real_ingest_node().await;
        let base = node.base_url();
        let nodes = vec![base.clone()];
        let store = MockPipelineSyncStore::new();
        let client = reqwest::Client::new();

        let src = make_log_source(
            "Okta Protected",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("ProtectedV1"),
        );
        let src_id = src.id;
        store.insert_source(src);
        let pub1 = publish_nanostore_pipeline(
            &store,
            src_id,
            "default",
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("publish");
        assert!(pub1.success);

        // P1-B case 1: Transient PG error on `get` MUST NOT prune the live redaction pipeline!
        store.set_fail_get_transient(true);
        let rep_err1 = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile transient get error");
        assert_eq!(rep_err1.pruned_stray_pipelines, 0);
        assert!(rep_err1.failed_operations >= 1);
        store.set_fail_get_transient(false);

        // P1-B case 2: Transient PG error on `get_active_version` MUST NOT prune the live pipeline!
        store.set_fail_get_active_version_transient(true);
        let rep_err2 = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile transient version error");
        assert_eq!(rep_err2.pruned_stray_pipelines, 0);
        assert!(rep_err2.failed_operations >= 1);
        store.set_fail_get_active_version_transient(false);

        // Verify redaction pipeline is STILL live on ingest after both DB blips!
        client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"must-stay-masked\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["unmapped"]["secret"],
            "[REDACTED]",
            "transient PostgreSQL errors must NEVER strip a live redaction pipeline"
        );
        captured.lock().unwrap().clear();

        // Confirmed deletion (`NotFound`) + LC-2 row-filter-only `audit` ScopeSet (as produced by
        // `compose_viewer_scope` for unscoped editors/admins) DOES prune the confirmed-deleted stray!
        store.remove_source(src_id);
        let audit_row_only =
            ScopeSet::with_row_filter_only(BTreeSet::new(), BTreeSet::from(["audit".to_string()]));
        let rep_prune = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            Some(&audit_row_only),
        )
        .await
        .expect("reconcile with row-filter-only audit scope");
        assert_eq!(
            rep_prune.pruned_stray_pipelines, 1,
            "confirmed NotFound stray must be pruned even under row-filter-only audit ScopeSet"
        );
    }

    #[tokio::test]
    async fn round2_deploy_cas_blocks_concurrent_edit_and_reconciler_pins_unpublished_match_values() {
        let (node, _reg, captured, _dir) = spawn_real_ingest_node().await;
        let base = node.base_url();
        let nodes = vec![base.clone()];
        let store = MockPipelineSyncStore::new();
        let client = reqwest::Client::new();

        // P1-C: Concurrent working-copy edit arriving during `deploy_nanostore_pipeline` fanout
        // MUST fail with 409 StaleVersion, roll back the synced ingest node, and NOT snapshot the
        // uncompiled working-copy VRL!
        let draft = make_log_source(
            "Concurrent Deploy",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("InitialDraft"),
        );
        let draft_id = draft.id;
        store.insert_source(draft);
        store.set_mutate_on_commit_deploy(draft_id, "UNCOMPILED_EVIL_VRL {{{");
        let stale_err = deploy_nanostore_pipeline(
            &store,
            draft_id,
            "default",
            None,
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect_err("concurrent edit during deploy must return 409 StaleVersion");
        assert_eq!(stale_err.status_code(), StatusCode::CONFLICT);
        assert!(store.snapshot_active_version(draft_id).is_none());
        assert!(!store.snapshot_source(draft_id).enabled);

        // Verify ingest node was compensated back to Okta Builtin (aborted draft unloaded)!
        client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"clear\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["metadata"]["product"]["name"],
            "Okta Builtin"
        );
        captured.lock().unwrap().clear();

        // P1-D: Publish v1 on "okta", then edit working-copy `match_values` to ["aws_cloudtrail"]
        // WITHOUT publishing. Reconciler MUST pin to deployed "okta" (never hijack aws_cloudtrail
        // or prune "okta")!
        store.update_working_copy(draft_id, &make_okta_pipe_plan("PublishedOkta"), false, None);
        let pub1 = publish_nanostore_pipeline(
            &store,
            draft_id,
            "default",
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("publish v1");
        assert!(pub1.success);

        store.update_match_values(draft_id, vec!["aws_cloudtrail".to_string()]);
        let rep = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile after unpublished match_values edit");
        assert_eq!(rep.unchanged_operations, 1);
        assert_eq!(rep.synced_operations, 0);
        assert_eq!(rep.pruned_stray_pipelines, 0);
        assert_eq!(rep.failed_operations, 0);

        let status: PipelineStatusResponse = client
            .get(format!("{base}/internal/parsers/pipeline/status?tenant_id=default"))
            .header(INTERNAL_CONTROL_TOKEN_HEADER, TEST_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let live_names: Vec<&str> = status.pipelines.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            live_names,
            vec!["okta"],
            "unpublished match_values edit must NOT hijack aws_cloudtrail or prune okta"
        );

        // NAN-6432 + Round 3 P2-1: Re-deploying an already-published source after an unpublished
        // `match_values` edit MUST fail closed with 409 Conflict directing the operator to `/publish`
        // (never hijacking "aws_cloudtrail", never unloading "okta", and never silently succeeding!),
        // while reverting an active version still stays pinned on "okta".
        let redep_err = deploy_nanostore_pipeline(
            &store,
            draft_id,
            "default",
            None,
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect_err("re-deploy with unpublished match_values must fail with 409 Conflict");
        assert_eq!(redep_err.status_code(), StatusCode::CONFLICT);
        assert!(
            redep_err.to_string().contains("/publish"),
            "409 conflict must point operator to /publish: {redep_err}"
        );
        let v1 = store.snapshot_active_version(draft_id).unwrap();
        let (_, promoted_live) = revert_nanostore_pipeline(
            &store,
            draft_id,
            v1.id,
            "default",
            None,
            &nodes,
            Some(TEST_TOKEN),
        )
        .await
        .expect("revert with unpublished match_values");
        assert!(promoted_live);
        let status_after_redep_revert: PipelineStatusResponse = client
            .get(format!("{base}/internal/parsers/pipeline/status?tenant_id=default"))
            .header(INTERNAL_CONTROL_TOKEN_HEADER, TEST_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let names_after: Vec<&str> = status_after_redep_revert
            .pipelines
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            names_after,
            vec!["okta"],
            "Round 3 P2-1: deploy and revert must preserve live deployed identity without adopting unpublished match_values"
        );

        // Round 3 P2-2: Reconciling against a non-"default" tenant emits a clear static-key warning.
        let rep_acme = reconcile_nanostore_pipelines_to_ingest(
            &store,
            "acme",
            &nodes,
            Some(TEST_TOKEN),
            None,
        )
        .await
        .expect("reconcile acme");
        assert!(
            rep_acme
                .warnings
                .iter()
                .any(|w| w.contains("acme") && w.contains("default")),
            "Round 3 P2-2: reconcile report must warn on non-default tenant: {:?}",
            rep_acme.warnings
        );

        // Round 3 P2-3: If a concurrent delete removes the source before `commit_publish`
        // (`NotFound`), compensation UNLOADS the pipeline instead of restoring a ghost!
        store.update_match_values(draft_id, vec!["okta".to_string()]);
        store.update_working_copy(draft_id, &make_okta_pipe_plan("DeletedMidPublish"), false, None);
        store.set_fail_commit_publish_not_found(true);
        let nf_err = publish_nanostore_pipeline(
            &store,
            draft_id,
            "default",
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect_err("deleted source must return NotFound");
        assert_eq!(nf_err.status_code(), StatusCode::NOT_FOUND);
        store.set_fail_commit_publish_not_found(false);
        let status_after_del: PipelineStatusResponse = client
            .get(format!("{base}/internal/parsers/pipeline/status?tenant_id=default"))
            .header(INTERNAL_CONTROL_TOKEN_HEADER, TEST_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            status_after_del.pipelines.is_empty(),
            "Round 3 P2-3: NotFound on commit_publish must unload pipeline, NOT re-promote a ghost: {:?}",
            status_after_del.pipelines
        );
    }

    #[tokio::test]
    async fn round2_reserved_names_alias_overlap_foreign_undeploy_and_forged_deploy() {
        let (node, _reg, _captured, _dir) = spawn_real_ingest_node().await;
        let base = node.base_url();
        let nodes = vec![base.clone()];
        let store = MockPipelineSyncStore::new();
        let client = reqwest::Client::new();

        // P2-1: Sources resolving to reserved control-plane route segments (`status`, `promote`)
        // are rewritten to `pipe_status` / `pipe_promote` and publish + undeploy cleanly (no 405!).
        for reserved in ["status", "promote"] {
            let src = make_log_source(
                reserved,
                "routed",
                Some(vec![reserved.to_string()]),
                &make_okta_pipe_plan("ReservedTest"),
            );
            let id = resolve_pipeline_identity(&src);
            assert_eq!(id.name, format!("pipe_{reserved}"));
            let src_id = src.id;
            store.insert_source(src);
            let pub_res = publish_nanostore_pipeline(
                &store,
                src_id,
                "default",
                None,
                None,
                &nodes,
                Some(TEST_TOKEN),
                &NoProgress,
            )
            .await
            .expect("publish reserved name");
            assert!(pub_res.success);
            let undep_res = undeploy_nanostore_pipeline(
                &store,
                src_id,
                "default",
                &nodes,
                Some(TEST_TOKEN),
                &NoProgress,
            )
            .await
            .expect("undeploy reserved name");
            assert!(undep_res.success, "undeploying '{reserved}' must succeed without 405");
        }

        // P2-5: Different canonical names sharing a match_values alias ("okta") MUST fail 409!
        let owner_a = make_log_source(
            "Okta Primary",
            "routed",
            Some(vec!["okta_primary".to_string(), "okta".to_string()]),
            &make_okta_pipe_plan("OwnerA"),
        );
        let id_a = owner_a.id;
        store.insert_source(owner_a);
        assert!(publish_nanostore_pipeline(
            &store,
            id_a,
            "default",
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .unwrap()
        .success);

        let overlap_b = make_log_source(
            "Okta Secondary",
            "routed",
            Some(vec!["okta_secondary".to_string(), "okta".to_string()]),
            &make_okta_pipe_plan("OwnerB"),
        );
        let id_b = overlap_b.id;
        store.insert_source(overlap_b);
        let alias_err = publish_nanostore_pipeline(
            &store,
            id_b,
            "default",
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect_err("overlapping match_values alias must fail 409 Conflict");
        assert_eq!(alias_err.status_code(), StatusCode::CONFLICT);

        // P2-2: Undeploying a never-deployed source C whose identity matches owner_a's live
        // pipeline name ("okta_primary") MUST succeed (owner-mismatch 409 treated as no-op)
        // WITHOUT deleting owner_a's live pipeline!
        let foreign_c = make_log_source(
            "Unlaunched Clone",
            "routed",
            Some(vec!["okta_primary".to_string()]),
            &make_okta_pipe_plan("CloneC"),
        );
        let id_c = foreign_c.id;
        store.insert_source(foreign_c);
        let undep_c = undeploy_nanostore_pipeline(
            &store,
            id_c,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("undeploy foreign clone");
        assert!(
            undep_c.success,
            "undeploying source C when source A owns the name must succeed: {}",
            undep_c.message
        );
        let status: PipelineStatusResponse = client
            .get(format!("{base}/internal/parsers/pipeline/status?tenant_id=default"))
            .header(INTERNAL_CONTROL_TOKEN_HEADER, TEST_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            status.pipelines.iter().any(|p| p.name == "okta_primary"),
            "owner A's live pipeline must remain intact after source C undeploys"
        );

        // P2-3: Deploying a pure-Forge source (active version has `change_reason == forged`, no
        // Nano Pipe plan, no enabled extension) commits in PG WITHOUT pushing a pipeline override
        // so deploy and reconciler never flap!
        let forge_src = make_log_source(
            "Pure Forge Source",
            "routed",
            Some(vec!["pure_forged_src".to_string()]),
            builtin_okta_vrl(),
        );
        let forge_id = forge_src.id;
        store.insert_source(forge_src.clone());
        store.insert_version(make_active_version(
            &forge_src,
            1,
            FORGED_VERSION_CHANGE_REASON,
        ));
        let forge_dep = deploy_nanostore_pipeline(
            &store,
            forge_id,
            "default",
            None,
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("deploy pure forge source");
        assert!(forge_dep.success);
        assert!(store.snapshot_source(forge_id).enabled);
        let status_after_forge: PipelineStatusResponse = client
            .get(format!("{base}/internal/parsers/pipeline/status?tenant_id=default"))
            .header(INTERNAL_CONTROL_TOKEN_HEADER, TEST_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !status_after_forge
                .pipelines
                .iter()
                .any(|p| p.name == "pure_forged_src"),
            "deploying a pure-Forge source must NOT push a pipeline override (prevents flapping)"
        );
    }

    #[tokio::test]
    async fn round4_bulk_lock_acquires_30_ids_on_single_connection_without_exhausting_pool() {
        // Simulate a tiny `max_connections = 2` pool and bulk-lock 30 sources (well above pool cap).
        let store = MockPipelineSyncStore::with_max_pool_connections(2);
        let mut ids = Vec::with_capacity(30);
        for i in 0..30 {
            let src = make_log_source(
                &format!("Bulk Source {i}"),
                "routed",
                Some(vec![format!("bulk_src_{i}")]),
                &make_okta_pipe_plan(&format!("BulkV{i}")),
            );
            ids.push(src.id);
            store.insert_source(src);
        }
        let unlocked_id = Uuid::new_v4();

        // Locking 30 IDs must consume ONLY 1 of the 2 pool connections!
        let batch_guard = store
            .acquire_batch_lock(&ids)
            .await
            .expect("30-ID batch lock must succeed on 2-connection pool");
        let sem = store.pool_slots().unwrap();
        assert_eq!(
            sem.available_permits(),
            1,
            "batch lock of 30 IDs must consume exactly 1 pool connection (leaving 1 free)"
        );

        // Concurrent DB work (using the 2nd connection) must NOT block or time out!
        let second_conn = sem
            .clone()
            .try_acquire_owned()
            .expect("2nd pool connection must stay free for delete queries while batch lock is held");
        drop(second_conn);

        // Every locked ID must be contended by `try_acquire_lock`, while an unlocked ID succeeds!
        for &id in &ids {
            assert!(
                store.try_acquire_lock(id).await.unwrap().is_none(),
                "ID {id} must be locked while batch lock is held"
            );
        }
        let other = store
            .try_acquire_lock(unlocked_id)
            .await
            .unwrap()
            .expect("unlocked ID must acquire on 2nd connection");
        assert_eq!(sem.available_permits(), 0);
        other.release().await;
        assert_eq!(sem.available_permits(), 1);

        // Releasing the batch guard frees the single held connection and unlocks all 30 IDs!
        batch_guard.release().await;
        assert_eq!(sem.available_permits(), 2);
        let reacquired = store
            .try_acquire_lock(ids[0])
            .await
            .unwrap()
            .expect("first ID must be unlocked after batch release");
        reacquired.release().await;
        assert_eq!(sem.available_permits(), 2);
    }

    #[tokio::test]
    async fn astra_p1_07_first_deploy_toctou_aborts_with_409_and_zero_ingest_calls_on_stale_attestation() {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Spawn a mock ingest node that counts ANY `/internal/parsers/pipeline/promote` call.
        let promote_calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&promote_calls);
        let app = Router::new().route(
            "/internal/parsers/pipeline/promote",
            post(move || {
                let c = Arc::clone(&calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    (axum::http::StatusCode::OK, Json(serde_json::json!({ "promoted": true })))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store = MockPipelineSyncStore::new();
        let v1_vrl = make_okta_pipe_plan("AttestedV1");
        let src = make_log_source(
            "Attested Source",
            "routed",
            Some(vec!["attested_src".to_string()]),
            &v1_vrl,
        );
        let id = src.id;
        let attested_revision = src.updated_at;
        let attested_sha = compute_source_parser_sha256(&src);
        store.insert_source(src);

        // 1. TOCTOU Case A: Parser is edited between attestation check and deployment lock!
        let unattested_v2 = make_okta_pipe_plan("UnattestedV2");
        store.update_working_copy(id, &unattested_v2, false, None);

        let err_rev = deploy_nanostore_pipeline(
            &store,
            id,
            "default",
            None,
            Some(attested_revision),
            Some(&attested_sha),
            std::slice::from_ref(&url),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await;
        assert!(
            matches!(err_rev, Err(ApiError::Conflict(_))),
            "P1-07: first deploy MUST abort with 409 Conflict when source changed after attestation, got: {err_rev:?}"
        );
        assert_eq!(
            promote_calls.load(Ordering::SeqCst),
            0,
            "P1-07: ZERO ingest deployment calls may occur on stale attestation"
        );
        assert!(
            !store.snapshot_source(id).enabled,
            "source must remain disabled after stale-attestation conflict"
        );

        // 2. TOCTOU Case B: Same-timestamp edit (updated_at unchanged, but parser_vrl hash differs)!
        let cur_ts = store.snapshot_source(id).updated_at;
        let err_hash = deploy_nanostore_pipeline(
            &store,
            id,
            "default",
            None,
            Some(cur_ts),
            Some(&attested_sha), // still V1 hash while DB holds V2!
            std::slice::from_ref(&url),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await;
        assert!(
            matches!(err_hash, Err(ApiError::Conflict(_))),
            "P1-07: parser_sha256 mismatch must ALSO abort with 409 Conflict even if timestamp matches, got: {err_hash:?}"
        );
        assert_eq!(promote_calls.load(Ordering::SeqCst), 0);

        // 3. Matching revision + matching hash proceeds normally!
        let cur_sha = compute_source_parser_sha256(&store.snapshot_source(id));
        let ok = deploy_nanostore_pipeline(
            &store,
            id,
            "default",
            None,
            Some(cur_ts),
            Some(&cur_sha),
            std::slice::from_ref(&url),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("matching attested revision & hash must deploy cleanly");
        assert!(ok.success);
        assert_eq!(promote_calls.load(Ordering::SeqCst), 1);

        h.abort();
    }

    #[tokio::test]
    async fn nan6222_clear_shadowing_pipelines_removes_stale_override_on_forged_promote() {
        let (node, _reg, _captured, _dir) = spawn_real_ingest_node().await;
        let url = node.base_url();

        // 1. Deploy a stale `.pipelines/` override for `gcp_logging` matching `gcp-logging` + `gcp_logging`.
        let mut ls = make_log_source(
            "gcp_logging",
            "routed",
            Some(vec!["gcp_logging".to_string(), "gcp-logging".to_string()]),
            "# Deterministically compiled by etch from OcsfParserIr:\n. = { \"class_uid\": 0, \"time\": 1 }",
        );
        ls.enabled = true;
        ls.deployed = true;
        let ls_tid = typeid::encode(typeid::log_source::PREFIX, &ls.id);
        let stale_req = PipelinePromoteRequest {
            tenant_id: "default".to_string(),
            name: "gcp_logging".to_string(),
            match_values: vec!["gcp_logging".to_string(), "gcp-logging".to_string()],
            vrl_source: ". = { \"class_uid\": 0, \"category_uid\": 0, \"activity_id\": 0, \"time\": 1700000000000, \"metadata\": { \"version\": \"1.10.0\" } }".to_string(),
            ocsf_version: Some("1.10.0".to_string()),
            revision: Some(1),
            log_source_id: Some(ls_tid.clone()),
            force: true,
        };
        let promoted = fanout_promote_pipeline_to_ingest(
            std::slice::from_ref(&url),
            &stale_req,
            Some(TEST_TOKEN),
        )
        .await;
        assert_eq!(promoted.synced_nodes.len(), 1);

        // Also deploy an unrelated pipeline (`unrelated_custom`) that MUST remain untouched.
        let keep_req = PipelinePromoteRequest {
            tenant_id: "default".to_string(),
            name: "unrelated_custom".to_string(),
            match_values: vec!["unrelated_custom".to_string()],
            vrl_source: ". = { \"class_uid\": 4001, \"category_uid\": 4, \"activity_id\": 1, \"time\": 1700000000000, \"metadata\": { \"version\": \"1.10.0\" } }".to_string(),
            ocsf_version: Some("1.10.0".to_string()),
            revision: Some(1),
            log_source_id: None,
            force: true,
        };
        let kept = fanout_promote_pipeline_to_ingest(
            std::slice::from_ref(&url),
            &keep_req,
            Some(TEST_TOKEN),
        )
        .await;
        assert_eq!(kept.synced_nodes.len(), 1);

        // 2. Promote forged `gcp_logging_ocsf` -> clear shadowing `.pipelines/` override!
        let cleared = clear_shadowing_nanostore_pipelines_for_forged_parser(
            std::slice::from_ref(&url),
            "default",
            Some(TEST_TOKEN),
            Some(&ls),
            None,
            "gcp_logging",
            Some("gcp_logging"),
            "gcp_logging_ocsf",
        )
        .await;
        assert_eq!(cleared, 1, "stale gcp_logging .pipelines/ override must be cleared");

        let status = fanout_fetch_pipeline_status(
            std::slice::from_ref(&url),
            "default",
            Some(TEST_TOKEN),
        )
        .await;
        let remaining: Vec<&str> = status
            .get(&url)
            .map(|v| v.iter().map(|i| i.name.as_str()).collect())
            .unwrap_or_default();
        assert!(
            !remaining.contains(&"gcp_logging"),
            "shadowing gcp_logging pipeline must be gone; remaining={remaining:?}"
        );
        assert!(
            remaining.contains(&"unrelated_custom"),
            "unrelated pipeline must remain live; remaining={remaining:?}"
        );
    }

    #[tokio::test]
    async fn nan6222_fable_r1_p1_clear_shadowing_safety_guards_extension_ownership_and_manual_mode() {
        let (node, _reg, _captured, _dir) = spawn_real_ingest_node().await;
        let url = node.base_url();

        // A. Active extension_vrl compiles strictly from `active_version` (P1-7), NEVER from
        //    unpublished working-copy edits on `ls.parser_vrl`, and preserves the pipeline!
        let mut ext_ls = make_log_source(
            "pii_feed",
            "routed",
            Some(vec!["pii_feed".to_string()]),
            // Unpublished broken working copy that MUST NOT be compiled!
            "this is invalid unpublished working copy syntax {{{",
        );
        ext_ls.enabled = true;
        ext_ls.deployed = true;
        ext_ls.auto_heal_enabled = true;
        ext_ls.extension_enabled = false;
        let mut active_ext_ver = make_active_version(&ext_ls, 3, FORGED_VERSION_CHANGE_REASON);
        active_ext_ver.parser_vrl =
            ". = { \"class_uid\": 6003, \"category_uid\": 6, \"activity_id\": 1, \"time\": 1700000000000, \"metadata\": { \"version\": \"1.10.0\" } }".to_string();
        active_ext_ver.extension_enabled = true;
        active_ext_ver.extension_vrl = Some(".unmapped = { \"redacted\": true }".to_string());

        let cleared_ext = clear_shadowing_nanostore_pipelines_for_forged_parser(
            std::slice::from_ref(&url),
            "default",
            Some(TEST_TOKEN),
            Some(&ext_ls),
            Some(&active_ext_ver),
            "pii_feed",
            Some("pii_feed"),
            "pii_feed_ocsf",
        )
        .await;
        assert_eq!(cleared_ext, 0, "extension-backed source must re-sync, not delete");
        let st_after_ext = fanout_fetch_pipeline_status(
            std::slice::from_ref(&url),
            "default",
            Some(TEST_TOKEN),
        )
        .await;
        let ext_item = st_after_ext
            .get(&url)
            .and_then(|items| items.iter().find(|i| i.name == "pii_feed"))
            .expect("extension-backed pipeline must be re-synced from active_version");
        assert_eq!(ext_item.revision, Some(3));

        // B. Cross-source ownership protection + uninspected `log_source: None` fail-closed:
        //    Deploy a pipeline owned by `owner_ls` with overlapping match_values `shared_alias`.
        let owner_ls = make_log_source(
            "owner_src",
            "routed",
            Some(vec!["shared_alias".to_string()]),
            ". = { \"class_uid\": 4002, \"time\": 1700000000000 }",
        );
        let owner_tid = typeid::encode(typeid::log_source::PREFIX, &owner_ls.id);
        let promote_owned = PipelinePromoteRequest {
            tenant_id: "default".to_string(),
            name: "owner_src".to_string(),
            match_values: vec!["shared_alias".to_string()],
            vrl_source: ". = { \"class_uid\": 4002, \"category_uid\": 4, \"activity_id\": 1, \"time\": 1700000000000, \"metadata\": { \"version\": \"1.10.0\" } }".to_string(),
            ocsf_version: Some("1.10.0".to_string()),
            revision: Some(1),
            log_source_id: Some(owner_tid.clone()),
            force: true,
        };
        assert_eq!(
            fanout_promote_pipeline_to_ingest(std::slice::from_ref(&url), &promote_owned, Some(TEST_TOKEN))
                .await
                .synced_nodes
                .len(),
            1
        );

        // Calling with a DIFFERENT LogSource MUST NOT delete `owner_src` even with matching alias!
        let mut other_ls = make_log_source(
            "other_src",
            "routed",
            Some(vec!["shared_alias".to_string()]),
            ". = .",
        );
        other_ls.enabled = true;
        other_ls.deployed = true;
        other_ls.auto_heal_enabled = true;
        let cleared_other = clear_shadowing_nanostore_pipelines_for_forged_parser(
            std::slice::from_ref(&url),
            "default",
            Some(TEST_TOKEN),
            Some(&other_ls),
            None,
            "shared_alias",
            Some("shared_alias"),
            "shared_alias_ocsf",
        )
        .await;
        assert_eq!(cleared_other, 0, "must never delete pipeline owned by a different log_source_id");

        // Calling with `log_source: None` (uninspected) MUST fail closed and NOT delete owned pipeline!
        let cleared_uninspected = clear_shadowing_nanostore_pipelines_for_forged_parser(
            std::slice::from_ref(&url),
            "default",
            Some(TEST_TOKEN),
            None,
            None,
            "shared_alias",
            Some("shared_alias"),
            "owner_src_ocsf",
        )
        .await;
        assert_eq!(cleared_uninspected, 0, "log_source=None must never delete an owned pipeline");

        // C. Manual mode (`auto_heal_enabled = false`) with custom VRL MUST NOT be deleted!
        let mut manual_ls = owner_ls.clone();
        manual_ls.enabled = true;
        manual_ls.deployed = true;
        manual_ls.auto_heal_enabled = false;
        let manual_ver = make_active_version(&manual_ls, 2, "publish");
        let cleared_manual = clear_shadowing_nanostore_pipelines_for_forged_parser(
            std::slice::from_ref(&url),
            "default",
            Some(TEST_TOKEN),
            Some(&manual_ls),
            Some(&manual_ver),
            "shared_alias",
            Some("shared_alias"),
            "owner_src_ocsf",
        )
        .await;
        assert_eq!(cleared_manual, 0, "manual-mode custom VRL pipeline must never be deleted");

        let st_final = fanout_fetch_pipeline_status(
            std::slice::from_ref(&url),
            "default",
            Some(TEST_TOKEN),
        )
        .await;
        let names: Vec<&str> = st_final
            .get(&url)
            .map(|v| v.iter().map(|i| i.name.as_str()).collect())
            .unwrap_or_default();
        assert!(names.contains(&"pii_feed"));
        assert!(names.contains(&"owner_src"));
    }

    #[tokio::test]
    async fn nan6432_deploy_rejects_unpublished_working_copy_edits_with_409_and_allows_clean_redeploy() {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Part 1: Counting mock ingest node proves ZERO promote calls when working copy has
        // unpublished parser_vrl, extension_enabled, or extension_vrl edits.
        let promote_calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&promote_calls);
        let mock_app = Router::new().route(
            "/internal/parsers/pipeline/promote",
            post(move || {
                let c = Arc::clone(&calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({ "promoted": true })),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_url = format!("http://{}", listener.local_addr().unwrap());
        let mock_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let store = MockPipelineSyncStore::new();
        let v1_vrl = make_okta_pipe_plan("ActiveV1");
        let mut src = make_log_source(
            "Okta Guarded",
            "routed",
            Some(vec!["okta".to_string()]),
            &v1_vrl,
        );
        src.enabled = true;
        src.deployed = true;
        src.lifecycle_status = "active".to_string();
        let id = src.id;
        let tid = typeid::encode(typeid::log_source::PREFIX, &id);
        store.insert_source(src.clone());
        store.insert_version(make_active_version(&src, 1, "publish"));

        // 1a. Unpublished parser_vrl edit -> 409 Conflict, ZERO promote calls.
        store.update_working_copy(id, &make_okta_pipe_plan("UnpublishedV2"), false, None);
        let err_parser = deploy_nanostore_pipeline(
            &store,
            id,
            "default",
            None,
            None,
            None,
            std::slice::from_ref(&mock_url),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect_err("unpublished parser_vrl edit must fail /deploy with 409");
        assert_eq!(err_parser.status_code(), StatusCode::CONFLICT);
        assert!(
            err_parser
                .to_string()
                .contains(&format!("POST /api/log-sources/{tid}/publish")),
            "conflict message must name /publish endpoint: {err_parser}"
        );
        assert!(
            err_parser.to_string().contains("nano/spool"),
            "new user-facing conflict message should say nano/spool: {err_parser}"
        );
        assert_eq!(promote_calls.load(Ordering::SeqCst), 0);

        // 1b. Unpublished extension_enabled / extension_vrl edit -> 409 Conflict, ZERO promote calls.
        store.update_working_copy(id, &v1_vrl, true, Some(".ext_tag = \"draft\""));
        let err_ext = deploy_nanostore_pipeline(
            &store,
            id,
            "default",
            None,
            None,
            None,
            std::slice::from_ref(&mock_url),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect_err("unpublished extension edit must fail /deploy with 409");
        assert_eq!(err_ext.status_code(), StatusCode::CONFLICT);
        assert_eq!(promote_calls.load(Ordering::SeqCst), 0);

        // 1c. Unpublished extension_vrl edit even while extension_enabled == false -> 409 Conflict.
        store.update_working_copy(id, &v1_vrl, false, Some(".ext_tag = \"saved_draft\""));
        let err_ext_vrl = deploy_nanostore_pipeline(
            &store,
            id,
            "default",
            None,
            None,
            None,
            std::slice::from_ref(&mock_url),
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect_err("unpublished extension_vrl edit must fail /deploy with 409");
        assert_eq!(err_ext_vrl.status_code(), StatusCode::CONFLICT);
        assert_eq!(promote_calls.load(Ordering::SeqCst), 0);

        // 1d. Nit-2: `extension_vrl: Some("")` vs active `None` must NOT trigger a false-positive 409!
        store.update_working_copy(id, &v1_vrl, false, Some(""));
        let active_v = store.snapshot_active_version(id).unwrap();
        let current_src = store.snapshot_source(id);
        assert!(
            !working_copy_has_unpublished_parser_edits(&current_src, &active_v),
            "Some(\"\") vs None extension_vrl must normalize equal and not trigger false-positive 409"
        );
        ensure_no_unpublished_parser_edits(&current_src, Some(&active_v), true)
            .expect("empty string vs None extension_vrl must not conflict");

        mock_handle.abort();

        // Part 2: Against a real ingest node, clean re-deploy (no unpublished edits) STILL succeeds
        // both when re-enabling after undeploy AND when converging a drifted node, AND pure-Forge
        // live routing drift is rejected BEFORE the pure-Forge early return!
        let (node, _reg, captured, _dir) = spawn_real_ingest_node().await;
        let base = node.base_url();
        let nodes = vec![base.clone()];
        let real_store = MockPipelineSyncStore::new();
        let client = reqwest::Client::new();

        // 2a. Pure-Forge source with a live override whose working-copy match_values drifted -> 409!
        let forge_src = make_log_source(
            "Pure Forge Drift",
            "routed",
            Some(vec!["forge_live".to_string()]),
            builtin_okta_vrl(),
        );
        let forge_id = forge_src.id;
        let forge_tid = typeid::encode(typeid::log_source::PREFIX, &forge_id);
        let forge_live_req = PipelinePromoteRequest {
            tenant_id: "default".to_string(),
            name: "forge_live".to_string(),
            match_values: vec!["forge_live".to_string()],
            vrl_source: builtin_okta_vrl().to_string(),
            ocsf_version: Some("1.10.0".to_string()),
            revision: Some(1),
            log_source_id: Some(forge_tid.clone()),
            force: true,
        };
        assert!(fanout_promote_pipeline_to_ingest(&nodes, &forge_live_req, Some(TEST_TOKEN))
            .await
            .failed_nodes
            .is_empty());
        real_store.insert_source(forge_src.clone());
        real_store.insert_version(make_active_version(
            &forge_src,
            1,
            FORGED_VERSION_CHANGE_REASON,
        ));
        real_store.update_match_values(forge_id, vec!["forge_renamed".to_string()]);
        let forge_drift_err = deploy_nanostore_pipeline(
            &real_store,
            forge_id,
            "default",
            None,
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect_err("pure-Forge source with drifted live match_values must return 409 before early return");
        assert_eq!(forge_drift_err.status_code(), StatusCode::CONFLICT);
        assert!(forge_drift_err.to_string().contains("/publish"));

        let clean_src = make_log_source(
            "Okta Clean Redeploy",
            "routed",
            Some(vec!["okta".to_string()]),
            &make_okta_pipe_plan("PublishedV1"),
        );
        let clean_id = clean_src.id;
        real_store.insert_source(clean_src);

        let pub_res = publish_nanostore_pipeline(
            &real_store,
            clean_id,
            "default",
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("initial publish");
        assert!(pub_res.success);

        // Undeploy, then clean re-deploy with NO working-copy edits -> 200 OK & active v1 restored!
        let undep = undeploy_nanostore_pipeline(
            &real_store,
            clean_id,
            "default",
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("undeploy");
        assert!(undep.success);

        let redep_after_undeploy = deploy_nanostore_pipeline(
            &real_store,
            clean_id,
            "default",
            None,
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("clean re-deploy after undeploy must succeed");
        assert!(redep_after_undeploy.success);
        assert!(real_store.snapshot_source(clean_id).enabled);

        // Re-deploy while already live with NO working-copy edits (converging a node) -> 200 OK!
        let redep_live = deploy_nanostore_pipeline(
            &real_store,
            clean_id,
            "default",
            None,
            None,
            None,
            &nodes,
            Some(TEST_TOKEN),
            &NoProgress,
        )
        .await
        .expect("clean re-deploy while live must succeed");
        assert!(redep_live.success);

        client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body("{\"actor_name\":\"alice\",\"secret\":\"pw\"}\n")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            captured.lock().unwrap()[0].payload["metadata"]["product"]["name"],
            "PublishedV1"
        );
    }
}

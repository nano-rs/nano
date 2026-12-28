// SPDX-License-Identifier: AGPL-3.0-or-later

//! Nano Pipe endpoints (NAN-4919, open core).
//!
//! A pipeline is a log source's parser written as ordered steps; it is SAVED,
//! PUBLISHED, VERSIONED and REVERTED through the existing log-source
//! endpoints (`PUT /api/log-sources/{id}`, `/publish`, `/versions`,
//! `/revert`, `/discard-draft`). These endpoints add what authoring needs:
//!
//! - `GET  /api/log-sources/{id}/pipe-capabilities` — step kinds, bounds and
//!   which features this deployment enables;
//! - `POST /api/log-sources/{id}/pipe-preview` — run a draft over ≤100 events
//!   in the isolated preview worker (off unless `NANO_PIPE_PREVIEW_ENABLED`);
//! - `POST /api/log-sources/{id}/pipe-samples` — recent stored events of the
//!   source from ClickHouse, under the caller's source scope (audited).

use axum::{
    extract::{Path, State},
    http::{header::RETRY_AFTER, HeaderValue},
    response::{IntoResponse, Response},
    Extension, Json,
};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, PIPE_PREVIEWED, PIPE_RECENT_EVENTS_READ,
};
use nanosiem_core::auth::permissions::SEARCH_EXECUTE;
use nanosiem_parsers::log_sources::{pipe_route_keys, LogSource, LogSourceServiceError, MAX_PIPE_SAMPLES};
use nanosiem_parsers::parsers::pipe::{
    self, native,
    preview::{
        PipePreviewEvent, PipePreviewRequest, PipePreviewResponse, PipePreviewSummary,
        PipePreviewTrace, MAX_EVENTS, MAX_EVENT_BYTES,
    },
    sandbox::{self, PreviewSandboxError},
    STATELESS_KINDS,
};
use nanosiem_core::typeid::TypeIdParam;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

const LOG_SOURCES_VIEW: &str = "log_sources:view";
const LOG_SOURCES_EDIT: &str = "log_sources:edit";

/// Machine-readable 422 error code returned when a Nano Pipe plan contains Vector-only
/// stages that cannot lower to native `nano-spool` VRL (`D11`).
pub const NANOSTORE_UNSUPPORTED_PIPE_STAGE_CODE: &str = "NANOSTORE_UNSUPPORTED_PIPE_STAGE";

/// Nano Pipe step kinds that depend on Vector-only transforms or multi-event fan-out
/// and cannot execute natively on `nano-spool` (zero-Vector nanostore mode).
pub const NANOSTORE_UNSUPPORTED_PIPE_KINDS: &[&str] = &["dedupe", "combine", "route", "split"];

/// Nano Pipe step kinds that lower cleanly to single-event native VRL on `nano-spool`.
pub const NANOSTORE_SUPPORTED_PIPE_KINDS: &[&str] = &[
    "parse", "rename", "remove", "set", "redact", "fields", "mask", "filter", "sample", "vrl",
    "lookup",
];

fn nanostore_unsupported_stage_reason(kind: &str) -> Option<&'static str> {
    match kind {
        "dedupe" => Some(
            "Dedupe requires Vector's stateful dedupe transform, which is unavailable in nanostore mode (zero Vector). Disable this step to lower the pipeline to native VRL.",
        ),
        "combine" => Some(
            "Combine requires Vector's stateful reduce and lua transforms, which is unavailable in nanostore mode (zero Vector). Disable this step to lower the pipeline to native VRL.",
        ),
        "route" => Some(
            "Route requires Vector's multi-branch route transform, which is unavailable in nanostore mode (zero Vector). Disable this step or express conditional mutations with stateless VRL steps.",
        ),
        "split" => Some(
            "Split requires Vector's multi-event array fan-out remap, which is unavailable in nanostore's single-event VRL runtime. Disable this step to lower the pipeline to native VRL.",
        ),
        _ => None,
    }
}

fn indent_vrl_block(code: &str) -> String {
    code.lines()
        .map(|line| format!("  {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Rewrite `to_string(<expr>) ?? ""` emitted by standalone `Lookup::program()` into statement-level
/// infallible VRL bindings before `nano_lookup = get(...)` so concatenating a `set` step before a
/// `lookup` step in a single nanostore VRL program never trips VRL `E651` ("unnecessary error
/// coalescing operation").
fn sanitize_nanostore_lookup_keys(body: &str) -> String {
    let needle = "to_string(";
    let suffix = ") ?? \"\"";
    let mut preamble = String::new();
    let mut out = String::with_capacity(body.len() + 64);
    let mut key_idx: usize = 0;

    for line in body.lines() {
        if line.contains("nano_lookup = get(") && line.contains(needle) {
            let mut rewritten = String::with_capacity(line.len());
            let mut rest = line;
            while let Some(start) = rest.find(needle) {
                rewritten.push_str(&rest[..start]);
                let after_needle = &rest[start + needle.len()..];
                if let Some(end) = after_needle.find(suffix) {
                    let expr = &after_needle[..end];
                    let var = format!("_nano_lkp_k{key_idx}");
                    key_idx += 1;
                    preamble.push_str(&format!(
                        "{var} = if is_string({expr}) {{ {expr} }} else if is_integer({expr}) || is_float({expr}) || is_boolean({expr}) {{ encode_json({expr}) }} else {{ \"\" }}\n"
                    ));
                    rewritten.push_str(&var);
                    rest = &after_needle[end + suffix.len()..];
                } else {
                    rewritten.push_str(needle);
                    rest = after_needle;
                }
            }
            rewritten.push_str(rest);
            out.push_str(&preamble);
            preamble.clear();
            out.push_str(&rewritten);
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !body.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

fn compile_nanostore_step_vrl(step: &pipe::Step) -> Result<String, String> {
    if step.kind == "lookup" {
        let parsed = native::parse(step)?;
        let native::Native::Lookup(lookup) = parsed else {
            return Err("Expected lookup configuration".into());
        };
        let body = sanitize_nanostore_lookup_keys(&lookup.program()?);
        if let Some(cond) = step
            .condition
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
        {
            let gate = pipe::condition(cond)?;
            Ok(format!("if {gate} {{\n{}\n}}", indent_vrl_block(&body)))
        } else {
            Ok(body)
        }
    } else {
        pipe::compile_step(step)
    }
}

fn lower_nanostore_sequence(steps: &[&pipe::Step], depth: usize) -> Result<String, String> {
    let Some((step, rest)) = steps.split_first() else {
        return Ok(".".into());
    };
    if depth > 50 {
        return Err("Too many processing steps".into());
    }
    let head = compile_nanostore_step_vrl(step)?;
    let code = if rest.is_empty() {
        head
    } else {
        let tail = lower_nanostore_sequence(rest, depth + 1)?;
        if matches!(step.kind.as_str(), "filter" | "sample") {
            format!("{head}\nif is_object(.) {{\n{}\n}}", indent_vrl_block(&tail))
        } else {
            format!("{head}\n\n{tail}")
        }
    };
    if code.len() > 256 * 1024 {
        return Err("Compiled processing exceeds 256 KiB".into());
    }
    Ok(code)
}

/// Lower a Nano Pipe stored plan (`# nano-pipe-v2 ...`) or plain VRL source into native
/// `nano-spool` VRL (`D11`).
///
/// Fails closed with HTTP `422 Unprocessable Entity` ([`NANOSTORE_UNSUPPORTED_PIPE_STAGE_CODE`])
/// carrying structured per-step capability diagnostics whenever any enabled step requires a
/// Vector-only stage (`dedupe`, `combine`, `route`, `split`).
pub(crate) fn compile_pipeline_to_vrl(source: &str) -> Result<String, ApiError> {
    // Parse plan shape first (without running the VRL compiler) so Vector-only stages
    // always fail closed with 422 capability diagnostics even before step validation.
    let Some(plan) = pipe::stored_plan_shape(source).map_err(ApiError::BadRequest)? else {
        return Ok(source.to_string());
    };

    let mut unsupported_steps: Vec<serde_json::Value> = Vec::new();
    let mut unsupported_labels: Vec<String> = Vec::new();
    for step in plan.steps.iter().filter(|s| s.enabled) {
        if let Some(reason) = nanostore_unsupported_stage_reason(&step.kind) {
            unsupported_labels.push(format!("{} ({})", step.kind, step.name));
            unsupported_steps.push(serde_json::json!({
                "step_id": step.id,
                "step_name": step.name,
                "kind": step.kind,
                "reason": reason,
            }));
        }
    }
    if !unsupported_steps.is_empty() {
        return Err(ApiError::UnprocessableWithDetails {
            code: NANOSTORE_UNSUPPORTED_PIPE_STAGE_CODE,
            message: format!(
                "Pipeline contains Vector-only stage(s) unsupported on nanostore: {}. Disable or replace them with native VRL steps.",
                unsupported_labels.join(", ")
            ),
            details: serde_json::json!({
                "engine": "nanostore",
                "unsupported_steps": unsupported_steps,
                "supported_step_kinds": NANOSTORE_SUPPORTED_PIPE_KINDS,
            }),
        });
    }

    plan.validate().map_err(ApiError::BadRequest)?;

    let lowered = if !plan.has_native() {
        plan.program().map_err(ApiError::BadRequest)?
    } else {
        let enabled: Vec<&pipe::Step> = plan.steps.iter().filter(|s| s.enabled).collect();
        lower_nanostore_sequence(&enabled, 0).map_err(ApiError::BadRequest)?
    };

    pipe::compile_plan_program(&lowered).map_err(|err| {
        ApiError::BadRequest(format!(
            "Failed to compile lowered nanostore VRL pipeline: {}",
            err.render(&lowered)
        ))
    })?;

    Ok(lowered)
}

fn preview_only_kinds_for_engine(is_nanostore: bool) -> Vec<PreviewOnlyKind> {
    if is_nanostore {
        return NANOSTORE_UNSUPPORTED_PIPE_KINDS
            .iter()
            .filter_map(|&kind| {
                nanostore_unsupported_stage_reason(kind).map(|reason| PreviewOnlyKind {
                    kind: kind.to_string(),
                    reason: reason.to_string(),
                })
            })
            .collect();
    }

    let runtime = native::runtime_transforms();
    let combine_probe = pipe::Plan {
        version: 2,
        revision: 1,
        steps: vec![pipe::Step {
            id: "combine".into(),
            name: "Combine".into(),
            kind: "combine".into(),
            enabled: true,
            condition: None,
            config: serde_json::Map::from_iter([(
                "keys".to_string(),
                serde_json::json!(["message"]),
            )]),
        }],
    };
    native::deployable_with(&combine_probe, &runtime)
        .err()
        .map(|reason| PreviewOnlyKind {
            kind: "combine".into(),
            reason,
        })
        .into_iter()
        .collect()
}

fn build_pipe_capabilities(is_nanostore: bool, live_tap_enabled: bool) -> PipeCapabilities {
    PipeCapabilities {
        preview_enabled: sandbox::enabled(),
        preview_degraded_isolation: !sandbox::full_isolation(),
        live_tap_enabled,
        step_kinds: STATELESS_KINDS
            .iter()
            .chain(native::KINDS.iter())
            .map(|s| s.to_string())
            .collect(),
        preview_only_kinds: preview_only_kinds_for_engine(is_nanostore),
        bounds: PipeBounds {
            max_steps: 50,
            max_preview_events: MAX_EVENTS,
            max_preview_event_bytes: MAX_EVENT_BYTES,
            max_lookup_rows: 1000,
            max_lookup_bytes: native::MAX_LOOKUP_BYTES,
            max_dedupe_cache: native::MAX_DEDUPE_EVENTS,
            max_combine_events: 1000,
            max_combine_groups: native::MAX_GROUPS,
            max_combine_expire_seconds: native::MAX_EXPIRE_SEC,
            max_route_branches: 16,
            max_split_outputs: pipe::MAX_OUTPUTS,
        },
    }
}

/// Load a source the caller may see. A source whose events the caller's
/// per-source scope denies is reported as missing (no existence oracle).
pub(crate) async fn visible_source(
    state: &AppState,
    auth: &AuthContext,
    id: uuid::Uuid,
) -> Result<LogSource, ApiError> {
    let source = state.log_source_service.get(id).await?;
    // Carbon-34 P0-2: check ALL source match_values + route keys against the caller's
    // per-source deny scope (never just `pipe_route_key`).
    if !super::parsers_forge::log_source_allowed_for_scope(&source, &auth.effective_viewer_scope()) {
        return Err(ApiError::NotFound("Log source not found".into()));
    }
    Ok(source)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PipeBounds {
    pub max_steps: usize,
    pub max_preview_events: usize,
    pub max_preview_event_bytes: usize,
    pub max_lookup_rows: usize,
    pub max_lookup_bytes: usize,
    pub max_dedupe_cache: usize,
    pub max_combine_events: usize,
    pub max_combine_groups: usize,
    pub max_combine_expire_seconds: u64,
    pub max_route_branches: usize,
    pub max_split_outputs: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PipeCapabilities {
    /// Draft preview runs on this deployment (`NANO_PIPE_PREVIEW_ENABLED`).
    pub preview_enabled: bool,
    /// The preview worker lacks Linux resource limits (development host).
    pub preview_degraded_isolation: bool,
    /// Live tap of the source's Vector input is configured.
    pub live_tap_enabled: bool,
    /// Every step kind the editor may author (all preview).
    pub step_kinds: Vec<String>,
    /// Step kinds this deployment's Vector cannot run, with why: they
    /// preview, but publish refuses them.
    pub preview_only_kinds: Vec<PreviewOnlyKind>,
    pub bounds: PipeBounds,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PreviewOnlyKind {
    pub kind: String,
    pub reason: String,
}

/// Nano Pipe capabilities for a log source
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/pipe-capabilities",
    tag = "pipelines",
    params(("id" = String, Path, description = "Log source ID")),
    responses(
        (status = 200, description = "Pipeline authoring capabilities", body = PipeCapabilities),
        (status = 403, description = "Missing log_sources:view"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn pipe_capabilities(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<PipeCapabilities>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;
    visible_source(&state, &auth, *id).await?;
    let is_nanostore = state.nano_ocsf.is_some();
    let live_tap_enabled = is_nanostore || super::pipeline_tap::tap_enabled();
    Ok(Json(build_pipe_capabilities(
        is_nanostore,
        live_tap_enabled,
    )))
}

fn sandbox_error(error: PreviewSandboxError) -> Response {
    let retry = error.retry_after_seconds();
    let api = match error {
        PreviewSandboxError::Disabled => ApiError::ServiceUnavailable(error.to_string()),
        PreviewSandboxError::UserBusy | PreviewSandboxError::Busy => {
            ApiError::TooManyRequests(error.to_string())
        }
        PreviewSandboxError::Invalid(message) => ApiError::BadRequest(message),
        PreviewSandboxError::Deadline => ApiError::Timeout(error.to_string()),
        // One generic answer; the cause is classified in the operator log.
        _ => ApiError::ServiceUnavailable("Preview worker failed".into()),
    };
    let mut response = api.into_response();
    if let Some(seconds) = retry {
        if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
            response.headers_mut().insert(RETRY_AFTER, value);
        }
    }
    response
}

/// Preview a draft pipeline over supplied events
///
/// Runs the draft parser (a stored plan or plain VRL; omitted = the saved
/// working copy) and extension over 1–100 events in an isolated worker
/// process. A busy worker answers 429 immediately; nothing queues.
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/pipe-preview",
    tag = "pipelines",
    params(("id" = String, Path, description = "Log source ID")),
    request_body = PipePreviewRequest,
    responses(
        (status = 200, description = "Per-event outputs, dispositions and step traces", body = PipePreviewResponse),
        (status = 400, description = "Invalid draft or events"),
        (status = 403, description = "Missing log_sources:edit"),
        (status = 404, description = "Not found"),
        (status = 422, description = "Pipeline contains Vector-only stages unsupported on nanostore"),
        (status = 429, description = "A preview is already running; retry after Retry-After"),
        (status = 503, description = "Preview disabled or the worker failed"),
    ),
    security(("api_key" = []))
)]
pub async fn pipe_preview(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(mut request): Json<PipePreviewRequest>,
) -> Result<Response, ApiError> {
    // Preview executes tenant-authored code: an authoring permission.
    ensure_permission(&auth, LOG_SOURCES_EDIT)?;
    let source = visible_source(&state, &auth, *id).await?;
    if request.parser_vrl.is_none() {
        request.parser_vrl = Some(source.parser_vrl.clone());
    }
    if request.extension_vrl.is_none() && source.extension_enabled {
        request.extension_vrl = source.extension_vrl.clone();
    }
    request.validate().map_err(ApiError::BadRequest)?;
    // D11: In nanostore mode (zero Vector), stages advertised in `preview_only_kinds`
    // (`dedupe`, `combine`, `route`, `split`) still run in the pure-Rust sandboxed
    // preview worker with an explicit warning, while publish/deploy remain fail-closed
    // with HTTP 422 (`NANOSTORE_UNSUPPORTED_PIPE_STAGE`). Other compile errors fail fast.
    let mut nanostore_preview_warning: Option<String> = None;
    if state.nano_ocsf.is_some() {
        let draft_source = request.parser_vrl.as_deref().unwrap_or_default();
        if let Err(err) = compile_pipeline_to_vrl(draft_source) {
            match err {
                ApiError::UnprocessableWithDetails {
                    code: NANOSTORE_UNSUPPORTED_PIPE_STAGE_CODE,
                    message,
                    ..
                } => {
                    nanostore_preview_warning = Some(format!(
                        "Preview only on nanostore: {message}"
                    ));
                }
                other => return Err(other),
            }
        }
    }
    let mut response = match sandbox::preview(&request, auth.user_id()).await {
        Ok(response) => response,
        Err(error) => return Ok(sandbox_error(error)),
    };
    if let Some(warning) = nanostore_preview_warning {
        response.warnings.push(warning);
    }
    state.emit_audit(
        AuditEvent::builder(AuditSource::LogSource, PIPE_PREVIEWED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("log_source", Some(source.id), Some(source.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "events": request.events.len(),
                "engine": response.engine,
            }))
            .build(),
    );
    Ok(Json(response).into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PipeSamplesRequest {
    /// Number of recent events (1–100, default 20).
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PipeSamplesResponse {
    /// `{"message": <raw stored message>}` per event, newest first. Held
    /// in the browser for previews only; never persisted.
    #[schema(value_type = Vec<Object>)]
    pub events: Vec<serde_json::Value>,
}

fn map_pipe_samples_error(err: LogSourceServiceError) -> ApiError {
    match err {
        LogSourceServiceError::InvalidSourceType(msg) => ApiError::NotFound(msg),
        other => ApiError::ServiceUnavailable(other.to_string()),
    }
}

/// Load recent stored events of a source as preview samples
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/pipe-samples",
    tag = "pipelines",
    params(("id" = String, Path, description = "Log source ID")),
    request_body = PipeSamplesRequest,
    responses(
        (status = 200, description = "Recent raw events", body = PipeSamplesResponse),
        (status = 403, description = "Missing log_sources:view or search:execute"),
        (status = 404, description = "Not found, or no recent events"),
        (status = 503, description = "Storage or query engine error"),
    ),
    security(("api_key" = []))
)]
pub async fn pipe_samples(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<PipeSamplesRequest>,
) -> Result<Json<PipeSamplesResponse>, ApiError> {
    // Raw stored events: the same rule as /api/log-sources/test-live and
    // canonical search (NAN-2058).
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;
    ensure_permission(&auth, SEARCH_EXECUTE)?;
    let source = visible_source(&state, &auth, *id).await?;
    let limit = request.limit.unwrap_or(20).clamp(1, MAX_PIPE_SAMPLES);
    let scope = auth.effective_viewer_scope();
    let events = if let Some(ref nano) = state.nano_ocsf {
        let route_keys = pipe_route_keys(&source);
        let key_refs: Vec<&str> = route_keys.iter().map(String::as_str).collect();
        let scoped_nano = nano.for_tenant(auth.explicit_tenant_id());
        super::log_sources::fetch_nanostore_recent_samples_for_keys(
            &scoped_nano,
            &key_refs,
            limit,
            &scope,
        )
        .await
        .map_err(map_pipe_samples_error)?
        .into_iter()
        .map(|message| serde_json::json!({ "message": message }))
        .collect()
    } else {
        state
            .log_source_service
            .pipe_recent_events(&source, limit, &scope)
            .await
            .map_err(map_pipe_samples_error)?
    };
    state.emit_audit(
        AuditEvent::builder(AuditSource::LogSource, PIPE_RECENT_EVENTS_READ)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("log_source", Some(source.id), Some(source.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({ "events": events.len() }))
            .build(),
    );
    Ok(Json(PipeSamplesResponse { events }))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(pipe_capabilities, pipe_preview, pipe_samples),
    components(schemas(
        PipeCapabilities,
        PipeBounds,
        PreviewOnlyKind,
        PipePreviewRequest,
        PipePreviewResponse,
        PipePreviewEvent,
        PipePreviewTrace,
        PipePreviewSummary,
        PipeSamplesRequest,
        PipeSamplesResponse,
    )),
    tags((name = "pipelines", description = "Nano Pipe: author, preview and tap log-source pipelines"))
)]
pub struct PipelinesApiDoc;

#[cfg(test)]
mod nanostore_pipe_tests {
    use super::{
        build_pipe_capabilities, compile_pipeline_to_vrl, NANOSTORE_UNSUPPORTED_PIPE_KINDS,
        NANOSTORE_UNSUPPORTED_PIPE_STAGE_CODE,
    };
    use crate::error::ApiError;
    use axum::http::StatusCode;
    use nanosiem_parsers::parsers::pipe::{Plan, Step};
    use serde_json::{json, Map};

    fn make_step(id: &str, name: &str, kind: &str, enabled: bool, config: serde_json::Value) -> Step {
        Step {
            id: id.to_string(),
            name: name.to_string(),
            kind: kind.to_string(),
            enabled,
            condition: None,
            config: config.as_object().cloned().unwrap_or_else(Map::new),
        }
    }

    #[test]
    fn nanostore_capabilities_mark_all_vector_only_stages_explicitly() {
        let caps = build_pipe_capabilities(true, true);
        let flagged: Vec<&str> = caps
            .preview_only_kinds
            .iter()
            .map(|entry| entry.kind.as_str())
            .collect();
        assert_eq!(flagged, NANOSTORE_UNSUPPORTED_PIPE_KINDS);
        for entry in &caps.preview_only_kinds {
            assert!(
                entry.reason.to_ascii_lowercase().contains("nanostore"),
                "capability diagnostic for {} should reference nanostore: {}",
                entry.kind,
                entry.reason
            );
        }
    }

    #[test]
    fn nanostore_compiles_stateless_and_inline_lookup_pipelines_to_valid_vrl() {
        let stateless_plan = Plan {
            version: 2,
            revision: 1,
            steps: vec![
                make_step("s1", "Parse JSON", "parse", true, json!({ "format": "json", "field": "message" })),
                make_step("s2", "Set vendor", "set", true, json!({ "field": "metadata.product.name", "value": "Acme" })),
                make_step("s3", "Redact secret", "redact", true, json!({ "fields": ["unmapped.api_key"], "replacement": "[REDACTED]" })),
            ],
        };
        let stored = stateless_plan.stored().expect("serialize plan");
        let lowered = compile_pipeline_to_vrl(&stored).expect("stateless plan must lower to VRL");
        assert!(lowered.contains("parse_json!"));
        assert!(lowered.contains("Acme"));
        assert!(lowered.contains("[REDACTED]"));

        // Inline lookup lowers cleanly to a pure VRL map lookup on nanostore.
        let lookup_plan = Plan {
            version: 2,
            revision: 2,
            steps: vec![
                make_step("s1", "Set code", "set", true, json!({ "field": "unmapped.code", "value": "200" })),
                make_step(
                    "s2",
                    "Map status",
                    "lookup",
                    true,
                    json!({
                        "table": "http_codes",
                        "version": "1",
                        "match": { "code": "unmapped.code" },
                        "outputs": { "label": "status" },
                        "rows": [{ "code": "200", "label": "Success" }]
                    }),
                ),
            ],
        };
        let stored_lookup = lookup_plan.stored().expect("serialize lookup plan");
        let lowered_lookup =
            compile_pipeline_to_vrl(&stored_lookup).expect("inline lookup must lower cleanly to VRL");
        assert!(lowered_lookup.contains("nano_lookup = get("));
        assert!(lowered_lookup.contains("Success"));
    }

    #[test]
    fn nanostore_rejects_vector_only_stages_with_422_and_step_diagnostics() {
        for (kind, config) in [
            ("dedupe", json!({ "fields": ["message"], "cacheEvents": 100 })),
            ("combine", json!({ "keys": ["message"] })),
            (
                "route",
                json!({
                    "mode": "first",
                    "routes": [{ "label": "high", "predicate": ".severity_id == 4" }]
                }),
            ),
            ("split", json!({ "field": "items", "as": "item", "max": 10 })),
        ] {
            let plan = Plan {
                version: 2,
                revision: 1,
                steps: vec![make_step("bad_step", "Vector Only Step", kind, true, config)],
            };
            let stored = plan.stored().expect("serialize plan");
            let err = compile_pipeline_to_vrl(&stored)
                .expect_err(&format!("kind={kind} must fail closed on nanostore"));
            assert_eq!(err.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(err.code(), NANOSTORE_UNSUPPORTED_PIPE_STAGE_CODE);
            match err {
                ApiError::UnprocessableWithDetails { details, message, .. } => {
                    assert!(message.contains(kind), "message should mention {kind}: {message}");
                    assert_eq!(details["engine"], "nanostore");
                    let steps = details["unsupported_steps"]
                        .as_array()
                        .expect("unsupported_steps array");
                    assert_eq!(steps.len(), 1);
                    assert_eq!(steps[0]["step_id"], "bad_step");
                    assert_eq!(steps[0]["kind"], kind);
                    assert!(steps[0]["reason"].as_str().is_some_and(|r| !r.is_empty()));
                }
                other => panic!("expected UnprocessableWithDetails(422), got {other:?}"),
            }
        }
    }

    #[test]
    fn nanostore_ignores_disabled_vector_only_steps_and_allows_plain_vrl() {
        let plan = Plan {
            version: 2,
            revision: 1,
            steps: vec![
                make_step("s1", "Set field", "set", true, json!({ "field": "message", "value": "ok" })),
                make_step("s2", "Disabled Dedupe", "dedupe", false, json!({ "fields": ["message"] })),
                make_step("s3", "Disabled Combine", "combine", false, json!({ "keys": ["message"] })),
            ],
        };
        let stored = plan.stored().expect("serialize plan");
        let lowered =
            compile_pipeline_to_vrl(&stored).expect("disabled Vector-only steps must not block lowering");
        assert!(lowered.contains("\"ok\""));

        let plain = ".message = \"hello\"\n.";
        assert_eq!(compile_pipeline_to_vrl(plain).expect("plain VRL"), plain);
    }

    #[test]
    fn map_pipe_samples_error_preserves_backend_failures_and_maps_empty_to_404() {
        use super::{map_pipe_samples_error, LogSourceServiceError};

        let not_found = map_pipe_samples_error(LogSourceServiceError::InvalidSourceType(
            "No events found".into(),
        ));
        assert_eq!(not_found.status_code(), axum::http::StatusCode::NOT_FOUND);

        let backend_err = map_pipe_samples_error(LogSourceServiceError::InvalidVrl(
            "Failed to fetch recent sample events from nano/spool: disk full".into(),
        ));
        assert_eq!(
            backend_err.status_code(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
    }
}

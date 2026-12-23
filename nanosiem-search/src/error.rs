// SPDX-License-Identifier: AGPL-3.0-or-later

//! Error types for the Search Service

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use thiserror::Error;

/// Search service error type
#[derive(Debug, Error)]
pub enum SearchError {
    #[error("Bad request: {0}")]
    BadRequest(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Parse error: {0}")]
    ParseError(String),

    #[error("{formatted}")]
    StructuredParseError {
        message: String,
        position: usize,
        line: usize,
        column: usize,
        token: Option<String>,
        expected: Vec<String>,
        suggestions: Vec<ErrorSuggestion>,
        formatted: String,
    },

    #[error("Query error: {0}")]
    QueryError(String),

    #[error("Internal server error: {0}")]
    InternalError(String),

    #[error("Admission denied: {0}")]
    AdmissionDenied(String),

    /// The query was killed mid-flight (`DELETE /api/search/{request_id}` or
    /// an admin job cancel). Distinct from `InternalError` so the original
    /// caller of a cancelled search sees a deliberate 409/QUERY_CANCELLED
    /// instead of a misleading 500 (NAN-1436, follow-up to NAN-1435).
    #[error("Query was cancelled")]
    Cancelled,

    /// A background job's rows were requested before the job completed, or
    /// after it failed / was cancelled (NAN-4915). A deliberate 409 — never an
    /// empty 200 page that a client could mistake for "no matches".
    #[error("{0}")]
    JobNotReady(String),

    /// Stored results for an identity-enrichment search job were invalidated by
    /// a subsequent GDPR Art. 17 erasure (Fable R3-13 / P2-3). Returns `410 Gone`
    /// directing the caller to re-run the query.
    #[error("{0}")]
    JobResultsInvalidated(String),

    /// NAN-3282: a product view needs more memory than its per-request
    /// budget. 413: narrow the window.
    #[error("{0}")]
    ViewTooLarge(String),

    /// NAN-3282: the process-wide view memory budget is busy. Retryable 503.
    #[error("{0}")]
    ViewMemoryBusy(String),

    /// NAN-6090: interactive DuckDB memory or NVMe spill budget was exhausted.
    /// When the caller opts in with `x-nano-accept-async: 1`, the handler
    /// transparently escalates the query onto the Heavy Long-Haul background
    /// job lane instead of surfacing an error; otherwise returns retryable 503.
    #[error("Resource exhausted: {0}")]
    ResourceExhausted(String),

    /// Query execution exceeded its server-side deadline (`NANO_SEARCH_QUERY_TIMEOUT_SECS`
    /// or lane backstop). Returns `504 Gateway Timeout` with code `QUERY_TIMEOUT` and
    /// interrupts any in-flight Gear-1 / DuckDB execution so callers never hang into
    /// client `ReadTimeout`.
    #[error("Query timed out: {0}")]
    QueryTimeout(String),
}

/// Returns `true` when an error message from Embedded DuckDB indicates memory
/// or temporary-spill-disk exhaustion that should map to
/// [`SearchError::ResourceExhausted`] (and auto-escalate to the Heavy Long-Haul
/// lane when the caller accepts async handoff).
pub fn is_duckdb_resource_exhausted_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("out of memory")
        || lower.contains("failed to pin block")
        || lower.contains("could not allocate")
        || lower.contains("max_temp_directory_size")
        || (lower.contains("temporary directory") && lower.contains("full"))
        || lower.contains("waiting for duckdb execution slot")
}

const SYNC_RESOURCE_EXHAUSTED_GUIDANCE: &str =
    "Narrow the time range, add selective filters, or pass x-nano-accept-async: 1 for background execution.";

const BG_JOB_RESOURCE_EXHAUSTED_GUIDANCE: &str =
    "Narrow the time range, add selective filters, or reduce grouping cardinality.";

fn sanitize_resource_exhausted_message_with_guidance(
    msg: &str,
    empty_fallback_prefix: &str,
    guidance: &str,
) -> String {
    let lower = msg.to_ascii_lowercase();
    let has_duckdb_hint = lower.contains("possible solutions:")
        || lower.contains("set threads")
        || lower.contains("set preserve_insertion_order")
        || lower.contains("set memory_limit")
        || lower.contains("set max_temp_directory_size")
        || lower.contains("set temp_directory")
        || lower.contains("pragma memory_limit")
        || lower.contains("pragma threads")
        || lower.contains("pragma preserve_insertion_order")
        || lower.contains("pragma max_temp_directory_size")
        || lower.contains("pragma temp_directory")
        || lower.contains("this limit was set by")
        || lower.contains("by default, this setting")
        || lower.contains("you can adjust this setting")
        || lower.contains("duckdb.org");
    if !has_duckdb_hint {
        return msg.to_string();
    }
    let cut_at = [
        lower.find("possible solutions:"),
        lower.find("this limit was set by"),
        lower.find("by default, this setting"),
        lower.find("you can adjust this setting"),
        lower.find("see also https://duckdb.org"),
        lower.find("https://duckdb.org"),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(msg.len());
    let summary_lines: Vec<&str> = msg[..cut_at]
        .lines()
        .map(str::trim)
        .filter(|l| {
            if l.is_empty() {
                return false;
            }
            let ll = l.to_ascii_lowercase();
            !(ll.contains("set threads")
                || ll.contains("set preserve_insertion_order")
                || ll.contains("set memory_limit")
                || ll.contains("set max_temp_directory_size")
                || ll.contains("set temp_directory")
                || ll.contains("pragma memory_limit")
                || ll.contains("pragma threads")
                || ll.contains("pragma preserve_insertion_order")
                || ll.contains("pragma max_temp_directory_size")
                || ll.contains("pragma temp_directory")
                || ll.contains("memory_limit")
                || ll.contains("max_temp_directory_size")
                || ll.contains("temp_directory")
                || ll.contains("duckdb.org"))
        })
        .collect();
    let base = summary_lines.join(" ");
    let base = base.trim().trim_end_matches(['.', ':', ';']);
    if base.is_empty() {
        format!("{empty_fallback_prefix}. {guidance}")
    } else {
        format!("{base}. {guidance}")
    }
}

/// Strip internal DuckDB SQL/PRAGMA tuning hints (e.g. `Possible solutions:\n* Reducing the number
/// of threads (SET threads=X)...`, `PRAGMA max_temp_directory_size='10GiB'`, `https://duckdb.org/...`)
/// from user-facing `503 RESOURCE_EXHAUSTED` messages and append actionable nano guidance instead.
pub fn sanitize_resource_exhausted_message(msg: &str) -> String {
    sanitize_resource_exhausted_message_with_guidance(
        msg,
        "Query exceeded the interactive memory budget",
        SYNC_RESOURCE_EXHAUSTED_GUIDANCE,
    )
}

/// Strip internal DuckDB SQL/PRAGMA tuning hints for Heavy Long-Haul background job failures,
/// appending actionable guidance without suggesting `x-nano-accept-async: 1` (since the query is
/// already running asynchronously). Also rewrites any sync `x-nano-accept-async: 1` suffix that
/// was already attached upstream.
pub fn sanitize_resource_exhausted_message_for_background_job(msg: &str) -> String {
    let cleaned = sanitize_resource_exhausted_message_with_guidance(
        msg,
        "Query exceeded the background job memory budget",
        BG_JOB_RESOURCE_EXHAUSTED_GUIDANCE,
    )
    .replace(
        "Query exceeded the interactive memory budget.",
        "Query exceeded the background job memory budget.",
    );
    if cleaned.contains(SYNC_RESOURCE_EXHAUSTED_GUIDANCE) {
        return cleaned.replace(
            SYNC_RESOURCE_EXHAUSTED_GUIDANCE,
            BG_JOB_RESOURCE_EXHAUSTED_GUIDANCE,
        );
    }
    let lower = cleaned.to_ascii_lowercase();
    for needle in [
        ", or pass `x-nano-accept-async: 1` for background execution",
        ", or pass x-nano-accept-async: 1 for background execution",
    ] {
        if let Some(idx) = lower.find(needle) {
            let mut rewritten = String::with_capacity(cleaned.len());
            rewritten.push_str(&cleaned[..idx]);
            rewritten.push_str(", or reduce grouping cardinality");
            rewritten.push_str(&cleaned[idx + needle.len()..]);
            return rewritten;
        }
    }
    cleaned
}

/// A suggested fix for a parse error
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ErrorSuggestion {
    /// Description of the fix
    pub description: String,
    /// The corrected query snippet
    pub replacement: String,
}

/// Error response body
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ErrorResponse {
    pub error: ErrorDetail,
}

/// Error detail
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum ErrorDetail {
    Simple {
        code: String,
        message: String,
    },
    Structured {
        code: String,
        message: String,
        details: ParseErrorDetails,
    },
}

/// Detailed parse error information
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ParseErrorDetails {
    pub position: usize,
    pub line: usize,
    pub column: usize,
    pub token: Option<String>,
    pub expected: Vec<String>,
    pub suggestions: Vec<ErrorSuggestion>,
    pub formatted: String,
}

const AGENT_ENDPOINT_RESTRICTED_PREFIX: &str = "[AGENT_ENDPOINT_RESTRICTED] ";

impl SearchError {
    /// Construct a `403 Forbidden` error whose HTTP error code serializes as
    /// `AGENT_ENDPOINT_RESTRICTED` without adding a new enum variant to `SearchError`.
    pub fn agent_endpoint_restricted(message: impl Into<String>) -> Self {
        SearchError::Forbidden(format!(
            "{AGENT_ENDPOINT_RESTRICTED_PREFIX}{}",
            message.into()
        ))
    }

    /// Get the error code
    pub fn code(&self) -> &'static str {
        match self {
            SearchError::BadRequest(_) => "BAD_REQUEST",
            SearchError::NotFound(_) => "NOT_FOUND",
            SearchError::Forbidden(msg) if msg.starts_with(AGENT_ENDPOINT_RESTRICTED_PREFIX) => {
                "AGENT_ENDPOINT_RESTRICTED"
            }
            SearchError::Forbidden(_) => "FORBIDDEN",
            SearchError::ParseError(_) => "PARSE_ERROR",
            SearchError::StructuredParseError { .. } => "PARSE_ERROR",
            SearchError::QueryError(_) => "QUERY_ERROR",
            SearchError::InternalError(_) => "INTERNAL_ERROR",
            SearchError::AdmissionDenied(_) => "ADMISSION_DENIED",
            SearchError::Cancelled => "QUERY_CANCELLED",
            SearchError::JobNotReady(_) => "JOB_NOT_READY",
            SearchError::JobResultsInvalidated(_) => "JOB_RESULTS_INVALIDATED",
            SearchError::ViewTooLarge(_) => "VIEW_TOO_LARGE",
            SearchError::ViewMemoryBusy(_) => "VIEW_MEMORY_BUSY",
            SearchError::ResourceExhausted(_) => "RESOURCE_EXHAUSTED",
            SearchError::QueryTimeout(_) => "QUERY_TIMEOUT",
        }
    }

    /// Get the HTTP status code
    pub fn status_code(&self) -> StatusCode {
        match self {
            SearchError::BadRequest(_) => StatusCode::BAD_REQUEST,
            SearchError::NotFound(_) => StatusCode::NOT_FOUND,
            SearchError::Forbidden(_) => StatusCode::FORBIDDEN,
            SearchError::ParseError(_) => StatusCode::BAD_REQUEST,
            SearchError::StructuredParseError { .. } => StatusCode::BAD_REQUEST,
            SearchError::QueryError(_) => StatusCode::BAD_REQUEST,
            SearchError::InternalError(_) => StatusCode::INTERNAL_SERVER_ERROR,
            SearchError::AdmissionDenied(_) => StatusCode::TOO_MANY_REQUESTS,
            // 409: the request didn't fail — its lifecycle conflicted with a
            // deliberate cancel issued against it. Not 4xx-client-mistake, not
            // 5xx-server-fault; mirrors AdmissionDenied's "non-error outcome
            // gets a distinct, stable status" convention (429 there).
            SearchError::Cancelled => StatusCode::CONFLICT,
            SearchError::JobNotReady(_) => StatusCode::CONFLICT,
            SearchError::JobResultsInvalidated(_) => StatusCode::GONE,
            SearchError::ViewTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            SearchError::ViewMemoryBusy(_) => StatusCode::SERVICE_UNAVAILABLE,
            SearchError::ResourceExhausted(_) => StatusCode::SERVICE_UNAVAILABLE,
            SearchError::QueryTimeout(_) => StatusCode::GATEWAY_TIMEOUT,
        }
    }
}

impl IntoResponse for SearchError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        // NAN-4664: an admission refusal (wait budget ended, queue full) is
        // retryable; tell the caller when.
        let admission_denied = matches!(
            self,
            Self::AdmissionDenied(_) | Self::ViewMemoryBusy(_) | Self::ResourceExhausted(_)
        );
        // NANO-SERVER-K: retryable capacity-backpressure 503s are expected load shedding, not
        // server faults — mark with `ExpectedServerError` so HTTP trace middleware does not log
        // `"response failed"` at ERROR / alert Sentry.
        let expected_backpressure =
            matches!(self, Self::ViewMemoryBusy(_) | Self::ResourceExhausted(_));
        let body = ErrorResponse {
            error: match self {
                SearchError::StructuredParseError {
                    message,
                    position,
                    line,
                    column,
                    token,
                    expected,
                    suggestions,
                    formatted,
                } => {
                    let code = "PARSE_ERROR".to_string();
                    ErrorDetail::Structured {
                        code,
                        message,
                        details: ParseErrorDetails {
                            position,
                            line,
                            column,
                            token,
                            expected,
                            suggestions,
                            formatted,
                        },
                    }
                }
                SearchError::Forbidden(msg)
                    if msg.starts_with(AGENT_ENDPOINT_RESTRICTED_PREFIX) =>
                {
                    ErrorDetail::Simple {
                        code: "AGENT_ENDPOINT_RESTRICTED".to_string(),
                        message: msg
                            .strip_prefix(AGENT_ENDPOINT_RESTRICTED_PREFIX)
                            .unwrap_or(&msg)
                            .to_string(),
                    }
                }
                _ => {
                    let code = self.code().to_string();
                    let message = self.to_string();
                    ErrorDetail::Simple { code, message }
                }
            },
        };

        let mut response = (status, Json(body)).into_response();
        if expected_backpressure {
            response
                .extensions_mut()
                .insert(nanosiem_api_lib::ExpectedServerError);
        }
        if admission_denied {
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("2"),
            );
        }
        response
    }
}

impl From<nanosiem_core::SearchError> for SearchError {
    fn from(err: nanosiem_core::SearchError) -> Self {
        match err {
            nanosiem_core::SearchError::ParseError(msg) => SearchError::ParseError(msg),
            // NAN-1354: input-side field validation rejections (a malformed or
            // typo'd field name). User-actionable → 400 with the message and any
            // "did you mean" suggestions, mirroring the field guidance the parse
            // path already returns.
            nanosiem_core::SearchError::FieldNotFound {
                message,
                suggestions,
                ..
            } => {
                let detail = if suggestions.is_empty() {
                    message
                } else {
                    format!("{message}. Did you mean: {}", suggestions.join(", "))
                };
                SearchError::BadRequest(detail)
            }
            nanosiem_core::SearchError::StructuredParseError {
                message,
                position,
                line,
                column,
                token,
                expected,
                suggestions,
                formatted,
            } => SearchError::StructuredParseError {
                message,
                position,
                line,
                column,
                token,
                expected,
                suggestions: suggestions
                    .into_iter()
                    .map(|s| ErrorSuggestion {
                        description: s.description,
                        replacement: s.replacement,
                    })
                    .collect(),
                formatted,
            },
            nanosiem_core::SearchError::SqlGenError(msg) => {
                let user_facing = nanosiem_core::search::sql_gen_message_is_user_facing(&msg);
                // NAN-5817: a user's query mistake is not a server error. With
                // Sentry on, every ERROR is a Sentry event; log guardrails and
                // nano's other caller-query rejections at WARN and keep ERROR
                // for internal generation failures. (Either way this is a
                // 400 QUERY_ERROR, never a 500.)
                if nanosiem_core::search::sql_gen_message_is_user_error(&msg) {
                    tracing::warn!(error = %msg, "SQL generation error");
                } else {
                    tracing::error!(error = %msg, "SQL generation error");
                }
                // InvalidQuery / UnsupportedOperation messages are written FOR
                // the user — guardrails with usage guidance ("tree requires a
                // parent field…", "asset … must be the last command", the
                // append shape-mismatch hint). Masking them behind "Query
                // processing failed" hides the very guidance they carry
                // (NAN-1339). Other SqlGenError variants are internal
                // generation failures and stay masked.
                if user_facing {
                    SearchError::QueryError(msg)
                } else {
                    SearchError::QueryError("Query processing failed".to_string())
                }
            }
            nanosiem_core::SearchError::InvalidTimeRange => {
                SearchError::BadRequest("Invalid time range: start must be before end".to_string())
            }
            nanosiem_core::SearchError::SqlValidationError(msg) => SearchError::QueryError(msg),
            // NAN-5424: typed ClickHouse classes, same responses as before.
            nanosiem_core::SearchError::ResourceLimit(msg) => SearchError::QueryError(msg),
            e @ nanosiem_core::SearchError::DataError { .. } => SearchError::QueryError(e.to_string()),
            nanosiem_core::SearchError::ConnectionRejected(e) => {
                tracing::error!(error = %e, "ClickHouse connection rejected in search");
                SearchError::InternalError("A database error occurred".to_string())
            }
            nanosiem_core::SearchError::Unavailable(e) => {
                tracing::error!(error = %e, "ClickHouse unavailable in search");
                SearchError::InternalError("A database error occurred".to_string())
            }
            // NAN-5612: the caller's scope refuses what the query reads.
            nanosiem_core::SearchError::Forbidden(msg) => SearchError::Forbidden(msg),
            nanosiem_core::SearchError::DatabaseError(e) => {
                tracing::error!(error = %e, "Database error in search");
                SearchError::InternalError("A database error occurred".to_string())
            }
            nanosiem_core::SearchError::AdmissionDenied(msg) => SearchError::AdmissionDenied(msg),
            // NAN-1436: a killed query (CH Code 394 via the cancel endpoint)
            // surfaces as a deliberate 409/QUERY_CANCELLED, not a 500.
            nanosiem_core::SearchError::Cancelled => SearchError::Cancelled,
            // NAN-4915: not completed / still replicating → 409, retryable.
            nanosiem_core::SearchError::JobResultsUnavailable(msg) => SearchError::JobNotReady(msg),
            // NAN-3282: product-view memory bounds.
            e @ nanosiem_core::SearchError::ViewTooLarge { .. } => SearchError::ViewTooLarge(e.to_string()),
            e @ nanosiem_core::SearchError::ViewMemoryBusy { .. } => SearchError::ViewMemoryBusy(e.to_string()),
            _ => {
                // NAN-5817: this arm answers 500, and every 500 logs at ERROR
                // whatever the error kind (ResponseTooLarge lands here too).
                tracing::error!(error = %err, "Unhandled search error");
                SearchError::InternalError("An internal error occurred".to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NAN-1339: InvalidQuery / UnsupportedOperation generation guardrails are
    /// written FOR the user (usage guidance) — they must surface verbatim, while
    /// internal generation failures stay masked.
    #[test]
    fn sqlgen_guardrail_messages_surface_to_the_client() {
        let guardrail = nanosiem_core::SearchError::SqlGenError(
            "Invalid query: tree requires a parent field: use `tree <field> parent=<parent field>`"
                .to_string(),
        );
        match SearchError::from(guardrail) {
            SearchError::QueryError(msg) => assert!(
                msg.contains("tree requires a parent field"),
                "guardrail guidance must reach the client; got: {msg}"
            ),
            other => panic!("expected QueryError, got {other:?}"),
        }

        let unsupported = nanosiem_core::SearchError::SqlGenError(
            "Unsupported operation: append: the main search and the appended subsearch ..."
                .to_string(),
        );
        match SearchError::from(unsupported) {
            SearchError::QueryError(msg) => assert!(msg.contains("append")),
            other => panic!("expected QueryError, got {other:?}"),
        }

        let internal = nanosiem_core::SearchError::SqlGenError(
            "failed to build CTE stage 3: unexpected state".to_string(),
        );
        match SearchError::from(internal) {
            SearchError::QueryError(msg) => assert_eq!(
                msg, "Query processing failed",
                "internal generation failures must stay masked"
            ),
            other => panic!("expected QueryError, got {other:?}"),
        }
    }

    /// NAN-1436: a cancelled query (CH Code 394 → core `Cancelled`) must reach
    /// the client as 409/QUERY_CANCELLED, not the generic 500/INTERNAL_ERROR
    /// it used to fall into via the DatabaseError mapping.
    #[test]
    fn cancelled_query_maps_to_409_query_cancelled() {
        let mapped = SearchError::from(nanosiem_core::SearchError::Cancelled);
        assert!(matches!(mapped, SearchError::Cancelled));
        assert_eq!(mapped.status_code(), StatusCode::CONFLICT);
        assert_eq!(mapped.code(), "QUERY_CANCELLED");

        // End-to-end: the raw CH 394 string through the shared parser lands on
        // the same 409, while an unrecognized DB failure keeps the generic 500.
        let killed = SearchError::from(nanosiem_core::search::parse_clickhouse_error(
            "Code: 394. DB::Exception: Query was cancelled (QUERY_WAS_CANCELLED)",
        ));
        assert_eq!(killed.status_code(), StatusCode::CONFLICT);
        assert_eq!(killed.code(), "QUERY_CANCELLED");

        let db = SearchError::from(nanosiem_core::search::parse_clickhouse_error(
            "Code: 999. DB::Exception: something else entirely",
        ));
        assert_eq!(db.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(db.code(), "INTERNAL_ERROR");
    }

    /// NAN-1689: the `window=1h is not supported` rejection is user-actionable
    /// guidance. Both prevalence paths raise it as `SqlValidationError`, which
    /// must surface as a clean 400 carrying the real message. Operational
    /// `PrevalenceError`s (wrapped ClickHouse failures) stay masked as 500 — so
    /// the window rejection deliberately does NOT ride the PrevalenceError path.
    #[test]
    fn unsupported_prevalence_window_maps_to_400_with_message() {
        let mapped = SearchError::from(nanosiem_core::SearchError::SqlValidationError(
            "prevalence window=1h is not supported; use 24h, 7d, or 30d".to_string(),
        ));
        assert_eq!(mapped.status_code(), StatusCode::BAD_REQUEST);
        match mapped {
            SearchError::QueryError(msg) => assert!(
                msg.contains("use 24h, 7d, or 30d"),
                "the actionable guidance must reach the client; got: {msg}"
            ),
            other => panic!("expected QueryError, got {other:?}"),
        }

        // An operational prevalence failure (wrapped ClickHouse error) must NOT
        // become a 400 — it stays masked as a 500 via the catch-all.
        let operational = SearchError::from(nanosiem_core::SearchError::PrevalenceError(
            "ClickHouse error: connection refused".to_string(),
        ));
        assert_eq!(operational.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn resource_exhausted_maps_to_503_with_retry_after_and_matches_duckdb_oom() {
        let err = SearchError::ResourceExhausted(
            "Out of Memory Error: failed to allocate data of size 16.0 MiB".to_string(),
        );
        assert_eq!(err.code(), "RESOURCE_EXHAUSTED");
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.extensions()
                .get::<nanosiem_api_lib::ExpectedServerError>()
                .is_some(),
            "ResourceExhausted 503 must carry ExpectedServerError"
        );
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("2")
        );

        let view_busy =
            SearchError::ViewMemoryBusy("process-wide view memory budget busy".to_string())
                .into_response();
        assert_eq!(view_busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            view_busy
                .extensions()
                .get::<nanosiem_api_lib::ExpectedServerError>()
                .is_some(),
            "ViewMemoryBusy 503 must carry ExpectedServerError"
        );

        for msg in [
            "Out of Memory Error: could not allocate block",
            "DuckDB error: failed to pin block of size 262144 bytes",
            "Could not allocate memory for hash table",
            "Database Error: failed to write temp file (max_temp_directory_size of 4.0 GiB exceeded)",
            "timed out after 15000ms waiting for DuckDB execution slot (max_concurrent=4)",
        ] {
            assert!(
                is_duckdb_resource_exhausted_message(msg),
                "expected OOM/backpressure detection for: {msg}"
            );
        }
        for msg in [
            "Binder Error: Referenced column foo not found",
            "Parser Error: syntax error at or near FROM",
            "Query cancelled",
        ] {
            assert!(
                !is_duckdb_resource_exhausted_message(msg),
                "normal error must not match OOM: {msg}"
            );
        }
    }

    #[test]
    fn query_timeout_maps_to_504_query_timeout() {
        let err = SearchError::QueryTimeout("query timed out (deadline exceeded)".to_string());
        assert_eq!(err.code(), "QUERY_TIMEOUT");
        assert_eq!(err.status_code(), StatusCode::GATEWAY_TIMEOUT);
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(
            resp.extensions()
                .get::<nanosiem_api_lib::ExpectedServerError>()
                .is_none(),
            "QueryTimeout 504 must NOT carry ExpectedServerError"
        );

        let internal = SearchError::InternalError("unexpected failure".to_string()).into_response();
        assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            internal
                .extensions()
                .get::<nanosiem_api_lib::ExpectedServerError>()
                .is_none(),
            "InternalError 500 must NOT carry ExpectedServerError"
        );
    }

    #[test]
    fn sanitize_resource_exhausted_strips_duckdb_sql_tuning_hints() {
        let raw = "Out of Memory Error: failed to pin block of size 256.0 KiB (365.9 MiB/366.2 MiB used)\n\nPossible solutions:\n* Reducing the number of threads (SET threads=X)\n* Disabling insertion-order preservation (SET preserve_insertion_order=false)\n* Increasing the memory limit (SET memory_limit='...GB')\n\nSee also https://duckdb.org/docs/stable/guides/performance/how_to_tune_workloads";
        let clean = sanitize_resource_exhausted_message(raw);
        assert!(
            clean.contains("failed to pin block"),
            "should retain concise failure summary: {clean}"
        );
        assert!(
            !clean.contains("SET threads")
                && !clean.contains("preserve_insertion_order")
                && !clean.contains("Possible solutions")
                && !clean.contains("duckdb.org"),
            "must strip internal DuckDB SQL hints: {clean}"
        );
        assert!(
            clean.contains("x-nano-accept-async: 1"),
            "should append actionable nano guidance: {clean}"
        );

        let plain = "Resident memory exceeded safety budget (128 MiB)";
        assert_eq!(sanitize_resource_exhausted_message(plain), plain);

        let spill = "Database Error: failed to write temp file (SET max_temp_directory_size='10GB' or SET temp_directory='/tmp')";
        let spill_clean = sanitize_resource_exhausted_message(spill);
        assert!(
            !spill_clean.contains("SET max_temp_directory_size")
                && !spill_clean.contains("SET temp_directory")
                && spill_clean.contains("x-nano-accept-async: 1"),
            "spill SQL hints must be stripped: {spill_clean}"
        );
    }

    #[test]
    fn sanitize_resource_exhausted_strips_temp_spill_pragma_for_sync_and_background_jobs() {
        let verbatim_live = "Out of Memory Error: failed to offload data block of size 256.0 KiB (1023.8 MiB/1.0 GiB used). This limit was set by the 'max_temp_directory_size' setting. By default, this setting utilizes the available disk space on the drive where the 'temp_directory' is located. You can adjust this setting, by using (for example) PRAGMA max_temp_directory_size='10GiB'";

        // Sync variant: retains concise failure summary, strips PRAGMA/temp_directory leaks,
        // appends interactive sync guidance with `x-nano-accept-async: 1`.
        let sync_clean = sanitize_resource_exhausted_message(verbatim_live);
        assert_eq!(
            sync_clean,
            "Out of Memory Error: failed to offload data block of size 256.0 KiB (1023.8 MiB/1.0 GiB used). Narrow the time range, add selective filters, or pass x-nano-accept-async: 1 for background execution."
        );
        for forbidden in [
            "PRAGMA",
            "max_temp_directory_size",
            "temp_directory",
            "This limit was set by",
            "By default, this setting",
            "You can adjust this setting",
        ] {
            assert!(
                !sync_clean.contains(forbidden),
                "sync message leaked `{forbidden}`: {sync_clean}"
            );
        }

        // Background job variant on raw DuckDB spill error: same concise summary, no PRAGMA
        // leak, and NEVER tells a background job caller to pass `x-nano-accept-async: 1`.
        let bg_clean = sanitize_resource_exhausted_message_for_background_job(verbatim_live);
        assert_eq!(
            bg_clean,
            "Out of Memory Error: failed to offload data block of size 256.0 KiB (1023.8 MiB/1.0 GiB used). Narrow the time range, add selective filters, or reduce grouping cardinality."
        );
        assert!(
            !bg_clean.contains("x-nano-accept-async") && !bg_clean.contains("PRAGMA"),
            "background job message must not leak async header or PRAGMA: {bg_clean}"
        );

        // Background job variant on an ALREADY sync-sanitized message is idempotent and strips
        // the interactive `x-nano-accept-async: 1` suffix.
        assert_eq!(
            sanitize_resource_exhausted_message_for_background_job(&sync_clean),
            bg_clean
        );

        // Cuts at the EARLIEST leak marker even when `Possible solutions:` appears AFTER
        // `This limit was set by the 'max_temp_directory_size'`.
        let combined = format!(
            "{verbatim_live}\n\nPossible solutions:\n* Reducing threads (SET threads=X)"
        );
        assert_eq!(sanitize_resource_exhausted_message(&combined), sync_clean);
        assert_eq!(
            sanitize_resource_exhausted_message_for_background_job(&combined),
            bg_clean
        );

        // Standalone PRAGMA line after clean summary line is also filtered out.
        let pragma_line = "Out of Memory Error: failed to offload data block\nPRAGMA temp_directory='/var/tmp'";
        let pragma_sync = sanitize_resource_exhausted_message(pragma_line);
        assert_eq!(
            pragma_sync,
            "Out of Memory Error: failed to offload data block. Narrow the time range, add selective filters, or pass x-nano-accept-async: 1 for background execution."
        );
        let pragma_bg = sanitize_resource_exhausted_message_for_background_job(pragma_line);
        assert_eq!(
            pragma_bg,
            "Out of Memory Error: failed to offload data block. Narrow the time range, add selective filters, or reduce grouping cardinality."
        );

        // Plain non-DuckDB errors remain untouched in both sync and background job sanitizers.
        let plain = "Query exceeded interactive memory budget";
        assert_eq!(sanitize_resource_exhausted_message(plain), plain);
        assert_eq!(
            sanitize_resource_exhausted_message_for_background_job(plain),
            plain
        );
    }

    #[test]
    fn sanitize_resource_exhausted_strips_general_pragma_and_rewrites_backticked_async() {
        // 1. Generalized `This limit was set by the 'memory_limit' setting... PRAGMA memory_limit='10GiB'`
        let mem_limit = "Out of Memory Error: failed to allocate data of size 16.0 MiB (511.9 MiB/512.0 MiB used). This limit was set by the 'memory_limit' setting. You can adjust this setting, by using (for example) PRAGMA memory_limit='10GiB'";
        let sync_mem = sanitize_resource_exhausted_message(mem_limit);
        assert_eq!(
            sync_mem,
            "Out of Memory Error: failed to allocate data of size 16.0 MiB (511.9 MiB/512.0 MiB used). Narrow the time range, add selective filters, or pass x-nano-accept-async: 1 for background execution."
        );
        let bg_mem = sanitize_resource_exhausted_message_for_background_job(mem_limit);
        assert_eq!(
            bg_mem,
            "Out of Memory Error: failed to allocate data of size 16.0 MiB (511.9 MiB/512.0 MiB used). Narrow the time range, add selective filters, or reduce grouping cardinality."
        );
        for forbidden in ["PRAGMA", "memory_limit", "This limit was set by", "You can adjust"] {
            assert!(
                !sync_mem.contains(forbidden) && !bg_mem.contains(forbidden),
                "sanitized memory_limit message leaked `{forbidden}`: sync={sync_mem} bg={bg_mem}"
            );
        }

        // 2. Standalone `PRAGMA threads=2` and `PRAGMA preserve_insertion_order=false` lines.
        for pragma_msg in [
            "Out of Memory Error: could not allocate block\nPRAGMA threads=2",
            "Out of Memory Error: could not allocate block\nPRAGMA preserve_insertion_order=false",
        ] {
            let sync_p = sanitize_resource_exhausted_message(pragma_msg);
            assert_eq!(
                sync_p,
                "Out of Memory Error: could not allocate block. Narrow the time range, add selective filters, or pass x-nano-accept-async: 1 for background execution."
            );
            let bg_p = sanitize_resource_exhausted_message_for_background_job(pragma_msg);
            assert_eq!(
                bg_p,
                "Out of Memory Error: could not allocate block. Narrow the time range, add selective filters, or reduce grouping cardinality."
            );
        }

        // 3. Backticked `` `x-nano-accept-async: 1` `` guidance rewrites BOTH the interactive
        //    budget prefix AND the async suffix cleanly for background jobs.
        let backticked_sync = "Query exceeded the interactive memory budget. Narrow the time range, add selective filters, or pass `x-nano-accept-async: 1` for background execution.";
        let backticked_bg = sanitize_resource_exhausted_message_for_background_job(backticked_sync);
        assert_eq!(
            backticked_bg,
            "Query exceeded the background job memory budget. Narrow the time range, add selective filters, or reduce grouping cardinality."
        );
        assert!(
            !backticked_bg.contains("interactive memory budget")
                && !backticked_bg.contains("x-nano-accept-async"),
            "backticked background job rewrite leaked interactive wording: {backticked_bg}"
        );
    }
}

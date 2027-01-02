// SPDX-License-Identifier: AGPL-3.0-or-later

//! Types for search service responses
//!
//! Defines the structured response types for search results,
//! field statistics, and query execution metadata.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

/// Errors that can occur during search execution
#[derive(Debug, Error)]
pub enum SearchError {
    #[error("Query parse error: {0}")]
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
    #[error("Field not found: {field}")]
    FieldNotFound {
        field: String,
        suggestions: Vec<String>,
        message: String,
    },
    #[error("SQL generation error: {0}")]
    SqlGenError(String),
    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),
    #[error("Query timeout after {0}ms")]
    Timeout(u64),
    #[error("Invalid time range: start must be before end")]
    InvalidTimeRange,
    #[error("SQL validation error: {0}")]
    SqlValidationError(String),
    #[error("Prevalence error: {0}")]
    PrevalenceError(String),
    #[error("Response too large: {0} bytes exceeds limit of {1} bytes")]
    ResponseTooLarge(usize, usize),
    #[error("Admission denied: {0}")]
    AdmissionDenied(String),
    /// The query was killed (`KILL QUERY` via the search-cancel endpoint, or an
    /// admin kill) — ClickHouse error code 394 / `QUERY_WAS_CANCELLED`.
    /// Distinct from the generic `DatabaseError` so the HTTP layer can return
    /// a deliberate status instead of a misleading 500 (NAN-1436).
    #[error("Query was cancelled")]
    Cancelled,
    /// A background job's rows cannot be served right now: the job has not
    /// completed, or the replica serving the read does not yet hold every row
    /// PostgreSQL recorded (NAN-4915). Retryable; never rendered as an empty
    /// or short page.
    #[error("{0}")]
    JobResultsUnavailable(String),
    /// NAN-3282: one product view (Asset / Cloud / tree / prevalence) needs
    /// more working memory than its per-request budget. Deterministic for the
    /// same window: the user must narrow it. HTTP 413 `VIEW_TOO_LARGE`.
    #[error("This {view} view is too large to assemble ({needed_mib} MiB needed, budget {budget_mib} MiB); narrow the time window and try again", needed_mib = needed_bytes.div_ceil(1024 * 1024), budget_mib = budget_bytes / (1024 * 1024))]
    ViewTooLarge { view: String, needed_bytes: u64, budget_bytes: u64 },
    /// NAN-3282: concurrent product views already hold the process-wide view
    /// memory budget and none freed within the wait window. Retryable 503.
    #[error("Search is busy assembling other views ({view} waited {waited_ms} ms for memory); retry shortly")]
    ViewMemoryBusy { view: String, waited_ms: u64 },
    /// NAN-5424: the ClickHouse transport failed (connection refused / reset,
    /// client timeout), identified by the client error TYPE, not its text.
    /// Says nothing about the query or the data; retrying later is expected
    /// to work.
    #[error("Search backend unavailable: {0}")]
    Unavailable(String),
    /// NAN-5886: the ClickHouse connection failed for a reason a retry will
    /// not fix: TLS / certificate, or a non-transport IO error (permission,
    /// invalid data). A configuration fault, reported at once; never treated
    /// as a transient outage.
    #[error("Search backend connection rejected: {0}")]
    ConnectionRejected(String),
    /// NAN-5612: the caller's scope does not allow what the query reads
    /// (today: `dataset=signals` without `detections:view`). A 403.
    #[error("{0}")]
    Forbidden(String),
    /// NAN-5424: ClickHouse refused the query for its size (memory limit,
    /// too many rows / bytes), identified by the error CODE. A smaller time
    /// window can succeed.
    #[error("{0}")]
    ResourceLimit(String),
    /// NAN-5424: ClickHouse failed while evaluating stored values (a value
    /// that does not parse / convert, division by zero), identified by the
    /// error CODE. Depends on the data in the window, not on the query alone.
    /// The message names the code only; ClickHouse's text can quote the
    /// offending value.
    #[error("Query failed on the stored data: {name} (Code {code})")]
    DataError { code: u32, name: String },
}

/// Map a failure from the ClickHouse client to a [`SearchError`].
///
/// NAN-5424: the TYPE decides the transport cases. A refused / reset
/// connection (`clickhouse::error::Error::Network`) or the client's own timeout
/// (`clickhouse::error::Error::TimedOut`) is [`SearchError::Unavailable`]; their text
/// ("network error: client error (Connect)", "timeout expired") never matched
/// any message pattern. The `source()` chain is walked so a wrapped client
/// error is still recognised; IO errors anywhere in it are transport too.
/// Server responses go through [`parse_clickhouse_error`].
///
/// NAN-5817: a ClickHouse rejection of nano-generated SQL is logged at ERROR
/// here (see [`crate::search::clickhouse_rejection`]). A caller that expects
/// the failure and recovers uses [`classify_clickhouse_failure`] instead.
pub fn search_error_from_error(error: &(dyn std::error::Error + 'static)) -> SearchError {
    let parsed = classify_clickhouse_failure(error);
    crate::search::clickhouse_rejection::report(&parsed, &error);
    parsed
}

/// [`search_error_from_error`] without the NAN-5817 rejection report, for a
/// failure the caller expects and recovers from (the typed-row fast path that
/// falls back to the dynamic decoder).
pub fn classify_clickhouse_failure(error: &(dyn std::error::Error + 'static)) -> SearchError {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = current {
        if let Some(ch) = e.downcast_ref::<clickhouse::error::Error>() {
            return match ch {
                clickhouse::error::Error::Network(_)
                    if crate::transient_outage::connect_failure(e)
                        == crate::transient_outage::ConnectFailure::Rejected =>
                {
                    SearchError::ConnectionRejected(crate::db::pg_text::pg_safe_error_text(&ch.to_string()))
                }
                clickhouse::error::Error::Network(_) | clickhouse::error::Error::TimedOut => {
                    SearchError::Unavailable(crate::db::pg_text::pg_safe_error_text(&ch.to_string()))
                }
                clickhouse::error::Error::BadResponse(message) => parse_clickhouse_error(message),
                other => parse_clickhouse_error(&other.to_string()),
            };
        }
        if e.downcast_ref::<std::io::Error>().is_some() {
            let text = crate::db::pg_text::pg_safe_error_text(&error.to_string());
            // NAN-5886: TLS or a non-transport IO kind is not an outage.
            return match crate::transient_outage::connect_failure(e) {
                crate::transient_outage::ConnectFailure::Rejected => SearchError::ConnectionRejected(text),
                crate::transient_outage::ConnectFailure::Transient => SearchError::Unavailable(text),
            };
        }
        current = e.source();
    }
    parse_clickhouse_error(&error.to_string())
}

/// The ClickHouse error code of a server error message (`Code: N. DB::Exception: …`).
///
/// NAN-5424: only the code that precedes the exception text is trusted. The
/// exception text itself can quote column values verbatim, often UNQUOTED
/// (`Cannot read floating point value here: <value>`), so no substring of it
/// may decide how an error is classified.
pub fn clickhouse_error_code(error_msg: &str) -> Option<u32> {
    let at = error_msg.find("Code: ")?;
    if let Some(exception) = error_msg.find("DB::Exception") {
        if exception < at {
            return None;
        }
    }
    let digits: String = error_msg[at + "Code: ".len()..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// ClickHouse codes for a query refused for its size (NAN-4910 / NAN-5424).
const CH_SIZE_CODES: &[(u32, &str)] = &[
    (241, "MEMORY_LIMIT_EXCEEDED"),
    (158, "TOO_MANY_ROWS"),
    (307, "TOO_MANY_BYTES"),
    (396, "TOO_MANY_ROWS_OR_BYTES"),
    (160, "TOO_SLOW"),
];

/// ClickHouse codes raised while evaluating stored VALUES: the same query
/// succeeds on other data (NAN-5424).
const CH_DATA_CODES: &[(u32, &str)] = &[
    (6, "CANNOT_PARSE_TEXT"),
    (27, "CANNOT_PARSE_INPUT_ASSERTION_FAILED"),
    (38, "CANNOT_PARSE_DATE"),
    (41, "CANNOT_PARSE_DATETIME"),
    (69, "ARGUMENT_OUT_OF_BOUND"),
    (70, "CANNOT_CONVERT_TYPE"),
    (72, "CANNOT_PARSE_NUMBER"),
    (153, "ILLEGAL_DIVISION"),
    (376, "CANNOT_PARSE_UUID"),
    (407, "DECIMAL_OVERFLOW"),
];

/// ClickHouse codes describing the QUERY itself (it fails the same way on
/// any data): the friendly message rewrites below apply only to these.
const CH_QUERY_CODES: &[u32] = &[
    16,  // NO_SUCH_COLUMN_IN_TABLE
    42,  // NUMBER_OF_ARGUMENTS_DOESNT_MATCH
    46,  // UNKNOWN_FUNCTION
    47,  // UNKNOWN_IDENTIFIER
    62,  // SYNTAX_ERROR
    184, // ILLEGAL_AGGREGATION
    386, // NO_COMMON_TYPE
    427, // CANNOT_COMPILE_REGEXP
];

/// Parse a ClickHouse error message and convert to a user-friendly SearchError.
///
/// NAN-5424: a server error carries `Code: N`, and then only the code
/// classifies it — never a substring of the exception text, which can echo
/// event data. Messages without a code (client-side / synthetic) keep the
/// message patterns below.
///
/// NAN-5432: the text is made one inert line first
/// ([`crate::db::pg_text::pg_safe_error_text`]): ClickHouse can quote the
/// offending value byte for byte (NUL, line breaks, ESC), and every variant
/// below can carry part of the text into a response, a log line or a
/// PostgreSQL row.
pub fn parse_clickhouse_error(error_msg: &str) -> SearchError {
    let error_msg = &crate::db::pg_text::pg_safe_error_text(error_msg);
    let Some(code) = clickhouse_error_code(error_msg) else {
        return parse_clickhouse_error_message(error_msg);
    };
    if code == 394 {
        return SearchError::Cancelled;
    }
    if code == 159 {
        // TIMEOUT_EXCEEDED: "elapsed N ms" is part of ClickHouse's own text,
        // which precedes any quoted data.
        return SearchError::Timeout(parse_elapsed_ms(error_msg).unwrap_or(0));
    }
    if let Some((_, name)) = CH_SIZE_CODES.iter().find(|(c, _)| *c == code) {
        return SearchError::ResourceLimit(if *name == "MEMORY_LIMIT_EXCEEDED" {
            "Query exceeded memory limit. Try adding more filters, reducing the time range, or using sampling.".to_string()
        } else if code == 396 && is_temporary_data_limit_exceeded(error_msg) {
            // NAN-5636: the spill cap (max_temporary_data_on_disk_size*), not
            // a result-size limit: "too many rows" sent people looking for a
            // `head` that would not help.
            TEMPORARY_DATA_LIMIT_MESSAGE.to_string()
        } else {
            "Query returned too many rows. Add more filters or use head/limit to reduce the result size.".to_string()
        });
    }
    if let Some((_, name)) = CH_DATA_CODES.iter().find(|(c, _)| *c == code) {
        return SearchError::DataError { code, name: (*name).to_string() };
    }
    if code == 62 && is_max_query_size_exceeded(error_msg) {
        // NAN-5565: SYNTAX_ERROR is also how ClickHouse refuses query TEXT
        // longer than `max_query_size`. That is a size failure (generated
        // literals grow with the window, e.g. the prevalence rescue), not a
        // broken query: the detection scheduler must shrink the window rather
        // than back the rule off as deterministically invalid.
        return SearchError::ResourceLimit(
            "Query text exceeded the ClickHouse max_query_size limit. Narrow the time range or the search so less is inlined into the query.".to_string(),
        );
    }
    if CH_QUERY_CODES.contains(&code) {
        return match parse_clickhouse_error_message(error_msg) {
            // A query-shape code whose text no rewrite recognised.
            SearchError::DatabaseError(_) => {
                SearchError::SqlValidationError(format!("Query error (ClickHouse code {code})."))
            }
            friendly => friendly,
        };
    }
    let cleaned_msg = clean_clickhouse_error(error_msg);
    SearchError::DatabaseError(sqlx::Error::Protocol(cleaned_msg))
}

/// Whether a code-62 message is ClickHouse's `max_query_size` refusal.
///
/// NAN-5424 forbids classifying on text that can echo data, so only
/// ClickHouse's OWN wording is read: everything before the first quote, where
/// the parser excerpt (which can carry literals from the query) starts. In the
/// observed wording (ClickHouse 26.11) the marker leads: "Max query size
/// exceeded (can be increased …): Syntax error: failed at position N ('…')".
fn is_max_query_size_exceeded(error_msg: &str) -> bool {
    let own_text = error_msg
        .split(['\'', '`', '"'])
        .next()
        .unwrap_or(error_msg);
    own_text.contains("Max query size exceeded")
}

/// NAN-5636: the user-facing message for a query stopped by the spill caps.
pub(crate) const TEMPORARY_DATA_LIMIT_MESSAGE: &str = "Query needed more temporary disk space than its limit allows \
     (a large GROUP BY or sort spills to disk once it outgrows memory). Add filters, narrow the time range, \
     or group by fewer distinct values.";

/// Whether a code-396 message is ClickHouse's temporary-data cap
/// (`max_temporary_data_on_disk_size`, `_for_query`, `_for_user`): "Limit for
/// temporary files size exceeded (would consume N / M bytes)" on 26.10.
///
/// NAN-5424: only ClickHouse's OWN wording is read, the text before the first
/// quote, as in [`is_max_query_size_exceeded`].
fn is_temporary_data_limit_exceeded(error_msg: &str) -> bool {
    let own_text = error_msg
        .split(['\'', '`', '"'])
        .next()
        .unwrap_or(error_msg);
    own_text.contains("Limit for temporary files size exceeded")
}

/// Message-pattern mapping for errors that carry no ClickHouse code.
fn parse_clickhouse_error_message(error_msg: &str) -> SearchError {
    // Pattern: Code 394 — the query was killed (search cancel / KILL QUERY).
    // Checked first: it is the most specific signal and must not fall through
    // to the generic DatabaseError mapping, which the HTTP layer renders as a
    // misleading 500 INTERNAL_ERROR for what was a deliberate cancellation
    // (NAN-1435 made cancel actually kill queries; NAN-1436 maps the result).
    // Message shapes: "Query was cancelled" / "Query was cancelled or a client
    // has disconnected" + "(QUERY_WAS_CANCELLED)".
    if error_msg.contains("QUERY_WAS_CANCELLED") || error_msg.contains("Query was cancelled") {
        return SearchError::Cancelled;
    }

    // Pattern: "Unknown expression identifier `field_name` ... Maybe you meant: ['suggestion1', 'suggestion2']"
    if error_msg.contains("Unknown expression identifier")
        || error_msg.contains("UNKNOWN_IDENTIFIER")
    {
        // Extract field name from backticks
        if let Some(start) = error_msg.find('`') {
            if let Some(end) = error_msg[start + 1..].find('`') {
                let field = error_msg[start + 1..start + 1 + end].to_string();

                // Extract suggestions from "Maybe you meant: ['field1', 'field2']"
                let mut suggestions = Vec::new();
                if let Some(meant_pos) = error_msg.find("Maybe you meant:") {
                    let after_meant = &error_msg[meant_pos..];
                    if let Some(bracket_start) = after_meant.find('[') {
                        if let Some(bracket_end) = after_meant.find(']') {
                            let suggestions_str = &after_meant[bracket_start + 1..bracket_end];
                            suggestions = suggestions_str
                                .split(',')
                                .map(|s| s.trim().trim_matches('\'').trim_matches('"').to_string())
                                .filter(|s| !s.is_empty())
                                // NAN-5634: ClickHouse can offer the unknown
                                // name itself (a same-named column of another
                                // scope); "Did you mean 'bytes_in'?" for
                                // 'bytes_in' helps no one.
                                .filter(|s| !s.eq_ignore_ascii_case(&field))
                                .collect();
                        }
                    }
                }

                // NAN-5634: every renderer (`client_error_message`, the search
                // service's HTTP mapping) appends ". Did you mean: …" from
                // `suggestions`, so the message must not carry them too.
                let message = if suggestions.is_empty() {
                    format!("Field '{}' does not exist in the data.", field)
                } else {
                    format!("Field '{}' does not exist", field)
                };

                return SearchError::FieldNotFound {
                    field,
                    suggestions,
                    message,
                };
            }
        }
    }

    // Pattern: "Unknown column `field_name`" (alternative ClickHouse error format)
    if error_msg.contains("Unknown column") {
        if let Some(start) = error_msg.find('`') {
            if let Some(end) = error_msg[start + 1..].find('`') {
                let field = error_msg[start + 1..start + 1 + end].to_string();
                return SearchError::FieldNotFound {
                    field: field.clone(),
                    suggestions: vec![],
                    message: format!("Field '{}' does not exist in the data.", field),
                };
            }
        }
    }

    // Pattern: Type mismatch - "no supertype for types String, UInt16" or "NO_COMMON_TYPE"
    if error_msg.contains("no supertype for types") || error_msg.contains("NO_COMMON_TYPE") {
        // Try to extract the field and types involved
        let message = if error_msg.contains("String")
            && (error_msg.contains("UInt")
                || error_msg.contains("Int")
                || error_msg.contains("Float"))
        {
            "Type mismatch: cannot compare text field with a number. The field may contain text values. Try using tonumber() to convert it.".to_string()
        } else {
            "Type mismatch: cannot compare values of different types.".to_string()
        };
        return SearchError::SqlValidationError(message);
    }

    // Pattern: Unknown function
    if error_msg.contains("Unknown function") || error_msg.contains("UNKNOWN_FUNCTION") {
        if let Some(start) = error_msg.find('`') {
            if let Some(end) = error_msg[start + 1..].find('`') {
                let func = error_msg[start + 1..start + 1 + end].to_string();
                return SearchError::SqlValidationError(
                    format!("Unknown function '{}'. Check the function name or see documentation for available functions.", func)
                );
            }
        }
        return SearchError::SqlValidationError("Unknown function. Check the function name or see documentation for available functions.".to_string());
    }

    // Pattern: Illegal aggregation - aggregate in GROUP BY
    if error_msg.contains("ILLEGAL_AGGREGATION")
        || error_msg.contains("Aggregate function") && error_msg.contains("GROUP BY")
    {
        return SearchError::SqlValidationError(
            "Invalid query: cannot use an aggregate function (like count, sum, avg) in a GROUP BY clause. Remove the aggregate from GROUP BY or use it only in the SELECT.".to_string()
        );
    }

    // Pattern: Syntax error
    if error_msg.contains("Syntax error") || error_msg.contains("SYNTAX_ERROR") {
        // Try to extract position info
        // NAN-5161: keep only "at position N". ClickHouse follows it with a
        // quoted excerpt of the executed statement, which for a source-scoped
        // caller carries the injected deny-list literals.
        let position = error_msg.find("at position ").and_then(|pos| {
            let digits: String = error_msg[pos + "at position ".len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            (!digits.is_empty()).then_some(digits)
        });
        let message = if let Some(position) = position {
            format!("Query syntax error at position {position}. Check for missing commas, parentheses, or invalid keywords.")
        } else {
            "Query syntax error. Check for missing commas, parentheses, or invalid keywords."
                .to_string()
        };
        return SearchError::SqlValidationError(message);
    }

    // Pattern: Memory limit exceeded
    if error_msg.contains("MEMORY_LIMIT_EXCEEDED") || error_msg.contains("Memory limit") {
        return SearchError::SqlValidationError(
            "Query exceeded memory limit. Try adding more filters, reducing the time range, or using sampling.".to_string()
        );
    }

    // Pattern: Timeout
    if error_msg.contains("TIMEOUT_EXCEEDED")
        || error_msg.contains("timeout") && error_msg.contains("exceeded")
    {
        // NAN-1653: surface the real elapsed instead of a misleading "0ms".
        // ClickHouse phrases it as "elapsed 10030.034392 ms, maximum: 10000 ms".
        return SearchError::Timeout(parse_elapsed_ms(error_msg).unwrap_or(0));
    }

    // Pattern: Division by zero
    if error_msg.contains("ILLEGAL_DIVISION") || error_msg.contains("division by zero") {
        return SearchError::SqlValidationError(
            "Division by zero error. Use nullif() or add a condition to avoid dividing by zero."
                .to_string(),
        );
    }

    // Pattern: Invalid regex
    if error_msg.contains("invalid regular expression")
        || error_msg.contains("CANNOT_COMPILE_REGEXP")
    {
        return SearchError::SqlValidationError(
            "Invalid regular expression pattern. Check your regex syntax - common issues include unescaped special characters.".to_string()
        );
    }

    // Pattern: Too many rows / result too large
    if error_msg.contains("TOO_MANY_ROWS") || error_msg.contains("too many rows") {
        return SearchError::SqlValidationError(
            "Query returned too many rows. Add more filters or use head/limit to reduce the result size.".to_string()
        );
    }

    // Pattern: Number of arguments mismatch
    if error_msg.contains("NUMBER_OF_ARGUMENTS_DOESNT_MATCH")
        || error_msg.contains("requires") && error_msg.contains("argument")
    {
        // Try to extract function name
        if let Some(start) = error_msg.find("Function ") {
            let after = &error_msg[start + 9..];
            if let Some(end) = after.find(' ') {
                let func = after[..end].trim_matches('\'').to_string();
                return SearchError::SqlValidationError(
                    format!("Wrong number of arguments for function '{}'. Check the function documentation for correct usage.", func)
                );
            }
        }
        return SearchError::SqlValidationError(
            "Wrong number of arguments for function. Check the function documentation for correct usage.".to_string()
        );
    }

    // Default: return as DatabaseError but with cleaned up message
    let cleaned_msg = clean_clickhouse_error(error_msg);
    SearchError::DatabaseError(sqlx::Error::Protocol(cleaned_msg))
}

/// Whether a SQL generation error message is written for the user (NAN-1339):
/// `InvalidQuery` / `UnsupportedOperation` guardrails carry usage guidance and
/// surface verbatim. Every other generation failure is internal.
pub fn sql_gen_message_is_user_facing(msg: &str) -> bool {
    msg.starts_with("Invalid query:") || msg.starts_with("Unsupported operation:")
}

/// NAN-5817, logging only: SQL generation errors that nano's own validation
/// raises for the caller's query but whose message is still masked for the
/// client (no `Invalid query:` prefix): post-processing stage functions,
/// arity, regex and CIDR literals (NAN-4902), `rex` patterns, and the
/// prevalence-join string operators. They log at WARN; the client message is
/// unchanged. Every other unprefixed generation failure is internal.
pub fn sql_gen_message_is_user_error(msg: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "Invalid rex pattern '",
        "Invalid or unsupported post-processing regex",
        "Invalid or unsupported regex in ",
        "Invalid CIDR '",
    ];
    const PREVALENCE_STRING_OPS: &[&str] = &[
        "Contains requires string value",
        "StartsWith requires string value",
        "EndsWith requires string value",
        "Like requires string value",
        "Regex requires string/regex value",
    ];
    sql_gen_message_is_user_facing(msg)
        || PREFIXES.iter().any(|p| msg.starts_with(p))
        || PREVALENCE_STRING_OPS.contains(&msg)
        || (msg.starts_with("Function '")
            && msg.ends_with("is not supported after a post-processing stage (e.g. prevalence, risk)"))
        || is_post_stage_arity_message(msg)
}

/// `name() requires N argument(s)` / `N to M arguments` / `at least N ...`,
/// the post-processing capability table's arity message.
fn is_post_stage_arity_message(msg: &str) -> bool {
    let Some((name, rest)) = msg.split_once("() requires ") else {
        return false;
    };
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && (rest.ends_with(" argument") || rest.ends_with(" arguments"))
        && rest.starts_with(|c: char| c.is_ascii_digit() || c == 'a')
}

impl SearchError {
    /// Whether this failure is the platform's fault rather than the caller's
    /// (NAN-5817).
    ///
    /// Mostly the same split as [`client_error_message`]: the errors it masks
    /// (database, backend unavailable, prevalence, non-guardrail SQL
    /// generation other than [`sql_gen_message_is_user_error`]) are internal
    /// and log at ERROR. A ClickHouse rejection of generated SQL maps to a
    /// caller-facing variant but is reported at ERROR where it is parsed
    /// ([`crate::search::clickhouse_rejection`]). Timeouts are internal too,
    /// although their message is shown: a slow or overloaded backend must stay
    /// visible in Sentry. Everything else it shows verbatim (parse and field
    /// errors, validation, guardrails, resource and size limits from an
    /// oversized query, admission, cancel, scope) is caused by the query or
    /// the request and logs at WARN. With Sentry on, every tracing ERROR is a
    /// Sentry error event, so a mistyped query must never log at ERROR.
    pub fn is_internal(&self) -> bool {
        match self {
            SearchError::SqlGenError(msg) => !sql_gen_message_is_user_error(msg),
            SearchError::DatabaseError(_)
            | SearchError::Unavailable(_)
            | SearchError::ConnectionRejected(_)
            | SearchError::PrevalenceError(_)
            | SearchError::Timeout(_) => true,
            SearchError::ParseError(_)
            | SearchError::StructuredParseError { .. }
            | SearchError::FieldNotFound { .. }
            | SearchError::InvalidTimeRange
            | SearchError::SqlValidationError(_)
            | SearchError::ResponseTooLarge(..)
            | SearchError::AdmissionDenied(_)
            | SearchError::Cancelled
            | SearchError::JobResultsUnavailable(_)
            | SearchError::ViewTooLarge { .. }
            | SearchError::ViewMemoryBusy { .. }
            | SearchError::ResourceLimit(_)
            | SearchError::DataError { .. }
            | SearchError::Forbidden(_) => false,
        }
    }
}

/// The message safe to show the caller for a search failure (NAN-5161).
///
/// Mirrors the HTTP batch mapping (`nanosiem-search` `From<SearchError>`):
/// user-actionable errors (parse, unknown field, the friendly rewrites
/// [`parse_clickhouse_error`] produces, generation guardrails) keep their
/// message; database and internal failures are masked, because raw
/// ClickHouse text can echo the executed statement, including a scoped
/// caller's source deny-list. Streamed `Error` events and async job failures
/// use this so they never carry more than the batch path returns. Callers
/// log the full error server-side.
pub fn client_error_message(error: &SearchError) -> String {
    match error {
        SearchError::FieldNotFound {
            message,
            suggestions,
            ..
        } => {
            if suggestions.is_empty() {
                message.clone()
            } else {
                format!("{message}. Did you mean: {}", suggestions.join(", "))
            }
        }
        SearchError::SqlGenError(msg) => {
            if sql_gen_message_is_user_facing(msg) {
                msg.clone()
            } else {
                "Query processing failed".to_string()
            }
        }
        SearchError::ParseError(_)
        | SearchError::StructuredParseError { .. }
        | SearchError::InvalidTimeRange
        | SearchError::SqlValidationError(_)
        | SearchError::Timeout(_)
        | SearchError::ResponseTooLarge(..)
        | SearchError::AdmissionDenied(_)
        | SearchError::Cancelled
        | SearchError::JobResultsUnavailable(_)
        | SearchError::ViewTooLarge { .. }
        | SearchError::ViewMemoryBusy { .. }
        | SearchError::ResourceLimit(_)
        | SearchError::DataError { .. }
        | SearchError::Forbidden(_) => error.to_string(),
        SearchError::DatabaseError(_) | SearchError::Unavailable(_) | SearchError::ConnectionRejected(_) => {
            "A database error occurred".to_string()
        }
        SearchError::PrevalenceError(_) => "An internal error occurred".to_string(),
    }
}

/// Extract the elapsed milliseconds from a ClickHouse timeout message so the
/// surfaced error reports the real duration rather than a misleading `0ms`
/// (NAN-1653). ClickHouse phrases it as `elapsed 10030.034392 ms, maximum: …`.
/// Returns `None` when the message doesn't carry an `elapsed <n> ms` clause.
fn parse_elapsed_ms(error_msg: &str) -> Option<u64> {
    let after = error_msg.split("elapsed ").nth(1)?;
    let num = after.split(" ms").next()?.trim();
    num.parse::<f64>().ok().map(|ms| ms as u64)
}

/// Clean up a ClickHouse error message to be more user-friendly
fn clean_clickhouse_error(error_msg: &str) -> String {
    // Remove version info like "(version 25.8.13.73 (official build))"
    let cleaned = if let Some(pos) = error_msg.find("(version") {
        error_msg[..pos].trim().to_string()
    } else {
        error_msg.to_string()
    };

    // Remove "bad response:" prefix if present
    let cleaned = cleaned
        .replace("bad response:", "")
        .replace("Error reading ClickHouse response:", "")
        .trim()
        .to_string();

    // Try to extract just the exception message
    if let Some(start) = cleaned.find("DB::Exception:") {
        let after = &cleaned[start + 14..];
        // Find the error code at the end like "(UNKNOWN_IDENTIFIER)"
        if let Some(end) = after.rfind('(') {
            return after[..end].trim().to_string();
        }
        return after.trim().to_string();
    }

    cleaned
}

/// A suggested fix for a parse error
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ErrorSuggestion {
    /// Description of the fix
    pub description: String,
    /// The corrected query snippet
    pub replacement: String,
}

/// Input for search requests
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SearchRequest {
    /// The piped query string
    pub query: String,
    /// Time range for the search
    pub time_range: TimeRangeInput,
    /// Maximum number of results to return
    pub limit: Option<usize>,
    /// Offset for pagination
    pub offset: Option<usize>,
    /// Whether to include the generated SQL in the response
    pub include_sql: Option<bool>,
    /// Skip histogram generation (useful for detection execution where histogram isn't needed)
    #[serde(default)]
    pub skip_histogram: bool,
    /// Skip field statistics generation (useful for detection execution)
    #[serde(default)]
    pub skip_field_stats: bool,
    /// Optional, tri-state on `POST /api/search`. Omitted: the search reads and
    /// writes the result cache, as it always has. `true`: reads it, lets a
    /// settled absolute window (ending at least 5 min ago) re-serve the
    /// caller's finished background job with the same query, window and source
    /// scope, and for ClickHouse adds `SETTINGS use_query_cache=1,
    /// query_cache_ttl=300`. `false`: never served from the result cache (a
    /// fresh run), but the result is still written to it, and the search may
    /// share an identical search already running under the same source scope
    /// (computed now, not cached). `x-nano-cache-bypass: 1` always skips the
    /// cache read.
    #[serde(default)]
    pub use_cache: bool,
    /// Table view mode - only return minimal columns (id, timestamp, source_type, message + query fields)
    /// Full row data is fetched on demand when user expands a row
    #[serde(default)]
    pub table_view: bool,
    /// Client-generated request ID for query tracking and cancellation
    /// When provided, the query can be cancelled via DELETE /api/search/:request_id
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Run query asynchronously. Returns job_id immediately for polling.
    /// Use for long-running queries to avoid HTTP timeout issues.
    #[serde(default)]
    pub async_mode: bool,
    /// Query priority for admission control. Defaults to "interactive".
    /// Set to "analytics" for long-running threat hunting queries.
    /// Only "interactive" and "analytics" are accepted from API clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    /// Dataset to run the nPL pipeline against (NAN-1534).
    /// `"logs"` (default) | `"spans"` | `"metrics"` | `"risk"`. Selects the FROM
    /// source and the time-bound column (spans → `start_time`, logs/metrics →
    /// `timestamp`) in the SQL generator. `"risk"` (NAN-1798 P2) targets the
    /// DERIVED accumulated-entity-risk grain (one row per entity; fixed trailing
    /// 24h/7d score windows the time picker does not reshape). `"signals"`
    /// (NAN-5612) targets the detections that fired in the window (real-time
    /// signals plus scheduled findings; columns `id`, `timestamp`, `rule_id`,
    /// `rule_name`, `severity`, `risk_score`, `risk_entity`, `matched_log_id`,
    /// `source_type`, `detection_path`), scoped per source like events and
    /// requiring `detections:view` as well as `search:execute`. Unknown values
    /// fall back to `logs` (never an error) via
    /// [`Dataset::from_selector`](crate::query::Dataset::from_selector).
    /// Omit for the default logs dataset — `with_dataset(Logs)` is byte-identical
    /// to the prior generator, so existing clients are unaffected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    /// Opt-in deep scan mode for interactive investigation views (`| asset`,
    /// `| baseline`, `| lateral`, `| retro`, `| cloud`) when executed as an
    /// async background search job (`async_mode: true` or `POST /api/search/jobs`).
    /// Lifts interactive sub-second scan/window caps to generous, explicitly
    /// bounded deep-scan ceilings. Rejected on synchronous HTTP/SSE searches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_scan: Option<bool>,
}

/// Internal hard limits for unattended query execution.
///
/// These are deliberately not part of the public `SearchRequest`: API callers
/// cannot opt out of count companions or choose ClickHouse overflow settings.
/// Detection tuning installs them on a cloned `SearchService` for one replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct SearchExecutionLimits {
    pub max_result_rows: u64,
    pub max_result_bytes: u64,
}

/// Input for raw SQL search requests
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RawSqlRequest {
    /// The raw SQL query (must be SELECT only)
    pub sql: String,
    /// Time range for the search
    pub time_range: TimeRangeInput,
    /// Maximum number of results to return
    pub limit: Option<usize>,
    /// Offset for pagination
    pub offset: Option<usize>,
}

/// Time range input for search requests
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct TimeRangeInput {
    /// Start of the time range (ISO 8601 format)
    pub start: DateTime<Utc>,
    /// End of the time range (ISO 8601 format)
    pub end: DateTime<Utc>,
}

impl TimeRangeInput {
    /// Create a new time range
    pub fn new(start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        Self { start, end }
    }

    /// Validate the time range
    pub fn validate(&self) -> Result<(), SearchError> {
        if self.start >= self.end {
            return Err(SearchError::InvalidTimeRange);
        }
        check_storable_bounds(self.start, self.end)
    }
}

/// Earliest instant a search window may name: the bottom of ClickHouse's
/// `DateTime64` range (1900-01-01). Security review 2026-11-08 (NAN-5026).
pub const SEARCH_TIME_MIN_YEAR: i32 = 1900;
/// A search window must end before this year: the top of ClickHouse's
/// `DateTime64` range is 2299-12-31.
pub const SEARCH_TIME_END_YEAR: i32 = 2300;

/// Reject a window that names instants no log row can carry. chrono accepts
/// years up to +/-262143, and per-day work sized from such a window (the
/// streaming path's daily chunks) allocated gigabytes before any SQL ran.
/// Every real window (including the UI's "All time", which starts at 2020)
/// is far inside these bounds.
pub fn check_storable_bounds(
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<(), SearchError> {
    use chrono::Datelike;
    let ok = |t: DateTime<Utc>| (SEARCH_TIME_MIN_YEAR..SEARCH_TIME_END_YEAR).contains(&t.year());
    if ok(start) && ok(end) {
        return Ok(());
    }
    Err(SearchError::SqlValidationError(format!(
        "Invalid time range: {} to {} is outside the searchable range \
         ({SEARCH_TIME_MIN_YEAR}-01-01 to {}-12-31)",
        start.to_rfc3339(),
        end.to_rfc3339(),
        SEARCH_TIME_END_YEAR - 1
    )))
}

/// A single bucket in the event histogram
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HistogramBucket {
    /// Start time of the bucket (ISO 8601)
    pub time: DateTime<Utc>,
    /// Number of events in this bucket
    pub count: u64,
}

/// Response from a search query
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SearchResponse {
    /// The search results as JSON values
    pub results: Vec<serde_json::Value>,
    /// Total count of matching records (before limit/offset).
    ///
    /// Exact for first-page requests (offset 0). Page flips (offset > 0) skip
    /// the count companion (NAN-1645) and report a monotonic estimate instead:
    /// `offset + returned + limit` when a full page came back (signals "more"),
    /// `offset + returned` (exact) on a partial last page. Clients should keep
    /// the page-1 total across flips.
    pub total_count: u64,
    /// Rows-query execution time in milliseconds.
    pub execution_time_ms: u64,
    /// Total wall time measured by the HTTP search handler. Includes admission,
    /// request orchestration, companions, and the rows query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_wall_ms: Option<u64>,
    /// Time spent waiting for admission before execution. Zero means the query
    /// was admitted immediately; absent means the execution path has no fair
    /// queue timing (for example, an older server or raw SQL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_wait_ms: Option<u64>,
    /// Field information with statistics
    pub fields: Vec<FieldInfo>,
    /// The generated SQL (if requested). Deny-set literals are redacted for
    /// the caller it was rendered for (NAN-5043).
    #[schema(value_type = Option<String>)]
    pub generated_sql: Option<crate::search::display_sql::DisplaySql>,
    /// Event histogram for timeline visualization.
    ///
    /// Omitted when `skip_histogram` was set, when the display type renders no
    /// timeline (NAN-1429), and on page flips (offset > 0, NAN-1645) — the
    /// histogram is page-invariant, so clients keep the page-1 timeline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub histogram: Option<Vec<HistogramBucket>>,
    /// Query performance warnings (query cost analysis)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<QueryWarningOutput>>,
    /// Estimated query cost score (0-100, higher = more expensive)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_score: Option<u32>,
    /// Display type hint for frontend visualization selection
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_type: Option<DisplayType>,
    /// Column order for table display (from | table command)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_order: Option<Vec<String>>,
    /// Whether the result set was truncated by a row/byte/scan cap or degraded
    /// by a partial backend failure (`*_TRUNCATED` or `PARTIAL_RESULTS_DEGRADED`).
    #[serde(default)]
    pub truncated: bool,
    /// `true` when this response was produced by an async background search job
    /// running with lifted `deep_scan` interactive-view ceilings (NAN-6510).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_scan: Option<bool>,
}

/// Returns `true` when any query warning indicates truncation (`*_TRUNCATED`),
/// time-window clamping (`WINDOW_CLAMPED` / `*_WINDOW_CLAMPED`), or
/// partial/degraded results (`PARTIAL_RESULTS_DEGRADED`).
pub fn compute_truncated_from_warnings(warnings: Option<&[QueryWarningOutput]>) -> bool {
    let Some(warnings) = warnings else {
        return false;
    };
    warnings.iter().any(|w| {
        let code = w.code.trim().to_ascii_uppercase();
        code.ends_with("_TRUNCATED")
            || code == "WINDOW_CLAMPED"
            || code.ends_with("_WINDOW_CLAMPED")
            || code == "PARTIAL_RESULTS_DEGRADED"
            || code == "RETRO_INDICATOR_SOURCE_UNAVAILABLE"
    })
}

/// Query warning output for API responses
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct QueryWarningOutput {
    /// Severity: "info", "warning", or "error"
    pub severity: String,
    /// Warning code for programmatic handling
    pub code: String,
    /// Human-readable message
    pub message: String,
    /// Suggestion for how to fix the issue
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    /// Estimated impact description
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
}

impl SearchResponse {
    /// Create a new empty search response
    pub fn empty() -> Self {
        Self {
            results: Vec::new(),
            total_count: 0,
            execution_time_ms: 0,
            server_wall_ms: None,
            queue_wait_ms: None,
            fields: Vec::new(),
            generated_sql: None,
            histogram: None,
            warnings: None,
            cost_score: None,
            display_type: None,
            column_order: None,
            truncated: false,
            deep_scan: None,
        }
    }
}

/// Information about a field in the search results
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FieldInfo {
    /// Field name
    pub name: String,
    /// Field type (string, number, boolean, ip, timestamp, object, array)
    pub field_type: String,
    /// Number of results containing this field
    pub count: u64,
    /// Top values for this field with their counts
    pub top_values: Vec<(String, u64)>,
    /// Total unique values (cardinality) for this field across all matching events
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cardinality: Option<u64>,
}

impl FieldInfo {
    /// Create a new field info
    pub fn new(name: String, field_type: String) -> Self {
        Self {
            name,
            field_type,
            count: 0,
            top_values: Vec::new(),
            cardinality: None,
        }
    }
}

/// A single field value with its count and percentage (for on-demand field values)
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FieldValueInfo {
    /// The field value
    pub value: String,
    /// Number of events with this value
    pub count: u64,
    /// Percentage of the event count covered by the returned top values
    /// (0-100), not necessarily of the full matching event population.
    pub percentage: f64,
}

/// Statistics calculator for field values
#[derive(Debug, Default)]
pub struct FieldStatistics {
    /// Map of field name to value counts
    field_values: HashMap<String, HashMap<String, u64>>,
    /// Map of field name to detected type
    field_types: HashMap<String, String>,
    /// Map of field name to occurrence count
    field_counts: HashMap<String, u64>,
}

impl FieldStatistics {
    /// Create a new field statistics calculator
    pub fn new() -> Self {
        Self::default()
    }

    /// Process a result row and update statistics
    pub fn process_row(&mut self, row: &serde_json::Value) {
        if let Some(obj) = row.as_object() {
            for (key, value) in obj {
                self.process_field(key, value);
            }
        }
    }

    /// Process a single field value
    fn process_field(&mut self, field: &str, value: &serde_json::Value) {
        // Update field count
        *self.field_counts.entry(field.to_string()).or_insert(0) += 1;

        // Detect and update field type
        let field_type = detect_json_type(value);
        self.field_types
            .entry(field.to_string())
            .or_insert_with(|| field_type.to_string());

        // Update value counts (only for scalar values)
        if !value.is_null() && !value.is_object() && !value.is_array() {
            let value_str = value_to_string(value);
            let values = self.field_values.entry(field.to_string()).or_default();
            *values.entry(value_str).or_insert(0) += 1;
        }

        // Flatten nested objects (like metadata) to expose their fields
        if let Some(obj) = value.as_object() {
            for (nested_key, nested_value) in obj {
                let flattened_key = format!("{}.{}", field, nested_key);
                self.process_field(&flattened_key, nested_value);
            }
        }
    }

    /// Get field information with top values
    pub fn get_field_info(&self, top_n: usize) -> Vec<FieldInfo> {
        let mut fields: Vec<FieldInfo> = self
            .field_counts
            .iter()
            .map(|(name, &count)| {
                let field_type = self
                    .field_types
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string());

                let mut info = FieldInfo::new(name.clone(), field_type);
                info.count = count;

                // Get top values
                if let Some(values) = self.field_values.get(name) {
                    let mut sorted_values: Vec<_> = values.iter().collect();
                    sorted_values.sort_by(|a, b| b.1.cmp(a.1));
                    info.top_values = sorted_values
                        .into_iter()
                        .take(top_n)
                        .map(|(v, &c)| (v.clone(), c))
                        .collect();
                }

                info
            })
            .collect();

        // Sort by count descending
        fields.sort_by(|a, b| b.count.cmp(&a.count));
        fields
    }
}

/// Detect the JSON type of a value
fn detect_json_type(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(s) => {
            // Try to detect more specific types
            if s.parse::<std::net::IpAddr>().is_ok() {
                "ip"
            } else if chrono::DateTime::parse_from_rfc3339(s).is_ok() {
                "timestamp"
            } else {
                "string"
            }
        }
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Convert a JSON value to a string for statistics
fn value_to_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        _ => value.to_string(),
    }
}

#[cfg(test)]
#[path = "temporary_data_limit_tests.rs"]
mod temporary_data_limit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_time_range_validation() {
        let valid = TimeRangeInput::new(
            "2024-01-01T00:00:00Z".parse().unwrap(),
            "2024-01-02T00:00:00Z".parse().unwrap(),
        );
        assert!(valid.validate().is_ok());

        let invalid = TimeRangeInput::new(
            "2024-01-02T00:00:00Z".parse().unwrap(),
            "2024-01-01T00:00:00Z".parse().unwrap(),
        );
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn test_field_statistics() {
        let mut stats = FieldStatistics::new();

        stats.process_row(&json!({
            "src_ip": "192.168.1.1",
            "status": 200,
            "action": "login"
        }));

        stats.process_row(&json!({
            "src_ip": "192.168.1.1",
            "status": 500,
            "action": "login"
        }));

        stats.process_row(&json!({
            "src_ip": "10.0.0.1",
            "status": 200,
            "action": "logout"
        }));

        let fields = stats.get_field_info(10);
        assert_eq!(fields.len(), 3);

        // Check src_ip field
        let src_ip = fields.iter().find(|f| f.name == "src_ip").unwrap();
        assert_eq!(src_ip.count, 3);
        assert_eq!(src_ip.field_type, "ip");
        assert_eq!(src_ip.top_values.len(), 2);
        // 192.168.1.1 should be first (count 2)
        assert_eq!(src_ip.top_values[0].0, "192.168.1.1");
        assert_eq!(src_ip.top_values[0].1, 2);
    }

    #[test]
    fn test_detect_json_type() {
        assert_eq!(detect_json_type(&json!(null)), "null");
        assert_eq!(detect_json_type(&json!(true)), "boolean");
        assert_eq!(detect_json_type(&json!(42)), "number");
        assert_eq!(detect_json_type(&json!("hello")), "string");
        assert_eq!(detect_json_type(&json!("192.168.1.1")), "ip");
        assert_eq!(
            detect_json_type(&json!("2024-01-01T00:00:00Z")),
            "timestamp"
        );
        assert_eq!(detect_json_type(&json!([1, 2, 3])), "array");
        assert_eq!(detect_json_type(&json!({"a": 1})), "object");
    }

    /// NAN-1436: CH Code 394 (search cancel / KILL QUERY) must map to the
    /// dedicated `Cancelled` variant, not the generic DatabaseError that the
    /// HTTP layer renders as a 500.
    #[test]
    fn test_parse_clickhouse_error_query_was_cancelled() {
        // Shape observed live via clickhouse-rs (HTTP transport)
        let live = "bad response: Code: 394. DB::Exception: Query was cancelled (QUERY_WAS_CANCELLED) (version 26.4.1.1)";
        assert!(matches!(
            parse_clickhouse_error(live),
            SearchError::Cancelled
        ));

        // Alternate server wording (client disconnect variant)
        let disconnect = "Code: 394. DB::Exception: Query was cancelled or a client has disconnected (QUERY_WAS_CANCELLED)";
        assert!(matches!(
            parse_clickhouse_error(disconnect),
            SearchError::Cancelled
        ));
    }

    /// NAN-1653: a CH timeout must surface the real elapsed, not `0ms`.
    #[test]
    fn test_timeout_reports_real_elapsed() {
        let msg = "Code: 159. DB::Exception: Timeout exceeded: elapsed 10030.034392 ms, maximum: 10000 ms: While executing MergeTreeSelect. (TIMEOUT_EXCEEDED)";
        match parse_clickhouse_error(msg) {
            SearchError::Timeout(ms) => assert_eq!(ms, 10030),
            other => panic!("expected Timeout, got {other:?}"),
        }
        // No parseable elapsed → falls back to 0 rather than misreporting.
        match parse_clickhouse_error("Code: 159. TIMEOUT_EXCEEDED: query timed out") {
            SearchError::Timeout(ms) => assert_eq!(ms, 0),
            other => panic!("expected Timeout, got {other:?}"),
        }
    }

    /// NAN-1436: the 394 mapping must not change how other ClickHouse errors
    /// are classified.
    #[test]
    fn test_parse_clickhouse_error_other_codes_unchanged() {
        assert!(matches!(
            parse_clickhouse_error(
                "Code: 47. DB::Exception: Unknown expression identifier `bogus_field` in scope (UNKNOWN_IDENTIFIER)"
            ),
            SearchError::FieldNotFound { .. }
        ));
        assert!(matches!(
            parse_clickhouse_error(
                "Code: 241. DB::Exception: Memory limit (for query) exceeded (MEMORY_LIMIT_EXCEEDED)"
            ),
            // NAN-5424: size refusals are their own typed class.
            SearchError::ResourceLimit(_)
        ));
        assert!(matches!(
            parse_clickhouse_error("Code: 159. DB::Exception: Timeout exceeded: elapsed 1.2 seconds (TIMEOUT_EXCEEDED)"),
            SearchError::Timeout(_)
        ));
        // Anything unrecognized still falls through to DatabaseError
        assert!(matches!(
            parse_clickhouse_error("Code: 999. DB::Exception: something else entirely"),
            SearchError::DatabaseError(_)
        ));
    }

    #[test]
    fn test_compute_truncated_from_warnings() {
        let warn = |code: &str| QueryWarningOutput {
            severity: "warning".into(),
            code: code.into(),
            message: "msg".into(),
            suggestion: None,
            impact: None,
        };
        assert!(!compute_truncated_from_warnings(None));
        assert!(!compute_truncated_from_warnings(Some(&[])));
        assert!(!compute_truncated_from_warnings(Some(&[warn("AUTO_SORT_APPLIED")])));
        assert!(compute_truncated_from_warnings(Some(&[warn("RESULT_LIMIT_TRUNCATED")])));
        assert!(compute_truncated_from_warnings(Some(&[warn("sql_scan_truncated")])));
        assert!(compute_truncated_from_warnings(Some(&[warn("PARTIAL_RESULTS_DEGRADED")])));
        assert!(!SearchResponse::empty().truncated);
        // Backwards-compatible serde default: JSON without `truncated` deserializes as false.
        let legacy: SearchResponse = serde_json::from_value(json!({
            "results": [],
            "total_count": 0,
            "execution_time_ms": 0,
            "fields": [],
            "generated_sql": null
        }))
        .expect("legacy SearchResponse deserializes");
        assert!(!legacy.truncated);
    }
}

// ============================================================================
// UDM Field Query Types
// ============================================================================

use crate::udm::UdmField;

/// Display type hint for the frontend to select the appropriate visualization
/// This is determined by the terminal command in the query AST
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DisplayType {
    /// Raw log events with infinite scroll (default for no aggregation)
    Events,
    /// Paginated table (stats, table after aggregation)
    Table,
    /// Time-series chart (timechart command)
    Timechart,
    /// Horizontal bar chart for ranked values (top, rare commands)
    RankedBar,
    /// Transaction cards with grouped events (transaction command)
    Transaction,
    /// Flow/funnel diagram (sequence, funnel commands)
    Flow,
    /// Hierarchical tree visualization (tree command)
    Tree,
    /// Asset-centric view with identity resolution and activity aggregation (asset command)
    Asset,
    /// Cloud investigation view with faceted summaries and resource activity (cloud command)
    Cloud,
    /// Lateral movement trace view with hop-by-hop path visualization (lateral command)
    Lateral,
    /// Observability services overview page (services command) — curated surface, no log scan
    Services,
    /// Single-service detail page (service command) — curated surface, no log scan
    Service,
    /// Distributed-trace waterfall page (trace command) — curated surface, no log scan
    Trace,
    /// Metric time-series page (metric command) — curated surface, no log scan
    Metric,
    /// IOC retro-hunt view (`ioc=… | retro`) — summary / list / pivot surface
    /// fetched from the companion `/api/search/retro` endpoint (NAN-1580).
    Retro,
    /// Entity-baseline view (`… | baseline`) — new-to-entity rows built by
    /// `build_baseline_view` from the shadow-investigator's primitives (NAN-1868).
    Baseline,
}

// ============================================================================
// IOC Retro-Hunt Types (NAN-1580)
// ============================================================================

/// Request for the IOC retro-hunt companion endpoint (`POST /api/search/retro`).
///
/// The `query` carries the full nPL (`ioc=… | retro [by asset|user]`); the
/// service re-parses it to recover the indicator/feed and submode. `axis`
/// mirrors the parsed `RetroAxis` (`indicator` | `asset` | `user`) so the client
/// can request a pivot without re-deriving it. Pagination + sort apply to the
/// list/pivot rollups.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RetroRequest {
    /// The full nPL query string (`ioc=… | retro [by asset|user]`).
    pub query: String,
    /// Time range; the engine widens the floor to full retention internally.
    pub time_range: TimeRangeInput,
    /// Pivot axis: `indicator` (default) | `asset` | `user`.
    #[serde(default)]
    pub axis: String,
    /// Row offset for list/pivot pagination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    /// Page size for list/pivot pagination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Optional explicit sort key override (engine picks a sensible default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort: Option<String>,
}

/// Verdict rarity band for a retro indicator/entity (NAN-1580).
///
/// `ratio = distinct_hosts_touched / total_hosts_in_env`; `rare <= 0.02`,
/// `uncommon <= 0.15`, else `common`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RetroVerdict {
    /// Touched <= 2% of hosts in the environment.
    Rare,
    /// Touched <= 15% of hosts.
    Uncommon,
    /// Touched > 15% of hosts.
    Common,
}

impl RetroVerdict {
    /// Band a host-ratio into a verdict (rare<=0.02, uncommon<=0.15, else common).
    pub fn from_ratio(ratio: f64) -> Self {
        if ratio <= 0.02 {
            RetroVerdict::Rare
        } else if ratio <= 0.15 {
            RetroVerdict::Uncommon
        } else {
            RetroVerdict::Common
        }
    }

    /// String form used in the response payload.
    pub fn as_str(&self) -> &'static str {
        match self {
            RetroVerdict::Rare => "rare",
            RetroVerdict::Uncommon => "uncommon",
            RetroVerdict::Common => "common",
        }
    }
}

/// A top entity (asset/user) touched by a single indicator (summary submode).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RetroTopEntity {
    /// Canonical entity identifier (host / ip / user).
    pub id: String,
    /// Hit count for this entity against the indicator.
    pub hits: u64,
    /// Entity kind: `asset` | `user`.
    pub kind: String,
}

/// A newly-landed feed indicator considered by an auto retro-hunt run (NAN-1791).
///
/// Pulled from `custom_enrichment_results` above the rule's watermark, before the
/// per-run cap + hunted-set anti-join. `value` is lowercased to match the
/// ingest-lowercased raw columns and the `lower(col)` expression indexes.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RetroFeedCandidate {
    /// Lowercased indicator value.
    pub value: String,
    /// Artifact type (`ip` | `domain` | `hash` | `url` | `custom`).
    pub key_type: String,
    /// Feed name (`enrichment_name`) the indicator came from.
    pub enrichment_name: String,
    /// Intel confidence (0-100).
    pub confidence: u32,
    /// When the indicator most recently landed in the feed table (the watermark
    /// cursor value), as epoch milliseconds.
    pub fetched_at_ms: i64,
}

/// A retro-hunt HIT: a delta indicator that was found in historical logs
/// (NAN-1791). Emitted as a synthesized detection match through the standard
/// signal processor → alerts path.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RetroHuntHit {
    /// The indicator value that matched.
    pub value: String,
    /// Inferred indicator type (ip | hash | domain | url | …).
    pub indicator_type: String,
    /// The logical observable field the indicator matched on (e.g. `src_ip`).
    pub field: String,
    /// Total event hits in the lookback window.
    pub hits: u64,
    /// Distinct hosts the indicator touched.
    pub hosts: u64,
    /// Total distinct hosts in the environment (verdict denominator).
    pub total_hosts: u64,
    /// First seen in logs (ISO-8601).
    pub first_seen: Option<String>,
    /// Last seen in logs (ISO-8601).
    pub last_seen: Option<String>,
    /// Rarity verdict band (`rare` | `uncommon` | `common`).
    pub verdict: String,
}

/// Summary submode payload — a single indicator's environment-wide footprint.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RetroIndicatorSummary {
    /// The indicator value.
    pub value: String,
    /// Inferred indicator type (ip | hash | domain | url | user | other).
    #[serde(rename = "type")]
    pub indicator_type: String,
    /// Intel source (feed name, or `query` for a typed literal).
    pub source: String,
    /// Campaign / actor association (from feed tags), if known.
    pub campaign: Option<String>,
    /// Intel confidence (0-100), 0 when not enriched.
    pub confidence: u32,
    /// Total event hits across all observable columns.
    pub hits: u64,
    /// First seen (ISO-8601) across retention.
    pub first_seen: Option<String>,
    /// Last seen (ISO-8601) across retention.
    pub last_seen: Option<String>,
    /// Per-observable-column match counts: `[field, count]`.
    pub matched_fields: Vec<(String, u64)>,
    /// Distinct hosts the indicator touched.
    pub distinct_hosts: u64,
    /// Total distinct hosts in the environment (verdict denominator).
    pub total_hosts: u64,
    /// Rarity verdict band.
    pub verdict: String,
    /// Top entities by hit count.
    pub top_entities: Vec<RetroTopEntity>,
}

/// A single indicator row in the list submode (campaign / multi-value).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RetroListRow {
    /// The indicator value.
    pub value: String,
    /// Inferred indicator type.
    #[serde(rename = "type")]
    pub indicator_type: String,
    /// Event hits across observable columns.
    pub hits: u64,
    /// Distinct hosts touched.
    pub hosts: u64,
    /// Total hosts in the environment.
    pub total_hosts: u64,
    /// First seen (ISO-8601).
    pub first_seen: Option<String>,
    /// Last seen (ISO-8601).
    pub last_seen: Option<String>,
    /// Observable column the indicator predominantly matched.
    pub field: String,
    /// Rarity verdict band.
    pub verdict: String,
}

/// A single entity row in the pivot submode (axis = asset | user).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RetroPivotRow {
    /// Canonical entity identifier.
    pub id: String,
    /// Display name (resolved identity, or the id when unresolved).
    pub name: String,
    /// Secondary label (e.g. department / ip), when resolved.
    pub sub: Option<String>,
    /// Distinct indicators this entity was touched by.
    pub iocs: u64,
    /// The matched indicator values (capped sample).
    pub indicators: Vec<String>,
    /// First seen (ISO-8601).
    pub first_seen: Option<String>,
    /// Last seen (ISO-8601).
    pub last_seen: Option<String>,
    /// Worst (rarest) verdict across the entity's indicators.
    pub worst_verdict: String,
}

/// Response from the IOC retro-hunt companion endpoint (NAN-1580).
///
/// Shaped by `submode`: `summary` populates `indicator`; `list` populates
/// `rows`/`no_hits`/`total_indicators`; `pivot` populates `pivot_rows`. Common
/// fields (`submode`, `axis`, `total_hosts`, `generated_sql`) are always set.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RetroResponse {
    /// Submode: `summary` | `list` | `pivot`.
    pub submode: String,
    /// Resolved axis: `indicator` | `asset` | `user`.
    pub axis: String,
    /// Total distinct hosts in the environment (verdict denominator).
    pub total_hosts: u64,
    /// The generated rollup SQL (always included for transparency), with
    /// deny-set literals redacted for the caller (NAN-5043).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub generated_sql: Option<crate::search::display_sql::DisplaySql>,

    // ── summary submode ──
    /// Single-indicator summary (summary submode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indicator: Option<RetroIndicatorSummary>,

    // ── list submode ──
    /// Total indicators with at least one hit (list submode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_indicators: Option<u64>,
    /// Indicator rows, rarest-first (list submode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<Vec<RetroListRow>>,
    /// Indicators with zero hits in the environment (list submode).
    /// Omitted (`None`) when `rows_truncated == Some(true)` or an indicator
    /// source was unavailable because unmatched indicators cannot be confirmed
    /// as zero-hit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_hits: Option<Vec<String>>,
    /// Exact count of scanned indicators with zero hits (list submode), even
    /// when `no_hits` is display-capped. Omitted (`None`) when `rows_truncated`
    /// is `Some(true)` or an indicator source was unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_hits_total: Option<usize>,

    // ── pivot submode ──
    /// Entity rows (pivot submode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pivot_rows: Option<Vec<RetroPivotRow>>,

    // ── pagination (list + pivot) ──
    /// Row offset applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    /// Page size applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Whether more rows exist past this page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_more: Option<bool>,

    // ── truncation & degraded-source status ──
    /// `true` when the indicator set exceeded the scan/feed ceiling and was truncated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indicators_truncated: Option<bool>,
    /// `true` when matched events hit the row scan budget so hit counts are
    /// lower bounds and `no_hits` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows_truncated: Option<bool>,
    /// `true` when the retro hunt ran on partial or degraded data (indicator cap,
    /// row cap, or indicator source outage).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<bool>,
    /// Structured warnings (e.g. `RETRO_INDICATOR_SOURCE_UNAVAILABLE`,
    /// `RETRO_INDICATOR_SOURCE_EMPTY`, `RETRO_INDICATORS_TRUNCATED`, `RETRO_SCAN_TRUNCATED`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<QueryWarningOutput>>,
    /// `true` when produced by an async background job with lifted `deep_scan` ceilings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_scan: Option<bool>,
}

/// Request for querying by UDM field
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UdmFieldQueryRequest {
    /// The UDM field to query
    #[schema(value_type = String)]
    pub field: UdmField,
    /// The value to search for
    pub value: String,
    /// The comparison operator
    pub operator: UdmQueryOperator,
    /// Time range for the search
    pub time_range: TimeRangeInput,
    /// Maximum number of results to return
    pub limit: Option<usize>,
    /// Offset for pagination
    pub offset: Option<usize>,
    /// Whether to include the generated SQL in the response
    pub include_sql: Option<bool>,
}

/// Operators for UDM field queries
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UdmQueryOperator {
    /// Exact match (=)
    Equals,
    /// Not equal (!=)
    NotEquals,
    /// Contains substring (ILIKE %value%)
    Contains,
    /// Starts with (ILIKE value%)
    StartsWith,
    /// Ends with (ILIKE %value)
    EndsWith,
    /// Regex match (=/pattern/)
    Regex,
    /// Greater than (>)
    GreaterThan,
    /// Less than (<)
    LessThan,
    /// Is null
    IsNull,
    /// Is not null
    IsNotNull,
}

impl Default for UdmQueryOperator {
    fn default() -> Self {
        Self::Equals
    }
}

// ============================================================================
// Asset Pagination Types
// ============================================================================

/// Pagination metadata for asset events
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AssetPagination {
    /// Total number of events matching the query
    pub total_count: u64,
    /// Current offset (events already returned)
    pub offset: usize,
    /// Page size limit
    pub limit: usize,
    /// Whether more events are available
    pub has_more: bool,
    /// Facet counts for filtering UI
    pub facets: AssetFacets,
}

/// Facet counts for asset view filtering
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AssetFacets {
    /// Source type facet: [(value, count), ...]
    pub source_type: Vec<(String, u64)>,
    /// Event-kind facet — the classifier label (`PROCESS`, `AUTH_FAILURE`, …),
    /// NOT the UDM `event_type` field value (NAN-2211).
    pub event_kind: Vec<(String, u64)>,
    /// User facet: [(value, count), ...]
    pub user: Vec<(String, u64)>,
}

/// Filters for paginated asset event queries
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AssetEventFilters {
    /// Filter by source types (OR)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_types: Option<Vec<String>>,
    /// Filter by event kinds (OR) — classifier labels, not UDM `event_type`
    /// field values (NAN-2211).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_kinds: Option<Vec<String>>,
    /// Filter by users (OR)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub users: Option<Vec<String>>,
    /// Text search across message, process, file_path, etc.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_text: Option<String>,
}

// ============================================================================
// Cloud Pagination Types
// ============================================================================

/// Facet counts for cloud view filtering
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CloudFacets {
    /// Cloud provider facet: [(value, count), ...]
    pub cloud_provider: Vec<(String, u64)>,
    /// Cloud service facet: [(value, count), ...]
    pub cloud_service: Vec<(String, u64)>,
    /// Cloud region facet: [(value, count), ...]
    pub cloud_region: Vec<(String, u64)>,
    /// Cloud account ID facet: [(value, count), ...]
    pub cloud_account_id: Vec<(String, u64)>,
    /// Resource type facet: [(value, count), ...]
    pub resource_type: Vec<(String, u64)>,
    /// Change type facet: [(value, count), ...]
    pub change_type: Vec<(String, u64)>,
}

/// Filters for paginated cloud event queries
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CloudEventFilters {
    /// Filter by cloud providers (OR)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_providers: Option<Vec<String>>,
    /// Filter by cloud services (OR)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_services: Option<Vec<String>>,
    /// Filter by cloud regions (OR)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_regions: Option<Vec<String>>,
    /// Filter by cloud account IDs (OR)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_account_ids: Option<Vec<String>>,
    /// Filter by resource types (OR)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_types: Option<Vec<String>>,
    /// Filter by change types (OR)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_types: Option<Vec<String>>,
    /// Text search across action, user, src_ip, resource_id, resource_name, message, http_user_agent
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_text: Option<String>,
}

// ============================================================================
// Cloud Investigation Types
// ============================================================================

/// Pre-aggregated cloud user activity (from cloud_user_activity_agg MV)
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CloudUserActivity {
    /// Username (cloud identity)
    pub user: String,
    /// Total event count in the time window
    pub event_count: u64,
    /// Distinct cloud services accessed
    pub distinct_services: u64,
    /// Distinct cloud regions accessed
    pub distinct_regions: u64,
    /// Distinct source IPs used
    pub distinct_ips: u64,
    /// Failed API calls (HTTP >= 400)
    pub fail_count: u64,
    /// Permission/IAM change operations
    pub permission_change_count: u64,
    /// Delete operations
    pub delete_count: u64,
    /// Requests made with MFA
    pub mfa_count: u64,
    /// Requests made without MFA
    pub no_mfa_count: u64,
    /// Computed risk indicators (e.g. "high_fail_rate", "no_mfa", "multi_region")
    pub risk_indicators: Vec<String>,
}

/// Session summary for a single user's cloud activity timeline
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CloudUserSessionSummary {
    /// Cloud services accessed
    pub services: Vec<String>,
    /// Cloud regions accessed
    pub regions: Vec<String>,
    /// Source IPs used
    pub ips: Vec<String>,
    /// Total event count
    pub event_count: u64,
    /// Failed API calls
    pub fail_count: u64,
    /// Permission/IAM change operations
    pub permission_change_count: u64,
    /// Delete operations
    pub delete_count: u64,
    /// Whether any request lacked MFA
    pub has_no_mfa: bool,
    /// Computed risk indicators
    pub risk_indicators: Vec<String>,
}

/// Cross-referenced entity from an entity pivot query
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EntityCrossReference {
    /// Entity type (e.g. "user", "ip", "resource")
    pub entity_type: String,
    /// Entity value
    pub entity_value: String,
    /// Number of events involving this entity
    pub event_count: u64,
}

#[cfg(test)]
mod udm_tests {
    use super::*;
    use crate::udm::UdmFieldCategory;

    #[test]
    fn test_udm_query_operator_default() {
        assert_eq!(UdmQueryOperator::default(), UdmQueryOperator::Equals);
    }

    #[test]
    fn test_udm_field_category_to_string() {
        assert_eq!(UdmFieldCategory::Inventory.to_string(), "inventory");
        assert_eq!(UdmFieldCategory::Network.to_string(), "network");
        assert_eq!(
            UdmFieldCategory::Authentication.to_string(),
            "authentication"
        );
        assert_eq!(UdmFieldCategory::Endpoint.to_string(), "endpoint");
        assert_eq!(UdmFieldCategory::Custom.to_string(), "custom");
    }
}

#[cfg(test)]
mod asset_pagination_tests {
    use super::*;

    #[test]
    fn test_asset_pagination_serialization() {
        let pagination = AssetPagination {
            total_count: 85000,
            offset: 0,
            limit: 500,
            has_more: true,
            facets: AssetFacets {
                source_type: vec![("edr".to_string(), 45000), ("proxy".to_string(), 30000)],
                event_kind: vec![
                    ("PROCESS".to_string(), 35000),
                    ("NETWORK".to_string(), 28000),
                ],
                user: vec![("admin".to_string(), 15000), ("system".to_string(), 12000)],
            },
        };

        let json = serde_json::to_string(&pagination).unwrap();
        assert!(json.contains("\"total_count\":85000"));
        assert!(json.contains("\"has_more\":true"));
    }

    #[test]
    fn test_asset_event_filters_default() {
        let filters = AssetEventFilters::default();
        assert!(filters.source_types.is_none());
        assert!(filters.event_kinds.is_none());
        assert!(filters.users.is_none());
        assert!(filters.search_text.is_none());
    }
}

#[cfg(test)]
mod deep_scan_serde_tests {
    use super::*;

    #[test]
    fn search_request_defaults_deep_scan_to_none_when_omitted() {
        let req: SearchRequest = serde_json::from_value(serde_json::json!({
            "query": "device.hostname=\"web-01\" | asset",
            "time_range": {
                "start": "2026-12-01T00:00:00Z",
                "end": "2026-12-02T00:00:00Z"
            }
        }))
        .expect("SearchRequest deserializes without deep_scan");
        assert_eq!(req.deep_scan, None);
        let serialized = serde_json::to_value(&req).unwrap();
        assert!(
            serialized.get("deep_scan").is_none(),
            "None deep_scan must be omitted for wire compatibility"
        );

        let deep_req: SearchRequest = serde_json::from_value(serde_json::json!({
            "query": "device.hostname=\"web-01\" | asset",
            "time_range": {
                "start": "2026-12-01T00:00:00Z",
                "end": "2026-12-02T00:00:00Z"
            },
            "async_mode": true,
            "deep_scan": true
        }))
        .expect("SearchRequest deserializes with deep_scan=true");
        assert_eq!(deep_req.deep_scan, Some(true));
        let deep_json = serde_json::to_value(&deep_req).unwrap();
        assert_eq!(deep_json["deep_scan"], serde_json::json!(true));
    }

    #[test]
    fn search_response_and_retro_response_backward_compatible_without_deep_scan() {
        let resp: SearchResponse = serde_json::from_value(serde_json::json!({
            "results": [],
            "total_count": 0,
            "execution_time_ms": 12,
            "fields": []
        }))
        .expect("SearchResponse deserializes without deep_scan");
        assert_eq!(resp.deep_scan, None);
        let resp_json = serde_json::to_value(&resp).unwrap();
        assert!(resp_json.get("deep_scan").is_none());

        let retro: RetroResponse = serde_json::from_value(serde_json::json!({
            "submode": "summary",
            "axis": "indicator",
            "total_hosts": 10
        }))
        .expect("RetroResponse deserializes without deep_scan");
        assert_eq!(retro.deep_scan, None);
        let retro_json = serde_json::to_value(&retro).unwrap();
        assert!(retro_json.get("deep_scan").is_none());

        let mut deep_retro = retro;
        deep_retro.deep_scan = Some(true);
        let deep_retro_json = serde_json::to_value(&deep_retro).unwrap();
        assert_eq!(deep_retro_json["deep_scan"], serde_json::json!(true));
    }

    #[test]
    fn compute_truncated_from_warnings_includes_window_clamped() {
        let mk = |code: &str| QueryWarningOutput {
            severity: "warning".to_string(),
            code: code.to_string(),
            message: "msg".to_string(),
            suggestion: None,
            impact: None,
        };
        assert!(!compute_truncated_from_warnings(None));
        assert!(!compute_truncated_from_warnings(Some(&[mk("INFO_ONLY")])));
        assert!(compute_truncated_from_warnings(Some(&[mk("WINDOW_CLAMPED")])));
        assert!(compute_truncated_from_warnings(Some(&[mk(
            "ASSET_WINDOW_CLAMPED"
        )])));
        assert!(compute_truncated_from_warnings(Some(&[mk(
            "CLOUD_WINDOW_CLAMPED"
        )])));
        assert!(compute_truncated_from_warnings(Some(&[mk(
            "BASELINE_WINDOW_CLAMPED"
        )])));
        assert!(compute_truncated_from_warnings(Some(&[mk(
            "ASSET_VIEW_SCAN_TRUNCATED"
        )])));
        assert!(compute_truncated_from_warnings(Some(&[mk(
            "PARTIAL_RESULTS_DEGRADED"
        )])));
    }
}

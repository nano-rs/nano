// SPDX-License-Identifier: AGPL-3.0-or-later

//! Single canonical OCSF operation outcome classifier and strict source-identity
//! validator shared 1:1 between `nanosiem-behavior` and `nano-spool` (`NAN-6168`, `v2.7.4`).
//!
//! Zero external dependencies so `nano-spool` can include this exact file directly
//! without duplicating outcome or source-identity rules.

/// Maximum authoritative source identifier length in UTF-8 bytes (matches
/// `source_scopes::MAX_SOURCE_TYPE_LEN = 100` / DB `VARCHAR(100)`).
pub const MAX_SOURCE_NAME_BYTES: usize = 100;

/// Maximum normalized operation token length in UTF-8 bytes (enforced identically
/// by both wire writer and bounded serde decoder).
pub const MAX_OP_NAME_BYTES: usize = 128;

/// Canonical sentinel recorded when an event/signal has unresolved source provenance
/// (matches `nanosiem_core::auth::scope::UNRESOLVED_SOURCE_SENTINEL` 1:1).
pub const UNRESOLVED_SOURCE_SENTINEL: &str = "__nano:unresolved_source__";

/// True iff a canonicalized lowercase source identifier is a reserved internal marker
/// (`"unknown"` or [`UNRESOLVED_SOURCE_SENTINEL`]) that no ingested event, log source,
/// or per-source token binding may claim (`Fable P0-34`).
pub fn is_reserved_source_name(lowered: &str) -> bool {
    lowered == "unknown" || lowered == UNRESOLVED_SOURCE_SENTINEL
}

/// Canonical OCSF operation execution & authorization outcome classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcsfOpOutcome {
    /// Explicit authorization / access control denial (`action_id == 2`, block-like
    /// `disposition_id`, HTTP `401`/`403`, or explicit authz-denial `status_code`).
    AuthzDenied,
    /// Non-authorization operational/transport error (`status_id == 2`, HTTP `>= 400`,
    /// or non-authz error/exception `status_code` such as `ThrottlingException` or
    /// `InternalError`, even when a gateway/policy reported `action_id == 1` Allowed).
    OperationalError,
    /// Explicit positive execution confirmation (`status_id == 1` or HTTP `2xx`)
    /// with zero contradictory denial or operational error evidence.
    ExplicitSuccess,
    /// Missing, ambiguous, or policy-only outcome (e.g., `action_id == 1` Allowed
    /// without execution confirmation). Fails closed for both probe-denial and
    /// privileged-success signals.
    Unknown,
}

impl OcsfOpOutcome {
    pub const fn is_authz_denied(self) -> bool {
        matches!(self, Self::AuthzDenied)
    }

    pub const fn is_explicit_success(self) -> bool {
        matches!(self, Self::ExplicitSuccess)
    }
}

/// Strictly validate and canonicalize an authoritative OCSF log source name WITHOUT
/// lossy transformation (`Fable P0-2`).
///
/// - Validates RAW input BEFORE trimming: rejects (`None`) empty strings, raw strings
///   exceeding [`MAX_SOURCE_NAME_BYTES`] (`100`) UTF-8 bytes, strings containing commas
///   (so denied-source CSV transport is 100% unambiguous), and strings containing ANY
///   leading, trailing, or embedded ASCII/Unicode control character.
/// - Applies Unicode `trim().to_lowercase()` matching `source_scopes::normalize_source_type`
///   and `auth::scope::deny_bind_values` 1:1, and re-verifies the canonicalized length
///   is non-empty and `<= MAX_SOURCE_NAME_BYTES`.
pub fn canonicalize_strict_source_name(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_SOURCE_NAME_BYTES {
        return None;
    }
    if raw.contains(',') || raw.chars().any(char::is_control) {
        return None;
    }
    let lowered = raw.trim().to_lowercase();
    if lowered.is_empty()
        || lowered.len() > MAX_SOURCE_NAME_BYTES
        || is_reserved_source_name(&lowered)
    {
        return None;
    }
    Some(lowered)
}

/// Truncate `raw` to at most `max_bytes` valid UTF-8 bytes without splitting a scalar value.
pub fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_string()
}

/// Normalize an OCSF operation string into a canonical bigram token strictly bounded
/// to [`MAX_OP_NAME_BYTES`] UTF-8 bytes (matching the wire decoder byte cap 1:1)
/// WITHOUT allocating a temporary buffer proportional to unbounded input (`Fable P2-31`).
pub fn normalize_op_token_bounded(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    // Resolve optional `service:operation` prefix strictly on borrowed `&str` (zero alloc!).
    let target = if let Some((svc, op)) = trimmed.split_once(':') {
        if !svc.is_empty()
            && !op.is_empty()
            && svc.len() <= MAX_OP_NAME_BYTES
            && svc
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && !op.contains(':')
        {
            op
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let mut out = String::with_capacity(target.len().min(MAX_OP_NAME_BYTES));
    for ch in target.chars() {
        if ch.is_control() {
            continue;
        }
        let lc = ch.to_ascii_lowercase();
        let needed = lc.len_utf8();
        if out.len().saturating_add(needed) > MAX_OP_NAME_BYTES {
            break;
        }
        out.push(lc);
    }
    out
}

/// Shared checked extraction for OCSF `http_response.code` (`i64`) so both
/// `nanosiem-behavior` and `nano-spool` handle out-of-range HTTP status codes identically
/// without `u16` narrowing discrepancies (`Fable P2-12`).
#[inline]
pub const fn normalize_ocsf_http_status(raw: Option<i64>) -> Option<i64> {
    raw
}

fn is_authz_denial_status_code(lower: &str) -> bool {
    lower == "401"
        || lower == "403"
        || lower.contains("accessdenied")
        || lower.contains("access_denied")
        || lower.contains("unauthorizedoperation")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("permissiondenied")
        || lower.contains("permission_denied")
        || lower.contains("insufficientpermissions")
        || lower.contains("invalidclienttokenid")
        || lower.contains("denied")
}

fn is_explicit_success_status_code(lower: &str) -> bool {
    matches!(
        lower,
        "" | "ok"
            | "success"
            | "succeeded"
            | "noerror"
            | "no_error"
            | "200"
            | "201"
            | "202"
            | "204"
            | "allow"
            | "allowed"
            | "accepted"
    )
}

fn is_non_authz_error_status_code(lower: &str) -> bool {
    if lower.is_empty() || is_explicit_success_status_code(lower) {
        return false;
    }
    if let Ok(code) = lower.parse::<i64>() {
        return code >= 400;
    }
    lower.contains("error")
        || lower.contains("exception")
        || lower.contains("fail")
        || lower.contains("throttl")
        || lower.contains("timeout")
        || lower.contains("invalid")
        || lower.contains("notfound")
        || lower.contains("not_found")
        || lower.contains("conflict")
        || lower.contains("limit")
        || lower.contains("unavailable")
        || lower.contains("badrequest")
        || lower.contains("bad_request")
        || lower.contains("refused")
        || lower.contains("aborted")
        || lower.contains("cancelled")
        || lower.contains("canceled")
}

/// Classify an OCSF event's outcome into [`OcsfOpOutcome`]:
///
/// 1. Any explicit authorization denial (`action_id == 2`, block-like `disposition_id`
///    in `{2, 3, 4, 6, 25, 26}`, HTTP `401`/`403`, or known authz-denial `status_code`
///    tokens) takes highest precedence -> [`OcsfOpOutcome::AuthzDenied`].
/// 2. Any operational failure (`status_id == 2`, HTTP `>= 400` or negative/invalid
///    out-of-range HTTP status code `< 0`, or numeric `>= 400` / known error keyword
///    `status_code` even alongside `action_id == 1`) -> [`OcsfOpOutcome::OperationalError`].
/// 3. Explicit positive execution evidence (`status_id == 1` OR HTTP `2xx`) with zero
///    detected denial or operational error signals -> [`OcsfOpOutcome::ExplicitSuccess`].
/// 4. Policy-only allow (`action_id == 1` / `disposition_id in {1, 8}` with no
///    execution status) or missing fields -> [`OcsfOpOutcome::Unknown`].
pub fn classify_ocsf_op_outcome(
    status_id: Option<i64>,
    action_id: Option<i64>,
    disposition_id: Option<i64>,
    http_code: Option<i64>,
    status_code: Option<&str>,
) -> OcsfOpOutcome {
    let http_code = normalize_ocsf_http_status(http_code);
    let block_disposition = matches!(disposition_id, Some(2 | 3 | 4 | 6 | 25 | 26));
    let code_lower = status_code
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if action_id == Some(2)
        || block_disposition
        || matches!(http_code, Some(401 | 403))
        || (!code_lower.is_empty() && is_authz_denial_status_code(&code_lower))
    {
        return OcsfOpOutcome::AuthzDenied;
    }

    if status_id == Some(2)
        || http_code.is_some_and(|c| c >= 400 || c < 0)
        || is_non_authz_error_status_code(&code_lower)
    {
        return OcsfOpOutcome::OperationalError;
    }

    if status_id == Some(1) || http_code.is_some_and(|c| (200..300).contains(&c)) {
        return OcsfOpOutcome::ExplicitSuccess;
    }

    OcsfOpOutcome::Unknown
}

#[cfg(test)]
mod ocsf_outcome_tests {
    use super::*;

    #[test]
    fn shared_ocsf_outcome_classifier_handles_contradictory_evidence_strictly() {
        // Contradictory: gateway allowed (action_id=1) + non-authz InternalError -> OperationalError (NEVER ExplicitSuccess!).
        assert_eq!(
            classify_ocsf_op_outcome(None, Some(1), Some(1), None, Some("InternalError")),
            OcsfOpOutcome::OperationalError
        );
        assert_eq!(
            classify_ocsf_op_outcome(Some(1), Some(1), None, Some(200), Some("ThrottlingException")),
            OcsfOpOutcome::OperationalError
        );
        // Contradictory: status_id=1 + block disposition 25 (Rejected) -> AuthzDenied!
        assert_eq!(
            classify_ocsf_op_outcome(Some(1), Some(1), Some(25), Some(200), Some("Success")),
            OcsfOpOutcome::AuthzDenied
        );
        // Policy allow alone (action_id=1, disposition=1) WITHOUT execution confirmation -> Unknown!
        assert_eq!(
            classify_ocsf_op_outcome(None, Some(1), Some(1), None, None),
            OcsfOpOutcome::Unknown
        );
        // Approved disposition alone WITHOUT execution confirmation -> Unknown!
        assert_eq!(
            classify_ocsf_op_outcome(None, None, Some(8), None, None),
            OcsfOpOutcome::Unknown
        );
        // Missing all fields -> Unknown!
        assert_eq!(
            classify_ocsf_op_outcome(None, None, None, None, None),
            OcsfOpOutcome::Unknown
        );
        // Explicit positive execution: status_id=1 or HTTP 200/204 with clean status_code -> ExplicitSuccess.
        assert_eq!(
            classify_ocsf_op_outcome(Some(1), None, None, None, Some("Success")),
            OcsfOpOutcome::ExplicitSuccess
        );
        assert_eq!(
            classify_ocsf_op_outcome(None, Some(1), None, Some(204), None),
            OcsfOpOutcome::ExplicitSuccess
        );
        // Operational error without authz keywords -> OperationalError (not AuthzDenied).
        assert_eq!(
            classify_ocsf_op_outcome(Some(2), None, None, Some(503), Some("ServiceUnavailable")),
            OcsfOpOutcome::OperationalError
        );
        // Out-of-range HTTP status codes (`> u16::MAX` or `< 0`) MUST be handled identically!
        assert_eq!(
            classify_ocsf_op_outcome(Some(1), None, None, Some(70_000), None),
            OcsfOpOutcome::OperationalError
        );
        assert_eq!(
            classify_ocsf_op_outcome(Some(1), None, None, Some(-1), None),
            OcsfOpOutcome::OperationalError
        );
        // All block-like dispositions -> AuthzDenied.
        for d in [2, 3, 4, 6, 25, 26] {
            assert_eq!(
                classify_ocsf_op_outcome(Some(1), None, Some(d), Some(200), None),
                OcsfOpOutcome::AuthzDenied
            );
        }
    }

    #[test]
    fn strict_source_identity_rejects_control_chars_and_overlong_names_preventing_collisions() {
        assert_eq!(
            canonicalize_strict_source_name("aws_cloudtrail"),
            Some("aws_cloudtrail".to_string())
        );
        // Unicode uppercase source normalizes via Unicode `to_lowercase()` matching `source_scopes` 1:1!
        assert_eq!(
            canonicalize_strict_source_name("HR_ÜBER_LOGS"),
            Some("hr_über_logs".to_string())
        );
        // Leading, trailing, AND embedded control characters AND commas MUST be rejected BEFORE trim!
        assert_eq!(canonicalize_strict_source_name("aws_cloudtrail\x07"), None);
        assert_eq!(canonicalize_strict_source_name("aws\ncloudtrail"), None);
        assert_eq!(canonicalize_strict_source_name("\taws_cloudtrail"), None);
        assert_eq!(canonicalize_strict_source_name("aws_cloudtrail\n"), None);
        assert_eq!(canonicalize_strict_source_name("aws,cloudtrail"), None);
        assert_eq!(canonicalize_strict_source_name("aws_cloudtrail\r"), None);
        // Raw > 100 bytes MUST be rejected BEFORE trim (matching `source_scopes::MAX_SOURCE_TYPE_LEN = 100`)!
        let exact_100 = "s".repeat(100);
        assert_eq!(canonicalize_strict_source_name(&exact_100), Some(exact_100));
        let over_101 = format!("{} ", "s".repeat(100));
        assert_eq!(canonicalize_strict_source_name(&over_101), None);
        let prefix = "s".repeat(100);
        assert_eq!(canonicalize_strict_source_name(&format!("{prefix}_a")), None);
        assert_eq!(canonicalize_strict_source_name(&format!("{prefix}_b")), None);
        assert_eq!(canonicalize_strict_source_name(""), None);
        assert_eq!(canonicalize_strict_source_name("   "), None);

        // P2-31: Multibyte & huge operation token stays <= MAX_OP_NAME_BYTES without full alloc!
        let jp_op = "操作".repeat(100); // 200 chars, 600 UTF-8 bytes
        let norm = normalize_op_token_bounded(&jp_op);
        assert!(norm.len() <= MAX_OP_NAME_BYTES);
        assert!(!norm.is_empty());
        let huge_svc_op = format!("iam:{}", "X".repeat(100_000));
        let norm_huge = normalize_op_token_bounded(&huge_svc_op);
        assert_eq!(norm_huge.len(), MAX_OP_NAME_BYTES);
        assert!(norm_huge.bytes().all(|b| b == b'x'));
    }
}

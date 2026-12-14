// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-5432: the ClickHouse error stored on an outbox row is PostgreSQL-safe.

use super::truncate_error;

#[test]
fn stored_error_has_no_nul_or_line_breaks() {
    let stored = truncate_error("Code: 27. Cannot parse input: zz\u{0}\nFAKE\r\u{1b}x");
    assert!(crate::db::pg_text::is_pg_safe_str(&stored));
    assert!(!stored.contains('\n') && !stored.contains('\r') && !stored.contains('\u{1b}'));
    assert!(stored.starts_with("Code: 27. Cannot parse input: zz"));
}

#[test]
fn stored_error_is_capped_on_a_char_boundary() {
    let stored = truncate_error(&"é".repeat(3000));
    assert!(stored.ends_with('…'));
    assert!(stored.len() <= 2000 + '…'.len_utf8());
}

#[test]
fn outbox_dead_letter_cap_bounds_claims_and_defaults_on_legacy_json() {
    assert!(super::MAX_OUTBOX_ATTEMPTS >= 20);
    assert!(!super::is_dead_letter_attempt(0));
    assert!(!super::is_dead_letter_attempt(super::MAX_OUTBOX_ATTEMPTS - 1));
    assert!(super::is_dead_letter_attempt(super::MAX_OUTBOX_ATTEMPTS));
    assert!(
        super::CLAIM_DUE_SQL.contains("attempts < $2"),
        "security_audit_events claim_due must exclude quarantined poison rows"
    );
    assert!(
        super::RECORD_TRANSIENT_RETRY_SQL.contains("LEAST(attempts + 1, $4)"),
        "transient retries must clamp below MAX_OUTBOX_ATTEMPTS so outages never permanently halt recovery"
    );

    // Deterministic payload/schema rejections trigger isolation; transient outages do not.
    assert!(super::is_deterministic_poison_error("HTTP 400 Bad Request: invalid json"));
    assert!(super::is_deterministic_poison_error("HTTP 413 Payload Too Large"));
    assert!(super::is_deterministic_poison_error("Code: 27. CANNOT_PARSE_INPUT_ASSERTION_FAILED"));
    assert!(!super::is_deterministic_poison_error("Code: 241. MEMORY_LIMIT_EXCEEDED"));
    assert!(!super::is_deterministic_poison_error("HTTP 503 Service Unavailable"));
    assert!(!super::is_deterministic_poison_error("HTTP 429 Too Many Requests"));
    assert!(!super::is_deterministic_poison_error("connection refused timeout"));

    // Pre-existing serialized AuditOutboxStats JSON without `dead_lettered` must deserialize.
    let legacy = serde_json::json!({
        "pending": 2,
        "overdue": 1,
        "oldest_pending_age_secs": 120,
        "max_attempts": 3,
        "last_error": "timeout",
        "last_error_at": null,
        "recorded_24h": 5,
        "deferred_24h": 2
    });
    let parsed: super::AuditOutboxStats = serde_json::from_value(legacy).unwrap();
    assert_eq!(parsed.dead_lettered, 0);
}

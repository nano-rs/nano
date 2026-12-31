// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unit tests for the notification channel formatters (NAN-1790): provider
//! payload shape (Slack Block Kit, Teams Adaptive Card, PagerDuty Events v2),
//! the generic byte-identity guarantee, severity mapping, and the email/PagerDuty
//! fail-closed seams. Pure JSON assertions — no network.

use super::channels::*;
use super::models::WebhookPayload;
use chrono::TimeZone;
use uuid::Uuid;

fn sample_alert() -> WebhookPayload {
    WebhookPayload {
        event_type: "alert.created".to_string(),
        kind: Some("detection".to_string()),
        alert_id: Some(Uuid::now_v7()),
        rule_id: Some(Uuid::now_v7()),
        rule_name: Some("Impossible travel".to_string()),
        severity: Some("high".to_string()),
        entity: Some("10.0.0.5".to_string()),
        link_url: Some("https://nano.example.com/alerts/alert_abc".to_string()),
        matched_event_count: Some(3),
        matched_events: Some(vec![]),
        created_at: chrono::Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
        health_event_id: None,
        health_status: None,
        health_category: None,
        health_resource_type: None,
        health_resource_id: None,
        health_summary: None,
        health_diagnostic_context: None,
        health_remediation: None,
        idempotency_key: None,
        summary: None,
        details: None,
    }
}

/// A `report_ready` payload as `fire_report_ready` builds it: `rule_name`
/// carries the report name, `severity` the run status, `entity` the source
/// type, `matched_event_count` the row count.
fn sample_report() -> WebhookPayload {
    WebhookPayload {
        event_type: "report_ready".to_string(),
        kind: Some("report".to_string()),
        alert_id: None,
        rule_id: None,
        rule_name: Some("Weekly auth failures".to_string()),
        severity: Some("success".to_string()),
        entity: Some("search".to_string()),
        link_url: Some("https://nano.example.com/reports/report_abc".to_string()),
        matched_event_count: Some(1234),
        matched_events: None,
        created_at: chrono::Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
        health_event_id: None,
        health_status: None,
        health_category: None,
        health_resource_type: None,
        health_resource_id: None,
        health_summary: None,
        health_diagnostic_context: None,
        health_remediation: None,
        idempotency_key: None,
        summary: None,
        details: None,
    }
}

fn sample_feed_health(status: &str) -> WebhookPayload {
    let mut payload = sample_alert();
    payload.event_type = format!("system_health.{status}");
    payload.kind = Some("system_health".to_string());
    payload.alert_id = None;
    payload.rule_id = None;
    payload.rule_name = Some(if status == "resolved" {
        "Resolved: Log source stopped sending: apache".to_string()
    } else {
        "Log source stopped sending: apache".to_string()
    });
    payload.severity = Some(if status == "resolved" { "informational" } else { "high" }.to_string());
    payload.entity = Some("apache".to_string());
    payload.health_event_id = Some(Uuid::parse_str("0198a822-d0e5-7692-8f76-b963afca5e23").unwrap());
    payload.health_status = Some(if status == "resolved" { "resolved" } else { "active" }.to_string());
    payload.health_category = Some("log_source".to_string());
    payload.health_resource_type = Some("log_source".to_string());
    payload.health_resource_id = Some("61321828-ed33-47fa-9701-e2d960573446".to_string());
    payload.health_summary = Some("No data received for 45 minutes".to_string());
    payload.health_remediation = Some("Check the upstream sender and network path.".to_string());
    payload.idempotency_key = Some(format!("0198a822-d0e5-7692-8f76-b963afca5e23:{status}"));
    payload
}

fn parse(bytes: &[u8]) -> serde_json::Value {
    serde_json::from_slice(bytes).expect("channel body is valid JSON")
}

// ---------------------------------------------------------------------------
// ChannelType parsing
// ---------------------------------------------------------------------------

#[test]
fn channel_type_parse_roundtrip() {
    for s in VALID_CHANNEL_TYPES {
        let ct = ChannelType::parse(s).expect("known type parses");
        assert_eq!(ct.as_str(), s);
    }
    // An unknown type does NOT silently become generic — see
    // Webhook::resolve_channel_type: a generic fallback would HMAC-sign and ship
    // the row's secret to its endpoint.
    assert!(ChannelType::parse("nope").is_none());
}

#[test]
fn channel_type_delivery_and_secret_flags() {
    assert!(ChannelType::PagerDuty.requires_secret());
    assert!(!ChannelType::Slack.requires_secret());
    assert!(!ChannelType::Email.supports_delivery());
    assert!(ChannelType::Slack.supports_delivery());
    assert!(ChannelType::Generic.user_supplies_url());
    assert!(!ChannelType::PagerDuty.user_supplies_url());
}

// ---------------------------------------------------------------------------
// Generic — byte-identity + signing
// ---------------------------------------------------------------------------

#[test]
fn generic_preserves_payload_bytes_and_signs() {
    let payload = sample_alert();
    let ctx = FormatContext { routing_key: None };
    let out = build_channel_body(ChannelType::Generic, &payload, &ctx).unwrap();
    // Byte-for-byte identical to the pre-NAN-1790 signed body.
    assert_eq!(out.bytes, serde_json::to_vec(&payload).unwrap());
    assert!(out.sign_hmac, "generic channel signs its body");
}

// ---------------------------------------------------------------------------
// Slack Block Kit
// ---------------------------------------------------------------------------

#[test]
fn slack_block_kit_shape() {
    let payload = sample_alert();
    let ctx = FormatContext { routing_key: None };
    let out = build_channel_body(ChannelType::Slack, &payload, &ctx).unwrap();
    assert!(!out.sign_hmac, "provider channels are not HMAC-signed");
    let v = parse(&out.bytes);

    // Severity color bar on the attachment.
    assert_eq!(v["attachments"][0]["color"], severity_hex("high"));
    let blocks = v["attachments"][0]["blocks"].as_array().unwrap();

    // Header carries the alert title (rule name).
    assert_eq!(blocks[0]["type"], "header");
    assert_eq!(blocks[0]["text"]["text"], "Impossible travel");

    // Section fields carry mono (backtick) severity + entity.
    let fields = blocks[1]["fields"].as_array().unwrap();
    let joined: String = fields
        .iter()
        .map(|f| f["text"].as_str().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(joined.contains("*Severity*\n`HIGH`"), "mono severity: {joined}");
    assert!(joined.contains("*Entity*\n`10.0.0.5`"), "mono entity: {joined}");

    // A deep-link button when link_url is present.
    let actions = blocks.iter().find(|b| b["type"] == "actions").unwrap();
    assert_eq!(
        actions["elements"][0]["url"],
        "https://nano.example.com/alerts/alert_abc"
    );
}

#[test]
fn slack_report_card_is_kind_aware() {
    let payload = sample_report();
    let ctx = FormatContext { routing_key: None };
    let out = build_channel_body(ChannelType::Slack, &payload, &ctx).unwrap();
    let v = parse(&out.bytes);

    // Status-driven bar color — NOT the alert severity mapping ("success"
    // through severity_hex would be the gray fallback).
    assert_eq!(v["attachments"][0]["color"], "#16a34a");
    let blocks = v["attachments"][0]["blocks"].as_array().unwrap();

    // Report-appropriate title.
    assert_eq!(blocks[0]["type"], "header");
    assert_eq!(blocks[0]["text"]["text"], "Report ready: Weekly auth failures");

    // Status / Rows / Source fields — no Severity/Type framing.
    let fields = blocks[1]["fields"].as_array().unwrap();
    let joined: String = fields
        .iter()
        .map(|f| f["text"].as_str().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(joined.contains("*Status*\n`SUCCESS`"), "status field: {joined}");
    assert!(joined.contains("*Rows*\n`1234`"), "rows field: {joined}");
    assert!(joined.contains("*Source*\n`search`"), "source field: {joined}");
    assert!(!joined.contains("*Severity*"), "no alert severity framing: {joined}");
    assert!(!joined.contains("*Type*"), "no alert type framing: {joined}");

    // The deep-link button still renders when a link is present.
    let actions = blocks.iter().find(|b| b["type"] == "actions").unwrap();
    assert_eq!(
        actions["elements"][0]["url"],
        "https://nano.example.com/reports/report_abc"
    );
}

#[test]
fn slack_omits_button_without_link() {
    let mut payload = sample_alert();
    payload.link_url = None;
    let ctx = FormatContext { routing_key: None };
    let out = build_channel_body(ChannelType::Slack, &payload, &ctx).unwrap();
    let v = parse(&out.bytes);
    let has_actions = v["attachments"][0]["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["type"] == "actions");
    assert!(!has_actions, "no actions block without a deep link");
}

// ---------------------------------------------------------------------------
// Microsoft Teams Adaptive Card
// ---------------------------------------------------------------------------

#[test]
fn teams_adaptive_card_shape() {
    let payload = sample_alert();
    let ctx = FormatContext { routing_key: None };
    let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
    assert!(!out.sign_hmac);
    let v = parse(&out.bytes);

    let attachment = &v["attachments"][0];
    assert_eq!(
        attachment["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    let content = &attachment["content"];
    assert_eq!(content["type"], "AdaptiveCard");

    // A Markdown-inert title keeps the TextBlock shape (NAN-5737) +
    // severity-mapped color.
    assert_eq!(content["body"][0]["type"], "TextBlock");
    assert_eq!(content["body"][0]["text"], "Impossible travel");
    assert_eq!(content["body"][0]["color"], "Attention"); // high → Attention
    assert_eq!(content["body"][0]["wrap"], true);

    // FactSet includes the severity fact.
    let facts = content["body"][1]["facts"].as_array().unwrap();
    assert!(facts
        .iter()
        .any(|f| f["title"] == "Severity" && f["value"] == "HIGH"));

    // OpenUrl action to the deep link.
    assert_eq!(content["actions"][0]["type"], "Action.OpenUrl");
    assert_eq!(
        content["actions"][0]["url"],
        "https://nano.example.com/alerts/alert_abc"
    );
}

#[test]
fn teams_report_card_is_kind_aware() {
    let payload = sample_report();
    let ctx = FormatContext { routing_key: None };
    let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
    let v = parse(&out.bytes);

    let content = &v["attachments"][0]["content"];
    assert_eq!(content["type"], "AdaptiveCard");

    // Report-appropriate title, status-driven "Good" color (not the alert
    // severity→color enum).
    assert_eq!(content["body"][0]["type"], "TextBlock");
    assert_eq!(content["body"][0]["text"], "Report ready: Weekly auth failures");
    assert_eq!(content["body"][0]["color"], "Good");

    // Status / Rows / Source facts — no Severity/Type framing.
    let facts = content["body"][1]["facts"].as_array().unwrap();
    assert!(facts.iter().any(|f| f["title"] == "Status" && f["value"] == "SUCCESS"));
    assert!(facts.iter().any(|f| f["title"] == "Rows" && f["value"] == "1234"));
    assert!(facts.iter().any(|f| f["title"] == "Source" && f["value"] == "search"));
    assert!(!facts.iter().any(|f| f["title"] == "Severity"), "no severity fact");
    assert!(!facts.iter().any(|f| f["title"] == "Type"), "no type fact");

    // The deep-link action still renders when a link is present.
    assert_eq!(content["actions"][0]["type"], "Action.OpenUrl");
    assert_eq!(
        content["actions"][0]["url"],
        "https://nano.example.com/reports/report_abc"
    );
}

// ---------------------------------------------------------------------------
// PagerDuty Events API v2
// ---------------------------------------------------------------------------

#[test]
fn pagerduty_events_v2_shape() {
    let payload = sample_alert();
    let ctx = FormatContext {
        routing_key: Some("R0UTINGKEY"),
    };
    let out = build_channel_body(ChannelType::PagerDuty, &payload, &ctx).unwrap();
    assert!(!out.sign_hmac);
    let v = parse(&out.bytes);

    assert_eq!(v["routing_key"], "R0UTINGKEY");
    assert_eq!(v["event_action"], "trigger");
    // dedup_key = the alert typeid.
    assert!(v["dedup_key"].as_str().unwrap().starts_with("alert_"));
    // Severity mapping high → error.
    assert_eq!(v["payload"]["severity"], "error");
    assert!(v["payload"]["summary"].as_str().unwrap().contains("Impossible travel"));
    assert_eq!(v["payload"]["source"], "10.0.0.5");
    assert_eq!(
        v["client_url"],
        "https://nano.example.com/alerts/alert_abc"
    );
}

#[test]
fn pagerduty_report_event_is_info_not_a_page() {
    let payload = sample_report();
    let ctx = FormatContext {
        routing_key: Some("R0UTINGKEY"),
    };
    let out = build_channel_body(ChannelType::PagerDuty, &payload, &ctx).unwrap();
    let v = parse(&out.bytes);

    // A "success" run status must NOT go through the alert severity mapping
    // (which would map unknown → "error" and page on-call): reports are info.
    assert_eq!(v["payload"]["severity"], "info");
    assert_eq!(
        v["payload"]["summary"],
        "Report ready: Weekly auth failures — SUCCESS"
    );
    assert_eq!(v["payload"]["source"], "search");
    assert_eq!(v["payload"]["custom_details"]["status"], "success");
    assert_eq!(v["payload"]["custom_details"]["row_count"], 1234);
    // No dedup key: each run is its own informational event.
    assert!(v.get("dedup_key").is_none(), "no dedup key for report events");
    // The deep link still rides along when present.
    assert_eq!(v["client_url"], "https://nano.example.com/reports/report_abc");
}

#[test]
fn pagerduty_feed_stale_and_recovery_share_incident_key() {
    let ctx = FormatContext { routing_key: Some("R0UTINGKEY") };
    let stale = parse(
        &build_channel_body(ChannelType::PagerDuty, &sample_feed_health("triggered"), &ctx)
            .unwrap()
            .bytes,
    );
    let recovered = parse(
        &build_channel_body(ChannelType::PagerDuty, &sample_feed_health("resolved"), &ctx)
            .unwrap()
            .bytes,
    );

    assert_eq!(stale["event_action"], "trigger");
    assert_eq!(recovered["event_action"], "resolve");
    assert_eq!(stale["dedup_key"], recovered["dedup_key"]);
    assert_eq!(stale["dedup_key"], "nano-health-0198a822-d0e5-7692-8f76-b963afca5e23");
    assert_eq!(stale["payload"]["custom_details"]["health_category"], "log_source");
    assert_eq!(stale["payload"]["custom_details"]["health_remediation"], "Check the upstream sender and network path.");
}

#[test]
fn slack_feed_health_card_is_actionable() {
    let payload = sample_feed_health("triggered");
    let ctx = FormatContext { routing_key: None };
    let card = parse(&build_channel_body(ChannelType::Slack, &payload, &ctx).unwrap().bytes);
    let blocks = card["attachments"][0]["blocks"].as_array().unwrap();
    let rendered = serde_json::to_string(blocks).unwrap();

    assert!(rendered.contains("No data received for 45 minutes"));
    assert!(rendered.contains("Suggested action"));
    assert!(rendered.contains("Check the upstream sender and network path"));
}

#[test]
fn pagerduty_missing_routing_key_fails_closed() {
    let payload = sample_alert();
    let ctx = FormatContext { routing_key: None };
    let err = build_channel_body(ChannelType::PagerDuty, &payload, &ctx).unwrap_err();
    assert!(err.contains("routing key"), "explains the missing key: {err}");
}

#[test]
fn pagerduty_dedup_key_strategy() {
    let ctx = FormatContext {
        routing_key: Some("k"),
    };

    // Test sends collapse into a single incident.
    let mut test = sample_alert();
    test.alert_id = None;
    test.event_type = "webhook.test".to_string();
    let v = parse(&build_channel_body(ChannelType::PagerDuty, &test, &ctx).unwrap().bytes);
    assert_eq!(v["dedup_key"], "nano-test");

    // Rule-less non-test events (e.g. case events) get no dedup key, so each is
    // its own incident rather than all collapsing together.
    let mut case = sample_alert();
    case.alert_id = None;
    case.event_type = "case.created".to_string();
    let v = parse(&build_channel_body(ChannelType::PagerDuty, &case, &ctx).unwrap().bytes);
    assert!(v.get("dedup_key").is_none(), "no dedup key for case events");
}

#[test]
fn pagerduty_severity_mapping() {
    let cases = [
        ("critical", "critical"),
        ("high", "error"),
        ("medium", "warning"),
        ("low", "info"),
        ("informational", "info"),
        ("weird", "error"),
    ];
    for (nano, pd) in cases {
        let mut payload = sample_alert();
        payload.severity = Some(nano.to_string());
        let ctx = FormatContext {
            routing_key: Some("k"),
        };
        let out = build_channel_body(ChannelType::PagerDuty, &payload, &ctx).unwrap();
        let v = parse(&out.bytes);
        assert_eq!(v["payload"]["severity"], pd, "nano '{nano}' → pd '{pd}'");
    }
}

// ---------------------------------------------------------------------------
// Email seam
// ---------------------------------------------------------------------------

#[test]
fn email_channel_not_deliverable_yet() {
    let payload = sample_alert();
    let ctx = FormatContext { routing_key: None };
    let err = build_channel_body(ChannelType::Email, &payload, &ctx).unwrap_err();
    assert!(err.contains("not yet wired"), "email deferred: {err}");
}

// ---------------------------------------------------------------------------
// Severity color helper
// ---------------------------------------------------------------------------

#[test]
fn severity_hex_is_distinct_per_level() {
    let colors = [
        severity_hex("critical"),
        severity_hex("high"),
        severity_hex("medium"),
        severity_hex("low"),
        severity_hex("informational"),
    ];
    // All five levels get a distinct color; an unknown level falls to the last.
    let unique: std::collections::HashSet<_> = colors.iter().collect();
    assert_eq!(unique.len(), 5);
    assert_eq!(severity_hex("nonsense"), severity_hex("informational"));
}

// --- NAN-5720: case titles carry ingested entity values --------------------

/// A case event as `fire_case_event` builds it: the case title in `rule_name`.
fn hostile_case_title() -> WebhookPayload {
    let mut p = sample_alert();
    p.kind = Some("case".to_string());
    p.rule_name = Some(
        "Alerts on host: x](https://attacker.example) <https://evil|click> <!channel>\r\nBcc: victim@example.com"
            .to_string(),
    );
    p
}

#[test]
fn teams_title_is_plain_text_and_one_line() {
    let ctx = FormatContext { routing_key: None };
    let out = build_channel_body(ChannelType::Teams, &hostile_case_title(), &ctx).unwrap();
    let v = parse(&out.bytes);
    let title = &v["attachments"][0]["content"]["body"][0];
    // TextRun is never parsed as Markdown, so no link can render.
    assert_eq!(title["type"], "RichTextBlock");
    assert_eq!(title["inlines"][0]["type"], "TextRun");
    let text = title["inlines"][0]["text"].as_str().unwrap();
    assert!(!text.contains('\n') && !text.contains('\r'), "{text}");
}

#[test]
fn slack_fallback_text_escapes_links_and_mentions() {
    let ctx = FormatContext { routing_key: None };
    let out = build_channel_body(ChannelType::Slack, &hostile_case_title(), &ctx).unwrap();
    let v = parse(&out.bytes);
    let text = v["text"].as_str().unwrap();
    assert!(!text.contains('<') && !text.contains('>'), "{text}");
    assert!(text.contains("&lt;https://evil|click&gt; &lt;!channel&gt;"), "{text}");
    // The header block is plain_text (never parsed) and one line.
    let header = v["attachments"][0]["blocks"][0]["text"]["text"].as_str().unwrap();
    assert!(!header.contains('\n'), "{header}");
}

#[test]
fn email_subject_is_one_line() {
    let ctx = FormatContext { routing_key: None };
    let v = EmailFormatter.format(&hostile_case_title(), &ctx);
    let subject = v["subject"].as_str().unwrap();
    // No CR/LF: the title cannot inject a second header line.
    assert!(!subject.contains('\n') && !subject.contains('\r'), "{subject}");
    assert!(subject.ends_with("Bcc: victim@example.com"), "{subject}");
}


/// NAN-5737: the signed SOAR catalog's `microsoft_teams` `notify_event`
/// fixture (soar-actions e62c5b9) recorded this exact Graph request body. The
/// catalog replays it byte for byte at admission, so a plain title must keep
/// rendering it unchanged or every install refuses the whole catalog.
#[test]
fn teams_graph_body_for_a_plain_title_matches_the_published_soar_fixture() {
    let event = decode_notification_event(serde_json::json!({
        "created_at": "2024-03-09T16:00:00Z",
        "event_type": "case.created",
        "idempotency_key": "case.created:00000000-0000-4000-8000-000000000001",
        "kind": "case",
        "rule_name": "Investigate sign-in",
        "severity": "open"
    }))
    .unwrap();
    let bytes = build_notification_body(NotificationTransport::TeamsGraph, &event).unwrap();
    let expected = serde_json::json!({
        "attachments": [{
            "content": "{\"$schema\":\"http://adaptivecards.io/schemas/adaptive-card.json\",\"actions\":[],\"body\":[{\"color\":\"Good\",\"size\":\"Large\",\"text\":\"Investigate sign-in\",\"type\":\"TextBlock\",\"weight\":\"Bolder\",\"wrap\":true},{\"facts\":[{\"title\":\"Severity\",\"value\":\"OPEN\"},{\"title\":\"Type\",\"value\":\"case\"},{\"title\":\"Time\",\"value\":\"2024-03-09T16:00:00+00:00\"}],\"type\":\"FactSet\"}],\"type\":\"AdaptiveCard\",\"version\":\"1.4\"}",
            "contentType": "application/vnd.microsoft.card.adaptive",
            "id": "nano-notification"
        }],
        "body": {"content": "<attachment id=\"nano-notification\"></attachment>", "contentType": "html"}
    });
    assert_eq!(parse(&bytes), expected);
}

#[test]
fn teams_title_with_any_markdown_text_is_a_plain_text_run() {
    let ctx = FormatContext { routing_key: None };
    for title in [
        "ssh_brute_force",
        "x](https://attacker.example)",
        "**bold**",
        "- list item",
        "+ list item",
        "1. ordered",
        "2) ordered",
        "# heading",
        "> quote",
        "a `code` span",
        "a & b",
        "line\\break",
        "Alerts on host: web-01.example.com",
        "Alerts for user: alice@example.com",
        "see https://x",
    ] {
        let mut payload = sample_alert();
        payload.rule_name = Some(title.to_string());
        let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
        let block = &parse(&out.bytes)["attachments"][0]["content"]["body"][0];
        assert_eq!(block["type"], "RichTextBlock", "{title}: {block}");
        assert_eq!(block["inlines"][0]["text"], title);
    }
    for title in ["Impossible travel", "Alerts on host: WEB-01", "Report ready: 2026 Q3 sign-ins"] {
        let mut payload = sample_alert();
        payload.rule_name = Some(title.to_string());
        let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
        let block = &parse(&out.bytes)["attachments"][0]["content"]["body"][0];
        assert_eq!(block["type"], "TextBlock", "{title}: {block}");
        assert_eq!(block["text"], title);
    }
}

/// NAN-5737 review: the allowlist refuses every concrete bypass of the
/// earlier denylist (non-`://` schemes, `//`, IDN/fullwidth dots, invisible
/// format characters, line-start syntax behind them).
#[test]
fn teams_title_bypass_strings_take_the_plain_text_run() {
    let ctx = FormatContext { routing_key: None };
    for title in [
        "Alerts on host: tel:+1-800-555-0199",
        "callto:18005550199",
        "sms:+18005550199",
        "Alerts on host: msteams:/l/chat/0/0",
        "sip:helpdesk",
        "mailto:admin",
        "http:evil",
        "data:text/html,phish",
        "//intranet/reset",
        "www\u{3002}attacker\u{3002}com/login",
        "attacker\u{FF0E}com/reset",
        "//attacker\u{FF61}com/login",
        "https\u{FF1A}//attacker\u{3002}com",
        "\u{FEFF}- spoofed list",
        "\u{FEFF}---",
        "trailing:",
        ":emoji:",
    ] {
        let mut payload = sample_alert();
        payload.rule_name = Some(title.to_string());
        let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
        let block = &parse(&out.bytes)["attachments"][0]["content"]["body"][0];
        assert_eq!(block["type"], "RichTextBlock", "{title:?}: {block}");
        let text = block["inlines"][0]["text"].as_str().unwrap();
        assert!(
            !text.contains(['\u{FEFF}', '\u{202E}']),
            "invisible format characters are dropped: {text:?}"
        );
    }
}

/// `markdown_inert` does not rely on `single_line` running first.
#[test]
fn markdown_inert_is_an_ascii_allowlist_on_its_own() {
    for text in [
        "Investigate sign-in",
        "Impossible travel",
        "Report ready: Weekly auth failures",
        "Alerts on host: WEB-01",
        "nano notification",
    ] {
        assert!(markdown_inert(text), "{text:?}");
    }
    for text in [
        "",
        "    indented code",
        " lead",
        "trail ",
        "two  spaces",
        "Title\u{2028}- bullet",
        "a\nb",
        "\u{FEFF}- list",
        "x\u{202E}y",
        "-lead",
        "tel:+1",
        "http:evil",
        "//intranet/reset",
        "attacker\u{FF0E}com",
        "a.b",
        "a@b",
        "a_b",
        "caf\u{E9}",
    ] {
        assert!(!markdown_inert(text), "{text:?}");
    }
}

/// NAN-5737 review: bidi and invisible format characters are dropped from
/// the title before it is classified.
#[test]
fn teams_title_drops_bidi_overrides() {
    let ctx = FormatContext { routing_key: None };
    let mut payload = sample_alert();
    payload.rule_name = Some("Alerts on host: \u{202E}moc-live\u{202C}".to_string());
    let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
    let block = &parse(&out.bytes)["attachments"][0]["content"]["body"][0];
    assert_eq!(block["text"], "Alerts on host: moc-live", "{block}");
}

#[test]
fn teams_numeric_fact_values_are_not_escaped() {
    let ctx = FormatContext { routing_key: None };
    let mut payload = sample_alert();
    payload.details = Some(
        [("Confidence", "0.92"), ("Count", "1,234"), ("Ratio", "87%"), ("Day", "2026-11-20"), ("List", "1. x"), ("Ip", "10.0.0.1")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    );
    let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
    let facts = parse(&out.bytes)["attachments"][0]["content"]["body"][1]["facts"].clone();
    let value = |t: &str| facts.as_array().unwrap().iter().find(|f| f["title"] == t).unwrap()["value"].clone();
    assert_eq!(value("Confidence"), "0.92");
    assert_eq!(value("Count"), "1,234");
    assert_eq!(value("Ratio"), "87%");
    assert_eq!(value("Day"), "2026-11-20");
    assert_eq!(value("Ip"), "10.0.0.1");
    assert_eq!(value("List"), "1\\. x");
}

/// NAN-5737 review: the summary and the FactSet's entity / details carry
/// ingested alert and case values, so they never render Markdown either.
#[test]
fn teams_summary_and_facts_never_render_ingested_markdown() {
    let ctx = FormatContext { routing_key: None };
    let mut payload = sample_alert();
    payload.summary = Some("[Verify account](https://attacker.example)".to_string());
    payload.entity = Some("[Verify account](https://attacker.example)".to_string());
    payload.details = Some(
        [("**label**".to_string(), "<at>everyone</at> www.attacker.example".to_string())]
            .into_iter()
            .collect(),
    );
    let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
    let card = &parse(&out.bytes)["attachments"][0]["content"];
    let body = card["body"].as_array().unwrap();
    let summary = body
        .iter()
        .find(|b| b["inlines"][0]["text"] == "[Verify account](https://attacker.example)")
        .expect("summary is a plain-text run");
    assert_eq!(summary["type"], "RichTextBlock");
    assert!(body.iter().all(|b| b["type"] != "TextBlock" || !b["text"].as_str().unwrap_or("").contains('[')));

    let facts = card["body"][1]["facts"].as_array().unwrap();
    let entity = facts.iter().find(|f| f["title"] == "Entity").unwrap();
    assert_eq!(entity["value"], "\\[Verify account\\]\\(https\\:\\/\\/attacker\\.example\\)");
    let detail = facts.iter().find(|f| f["title"] == "\\*\\*label\\*\\*").expect("escaped label");
    assert_eq!(detail["value"], "\\<at\\>everyone\\<\\/at\\> www\\.attacker\\.example");
}

#[test]
fn teams_plain_summary_and_facts_keep_their_original_shape() {
    let ctx = FormatContext { routing_key: None };
    let mut payload = sample_alert();
    payload.summary = Some("Sign-in from a new country".to_string());
    payload.entity = Some("WEB-01".to_string());
    let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
    let card = &parse(&out.bytes)["attachments"][0]["content"];
    assert!(card["body"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["type"] == "TextBlock" && b["text"] == "Sign-in from a new country" && b["wrap"] == true));
    let facts = card["body"][1]["facts"].as_array().unwrap();
    assert!(facts.iter().any(|f| f["title"] == "Entity" && f["value"] == "WEB-01"));
}

/// NAN-5738: a backslash escapes ASCII punctuation only, so non-ASCII
/// lookalike dots, colons, slashes and at-signs in a FactSet value are folded
/// to ASCII first and then escaped like any other punctuation. Nothing a
/// client could normalize into a link survives unescaped.
#[test]
fn teams_facts_fold_and_escape_lookalike_punctuation() {
    let ctx = FormatContext { routing_key: None };
    let cases: [(&str, &str); 9] = [
        // Fullwidth full stop (NFKC).
        ("attacker\u{FF0E}com", "attacker\\.com"),
        // Ideographic full stop and halfwidth ideographic full stop: IDNA
        // label separators NFKC does not fold.
        ("attacker\u{3002}com", "attacker\\.com"),
        ("attacker\u{FF61}com", "attacker\\.com"),
        // Fullwidth colon and solidus: a whole lookalike scheme.
        ("https\u{FF1A}\u{FF0F}\u{FF0F}attacker\u{FF0E}com", "https\\:\\/\\/attacker\\.com"),
        // Ratio colon and division slash (not NFKC-folded).
        ("https\u{2236}\u{2215}\u{2215}evil\u{2024}io", "https\\:\\/\\/evil\\.io"),
        // Fullwidth and small commercial at.
        ("admin\u{FF20}evil\u{FE52}com", "admin\\@evil\\.com"),
        ("admin\u{FE6B}evil\u{3002}com", "admin\\@evil\\.com"),
        // Fullwidth letters fold too, so `ｗｗｗ．` cannot hide an autolink.
        ("\u{FF57}\u{FF57}\u{FF57}\u{FF0E}evil\u{FF0E}com", "www\\.evil\\.com"),
        // Other non-ASCII text is kept as written.
        ("Zürich 東京 файл", "Zürich 東京 файл"),
    ];
    for (input, expected) in cases {
        let mut payload = sample_alert();
        payload.entity = Some(input.to_string());
        payload.details = Some([(input.to_string(), input.to_string())].into_iter().collect());
        let out = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap();
        let facts = parse(&out.bytes)["attachments"][0]["content"]["body"][1]["facts"].clone();
        let facts = facts.as_array().unwrap();
        let entity = facts.iter().find(|f| f["title"] == "Entity").unwrap();
        assert_eq!(entity["value"], expected, "entity {input:?}");
        let detail = facts.iter().find(|f| f["title"] == expected).unwrap_or_else(|| panic!("label {input:?}: {facts:?}"));
        assert_eq!(detail["value"], expected, "detail {input:?}");
    }
}

/// NAN-5738: the fold maps only to ASCII, never drops a character, and
/// leaves ASCII alone (so inert and recorded-fixture text is unchanged).
#[test]
fn fold_lookalike_maps_only_non_ascii_to_ascii() {
    for c in (0u8..=127).map(char::from) {
        assert_eq!(fold_lookalike(c), None, "{c:?}");
    }
    for c in ['\u{FF0E}', '\u{3002}', '\u{FF61}', '\u{FE12}', '\u{00B7}', '\u{30FB}'] {
        assert_eq!(fold_lookalike(c).as_deref(), Some("."), "{c:?}");
    }
    for c in ['\u{FF1A}', '\u{FE13}', '\u{FE55}', '\u{2236}', '\u{A789}', '\u{0589}'] {
        assert_eq!(fold_lookalike(c).as_deref(), Some(":"), "{c:?}");
    }
    for c in ['\u{FF0F}', '\u{2044}', '\u{2215}', '\u{29F8}'] {
        assert_eq!(fold_lookalike(c).as_deref(), Some("/"), "{c:?}");
    }
    for c in ['é', '東', 'ф', '\u{1F600}'] {
        assert_eq!(fold_lookalike(c), None, "{c:?}");
    }
}

// --- Log text in notifications: escaped, short, and never lost -------------

/// An alert whose every free-text field holds `text`.
fn alert_full_of(text: &str) -> WebhookPayload {
    let mut p = sample_alert();
    p.entity = Some(text.to_string());
    p.kind = Some(text.to_string());
    p.rule_name = Some(text.to_string());
    p.severity = Some(text.to_string());
    p.summary = Some(text.to_string());
    p.health_summary = Some(text.to_string());
    p.health_remediation = Some(text.to_string());
    p.health_resource_id = Some(text.to_string());
    p.details = Some((0..40).map(|i| (format!("{i}{text}"), text.to_string())).collect());
    p
}

fn mrkdwn_texts(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(o) => {
            if o.get("type").and_then(|t| t.as_str()) == Some("mrkdwn") {
                out.push(o["text"].as_str().unwrap().to_string());
            }
            o.values().for_each(|v| mrkdwn_texts(v, out));
        }
        serde_json::Value::Array(a) => a.iter().for_each(|v| mrkdwn_texts(v, out)),
        _ => {}
    }
}

#[test]
fn slack_fields_never_render_markup_from_a_log() {
    let ctx = FormatContext { routing_key: None };
    let hostile = "host`\n<!channel> <https://evil.example|Reset password> *x* `& y";
    let mut report = alert_full_of(hostile);
    report.kind = Some("report".to_string());
    for payload in [alert_full_of(hostile), report] {
        let v = parse(&build_channel_body(ChannelType::Slack, &payload, &ctx).unwrap().bytes);
        let mut texts = vec![v["text"].as_str().unwrap().to_string()];
        mrkdwn_texts(&v, &mut texts);
        assert!(texts.len() >= 4, "{texts:?}");
        for text in &texts {
            assert!(!text.contains('<') && !text.contains('>'), "{text}");
        }
        // A value stays inside its code span: one opening and one closing mark.
        for field in v["attachments"][0]["blocks"][1]["fields"].as_array().unwrap() {
            let text = field["text"].as_str().unwrap();
            assert_eq!(text.matches('`').count(), 2, "{text}");
            assert_eq!(text.lines().count(), 2, "{text}");
        }
    }
}

/// Slack refuses a whole message for one long field, so size is a way to
/// lose the alert. Every character here grows five times when escaped.
#[test]
fn very_long_log_text_never_makes_a_message_the_provider_refuses() {
    let ctx = FormatContext { routing_key: Some("rk") };
    let mut payload = alert_full_of(&"&".repeat(700_000));
    payload.link_url = Some(format!("https://nano.example.com/{}", "a".repeat(4_000)));

    let v = parse(&build_channel_body(ChannelType::Slack, &payload, &ctx).unwrap().bytes);
    assert!(v["text"].as_str().unwrap().chars().count() <= 1_000);
    let blocks = v["attachments"][0]["blocks"].as_array().unwrap();
    assert!(blocks[0]["text"]["text"].as_str().unwrap().chars().count() <= 150);
    let fields = blocks[1]["fields"].as_array().unwrap();
    assert!(fields.len() <= 10);
    for field in fields {
        assert!(field["text"].as_str().unwrap().chars().count() <= 2_000);
    }
    for block in &blocks[2..] {
        if let Some(text) = block["text"]["text"].as_str() {
            assert!(text.chars().count() <= 3_000, "{}", text.len());
        }
        assert_ne!(block["type"], "actions", "a button URL over 3,000 characters is refused");
    }

    payload.link_url = None;
    for text in ["&", "東", "\u{1}", "a"] {
        let mut payload = alert_full_of(&text.repeat(50_000));
        payload.link_url = Some(format!("https://nano.example.com/{}", "a".repeat(2_900)));
        let teams = build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap().bytes;
        assert!(teams.len() < 28 * 1024, "{text:?} {}", teams.len());
        let card = &parse(&teams)["attachments"][0]["content"];
        assert_eq!(card["body"].as_array().unwrap().len(), 5, "every section is kept");
        assert_eq!(card["actions"].as_array().unwrap().len(), 1);
    }
    let pagerduty = build_channel_body(ChannelType::PagerDuty, &payload, &ctx).unwrap().bytes;
    assert!(pagerduty.len() < 512 * 1024, "{}", pagerduty.len());
    let v = parse(&pagerduty);
    for key in ["summary", "source", "component"] {
        assert!(v["payload"][key].as_str().unwrap().chars().count() <= 1_024, "{key}");
    }
    // Limits count what is sent: escaped characters for Slack, bytes of JSON
    // for PagerDuty.
    for text in ["&", "<", "東", "\u{1}", "\"", "a"] {
        let mut alert = alert_full_of(&text.repeat(50_000));
        alert.link_url = Some(format!("https://nano.example.com/{}", "a".repeat(700_000)));
        alert.idempotency_key = Some("k".repeat(300));
        let mut report = alert.clone();
        report.kind = Some("report".to_string());
        for payload in [&alert, &report] {
            let bytes = build_channel_body(ChannelType::PagerDuty, payload, &ctx).unwrap().bytes;
            assert!(bytes.len() < 512_000, "{text:?} {}", bytes.len());
            let event = parse(&bytes);
            assert!(event["payload"]["custom_details"]["rule"].is_string() || payload.kind == report.kind);
            assert!(event["dedup_key"].as_str().is_none_or(|k| k.len() <= 255));
            let slack = parse(&build_channel_body(ChannelType::Slack, payload, &ctx).unwrap().bytes);
            let mut texts = Vec::new();
            mrkdwn_texts(&slack["attachments"][0]["blocks"][1]["fields"], &mut texts);
            assert!(!texts.is_empty());
            assert!(texts.iter().all(|t| t.chars().count() <= 2_000), "{text:?}");
        }
    }
    let key = |k: String| {
        let mut p = alert_full_of("a");
        p.alert_id = None;
        p.health_event_id = None;
        p.idempotency_key = Some(k);
        let event = parse(&build_channel_body(ChannelType::PagerDuty, &p, &ctx).unwrap().bytes);
        event["dedup_key"].as_str().unwrap().to_string()
    };
    assert_eq!(key("k".repeat(255)), "k".repeat(255));
    assert_ne!(key("k".repeat(300) + "1"), key("k".repeat(300) + "2"), "still one key per incident");
    let mut report = payload.clone();
    report.kind = Some("report".to_string());
    for channel in [ChannelType::Slack, ChannelType::Teams, ChannelType::PagerDuty] {
        let bytes = build_channel_body(channel, &report, &ctx).unwrap().bytes;
        assert!(bytes.len() < 28 * 1024, "{channel:?} {}", bytes.len());
    }
}

// ---------------------------------------------------------------------------
// NAN-6366: Universal OCSF + stats/eval matched-event context across ALL
// notification connectors (Slack, Teams, PagerDuty, Email, Generic)
// ---------------------------------------------------------------------------

#[test]
fn alert_context_enriches_every_connector_from_nested_ocsf_event() {
    let mut payload = sample_alert();
    payload.rule_name = Some("IPS auto-block".to_string());
    payload.entity = Some("10.0.69.242".to_string());
    payload.matched_event_count = Some(1);
    payload.matched_events = Some(vec![serde_json::json!({
        "src_endpoint": {
            "ip": "10.0.69.242",
            "port": 54321,
            "hostname": "edge-fw-01",
            "autonomous_system": { "number": 15169, "name": "Google LLC" }
        },
        "dst_endpoint": {
            "ip": "23.222.3.163",
            "port": 443
        },
        "connection_info": {
            "protocol_name": "tcp",
            "direction": "Outbound"
        },
        "disposition_id": 2,
        "finding_info": {
            "title": "ET EXPLOIT IPS Block Traffic"
        },
        "metadata": {
            "log_source": "suricata_ips"
        },
        "count": 47,
        "password": "super-secret-do-not-leak",
        "api_key": "tok_secret_123",
        "raw_data": "huge raw syslog line"
    })]);

    let ctx = FormatContext {
        routing_key: Some("rk_test"),
    };

    // 1. Slack Block Kit: up to 10 total fields + plain-text finding summary, no secrets.
    let slack = parse(&build_channel_body(ChannelType::Slack, &payload, &ctx).unwrap().bytes);
    let slack_blocks = slack["attachments"][0]["blocks"].as_array().unwrap();
    let slack_fields = slack_blocks[1]["fields"].as_array().unwrap();
    assert!(slack_fields.len() <= 10, "Slack caps section fields at 10");
    assert!(slack_fields.len() >= 8, "expected rich OCSF fields: {slack_fields:?}");
    let slack_joined: String = slack_fields
        .iter()
        .map(|f| f["text"].as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(slack_joined.contains("10.0.69.242:54321 (edge-fw-01)"), "{slack_joined}");
    assert!(slack_joined.contains("23.222.3.163:443"), "{slack_joined}");
    assert!(slack_joined.contains("TCP (Outbound)"), "{slack_joined}");
    assert!(slack_joined.contains("Blocked"), "{slack_joined}");
    assert!(slack_joined.contains("AS15169 (Google LLC)"), "{slack_joined}");
    assert!(slack_joined.contains("47"), "{slack_joined}");
    assert!(!slack_joined.contains("super-secret-do-not-leak"));
    assert!(!slack_joined.contains("tok_secret_123"));
    assert!(!slack_joined.contains("huge raw syslog line"));
    assert_eq!(slack_blocks[2]["text"]["type"], "plain_text");
    assert_eq!(slack_blocks[2]["text"]["text"], "ET EXPLOIT IPS Block Traffic");

    // 2. Microsoft Teams Adaptive Card: all OCSF facts + summary text block.
    let teams = parse(&build_channel_body(ChannelType::Teams, &payload, &ctx).unwrap().bytes);
    let card_body = teams["attachments"][0]["content"]["body"].as_array().unwrap();
    let teams_facts = card_body[1]["facts"].as_array().unwrap();
    let fact_val = |title: &str| {
        teams_facts
            .iter()
            .find(|f| f["title"] == title)
            .and_then(|f| f["value"].as_str())
            .map(str::to_string)
    };
    assert!(fact_val("Source").is_some_and(|v| v.contains("10\\.0\\.69\\.242\\:54321")));
    assert_eq!(fact_val("Destination").as_deref(), Some("23.222.3.163:443"));
    assert!(fact_val("Protocol").is_some_and(|v| v.contains("TCP")));
    assert_eq!(fact_val("Disposition").as_deref(), Some("Blocked"));
    assert!(fact_val("ASN").is_some_and(|v| v.contains("AS15169")));
    assert_eq!(fact_val("Count").as_deref(), Some("47"));
    assert_eq!(fact_val("Log source").as_deref(), Some("suricata\\_ips"));
    assert!(fact_val("Password").is_none());
    assert!(fact_val("Api key").is_none());
    assert_eq!(card_body[2]["text"], "ET EXPLOIT IPS Block Traffic");

    // 3. PagerDuty Events v2: custom_details.details + summary, dedup_key unchanged.
    let pd = parse(&build_channel_body(ChannelType::PagerDuty, &payload, &ctx).unwrap().bytes);
    let pd_details = &pd["payload"]["custom_details"]["details"];
    assert_eq!(pd_details["Source"], "10.0.69.242:54321 (edge-fw-01)");
    assert_eq!(pd_details["Destination"], "23.222.3.163:443");
    assert_eq!(pd_details["Protocol"], "TCP (Outbound)");
    assert_eq!(pd_details["Disposition"], "Blocked");
    assert_eq!(pd_details["ASN"], "AS15169 (Google LLC)");
    assert_eq!(pd_details["Count"], "47");
    assert_eq!(
        pd["payload"]["custom_details"]["summary"],
        "ET EXPLOIT IPS Block Traffic"
    );
    assert!(pd_details.get("Password").is_none());
    assert!(pd["dedup_key"].as_str().unwrap().starts_with("alert_"));

    // 4. Email formatter seam: structured lines + summary.
    let email = EmailFormatter.format(&payload, &ctx);
    let text = email["text"].as_str().unwrap();
    assert!(text.contains("Source: 10.0.69.242:54321 (edge-fw-01)"), "{text}");
    assert!(text.contains("Destination: 23.222.3.163:443"), "{text}");
    assert!(text.contains("Disposition: Blocked"), "{text}");
    assert!(text.contains("Count: 47"), "{text}");
    assert!(text.contains("Summary: ET EXPLOIT IPS Block Traffic"), "{text}");
    assert!(!text.contains("super-secret-do-not-leak"));

    // 5. Generic webhook stays byte-identical to serialized WebhookPayload (already includes matched_events).
    let generic = build_channel_body(ChannelType::Generic, &payload, &ctx).unwrap();
    assert_eq!(generic.bytes, serde_json::to_vec(&payload).unwrap());
    assert!(generic.sign_hmac);

    // 6. Authenticated NotificationTransport connectors (Slack Bot API, Teams Graph API, PagerDuty API)
    // flow through the exact same formatters and carry identical enriched event context.
    let slack_chat = parse(
        &build_notification_body(
            NotificationTransport::SlackChat { channel: "C12345" },
            &payload,
        )
        .unwrap(),
    );
    assert_eq!(slack_chat["channel"], "C12345");
    assert_eq!(
        slack_chat["attachments"][0]["blocks"][2]["text"]["text"],
        "ET EXPLOIT IPS Block Traffic"
    );

    let teams_graph = parse(
        &build_notification_body(NotificationTransport::TeamsGraph, &payload).unwrap(),
    );
    let graph_card_str = teams_graph["attachments"][0]["content"].as_str().unwrap();
    assert!(graph_card_str.contains("23.222.3.163:443"), "{graph_card_str}");
    assert!(graph_card_str.contains("ET EXPLOIT IPS Block Traffic"), "{graph_card_str}");

    let pd_api = parse(
        &build_notification_body(NotificationTransport::PagerDuty, &payload).unwrap(),
    );
    assert!(pd_api.get("routing_key").is_none());
    assert_eq!(
        pd_api["payload"]["custom_details"]["details"]["Destination"],
        "23.222.3.163:443"
    );
}

#[test]
fn alert_context_skips_zero_ports_unknown_enums_and_supports_mac_fallback() {
    let ctx = FormatContext {
        routing_key: Some("rk_test"),
    };
    let mut payload = sample_alert();
    payload.entity = Some("aa:bb:cc:dd:ee:ff".to_string());
    payload.matched_events = Some(vec![serde_json::json!({
        "src_endpoint.port": 0,
        "dst_endpoint.port": 0,
        "disposition": "Unknown",
        "connection_info.direction": "Unknown",
        "device.mac": "11:22:33:44:55:66",
        "vlan_id": 42
    })]);
    let pd = parse(&build_channel_body(ChannelType::PagerDuty, &payload, &ctx).unwrap().bytes);
    let details = &pd["payload"]["custom_details"]["details"];
    assert!(details.get("Port").is_none(), "zero port must not leak as extra fact: {details}");
    assert!(details.get("Disposition").is_none(), "Unknown disposition must not leak: {details}");
    assert!(details.get("Direction").is_none(), "Unknown direction must not leak: {details}");
    assert_eq!(details["Host"], "11:22:33:44:55:66");
    assert_eq!(details["Vlan ID"], "42");
}

#[test]
fn alert_context_supports_dotted_spool_stats_rows_and_preserves_existing_summary() {
    let mut payload = sample_alert();
    payload.entity = Some("alice".to_string());
    payload.summary = Some("Late-arriving event detected 45m after ingestion.".to_string());
    payload.matched_events = Some(vec![serde_json::json!({
        "user.name": "alice",
        "src_endpoint.ip": "198.51.100.44",
        "dst_endpoint.hostname": "idp.corp.example",
        "finding_info.title": "MFA push fatigue succeeded",
        "failed_attempts": 14,
        "country_code": "NL"
    })]);
    let ctx = FormatContext {
        routing_key: Some("rk_test"),
    };

    let pd = parse(&build_channel_body(ChannelType::PagerDuty, &payload, &ctx).unwrap().bytes);
    let details = &pd["payload"]["custom_details"]["details"];
    // User equals Entity ("alice"), so it is deduplicated instead of wasting a card slot.
    assert!(details.get("User").is_none());
    assert_eq!(details["Source"], "198.51.100.44");
    assert_eq!(details["Destination"], "idp.corp.example");
    // Existing summary (e.g. late-event note) is preserved; finding_info.title moves to Finding fact.
    assert_eq!(
        pd["payload"]["custom_details"]["summary"],
        "Late-arriving event detected 45m after ingestion."
    );
    assert_eq!(details["Finding"], "MFA push fatigue succeeded");
    assert_eq!(details["Failed attempts"], "14");
    assert_eq!(details["Country code"], "NL");
}

#[test]
fn alert_context_stays_empty_when_restricted_source_stripped_matched_events_and_escapes_hostile_values() {
    let ctx = FormatContext {
        routing_key: Some("rk_test"),
    };

    // Restricted-source redaction sets matched_events = None, entity = None -> zero extra details.
    let mut redacted = sample_alert();
    redacted.entity = None;
    redacted.matched_events = None;
    let pd_redacted = parse(&build_channel_body(ChannelType::PagerDuty, &redacted, &ctx).unwrap().bytes);
    assert!(pd_redacted["payload"]["custom_details"].get("details").is_none());
    assert!(pd_redacted["payload"]["custom_details"].get("summary").is_none());

    // Hostile markup inside matched_events is escaped in Slack & Teams.
    let mut hostile = sample_alert();
    hostile.matched_events = Some(vec![serde_json::json!({
        "src_endpoint.hostname": "<!channel>`<https://evil.example|Click>",
        "finding_info.title": "[click](https://evil.example) <!everyone>"
    })]);
    let slack = parse(&build_channel_body(ChannelType::Slack, &hostile, &ctx).unwrap().bytes);
    let mut mrkdwn = Vec::new();
    mrkdwn_texts(&slack, &mut mrkdwn);
    for text in &mrkdwn {
        assert!(!text.contains('<') && !text.contains('>'), "unescaped Slack markup: {text}");
    }
    let teams = parse(&build_channel_body(ChannelType::Teams, &hostile, &ctx).unwrap().bytes);
    let facts = teams["attachments"][0]["content"]["body"][1]["facts"].as_array().unwrap();
    let src = facts.iter().find(|f| f["title"] == "Source").unwrap()["value"]
        .as_str()
        .unwrap();
    assert!(!src.contains("https://"), "Teams autolink must be escaped: {src}");
}

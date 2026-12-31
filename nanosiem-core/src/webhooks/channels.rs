// SPDX-License-Identifier: AGPL-3.0-or-later

//! Notification channel types and provider payload formatters (NAN-1790).
//!
//! A notification **channel** is a webhook row with a `channel_type`: the same
//! delivery spine (SSRF-pinned client, retries, delivery log, encrypted secret)
//! carries a provider-specific body produced by a [`ChannelFormatter`]. The
//! canonical event is the existing [`WebhookPayload`]; each formatter renders it
//! into the shape its receiver expects (Slack Block Kit, Teams Adaptive Card,
//! PagerDuty Events v2). The generic channel keeps posting the raw, HMAC-signed
//! `WebhookPayload` JSON unchanged, so existing webhooks are byte-identical.

use serde_json::{json, Value};

use super::models::WebhookPayload;
use crate::typeid;

/// PagerDuty Events API v2 enqueue endpoint. Fixed public host; the per-channel
/// secret carries the routing key, not the URL.
pub const PAGERDUTY_EVENTS_URL: &str = "https://events.pagerduty.com/v2/enqueue";

/// PagerDuty caps `payload.summary` at 1024 chars.
const PD_SUMMARY_MAX: usize = 1024;

/// The notification channel type. Selects the payload formatter and how the
/// per-channel URL / secret are interpreted. Stored as the string `as_str()` in
/// `webhooks.channel_type`; validated in the application layer so a new provider
/// needs no migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelType {
    /// Signed JSON POST of the raw `WebhookPayload` (the pre-NAN-1790 behavior).
    Generic,
    /// Slack incoming webhook — Block Kit payload.
    Slack,
    /// Microsoft Teams incoming webhook / workflow — Adaptive Card.
    Teams,
    /// PagerDuty Events API v2 — routing key in the encrypted secret.
    PagerDuty,
    /// SMTP email — formatter seam only in v1 (transport is a follow-up).
    Email,
}

/// Every channel type the DB may hold. `email` parses (so the seam round-trips)
/// even though creating one is rejected until SMTP transport lands.
pub const VALID_CHANNEL_TYPES: [&str; 5] = ["generic", "slack", "teams", "pagerduty", "email"];

impl ChannelType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChannelType::Generic => "generic",
            ChannelType::Slack => "slack",
            ChannelType::Teams => "teams",
            ChannelType::PagerDuty => "pagerduty",
            ChannelType::Email => "email",
        }
    }

    /// Parse a stored/requested value. Returns `None` for unknown strings.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "generic" => Some(ChannelType::Generic),
            "slack" => Some(ChannelType::Slack),
            "teams" => Some(ChannelType::Teams),
            "pagerduty" => Some(ChannelType::PagerDuty),
            "email" => Some(ChannelType::Email),
            _ => None,
        }
    }

    /// Whether the operator supplies the destination URL (Slack/Teams incoming
    /// webhook, generic endpoint). PagerDuty's URL is fixed server-side; email
    /// has no URL.
    pub fn user_supplies_url(&self) -> bool {
        matches!(
            self,
            ChannelType::Generic | ChannelType::Slack | ChannelType::Teams
        )
    }

    /// Whether the operator must supply a secret at create time (PagerDuty
    /// routing key). Generic's HMAC secret and Slack/Teams (URL *is* the secret)
    /// are optional / implicit.
    pub fn requires_secret(&self) -> bool {
        matches!(self, ChannelType::PagerDuty)
    }

    /// Whether the HTTP delivery spine can send this channel today. `Email` has
    /// no HTTP transport (SMTP is a follow-up); everything else rides reqwest.
    pub fn supports_delivery(&self) -> bool {
        !matches!(self, ChannelType::Email)
    }
}

/// The rendered request body plus whether the delivery path should HMAC-sign it.
/// Only the generic channel signs (its receiver verifies `X-NanoSIEM-Signature`);
/// provider channels authenticate by the secret URL / in-body routing key.
#[derive(Debug)]
pub struct FormattedBody {
    pub bytes: Vec<u8>,
    pub sign_hmac: bool,
}

/// Context a formatter may need beyond the payload — currently just the
/// decrypted PagerDuty routing key (never logged, never echoed to the UI).
pub struct FormatContext<'a> {
    pub routing_key: Option<&'a str>,
}

/// Provider payload renderer. The seam that makes adding a channel type a
/// formatter addition rather than a delivery-path rewrite (e.g. the pending
/// email/SMTP channel is an [`EmailFormatter`] impl).
pub trait ChannelFormatter {
    /// Render the provider-specific request body for this event.
    fn format(&self, payload: &WebhookPayload, ctx: &FormatContext) -> Value;
}

/// Build the outbound body for `channel_type`. The generic path serializes the
/// `WebhookPayload` struct directly to preserve byte-for-byte compatibility with
/// pre-NAN-1790 signatures; provider paths go through their formatter.
pub fn build_channel_body(
    channel_type: ChannelType,
    payload: &WebhookPayload,
    ctx: &FormatContext,
) -> Result<FormattedBody, String> {
    match channel_type {
        ChannelType::Generic => Ok(FormattedBody {
            bytes: serde_json::to_vec(payload).map_err(|e| e.to_string())?,
            sign_hmac: true,
        }),
        ChannelType::Slack => body(SlackFormatter.format(payload, ctx)),
        ChannelType::Teams => body(TeamsFormatter.format(payload, ctx)),
        ChannelType::PagerDuty => {
            if ctx.routing_key.map(str::trim).unwrap_or("").is_empty() {
                return Err("PagerDuty channel is missing its routing key".to_string());
            }
            body(PagerDutyFormatter.format(payload, ctx))
        }
        ChannelType::Email => {
            Err("email/SMTP channel delivery is not yet wired (formatter seam only)".to_string())
        }
    }
}

fn body(value: Value) -> Result<FormattedBody, String> {
    Ok(FormattedBody {
        bytes: serde_json::to_vec(&value).map_err(|e| e.to_string())?,
        sign_hmac: false,
    })
}

/// External callers reuse the channel definitions, with only the envelope their
/// authenticated API requires. No destination or secret is loaded here.
/// Existing incoming-webhook channel bodies remain unchanged.
///
/// NAN-4971: external callers render through the same channel definitions via
/// the `notification_body` template helper, so they send exactly what native
/// channels send.
pub enum NotificationTransport<'a> {
    Generic,
    SlackChat {
        channel: &'a str,
    },
    TeamsGraph,
    /// The native auth plugin injects the connection's routing key after render.
    PagerDuty,
}

/// Read the serialized canonical event without changing the legacy channel
/// deserializer. Its custom TypeID adapters require explicit nulls, whereas the
/// serializer omits absent alert/rule IDs (in particular for case events).
pub fn decode_notification_event(mut value: Value) -> Result<WebhookPayload, serde_json::Error> {
    if let Some(object) = value.as_object_mut() {
        for field in ["alert_id", "rule_id"] {
            object.entry(field).or_insert(Value::Null);
        }
    }
    serde_json::from_value(value)
}

pub fn build_notification_body(
    transport: NotificationTransport<'_>,
    payload: &WebhookPayload,
) -> Result<Vec<u8>, String> {
    let ctx = FormatContext { routing_key: None };
    let value = match transport {
        NotificationTransport::Generic => {
            return Ok(build_channel_body(ChannelType::Generic, payload, &ctx)?.bytes);
        }
        NotificationTransport::SlackChat { channel } => {
            if channel.is_empty() {
                return Err("Slack notification requires a channel".into());
            }
            let mut value = SlackFormatter.format(payload, &ctx);
            value["channel"] = json!(channel);
            value["parse"] = json!("none");
            value["unfurl_links"] = json!(false);
            value["unfurl_media"] = json!(false);
            value
        }
        NotificationTransport::TeamsGraph => {
            let card = TeamsFormatter.format(payload, &ctx);
            json!({
                "body": {"contentType":"html", "content":"<attachment id=\"nano-notification\"></attachment>"},
                "attachments": [{
                    "id":"nano-notification",
                    "contentType":"application/vnd.microsoft.card.adaptive",
                    "content": serde_json::to_string(&card["attachments"][0]["content"])
                        .map_err(|e| e.to_string())?
                }]
            })
        }
        NotificationTransport::PagerDuty => {
            let mut value = PagerDutyFormatter.format(payload, &ctx);
            value
                .as_object_mut()
                .expect("PagerDuty object")
                .remove("routing_key");
            value
        }
    };
    Ok(body(value)?.bytes)
}

// ---------------------------------------------------------------------------
// Shared display helpers
// ---------------------------------------------------------------------------

/// The card title: one line of plain text (NAN-5720). Case events carry the
/// case title here, which can hold ingested entity values (a hostname or a
/// user name), so CR/LF and control characters are collapsed; each channel
/// still escapes it for its own markup.
fn title_of(payload: &WebhookPayload) -> String {
    payload
        .rule_name
        .as_deref()
        .map(crate::text_bounds::single_line)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "nano notification".to_string())
}

/// Slack's control characters, so text in a `mrkdwn` field is shown and
/// never parsed as a link or mention (`<https://x|y>`, `<!channel>`).
fn slack_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Most characters of one value (an entity, a detail) shown on a card.
const VALUE_MAX: usize = 300;
/// Most characters of one auto-extracted matched-event fact value.
const EVENT_FACT_VALUE_MAX: usize = 160;
/// Most characters of an auto-extracted matched-event summary line.
const EVENT_SUMMARY_MAX: usize = 300;
/// Maximum auto-extracted facts per alert (Slack keeps up to 10 total section
/// fields including Severity/Entity/Type/Events; Teams/PagerDuty/Email can
/// display all extracted facts).
const MAX_EVENT_FACTS: usize = 10;
/// Most characters of a label or of a short code such as a severity.
const LABEL_MAX: usize = 100;
/// Most characters of a value and of a label once Slack's escaping is done.
/// Slack counts those, and allows 2,000 for the two together in one field.
const SLACK_VALUE_MAX: usize = 1500;
const SLACK_LABEL_MAX: usize = 300;
/// Most characters of one PagerDuty custom detail.
const PD_DETAIL_MAX: usize = 4000;
/// Largest PagerDuty event sent, in bytes, under PagerDuty's limit of 512 KB.
const PD_EVENT_MAX: usize = 500 * 1000;
/// Longest `dedup_key` PagerDuty accepts.
const PD_DEDUP_KEY_MAX: usize = 255;
/// Slack refuses a message with a longer button URL.
const BUTTON_URL_MAX: usize = 3000;
/// Largest Teams card sent, under Teams' limit of 28 KB for the message.
const TEAMS_CARD_MAX: usize = 27 * 1024;

/// Text for a Slack `mrkdwn` field, escaped and then at most `max` characters
/// long. Slack counts the escaped text and refuses the whole message when one
/// field is too long, so the alert itself would be lost.
fn slack_text(text: &str, max: usize) -> String {
    let escaped = slack_escape(text);
    if escaped.chars().count() <= max {
        return escaped;
    }
    let mut out = String::new();
    let mut used = 1; // the ellipsis
    for c in text.chars() {
        let piece = slack_escape(c.encode_utf8(&mut [0; 4]));
        used += piece.chars().count();
        if used > max {
            break;
        }
        out.push_str(&piece);
    }
    out.push('…');
    out
}

/// A value from a log or a rule for a Slack `` `code` `` span: one line, no
/// backtick that would end the span, escaped, and short enough for a section
/// field even when every character is escaped.
fn slack_code(text: &str) -> String {
    let line = crate::text_bounds::single_line(text).replace('`', "'");
    slack_text(&truncate(&line, VALUE_MAX), SLACK_VALUE_MAX)
}

/// The button link, when it is short enough to be accepted.
fn button_link(payload: &WebhookPayload) -> Option<&str> {
    payload.link_url.as_deref().filter(|s| !s.is_empty() && s.len() <= BUTTON_URL_MAX)
}

/// A label between `*` marks: one line, escaped and short.
fn slack_label(text: &str) -> String {
    let line = crate::text_bounds::single_line(text).replace(['*', '`'], "");
    slack_text(&truncate(&line, LABEL_MAX), SLACK_LABEL_MAX)
}

/// A short code (`HIGH`, `feed_health`) as a Teams fact. Codes are unchanged;
/// any other text is escaped like every other fact.
fn teams_code(text: &str) -> String {
    if text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        truncate(text, LABEL_MAX)
    } else {
        teams_fact_text(&truncate(text, LABEL_MAX))
    }
}

/// PagerDuty's `source` for this event.
fn pagerduty_source(payload: &WebhookPayload) -> String {
    payload
        .entity
        .as_deref()
        .map(crate::text_bounds::single_line)
        .filter(|s| !s.is_empty())
        .map_or_else(|| "nano".to_string(), |s| truncate(&s, PD_SUMMARY_MAX))
}

/// A PagerDuty custom detail, cut to `1 / shrink` of its normal size.
fn pagerduty_detail(text: &str, shrink: usize) -> Value {
    json!(truncate(text, PD_DETAIL_MAX / shrink))
}

/// PagerDuty refuses an event over 512 KB, counted in bytes of JSON. One
/// character can take six of those, so an oversized event is built again with
/// less text. The last size always fits.
fn pagerduty_event_that_fits(build: impl Fn(usize) -> Value) -> Value {
    let mut event = Value::Null;
    for shrink in [1, 2, 4, 8, 16] {
        event = build(shrink);
        if event.to_string().len() <= PD_EVENT_MAX {
            break;
        }
    }
    event
}

/// A `dedup_key` PagerDuty accepts. A longer one is replaced by its hash: cut
/// short, two different incidents could end up with the same key.
fn pagerduty_dedup_key(key: String) -> String {
    use sha2::{Digest, Sha256};
    if key.len() <= PD_DEDUP_KEY_MAX {
        key
    } else {
        format!("nano-{}", hex::encode(Sha256::digest(key.as_bytes())))
    }
}

/// A Teams Adaptive Card title. `TextBlock` text is parsed as Markdown (a
/// title like `x](https://evil)` would render a link), so a title that holds
/// any Markdown-significant text is a `RichTextBlock` / `TextRun`, which
/// Adaptive Cards render as plain text (NAN-5720).
///
/// A title with no Markdown-significant text renders the same either way, so
/// it keeps the original `TextBlock` shape (NAN-5737). The signed SOAR
/// catalog replays every executable action against its recorded request
/// bytes, and the published `microsoft_teams` `notify_event` fixture was
/// recorded with this `TextBlock` card: changing the shape for plain titles
/// makes that artifact fail admission, which refuses the whole catalog.
fn teams_title_block(title: &str, color: &str) -> Value {
    if markdown_inert(title) {
        return json!({
            "type": "TextBlock",
            "text": title,
            "weight": "Bolder",
            "size": "Large",
            "color": color,
            "wrap": true
        });
    }
    json!({
        "type": "RichTextBlock",
        "inlines": [ {
            "type": "TextRun",
            "text": title,
            "weight": "Bolder",
            "size": "Large",
            "color": color
        } ]
    })
}

/// True when Adaptive Card Markdown renders `text` exactly as written. An
/// ASCII allowlist (NAN-5737 review): letters, digits, single inner spaces,
/// `-` (never leading) and `:` only as a `": "` label separator, so no URI
/// scheme (`tel:`, `mailto:`, `http:`), no `//`, no dotted or `@` name, no
/// Markdown or HTML punctuation, no non-ASCII lookalike or invisible
/// character and no line-start block syntax can pass. Everything else takes
/// the plain-text `RichTextBlock` path (or is escaped where a field cannot
/// hold one). Self-contained: it does not rely on `single_line` first.
pub(super) fn markdown_inert(text: &str) -> bool {
    let bytes = text.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    if first == b' ' || first == b'-' || last == b' ' || text.contains("  ") {
        return false;
    }
    bytes.iter().enumerate().all(|(i, &b)| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b' ' | b'-' => true,
        b':' => bytes.get(i + 1) == Some(&b' '),
        _ => false,
    })
}

/// A Teams body text block (summary, health text). Markdown-inert text keeps
/// the original `TextBlock`; anything else (alert and case summaries carry
/// ingested values) is a plain-text `RichTextBlock` / `TextRun` with the same
/// styling (NAN-5737 review).
fn teams_text_block(text: &str, subtle: bool) -> Value {
    if markdown_inert(text) {
        let mut block = json!({ "type": "TextBlock", "text": text, "wrap": true });
        if subtle {
            block["isSubtle"] = json!(true);
        }
        return block;
    }
    let mut run = json!({ "type": "TextRun", "text": text });
    if subtle {
        run["isSubtle"] = json!(true);
    }
    json!({ "type": "RichTextBlock", "inlines": [run] })
}

/// A number, score, ratio or plain timestamp (`0.92`, `1,234`, `87%`,
/// `-3`, `2026-11-20`): digits with only `.`, `,`, `%`, `-`, `+`, `:`, never
/// two separators in a row and starting and ending with a digit or `%`.
/// Renders literally (no ordered-list marker: that needs a trailing `.`/`)`
/// and a space), so it stays readable instead of being escaped.
fn numeric_value(text: &str) -> bool {
    let bytes = text.as_bytes();
    let sep = |b: u8| matches!(b, b'.' | b',' | b'-' | b'+' | b':');
    !bytes.is_empty()
        && bytes.iter().all(|&b| b.is_ascii_digit() || b == b'%' || sep(b))
        && bytes.iter().any(u8::is_ascii_digit)
        && matches!(bytes[0], b'0'..=b'9' | b'-')
        && matches!(bytes[bytes.len() - 1], b'0'..=b'9' | b'%')
        && !bytes.windows(2).any(|w| sep(w[0]) && sep(w[1]))
        && !text.contains("://")
}

/// Text for a `FactSet` title or value, which Teams parses as Markdown and
/// which cannot hold a `TextRun`. Inert text is unchanged (byte-compatible
/// with recorded fixtures); anything else is made one line and every ASCII
/// punctuation character is backslash-escaped (CommonMark renders an escaped
/// ASCII punctuation character literally), which defuses links, emphasis,
/// HTML, line-start syntax and autolinks (`://`, `www.`, `@`, `tel:`)
/// (NAN-5737 review).
///
/// A backslash only escapes ASCII punctuation, so a non-ASCII lookalike
/// (`attacker．com`, `attacker。com`, `https：／／x`) would pass through
/// unescaped and a client that normalizes it (as URL and IDNA processing
/// does) could still build a link. Every such character is first folded to
/// its ASCII form ([`fold_lookalike`]) and then escaped like any other
/// punctuation (NAN-5738).
fn teams_fact_text(text: &str) -> String {
    if markdown_inert(text) || numeric_value(text) {
        return text.to_string();
    }
    let line = crate::text_bounds::single_line(text);
    let mut out = String::with_capacity(line.len() + 8);
    for c in line.chars() {
        let mut push = |c: char| {
            if c.is_ascii_punctuation() {
                out.push('\\');
            }
            out.push(c);
        };
        match fold_lookalike(c) {
            Some(folded) => folded.chars().for_each(&mut push),
            None => push(c),
        }
    }
    out
}

/// The ASCII form of a non-ASCII character that reads as ASCII: its NFKC
/// compatibility form when that is pure ASCII (fullwidth `．：／＠`, small
/// form `﹒﹕`, one-dot leader `․`, fullwidth letters and digits), plus the
/// dot, colon and slash lookalikes NFKC leaves alone, including the IDNA
/// label separators (`。` `｡`) that hostname processing maps to `.`.
/// `None` for ASCII and for every other character (kept as written).
pub(super) fn fold_lookalike(c: char) -> Option<String> {
    use unicode_normalization::UnicodeNormalization;
    if c.is_ascii() {
        return None;
    }
    let ascii = match c {
        // Full stops and dot-like marks (IDNA separators first).
        '\u{3002}' | '\u{FF61}' | '\u{FE12}' | '\u{06D4}' | '\u{0701}' | '\u{0702}' | '\u{A4F8}'
        | '\u{A60E}' | '\u{1427}' | '\u{00B7}' | '\u{0387}' | '\u{2219}' | '\u{22C5}' | '\u{2E31}'
        | '\u{30FB}' | '\u{FF65}' => Some('.'),
        // Colons.
        '\u{2236}' | '\u{A789}' | '\u{02F8}' | '\u{02D0}' | '\u{0589}' | '\u{05C3}' | '\u{0703}'
        | '\u{0704}' | '\u{16EC}' | '\u{A4FD}' | '\u{FE30}' => Some(':'),
        // Slashes.
        '\u{2044}' | '\u{2215}' | '\u{29F8}' | '\u{2571}' | '\u{1735}' => Some('/'),
        _ => None,
    };
    if let Some(ascii) = ascii {
        return Some(ascii.to_string());
    }
    let folded: String = std::iter::once(c).nfkc().collect();
    (folded.is_ascii() && !folded.is_empty()).then_some(folded)
}

fn severity_of(payload: &WebhookPayload) -> &str {
    payload
        .severity
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("informational")
}

/// Whether this event is a scheduled-report completion (`report_ready`) rather
/// than an alert. Report payloads reuse the alert slots (`rule_name` = report
/// name, `severity` = run status, `entity` = source type), so rendering them
/// through the alert framing produces nonsense like "Severity: SUCCESS" —
/// report-kind events get their own card shape (NAN-1796).
fn is_report(payload: &WebhookPayload) -> bool {
    payload.kind.as_deref() == Some("report")
}

fn report_title(payload: &WebhookPayload) -> String {
    let name = payload
        .rule_name
        .as_deref()
        .map(crate::text_bounds::single_line)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "scheduled report".to_string());
    format!("Report ready: {name}")
}

/// The run status riding in the payload's `severity` slot ("success"/"failed").
/// NOT an alert severity — never fed to the severity→color/enum mappings.
fn report_status(payload: &WebhookPayload) -> &str {
    payload
        .severity
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("success")
}

/// Run status → hex for the Slack attachment bar. Success is "good" green;
/// failure red; anything else the neutral gray.
fn report_status_hex(status: &str) -> &'static str {
    match status.to_lowercase().as_str() {
        "success" => "#16a34a",
        "failed" => "#dc2626",
        _ => "#6b7280",
    }
}

/// Run status → Adaptive Card color enum for Teams.
fn report_adaptive_color(status: &str) -> &'static str {
    match status.to_lowercase().as_str() {
        "success" => "Good",
        "failed" => "Attention",
        _ => "Default",
    }
}

/// Severity → hex color for the Slack attachment bar and any hex-driven UI.
pub fn severity_hex(severity: &str) -> &'static str {
    match severity.to_lowercase().as_str() {
        "critical" => "#dc2626",
        "high" => "#ea580c",
        "medium" => "#d97706",
        "low" => "#2563eb",
        _ => "#6b7280",
    }
}

/// Severity → Adaptive Card color enum for Teams.
fn adaptive_color(severity: &str) -> &'static str {
    match severity.to_lowercase().as_str() {
        "critical" | "high" => "Attention",
        "medium" => "Warning",
        "low" => "Accent",
        _ => "Good",
    }
}

/// Severity → PagerDuty Events v2 severity enum (`critical|error|warning|info`).
fn pagerduty_severity(severity: &str) -> &'static str {
    match severity.to_lowercase().as_str() {
        "critical" => "critical",
        "high" => "error",
        "medium" => "warning",
        "low" | "informational" | "info" => "info",
        _ => "error",
    }
}

// ---------------------------------------------------------------------------
// Universal matched-event context extraction (NAN-6366)
// ---------------------------------------------------------------------------

struct AlertEventContext {
    facts: Vec<(String, String)>,
    summary: Option<String>,
}

struct FactCollector {
    facts: Vec<(String, String)>,
    seen_values: Vec<String>,
    consumed_keys: Vec<&'static str>,
}

impl FactCollector {
    fn new(entity_norm: Option<&str>) -> Self {
        let mut seen_values = Vec::new();
        if let Some(ent) = entity_norm {
            seen_values.push(ent.to_string());
        }
        Self {
            facts: Vec::new(),
            seen_values,
            consumed_keys: Vec::new(),
        }
    }

    fn is_full(&self) -> bool {
        self.facts.len() >= MAX_EVENT_FACTS
    }

    fn mark_consumed(&mut self, keys: &[&'static str]) {
        self.consumed_keys.extend_from_slice(keys);
    }

    fn is_consumed(&self, key: &str) -> bool {
        self.consumed_keys
            .iter()
            .any(|c| c.eq_ignore_ascii_case(key))
    }

    fn push(&mut self, label: &str, raw_val: String, dedup_against_seen: bool) {
        if self.is_full() {
            return;
        }
        let cleaned = truncate(
            &crate::text_bounds::single_line(&raw_val),
            EVENT_FACT_VALUE_MAX,
        );
        if cleaned.is_empty() {
            return;
        }
        let lower = cleaned.to_ascii_lowercase();
        if dedup_against_seen && self.seen_values.iter().any(|v| v == &lower) {
            return;
        }
        if self
            .facts
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(label))
        {
            return;
        }
        self.seen_values.push(lower);
        self.facts.push((label.to_string(), cleaned));
    }
}

/// Extract priority-ordered, bounded SOC context facts and an optional summary
/// from the first matched event of a detection alert so every provider
/// formatter (Slack, Teams, PagerDuty, Email) renders actionable detail without
/// per-rule workarounds.
///
/// Security invariants:
/// - Returns empty when `matched_events` is `None` (including when
///   `origin_restricted` stripped `matched_events`), for reports, for
///   system-health notices, or when `payload.details` already carries curated
///   extension facts.
/// - Excludes raw event blobs (`raw_data`, `_raw`, `event`, `unmapped`) and
///   secret-like keys (`password`, `token`, `secret`, `cookie`, `authorization`,
///   `api_key`, `credential`, `private_key`, `access_key`, `passphrase`, `jwt`).
/// - Every returned string is single-line and strictly length-bounded before
///   each channel formatter applies its own markup/escaping/size limits.
fn extract_alert_context(payload: &WebhookPayload) -> AlertEventContext {
    if is_report(payload) || payload.health_event_id.is_some() || payload.details.is_some() {
        return AlertEventContext {
            facts: Vec::new(),
            summary: None,
        };
    }

    let Some(first) = payload
        .matched_events
        .as_deref()
        .and_then(|events| events.first())
        .and_then(Value::as_object)
    else {
        return AlertEventContext {
            facts: Vec::new(),
            summary: None,
        };
    };

    let entity_norm = payload
        .entity
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let title_norm = payload
        .rule_name
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut collector = FactCollector::new(entity_norm.as_deref());

    // 1. Source endpoint (ip[:port] [(hostname)] or MAC fallback)
    const SRC_KEYS: &[&str] = &[
        "src_endpoint.ip",
        "src_endpoint.port",
        "src_endpoint.hostname",
        "src_endpoint.mac",
    ];
    let src_ip = lookup_scalar(first, &["src_endpoint.ip"]);
    let src_port = lookup_port(first, &["src_endpoint.port"]);
    let src_host = lookup_scalar(first, &["src_endpoint.hostname"]);
    if let Some(src) = format_endpoint(src_ip.as_deref(), src_port.as_deref(), src_host.as_deref()) {
        // Keep Source even if Entity equals the bare IP when Source adds port or hostname.
        let dedup = src_port.is_none() && src_host.is_none();
        collector.push("Source", src, dedup);
    } else if let Some(mac) = lookup_scalar(first, &["src_endpoint.mac"]) {
        collector.push("Source", mac, true);
    }
    collector.mark_consumed(SRC_KEYS);

    // 2. Destination endpoint (ip[:port] [(hostname)] or URL/DNS hostname)
    const DST_KEYS: &[&str] = &[
        "dst_endpoint.ip",
        "dst_endpoint.port",
        "dst_endpoint.hostname",
        "http_request.url.hostname",
        "query.hostname",
    ];
    let dst_ip = lookup_scalar(first, &["dst_endpoint.ip"]);
    let dst_port = lookup_port(first, &["dst_endpoint.port"]);
    let dst_host = lookup_scalar(
        first,
        &[
            "dst_endpoint.hostname",
            "http_request.url.hostname",
            "query.hostname",
        ],
    );
    if let Some(dst) = format_endpoint(dst_ip.as_deref(), dst_port.as_deref(), dst_host.as_deref()) {
        let dedup = dst_port.is_none() && dst_host.is_none();
        collector.push("Destination", dst, dedup);
    }
    collector.mark_consumed(DST_KEYS);

    // 3. Protocol (+ optional direction)
    const PROTO_KEYS: &[&str] = &[
        "connection_info.protocol_name",
        "connection_info.direction",
    ];
    if let Some(proto) = lookup_scalar(first, &["connection_info.protocol_name"]) {
        let mut proto_fmt = if proto.len() <= 6 && proto.bytes().all(|b| b.is_ascii_alphanumeric()) {
            proto.to_ascii_uppercase()
        } else {
            proto
        };
        if let Some(dir) = lookup_scalar(first, &["connection_info.direction"]) {
            if !dir.eq_ignore_ascii_case("unknown") && !dir.eq_ignore_ascii_case("other") {
                proto_fmt = format!("{proto_fmt} ({dir})");
            }
        }
        collector.push("Protocol", proto_fmt, false);
    }
    collector.mark_consumed(PROTO_KEYS);

    // 4. Disposition / Operation / Action / Status
    const OUTCOME_KEYS: &[&str] = &[
        "disposition",
        "disposition_id",
        "api.operation",
        "action",
        "action_id",
        "status",
        "status_id",
    ];
    if let Some(disp) = lookup_disposition(first) {
        collector.push("Disposition", disp, false);
    } else if let Some(op) = lookup_scalar(first, &["api.operation"]) {
        collector.push("Operation", op, false);
    } else if let Some(act) = lookup_action(first) {
        collector.push("Action", act, false);
    } else if let Some(status) = lookup_status(first) {
        collector.push("Status", status, false);
    }
    collector.mark_consumed(OUTCOME_KEYS);

    // 5. User (OCSF Authentication user.name or Process/API actor.user.name)
    const USER_KEYS: &[&str] = &["user.name", "actor.user.name"];
    if let Some(user) = lookup_scalar(first, USER_KEYS) {
        collector.push("User", user, true);
    }
    collector.mark_consumed(USER_KEYS);

    // 6. Host (device.hostname/ip/mac if not already embedded in Source)
    const HOST_KEYS: &[&str] = &["device.hostname", "device.ip", "device.mac"];
    if let Some(host) = lookup_scalar(first, HOST_KEYS) {
        let already_in_source = src_host
            .as_deref()
            .is_some_and(|sh| sh.eq_ignore_ascii_case(&host));
        if !already_in_source {
            collector.push("Host", host, true);
        }
    }
    collector.mark_consumed(HOST_KEYS);

    // 7. Process or File
    const WORKLOAD_KEYS: &[&str] = &[
        "process.name",
        "actor.process.name",
        "file.name",
        "file.path",
    ];
    if let Some(proc_name) = lookup_scalar(first, &["process.name", "actor.process.name"]) {
        collector.push("Process", proc_name, true);
    } else if let Some(file_val) = lookup_scalar(first, &["file.name", "file.path"]) {
        collector.push("File", file_val, true);
    }
    collector.mark_consumed(WORKLOAD_KEYS);

    // 8. ASN (nested OCSF autonomous_system or flat enrichment column)
    const ASN_KEYS: &[&str] = &[
        "src_endpoint.autonomous_system.number",
        "src_endpoint.autonomous_system.name",
        "dst_endpoint.autonomous_system.number",
        "dst_endpoint.autonomous_system.name",
        "autonomous_system.number",
        "autonomous_system.name",
    ];
    if let Some(asn) = lookup_asn(first) {
        collector.push("ASN", asn, true);
    }
    collector.mark_consumed(ASN_KEYS);

    // 9. Aggregated count / risk score from `| stats` or `| risk` rules
    for (key, label) in [
        ("count", "Count"),
        ("event_count", "Event count"),
        ("hits", "Hits"),
        ("fails", "Failures"),
        ("total", "Total"),
        ("risk_score", "Risk score"),
        ("total_risk", "Total risk"),
    ] {
        if let Some(v) = lookup_scalar(first, &[key]) {
            collector.push(label, v, false);
            collector.mark_consumed(&[key]);
            break;
        }
    }

    // 10. Log source
    const LOG_SOURCE_KEYS: &[&str] = &["metadata.log_source", "metadata.product.name"];
    if let Some(src) = lookup_scalar(first, LOG_SOURCE_KEYS) {
        collector.push("Log source", src, true);
    }
    collector.mark_consumed(LOG_SOURCE_KEYS);

    // Optional concise summary (finding_info.title / alert_summary / cmdline / message).
    // When `payload.summary` is already populated (e.g. late-event note), surface
    // `finding_info.title` as a card fact instead of overwriting `payload.summary`.
    let candidate_summary = lookup_scalar(
        first,
        &[
            "finding_info.title",
            "alert_summary",
            "process.cmd_line",
            "http_request.url.url_string",
            "message",
        ],
    )
    .map(|s| truncate(&crate::text_bounds::single_line(&s), EVENT_SUMMARY_MAX))
    .filter(|s| {
        let lower = s.to_ascii_lowercase();
        !s.is_empty()
            && entity_norm.as_deref() != Some(lower.as_str())
            && title_norm.as_deref() != Some(lower.as_str())
    });

    let summary = if payload.summary.as_deref().is_some_and(|s| !s.is_empty())
        || payload.health_summary.as_deref().is_some_and(|s| !s.is_empty())
    {
        if let Some(finding_title) = lookup_scalar(first, &["finding_info.title"]) {
            let norm = finding_title.trim().to_ascii_lowercase();
            if title_norm.as_deref() != Some(norm.as_str()) {
                collector.push("Finding", finding_title, true);
            }
        }
        None
    } else {
        candidate_summary
    };

    // Fill any remaining slots with clean, non-sensitive scalar fields emitted
    // by custom `| stats` / `| eval` rules (deterministic key order).
    if !collector.is_full() {
        let mut extra_keys: Vec<&String> = first.keys().collect();
        extra_keys.sort();
        for key in extra_keys {
            if collector.is_full() {
                break;
            }
            if is_skipped_extra_key(key) || collector.is_consumed(key) {
                continue;
            }
            let Some(val) = first.get(key).and_then(format_scalar_value) else {
                continue;
            };
            let label = humanize_field_label(key);
            collector.push(&label, val, true);
        }
    }

    AlertEventContext {
        facts: collector.facts,
        summary,
    }
}

fn lookup_path<'a>(obj: &'a serde_json::Map<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(direct) = obj.get(path) {
        return Some(direct);
    }
    let mut parts = path.split('.');
    let first_seg = parts.next()?;
    let mut cur = obj.get(first_seg)?;
    for seg in parts {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn format_scalar_value(v: &Value) -> Option<String> {
    match v {
        Value::Null | Value::Object(_) => None,
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || trimmed == "-"
                || trimmed.eq_ignore_ascii_case("null")
                || trimmed.eq_ignore_ascii_case("(empty)")
            {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Array(arr) => {
            let items: Vec<String> = arr
                .iter()
                .take(3)
                .filter_map(|item| match item {
                    Value::String(_) | Value::Number(_) | Value::Bool(_) => format_scalar_value(item),
                    _ => None,
                })
                .collect();
            if items.is_empty() {
                None
            } else if arr.len() > 3 {
                Some(format!("{} (+{} more)", items.join(", "), arr.len() - 3))
            } else {
                Some(items.join(", "))
            }
        }
    }
}

fn lookup_scalar(obj: &serde_json::Map<String, Value>, paths: &[&str]) -> Option<String> {
    for path in paths {
        if let Some(val) = lookup_path(obj, path).and_then(format_scalar_value) {
            return Some(val);
        }
    }
    None
}

fn lookup_port(obj: &serde_json::Map<String, Value>, paths: &[&str]) -> Option<String> {
    lookup_scalar(obj, paths).filter(|p| p != "0")
}

fn format_endpoint(ip: Option<&str>, port: Option<&str>, host: Option<&str>) -> Option<String> {
    let addr = match (ip, port) {
        (Some(ip), Some(port)) => {
            if ip.contains(':') && !ip.starts_with('[') {
                Some(format!("[{ip}]:{port}"))
            } else {
                Some(format!("{ip}:{port}"))
            }
        }
        (Some(ip), None) => Some(ip.to_string()),
        (None, Some(port)) => host.map(|h| format!("{h}:{port}")),
        (None, None) => None,
    };
    match (addr, host) {
        (Some(a), Some(h))
            if ip.is_some() && !h.eq_ignore_ascii_case(ip.unwrap_or_default()) =>
        {
            Some(format!("{a} ({h})"))
        }
        (Some(a), _) => Some(a),
        (None, Some(h)) => Some(h.to_string()),
        (None, None) => None,
    }
}

fn lookup_disposition(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(s) = lookup_scalar(obj, &["disposition"]) {
        if !s.eq_ignore_ascii_case("unknown") {
            return Some(s);
        }
    }
    let id = lookup_path(obj, "disposition_id").and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })?;
    let label = match id {
        1 => "Allowed",
        2 => "Blocked",
        3 => "Quarantined",
        4 => "Isolated",
        5 => "Deleted",
        6 => "Dropped",
        15 => "Detected",
        17 => "Logged",
        19 => "Alert",
        21 => "Reset",
        24 => "Access Revoked",
        25 => "Rejected",
        26 => "Unauthorized",
        _ => return None,
    };
    Some(label.to_string())
}

fn lookup_action(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(s) = lookup_scalar(obj, &["action"]) {
        if !s.eq_ignore_ascii_case("unknown") {
            return Some(s);
        }
    }
    let id = lookup_path(obj, "action_id").and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })?;
    let label = match id {
        1 => "Allowed",
        2 => "Denied",
        _ => return None,
    };
    Some(label.to_string())
}

fn lookup_status(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(s) = lookup_scalar(obj, &["status"]) {
        if !s.eq_ignore_ascii_case("unknown") {
            return Some(s);
        }
    }
    let id = lookup_path(obj, "status_id").and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })?;
    let label = match id {
        1 => "Success",
        2 => "Failure",
        _ => return None,
    };
    Some(label.to_string())
}

fn lookup_asn(obj: &serde_json::Map<String, Value>) -> Option<String> {
    for (num_path, name_path) in [
        (
            "src_endpoint.autonomous_system.number",
            "src_endpoint.autonomous_system.name",
        ),
        (
            "dst_endpoint.autonomous_system.number",
            "dst_endpoint.autonomous_system.name",
        ),
        ("autonomous_system.number", "autonomous_system.name"),
    ] {
        let num = lookup_scalar(obj, &[num_path]).filter(|n| n != "0");
        let name = lookup_scalar(obj, &[name_path]);
        match (num, name) {
            (Some(n), Some(org)) => {
                let tag = if n.to_ascii_uppercase().starts_with("AS") {
                    n
                } else {
                    format!("AS{n}")
                };
                return Some(format!("{tag} ({org})"));
            }
            (Some(n), None) => {
                return Some(if n.to_ascii_uppercase().starts_with("AS") {
                    n
                } else {
                    format!("AS{n}")
                });
            }
            (None, Some(org)) => return Some(org),
            (None, None) => {}
        }
    }
    None
}

fn is_skipped_extra_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.starts_with('_') || lower.starts_with("metadata.") {
        return true;
    }
    // Never surface raw event dumps, internal IDs/timestamps, or credential-like keys.
    const EXACT_SKIP: &[&str] = &[
        "id",
        "event_id",
        "canonical_event_id",
        "tenant_id",
        "organization_id",
        "timestamp",
        "time",
        "created_at",
        "updated_at",
        "ingested_at",
        "event_timestamp",
        "raw",
        "raw_data",
        "event",
        "unmapped",
        "message",
        "alert_summary",
        "finding_info.title",
        "process.cmd_line",
        "http_request.url.url_string",
        "class_uid",
        "category_uid",
        "type_uid",
        "activity_id",
        "activity_name",
        "severity_id",
        "severity",
        "status_id",
        "disposition_id",
        "action_id",
        "logon_type_id",
        "schema_version",
        "version",
        "origin_source_type",
    ];
    if EXACT_SKIP.contains(&lower.as_str()) {
        return true;
    }
    const SENSITIVE_SUBSTRINGS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "cookie",
        "authorization",
        "auth_header",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "privatekey",
        "credential",
        "bearer",
        "session_id",
        "sessionid",
        "jwt",
    ];
    SENSITIVE_SUBSTRINGS.iter().any(|s| lower.contains(s))
}

fn humanize_field_label(key: &str) -> String {
    let tail = key.rsplit('.').next().unwrap_or(key);
    let words: Vec<String> = tail
        .split(['_', '-'])
        .filter(|w| !w.is_empty())
        .enumerate()
        .map(|(idx, w)| {
            let lower = w.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "ip" | "asn" | "url" | "dns" | "http" | "tls" | "ssh" | "mac" | "id" | "uid"
            ) {
                lower.to_ascii_uppercase()
            } else if idx == 0 {
                let mut chars = lower.chars();
                match chars.next() {
                    Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                    None => String::new(),
                }
            } else {
                lower
            }
        })
        .collect();
    if words.is_empty() {
        truncate(key, LABEL_MAX)
    } else {
        truncate(&words.join(" "), LABEL_MAX)
    }
}

// ---------------------------------------------------------------------------
// Slack (Block Kit)
// ---------------------------------------------------------------------------

pub struct SlackFormatter;

impl ChannelFormatter for SlackFormatter {
    fn format(&self, payload: &WebhookPayload, _ctx: &FormatContext) -> Value {
        // Reports get their own card shape; the alert rendering below is
        // unchanged (NAN-1796).
        if is_report(payload) {
            return slack_report_card(payload);
        }

        let title = title_of(payload);
        let severity = severity_of(payload);

        // Section fields render as a two-column grid; mono (backtick) values
        // match nano's visual language for IDs / severities / entities.
        let mut fields = vec![json!({
            "type": "mrkdwn",
            "text": format!("*Severity*\n`{}`", slack_code(&severity.to_uppercase()))
        })];
        if let Some(entity) = payload.entity.as_deref().filter(|s| !s.is_empty()) {
            fields.push(json!({ "type": "mrkdwn", "text": format!("*Entity*\n`{}`", slack_code(entity)) }));
        }
        if let Some(kind) = payload.kind.as_deref().filter(|s| !s.is_empty()) {
            fields.push(json!({ "type": "mrkdwn", "text": format!("*Type*\n`{}`", slack_code(kind)) }));
        }
        if let Some(count) = payload.matched_event_count {
            fields.push(json!({ "type": "mrkdwn", "text": format!("*Events*\n`{count}`") }));
        }
        let event_ctx = extract_alert_context(payload);

        // Extension events' facts or auto-extracted matched-event OCSF context
        // (Slack allows at most 10 section fields).
        if let Some(details) = payload.details.as_ref() {
            for (label, value) in details {
                if fields.len() >= 10 {
                    break;
                }
                fields.push(json!({ "type": "mrkdwn", "text": format!("*{}*\n`{}`", slack_label(label), slack_code(value)) }));
            }
        } else {
            for (label, value) in &event_ctx.facts {
                if fields.len() >= 10 {
                    break;
                }
                fields.push(json!({ "type": "mrkdwn", "text": format!("*{}*\n`{}`", slack_label(label), slack_code(value)) }));
            }
        }

        let mut blocks = vec![
            json!({
                "type": "header",
                "text": { "type": "plain_text", "text": truncate(&title, 150), "emoji": true }
            }),
            json!({ "type": "section", "fields": fields }),
        ];

        if let Some(summary) = payload.health_summary.as_deref().filter(|s| !s.is_empty()) {
            blocks.push(json!({
                "type": "section",
                "text": { "type": "mrkdwn", "text": slack_text(summary, 2800) }
            }));
        }
        if let Some(summary) = payload
            .summary
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(event_ctx.summary.as_deref())
        {
            blocks.push(json!({
                "type": "section",
                "text": { "type": "plain_text", "text": truncate(summary, 2800), "emoji": false }
            }));
        }
        if let Some(remediation) = payload
            .health_remediation
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            blocks.push(json!({
                "type": "section",
                "text": { "type": "mrkdwn", "text": format!("*Suggested action*\n{}", slack_text(remediation, 2700)) }
            }));
        }
        blocks.push(json!({
            "type": "context",
            "elements": [ { "type": "mrkdwn", "text": format!("nano · {}", payload.created_at.to_rfc3339()) } ]
        }));

        if let Some(link) = button_link(payload) {
            blocks.push(json!({
                "type": "actions",
                "elements": [ {
                    "type": "button",
                    "text": { "type": "plain_text", "text": "View in nano", "emoji": true },
                    "url": link,
                    "style": "primary"
                } ]
            }));
        }

        json!({
            "text": slack_text(&format!("{} · {}", severity.to_uppercase(), title), 1000),
            "attachments": [ { "color": severity_hex(severity), "blocks": blocks } ]
        })
    }
}

/// Slack card for a `report_ready` event: "Report ready: <name>" with
/// Status / Rows / Source fields — no alert Severity/Type framing.
fn slack_report_card(payload: &WebhookPayload) -> Value {
    let title = report_title(payload);
    let status = report_status(payload);

    let mut fields = vec![json!({
        "type": "mrkdwn",
        "text": format!("*Status*\n`{}`", slack_code(&status.to_uppercase()))
    })];
    if let Some(count) = payload.matched_event_count {
        fields.push(json!({ "type": "mrkdwn", "text": format!("*Rows*\n`{count}`") }));
    }
    if let Some(source) = payload.entity.as_deref().filter(|s| !s.is_empty()) {
        fields.push(json!({ "type": "mrkdwn", "text": format!("*Source*\n`{}`", slack_code(source)) }));
    }

    let mut blocks = vec![
        json!({
            "type": "header",
            "text": { "type": "plain_text", "text": truncate(&title, 150), "emoji": true }
        }),
        json!({ "type": "section", "fields": fields }),
        json!({
            "type": "context",
            "elements": [ { "type": "mrkdwn", "text": format!("nano · {}", payload.created_at.to_rfc3339()) } ]
        }),
    ];

    if let Some(link) = button_link(payload) {
        blocks.push(json!({
            "type": "actions",
            "elements": [ {
                "type": "button",
                "text": { "type": "plain_text", "text": "View in nano", "emoji": true },
                "url": link,
                "style": "primary"
            } ]
        }));
    }

    json!({
        "text": slack_text(&title, 1000),
        "attachments": [ { "color": report_status_hex(status), "blocks": blocks } ]
    })
}

// ---------------------------------------------------------------------------
// Microsoft Teams (Adaptive Card via incoming webhook / workflow)
// ---------------------------------------------------------------------------

pub struct TeamsFormatter;

impl ChannelFormatter for TeamsFormatter {
    fn format(&self, payload: &WebhookPayload, _ctx: &FormatContext) -> Value {
        // Reports get their own card shape; the alert rendering below is
        // unchanged (NAN-1796).
        if is_report(payload) {
            return teams_report_card(payload);
        }

        // Teams refuses a card over 28 KB, and escaping can make short text
        // long, so an oversized card is built again with less text. The last
        // size always fits.
        let event_ctx = extract_alert_context(payload);
        let mut card = Value::Null;
        for shrink in [1, 2, 4, 8] {
            card = teams_alert_card(payload, &event_ctx, shrink);
            if card.to_string().len() <= TEAMS_CARD_MAX {
                break;
            }
        }
        card
    }
}

/// The alert card with body text and details cut to `1 / shrink` of their
/// normal size.
fn teams_alert_card(payload: &WebhookPayload, event_ctx: &AlertEventContext, shrink: usize) -> Value {
    let title = title_of(payload);
    let severity = severity_of(payload);

    let mut facts = vec![json!({ "title": "Severity", "value": teams_code(&severity.to_uppercase()) })];
    if let Some(entity) = payload.entity.as_deref().filter(|s| !s.is_empty()) {
        facts.push(json!({ "title": "Entity", "value": teams_fact_text(&truncate(entity, VALUE_MAX)) }));
    }
    if let Some(kind) = payload.kind.as_deref().filter(|s| !s.is_empty()) {
        facts.push(json!({ "title": "Type", "value": teams_code(kind) }));
    }
    if let Some(count) = payload.matched_event_count {
        facts.push(json!({ "title": "Events", "value": count.to_string() }));
    }
    if let Some(details) = payload.details.as_ref() {
        for (label, value) in details.iter().take(20 / shrink) {
            facts.push(json!({
                "title": teams_fact_text(&truncate(label, LABEL_MAX)),
                "value": teams_fact_text(&truncate(value, VALUE_MAX))
            }));
        }
    } else {
        for (label, value) in event_ctx.facts.iter().take(20 / shrink) {
            facts.push(json!({
                "title": teams_fact_text(&truncate(label, LABEL_MAX)),
                "value": teams_fact_text(&truncate(value, VALUE_MAX))
            }));
        }
    }
    facts.push(json!({ "title": "Time", "value": payload.created_at.to_rfc3339() }));

    let mut body = vec![
        teams_title_block(&truncate(&title, VALUE_MAX), adaptive_color(severity)),
        json!({ "type": "FactSet", "facts": facts }),
    ];
    if let Some(summary) = payload.health_summary.as_deref().filter(|s| !s.is_empty()) {
        body.push(teams_text_block(&truncate(summary, 3000 / shrink), false));
    }
    if let Some(summary) = payload
        .summary
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(event_ctx.summary.as_deref())
    {
        body.push(teams_text_block(&truncate(summary, 3000 / shrink), false));
    }
    if let Some(remediation) = payload
        .health_remediation
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        body.push(teams_text_block(
            &format!("Suggested action: {}", truncate(remediation, 2800 / shrink)),
            true,
        ));
    }

    let mut actions = Vec::new();
    if let Some(link) = button_link(payload) {
        actions.push(json!({ "type": "Action.OpenUrl", "title": "View in nano", "url": link }));
    }

    json!({
        "type": "message",
        "attachments": [ {
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": body,
                "actions": actions
            }
        } ]
    })
}

/// Teams Adaptive Card for a `report_ready` event: "Report ready: <name>" with
/// Status / Rows / Source / Time facts — no alert Severity/Type framing.
fn teams_report_card(payload: &WebhookPayload) -> Value {
    let title = report_title(payload);
    let status = report_status(payload);

    let mut facts = vec![json!({ "title": "Status", "value": teams_code(&status.to_uppercase()) })];
    if let Some(count) = payload.matched_event_count {
        facts.push(json!({ "title": "Rows", "value": count.to_string() }));
    }
    if let Some(source) = payload.entity.as_deref().filter(|s| !s.is_empty()) {
        facts.push(json!({ "title": "Source", "value": teams_fact_text(&truncate(source, VALUE_MAX)) }));
    }
    facts.push(json!({ "title": "Time", "value": payload.created_at.to_rfc3339() }));

    let body = vec![
        teams_title_block(&truncate(&title, VALUE_MAX), report_adaptive_color(status)),
        json!({ "type": "FactSet", "facts": facts }),
    ];

    let mut actions = Vec::new();
    if let Some(link) = button_link(payload) {
        actions.push(json!({ "type": "Action.OpenUrl", "title": "View in nano", "url": link }));
    }

    json!({
        "type": "message",
        "attachments": [ {
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": body,
                "actions": actions
            }
        } ]
    })
}

// ---------------------------------------------------------------------------
// PagerDuty (Events API v2)
// ---------------------------------------------------------------------------

pub struct PagerDutyFormatter;

impl ChannelFormatter for PagerDutyFormatter {
    fn format(&self, payload: &WebhookPayload, ctx: &FormatContext) -> Value {
        // A finished report is not a page-worthy incident — it maps to a fixed
        // `info` severity with a report-shaped summary. The alert rendering
        // below is unchanged (NAN-1796).
        let event_ctx = extract_alert_context(payload);
        pagerduty_event_that_fits(|shrink| {
            if is_report(payload) {
                pagerduty_report_event(payload, ctx, shrink)
            } else {
                pagerduty_alert_event(payload, ctx, &event_ctx, shrink)
            }
        })
    }
}

fn pagerduty_alert_event(
    payload: &WebhookPayload,
    ctx: &FormatContext,
    event_ctx: &AlertEventContext,
    shrink: usize,
) -> Value {
    let title = title_of(payload);
    let severity = severity_of(payload);
    let summary = truncate(
        &format!("{} — {}", title, severity.to_uppercase()),
        PD_SUMMARY_MAX,
    );
    let source = pagerduty_source(payload);

    let mut custom = serde_json::Map::new();
    custom.insert("event_type".into(), json!(payload.event_type));
    if let Some(kind) = &payload.kind {
        custom.insert("kind".into(), pagerduty_detail(kind, shrink));
    }
    if let Some(rule) = &payload.rule_name {
        custom.insert("rule".into(), pagerduty_detail(rule, shrink));
    }
    if let Some(entity) = &payload.entity {
        custom.insert("entity".into(), pagerduty_detail(entity, shrink));
    }
    if let Some(count) = payload.matched_event_count {
        custom.insert("matched_event_count".into(), json!(count));
    }
    custom.insert("created_at".into(), json!(payload.created_at.to_rfc3339()));
    if let Some(link) = button_link(payload) {
        custom.insert("link_url".into(), json!(link));
    }
    if let Some(category) = &payload.health_category {
        custom.insert("health_category".into(), pagerduty_detail(category, shrink));
    }
    if let Some(status) = &payload.health_status {
        custom.insert("health_status".into(), pagerduty_detail(status, shrink));
    }
    if let Some(summary) = &payload.health_summary {
        custom.insert("health_summary".into(), pagerduty_detail(summary, shrink));
    }
    if let Some(resource_type) = &payload.health_resource_type {
        custom.insert("health_resource_type".into(), pagerduty_detail(resource_type, shrink));
    }
    if let Some(resource_id) = &payload.health_resource_id {
        custom.insert("health_resource_id".into(), pagerduty_detail(resource_id, shrink));
    }
    if let Some(remediation) = &payload.health_remediation {
        custom.insert("health_remediation".into(), pagerduty_detail(remediation, shrink));
    }
    if let Some(summary) = payload
        .summary
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(event_ctx.summary.as_deref())
    {
        custom.insert("summary".into(), pagerduty_detail(summary, shrink));
    }
    if let Some(details) = &payload.details {
        let details: serde_json::Map<String, Value> = details
            .iter()
            .take(50)
            .map(|(label, value)| (truncate(label, LABEL_MAX), pagerduty_detail(value, shrink)))
            .collect();
        custom.insert("details".into(), Value::Object(details));
    } else if !event_ctx.facts.is_empty() {
        let details: serde_json::Map<String, Value> = event_ctx
            .facts
            .iter()
            .take(50)
            .map(|(label, value)| (truncate(label, LABEL_MAX), pagerduty_detail(value, shrink)))
            .collect();
        custom.insert("details".into(), Value::Object(details));
    }

    let mut event = json!({
        "routing_key": ctx.routing_key.unwrap_or_default(),
        "event_action": if payload.health_status.as_deref() == Some("resolved") { "resolve" } else { "trigger" },
        "payload": {
            "summary": summary,
            "severity": pagerduty_severity(severity),
            "source": source,
            "component": truncate(&title, PD_SUMMARY_MAX),
            "custom_details": Value::Object(custom),
        },
        "client": "nano SIEM",
    });

    // dedup_key strategy:
    //   - alert id (typeid) for real alerts — collapses repeats of the SAME
    //     alert on the PagerDuty side and is the anchor a future
    //     resolve-on-close would target.
    //   - a fixed `nano-test` key for test sends so repeated tests collapse
    //     into one incident instead of paging on-call N times.
    //   - none for rule-less non-test events (e.g. case events): PagerDuty
    //     auto-generates a unique key so each is its own incident, rather
    //     than every case event collapsing into one.
    let dedup_key = if let Some(health_event_id) = payload.health_event_id {
        Some(format!("nano-health-{health_event_id}"))
    } else if let Some(alert_id) = payload.alert_id {
        Some(typeid::encode(typeid::alert::PREFIX, &alert_id))
    } else if payload.event_type == "webhook.test" {
        Some("nano-test".to_string())
    } else if payload.details.is_some() {
        // An extension event carries its own logical-delivery key (e.g.
        // one escalation per finding): repeats collapse into one incident.
        payload.idempotency_key.clone()
    } else {
        None
    };
    if let Some(key) = dedup_key {
        event["dedup_key"] = json!(pagerduty_dedup_key(key));
    }
    if let Some(link) = button_link(payload) {
        event["client_url"] = json!(link);
        event["links"] = json!([ { "href": link, "text": "View in nano" } ]);
    }

    event
}

/// PagerDuty event for a `report_ready` completion. Always `info` severity —
/// the run status is NOT an alert severity and a report never pages on-call.
/// No dedup_key: each run is its own (informational) event.
fn pagerduty_report_event(payload: &WebhookPayload, ctx: &FormatContext, shrink: usize) -> Value {
    let title = report_title(payload);
    let status = report_status(payload);
    let summary = truncate(
        &format!("{} — {}", title, status.to_uppercase()),
        PD_SUMMARY_MAX,
    );
    let source = pagerduty_source(payload);

    let mut custom = serde_json::Map::new();
    custom.insert("event_type".into(), json!(payload.event_type));
    if let Some(kind) = &payload.kind {
        custom.insert("kind".into(), pagerduty_detail(kind, shrink));
    }
    if let Some(name) = &payload.rule_name {
        custom.insert("report".into(), pagerduty_detail(name, shrink));
    }
    custom.insert("status".into(), pagerduty_detail(status, shrink));
    if let Some(source_type) = &payload.entity {
        custom.insert("source_type".into(), pagerduty_detail(source_type, shrink));
    }
    if let Some(count) = payload.matched_event_count {
        custom.insert("row_count".into(), json!(count));
    }
    custom.insert("created_at".into(), json!(payload.created_at.to_rfc3339()));
    if let Some(link) = button_link(payload) {
        custom.insert("link_url".into(), json!(link));
    }

    let mut event = json!({
        "routing_key": ctx.routing_key.unwrap_or_default(),
        "event_action": "trigger",
        "payload": {
            "summary": summary,
            "severity": "info",
            "source": source,
            "component": truncate(&title, PD_SUMMARY_MAX),
            "custom_details": Value::Object(custom),
        },
        "client": "nano SIEM",
    });
    if let Some(link) = button_link(payload) {
        event["client_url"] = json!(link);
        event["links"] = json!([ { "href": link, "text": "View in nano" } ]);
    }

    event
}

// ---------------------------------------------------------------------------
// Email (SMTP) — formatter seam only; delivery is a follow-up (no HTTP transport)
// ---------------------------------------------------------------------------

pub struct EmailFormatter;

impl ChannelFormatter for EmailFormatter {
    fn format(&self, payload: &WebhookPayload, _ctx: &FormatContext) -> Value {
        let title = title_of(payload);
        let severity = severity_of(payload);
        let subject = format!("[nano · {}] {}", severity.to_uppercase(), title);

        let mut lines = vec![
            format!("Severity: {}", severity.to_uppercase()),
            format!("Rule: {}", title),
        ];
        if let Some(entity) = &payload.entity {
            lines.push(format!("Entity: {entity}"));
        }
        if let Some(count) = payload.matched_event_count {
            lines.push(format!("Events: {count}"));
        }
        let event_ctx = extract_alert_context(payload);
        if let Some(details) = payload.details.as_ref() {
            for (label, value) in details {
                lines.push(format!("{label}: {value}"));
            }
        } else {
            for (label, value) in &event_ctx.facts {
                lines.push(format!("{label}: {value}"));
            }
        }
        if let Some(summary) = payload
            .summary
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(event_ctx.summary.as_deref())
        {
            lines.push(format!("Summary: {summary}"));
        }
        lines.push(format!("Time: {}", payload.created_at.to_rfc3339()));
        if let Some(link) = &payload.link_url {
            lines.push(format!("View: {link}"));
        }

        json!({ "subject": subject, "text": lines.join("\n") })
    }
}

/// Truncate to `max` chars (char-boundary safe), appending an ellipsis marker.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let keep = max.saturating_sub(1);
    let truncated: String = s.chars().take(keep).collect();
    format!("{truncated}…")
}

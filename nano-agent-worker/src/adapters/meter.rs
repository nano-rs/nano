// SPDX-License-Identifier: AGPL-3.0-or-later

//! Autonomous sweep metering (`SweepMeter`), budget limits, trail interleaving,
//! and supervisor-side JSONL capture parsing (`parse_capture`).
//!
//! Lifted cleanly from `nano-desktop`'s proven metering & partial-capture model.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::sandbox::neutralize_context_fences;

/// Maximum JSONL capture lines parsed per sweep.
pub const MAX_LEAD_LINES: usize = 5_000;

/// Maximum trail steps included in a sweep report.
pub const MAX_TRAIL_STEPS: usize = 500;

/// Maximum bytes scanned inside a single tool result for row counts.
pub const MAX_RESULT_SCAN: usize = 256 * 1024;

/// Wire `kind` for agent-authored `note_trail` breadcrumbs.
pub const BREADCRUMB_KIND: &str = "analysis";

/// Candidate finding recorded via `record-lead` / `mcp__hunt__record_lead`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LeadCandidate {
    pub entity_type: String,
    pub entity_value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    #[serde(default)]
    pub signals: Vec<String>,
    #[serde(default)]
    pub evidence_event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub narrative: Option<String>,
}

/// Durable environment fact recorded via `record-knowledge` / `mcp__hunt__record_knowledge`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeCandidate {
    pub category: String,
    pub subject: String,
    pub fact: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default)]
    pub evidence_event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_days: Option<i64>,
}

/// Confirmed-benign suppression recorded via `record-suppression` / `mcp__hunt__record_suppression`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuppressionCandidate {
    pub entity_type: String,
    pub entity_value: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_days: Option<i64>,
    #[serde(default)]
    pub evidence_event_ids: Vec<String>,
}

/// Detection rule proposal recorded via `propose-detection` / `mcp__hunt__propose_detection`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionProposalCandidate {
    pub title: String,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default)]
    pub evidence_event_ids: Vec<String>,
}

/// One step in a sweep's path (`SweepReport.trail`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrailStep {
    pub kind: String,
    pub detail: String,
    pub rows_matched: u64,
    pub rows_read: u64,
}

/// A trail step stamped with observation time so stream steps and breadcrumbs interleave.
#[derive(Debug, Clone, PartialEq)]
pub struct TimedStep {
    pub at: DateTime<Utc>,
    pub step: TrailStep,
}

/// Observed runner spend across a sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetUsage {
    pub turns: u32,
    pub tool_calls: u32,
    pub rows_read: u64,
    pub wall_seconds: u64,
}

/// Hard budget ceiling enforced by the supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub max_turns: u32,
    pub max_tool_calls: u32,
    pub max_rows: u64,
    pub max_wall_seconds: u64,
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            max_turns: 40,
            max_tool_calls: 120,
            max_rows: 5_000,
            max_wall_seconds: 900,
        }
    }
}

impl BudgetLimits {
    pub fn breached(&self, usage: &BudgetUsage) -> bool {
        usage.turns >= self.max_turns
            || usage.tool_calls >= self.max_tool_calls
            || usage.rows_read >= self.max_rows
    }
}

/// Parsed contents of the supervisor-owned sweep capture JSONL file.
#[derive(Debug, Default, PartialEq)]
pub struct Captured {
    pub leads: Vec<LeadCandidate>,
    pub trail: Vec<TimedStep>,
    pub knowledge: Vec<KnowledgeCandidate>,
    pub suppressions: Vec<SuppressionCandidate>,
    pub detections: Vec<DetectionProposalCandidate>,
    pub malformed: usize,
    pub unknown_kinds: usize,
    pub line_limit_reached: bool,
}

/// Parse supervisor-owned capture JSONL. Bad/torn lines are counted and skipped, never fatal.
pub fn parse_capture(body: &str) -> Captured {
    let mut out = Captured::default();
    let mut lines = body.lines();
    for line in lines.by_ref().take(MAX_LEAD_LINES) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            out.malformed += 1;
            continue;
        };
        match value.get("kind").and_then(Value::as_str) {
            None | Some("lead") => match serde_json::from_value::<LeadCandidate>(value) {
                Ok(lead)
                    if !lead.entity_type.trim().is_empty()
                        && !lead.entity_value.trim().is_empty() =>
                {
                    out.leads.push(lead);
                }
                Ok(_) | Err(_) => out.malformed += 1,
            },
            Some("trail") => match breadcrumb_step(&value) {
                Some(step) => out.trail.push(step),
                None => out.malformed += 1,
            },
            Some("knowledge") => match serde_json::from_value::<KnowledgeCandidate>(value) {
                Ok(fact)
                    if !fact.category.trim().is_empty()
                        && !fact.subject.trim().is_empty()
                        && !fact.fact.trim().is_empty() =>
                {
                    out.knowledge.push(fact);
                }
                Ok(_) | Err(_) => out.malformed += 1,
            },
            Some("suppression") => match serde_json::from_value::<SuppressionCandidate>(value) {
                Ok(s)
                    if !s.entity_type.trim().is_empty()
                        && !s.entity_value.trim().is_empty()
                        && !s.reason.trim().is_empty() =>
                {
                    out.suppressions.push(s);
                }
                Ok(_) | Err(_) => out.malformed += 1,
            },
            Some("detection_proposal") => {
                match serde_json::from_value::<DetectionProposalCandidate>(value) {
                    Ok(d) if !d.title.trim().is_empty() && !d.query.trim().is_empty() => {
                        out.detections.push(d);
                    }
                    Ok(_) | Err(_) => out.malformed += 1,
                }
            }
            Some(_) => out.unknown_kinds += 1,
        }
    }
    out.line_limit_reached = lines.next().is_some();
    out
}

fn breadcrumb_step(value: &Value) -> Option<TimedStep> {
    let note = value
        .get("note")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|note| !note.is_empty())?;
    let at = value
        .get("at")
        .and_then(Value::as_str)
        .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
        .map(|at| at.with_timezone(&Utc))
        .unwrap_or(DateTime::<Utc>::MIN_UTC);
    Some(TimedStep {
        at,
        step: TrailStep {
            kind: BREADCRUMB_KIND.to_string(),
            detail: truncate(&neutralize_context_fences(&one_line(note)), 2_000),
            rows_matched: 0,
            rows_read: 0,
        },
    })
}

/// Interleave stream-observed steps and capture breadcrumbs in timestamp order,
/// collapsing adjacent duplicate `note_trail` entries.
pub fn merge_trail(mut steps: Vec<TimedStep>) -> Vec<TrailStep> {
    steps.sort_by_key(|step| step.at);
    let mut merged = Vec::new();
    for timed in steps {
        if merged.last().is_some_and(|previous: &TrailStep| {
            timed.step.kind == BREADCRUMB_KIND
                && previous.kind == timed.step.kind
                && previous.detail == timed.step.detail
        }) {
            continue;
        }
        merged.push(timed.step);
        if merged.len() >= MAX_TRAIL_STEPS {
            break;
        }
    }
    merged
}

/// Accumulates supervisor-measured turns, tool calls, rows read, and trail steps
/// from canonical Claude-shaped stream-json frames.
#[derive(Default)]
pub struct SweepMeter {
    pub turns: u32,
    pub tool_calls: u32,
    pub rows_read: u64,
    pub trail: Vec<TimedStep>,
    open: HashMap<String, (usize, bool)>,
}

impl SweepMeter {
    pub fn observe(&mut self, event: &Value) {
        self.observe_with_row_budget(event, u64::MAX);
    }

    pub fn observe_with_row_budget(&mut self, event: &Value, row_budget: u64) {
        match event.get("type").and_then(Value::as_str) {
            Some("assistant") => {
                self.turns = self.turns.saturating_add(1);
                let analysis = assistant_prose(event);
                if !analysis.is_empty() && self.trail.len() < MAX_TRAIL_STEPS {
                    self.trail.push(TimedStep {
                        at: Utc::now(),
                        step: TrailStep {
                            kind: "analysis".to_string(),
                            detail: analysis,
                            rows_matched: 0,
                            rows_read: 0,
                        },
                    });
                }
                for block in content_blocks(event) {
                    if block.get("type").and_then(Value::as_str) != Some("tool_use") {
                        continue;
                    }
                    self.tool_calls = self.tool_calls.saturating_add(1);
                    let name = block.get("name").and_then(Value::as_str).unwrap_or("");
                    let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                    let counts_rows = tool_counts_rows(name, &input);
                    let Some((kind, detail)) = classify_step(name, &input) else {
                        continue;
                    };
                    if self.trail.len() >= MAX_TRAIL_STEPS {
                        continue;
                    }
                    self.trail.push(TimedStep {
                        at: Utc::now(),
                        step: TrailStep {
                            kind,
                            detail: truncate(&detail, 2_000),
                            rows_matched: 0,
                            rows_read: 0,
                        },
                    });
                    if let Some(id) = block.get("id").and_then(Value::as_str) {
                        self.open
                            .insert(id.to_string(), (self.trail.len() - 1, counts_rows));
                    }
                }
            }
            Some("user") => {
                for block in content_blocks(event) {
                    if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                        continue;
                    }
                    let Some((index, counts_rows)) = block
                        .get("tool_use_id")
                        .and_then(Value::as_str)
                        .and_then(|id| self.open.remove(id))
                    else {
                        continue;
                    };
                    let text = result_text(block.get("content"));
                    let measured = if counts_rows {
                        measure_rows(&text)
                    } else {
                        RowMeasurement::default()
                    };
                    self.rows_read = if measured.exhausts_budget {
                        self.rows_read.max(row_budget)
                    } else {
                        self.rows_read.saturating_add(measured.read)
                    };
                    if let Some(timed) = self.trail.get_mut(index) {
                        timed.step.rows_matched = measured.matched;
                        timed.step.rows_read = measured.read;
                    }
                }
            }
            _ => {}
        }
    }

    pub fn usage(&self, wall_seconds: u64) -> BudgetUsage {
        BudgetUsage {
            turns: self.turns,
            tool_calls: self.tool_calls,
            rows_read: self.rows_read,
            wall_seconds,
        }
    }
}

fn content_blocks(event: &Value) -> Vec<Value> {
    event
        .pointer("/message/content")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn assistant_prose(event: &Value) -> String {
    let joined = content_blocks(event)
        .iter()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|block| block.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    truncate(&neutralize_context_fences(&one_line(&joined)), 2_000)
}

fn result_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

fn split_mcp_tool(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix("mcp__")?;
    let (server, tool) = rest.split_once("__")?;
    (!server.is_empty() && !tool.is_empty()).then_some((server, tool))
}

fn tool_counts_rows(name: &str, input: &Value) -> bool {
    if let Some((server, tool)) = split_mcp_tool(name) {
        return server == "nano"
            && matches!(
                tool,
                "search" | "query" | "get_field_values" | "get_rare_artifacts" | "get_new_artifacts"
            );
    }
    if name.eq_ignore_ascii_case("bash") || name.eq_ignore_ascii_case("shell") {
        let cmd = input
            .get("command")
            .or_else(|| input.get("cmd"))
            .and_then(Value::as_str)
            .unwrap_or("");
        return cmd.contains("nano-shim query");
    }
    false
}

fn classify_step(name: &str, input: &Value) -> Option<(String, String)> {
    if let Some((server, tool)) = split_mcp_tool(name) {
        if server == "hunt" {
            return classify_hunt_record(tool, input);
        }
        if server == "nano" {
            if matches!(tool, "search" | "query") {
                if let Some(q) = input
                    .get("query")
                    .or_else(|| input.get("npl"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|q| !q.is_empty())
                {
                    return Some(("search".to_string(), q.to_string()));
                }
            }
            return Some(("compute".to_string(), format!("{server}.{tool}")));
        }
        return Some(("compute".to_string(), format!("{server}.{tool}")));
    }

    let lower = name.to_ascii_lowercase();
    if ["shell", "bash", "command", "python", "write", "edit", "read"]
        .iter()
        .any(|t| lower.contains(t))
    {
        let action = input_text(input, &["command", "cmd", "path", "file_path"]);
        let detail = if action.is_empty() {
            name.to_string()
        } else {
            action
        };
        return Some(("script".to_string(), detail));
    }

    None
}

fn classify_hunt_record(tool: &str, input: &Value) -> Option<(String, String)> {
    let entity = || {
        let kind = input_text(input, &["entity_type"]);
        let value = input_text(input, &["entity_value"]);
        match (kind.is_empty(), value.is_empty()) {
            (false, false) => format!("{kind}:{value}"),
            (false, true) => kind,
            (true, false) => value,
            (true, true) => "unnamed entity".to_string(),
        }
    };
    match tool {
        "note_trail" => {
            let detail = input_text(input, &["note", "reasoning", "message", "detail"]);
            (!detail.is_empty()).then(|| (BREADCRUMB_KIND.to_string(), detail))
        }
        "record_lead" => Some((
            "finding".to_string(),
            join_step_detail(entity(), input_text(input, &["narrative"])),
        )),
        "record_knowledge" => {
            let category = input_text(input, &["category"]);
            let subject = input_text(input, &["subject"]);
            let identity = match (category.is_empty(), subject.is_empty()) {
                (false, false) => format!("{category}:{subject}"),
                (false, true) => category,
                (true, false) => subject,
                (true, true) => "environment fact".to_string(),
            };
            Some((
                "knowledge".to_string(),
                join_step_detail(identity, input_text(input, &["fact"])),
            ))
        }
        "record_suppression" => Some((
            "suppression".to_string(),
            join_step_detail(entity(), input_text(input, &["reason"])),
        )),
        "propose_detection" => Some((
            "detection".to_string(),
            join_step_detail(
                input_text(input, &["title"]),
                input_text(input, &["query"]),
            ),
        )),
        _ => None,
    }
}

fn join_step_detail(identity: String, explanation: String) -> String {
    if explanation.is_empty() {
        identity
    } else {
        format!("{identity} · {explanation}")
    }
}

fn input_text(input: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| input.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .unwrap_or_default()
        .to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RowMeasurement {
    matched: u64,
    read: u64,
    exhausts_budget: bool,
}

fn measure_rows(content: &str) -> RowMeasurement {
    let Some(value) = extract_json(content) else {
        return RowMeasurement::default();
    };
    let exhausts_budget = value
        .get("pivt_row_budget_exhausted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let num = |keys: &[&str]| -> Option<u64> {
        keys.iter().find_map(|key| {
            value
                .get(*key)
                .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
        })
    };
    let read = value
        .get("results")
        .or_else(|| value.get("rows"))
        .or_else(|| value.get("values"))
        .and_then(Value::as_array)
        .map(|rows| rows.len() as u64)
        .or_else(|| num(&["row_count", "rows_read", "returned", "count"]))
        .unwrap_or(0);
    let matched = num(&[
        "total",
        "total_rows",
        "total_count",
        "rows_matched",
        "matched",
    ])
    .unwrap_or(read)
    .max(read);
    RowMeasurement {
        matched,
        read,
        exhausts_budget,
    }
}

fn extract_json(text: &str) -> Option<Value> {
    if text.len() > MAX_RESULT_SCAN {
        return None;
    }
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    (end > start)
        .then(|| serde_json::from_str::<Value>(&text[start..=end]).ok())
        .flatten()
}

pub fn one_line(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    text.chars().take(max).collect()
}

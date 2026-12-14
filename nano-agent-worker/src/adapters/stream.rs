// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded stream reading, secret redaction on JSON frames, and assistant output parsing.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use crate::sandbox::redact_json_value;

/// Maximum bytes accepted in a single newline-delimited CLI stream-JSON event (8 MiB).
pub const MAX_EVENT_LINE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum aggregate stream bytes read from a single CLI execution (64 MiB).
pub const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;

/// Outcome of reading one bounded newline-delimited line.
#[derive(Debug, PartialEq, Eq)]
pub enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Read one newline-delimited provider event without unbounded allocation.
///
/// An oversized line is drained through its newline delimiter so callers can
/// continue or terminate cleanly, while retaining at most `limit` payload bytes.
pub async fn next_bounded_line<R>(reader: &mut R, limit: usize) -> std::io::Result<BoundedLine>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::with_capacity(limit.min(8 * 1024));
    let mut too_long = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if too_long {
                Ok(BoundedLine::TooLong)
            } else if line.is_empty() {
                Ok(BoundedLine::Eof)
            } else {
                Ok(BoundedLine::Line(line))
            };
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |index| index + 1);
        if !too_long {
            let content = newline.unwrap_or(consumed);
            let remaining = limit.saturating_sub(line.len());
            line.extend_from_slice(&available[..content.min(remaining)]);
            if content > remaining {
                too_long = true;
                line.clear();
            }
        }
        reader.consume(consumed);

        if newline.is_some() {
            if too_long {
                return Ok(BoundedLine::TooLong);
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(BoundedLine::Line(line));
        }
    }
}

/// Tracks total bytes consumed across a child's stdout stream against [`MAX_STREAM_BYTES`].
#[derive(Debug, Clone)]
pub struct StreamByteBudget {
    max_bytes: usize,
    consumed: usize,
}

impl StreamByteBudget {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            consumed: 0,
        }
    }

    /// Record `n` bytes; returns `Err` when the aggregate stream cap is exceeded.
    pub fn record(&mut self, n: usize) -> Result<(), usize> {
        self.consumed = self.consumed.saturating_add(n);
        if self.consumed > self.max_bytes {
            Err(self.consumed)
        } else {
            Ok(())
        }
    }

    pub fn consumed(&self) -> usize {
        self.consumed
    }
}

impl Default for StreamByteBudget {
    fn default() -> Self {
        Self::new(MAX_STREAM_BYTES)
    }
}

/// Token consumption attributed to one CLI invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_read_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_creation_tokens: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

impl TokenUsage {
    pub fn add_assign(&mut self, other: &TokenUsage) {
        self.prompt_tokens = self.prompt_tokens.saturating_add(other.prompt_tokens);
        self.completion_tokens = self.completion_tokens.saturating_add(other.completion_tokens);
        self.cache_read_tokens = self.cache_read_tokens.saturating_add(other.cache_read_tokens);
        self.cache_creation_tokens = self
            .cache_creation_tokens
            .saturating_add(other.cache_creation_tokens);
        self.total_tokens = self.prompt_tokens.saturating_add(self.completion_tokens);
    }

    pub fn recompute_total(&mut self) {
        if self.total_tokens == 0 {
            self.total_tokens = self.prompt_tokens.saturating_add(self.completion_tokens);
        }
    }
}

/// Live streaming delta emitted during a one-shot completion for OpenAI SSE responses.
#[derive(Debug, Clone)]
pub enum StreamDelta {
    Content(String),
    Done,
}

/// Parse a raw JSON line and scrub any embedded secrets before emitting or storing.
pub fn parse_and_redact_frame(line: &[u8], extra_secrets: &[&str]) -> Option<Value> {
    let text = std::str::from_utf8(line).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let mut val = serde_json::from_str::<Value>(text).ok()?;
    redact_json_value(&mut val, extra_secrets);
    Some(val)
}

/// Extract assistant text blocks from a canonical Claude-shaped stream-json frame.
pub fn extract_assistant_frame_text(frame: &Value) -> Option<String> {
    if frame.get("type").and_then(Value::as_str) != Some("assistant") {
        return None;
    }
    let blocks = frame.pointer("/message/content")?.as_array()?;
    let joined: String = blocks
        .iter()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|b| b.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("");
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

/// Extract token usage and optional USD cost from a `usage` object in any CLI dialect
/// (Claude `result`, Codex `turn.completed`, or Agy `step_update`/`result`).
pub fn extract_usage_and_cost(frame: &Value) -> (Option<TokenUsage>, Option<f64>) {
    let usage_obj = frame
        .get("usage")
        .or_else(|| frame.pointer("/result/usage"))
        .or_else(|| frame.pointer("/step_update/usage"))
        .or_else(|| frame.pointer("/message/usage"));

    let usage = usage_obj.and_then(|u| {
        let prompt = u
            .get("input_tokens")
            .or_else(|| u.get("prompt_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let completion = u
            .get("output_tokens")
            .or_else(|| u.get("completion_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cache_read = u
            .get("cache_read_input_tokens")
            .or_else(|| u.get("cached_input_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cache_create = u
            .get("cache_creation_input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = u
            .get("total_tokens")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| prompt.saturating_add(completion));
        if prompt == 0 && completion == 0 && cache_read == 0 && cache_create == 0 && total == 0 {
            None
        } else {
            Some(TokenUsage {
                prompt_tokens: prompt,
                completion_tokens: completion,
                total_tokens: total,
                cache_read_tokens: cache_read,
                cache_creation_tokens: cache_create,
            })
        }
    });

    let cost = frame
        .get("total_cost_usd")
        .or_else(|| frame.get("cost_usd"))
        .or_else(|| frame.pointer("/result/total_cost_usd"))
        .or_else(|| frame.pointer("/result/cost_usd"))
        .or_else(|| usage_obj.and_then(|u| u.get("cost_usd")))
        .and_then(Value::as_f64)
        .filter(|c| c.is_finite() && *c >= 0.0);

    (usage, cost)
}

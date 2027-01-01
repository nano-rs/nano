// SPDX-License-Identifier: AGPL-3.0-or-later

//! Time-Bounded Rule Exception Leases & Scheduled Re-Review (NAN-6447).
//!
//! Tracks expiring rule exceptions created when an analyst approves a Rule
//! Tuner proposal with a TTL (`1..=365` days). Captures `pre_exception_query`
//! and `applied_query` snapshots so an exception can be safely reverted later
//! without clobbering unrelated edits (or returns a structured `409 Conflict`
//! with diff context if the live rule diverged).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use std::collections::HashMap;
use thiserror::Error;
use uuid::Uuid;

use crate::detection::materialized_view::{acquire_rule_runtime_lock, MaterializedViewGenerator};
use crate::tuning::scope::TuningScope;
use crate::tuning::types::{
    build_rule_metadata_snapshot, RuleMetadataSnapshotInput, RuleScopeGuard, RuleVersion,
};
use crate::tuning::versions::{RuleVersionBaseline, RuleVersionManager};
use nanosiem_core::models::DetectionRule;

/// Minimum allowed TTL for a rule exception lease (1 day).
pub const MIN_EXCEPTION_TTL_DAYS: u32 = 1;
/// Maximum allowed TTL for a rule exception lease (365 days).
pub const MAX_EXCEPTION_TTL_DAYS: u32 = 365;
/// Lead window before expiry when an active lease transitions to `review_due`.
pub const REVIEW_DUE_LEAD_DAYS: i64 = 7;
/// Default bounded batch size for the scheduled review-due sweep.
pub const DEFAULT_EXCEPTION_SWEEP_BATCH_LIMIT: i64 = 500;
/// Maximum batches processed per hourly sweep tick.
pub const DEFAULT_EXCEPTION_SWEEP_MAX_BATCHES: usize = 10;

/// Lifecycle state of a rule exception lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleExceptionStatus {
    Active,
    ReviewDue,
    Renewed,
    Removed,
    Permanent,
}

impl std::fmt::Display for RuleExceptionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => write!(f, "active"),
            Self::ReviewDue => write!(f, "review_due"),
            Self::Renewed => write!(f, "renewed"),
            Self::Removed => write!(f, "removed"),
            Self::Permanent => write!(f, "permanent"),
        }
    }
}

impl std::str::FromStr for RuleExceptionStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(Self::Active),
            "review_due" => Ok(Self::ReviewDue),
            "renewed" => Ok(Self::Renewed),
            "removed" => Ok(Self::Removed),
            "permanent" => Ok(Self::Permanent),
            other => Err(format!("Unknown rule exception status: {other}")),
        }
    }
}

/// Filter parameter for `GET /api/tuning/exceptions?status=...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleExceptionFilter {
    ReviewDue,
    Active,
    #[default]
    All,
}

/// Optional exception lease metadata passed into an atomic proposal approval.
#[derive(Debug, Clone)]
pub struct NewProposalExceptionLease {
    pub ttl_days: i32,
    pub exclusion_summary: String,
    pub created_by: Option<Uuid>,
}

/// Hydrated rule exception lease returned by the Rule Exception Re-Review API.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RuleExceptionLease {
    pub id: Uuid,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub proposal_id: Option<Uuid>,
    pub pre_exception_query: String,
    pub applied_query: String,
    pub exclusion_summary: String,
    pub ttl_days: Option<i32>,
    pub expires_at: Option<DateTime<Utc>>,
    pub status: RuleExceptionStatus,
    /// True when the lease has passed `expires_at` and has not been made permanent or removed.
    pub is_expired: bool,
    /// Whole days remaining until `expires_at` (negative when overdue, `None` when permanent).
    pub days_remaining: Option<i64>,
    pub created_by: Option<Uuid>,
    pub created_by_name: Option<String>,
    pub reviewed_by: Option<Uuid>,
    pub reviewed_by_name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub reviewed_at: Option<DateTime<Utc>>,
}

/// Paginated list response with total count and review-due badge count.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RuleExceptionListResult {
    pub exceptions: Vec<RuleExceptionLease>,
    pub total: i64,
    pub review_due_count: i64,
}

/// How an exception removal reconstructed the reverted detection query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionRemovalStrategy {
    /// Live rule query still matched `applied_query`, so `pre_exception_query` was restored verbatim.
    ExactRestore,
    /// Live rule was edited since approval, and the exact added exception clause was safely removed.
    ClauseRemoved,
}

/// Pure result of resolving how to remove an exception from a rule's live query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExceptionRemovalResolution {
    ExactRestore {
        restored_query: String,
    },
    ClauseRemoved {
        restored_query: String,
        removed_clause: String,
    },
    DivergedConflict {
        current_query: String,
        applied_query: String,
        pre_exception_query: String,
        exclusion_summary: String,
    },
}

/// Result returned after atomically removing a rule exception and creating a new rule version.
#[derive(Debug, Clone)]
pub struct RuleExceptionRemoveResult {
    pub lease: RuleExceptionLease,
    pub version_id: i32,
    pub restored_query: String,
    pub removal_strategy: ExceptionRemovalStrategy,
    pub runtime_sync_required: bool,
    pub runtime_sync_claimed: bool,
}

/// Row transitioned to `review_due` by the periodic leader sweeper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueExceptionLease {
    pub id: Uuid,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub proposal_id: Option<Uuid>,
    pub exclusion_summary: String,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Error)]
pub enum ExceptionLeaseError {
    #[error("ttl_days must be between {MIN_EXCEPTION_TTL_DAYS} and {MAX_EXCEPTION_TTL_DAYS} days (got {0})")]
    InvalidTtl(u32),
    #[error("Rule exception lease not found: {0}")]
    NotFound(Uuid),
    #[error("{0}")]
    Forbidden(String),
    #[error("Rule exception lease {0} has already been removed")]
    AlreadyRemoved(Uuid),
    #[error("Rule for exception lease {0} is archived")]
    RuleArchived(Uuid),
    #[error("Rule query diverged since this exception was applied; remove the exception clause manually in the Rule Editor")]
    DivergedQuery {
        current_query: String,
        applied_query: String,
        pre_exception_query: String,
        exclusion_summary: String,
    },
    #[error("Reverted query failed validation: {0}")]
    InvalidRestoredQuery(String),
    #[error("Reverted query is incompatible with real-time execution: {0}")]
    RealTimeValidation(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Validate a caller-supplied exception TTL (`1..=365` days).
pub fn validate_ttl_days(ttl_days: u32) -> Result<i32, ExceptionLeaseError> {
    if !(MIN_EXCEPTION_TTL_DAYS..=MAX_EXCEPTION_TTL_DAYS).contains(&ttl_days) {
        return Err(ExceptionLeaseError::InvalidTtl(ttl_days));
    }
    Ok(ttl_days as i32)
}

/// Compute `(is_expired, days_remaining)` for a rule exception lease at `now`.
pub fn compute_expiry_metrics(
    status: RuleExceptionStatus,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> (bool, Option<i64>) {
    if matches!(
        status,
        RuleExceptionStatus::Permanent | RuleExceptionStatus::Removed
    ) {
        return (false, None);
    }
    let Some(exp) = expires_at else {
        return (false, None);
    };
    let delta_secs = (exp - now).num_seconds();
    let is_expired = delta_secs <= 0;
    let days_remaining = if delta_secs >= 0 {
        // Round up partial positive days only if > 0? Floor matches standard
        // "0 days remaining" when < 24h left, while negative rounds toward -inf
        // so `-1` means expired within the last 24h.
        delta_secs / 86_400
    } else {
        // e.g. -1 second -> -1 day overdue, -86400 -> -1 day, -86401 -> -2 days
        (delta_secs - 86_399) / 86_400
    };
    (is_expired, Some(days_remaining))
}

/// Derive a concise, human-readable exclusion summary from the query diff and
/// proposal `changes_summary`.
pub fn compute_exclusion_summary(
    pre_exception_query: &str,
    applied_query: &str,
    changes_summary: &[String],
) -> String {
    if let Some(inserted) = extract_single_inserted_segment(pre_exception_query, applied_query) {
        let trimmed = inserted.trim();
        if !trimmed.is_empty() {
            return truncate_summary(trimmed, 500);
        }
    }
    if let Some(first) = changes_summary
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
    {
        return truncate_summary(first, 500);
    }
    let added_lines: Vec<&str> = applied_query
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !pre_exception_query
                    .lines()
                    .any(|orig| orig.trim() == *line)
        })
        .collect();
    if !added_lines.is_empty() {
        return truncate_summary(&added_lines.join(" ; "), 500);
    }
    "Query tuning exception".to_string()
}

fn truncate_summary(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

/// Normalize whitespace only outside quoted literals for clean clause splicing.
fn collapse_join(left: &str, right: &str) -> String {
    let l = left.trim_end();
    let r = right.trim_start();
    if l.is_empty() {
        return r.to_string();
    }
    if r.is_empty() {
        return l.to_string();
    }
    // Preserve newline if the original join had a line break
    if left.ends_with('\n') || right.starts_with('\n') {
        format!("{l}\n{r}")
    } else {
        format!("{l} {r}")
    }
}

/// Extract a single contiguous inserted segment between `pre` and `applied` when
/// `applied` is strictly `pre` with one contiguous clause inserted (the standard
/// tuning pattern: appending an exclusion filter before a pipe or at the end of
/// the search clause).
fn extract_single_inserted_segment(pre: &str, applied: &str) -> Option<String> {
    extract_single_inserted_span(pre, applied).map(|(start, end)| applied[start..end].to_string())
}

/// Extract the exact byte span `(start, end)` within `applied` of a single
/// contiguous inserted clause when `applied` is strictly `pre` plus one
/// token-boundary-aligned insertion.
fn extract_single_inserted_span(pre: &str, applied: &str) -> Option<(usize, usize)> {
    let pre_t = pre.trim();
    let app_lead = applied.len() - applied.trim_start().len();
    let app_t = applied.trim();
    if pre_t == app_t || app_t.len() <= pre_t.len() {
        return None;
    }

    let pre_bytes = pre_t.as_bytes();
    let app_bytes = app_t.as_bytes();

    // Longest common prefix aligned to a UTF-8 char boundary.
    let mut prefix_len = 0usize;
    let max_prefix = pre_bytes.len().min(app_bytes.len());
    while prefix_len < max_prefix && pre_bytes[prefix_len] == app_bytes[prefix_len] {
        prefix_len += 1;
    }
    while prefix_len > 0
        && (!pre_t.is_char_boundary(prefix_len) || !app_t.is_char_boundary(prefix_len))
    {
        prefix_len -= 1;
    }
    // Back off to a token boundary across BOTH `pre_t` and `app_t` (including when
    // `prefix_len == pre_t.len()`, so `class_uid=3002` -> `class_uid=30020` never
    // extracts `"0"` as an inserted clause).
    while prefix_len > 0 {
        let prev_is_boundary = is_clause_boundary_byte(pre_bytes[prefix_len - 1]);
        let pre_next_is_boundary =
            prefix_len == pre_bytes.len() || is_clause_boundary_byte(pre_bytes[prefix_len]);
        let app_next_is_boundary =
            prefix_len == app_bytes.len() || is_clause_boundary_byte(app_bytes[prefix_len]);
        if prev_is_boundary || (pre_next_is_boundary && app_next_is_boundary) {
            break;
        }
        prefix_len -= 1;
        while prefix_len > 0
            && (!pre_t.is_char_boundary(prefix_len) || !app_t.is_char_boundary(prefix_len))
        {
            prefix_len -= 1;
        }
    }

    // Longest common suffix after `prefix_len`.
    let rem_pre = pre_bytes.len() - prefix_len;
    let rem_app = app_bytes.len() - prefix_len;
    let mut suffix_len = 0usize;
    let max_suffix = rem_pre.min(rem_app);
    while suffix_len < max_suffix
        && pre_bytes[pre_bytes.len() - 1 - suffix_len]
            == app_bytes[app_bytes.len() - 1 - suffix_len]
    {
        suffix_len += 1;
    }
    while suffix_len > 0
        && (!pre_t.is_char_boundary(pre_t.len() - suffix_len)
            || !app_t.is_char_boundary(app_t.len() - suffix_len))
    {
        suffix_len -= 1;
    }
    // Symmetric token-boundary back-off on the suffix side so `class_uid=3002` ->
    // `xclass_uid=3002` never extracts `"x"`.
    while suffix_len > 0 {
        let pre_start = pre_bytes.len() - suffix_len;
        let app_start = app_bytes.len() - suffix_len;
        let next_is_boundary = is_clause_boundary_byte(pre_bytes[pre_start]);
        let pre_prev_is_boundary =
            pre_start == 0 || is_clause_boundary_byte(pre_bytes[pre_start - 1]);
        let app_prev_is_boundary =
            app_start == 0 || is_clause_boundary_byte(app_bytes[app_start - 1]);
        if next_is_boundary || (pre_prev_is_boundary && app_prev_is_boundary) {
            break;
        }
        suffix_len -= 1;
        while suffix_len > 0
            && (!pre_t.is_char_boundary(pre_t.len() - suffix_len)
                || !app_t.is_char_boundary(app_t.len() - suffix_len))
        {
            suffix_len -= 1;
        }
    }

    // True pure insertion means the remaining unmatched part of `pre` is only whitespace.
    let unmatched_pre = &pre_t[prefix_len..pre_t.len() - suffix_len];
    if !unmatched_pre.trim().is_empty() {
        return None;
    }

    let raw_start = prefix_len;
    let raw_end = app_t.len() - suffix_len;
    let inserted = &app_t[raw_start..raw_end];
    let trim_lead = inserted.len() - inserted.trim_start().len();
    let trimmed = inserted.trim();
    if trimmed.is_empty() {
        return None;
    }
    let abs_start = app_lead + raw_start + trim_lead;
    let abs_end = abs_start + trimmed.len();
    Some((abs_start, abs_end))
}

fn is_clause_boundary_byte(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'|' | b'(' | b')')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexByteKind {
    Code,
    String,
    Comment,
}

struct NplLexScan {
    byte_kind: Vec<LexByteKind>,
    boundary_in_code: Vec<bool>,
    boundary_paren_depth: Vec<u32>,
    boundary_pipe_segment: Vec<u32>,
}

/// Lexically scan an nPL query, tracking quoted strings, `//` and `/* */`
/// comments (matching `nanosiem_core::query::strip_comments`), parenthesis
/// nesting depth, and top-level pipe segment indices.
///
/// Returns `Err(())` if the query has unclosed quotes, unclosed block comments,
/// or unbalanced parentheses so callers fail safe to `DivergedConflict`.
fn scan_npl_lexical(input: &str) -> Result<NplLexScan, ()> {
    let len = input.len();
    let mut byte_kind = vec![LexByteKind::Code; len];
    let mut boundary_in_code = vec![false; len + 1];
    let mut boundary_paren_depth = vec![0u32; len + 1];
    let mut boundary_pipe_segment = vec![0u32; len + 1];

    let mut chars = input.char_indices().peekable();
    let mut in_string: Option<char> = None;
    let mut prev_char: Option<char> = None;
    let mut depth: u32 = 0;
    let mut pipe_seg: u32 = 0;

    while let Some((at, c)) = chars.next() {
        let c_len = c.len_utf8();

        if let Some(quote) = in_string {
            boundary_in_code[at] = false;
            boundary_paren_depth[at] = depth;
            boundary_pipe_segment[at] = pipe_seg;
            for b in &mut byte_kind[at..at + c_len] {
                *b = LexByteKind::String;
            }
            if c == quote {
                in_string = None;
            }
            prev_char = Some(c);
            continue;
        }

        // At this char boundary we are outside strings and comments.
        boundary_in_code[at] = true;
        boundary_paren_depth[at] = depth;
        boundary_pipe_segment[at] = pipe_seg;

        if c == '"' || c == '\'' {
            in_string = Some(c);
            for b in &mut byte_kind[at..at + c_len] {
                *b = LexByteKind::String;
            }
            prev_char = Some(c);
            continue;
        }

        let at_comment_boundary = prev_char.is_none_or(char::is_whitespace);
        if c == '/' && at_comment_boundary {
            match chars.peek().copied() {
                Some((next_at, '/')) => {
                    chars.next();
                    byte_kind[at] = LexByteKind::Comment;
                    boundary_in_code[next_at] = false;
                    boundary_paren_depth[next_at] = depth;
                    boundary_pipe_segment[next_at] = pipe_seg;
                    byte_kind[next_at] = LexByteKind::Comment;
                    while let Some(&(pos, ch)) = chars.peek() {
                        if ch == '\n' || ch == '\r' {
                            break;
                        }
                        chars.next();
                        boundary_in_code[pos] = false;
                        boundary_paren_depth[pos] = depth;
                        boundary_pipe_segment[pos] = pipe_seg;
                        for b in &mut byte_kind[pos..pos + ch.len_utf8()] {
                            *b = LexByteKind::Comment;
                        }
                    }
                    prev_char = Some(' ');
                    continue;
                }
                Some((next_at, '*')) => {
                    chars.next();
                    byte_kind[at] = LexByteKind::Comment;
                    boundary_in_code[next_at] = false;
                    boundary_paren_depth[next_at] = depth;
                    boundary_pipe_segment[next_at] = pipe_seg;
                    byte_kind[next_at] = LexByteKind::Comment;
                    let mut closed = false;
                    while let Some((pos, ch)) = chars.next() {
                        boundary_in_code[pos] = false;
                        boundary_paren_depth[pos] = depth;
                        boundary_pipe_segment[pos] = pipe_seg;
                        for b in &mut byte_kind[pos..pos + ch.len_utf8()] {
                            *b = LexByteKind::Comment;
                        }
                        if ch == '*' {
                            if let Some(&(slash_pos, '/')) = chars.peek() {
                                chars.next();
                                boundary_in_code[slash_pos] = false;
                                boundary_paren_depth[slash_pos] = depth;
                                boundary_pipe_segment[slash_pos] = pipe_seg;
                                byte_kind[slash_pos] = LexByteKind::Comment;
                                closed = true;
                                break;
                            }
                        }
                    }
                    if !closed {
                        return Err(());
                    }
                    prev_char = Some(' ');
                    continue;
                }
                _ => {}
            }
        }

        for b in &mut byte_kind[at..at + c_len] {
            *b = LexByteKind::Code;
        }
        match c {
            '(' => {
                depth = depth.checked_add(1).ok_or(())?;
            }
            ')' => {
                depth = depth.checked_sub(1).ok_or(())?;
            }
            '|' if depth == 0 => {
                pipe_seg = pipe_seg.checked_add(1).ok_or(())?;
            }
            _ => {}
        }
        prev_char = Some(c);
    }

    if in_string.is_some() || depth != 0 {
        return Err(());
    }

    boundary_in_code[len] = true;
    boundary_paren_depth[len] = 0;
    boundary_pipe_segment[len] = pipe_seg;

    Ok(NplLexScan {
        byte_kind,
        boundary_in_code,
        boundary_paren_depth,
        boundary_pipe_segment,
    })
}

fn is_boolean_hazard_keyword(tok: &str) -> bool {
    tok.eq_ignore_ascii_case("OR") || tok.eq_ignore_ascii_case("NOT")
}

/// Immediate preceding word token in the same pipe segment (skipping whitespace
/// and comments). Returns `None` at start-of-input, pipe/paren boundary, or
/// non-word token.
fn prev_code_token_in_segment<'a>(
    input: &'a str,
    scan: &NplLexScan,
    pos: usize,
) -> Option<&'a str> {
    let bytes = input.as_bytes();
    let mut i = pos;
    while i > 0 {
        let kind = scan.byte_kind[i - 1];
        if kind == LexByteKind::Comment
            || (kind == LexByteKind::Code && bytes[i - 1].is_ascii_whitespace())
        {
            i -= 1;
        } else {
            break;
        }
    }
    if i == 0 || scan.byte_kind[i - 1] != LexByteKind::Code {
        return None;
    }
    let last = bytes[i - 1];
    if !(last.is_ascii_alphanumeric() || last == b'_') {
        return None;
    }
    let mut start = i - 1;
    while start > 0
        && scan.byte_kind[start - 1] == LexByteKind::Code
        && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
    {
        start -= 1;
    }
    Some(&input[start..i])
}

/// Immediate following word token in the same pipe segment (skipping whitespace
/// and comments). Returns `None` at EOF, pipe/paren boundary, or non-word token.
fn next_code_token_in_segment<'a>(
    input: &'a str,
    scan: &NplLexScan,
    pos: usize,
) -> Option<&'a str> {
    let bytes = input.as_bytes();
    let mut i = pos;
    while i < bytes.len() {
        let kind = scan.byte_kind[i];
        if kind == LexByteKind::Comment
            || (kind == LexByteKind::Code && bytes[i].is_ascii_whitespace())
        {
            i += 1;
        } else {
            break;
        }
    }
    if i >= bytes.len() || scan.byte_kind[i] != LexByteKind::Code {
        return None;
    }
    let first = bytes[i];
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return None;
    }
    let mut end = i + 1;
    while end < bytes.len()
        && scan.byte_kind[end] == LexByteKind::Code
        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
    {
        end += 1;
    }
    Some(&input[i..end])
}

/// Verify that `[start..end]` in `input` is a lexically balanced, top-level
/// (`paren_depth == 0`) code span outside comments and quoted strings, whose
/// immediate neighboring tokens in the same pipe segment are neither `OR` nor `NOT`.
fn is_safe_top_level_span(
    input: &str,
    scan: &NplLexScan,
    start: usize,
    end: usize,
    expected_pipe_segment: Option<(u32, u32)>,
) -> bool {
    if start >= end || end > input.len() {
        return false;
    }
    if !has_valid_occurrence_boundaries(input, start, end) {
        return false;
    }
    if !scan.boundary_in_code[start] || !scan.boundary_in_code[end] {
        return false;
    }
    if scan.boundary_paren_depth[start] != 0 || scan.boundary_paren_depth[end] != 0 {
        return false;
    }
    // Must begin with an actual code token (not a comment or string literal) and
    // contain non-whitespace code.
    if scan.byte_kind[start] != LexByteKind::Code {
        return false;
    }
    let bytes = input.as_bytes();
    let has_code = (start..end)
        .any(|i| scan.byte_kind[i] == LexByteKind::Code && !bytes[i].is_ascii_whitespace());
    if !has_code {
        return false;
    }
    // The span itself must be lexically self-contained (balanced parens/quotes/comments).
    if scan_npl_lexical(&input[start..end]).is_err() {
        return false;
    }
    // Check pipe segment alignment against the original applied placement.
    let seg_start = scan.boundary_pipe_segment[start];
    let seg_delta = scan.boundary_pipe_segment[end].saturating_sub(seg_start);
    if let Some((expected_seg, expected_delta)) = expected_pipe_segment {
        if seg_start != expected_seg || seg_delta != expected_delta {
            return false;
        }
    }
    // Never remove a clause adjacent to OR / NOT boolean operators.
    if prev_code_token_in_segment(input, scan, start).is_some_and(is_boolean_hazard_keyword) {
        return false;
    }
    if next_code_token_in_segment(input, scan, end).is_some_and(is_boolean_hazard_keyword) {
        return false;
    }
    true
}

fn line_byte_ranges(input: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut offset = 0usize;
    for chunk in input.split_inclusive('\n') {
        let content_len = chunk.trim_end_matches(['\r', '\n']).len();
        ranges.push((offset, offset + content_len));
        offset += chunk.len();
    }
    if ranges.is_empty() && !input.is_empty() {
        ranges.push((0, input.len()));
    }
    ranges
}

fn has_valid_occurrence_boundaries(haystack: &str, start: usize, end: usize) -> bool {
    let before_ok = start == 0
        || haystack[..start]
            .as_bytes()
            .last()
            .copied()
            .is_some_and(is_clause_boundary_byte);
    let after_ok = end == haystack.len()
        || haystack[end..]
            .as_bytes()
            .first()
            .copied()
            .is_some_and(is_clause_boundary_byte);
    before_ok && after_ok
}

fn validate_npl_candidate(query: &str) -> bool {
    let stripped = nanosiem_core::query::strip_comments(query);
    let cleaned = stripped
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if cleaned.trim().is_empty() {
        return false;
    }
    nanosiem_core::parse_query(&cleaned).is_ok()
}

/// Safely determine how to remove an exception from a detection rule without
/// clobbering unrelated edits made after approval.
///
/// 1. If `current_live_query.trim() == applied_query.trim()`, restores
///    `pre_exception_query` cleanly (`ExactRestore`).
/// 2. Otherwise, if `applied_query` was formed by inserting a single contiguous
///    exclusion clause at top level (`paren_depth == 0`, outside comments/strings)
///    into `pre_exception_query`, AND that exact clause appears **exactly once**
///    in `current_live_query` at top level outside comments/strings, in the same
///    pipe segment, with no adjacent `OR`/`NOT` boolean operators, AND removing
///    it yields a valid parseable nPL query, returns `ClauseRemoved`.
/// 3. Otherwise (including unbalanced parens/quotes, occurrences inside `(...)`,
///    comments, strings, `OR`/`NOT` neighbors, or non-contiguous multi-line edits),
///    returns `DivergedConflict` so the API responds with `409 Conflict` and full
///    diff context instead of silently corrupting or overwriting analyst edits.
pub fn attempt_safe_exception_removal(
    pre_exception_query: &str,
    applied_query: &str,
    current_live_query: &str,
    exclusion_summary: &str,
) -> ExceptionRemovalResolution {
    if current_live_query.trim() == applied_query.trim() {
        return ExceptionRemovalResolution::ExactRestore {
            restored_query: pre_exception_query.to_string(),
        };
    }

    let conflict = || ExceptionRemovalResolution::DivergedConflict {
        current_query: current_live_query.to_string(),
        applied_query: applied_query.to_string(),
        pre_exception_query: pre_exception_query.to_string(),
        exclusion_summary: exclusion_summary.to_string(),
    };

    // Fail safe immediately on unbalanced parens, unclosed quotes, or unclosed block comments.
    let (Ok(_scan_pre), Ok(scan_app), Ok(scan_live)) = (
        scan_npl_lexical(pre_exception_query),
        scan_npl_lexical(applied_query),
        scan_npl_lexical(current_live_query),
    ) else {
        return conflict();
    };

    // Strategy A: single inserted top-level clause removal when uniquely present in live query.
    if let Some((app_start, app_end)) =
        extract_single_inserted_span(pre_exception_query, applied_query)
    {
        if is_safe_top_level_span(applied_query, &scan_app, app_start, app_end, None) {
            let inserted_clause = &applied_query[app_start..app_end];
            let target_seg = scan_app.boundary_pipe_segment[app_start];
            let target_delta = scan_app.boundary_pipe_segment[app_end].saturating_sub(target_seg);

            let matches: Vec<(usize, usize)> = current_live_query
                .match_indices(inserted_clause)
                .map(|(start, s)| (start, start + s.len()))
                .filter(|&(start, end)| {
                    is_safe_top_level_span(
                        current_live_query,
                        &scan_live,
                        start,
                        end,
                        Some((target_seg, target_delta)),
                    )
                })
                .collect();

            if matches.len() == 1 {
                let (start, end) = matches[0];
                let candidate =
                    collapse_join(&current_live_query[..start], &current_live_query[end..]);
                if candidate.trim() != current_live_query.trim()
                    && validate_npl_candidate(&candidate)
                {
                    return ExceptionRemovalResolution::ClauseRemoved {
                        restored_query: candidate,
                        removed_clause: inserted_clause.to_string(),
                    };
                }
            }
        }
    }

    // Strategy B: multi-line pure contiguous block addition uniquely present at top level.
    let pre_lines: Vec<&str> = pre_exception_query.lines().collect();
    let app_ranges = line_byte_ranges(applied_query);
    if app_ranges.len() > pre_lines.len() {
        let mut pre_idx = 0usize;
        let mut added_indices: Vec<usize> = Vec::new();
        let mut added_trimmed: Vec<&str> = Vec::new();
        for (idx, &(ls, le)) in app_ranges.iter().enumerate() {
            let trimmed = applied_query[ls..le].trim();
            if pre_idx < pre_lines.len() && pre_lines[pre_idx].trim() == trimmed {
                pre_idx += 1;
            } else if !trimmed.is_empty() {
                added_indices.push(idx);
                added_trimmed.push(trimmed);
            }
        }

        // Require all added non-empty lines to form a SINGLE contiguous block in `applied_query`.
        let contiguous_in_applied = !added_indices.is_empty()
            && added_indices.windows(2).all(|w| {
                // Allow only blank lines between two added lines in `applied_query`
                (w[0] + 1..w[1]).all(|mid| {
                    let (ms, me) = app_ranges[mid];
                    applied_query[ms..me].trim().is_empty()
                })
            });

        if pre_idx == pre_lines.len() && contiguous_in_applied {
            let first_idx = added_indices[0];
            let last_idx = *added_indices.last().unwrap();
            let raw_app_start = app_ranges[first_idx].0;
            let raw_app_end = app_ranges[last_idx].1;
            let app_block = &applied_query[raw_app_start..raw_app_end];
            let app_lead = app_block.len() - app_block.trim_start().len();
            let app_span_start = raw_app_start + app_lead;
            let app_span_end = app_span_start + app_block.trim().len();

            if is_safe_top_level_span(applied_query, &scan_app, app_span_start, app_span_end, None)
            {
                let target_seg = scan_app.boundary_pipe_segment[app_span_start];
                let target_delta =
                    scan_app.boundary_pipe_segment[app_span_end].saturating_sub(target_seg);

                let live_ranges = line_byte_ranges(current_live_query);
                let k = added_trimmed.len();
                let mut block_matches: Vec<(usize, usize)> = Vec::new();
                if live_ranges.len() >= k {
                    for start_line in 0..=(live_ranges.len() - k) {
                        let matched = (0..k).all(|j| {
                            let (ls, le) = live_ranges[start_line + j];
                            current_live_query[ls..le].trim() == added_trimmed[j]
                        });
                        if !matched {
                            continue;
                        }
                        let raw_s = live_ranges[start_line].0;
                        let raw_e = live_ranges[start_line + k - 1].1;
                        let slice = &current_live_query[raw_s..raw_e];
                        let lead = slice.len() - slice.trim_start().len();
                        let span_s = raw_s + lead;
                        let span_e = span_s + slice.trim().len();

                        // Every matched line must start in top-level Code (depth 0, outside comments/strings).
                        let all_lines_top_level = (0..k).all(|j| {
                            let (ls, le) = live_ranges[start_line + j];
                            let line = &current_live_query[ls..le];
                            let l_lead = line.len() - line.trim_start().len();
                            let pos = ls + l_lead;
                            pos < le
                                && scan_live.boundary_in_code[pos]
                                && scan_live.boundary_paren_depth[pos] == 0
                                && scan_live.byte_kind[pos] == LexByteKind::Code
                        });

                        if all_lines_top_level
                            && is_safe_top_level_span(
                                current_live_query,
                                &scan_live,
                                span_s,
                                span_e,
                                Some((target_seg, target_delta)),
                            )
                        {
                            block_matches.push((start_line, start_line + k));
                        }
                    }
                }

                if block_matches.len() == 1 {
                    let (rem_start, rem_end) = block_matches[0];
                    let remaining: Vec<&str> = live_ranges
                        .iter()
                        .enumerate()
                        .filter(|&(idx, _)| idx < rem_start || idx >= rem_end)
                        .map(|(_, &(ls, le))| &current_live_query[ls..le])
                        .collect();
                    let candidate = remaining.join("\n");
                    if candidate.trim() != current_live_query.trim()
                        && validate_npl_candidate(&candidate)
                    {
                        return ExceptionRemovalResolution::ClauseRemoved {
                            restored_query: candidate,
                            removed_clause: added_trimmed.join("\n"),
                        };
                    }
                }
            }
        }
    }

    conflict()
}

#[derive(Debug, FromRow)]
struct LeaseRow {
    id: Uuid,
    rule_id: Uuid,
    rule_name: String,
    proposal_id: Option<Uuid>,
    pre_exception_query: String,
    applied_query: String,
    exclusion_summary: String,
    ttl_days: Option<i32>,
    expires_at: Option<DateTime<Utc>>,
    status: String,
    created_by: Option<Uuid>,
    created_by_name: Option<String>,
    reviewed_by: Option<Uuid>,
    reviewed_by_name: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    reviewed_at: Option<DateTime<Utc>>,
}

impl LeaseRow {
    fn into_lease(self, now: DateTime<Utc>) -> RuleExceptionLease {
        let status = self
            .status
            .parse::<RuleExceptionStatus>()
            .unwrap_or(RuleExceptionStatus::Active);
        let (is_expired, days_remaining) = compute_expiry_metrics(status, self.expires_at, now);
        RuleExceptionLease {
            id: self.id,
            rule_id: self.rule_id,
            rule_name: self.rule_name,
            proposal_id: self.proposal_id,
            pre_exception_query: self.pre_exception_query,
            applied_query: self.applied_query,
            exclusion_summary: self.exclusion_summary,
            ttl_days: self.ttl_days,
            expires_at: self.expires_at,
            status,
            is_expired,
            days_remaining,
            created_by: self.created_by,
            created_by_name: self.created_by_name,
            reviewed_by: self.reviewed_by,
            reviewed_by_name: self.reviewed_by_name,
            created_at: self.created_at,
            updated_at: self.updated_at,
            reviewed_at: self.reviewed_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct LockedLeaseRule {
    rule_id: Uuid,
    proposal_id: Option<Uuid>,
    pre_exception_query: String,
    applied_query: String,
    exclusion_summary: String,
    lease_status: String,
    lease_source_types: Vec<String>,
    lease_source_types_complete: bool,
    rule_name: String,
    rule_tags: Vec<String>,
    rule_description: Option<String>,
    rule_author: Option<String>,
    rule_severity: String,
    rule_mode: String,
    rule_detection_mode: String,
    rule_archived: bool,
    rule_created_at: DateTime<Utc>,
    rule_dataset: String,
    rule_baseline_version: Option<i32>,
    rule_folder: Option<String>,
    rule_alert_mode: String,
    rule_mitre_tactics: Vec<String>,
    rule_mitre_techniques: Vec<String>,
    rule_playbook_selector_mode: String,
    rule_playbook_id: Option<Uuid>,
    rule_schedule_cron: Option<String>,
    rule_lookback_minutes: Option<i32>,
    rule_reference_url: Option<String>,
    current_query: String,
    rule_hints: serde_json::Value,
}

/// PostgreSQL repository for `rule_exception_leases`.
#[derive(Clone)]
pub struct RuleExceptionLeaseRepository {
    pool: PgPool,
}

impl RuleExceptionLeaseRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// List rule exception leases visible to the caller, filtered by status and
    /// scoped in SQL by `visible_rule_ids`, optional `excluded_rule_ids` (e.g.
    /// demo-session isolation), and per-source `TuningScope`.
    pub async fn list_leases(
        &self,
        filter: RuleExceptionFilter,
        limit: i64,
        offset: i64,
        visible_rule_ids: Option<&[Uuid]>,
        excluded_rule_ids: &[Uuid],
        scope: &TuningScope,
    ) -> Result<RuleExceptionListResult, ExceptionLeaseError> {
        let limit = limit.clamp(1, 200);
        let offset = offset.max(0);
        if let Some(ids) = visible_rule_ids {
            if ids.is_empty() {
                return Ok(RuleExceptionListResult {
                    exceptions: Vec::new(),
                    total: 0,
                    review_due_count: 0,
                });
            }
        }

        let mut base_where = String::from(" WHERE dr.archived = FALSE");
        let mut param_idx = 1usize;
        if visible_rule_ids.is_some() {
            base_where.push_str(&format!(" AND rel.rule_id = ANY(${param_idx}::uuid[])"));
            param_idx += 1;
        }
        let has_excluded = !excluded_rule_ids.is_empty();
        if has_excluded {
            base_where.push_str(&format!(" AND NOT (rel.rule_id = ANY(${param_idx}::uuid[]))"));
            param_idx += 1;
        }
        let scoped = !scope.is_unrestricted();
        if scoped {
            base_where.push_str(&TuningScope::sql_predicate(
                "rel.source_types",
                "rel.source_types_complete",
                param_idx,
            ));
            param_idx += 1;
        }

        let status_clause = match filter {
            RuleExceptionFilter::ReviewDue => " AND rel.status = 'review_due'",
            RuleExceptionFilter::Active => " AND rel.status IN ('active', 'renewed')",
            RuleExceptionFilter::All => "",
        };

        let count_sql = format!(
            "SELECT \
                COUNT(*) FILTER (WHERE TRUE{status_clause}) AS filtered_total, \
                COUNT(*) FILTER (WHERE rel.status = 'review_due') AS review_due_count \
             FROM rule_exception_leases rel \
             JOIN detection_rules dr ON dr.id = rel.rule_id{base_where}"
        );
        let mut count_q = sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(count_sql.as_str()));
        if let Some(ids) = visible_rule_ids {
            count_q = count_q.bind(ids);
        }
        if has_excluded {
            count_q = count_q.bind(excluded_rule_ids);
        }
        if scoped {
            count_q = count_q.bind(scope.deny_bind_values().to_vec());
        }
        let (total, review_due_count) = count_q.fetch_one(&self.pool).await?;

        let list_sql = format!(
            "SELECT \
                rel.id, rel.rule_id, dr.name AS rule_name, rel.proposal_id, \
                rel.pre_exception_query, rel.applied_query, rel.exclusion_summary, \
                rel.ttl_days, rel.expires_at, rel.status, \
                rel.created_by, cu.name AS created_by_name, \
                rel.reviewed_by, ru.name AS reviewed_by_name, \
                rel.created_at, rel.updated_at, rel.reviewed_at \
             FROM rule_exception_leases rel \
             JOIN detection_rules dr ON dr.id = rel.rule_id \
             LEFT JOIN users cu ON cu.id = rel.created_by \
             LEFT JOIN users ru ON ru.id = rel.reviewed_by\
             {base_where}{status_clause} \
             ORDER BY \
                CASE rel.status \
                    WHEN 'review_due' THEN 0 \
                    WHEN 'active' THEN 1 \
                    WHEN 'renewed' THEN 1 \
                    WHEN 'permanent' THEN 2 \
                    ELSE 3 \
                END ASC, \
                rel.expires_at ASC NULLS LAST, \
                rel.updated_at DESC \
             LIMIT ${limit_idx} OFFSET ${offset_idx}",
            limit_idx = param_idx,
            offset_idx = param_idx + 1,
        );
        let mut list_q = sqlx::query_as::<_, LeaseRow>(sqlx::AssertSqlSafe(list_sql.as_str()));
        if let Some(ids) = visible_rule_ids {
            list_q = list_q.bind(ids);
        }
        if has_excluded {
            list_q = list_q.bind(excluded_rule_ids);
        }
        if scoped {
            list_q = list_q.bind(scope.deny_bind_values().to_vec());
        }
        let rows = list_q
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await?;

        let now = Utc::now();
        let exceptions = rows.into_iter().map(|r| r.into_lease(now)).collect();

        Ok(RuleExceptionListResult {
            exceptions,
            total,
            review_due_count,
        })
    }

    async fn fetch_lease_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        lease_id: Uuid,
    ) -> Result<RuleExceptionLease, ExceptionLeaseError> {
        let row = sqlx::query_as::<_, LeaseRow>(
            r#"
            SELECT
                rel.id, rel.rule_id, dr.name AS rule_name, rel.proposal_id,
                rel.pre_exception_query, rel.applied_query, rel.exclusion_summary,
                rel.ttl_days, rel.expires_at, rel.status,
                rel.created_by, cu.name AS created_by_name,
                rel.reviewed_by, ru.name AS reviewed_by_name,
                rel.created_at, rel.updated_at, rel.reviewed_at
            FROM rule_exception_leases rel
            JOIN detection_rules dr ON dr.id = rel.rule_id
            LEFT JOIN users cu ON cu.id = rel.created_by
            LEFT JOIN users ru ON ru.id = rel.reviewed_by
            WHERE rel.id = $1
            "#,
        )
        .bind(lease_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ExceptionLeaseError::NotFound(lease_id))?;

        Ok(row.into_lease(Utc::now()))
    }

    async fn lock_lease_and_rule(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        lease_id: Uuid,
        scope: &TuningScope,
        rule_scope_guard: &RuleScopeGuard,
    ) -> Result<LockedLeaseRule, ExceptionLeaseError> {
        let locked = sqlx::query_as::<_, LockedLeaseRule>(
            r#"
            SELECT
                rel.rule_id,
                rel.proposal_id,
                rel.pre_exception_query,
                rel.applied_query,
                rel.exclusion_summary,
                rel.status AS lease_status,
                rel.source_types AS lease_source_types,
                rel.source_types_complete AS lease_source_types_complete,
                dr.name AS rule_name,
                COALESCE(dr.tags, '{}'::text[]) AS rule_tags,
                dr.description AS rule_description,
                dr.author AS rule_author,
                dr.severity AS rule_severity,
                dr.mode AS rule_mode,
                dr.detection_mode AS rule_detection_mode,
                dr.archived AS rule_archived,
                dr.created_at AS rule_created_at,
                LOWER(COALESCE(dr.dataset, 'logs')) AS rule_dataset,
                dr.baseline_version AS rule_baseline_version,
                dr.folder AS rule_folder,
                COALESCE(dr.alert_mode, 'grouped') AS rule_alert_mode,
                COALESCE(dr.mitre_tactics, '{}'::text[]) AS rule_mitre_tactics,
                COALESCE(dr.mitre_techniques, '{}'::text[]) AS rule_mitre_techniques,
                COALESCE(dr.playbook_selector_mode, 'none') AS rule_playbook_selector_mode,
                dr.playbook_id AS rule_playbook_id,
                dr.schedule_cron AS rule_schedule_cron,
                dr.lookback_minutes AS rule_lookback_minutes,
                dr.reference_url AS rule_reference_url,
                dr.query AS current_query,
                COALESCE(dr.ai_triage_hints, '{}'::jsonb) AS rule_hints
            FROM rule_exception_leases rel
            JOIN detection_rules dr ON dr.id = rel.rule_id
            WHERE rel.id = $1
            FOR UPDATE OF rel, dr
            "#,
        )
        .bind(lease_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ExceptionLeaseError::NotFound(lease_id))?;

        if !scope.allows(
            &locked.lease_source_types,
            locked.lease_source_types_complete,
        ) {
            return Err(ExceptionLeaseError::NotFound(lease_id));
        }
        if locked.rule_archived {
            return Err(ExceptionLeaseError::RuleArchived(lease_id));
        }
        nanosiem_core::auth::check_caller_can_mutate_rule_scope(
            &locked.rule_tags,
            rule_scope_guard.caller_tenant.as_deref(),
            rule_scope_guard.is_unscoped_system_admin,
        )
        .map_err(|e| ExceptionLeaseError::Forbidden(e.to_string()))?;

        Ok(locked)
    }

    /// Renew a rule exception lease for `ttl_days` (`1..=365`), resetting
    /// `status = 'active'` and extending `expires_at`.
    pub async fn renew_lease(
        &self,
        lease_id: Uuid,
        ttl_days: u32,
        reviewer_id: Uuid,
        scope: &TuningScope,
        rule_scope_guard: &RuleScopeGuard,
    ) -> Result<(RuleExceptionLease, RuleExceptionStatus), ExceptionLeaseError> {
        let ttl_days = validate_ttl_days(ttl_days)?;
        let mut tx = self.pool.begin().await?;
        let locked = Self::lock_lease_and_rule(&mut tx, lease_id, scope, rule_scope_guard).await?;

        let prev_status = locked
            .lease_status
            .parse::<RuleExceptionStatus>()
            .unwrap_or(RuleExceptionStatus::Active);
        if prev_status == RuleExceptionStatus::Removed {
            return Err(ExceptionLeaseError::AlreadyRemoved(lease_id));
        }

        sqlx::query(
            r#"
            UPDATE rule_exception_leases
            SET status = 'active',
                ttl_days = $2,
                expires_at = NOW() + make_interval(days => $2),
                reviewed_by = $3,
                reviewed_at = NOW(),
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(lease_id)
        .bind(ttl_days)
        .bind(reviewer_id)
        .execute(&mut *tx)
        .await?;

        let lease = Self::fetch_lease_in_tx(&mut tx, lease_id).await?;
        tx.commit().await?;
        Ok((lease, prev_status))
    }

    /// Mark a rule exception lease as permanent (`ttl_days = NULL`, `expires_at = NULL`).
    pub async fn make_lease_permanent(
        &self,
        lease_id: Uuid,
        reviewer_id: Uuid,
        scope: &TuningScope,
        rule_scope_guard: &RuleScopeGuard,
    ) -> Result<(RuleExceptionLease, RuleExceptionStatus), ExceptionLeaseError> {
        let mut tx = self.pool.begin().await?;
        let locked = Self::lock_lease_and_rule(&mut tx, lease_id, scope, rule_scope_guard).await?;

        let prev_status = locked
            .lease_status
            .parse::<RuleExceptionStatus>()
            .unwrap_or(RuleExceptionStatus::Active);
        if prev_status == RuleExceptionStatus::Removed {
            return Err(ExceptionLeaseError::AlreadyRemoved(lease_id));
        }

        sqlx::query(
            r#"
            UPDATE rule_exception_leases
            SET status = 'permanent',
                ttl_days = NULL,
                expires_at = NULL,
                reviewed_by = $2,
                reviewed_at = NOW(),
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(lease_id)
        .bind(reviewer_id)
        .execute(&mut *tx)
        .await?;

        let lease = Self::fetch_lease_in_tx(&mut tx, lease_id).await?;
        tx.commit().await?;
        Ok((lease, prev_status))
    }

    /// Safely remove a rule exception from its detection rule, creating a new
    /// `detection_rule_versions` entry inside one atomic transaction.
    ///
    /// Acquires the per-rule runtime lock BEFORE opening `&mut tx` and never
    /// acquires a second `PgPool` connection while `&mut tx` is open.
    /// `realtime_nano_validator` (when `nano_ocsf_mode == true`) is evaluated
    /// under the `FOR UPDATE` row lock so concurrent rule/mode edits cannot
    /// create a TOCTOU window.
    #[allow(clippy::too_many_arguments)]
    pub async fn remove_lease_and_revert_rule<F>(
        &self,
        lease_id: Uuid,
        reviewer_id: Uuid,
        reason: Option<&str>,
        scope: &TuningScope,
        rule_scope_guard: &RuleScopeGuard,
        realtime_validator: Option<&MaterializedViewGenerator>,
        nano_ocsf_mode: bool,
        realtime_nano_validator: Option<F>,
        runtime_sync_owner: Option<&str>,
    ) -> Result<RuleExceptionRemoveResult, ExceptionLeaseError>
    where
        F: Fn(&str) -> Result<(), String>,
    {
        let target_rule_id: Uuid =
            sqlx::query_scalar("SELECT rule_id FROM rule_exception_leases WHERE id = $1")
                .bind(lease_id)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(ExceptionLeaseError::NotFound(lease_id))?;

        let _runtime_lock = acquire_rule_runtime_lock(&self.pool, target_rule_id).await?;
        let mut tx = self.pool.begin().await?;
        let locked = Self::lock_lease_and_rule(&mut tx, lease_id, scope, rule_scope_guard).await?;
        if locked.rule_id != target_rule_id {
            return Err(ExceptionLeaseError::NotFound(lease_id));
        }

        if locked.lease_status == "removed" {
            return Err(ExceptionLeaseError::AlreadyRemoved(lease_id));
        }

        let (restored_query, removal_strategy) = match attempt_safe_exception_removal(
            &locked.pre_exception_query,
            &locked.applied_query,
            &locked.current_query,
            &locked.exclusion_summary,
        ) {
            ExceptionRemovalResolution::ExactRestore { restored_query } => {
                (restored_query, ExceptionRemovalStrategy::ExactRestore)
            }
            ExceptionRemovalResolution::ClauseRemoved { restored_query, .. } => {
                (restored_query, ExceptionRemovalStrategy::ClauseRemoved)
            }
            ExceptionRemovalResolution::DivergedConflict {
                current_query,
                applied_query,
                pre_exception_query,
                exclusion_summary,
            } => {
                return Err(ExceptionLeaseError::DivergedQuery {
                    current_query,
                    applied_query,
                    pre_exception_query,
                    exclusion_summary,
                });
            }
        };

        let stripped = nanosiem_core::query::strip_comments(&restored_query);
        let parsed = nanosiem_core::parse_query(&stripped)
            .map_err(|e| ExceptionLeaseError::InvalidRestoredQuery(e.to_string()))?;

        if locked.rule_mode == "alerting" && !nano_ocsf_mode {
            nanosiem_core::search::query_processing::check_prevalence_pushdown_eligible(&parsed)
                .map_err(|reason| {
                    ExceptionLeaseError::InvalidRestoredQuery(format!(
                        "Reverted query cannot run in Alerting mode: {reason}"
                    ))
                })?;
        }

        if locked.rule_detection_mode == "real-time" {
            if nano_ocsf_mode {
                if let Some(validate_nano) = realtime_nano_validator {
                    validate_nano(&restored_query)
                        .map_err(ExceptionLeaseError::RealTimeValidation)?;
                }
            } else {
                let validator = realtime_validator.ok_or_else(|| {
                    ExceptionLeaseError::RealTimeValidation(
                        "the caller did not provide the materialized-view validator".to_string(),
                    )
                })?;
                let mut prospective = sqlx::query_as::<_, DetectionRule>(
                    "SELECT * FROM detection_rules WHERE id = $1",
                )
                .bind(locked.rule_id)
                .fetch_one(&mut *tx)
                .await?;
                prospective.query = restored_query.clone();
                validator
                    .generate_view_ddl(&prospective)
                    .map_err(|e| ExceptionLeaseError::RealTimeValidation(e.to_string()))?;
            }
        }

        sqlx::query("UPDATE detection_rules SET query = $1, updated_at = NOW() WHERE id = $2")
            .bind(&restored_query)
            .bind(locked.rule_id)
            .execute(&mut *tx)
            .await?;

        let enabled = locked.rule_mode != "staging" && locked.rule_mode != "paused";
        let snapshot = build_rule_metadata_snapshot(RuleMetadataSnapshotInput {
            author: locked.rule_author.as_deref(),
            mode: &locked.rule_mode,
            detection_mode: &locked.rule_detection_mode,
            dataset: Some(locked.rule_dataset.as_str()),
            baseline_version: locked.rule_baseline_version,
            folder: locked.rule_folder.as_deref(),
            alert_mode: &locked.rule_alert_mode,
            mitre_tactics: &locked.rule_mitre_tactics,
            mitre_techniques: &locked.rule_mitre_techniques,
            tags: &locked.rule_tags,
            playbook_selector_mode: &locked.rule_playbook_selector_mode,
            playbook_id: locked.rule_playbook_id,
            schedule_cron: locked.rule_schedule_cron.as_deref(),
            lookback_minutes: locked.rule_lookback_minutes,
            reference_url: locked.rule_reference_url.as_deref(),
            ai_triage_hints: locked.rule_hints.clone(),
        });
        let baseline = RuleVersionBaseline {
            query: locked.current_query.clone(),
            name: locked.rule_name.clone(),
            description: locked.rule_description.clone(),
            severity: locked.rule_severity.clone(),
            enabled,
            created_at: locked.rule_created_at,
            metadata_snapshot: Some(snapshot.clone()),
        };
        let change_reason = match reason.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => format!(
                "Rule exception removed ({}): {}",
                locked.exclusion_summary, r
            ),
            None => format!("Rule exception removed: {}", locked.exclusion_summary),
        };
        let version = RuleVersion {
            id: 0,
            rule_id: locked.rule_id,
            version_number: 0,
            query: restored_query.clone(),
            name: locked.rule_name.clone(),
            description: locked.rule_description.clone(),
            severity: locked.rule_severity.clone(),
            enabled,
            is_active: true,
            created_at: Utc::now(),
            created_by: Some(reviewer_id),
            change_reason,
            tuning_proposal_id: locked.proposal_id,
            reverted_from_version: None,
            metadata_snapshot: Some(snapshot),
        };
        let version_id =
            RuleVersionManager::insert_version_with_baseline_in_tx(&mut tx, Some(&baseline), &version)
                .await?;

        // Both ClickHouse materialized views and NanoStore Tier-0 real-time
        // evaluators require runtime reconciliation when a real-time rule's
        // query changes (matching `proposal_requires_runtime_sync`).
        let runtime_sync_required = locked.rule_detection_mode == "real-time";
        let runtime_sync_claimed = runtime_sync_required && runtime_sync_owner.is_some();
        if runtime_sync_required {
            sqlx::query(
                r#"
                INSERT INTO detection_rule_runtime_sync_jobs (
                    rule_id, desired_version_id, status, attempts,
                    claimed_by, claimed_at, last_error
                )
                VALUES (
                    $1, $2, 'pending', 0, $3::TEXT,
                    CASE WHEN $3::TEXT IS NULL THEN NULL ELSE NOW() END,
                    NULL
                )
                ON CONFLICT (rule_id) DO UPDATE SET
                    desired_version_id = EXCLUDED.desired_version_id,
                    status = 'pending',
                    attempts = 0,
                    claimed_by = EXCLUDED.claimed_by,
                    claimed_at = EXCLUDED.claimed_at,
                    last_error = NULL,
                    updated_at = NOW()
                "#,
            )
            .bind(locked.rule_id)
            .bind(version_id)
            .bind(runtime_sync_owner)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            r#"
            UPDATE rule_exception_leases
            SET status = 'removed',
                reviewed_by = $2,
                reviewed_at = NOW(),
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(lease_id)
        .bind(reviewer_id)
        .execute(&mut *tx)
        .await?;

        let lease = Self::fetch_lease_in_tx(&mut tx, lease_id).await?;
        tx.commit().await?;

        Ok(RuleExceptionRemoveResult {
            lease,
            version_id,
            restored_query,
            removal_strategy,
            runtime_sync_required,
            runtime_sync_claimed,
        })
    }

    /// Periodic bounded sweep: transitions `active` (or `renewed`) rule exception
    /// leases expiring within [`REVIEW_DUE_LEAD_DAYS`] (or already expired) to
    /// `status = 'review_due'`, returning the transitioned rows for audit logging.
    pub async fn sweep_due_leases(
        &self,
        batch_limit: i64,
        max_batches: usize,
    ) -> Result<Vec<DueExceptionLease>, ExceptionLeaseError> {
        let batch_limit = batch_limit.clamp(1, 2_000);
        let max_batches = max_batches.clamp(1, 50);
        let mut transitioned = Vec::new();

        for _ in 0..max_batches {
            let rows: Vec<(Uuid, Uuid, Option<Uuid>, String, Option<DateTime<Utc>>)> =
                sqlx::query_as(
                    r#"
                    WITH due AS (
                        SELECT rel.id
                        FROM rule_exception_leases rel
                        WHERE rel.status IN ('active', 'renewed')
                          AND rel.expires_at IS NOT NULL
                          AND rel.expires_at <= NOW() + make_interval(days => $2)
                        ORDER BY rel.expires_at ASC
                        LIMIT $1
                        FOR UPDATE SKIP LOCKED
                    )
                    UPDATE rule_exception_leases rel
                    SET status = 'review_due',
                        updated_at = NOW()
                    FROM due
                    WHERE rel.id = due.id
                    RETURNING rel.id, rel.rule_id, rel.proposal_id, rel.exclusion_summary, rel.expires_at
                    "#,
                )
                .bind(batch_limit)
                .bind(REVIEW_DUE_LEAD_DAYS as i32)
                .fetch_all(&self.pool)
                .await?;

            if rows.is_empty() {
                break;
            }
            let batch_len = rows.len() as i64;
            let rule_ids: Vec<Uuid> = rows.iter().map(|(_, rid, _, _, _)| *rid).collect();
            let rule_names: HashMap<Uuid, String> = sqlx::query_as::<_, (Uuid, String)>(
                "SELECT id, name FROM detection_rules WHERE id = ANY($1::uuid[])",
            )
            .bind(&rule_ids)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .collect();

            for (id, rule_id, proposal_id, exclusion_summary, expires_at) in rows {
                let rule_name = rule_names
                    .get(&rule_id)
                    .cloned()
                    .unwrap_or_else(|| rule_id.to_string());
                transitioned.push(DueExceptionLease {
                    id,
                    rule_id,
                    rule_name,
                    proposal_id,
                    exclusion_summary,
                    expires_at,
                });
            }

            if batch_len < batch_limit {
                break;
            }
        }

        Ok(transitioned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};

    #[test]
    fn ttl_validation_enforces_1_to_365_days() {
        assert_eq!(validate_ttl_days(1).unwrap(), 1);
        assert_eq!(validate_ttl_days(30).unwrap(), 30);
        assert_eq!(validate_ttl_days(90).unwrap(), 90);
        assert_eq!(validate_ttl_days(365).unwrap(), 365);

        assert!(matches!(
            validate_ttl_days(0),
            Err(ExceptionLeaseError::InvalidTtl(0))
        ));
        assert!(matches!(
            validate_ttl_days(366),
            Err(ExceptionLeaseError::InvalidTtl(366))
        ));
        assert!(matches!(
            validate_ttl_days(u32::MAX),
            Err(ExceptionLeaseError::InvalidTtl(_))
        ));
    }

    #[test]
    fn expiry_metrics_distinguish_active_expiring_expired_and_permanent() {
        let now = Utc.with_ymd_and_hms(2026, 7, 15, 12, 0, 0).unwrap();

        assert_eq!(
            compute_expiry_metrics(RuleExceptionStatus::Active, Some(now + Duration::days(30)), now),
            (false, Some(30))
        );
        assert_eq!(
            compute_expiry_metrics(RuleExceptionStatus::ReviewDue, Some(now + Duration::hours(12)), now),
            (false, Some(0))
        );
        assert_eq!(
            compute_expiry_metrics(RuleExceptionStatus::ReviewDue, Some(now - Duration::seconds(1)), now),
            (true, Some(-1))
        );
        assert_eq!(
            compute_expiry_metrics(RuleExceptionStatus::ReviewDue, Some(now - Duration::days(3) - Duration::hours(2)), now),
            (true, Some(-4))
        );
        assert_eq!(
            compute_expiry_metrics(RuleExceptionStatus::Permanent, None, now),
            (false, None)
        );
        assert_eq!(
            compute_expiry_metrics(RuleExceptionStatus::Removed, Some(now - Duration::days(5)), now),
            (false, None)
        );
    }

    #[test]
    fn exclusion_summary_extracts_added_filter_clause() {
        let pre = "class_uid=3002 status_id=2 | stats count by user.name | where count > 5";
        let applied = "class_uid=3002 status_id=2 user.name!=\"svc-health\" | stats count by user.name | where count > 5";
        let summary = compute_exclusion_summary(pre, applied, &[]);
        assert_eq!(summary, "user.name!=\"svc-health\"");
    }

    #[test]
    fn safe_remove_restores_exact_pre_exception_query_when_unchanged() {
        let pre = "class_uid=3002 status_id=2";
        let applied = "class_uid=3002 status_id=2 user.name!=\"svc-health\"";
        let resolution = attempt_safe_exception_removal(pre, applied, applied, "user.name!=\"svc-health\"");
        assert_eq!(
            resolution,
            ExceptionRemovalResolution::ExactRestore {
                restored_query: pre.to_string(),
            }
        );
    }

    #[test]
    fn safe_remove_strips_single_exception_clause_when_unrelated_edit_added() {
        let pre = "class_uid=3002 status_id=2 | stats count by user.name | where count > 5";
        let applied = "class_uid=3002 status_id=2 user.name!=\"svc-health\" | stats count by user.name | where count > 5";
        // Analyst later raised threshold to > 10 and added another filter
        let live = "class_uid=3002 status_id=2 user.name!=\"svc-health\" src_endpoint.ip!=\"10.0.0.5\" | stats count by user.name | where count > 10";

        let resolution = attempt_safe_exception_removal(pre, applied, live, "user.name!=\"svc-health\"");
        match resolution {
            ExceptionRemovalResolution::ClauseRemoved {
                restored_query,
                removed_clause,
            } => {
                assert_eq!(removed_clause, "user.name!=\"svc-health\"");
                assert_eq!(
                    restored_query,
                    "class_uid=3002 status_id=2 src_endpoint.ip!=\"10.0.0.5\" | stats count by user.name | where count > 10"
                );
                assert!(restored_query.contains("where count > 10"));
                assert!(restored_query.contains("src_endpoint.ip!=\"10.0.0.5\""));
            }
            other => panic!("expected ClauseRemoved, got {other:?}"),
        }
    }

    #[test]
    fn safe_remove_returns_conflict_when_rule_diverged_and_clause_cannot_be_removed_cleanly() {
        let pre = "class_uid=3002 status_id=2";
        let applied = "class_uid=3002 status_id=2 user.name!=\"svc-health\"";
        // Analyst rewrote the exception into a list or removed it manually
        let live = "class_uid=3002 status_id=2 user.name NOT IN (\"svc-health\", \"svc-backup\")";

        let resolution = attempt_safe_exception_removal(pre, applied, live, "user.name!=\"svc-health\"");
        match resolution {
            ExceptionRemovalResolution::DivergedConflict {
                current_query,
                applied_query,
                pre_exception_query,
                exclusion_summary,
            } => {
                assert_eq!(current_query, live);
                assert_eq!(applied_query, applied);
                assert_eq!(pre_exception_query, pre);
                assert_eq!(exclusion_summary, "user.name!=\"svc-health\"");
            }
            other => panic!("expected DivergedConflict, got {other:?}"),
        }
    }

    #[test]
    fn safe_remove_never_strips_substring_inside_larger_token() {
        let pre = "class_uid=3002";
        let applied = "class_uid=3002 status_id=2";
        // Live query replaced the clause with a different identifier containing it as substring
        let live = "class_uid=3002 my_status_id=20";

        let resolution = attempt_safe_exception_removal(pre, applied, live, "status_id=2");
        assert!(matches!(
            resolution,
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));
    }

    #[test]
    fn safe_remove_handles_and_not_before_pipe_and_multiline_additions() {
        let pre = "class_uid=3002 status_id=2 | stats count by user.name";
        let applied = "class_uid=3002 status_id=2 AND NOT (user.name=\"svc-health\") | stats count by user.name";
        let live = "class_uid=3002 status_id=2 AND NOT (user.name=\"svc-health\") src_endpoint.ip!=\"10.0.0.5\" | stats count by user.name | where count > 3";
        match attempt_safe_exception_removal(pre, applied, live, "AND NOT (user.name=\"svc-health\")")
        {
            ExceptionRemovalResolution::ClauseRemoved { restored_query, .. } => {
                assert_eq!(
                    restored_query,
                    "class_uid=3002 status_id=2 src_endpoint.ip!=\"10.0.0.5\" | stats count by user.name | where count > 3"
                );
            }
            other => panic!("expected ClauseRemoved, got {other:?}"),
        }

        // Wrapped parentheses change is non-contiguous -> fails safe with DivergedConflict
        let pre_or = "class_uid=3002 OR class_uid=3003";
        let app_or = "(class_uid=3002 OR class_uid=3003) AND user.name!=\"svc-health\"";
        let live_or = "(class_uid=3002 OR class_uid=3003) AND user.name!=\"svc-health\" AND status_id=2";
        assert!(matches!(
            attempt_safe_exception_removal(pre_or, app_or, live_or, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));
    }

    #[test]
    fn safe_remove_rejects_comment_string_parens_boolean_neighbors_and_non_contiguous_blocks() {
        let pre = "class_uid=3002 status_id=2";
        let applied = "class_uid=3002 status_id=2 user.name!=\"svc-health\"";

        // 1. Comment-only mention (`//` and `/* */`) must never be stripped -> DivergedConflict.
        let line_comment_live = "class_uid=3002 status_id=2 // removed user.name!=\"svc-health\"";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, line_comment_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));
        let block_comment_live = "class_uid=3002 /* user.name!=\"svc-health\" */ status_id=2";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, block_comment_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));

        // 2. Quoted string literal containing the clause text must never be stripped.
        let string_live = "class_uid=3002 status_id=2 message='user.name!=\"svc-health\"'";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, string_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));

        // 3. Clause nested inside `NOT (... AND <clause>)` or any `(...)` -> DivergedConflict.
        let not_group_live = "class_uid=3002 NOT (status_id=2 AND user.name!=\"svc-health\")";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, not_group_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));
        let plain_group_live = "class_uid=3002 (status_id=2 user.name!=\"svc-health\")";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, plain_group_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));

        // 4. Clause adjacent to `OR` or `NOT` (before or after) -> DivergedConflict.
        let after_or_live = "class_uid=3002 status_id=2 OR user.name!=\"svc-health\"";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, after_or_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));
        let before_or_live = "class_uid=3002 status_id=2 user.name!=\"svc-health\" OR user.name!=\"svc-alt\"";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, before_or_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));
        let after_not_live = "class_uid=3002 status_id=2 NOT user.name!=\"svc-health\"";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, after_not_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));
        let after_or_with_comment =
            "class_uid=3002 status_id=2 OR /* keep */ user.name!=\"svc-health\"";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, after_or_with_comment, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));

        // 5. Moved to a different pipe segment -> DivergedConflict.
        let moved_pipe_live = "class_uid=3002 status_id=2 | where user.name!=\"svc-health\"";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, moved_pipe_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));

        // 6. Unbalanced parens or unclosed quote -> DivergedConflict.
        let unbalanced_live = "class_uid=3002 (status_id=2 user.name!=\"svc-health\"";
        assert!(matches!(
            attempt_safe_exception_removal(pre, applied, unbalanced_live, "user.name!=\"svc-health\""),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));

        // 7. Strategy B: non-contiguous multi-line edit (analyst inserted a line between added lines)
        // must fail safe to DivergedConflict.
        let pre_ml = "class_uid=3002\nstatus_id=2\n| stats count by user.name";
        let app_ml = "class_uid=3002\nstatus_id=2\nuser.name!=\"svc-health\"\nsrc_endpoint.ip!=\"10.0.0.5\"\n| stats count by user.name";
        let split_ml = "class_uid=3002\nstatus_id=2\nuser.name!=\"svc-health\"\nhost.name!=\"bastion\"\nsrc_endpoint.ip!=\"10.0.0.5\"\n| stats count by user.name";
        assert!(matches!(
            attempt_safe_exception_removal(pre_ml, app_ml, split_ml, "multi-line"),
            ExceptionRemovalResolution::DivergedConflict { .. }
        ));

        // Contiguous multi-line block with an unrelated trailing pipe edit succeeds cleanly.
        let contig_ml = "class_uid=3002\n  status_id=2\n  user.name!=\"svc-health\"\n  src_endpoint.ip!=\"10.0.0.5\"\n| stats count by user.name\n| where count > 10";
        match attempt_safe_exception_removal(pre_ml, app_ml, contig_ml, "multi-line") {
            ExceptionRemovalResolution::ClauseRemoved { restored_query, .. } => {
                assert!(!restored_query.contains("svc-health"));
                assert!(!restored_query.contains("10.0.0.5"));
                assert!(restored_query.contains("where count > 10"));
            }
            other => panic!("expected contiguous multi-line ClauseRemoved, got {other:?}"),
        }
    }

    #[test]
    fn extract_single_inserted_segment_respects_end_of_prefix_and_suffix_token_boundaries() {
        // P3 #13: `prefix_len == pre_t.len()` must NOT slice mid-token (`"0"` or `"_extra"`).
        assert_eq!(
            extract_single_inserted_segment("class_uid=3002", "class_uid=30020"),
            None
        );
        assert_eq!(
            extract_single_inserted_segment("class_uid=3002", "class_uid=3002_extra"),
            None
        );
        assert_eq!(
            extract_single_inserted_segment("class_uid=3002", "xclass_uid=3002"),
            None
        );
        // Clean whitespace boundary at end of `pre` still extracts properly.
        assert_eq!(
            extract_single_inserted_segment(
                "class_uid=3002",
                "class_uid=3002 user.name!=\"svc-health\""
            ),
            Some("user.name!=\"svc-health\"".to_string())
        );
    }

    #[test]
    fn migration_464_is_strictly_additive_and_open_install_safe() {
        let sql = include_str!("../../../migrations/postgres/464_rule_exception_ttls.sql");
        assert!(sql.contains("SET LOCAL lock_timeout"));
        assert!(sql.contains("CREATE TABLE IF NOT EXISTS public.rule_exception_leases"));
        assert!(sql.contains("to_regclass('public.tuning_proposals')"));
        assert!(sql.contains("ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ"));
        assert!(sql.contains("WHERE expires_at IS NOT NULL"));
        assert!(!sql.to_ascii_uppercase().contains("DROP TABLE"));
        assert!(!sql.to_ascii_uppercase().contains("DROP COLUMN"));
        assert!(!sql.to_ascii_uppercase().contains("RENAME COLUMN"));
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn migration_9000216_attaches_proposal_fk_idempotently() {
        let ent_fk = include_str!(
            "../../../migrations/postgres-enterprise/9000216_rule_exception_leases_proposal_fk.sql"
        );
        assert!(ent_fk.contains("SET LOCAL lock_timeout"));
        assert!(ent_fk.contains("rule_exception_leases_proposal_id_fkey"));
        assert!(ent_fk.contains("to_regclass('public.rule_exception_leases')"));
        assert!(ent_fk.contains("to_regclass('public.tuning_proposals')"));
    }
}

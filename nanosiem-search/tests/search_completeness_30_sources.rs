// SPDX-License-Identifier: AGPL-3.0-or-later
#![recursion_limit = "512"]
//! Permanent 30-source search-completeness CI regression gate & OCSF unmapped-collision lint.
//!
//! Runs the real 64 compiled OCSF 1.10.0 VRL parsers (`ParserRegistry::load_from_dir`),
//! real `IngestEnricher::demo_builtin()`, real NanoStore (`LiveIngestPipeline` WAL + L0 +
//! `compact_l0_segments` L1), and real `NanoOcsfBackend::execute_search` (Gear-1 Rust,
//! Gear-2 DuckDB pushdown, `fetch_log_by_id`, and `field_inventory`) across 30 real log sources
//! (60 bundled golden samples + 12 dense adversarial payloads = 72 events).
//!
//! ## Ratchet Contract
//! - **Zero query/SQL/runtime errors** on L0 and L1.
//! - **100% L0 <-> L1 compaction parity** (`0` L0-only failures, `0` L1-only regressions).
//! - **Gear-2 DuckDB pushdown actually executed** (guards against silent fallback masking bugs).
//! - **Zero unclassified / new false negatives**: every non-passing query MUST map to one of the
//!   documented Workstream 1–3 baseline root-cause buckets (`RC-1` through `RC-12c`), and each
//!   bucket MUST NOT exceed its frozen ratchet ceiling. As Workstreams 1–3 land fixes, lower the
//!   corresponding bucket ceilings in `BASELINE_L0_BUCKET_CEILINGS` to `0`.
//! - Optional raw JSON export: set `NANO_SEARCH_AUDIT_REPORT_PATH=/path/to/report.json`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, TimeZone, Utc};
use futures::stream::{self, StreamExt};
use nano_spool::ingest::{
    deterministic_source_type_id, resolve_default_parsers_dir, EnrichmentGrant, IngestEnricher,
    ParserRegistry, DEFAULT_PARSERS_DIR,
};
use nano_spool::query::compat::CompatAdapter;
use nano_spool::storage::{compact_l0_segments, LiveIngestConfig, LiveIngestPipeline};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::parser_repository::parse_parser_yaml;
use nanosiem_core::schema::OcsfProfile;
use nanosiem_core::search::service::DynamicFieldBucket;
use nanosiem_core::{SearchRequest, TimeRangeInput};
use nanosiem_search::handlers::FieldInventoryRequest;
use nanosiem_search::NanoOcsfBackend;
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const TARGET_SOURCES: &[&str] = &[
    "windows_sysmon",
    "windows_event",
    "gcp_audit",
    "aws_cloudtrail",
    "aws_guardduty",
    "aws_vpc_flow",
    "azure_signin",
    "azure_activity",
    "okta",
    "cloudflare",
    "crowdstrike_falcon",
    "sentinelone",
    "defender_edr",
    "palo_alto",
    "fortinet",
    "zeek",
    "suricata",
    "linux_auditd",
    "syslog",
    "nginx",
    "microsoft_365",
    "github_audit",
    "kubernetes_audit",
    "nano-platform-api",
    "google_workspace",
    "zscaler_zia",
    "cisco_asa",
    "duo",
    "onepassword",
    "json_generic",
];

/// Frozen Workstream-4 post-fix L0 failure ceilings by documented root-cause bucket.
///
/// Each bucket tracks a specific cross-workstream issue from `search-completeness-audit.md`:
/// - `RC-1` (Workstream 2): UI `id` (`_id` UUIDv8) vs search alias `id -> metadata.uid` mismatch.
/// - `RC-2` (Workstream 1): UI click-to-filter `nplQuotedBody` strips `"` characters.
/// - `RC-3` (Workstream 1/2): Values containing both `"` and `'` are unrepresentable in nPL literals.
/// - `RC-4` (Workstream 2): OCSF native `action` hijacked by legacy UDM alias `action -> activity_name`.
/// - `RC-5a` (Workstream 2): Gear-2 DuckDB `DOUBLE` precision loss on `unmapped_tail` 64-bit ints (`2^53+1`).
/// - `RC-5b` (Workstream 2): Gear-2 DuckDB `| where timestamp == "<ISO-8601>"` vs `BIGINT event_time_ms`.
/// - `RC-5c` (Workstream 2): Gear-2 DuckDB nested array-of-objects (`evidences.file.hashes.*`).
/// - `RC-6` (Workstream 2): Literal `[]` leaked in `*` row column names (`evidences[].file.hashes.*`).
/// - `RC-7` (Workstream 2): `expand_primitive_json_array_str` vs full JSON array equality on `unmapped.*`.
/// - `RC-8` (Workstream 2): Virtual query-time enriched geo field (`src_endpoint.location.continent`) missed by free-text.
/// - `RC-9` (Workstream 2): `timestamp` wildcard/free-text substring matching + format parity.
/// - `RC-10` (Workstream 2): `| stats count by count` shadows OCSF `count` field with aggregation output.
/// - `RC-11` (Workstream 1/2): Unescaped Windows UNC paths (`\\fileserver\share`) pasted verbatim.
/// - `RC-12a` (Workstream 2/4): Bare unmapped keys shadowed by promoted OCSF columns or legacy aliases.
/// - `RC-12b` (Workstream 1/2): Bare quoted special-character unmapped keys (`"x-request-id"`, `"@timestamp"`, etc.).
/// - `RC-12c` (Workstream 2): Bare leading-underscore unmapped keys (`_clock_skew`, `_original_time`, `_private_key`).
///
/// Exact post-Workstreams 1–4 L0 failure ceilings by documented root-cause bucket (zero slack).
/// NEVER raise these ceilings — only drive them down toward 0 as remaining edge cases land.
///
/// Post-integration wins locked to 0 (cannot regress):
/// - `RC-4` (47 -> 0): OCSF native `action` vs legacy UDM alias
/// - `RC-5a` (2 -> 0): Gear-2 DuckDB exact 64-bit integer precision (`2^53+1`)
/// - `RC-5b` (30 -> 0): Gear-2 DuckDB `| where timestamp == "<ISO-8601>"`
/// - `RC-5c` (8 -> 0): Gear-2 DuckDB nested array-of-objects (`evidences.file.hashes.*`)
/// - `RC-6` (18 -> 0): Literal `[]` leaked in `*` row column names
/// - `RC-10` (1 -> 0): `| stats count by count` output shadowing
/// - `RC-11` (4 -> 0): Unescaped Windows UNC paths (`\\fileserver\share`)
/// - `RC-1` (90 -> 8): All `id` filter/search forms fixed; only 8 `| stats ... by id` cloud rows remain
/// - `RC-2` (105 -> 6): 0 scalar UI quoting failures via `nplExactEquals`; only 6 raw JSON-array strings remain
/// - `RC-12a` (154 -> 144): Shadowed bare unmapped keys reduced by 10
const BASELINE_L0_BUCKET_CEILINGS: &[(&str, usize)] = &[
    ("RC-1", 8),
    ("RC-2", 6),
    ("RC-3", 10),
    ("RC-4", 0),
    ("RC-5a", 0),
    ("RC-5b", 0),
    ("RC-5c", 0),
    ("RC-6", 0),
    ("RC-7", 20),
    ("RC-8", 2),
    ("RC-9", 182),
    ("RC-10", 0),
    ("RC-11", 0),
    ("RC-12a", 144),
    ("RC-12b", 46),
    ("RC-12c", 95),
];

const MAX_L0_FALSE_NEGATIVES: usize = 503;
const MAX_L1_FALSE_NEGATIVES: usize = 431;

#[derive(Debug, Clone, PartialEq, Eq)]
enum LeafVal {
    Str(String),
    Int(i64),
    UInt(u64),
    Float(String),
    Bool(bool),
}

impl LeafVal {
    fn type_name(&self) -> &'static str {
        match self {
            LeafVal::Str(_) => "string",
            LeafVal::Int(_) | LeafVal::UInt(_) => "int",
            LeafVal::Float(_) => "float",
            LeafVal::Bool(_) => "bool",
        }
    }

    fn as_display_string(&self) -> String {
        match self {
            LeafVal::Str(s) => s.clone(),
            LeafVal::Int(i) => i.to_string(),
            LeafVal::UInt(u) => u.to_string(),
            LeafVal::Float(f) => f.clone(),
            LeafVal::Bool(b) => b.to_string(),
        }
    }

    fn is_typed_scalar(&self) -> bool {
        !matches!(self, LeafVal::Str(_))
    }
}

#[derive(Debug, Clone)]
struct LeafEntry {
    field_path: String,
    value: LeafVal,
    origin: String,
    collides_with_ocsf: bool,
    in_array: bool,
    in_star_row: bool,
    in_full_row: bool,
}

#[derive(Debug, Clone, Serialize)]
struct FailureRecord {
    tier: String,
    query_form: String,
    status: String,
    source_type: String,
    class_uid: i64,
    event_id: String,
    is_adversarial: bool,
    field_path: String,
    origin: String,
    collides_with_ocsf: bool,
    in_array: bool,
    in_star_row: bool,
    in_full_row: bool,
    val_type: String,
    val_preview: String,
    query: String,
    total_count: u64,
    returned_rows: usize,
    executed_gear: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
struct FormStats {
    tested: usize,
    passed: usize,
    fn_zero: usize,
    fn_missed_target: usize,
    errors: usize,
    unrepresentable: usize,
    gear_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize)]
struct SourceSummary {
    source_dir: String,
    source_type: String,
    events_ingested: usize,
    adversarial_events: usize,
    class_uids: Vec<u32>,
    leaf_count: usize,
    zero_ts_events: usize,
}

#[derive(Debug, Serialize)]
struct FullReport {
    total_sources: usize,
    total_events: usize,
    total_adversarial_events: usize,
    total_leaves_l0: usize,
    leaves_in_star_only: usize,
    leaves_in_full_only_hidden_from_star: usize,
    leaves_in_both: usize,
    compaction_groups: usize,
    compaction_l0_removed: usize,
    compaction_l1_written: usize,
    compaction_output_rows: usize,
    field_inventory_spill_count: usize,
    field_inventory_extended_count: usize,
    missing_from_inventory: Vec<String>,
    sources: Vec<SourceSummary>,
    l0_by_form: BTreeMap<String, FormStats>,
    l1_by_form: BTreeMap<String, FormStats>,
    l0_totals: FormStats,
    l1_totals: FormStats,
    l0_only_failures: Vec<FailureRecord>,
    l1_only_regressions: Vec<FailureRecord>,
    l0_root_cause_counts: BTreeMap<String, usize>,
    failures: Vec<FailureRecord>,
    elapsed_secs: f64,
}

/// Deterministic root-cause classifier matching `search-completeness-audit.md` buckets.
/// Any failure outside the documented Workstream 1–3 buckets returns `"UNCLASSIFIED_NEW_REGRESSION"`
/// so CI fails immediately on ANY newly introduced false negative.
fn classify_root_cause(f: &FailureRecord) -> &'static str {
    if f.status == "UNREPRESENTABLE" {
        return "RC-3";
    }
    if f.query_form == "exact_ui_escaping" {
        return "RC-2";
    }
    if f.query_form == "exact_raw_unc_backslash" {
        return "RC-11";
    }
    if f.field_path == "id" && f.origin == "top_level" {
        return "RC-1";
    }
    if f.field_path == "action" && f.origin == "top_level" {
        return "RC-4";
    }
    if f.field_path == "timestamp" && f.origin == "top_level" {
        if f.query_form == "pipe_where_gear2_duckdb" {
            return "RC-5b";
        }
        if matches!(
            f.query_form.as_str(),
            "wildcard_substr" | "freetext_quoted" | "freetext_unquoted"
        ) {
            return "RC-9";
        }
    }
    if f.query_form == "pipe_where_gear2_duckdb"
        && matches!(f.field_path.as_str(), "big_int" | "unmapped.big_int")
    {
        return "RC-5a";
    }
    if f.field_path.contains("[]") {
        return "RC-6";
    }
    if matches!(
        f.query_form.as_str(),
        "pipe_where_gear2_duckdb" | "pipe_stats_by_gear2_duckdb"
    ) && f.field_path.starts_with("evidences.")
    {
        return "RC-5c";
    }
    if matches!(
        f.field_path.as_str(),
        "unmapped.user_groups" | "user_groups" | "unmapped.source_ips" | "source_ips"
    ) && f.val_preview.starts_with('[')
    {
        return "RC-7";
    }
    if f.field_path == "src_endpoint.location.continent"
        && matches!(f.query_form.as_str(), "freetext_quoted" | "freetext_unquoted")
    {
        return "RC-8";
    }
    if f.field_path == "count" && f.origin == "top_level" && f.query_form == "pipe_stats_by" {
        return "RC-10";
    }
    if f.origin == "unmapped_bare" {
        if f.field_path.starts_with('_') {
            return "RC-12c";
        }
        if !is_npl_bare_field(&f.field_path) {
            return "RC-12b";
        }
        if OcsfProfile::bare_unmapped_collides(&f.field_path)
            || !CompatAdapter::is_bare_unmapped_fallback_eligible(&f.field_path)
        {
            return "RC-12a";
        }
    }
    "UNCLASSIFIED_NEW_REGRESSION"
}

// =============================================================================
// Exact nPL quoting & field-reference helpers (Proper vs UI)
// =============================================================================

fn is_npl_bare_field(field: &str) -> bool {
    if field.is_empty() {
        return false;
    }
    let bytes = field.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    for seg in field.split('.') {
        if seg.is_empty() {
            return false;
        }
        let mut chars = seg.chars().peekable();
        while let Some(c) = chars.next() {
            if c.is_ascii_alphanumeric() || c == '_' {
                continue;
            }
            if c == '~' {
                match chars.next() {
                    Some('0') | Some('1') => continue,
                    _ => return false,
                }
            }
            return false;
        }
    }
    true
}

fn ui_npl_quoted_body(value: &str) -> String {
    let doubled = value.replace('\\', "\\\\");
    let mut out = String::with_capacity(doubled.len());
    for ch in doubled.chars() {
        if ch == '"' || ch == '\n' || ch == '\r' {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Faithful Rust mirror of `nanosiem-web/src/lib/npl-quote.ts::nplLiteral`.
fn ui_npl_literal(value: &str) -> String {
    let has_double = value.contains('"');
    let has_single = value.contains('\'');
    let delim = if !has_double {
        '"'
    } else if !has_single {
        '\''
    } else {
        '"'
    };
    let mut out = String::with_capacity(value.len() + 2);
    out.push(delim);
    for ch in value.chars() {
        if ch == delim || ch == '\n' || ch == '\r' {
            continue;
        }
        if ch == '\\' {
            out.push_str("\\\\");
        } else {
            out.push(ch);
        }
    }
    out.push(delim);
    out
}

/// Faithful Rust mirror of `nanosiem-web/src/lib/npl-quote.ts::nplExactRegexBody`.
fn ui_npl_exact_regex_body(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 16);
    for ch in value.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\x00"),
            '"' => out.push_str("\\x22"),
            '\'' => out.push_str("\\x27"),
            '=' => out.push_str("\\x3d"),
            '\\' | '^' | '$' | '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
            | '/' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

/// Faithful Rust mirror of `nanosiem-web/src/lib/npl-quote.ts::nplExactEquals` (WS1 PR #10969).
fn ui_npl_exact_equals(fref: &str, value: &str) -> String {
    const MAX_EXACT_REGEX_BYTES: usize = 1024;
    let needs_regex =
        (value.contains('"') && value.contains('\'')) || value.contains('\n') || value.contains('\r');
    if needs_regex {
        let pattern = format!("^{}$", ui_npl_exact_regex_body(value));
        if pattern.len() <= MAX_EXACT_REGEX_BYTES {
            return format!("{fref}=/{pattern}/");
        }
        // Sound include-only over-approximation matching nplApproximateInclude
        let mut chunks: Vec<&str> = Vec::new();
        for line in value.split(['\r', '\n']) {
            if line.is_empty() {
                continue;
            }
            if line.contains('"') && line.contains('\'') {
                for piece in line.split('"') {
                    if !piece.is_empty() {
                        chunks.push(piece);
                    }
                }
            } else {
                chunks.push(line);
            }
        }
        if chunks.is_empty() {
            return format!("{fref}=/[\\r\\n]/");
        }
        let mut clauses: Vec<String> = Vec::new();
        let mut used: HashSet<&str> = HashSet::new();
        let first = chunks[0];
        let last = chunks[chunks.len() - 1];
        if value.starts_with(first) {
            clauses.push(format!("{fref} STARTSWITH {}", ui_npl_literal(first)));
            used.insert(first);
        }
        if chunks.len() > 1 && value.ends_with(last) && !used.contains(last) {
            clauses.push(format!("{fref} ENDSWITH {}", ui_npl_literal(last)));
            used.insert(last);
        }
        let mut extras: Vec<&str> = chunks.into_iter().filter(|c| !used.contains(c)).collect();
        extras.sort_by(|a, b| b.len().cmp(&a.len()));
        for chunk in extras {
            if clauses.len() >= 5 {
                break;
            }
            if used.insert(chunk) {
                clauses.push(format!("{fref} CONTAINS {}", ui_npl_literal(chunk)));
            }
        }
        return if clauses.len() == 1 {
            clauses.remove(0)
        } else {
            format!("({})", clauses.join(" AND "))
        };
    }

    let lit = ui_npl_literal(value);
    if value.contains(['*', '?']) {
        format!("{fref} IN ({lit})")
    } else {
        format!("{fref}={lit}")
    }
}

fn ui_npl_glued_quoted_segment(seg: &str) -> String {
    let escaped = seg
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

fn ui_npl_filter_field_ref(field: &str) -> String {
    if is_npl_bare_field(field) {
        return field.to_string();
    }
    if let Some(rest) = field.strip_prefix("unmapped.") {
        if !rest.is_empty() {
            return format!("unmapped.{}", ui_npl_glued_quoted_segment(rest));
        }
    }
    format!("\"{}\"", ui_npl_quoted_body(field))
}

fn ui_npl_stats_field_ref(field: &str) -> String {
    if is_npl_bare_field(field) {
        field.to_string()
    } else {
        format!("\"{}\"", ui_npl_quoted_body(field))
    }
}

fn proper_npl_quoted_literal(value: &str) -> Result<String, &'static str> {
    if value.contains('\n') || value.contains('\r') {
        return Err("contains_newline");
    }
    let doubled = value.replace('\\', "\\\\");
    if !doubled.contains('"') {
        Ok(format!("\"{doubled}\""))
    } else if !doubled.contains('\'') {
        Ok(format!("'{doubled}'"))
    } else {
        Err("contains_both_single_and_double_quotes")
    }
}

fn swap_ascii_case(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else if c.is_ascii_uppercase() {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

fn extract_wildcard_middle(s: &str) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 4 {
        return None;
    }
    let start = (chars.len() / 4).max(1);
    let end = (start + 10).min(chars.len() - 1);
    if end <= start {
        return None;
    }
    let sub: String = chars[start..end].iter().collect();
    if sub.len() < 2
        || sub.contains('*')
        || sub.contains('?')
        || sub.contains('"')
        || sub.contains('\'')
        || sub.contains('\n')
        || sub.contains('\r')
        || sub.trim().is_empty()
    {
        for w in chars.windows(3) {
            let cand: String = w.iter().collect();
            if !cand.contains('*')
                && !cand.contains('?')
                && !cand.contains('"')
                && !cand.contains('\'')
                && !cand.contains('\n')
                && !cand.contains('\r')
                && !cand.trim().is_empty()
            {
                return Some(cand);
            }
        }
        return None;
    }
    Some(sub)
}

fn extract_unquoted_freetext_token(s: &str) -> Option<String> {
    let reserved = [
        "and", "or", "not", "true", "false", "null", "in", "as", "by", "where", "stats", "search",
        "eval", "table", "sort", "head", "tail", "top", "rare", "fields", "rename", "dedup", "rex",
        "join", "lookup", "timechart", "eventstats", "streamstats",
    ];
    let mut best: Option<String> = None;
    for tok in s.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ','
                    | ';'
                    | '='
                    | '!'
                    | '<'
                    | '>'
                    | '|'
                    | '\\'
                    | '*'
                    | '?'
                    | '&'
                    | '%'
                    | '#'
                    | '@'
                    | '+'
                    | '$'
                    | '^'
                    | '~'
                    | '`'
            )
    }) {
        let trimmed = tok.trim_matches(|c: char| matches!(c, '.' | ':' | '/' | '-'));
        if trimmed.len() < 4 || trimmed.len() > 64 {
            continue;
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'))
        {
            continue;
        }
        if !trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if reserved.contains(&lower.as_str()) {
            continue;
        }
        if trimmed.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if trimmed.starts_with('-') || trimmed.starts_with('/') {
            continue;
        }
        if best.as_ref().is_none_or(|b| trimmed.len() > b.len()) {
            best = Some(trimmed.to_string());
        }
    }
    best
}

fn enumerate_leaves(row: &Value) -> Vec<LeafEntry> {
    let mut out = Vec::new();
    let Some(root_map) = row.as_object() else {
        return out;
    };
    let top_keys: HashSet<String> = root_map.keys().cloned().collect();

    fn walk(
        val: &Value,
        path: &str,
        in_array: bool,
        in_array_of_obj: bool,
        top_keys: &HashSet<String>,
        out: &mut Vec<LeafEntry>,
    ) {
        match val {
            Value::Null => {}
            Value::Object(map) => {
                for (k, v) in map {
                    let next = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    walk(v, &next, in_array, in_array_of_obj, top_keys, out);
                }
            }
            Value::Array(arr) => {
                for elem in arr {
                    match elem {
                        Value::Object(_) => walk(elem, path, true, true, top_keys, out),
                        Value::Array(_) => walk(elem, path, true, in_array_of_obj, top_keys, out),
                        _ => walk(elem, path, true, in_array_of_obj, top_keys, out),
                    }
                }
            }
            Value::String(s) => {
                if s.is_empty() {
                    return;
                }
                push_leaf(
                    path,
                    LeafVal::Str(s.clone()),
                    in_array,
                    in_array_of_obj,
                    top_keys,
                    out,
                );
            }
            Value::Bool(b) => {
                push_leaf(
                    path,
                    LeafVal::Bool(*b),
                    in_array,
                    in_array_of_obj,
                    top_keys,
                    out,
                );
            }
            Value::Number(n) => {
                let lv = if let Some(i) = n.as_i64() {
                    LeafVal::Int(i)
                } else if let Some(u) = n.as_u64() {
                    LeafVal::UInt(u)
                } else {
                    LeafVal::Float(n.to_string())
                };
                push_leaf(path, lv, in_array, in_array_of_obj, top_keys, out);
            }
        }
    }

    fn push_leaf(
        path: &str,
        val: LeafVal,
        in_array: bool,
        in_array_of_obj: bool,
        top_keys: &HashSet<String>,
        out: &mut Vec<LeafEntry>,
    ) {
        let origin = if in_array_of_obj {
            "array_object_leaf"
        } else if in_array {
            "array_scalar"
        } else if path.starts_with("unmapped.") {
            "unmapped_prefixed"
        } else if path.starts_with("metadata.") {
            "metadata"
        } else if path.contains('.') {
            "ocsf_nested"
        } else {
            "top_level"
        };

        out.push(LeafEntry {
            field_path: path.to_string(),
            value: val.clone(),
            origin: origin.to_string(),
            collides_with_ocsf: false,
            in_array,
            in_star_row: true,
            in_full_row: false,
        });

        if let Some(bare) = path.strip_prefix("unmapped.") {
            if !bare.is_empty() && !bare.starts_with("unmapped.") {
                let first_seg = bare.split('.').next().unwrap_or(bare);
                let collides = top_keys.contains(bare)
                    || top_keys.contains(first_seg)
                    || OcsfProfile::bare_unmapped_collides(bare)
                    || OcsfProfile::bare_unmapped_collides(first_seg)
                    || bare.starts_with('_');
                out.push(LeafEntry {
                    field_path: bare.to_string(),
                    value: val,
                    origin: "unmapped_bare".to_string(),
                    collides_with_ocsf: collides,
                    in_array,
                    in_star_row: true,
                    in_full_row: false,
                });
            }
        }
    }

    walk(row, "", false, false, &top_keys, &mut out);

    let mut seen = HashSet::new();
    out.retain(|e| {
        seen.insert((
            e.field_path.clone(),
            e.value.type_name(),
            e.value.as_display_string(),
            e.origin.clone(),
        ))
    });
    out
}

fn enumerate_union_leaves(star_row: &Value, full_row: Option<&Value>) -> Vec<LeafEntry> {
    let star_leaves = enumerate_leaves(star_row);
    let Some(full) = full_row else {
        return star_leaves;
    };
    let mut unwrapped = serde_json::Map::new();
    if let Some(fobj) = full.as_object() {
        if let Some(ev_obj) = fobj.get("event").and_then(|v| v.as_object()) {
            for (k, v) in ev_obj {
                unwrapped.insert(k.clone(), v.clone());
            }
        }
        if let Some(unm) = fobj.get("unmapped") {
            unwrapped.insert("unmapped".to_string(), unm.clone());
        }
        if let Some(raw) = fobj.get("raw_data") {
            unwrapped.insert("raw_data".to_string(), raw.clone());
        }
        for top in ["id", "source_type", "class_uid"] {
            if let Some(v) = fobj.get(top) {
                unwrapped.entry(top.to_string()).or_insert_with(|| v.clone());
            }
        }
    }
    let unwrapped_val = Value::Object(unwrapped);
    let mut full_leaves = enumerate_leaves(&unwrapped_val);
    for l in &mut full_leaves {
        l.in_star_row = false;
        l.in_full_row = true;
    }

    let mut merged: Vec<LeafEntry> = Vec::new();
    let mut index_map: BTreeMap<(String, String, String), usize> = BTreeMap::new();

    for l in star_leaves {
        let key = (
            l.field_path.clone(),
            l.value.as_display_string(),
            l.origin.clone(),
        );
        if let std::collections::btree_map::Entry::Vacant(slot) = index_map.entry(key) {
            slot.insert(merged.len());
            merged.push(l);
        }
    }

    for l in full_leaves {
        let key = (
            l.field_path.clone(),
            l.value.as_display_string(),
            l.origin.clone(),
        );
        if let Some(&idx) = index_map.get(&key) {
            merged[idx].in_full_row = true;
        } else {
            let loose_match = merged.iter_mut().find(|m| {
                m.field_path == l.field_path
                    && m.value.as_display_string() == l.value.as_display_string()
            });
            if let Some(m) = loose_match {
                m.in_full_row = true;
            } else {
                index_map.insert(key, merged.len());
                merged.push(l);
            }
        }
    }
    merged
}

#[allow(clippy::approx_constant)]
fn build_adversarial_inputs() -> Vec<(&'static str, &'static str, String)> {
    vec![
        (
            "windows_sysmon",
            "windows_sysmon",
            json!({
                "event_id": 1,
                "record_id": 99001,
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "provider_name": "Microsoft-Windows-Sysmon",
                "computer": "WKS-ADV-01.CORP.LOCAL",
                "timestamp": "2026-08-18T12:00:01.000Z",
                "event_data": {
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": "cmd.exe /c \"whoami /all\" && \"net user\"",
                    "CurrentDirectory": "C:\\Temp\\Work\\",
                    "ProcessId": "443",
                    "ProcessGuid": "{adv-0001-cafe-beef}",
                    "ParentImage": "\\\\fileserver\\share\\Launcher\\run.exe",
                    "ParentCommandLine": "run.exe --arg 'single-quoted'",
                    "ParentProcessId": "0",
                    "User": "CORP\\Alice-Admin",
                    "IntegrityLevel": "High",
                    "Hashes": "SHA256=DEADBEEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF01234567",
                    "CustomTag": "tag:with:colons",
                    "UnicodeNote": "Café-München-日本語",
                    "BothQuotes": "mix \"double\" and 'single'",
                    "IsAdmin": true,
                    "IsService": false,
                    "RetryCount": 0,
                    "PortHint": 443,
                    "k8s.pod.name": "win-sidecar-01",
                    "x-request-id": "req-sysmon-77",
                    "user": "colliding-unmapped-user"
                }
            })
            .to_string(),
        ),
        (
            "windows_sysmon",
            "windows_sysmon",
            json!({
                "event_id": 3,
                "record_id": 99002,
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "provider_name": "Microsoft-Windows-Sysmon",
                "computer": "WKS-ADV-02.CORP.LOCAL",
                "timestamp": "2026-08-18T12:00:02.000Z",
                "event_data": {
                    "Image": "C:\\Windows\\System32\\curl.exe",
                    "ProcessId": "5120",
                    "Protocol": "tcp",
                    "Initiated": "true",
                    "SourceIp": "2001:db8:85a3::8a2e:370:7334",
                    "SourcePort": "0",
                    "SourceHostname": "WKS-ADV-02",
                    "DestinationIp": "8.8.8.8",
                    "DestinationPort": "443",
                    "DestinationHostname": "dns.google",
                    "User": "CORP\\Bob-Ops"
                }
            })
            .to_string(),
        ),
        (
            "aws_cloudtrail",
            "aws_cloudtrail",
            json!({
                "eventVersion": "1.08",
                "eventTime": "2026-08-18T12:00:03Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "PutBucketPolicy",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "2001:db8::dead:beef",
                "userAgent": "aws-cli/2.15 Python/3.11 \"CustomAgent\"",
                "recipientAccountId": "123456789012",
                "userIdentity": {
                    "type": "AssumedRole",
                    "arn": "arn:aws:sts::123456789012:assumed-role/SecOps-Role/Café_Üser",
                    "principalId": "AROAADV:cafe_user"
                },
                "requestID": "REQ-ADV-CT-01",
                "eventID": "EVT-ADV-CT-01",
                "readOnly": false,
                "requestParameters": {
                    "bucketName": "prod-secrets-2026",
                    "nested": {
                        "allowPublic": true,
                        "zeroThreshold": 0,
                        "port": 443
                    },
                    "tags": ["env:prod", "owner:secops"]
                },
                "resources": [
                    {"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::prod-secrets-2026"}
                ]
            })
            .to_string(),
        ),
        (
            "aws_cloudtrail",
            "aws_cloudtrail",
            json!({
                "eventVersion": "1.08",
                "eventTime": "2026-08-18T12:00:04Z",
                "eventSource": "iam.amazonaws.com",
                "eventName": "GetUser",
                "awsRegion": "eu-west-1",
                "sourceIPAddress": "1.1.1.1",
                "userAgent": "Boto3/1.34",
                "recipientAccountId": "123456789012",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": "Alice-ReadOnly",
                    "arn": "arn:aws:iam::123456789012:user/Alice-ReadOnly"
                },
                "requestID": "REQ-ADV-CT-02",
                "eventID": "EVT-ADV-CT-02",
                "readOnly": true
            })
            .to_string(),
        ),
        (
            "gcp_audit",
            "gcp_audit",
            json!({
                "protoPayload": {
                    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                    "authenticationInfo": {
                        "principalEmail": "Alice.Admin+ops@Example-Corp.COM",
                        "principalSubject": "user:Alice.Admin+ops@Example-Corp.COM"
                    },
                    "requestMetadata": {
                        "callerIp": "1.1.1.1",
                        "callerSuppliedUserAgent": "google-cloud-sdk/450.0.0 (gzip)"
                    },
                    "serviceName": "compute.googleapis.com",
                    "methodName": "v1.compute.instances.setMetadata",
                    "authorizationInfo": [
                        {
                            "resource": "projects/prod-proj-1/zones/us-central1-a/instances/vm-adv-01",
                            "permission": "compute.instances.setMetadata",
                            "granted": true
                        }
                    ],
                    "resourceName": "projects/prod-proj-1/zones/us-central1-a/instances/vm-adv-01",
                    "status": {}
                },
                "insertId": "gcp-adv-9901",
                "resource": {
                    "type": "gce_instance",
                    "labels": {
                        "project_id": "prod-proj-1",
                        "zone": "us-central1-a",
                        "app.kubernetes.io/name": "billing-api"
                    }
                },
                "timestamp": "2026-08-18T12:00:05.000Z",
                "severity": "NOTICE",
                "logName": "projects/prod-proj-1/logs/cloudaudit.googleapis.com%2Factivity"
            })
            .to_string(),
        ),
        (
            "kubernetes_audit",
            "kubernetes_audit",
            json!({
                "kind": "Event",
                "apiVersion": "audit.k8s.io/v1",
                "level": "RequestResponse",
                "auditID": "k8s-adv-0001",
                "stage": "ResponseComplete",
                "requestURI": "/api/v1/namespaces/prod/pods?watch=true&labelSelector=app%3Dweb",
                "verb": "create",
                "user": {
                    "username": "system:serviceaccount:kube-system:deploy-bot",
                    "uid": "uid-k8s-adv-1",
                    "groups": ["system:serviceaccounts", "secops-admins"]
                },
                "sourceIPs": ["2001:db8::1", "10.244.0.15"],
                "userAgent": "kubectl/v1.30.0 (linux/amd64)",
                "objectRef": {
                    "resource": "pods",
                    "namespace": "prod",
                    "name": "web-canary-7f9b",
                    "apiVersion": "v1"
                },
                "responseStatus": {"metadata": {}, "code": 201},
                "requestReceivedTimestamp": "2026-08-18T12:00:06.000000Z",
                "stageTimestamp": "2026-08-18T12:00:06.100000Z",
                "annotations": {
                    "authorization.k8s.io/decision": "allow",
                    "k8s.custom/note": "deploy \"v2\""
                }
            })
            .to_string(),
        ),
        (
            "zeek",
            "zeek",
            json!({
                "_path": "conn",
                "ts": 1787054407.125,
                "uid": "CAdvZeek0001",
                "id.orig_h": "fe80::1",
                "id.orig_p": 51422,
                "id.resp_h": "8.8.8.8",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "duration": 60.25,
                "orig_bytes": 4210,
                "resp_bytes": 11111,
                "conn_state": "SF",
                "local_orig": true,
                "local_resp": false,
                "missed_bytes": 0,
                "history": "ShADadFf",
                "orig_pkts": 14,
                "resp_pkts": 10,
                "community_id": "1:abc+def/ghi="
            })
            .to_string(),
        ),
        (
            "okta",
            "okta",
            json!({
                "uuid": "adv-okta-0001-9911-f465-8aca249a888a",
                "published": "2026-08-18T12:00:08.451Z",
                "eventType": "user.authentication.sso",
                "version": "0",
                "severity": "INFO",
                "displayMessage": "User \"Jane\" logged in from München",
                "actor": {
                    "id": "00uAdvOkta001",
                    "type": "User",
                    "alternateId": "JANE.DOE+admin@Example.COM",
                    "displayName": "Jane Doe-Üser"
                },
                "client": {
                    "userAgent": {
                        "rawUserAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/126.0.0.0",
                        "os": "Mac OS X",
                        "browser": "CHROME"
                    },
                    "ipAddress": "198.51.100.42"
                },
                "outcome": {"result": "SUCCESS"},
                "authenticationContext": {"credentialType": "SAML", "externalSessionId": "sess-adv-99"},
                "target": [
                    {"id": "0oaAdvApp01", "type": "AppInstance", "alternateId": "AWS-Prod", "displayName": "AWS-Prod (SAML)"}
                ]
            })
            .to_string(),
        ),
        (
            "cloudflare",
            "cloudflare",
            json!({
                "Datetime": "2026-08-18T12:00:09Z",
                "Action": "block",
                "ClientIP": "2001:db8:cafe::42",
                "ClientASN": 64513,
                "ClientASNDescription": "ADV-TEST-AS",
                "ClientCountry": "de",
                "ClientRequestHost": "api.adv-test.example.com",
                "ClientRequestMethod": "POST",
                "ClientRequestPath": "/v1/login",
                "ClientRequestQuery": "?user=admin&next=https://evil.test/a*b",
                "ClientRequestProtocol": "HTTP/2",
                "ClientRequestScheme": "https",
                "ClientRequestUserAgent": "Mozilla/5.0 (X11) \"Custom/1.0\"",
                "EdgeResponseStatus": 403,
                "RuleID": "cf-adv-rule-01",
                "Description": "SQLi \"OR 1=1\" blocked",
                "Source": "waf",
                "Kind": "firewall",
                "RayID": "8f2c1a9b4d0eadv1"
            })
            .to_string(),
        ),
        (
            "syslog",
            "syslog",
            "<38>1 2026-08-18T12:00:10.000Z bastion-adv-01 sshd 4821 - - Failed password for invalid user root-admin from 198.51.100.77 port 54321 ssh2".to_string(),
        ),
        (
            "nano-platform-api",
            "nano-platform-api",
            json!({
                "level": 50,
                "time": 1787054411000i64,
                "msg": "query failed: field=\"foo\" path=C:\\temp\\a.txt",
                "replica": "platform-api-adv-7d9c8b6f5-x2kqz",
                "retryable": true,
                "dry_run": false,
                "http_status": 503,
                "zero_val": 0,
                "err": {
                    "message": "timeout on 10.0.0.5:5432",
                    "code": "E_TIMEOUT"
                },
                "tags": ["tier:api", "region:us-east-1"]
            })
            .to_string(),
        ),
        (
            "json_generic",
            "json_generic",
            json!({
                "@timestamp": "2026-08-18T12:00:12.000Z",
                "level": "WARN",
                "message": "Adversarial generic event for Café-Üser",
                "hostname": "adv-generic-01.corp.local",
                "bool_true": true,
                "bool_false": false,
                "port_num": 443,
                "zero_num": 0,
                "neg_num": -42,
                "big_int": 9007199254740993i64,
                "float_num": 3.14159,
                "win_path": "C:\\Windows\\System32\\cmd.exe",
                "unc_path": "\\\\fileserver\\share\\payload.dll",
                "trail_slash": "C:\\Temp\\",
                "dq_val": "cmd /c \"whoami\"",
                "sq_val": "sh -c 'id'",
                "both_q": "a \"b\" 'c'",
                "star_val": "foo*bar",
                "pct_val": "100%_done",
                "pipe_val": "alpha|beta|gamma",
                "space_val": "hello adversarial world",
                "ipv4_val": "198.51.100.88",
                "ipv6_val": "2001:db8:85a3::8a2e:370:7334",
                "colon_val": "arn:aws:iam::111122223333:role/Admin",
                "hyphen_val": "svc-billing-prod-01",
                "unicode_val": "Café-Üser-日本語-🚀",
                "mixed_case": "MiXeD-CaSe-Token",
                "nested": {
                    "level2": {
                        "level3": "deep-value-123",
                        "flag": true,
                        "count": 443
                    }
                },
                "k8s.pod.name": "web-pod-01",
                "x-request-id": "req-9988-aa",
                "app.kubernetes.io/component": "worker-pool",
                "aws:userid": "AIDA123456789",
                "@metadata_tag": "meta-at-val",
                "_private_key": "underscore-val",
                "space key": "space-key-val",
                "status": "custom-unmapped-status",
                "action": "custom-unmapped-action",
                "str_array": ["item-one", "item:two", "C:\\bin\\tool.exe"],
                "int_array": [80, 443, 8080],
                "obj_array": [
                    {"name": "obj-alpha", "port": 443},
                    {"name": "obj-beta", "port": 8443}
                ]
            })
            .to_string(),
        ),
    ]
}

fn make_search_req(
    query: String,
    time_range: &TimeRangeInput,
    include_sql: bool,
) -> SearchRequest {
    SearchRequest {
        query,
        time_range: time_range.clone(),
        limit: Some(500),
        offset: None,
        include_sql: Some(include_sql),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: None,
        dataset: None,
    }
}

fn extract_gear(resp: &nanosiem_core::SearchResponse) -> Option<String> {
    let sql = resp.generated_sql.as_ref()?.to_string();
    for part in sql.split_whitespace() {
        if let Some(g) = part.strip_prefix("executed_gear=") {
            return Some(
                g.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                    .to_string(),
            );
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn record_outcome(
    stats: &mut BTreeMap<String, FormStats>,
    totals: &mut FormStats,
    failures: &mut Vec<FailureRecord>,
    tier: &str,
    form: &str,
    ev_src: &str,
    ev_class: i64,
    ev_id: &str,
    is_adv: bool,
    leaf: &LeafEntry,
    query: String,
    res: Result<nanosiem_core::SearchResponse, String>,
    check_stats_mode: bool,
    expected_stats_values: Option<&HashSet<String>>,
    control_non_match_id: Option<&str>,
) {
    let st = stats.entry(form.to_string()).or_default();
    st.tested += 1;
    totals.tested += 1;

    let preview: String = leaf.value.as_display_string().chars().take(120).collect();

    match res {
        Err(err_msg) => {
            if err_msg == "__UNREPRESENTABLE__" {
                st.unrepresentable += 1;
                totals.unrepresentable += 1;
                failures.push(FailureRecord {
                    tier: tier.to_string(),
                    query_form: form.to_string(),
                    status: "UNREPRESENTABLE".to_string(),
                    source_type: ev_src.to_string(),
                    class_uid: ev_class,
                    event_id: ev_id.to_string(),
                    is_adversarial: is_adv,
                    field_path: leaf.field_path.clone(),
                    origin: leaf.origin.clone(),
                    collides_with_ocsf: leaf.collides_with_ocsf,
                    in_array: leaf.in_array,
                    in_star_row: leaf.in_star_row,
                    in_full_row: leaf.in_full_row,
                    val_type: leaf.value.type_name().to_string(),
                    val_preview: preview,
                    query,
                    total_count: 0,
                    returned_rows: 0,
                    executed_gear: None,
                    error: Some(
                        "Value contains both single and double quotes (or newline); unrepresentable in nPL literal"
                            .to_string(),
                    ),
                });
            } else {
                st.errors += 1;
                totals.errors += 1;
                failures.push(FailureRecord {
                    tier: tier.to_string(),
                    query_form: form.to_string(),
                    status: "ERROR".to_string(),
                    source_type: ev_src.to_string(),
                    class_uid: ev_class,
                    event_id: ev_id.to_string(),
                    is_adversarial: is_adv,
                    field_path: leaf.field_path.clone(),
                    origin: leaf.origin.clone(),
                    collides_with_ocsf: leaf.collides_with_ocsf,
                    in_array: leaf.in_array,
                    in_star_row: leaf.in_star_row,
                    in_full_row: leaf.in_full_row,
                    val_type: leaf.value.type_name().to_string(),
                    val_preview: preview,
                    query,
                    total_count: 0,
                    returned_rows: 0,
                    executed_gear: None,
                    error: Some(err_msg),
                });
            }
        }
        Ok(resp) => {
            let gear = extract_gear(&resp);
            if let Some(ref g) = gear {
                *st.gear_counts.entry(g.clone()).or_insert(0) += 1;
                *totals.gear_counts.entry(g.clone()).or_insert(0) += 1;
            }
            if check_stats_mode {
                let bucket_matches_expected = |v: &Value| -> bool {
                    let raw = match v {
                        Value::Null => return false,
                        Value::String(s) => {
                            if s.is_empty() {
                                return false;
                            }
                            s.to_ascii_lowercase()
                        }
                        Value::Bool(b) => b.to_string(),
                        Value::Number(n) => n.to_string(),
                        Value::Array(a) => {
                            if a.is_empty() {
                                return false;
                            }
                            v.to_string().to_ascii_lowercase()
                        }
                        Value::Object(m) => {
                            if m.is_empty() {
                                return false;
                            }
                            v.to_string().to_ascii_lowercase()
                        }
                    };
                    let Some(expected) = expected_stats_values else {
                        return true;
                    };
                    if expected.contains(&raw) {
                        return true;
                    }
                    // Accept canonical numeric normalization (e.g. "443.0" vs "443") or substring
                    // match for serialized array/object/timestamp representations (e.g. epoch ms
                    // or ISO string vs RFC3339).
                    if let Ok(f) = raw.parse::<f64>() {
                        let as_int = (f.round() as i64).to_string();
                        if f.fract() == 0.0 && expected.contains(&as_int) {
                            return true;
                        }
                    }
                    if leaf.field_path == "timestamp" || leaf.field_path == "time" {
                        if let Ok(ms) = raw.parse::<i64>() {
                            if let Some(dt) = DateTime::<Utc>::from_timestamp_millis(ms) {
                                let iso = dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true).to_ascii_lowercase();
                                if expected.contains(&iso) {
                                    return true;
                                }
                            }
                        }
                    }
                    // For array-valued fields, a single element bucket (from unnest/expansion)
                    // matches if it appears inside one of the expected values, or vice-versa.
                    expected
                        .iter()
                        .any(|exp| exp.contains(&raw) || raw.contains(exp))
                };
                let has_real_bucket = resp.results.iter().any(|row| {
                    let Some(obj) = row.as_object() else {
                        return false;
                    };
                    obj.iter().any(|(k, v)| {
                        if k == "count" || k == "_ec" || k == "_m" {
                            return false;
                        }
                        bucket_matches_expected(v)
                    })
                });
                if has_real_bucket {
                    st.passed += 1;
                    totals.passed += 1;
                } else {
                    st.fn_zero += 1;
                    totals.fn_zero += 1;
                    let sample_res = resp
                        .results
                        .first()
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "[]".to_string());
                    failures.push(FailureRecord {
                        tier: tier.to_string(),
                        query_form: form.to_string(),
                        status: "STATS_EMPTY_OR_NULL_BUCKET".to_string(),
                        source_type: ev_src.to_string(),
                        class_uid: ev_class,
                        event_id: ev_id.to_string(),
                        is_adversarial: is_adv,
                        field_path: leaf.field_path.clone(),
                        origin: leaf.origin.clone(),
                        collides_with_ocsf: leaf.collides_with_ocsf,
                        in_array: leaf.in_array,
                        in_star_row: leaf.in_star_row,
                        in_full_row: leaf.in_full_row,
                        val_type: leaf.value.type_name().to_string(),
                        val_preview: preview,
                        query,
                        total_count: resp.total_count,
                        returned_rows: resp.results.len(),
                        executed_gear: gear,
                        error: Some(format!("first_row={sample_res}")),
                    });
                }
            } else {
                let found_target = resp
                    .results
                    .iter()
                    .any(|r| r.get("id").and_then(|v| v.as_str()) == Some(ev_id));
                let leaked_non_match = control_non_match_id.is_some_and(|ctrl_id| {
                    resp.results
                        .iter()
                        .any(|r| r.get("id").and_then(|v| v.as_str()) == Some(ctrl_id))
                });
                if found_target && !leaked_non_match {
                    st.passed += 1;
                    totals.passed += 1;
                } else if found_target && leaked_non_match {
                    st.errors += 1;
                    totals.errors += 1;
                    failures.push(FailureRecord {
                        tier: tier.to_string(),
                        query_form: form.to_string(),
                        status: "FALSE_POSITIVE_UNSELECTIVE_FILTER".to_string(),
                        source_type: ev_src.to_string(),
                        class_uid: ev_class,
                        event_id: ev_id.to_string(),
                        is_adversarial: is_adv,
                        field_path: leaf.field_path.clone(),
                        origin: leaf.origin.clone(),
                        collides_with_ocsf: leaf.collides_with_ocsf,
                        in_array: leaf.in_array,
                        in_star_row: leaf.in_star_row,
                        in_full_row: leaf.in_full_row,
                        val_type: leaf.value.type_name().to_string(),
                        val_preview: preview,
                        query,
                        total_count: resp.total_count,
                        returned_rows: resp.results.len(),
                        executed_gear: gear,
                        error: Some(format!(
                            "filter leaked non-matching control event {:?}",
                            control_non_match_id
                        )),
                    });
                } else if resp.total_count == 0 && resp.results.is_empty() {
                    st.fn_zero += 1;
                    totals.fn_zero += 1;
                    failures.push(FailureRecord {
                        tier: tier.to_string(),
                        query_form: form.to_string(),
                        status: "FALSE_NEGATIVE_ZERO".to_string(),
                        source_type: ev_src.to_string(),
                        class_uid: ev_class,
                        event_id: ev_id.to_string(),
                        is_adversarial: is_adv,
                        field_path: leaf.field_path.clone(),
                        origin: leaf.origin.clone(),
                        collides_with_ocsf: leaf.collides_with_ocsf,
                        in_array: leaf.in_array,
                        in_star_row: leaf.in_star_row,
                        in_full_row: leaf.in_full_row,
                        val_type: leaf.value.type_name().to_string(),
                        val_preview: preview,
                        query,
                        total_count: resp.total_count,
                        returned_rows: resp.results.len(),
                        executed_gear: gear,
                        error: None,
                    });
                } else {
                    st.fn_missed_target += 1;
                    totals.fn_missed_target += 1;
                    failures.push(FailureRecord {
                        tier: tier.to_string(),
                        query_form: form.to_string(),
                        status: "FALSE_NEGATIVE_MISSED_TARGET".to_string(),
                        source_type: ev_src.to_string(),
                        class_uid: ev_class,
                        event_id: ev_id.to_string(),
                        is_adversarial: is_adv,
                        field_path: leaf.field_path.clone(),
                        origin: leaf.origin.clone(),
                        collides_with_ocsf: leaf.collides_with_ocsf,
                        in_array: leaf.in_array,
                        in_star_row: leaf.in_star_row,
                        in_full_row: leaf.in_full_row,
                        val_type: leaf.value.type_name().to_string(),
                        val_preview: preview,
                        query,
                        total_count: resp.total_count,
                        returned_rows: resp.results.len(),
                        executed_gear: gear,
                        error: None,
                    });
                }
            }
        }
    }
}

/// CI lint across all 64 bundled OCSF parsers verifying every emitted `unmapped.<key>` against
/// `OcsfProfile::bare_unmapped_collides()` and `CompatAdapter::is_bare_unmapped_fallback_eligible()`.
#[test]
fn bundled_parsers_unmapped_keys_bare_collision_lint() {
    let parsers_dir = resolve_default_parsers_dir();
    let (registry, load_report) =
        ParserRegistry::load_from_dir(DEFAULT_PARSERS_DIR).expect("load bundled OCSF parsers");
    assert!(
        load_report.failures.is_empty() && load_report.compiled_ok == 64,
        "all 64 bundled parsers must compile cleanly: {:?}",
        load_report.failures
    );

    let ingest_now_ms = Utc
        .with_ymd_and_hms(2026, 8, 18, 15, 0, 0)
        .unwrap()
        .timestamp_millis();

    let mut parser_dirs: Vec<String> = std::fs::read_dir(&parsers_dir)
        .expect("read parsers dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("parser.yaml").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    parser_dirs.sort();
    assert_eq!(parser_dirs.len(), 64);

    let mut colliding_keys: BTreeSet<(String, String)> = BTreeSet::new();
    for dir_name in &parser_dirs {
        let yaml_path = parsers_dir.join(dir_name).join("parser.yaml");
        let content = std::fs::read_to_string(&yaml_path).expect("read parser.yaml");
        let parsed = parse_parser_yaml(&content).expect("parse parser.yaml");
        let parser_name = parsed.name.as_str();

        for sample in parsed.samples.unwrap_or_default() {
            let rec = registry.parse_raw(Some(parser_name), &sample.raw, ingest_now_ms, 0);
            if let Some(unm) = rec.payload.get("unmapped").and_then(|v| v.as_object()) {
                for key in unm.keys() {
                    // Skip synthetic clock-skew metadata injected by registry.rs for aged samples.
                    if matches!(key.as_str(), "_clock_skew" | "_original_time") {
                        continue;
                    }
                    let core_collides = OcsfProfile::bare_unmapped_collides(key);
                    let spool_collides = !CompatAdapter::is_bare_unmapped_fallback_eligible(key);
                    if spool_collides {
                        assert!(
                            core_collides,
                            "OcsfProfile::bare_unmapped_collides must be a superset of !CompatAdapter::is_bare_unmapped_fallback_eligible on `{dir_name}: unmapped.{key}`"
                        );
                    }
                    if core_collides {
                        colliding_keys.insert((dir_name.clone(), key.clone()));
                    }
                }
            }
        }
    }

    assert!(
        !colliding_keys.contains(&("cyberark".to_string(), "risk_score".to_string())),
        "cyberark must not emit colliding unmapped.risk_score"
    );

    let baseline: BTreeSet<(&str, &str)> = BASELINE_BARE_UNMAPPED_COLLISIONS
        .iter()
        .copied()
        .collect();
    let new_collisions: Vec<String> = colliding_keys
        .iter()
        .filter(|(p, k)| !baseline.contains(&(p.as_str(), k.as_str())))
        .map(|(p, k)| format!("{p}: unmapped.{k}"))
        .collect();
    assert!(
        new_collisions.is_empty(),
        "NEW colliding `unmapped.*` keys detected by OcsfProfile::bare_unmapped_collides:\n{}",
        new_collisions.join("\n")
    );
}

/// Frozen pre-existing colliding `(parser, unmapped_key)` baseline for `OcsfProfile::bare_unmapped_collides`
/// (excluding synthetic registry-injected `_clock_skew` / `_original_time`).
/// Do NOT add new entries here; fix the parser to emit a non-colliding key or OCSF attribute.
const BASELINE_BARE_UNMAPPED_COLLISIONS: &[(&str, &str)] = &[
    ("aws_cloudtrail", "error_code"),
    ("aws_guardduty", "image_id"),
    ("aws_guardduty", "instance_type"),
    ("aws_guardduty", "protocol"),
    ("aws_s3_access", "object_size"),
    ("azure_firewall", "policy"),
    ("azure_firewall", "resource_id"),
    ("azure_signin", "app_id"),
    ("carbon_black", "remediation"),
    ("checkpoint", "reason"),
    ("cisco_asa", "icmp_code"),
    ("cisco_asa", "icmp_type"),
    ("cisco_asa", "reason"),
    ("cloudflare", "source"),
    ("cyberark", "application"),
    ("cyberark", "object"),
    ("defender_edr", "category"),
    ("defender_edr", "process_integrity_level"),
    ("defender_edr", "protocol"),
    ("defender_edr", "registry_value_type"),
    ("duo", "object"),
    ("f5_waf", "session_id"),
    ("fortinet", "cve"),
    ("fortinet", "reason"),
    ("fortinet", "session_id"),
    ("fortinet", "tunnel_type"),
    ("gcp_audit", "change_type"),
    ("google_workspace", "application"),
    ("json_generic", "@timestamp"),
    ("json_generic", "action"),
    ("json_generic", "attempt"),
    ("json_generic", "dest_ip"),
    ("json_generic", "dest_port"),
    ("json_generic", "hostname"),
    ("json_generic", "http_method"),
    ("json_generic", "message"),
    ("json_generic", "method"),
    ("json_generic", "pid"),
    ("json_generic", "process_name"),
    ("json_generic", "protocol"),
    ("json_generic", "referer"),
    ("json_generic", "response_code"),
    ("json_generic", "service"),
    ("json_generic", "severity"),
    ("json_generic", "src_ip"),
    ("json_generic", "src_port"),
    ("json_generic", "status_code"),
    ("json_generic", "time"),
    ("json_generic", "timestamp"),
    ("json_generic", "trace"),
    ("json_generic", "uri"),
    ("json_generic", "url"),
    ("json_generic", "user"),
    ("json_generic", "user_agent"),
    ("json_generic", "username"),
    ("juniper_srx", "session_id"),
    ("limacharlie", "cloud_region"),
    ("limacharlie", "cloud_service"),
    ("limacharlie", "logon_type"),
    ("limacharlie", "session_id"),
    ("limacharlie", "target_user"),
    ("linux_auditd", "operation"),
    ("linux_auditd", "pid"),
    ("linux_auditd", "session_id"),
    ("linux_journald", "hostname"),
    ("linux_journald", "transport"),
    ("microsoft_365", "object_id"),
    ("microsoft_365", "record_type"),
    ("microsoft_365", "user_type"),
    ("nano-platform-api", "service_name"),
    ("nano_operational", "service_name"),
    ("nano_operational", "source"),
    ("nano_operational", "trace_id"),
    ("netskope", "action"),
    ("netskope", "activity"),
    ("netskope", "device"),
    ("netskope", "instance_name"),
    ("nginx", "pid"),
    ("onepassword", "app_name"),
    ("palo_alto", "description"),
    ("palo_alto", "session_id"),
    ("proofpoint", "classification"),
    ("qualys", "evidence"),
    ("qualys", "os"),
    ("qualys", "protocol"),
    ("rapid7_insightvm", "protocol"),
    ("rapid7_insightvm", "service"),
    ("rapid7_insightvm", "status"),
    ("rapid7_insightvm", "tags"),
    ("sentinelone", "classification"),
    ("sentinelone", "description"),
    ("sentinelone", "user_role"),
    ("slack_access", "os"),
    ("sophos", "app_name"),
    ("sophos", "classification"),
    ("sophos", "dst_ip"),
    ("sophos", "icmp_code"),
    ("sophos", "icmp_type"),
    ("sophos", "log_type"),
    ("sophos", "priority"),
    ("sophos", "reason"),
    ("sophos", "src_ip"),
    ("sophos", "src_zone"),
    ("sophos", "url"),
    ("sophos", "user_group"),
    ("sophos", "user_name"),
    ("suricata", "file_name"),
    ("suricata", "file_size"),
    ("suricata", "flow_id"),
    ("syslog", "command_line"),
    ("syslog", "service_name"),
    ("sysmon_xml", "description"),
    ("sysmon_xml", "original_file_name"),
    ("sysmon_xml", "session"),
    ("sysmon_xml", "signature"),
    ("sysmon_xml", "target_user"),
    ("windows_event_text", "access_mask"),
    ("windows_event_text", "logon_process"),
    ("windows_sysmon", "signature"),
    ("zeek", "file_name"),
    ("zscaler_zia", "category"),
    ("zscaler_zia", "channel"),
    ("zscaler_zia", "reason"),
];

#[tokio::test]
async fn search_completeness_30_sources_regression_gate() {
    let started = Instant::now();
    let tmp = TempDirGuard::new("search_completeness_30_sources");
    let data_dir = tmp.path().to_path_buf();

    let parsers_dir = resolve_default_parsers_dir();
    let (registry, load_report) =
        ParserRegistry::load_from_dir(DEFAULT_PARSERS_DIR).expect("load real OCSF VRL parsers");
    assert!(
        load_report.failures.is_empty() && load_report.compiled_ok == 64,
        "expected all 64 bundled parsers to compile cleanly: {:?}",
        load_report.failures
    );
    let registry = Arc::new(registry);
    let enricher = Arc::new(IngestEnricher::demo_builtin());
    let grant = EnrichmentGrant::all_enabled();

    // Fixed deterministic ingest clock (after every bundled 2026 golden sample, including
    // 2026-12-04 nano-platform-api, and within 365 days of all 2026 samples) so sample age
    // and `_clock_skew` metadata NEVER drift as calendar years pass. Yearless RFC3164 samples
    // are anchored to this ingest time by `registry::repair_rfc3164_year_rollover_with_tz`.
    let ingest_now_ms = Utc
        .with_ymd_and_hms(2026, 12, 20, 15, 0, 0)
        .unwrap()
        .timestamp_millis();
    let mut parsed_records: Vec<(OcsfRecord, bool, String)> = Vec::new();
    let mut source_summaries: BTreeMap<String, SourceSummary> = BTreeMap::new();

    for &src_dir in TARGET_SOURCES {
        let yaml_path = parsers_dir.join(src_dir).join("parser.yaml");
        let content = std::fs::read_to_string(&yaml_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", yaml_path.display()));
        let parsed = parse_parser_yaml(&content)
            .unwrap_or_else(|e| panic!("parse {}: {e}", yaml_path.display()));
        let source_hint = parsed
            .match_values
            .as_ref()
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_else(|| src_dir.to_string());
        let samples = parsed.samples.unwrap_or_default();

        let mut picked: Vec<OcsfRecord> = Vec::new();
        let mut seen_classes: HashSet<u32> = HashSet::new();

        for sample in &samples {
            let trimmed = sample.raw.trim();
            if trimmed.len() < 20
                || trimmed.eq_ignore_ascii_case("not json at all")
                || trimmed.eq_ignore_ascii_case("not json")
                || trimmed.contains("this is not an nginx log")
                || trimmed.contains("this line has no PRI header")
                || trimmed.starts_with("{\"unterminated\"")
            {
                continue;
            }
            let mut rec = registry.parse_raw(Some(&source_hint), &sample.raw, ingest_now_ms, 0);
            let is_err = rec
                .payload
                .pointer("/metadata/log_level")
                .and_then(|v| v.as_str())
                == Some("error");
            if is_err && !picked.is_empty() {
                continue;
            }
            if picked.len() >= 2 {
                break;
            }
            if !picked.is_empty() && seen_classes.contains(&rec.class_uid) && samples.len() > 2 {
                continue;
            }
            enricher.enrich_record(&mut rec, &grant);
            seen_classes.insert(rec.class_uid);
            picked.push(rec);
        }

        if picked.len() < 2 {
            for sample in &samples {
                if picked.len() >= 2 {
                    break;
                }
                let trimmed = sample.raw.trim();
                if trimmed.len() < 20
                    || trimmed.to_ascii_lowercase().contains("not json")
                    || trimmed.contains("this is not an nginx")
                    || trimmed.contains("no PRI header")
                    || trimmed.starts_with("{\"unterminated\"")
                {
                    continue;
                }
                let mut rec = registry.parse_raw(Some(&source_hint), &sample.raw, ingest_now_ms, 0);
                let is_err = rec
                    .payload
                    .pointer("/metadata/log_level")
                    .and_then(|v| v.as_str())
                    == Some("error");
                if is_err {
                    continue;
                }
                if picked
                    .iter()
                    .any(|p| p.wire_bytes == rec.wire_bytes && p.class_uid == rec.class_uid)
                {
                    continue;
                }
                enricher.enrich_record(&mut rec, &grant);
                picked.push(rec);
            }
        }

        assert!(
            !picked.is_empty(),
            "source {src_dir} ({source_hint}) yielded 0 valid parsed samples"
        );

        let entry = source_summaries
            .entry(src_dir.to_string())
            .or_insert_with(|| SourceSummary {
                source_dir: src_dir.to_string(),
                source_type: picked[0].source_type.clone(),
                events_ingested: 0,
                adversarial_events: 0,
                class_uids: Vec::new(),
                leaf_count: 0,
                zero_ts_events: 0,
            });
        for rec in picked {
            if rec.event_time_ms <= 0 {
                entry.zero_ts_events += 1;
            }
            if !entry.class_uids.contains(&rec.class_uid) {
                entry.class_uids.push(rec.class_uid);
            }
            entry.events_ingested += 1;
            parsed_records.push((rec, false, src_dir.to_string()));
        }
    }

    for (src_dir, source_hint, raw) in build_adversarial_inputs() {
        let mut rec = registry.parse_raw(Some(source_hint), &raw, ingest_now_ms, 0);
        enricher.enrich_record(&mut rec, &grant);
        let entry = source_summaries.get_mut(src_dir).expect("adv source in map");
        if rec.event_time_ms <= 0 {
            entry.zero_ts_events += 1;
        }
        if !entry.class_uids.contains(&rec.class_uid) {
            entry.class_uids.push(rec.class_uid);
        }
        entry.events_ingested += 1;
        entry.adversarial_events += 1;
        parsed_records.push((rec, true, src_dir.to_string()));
    }

    let mut adversarial_ids: HashSet<String> = HashSet::new();
    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;
    let fallback_ts = Utc
        .with_ymd_and_hms(2026, 8, 18, 12, 0, 0)
        .unwrap()
        .timestamp_millis();

    for (idx, (rec, is_adv, _src_dir)) in parsed_records.iter_mut().enumerate() {
        if rec.event_time_ms < 1_577_836_800_000 || rec.event_time_ms > 1_893_456_000_000 {
            rec.event_time_ms = fallback_ts + (idx as i64) * 1000;
            rec.id = mint_uuidv8(rec.event_time_ms, rec.class_uid, 0, 70_000 + idx as u64);
        }
        min_ts = min_ts.min(rec.event_time_ms);
        max_ts = max_ts.max(rec.event_time_ms);
        let id_str = Uuid::from_bytes(rec.id).to_string();
        if *is_adv {
            adversarial_ids.insert(id_str);
        }
    }

    let total_ingested = parsed_records.len();

    let mut ingest_cfg = LiveIngestConfig::new(&data_dir);
    ingest_cfg.flush_secs = 3600;
    ingest_cfg.wal_enabled = true;
    ingest_cfg.compact_threshold = 9999;

    let (sink, live_handle) = LiveIngestPipeline::start_with_registry(
        ingest_cfg,
        Some(Arc::clone(&enricher)),
        grant,
        Some(Arc::clone(&registry)),
    )
    .expect("start LiveIngestPipeline");

    let mut batch_0: Vec<OcsfRecord> = Vec::new();
    let mut batch_1: Vec<OcsfRecord> = Vec::new();
    let mut partition_counts_0: HashSet<(u32, i64)> = HashSet::new();
    let mut partition_counts_1: HashSet<(u32, i64)> = HashSet::new();

    for (i, (rec, _, _)) in parsed_records.iter().enumerate() {
        let day = rec.event_time_ms.div_euclid(86_400_000);
        if i % 2 == 0 {
            partition_counts_0.insert((rec.class_uid, day));
            batch_0.push(rec.clone());
        } else {
            partition_counts_1.insert((rec.class_uid, day));
            batch_1.push(rec.clone());
        }
    }

    sink(batch_0);
    live_handle.flush_now().expect("flush L0 batch 0");
    sink(batch_1);
    live_handle.flush_now().expect("flush L0 batch 1");

    let backend = Arc::new(NanoOcsfBackend::open(&data_dir).expect("open NanoOcsfBackend"));
    let scope = ScopeSet::unrestricted();
    let time_range = TimeRangeInput::new(
        DateTime::<Utc>::from_timestamp_millis(min_ts - 60_000).unwrap(),
        DateTime::<Utc>::from_timestamp_millis(max_ts + 60_000).unwrap(),
    );

    let star_resp = backend
        .execute_search(&make_search_req("*".to_string(), &time_range, true), &scope)
        .await
        .expect("wildcard * search failed");
    assert_eq!(
        star_resp.results.len(),
        total_ingested,
        "L0 `*` search must return every ingested event"
    );

    let inv_spill = backend
        .field_inventory(
            &FieldInventoryRequest {
                query: "*".to_string(),
                start: time_range.start,
                end: time_range.end,
                bucket: Some(DynamicFieldBucket::Spill),
                request_id: None,
                dataset: None,
            },
            &scope,
        )
        .await
        .expect("field_inventory spill");
    let inv_ext = backend
        .field_inventory(
            &FieldInventoryRequest {
                query: "*".to_string(),
                start: time_range.start,
                end: time_range.end,
                bucket: Some(DynamicFieldBucket::Extended),
                request_id: None,
                dataset: None,
            },
            &scope,
        )
        .await
        .expect("field_inventory extended");
    let mut inv_names: HashSet<String> = HashSet::new();
    for f in &inv_spill.names {
        inv_names.insert(f.clone());
        inv_names.insert(format!("unmapped.{f}"));
    }
    for f in &inv_ext.names {
        inv_names.insert(f.clone());
    }

    struct EventAuditItem {
        event_id: String,
        source_type: String,
        class_uid: i64,
        is_adversarial: bool,
        leaves: Vec<LeafEntry>,
    }

    let mut audit_items: Vec<EventAuditItem> = Vec::new();
    let mut total_leaves = 0usize;
    let mut leaves_in_star_only = 0usize;
    let mut leaves_in_full_only = 0usize;
    let mut leaves_in_both = 0usize;
    let mut all_leaf_field_names: BTreeSet<String> = BTreeSet::new();

    for row in &star_resp.results {
        let ev_id = row
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let src = row
            .get("source_type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let class_uid = row.get("class_uid").and_then(|v| v.as_i64()).unwrap_or(0);
        let is_adv = adversarial_ids.contains(&ev_id);

        let full_row = backend
            .fetch_log_by_id(&ev_id, &scope)
            .await
            .expect("fetch_log_by_id failed");

        let leaves = enumerate_union_leaves(row, full_row.as_ref());
        total_leaves += leaves.len();
        for l in &leaves {
            match (l.in_star_row, l.in_full_row) {
                (true, true) => leaves_in_both += 1,
                (true, false) => leaves_in_star_only += 1,
                (false, true) => leaves_in_full_only += 1,
                (false, false) => {}
            }
            if l.origin != "unmapped_bare" {
                all_leaf_field_names.insert(l.field_path.clone());
            }
        }
        for summary in source_summaries.values_mut() {
            if summary.source_type == src {
                summary.leaf_count += leaves.len();
                break;
            }
        }
        audit_items.push(EventAuditItem {
            event_id: ev_id,
            source_type: src,
            class_uid,
            is_adversarial: is_adv,
            leaves,
        });
    }

    let missing_from_inventory: Vec<String> = all_leaf_field_names
        .iter()
        .filter(|f| {
            !inv_names.contains(*f)
                && !matches!(
                    f.as_str(),
                    "id" | "timestamp" | "time" | "source_type" | "class_uid"
                )
        })
        .cloned()
        .collect();

    #[derive(Clone)]
    struct PlannedQuery {
        form: &'static str,
        ev_src: String,
        ev_class: i64,
        ev_id: String,
        is_adv: bool,
        leaf: LeafEntry,
        query: String,
        include_sql: bool,
        check_stats_mode: bool,
        unrepresentable: bool,
    }

    async fn run_tier_suite(
        tier: &str,
        backend: &Arc<NanoOcsfBackend>,
        scope: &ScopeSet,
        time_range: &TimeRangeInput,
        audit_items: &[EventAuditItem],
        run_gear2: bool,
    ) -> (BTreeMap<String, FormStats>, FormStats, Vec<FailureRecord>) {
        let mut by_form: BTreeMap<String, FormStats> = BTreeMap::new();
        let mut totals = FormStats::default();
        let mut failures: Vec<FailureRecord> = Vec::new();

        let mut seen_stats_keys: HashSet<(String, String)> = HashSet::new();
        let mut seen_gear2_where_keys: HashSet<(String, String, &'static str)> = HashSet::new();
        let mut planned: Vec<PlannedQuery> = Vec::with_capacity(28_000);

        // Precompute expected bucket values per (source_type, field_path) for stats verification
        // AND per-event lowercase value bag so selective filters can assert a known non-matching
        // control event is ABSENT from the result set.
        let mut expected_stats_map: BTreeMap<(String, String), HashSet<String>> = BTreeMap::new();
        let mut event_value_bags: Vec<(String, String, HashSet<String>)> =
            Vec::with_capacity(audit_items.len());
        for item in audit_items {
            let mut bag = HashSet::new();
            for leaf in &item.leaves {
                let dl = leaf.value.as_display_string().to_ascii_lowercase();
                expected_stats_map
                    .entry((item.source_type.clone(), leaf.field_path.clone()))
                    .or_default()
                    .insert(dl.clone());
                bag.insert(dl);
            }
            event_value_bags.push((item.event_id.clone(), item.source_type.clone(), bag));
        }
        let find_control_non_match = |target_src: &str, val_lower: &str| -> Option<String> {
            event_value_bags
                .iter()
                .find(|(_id, src, bag)| src != target_src && !bag.contains(val_lower))
                .map(|(id, _, _)| id.clone())
        };

        // Explicit negative selectivity canaries: guaranteed-absent sentinel MUST return 0 rows
        // across every query form (exact, wildcard, piped `| where`, Gear-2 DuckDB, and free-text).
        let sentinel = "__nano_absent_sentinel_9f8e7d6c__";
        let mut canaries = vec![
            format!("source_type=\"{sentinel}\""),
            format!("user.name=\"{sentinel}\""),
            format!("user.name=\"*{sentinel}*\""),
            format!("* | where user.name == \"{sentinel}\""),
            format!("\"{sentinel}\""),
            sentinel.to_string(),
        ];
        if run_gear2 {
            canaries.push(format!(
                "source_type=\"windows_sysmon\" | eventstats mode(class_uid) as _m by class_uid | where _m >= 0 AND user.name == \"{sentinel}\""
            ));
        }
        for cq in &canaries {
            let cresp = backend
                .execute_search(&make_search_req(cq.clone(), time_range, false), scope)
                .await
                .unwrap_or_else(|e| panic!("[{tier}] sentinel canary `{cq}` failed: {e}"));
            assert!(
                cresp.total_count == 0 && cresp.results.is_empty(),
                "[{tier}] sentinel canary `{cq}` must return 0 rows (got total_count={}, rows={})",
                cresp.total_count,
                cresp.results.len()
            );
        }

        for item in audit_items {
            for leaf in &item.leaves {
                let fref = ui_npl_filter_field_ref(&leaf.field_path);
                let val_str = leaf.value.as_display_string();
                let proper_lit = proper_npl_quoted_literal(&val_str);

                match &proper_lit {
                    Ok(lit) => {
                        planned.push(PlannedQuery {
                            form: "exact_proper",
                            ev_src: item.source_type.clone(),
                            ev_class: item.class_uid,
                            ev_id: item.event_id.clone(),
                            is_adv: item.is_adversarial,
                            leaf: leaf.clone(),
                            query: format!("{fref}={lit}"),
                            include_sql: false,
                            check_stats_mode: false,
                            unrepresentable: false,
                        });
                    }
                    Err(_) => {
                        planned.push(PlannedQuery {
                            form: "exact_proper",
                            ev_src: item.source_type.clone(),
                            ev_class: item.class_uid,
                            ev_id: item.event_id.clone(),
                            is_adv: item.is_adversarial,
                            leaf: leaf.clone(),
                            query: format!(
                                "{fref}=<unrepresentable:{}>",
                                val_str.chars().take(40).collect::<String>()
                            ),
                            include_sql: false,
                            check_stats_mode: false,
                            unrepresentable: true,
                        });
                    }
                }

                let ui_q = ui_npl_exact_equals(&fref, &val_str);
                let has_tricky_ui_chars = val_str.contains(['"', '\'', '\\', '*', '?', '\n', '\r']);
                let differs_from_proper = match &proper_lit {
                    Ok(lit) => ui_q != format!("{fref}={lit}"),
                    Err(_) => true,
                };
                if differs_from_proper || has_tricky_ui_chars {
                    planned.push(PlannedQuery {
                        form: "exact_ui_escaping",
                        ev_src: item.source_type.clone(),
                        ev_class: item.class_uid,
                        ev_id: item.event_id.clone(),
                        is_adv: item.is_adversarial,
                        leaf: leaf.clone(),
                        query: ui_q,
                        include_sql: false,
                        check_stats_mode: false,
                        unrepresentable: false,
                    });
                }

                if matches!(&leaf.value, LeafVal::Str(s) if s.contains("\\\\") && !s.contains('"') && !s.contains('\n'))
                {
                    planned.push(PlannedQuery {
                        form: "exact_raw_unc_backslash",
                        ev_src: item.source_type.clone(),
                        ev_class: item.class_uid,
                        ev_id: item.event_id.clone(),
                        is_adv: item.is_adversarial,
                        leaf: leaf.clone(),
                        query: format!("{fref}=\"{val_str}\""),
                        include_sql: false,
                        check_stats_mode: false,
                        unrepresentable: false,
                    });
                }

                if leaf.value.is_typed_scalar() {
                    planned.push(PlannedQuery {
                        form: "exact_unquoted_typed",
                        ev_src: item.source_type.clone(),
                        ev_class: item.class_uid,
                        ev_id: item.event_id.clone(),
                        is_adv: item.is_adversarial,
                        leaf: leaf.clone(),
                        query: format!("{fref}={val_str}"),
                        include_sql: false,
                        check_stats_mode: false,
                        unrepresentable: false,
                    });
                }

                if leaf.origin != "unmapped_bare" {
                    if leaf.field_path != "raw_data" && val_str.len() <= 180 {
                        if let Ok(lit) = &proper_lit {
                            planned.push(PlannedQuery {
                                form: "freetext_quoted",
                                ev_src: item.source_type.clone(),
                                ev_class: item.class_uid,
                                ev_id: item.event_id.clone(),
                                is_adv: item.is_adversarial,
                                leaf: leaf.clone(),
                                query: lit.clone(),
                                include_sql: false,
                                check_stats_mode: false,
                                unrepresentable: false,
                            });
                        }
                    }

                    if matches!(&leaf.value, LeafVal::Str(_)) && leaf.field_path != "raw_data" {
                        if let Some(tok) = extract_unquoted_freetext_token(&val_str) {
                            planned.push(PlannedQuery {
                                form: "freetext_unquoted",
                                ev_src: item.source_type.clone(),
                                ev_class: item.class_uid,
                                ev_id: item.event_id.clone(),
                                is_adv: item.is_adversarial,
                                leaf: leaf.clone(),
                                query: tok,
                                include_sql: false,
                                check_stats_mode: false,
                                unrepresentable: false,
                            });
                        }
                    }
                }

                if matches!(&leaf.value, LeafVal::Str(_)) {
                    if let Some(mid) = extract_wildcard_middle(&val_str) {
                        let escaped_mid = mid.replace('\\', "\\\\");
                        planned.push(PlannedQuery {
                            form: "wildcard_substr",
                            ev_src: item.source_type.clone(),
                            ev_class: item.class_uid,
                            ev_id: item.event_id.clone(),
                            is_adv: item.is_adversarial,
                            leaf: leaf.clone(),
                            query: format!("{fref}=\"*{escaped_mid}*\""),
                            include_sql: false,
                            check_stats_mode: false,
                            unrepresentable: false,
                        });
                    }
                }

                if matches!(&leaf.value, LeafVal::Str(s) if s.chars().any(|c| c.is_ascii_alphabetic()))
                {
                    let swapped = swap_ascii_case(&val_str);
                    if let Ok(lit) = proper_npl_quoted_literal(&swapped) {
                        planned.push(PlannedQuery {
                            form: "case_variant",
                            ev_src: item.source_type.clone(),
                            ev_class: item.class_uid,
                            ev_id: item.event_id.clone(),
                            is_adv: item.is_adversarial,
                            leaf: leaf.clone(),
                            query: format!("{fref}={lit}"),
                            include_sql: false,
                            check_stats_mode: false,
                            unrepresentable: false,
                        });
                    }
                }

                if let Ok(lit) = &proper_lit {
                    planned.push(PlannedQuery {
                        form: "pipe_where_str",
                        ev_src: item.source_type.clone(),
                        ev_class: item.class_uid,
                        ev_id: item.event_id.clone(),
                        is_adv: item.is_adversarial,
                        leaf: leaf.clone(),
                        query: format!("* | where {fref} == {lit}"),
                        include_sql: false,
                        check_stats_mode: false,
                        unrepresentable: false,
                    });
                }

                if leaf.value.is_typed_scalar() {
                    planned.push(PlannedQuery {
                        form: "pipe_where_typed",
                        ev_src: item.source_type.clone(),
                        ev_class: item.class_uid,
                        ev_id: item.event_id.clone(),
                        is_adv: item.is_adversarial,
                        leaf: leaf.clone(),
                        query: format!("* | where {fref} == {val_str}"),
                        include_sql: false,
                        check_stats_mode: false,
                        unrepresentable: false,
                    });
                }

                if run_gear2
                    && seen_gear2_where_keys.insert((
                        item.source_type.clone(),
                        leaf.field_path.clone(),
                        leaf.value.type_name(),
                    ))
                {
                    let rhs_opt = if leaf.value.is_typed_scalar() {
                        Some(val_str.clone())
                    } else {
                        proper_lit.clone().ok()
                    };
                    if let Some(rhs) = rhs_opt {
                        planned.push(PlannedQuery {
                            form: "pipe_where_gear2_duckdb",
                            ev_src: item.source_type.clone(),
                            ev_class: item.class_uid,
                            ev_id: item.event_id.clone(),
                            is_adv: item.is_adversarial,
                            leaf: leaf.clone(),
                            query: format!(
                                "source_type=\"{}\" | eventstats mode(class_uid) as _m by class_uid | where _m >= 0 AND {fref} == {rhs}",
                                item.source_type
                            ),
                            include_sql: true,
                            check_stats_mode: false,
                            unrepresentable: false,
                        });
                    }
                }

                if seen_stats_keys.insert((item.source_type.clone(), leaf.field_path.clone())) {
                    let sref = ui_npl_stats_field_ref(&leaf.field_path);
                    planned.push(PlannedQuery {
                        form: "pipe_stats_by",
                        ev_src: item.source_type.clone(),
                        ev_class: item.class_uid,
                        ev_id: item.event_id.clone(),
                        is_adv: item.is_adversarial,
                        leaf: leaf.clone(),
                        query: format!(
                            "source_type=\"{}\" | stats count by {sref}",
                            item.source_type
                        ),
                        include_sql: true,
                        check_stats_mode: true,
                        unrepresentable: false,
                    });

                    if run_gear2 {
                        planned.push(PlannedQuery {
                            form: "pipe_stats_by_gear2_duckdb",
                            ev_src: item.source_type.clone(),
                            ev_class: item.class_uid,
                            ev_id: item.event_id.clone(),
                            is_adv: item.is_adversarial,
                            leaf: leaf.clone(),
                            query: format!(
                                "source_type=\"{}\" | stats count, mode(class_uid) as _m by {sref}",
                                item.source_type
                            ),
                            include_sql: true,
                            check_stats_mode: true,
                            unrepresentable: false,
                        });
                    }
                }
            }
        }

        let t0 = Instant::now();
        let mut results_stream = stream::iter(planned.into_iter().map(|pq| {
            let backend = Arc::clone(backend);
            let scope = scope.clone();
            let tr = time_range.clone();
            async move {
                let res = if pq.unrepresentable {
                    Err("__UNREPRESENTABLE__".to_string())
                } else {
                    backend
                        .execute_search(
                            &make_search_req(pq.query.clone(), &tr, pq.include_sql),
                            &scope,
                        )
                        .await
                        .map_err(|e| e.to_string())
                };
                (pq, res)
            }
        }))
        .buffer_unordered(8);

        while let Some((pq, res)) = results_stream.next().await {
            let exp_stats = if pq.check_stats_mode {
                expected_stats_map.get(&(pq.ev_src.clone(), pq.leaf.field_path.clone()))
            } else {
                None
            };
            let ctrl_id = if !pq.check_stats_mode
                && matches!(
                    pq.form,
                    "exact_proper"
                        | "exact_unquoted_typed"
                        | "pipe_where_str"
                        | "pipe_where_typed"
                        | "pipe_where_gear2_duckdb"
                )
            {
                let vl = pq.leaf.value.as_display_string().to_ascii_lowercase();
                find_control_non_match(&pq.ev_src, &vl)
            } else {
                None
            };
            record_outcome(
                &mut by_form,
                &mut totals,
                &mut failures,
                tier,
                pq.form,
                &pq.ev_src,
                pq.ev_class,
                &pq.ev_id,
                pq.is_adv,
                &pq.leaf,
                pq.query,
                res,
                pq.check_stats_mode,
                exp_stats,
                ctrl_id.as_deref(),
            );
        }

        eprintln!(
            "[30-source-gate] [{tier}] tested={} passed={} fn_zero={} fn_miss={} err={} unrep={} in {:.1}s",
            totals.tested,
            totals.passed,
            totals.fn_zero,
            totals.fn_missed_target,
            totals.errors,
            totals.unrepresentable,
            t0.elapsed().as_secs_f64()
        );
        (by_form, totals, failures)
    }

    // Phase A: Uncompacted L0 + Gear-2 DuckDB
    let (l0_by_form, l0_totals, l0_failures) =
        run_tier_suite("L0", &backend, &scope, &time_range, &audit_items, true).await;

    // Phase B: Compact L0 -> L1 for all partitions and verify 100% parity
    let all_parts: HashSet<(u32, i64)> = partition_counts_0
        .union(&partition_counts_1)
        .copied()
        .collect();
    let mut companion_batch: Vec<OcsfRecord> = Vec::new();
    let mut seq = 900_000u64;
    for &(class_uid, day) in &all_parts {
        let in_both = partition_counts_0.contains(&(class_uid, day))
            && partition_counts_1.contains(&(class_uid, day));
        if !in_both {
            seq += 1;
            let ts = day * 86_400_000 + 60_000;
            let id = mint_uuidv8(ts, class_uid, 0, seq);
            let uid = Uuid::from_bytes(id).to_string();
            let payload = json!({
                "class_uid": class_uid,
                "category_uid": class_uid / 1000,
                "activity_id": 1,
                "type_uid": class_uid * 100 + 1,
                "severity_id": 1,
                "status_id": 1,
                "time": ts,
                "metadata": {
                    "version": "1.10.0",
                    "uid": uid,
                    "log_source": "_compaction_companion"
                }
            });
            let wire_bytes = payload.to_string().len();
            companion_batch.push(OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 1,
                class_uid,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: deterministic_source_type_id("_compaction_companion"),
                source_type: "_compaction_companion".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }
    }
    if !companion_batch.is_empty() {
        sink(companion_batch);
        live_handle.flush_now().expect("flush companion L0 batch");
    }
    drop(sink);
    let _summary = live_handle.shutdown().expect("shutdown LiveIngestPipeline");

    let compact_report = compact_l0_segments(&data_dir, 2).expect("compact_l0_segments");
    assert!(
        compact_report.l1_segments_written >= 1,
        "expected >= 1 L1 compacted segment"
    );

    let l1_star = backend
        .execute_search(
            &make_search_req(
                "source_type!=\"_compaction_companion\"".to_string(),
                &time_range,
                false,
            ),
            &scope,
        )
        .await
        .expect("L1 post-compaction search");
    assert_eq!(
        l1_star.results.len(),
        total_ingested,
        "L1 compaction lost or duplicated events"
    );

    let (l1_by_form, l1_totals, l1_failures) =
        run_tier_suite("L1", &backend, &scope, &time_range, &audit_items, false).await;

    let l1_forms: HashSet<String> = l1_by_form.keys().cloned().collect();
    let fail_key = |f: &FailureRecord| {
        (
            f.query_form.clone(),
            f.event_id.clone(),
            f.field_path.clone(),
            f.origin.clone(),
            f.query.clone(),
        )
    };
    let l0_fail_set: HashSet<_> = l0_failures
        .iter()
        .filter(|f| l1_forms.contains(&f.query_form))
        .map(fail_key)
        .collect();
    let l1_fail_set: HashSet<_> = l1_failures.iter().map(fail_key).collect();

    let l0_only_failures: Vec<FailureRecord> = l0_failures
        .iter()
        .filter(|f| l1_forms.contains(&f.query_form) && !l1_fail_set.contains(&fail_key(f)))
        .cloned()
        .collect();
    let l1_only_regressions: Vec<FailureRecord> = l1_failures
        .iter()
        .filter(|f| !l0_fail_set.contains(&fail_key(f)))
        .cloned()
        .collect();

    // Classify every L0 failure into documented Workstream 1–3 buckets or UNCLASSIFIED_NEW_REGRESSION
    let mut l0_root_cause_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut unclassified: Vec<&FailureRecord> = Vec::new();
    for f in &l0_failures {
        let rc = classify_root_cause(f);
        *l0_root_cause_counts.entry(rc.to_string()).or_insert(0) += 1;
        if rc == "UNCLASSIFIED_NEW_REGRESSION" {
            unclassified.push(f);
        }
    }

    eprintln!(
        "[30-source-gate] root-cause breakdown (L0 total_failures={}): {:?}",
        l0_failures.len(),
        l0_root_cause_counts
    );

    if let Ok(report_path) = std::env::var("NANO_SEARCH_AUDIT_REPORT_PATH") {
        let mut all_failures = l0_failures.clone();
        all_failures.extend(l1_only_regressions.clone());
        let report = FullReport {
            total_sources: source_summaries.len(),
            total_events: total_ingested,
            total_adversarial_events: adversarial_ids.len(),
            total_leaves_l0: total_leaves,
            leaves_in_star_only,
            leaves_in_full_only_hidden_from_star: leaves_in_full_only,
            leaves_in_both,
            compaction_groups: compact_report.groups_compacted,
            compaction_l0_removed: compact_report.l0_segments_removed,
            compaction_l1_written: compact_report.l1_segments_written,
            compaction_output_rows: compact_report.output_rows as usize,
            field_inventory_spill_count: inv_spill.names.len(),
            field_inventory_extended_count: inv_ext.names.len(),
            missing_from_inventory,
            sources: source_summaries.into_values().collect(),
            l0_by_form: l0_by_form.clone(),
            l1_by_form: l1_by_form.clone(),
            l0_totals: FormStats {
                tested: l0_totals.tested,
                passed: l0_totals.passed,
                fn_zero: l0_totals.fn_zero,
                fn_missed_target: l0_totals.fn_missed_target,
                errors: l0_totals.errors,
                unrepresentable: l0_totals.unrepresentable,
                gear_counts: l0_totals.gear_counts.clone(),
            },
            l1_totals: FormStats {
                tested: l1_totals.tested,
                passed: l1_totals.passed,
                fn_zero: l1_totals.fn_zero,
                fn_missed_target: l1_totals.fn_missed_target,
                errors: l1_totals.errors,
                unrepresentable: l1_totals.unrepresentable,
                gear_counts: l1_totals.gear_counts.clone(),
            },
            l0_only_failures: l0_only_failures.clone(),
            l1_only_regressions: l1_only_regressions.clone(),
            l0_root_cause_counts: l0_root_cause_counts.clone(),
            failures: all_failures,
            elapsed_secs: started.elapsed().as_secs_f64(),
        };
        if let Some(parent) = Path::new(&report_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(
            &report_path,
            serde_json::to_vec_pretty(&report).expect("serialize report"),
        )
        .expect("write NANO_SEARCH_AUDIT_REPORT_PATH");
    }

    // =========================================================================
    // STRICT CI RATCHET ASSERTIONS
    // =========================================================================
    assert_eq!(l0_totals.errors, 0, "L0 query/SQL errors must be 0");
    assert_eq!(l1_totals.errors, 0, "L1 query/SQL errors must be 0");

    assert!(
        l0_only_failures.is_empty(),
        "L0-only parity regressions ({}): {:?}",
        l0_only_failures.len(),
        l0_only_failures.iter().take(5).collect::<Vec<_>>()
    );
    assert!(
        l1_only_regressions.is_empty(),
        "L1 compaction regressions ({}): {:?}",
        l1_only_regressions.len(),
        l1_only_regressions.iter().take(5).collect::<Vec<_>>()
    );

    let g2_where_count = l0_by_form
        .get("pipe_where_gear2_duckdb")
        .and_then(|s| s.gear_counts.get("gear2-duckdb"))
        .copied()
        .unwrap_or(0);
    let g2_stats_count = l0_by_form
        .get("pipe_stats_by_gear2_duckdb")
        .and_then(|s| s.gear_counts.get("gear2-duckdb"))
        .copied()
        .unwrap_or(0);
    assert!(
        g2_where_count > 1000 && g2_stats_count > 1000,
        "Gear-2 DuckDB pushdown must execute (got where={g2_where_count}, stats={g2_stats_count})"
    );

    assert!(
        unclassified.is_empty(),
        "NEW / UNCLASSIFIED false negatives detected ({} total; first 15):\n{:#?}",
        unclassified.len(),
        unclassified.iter().take(15).collect::<Vec<_>>()
    );

    let ceiling_map: BTreeMap<&str, usize> = BASELINE_L0_BUCKET_CEILINGS.iter().copied().collect();
    for (bucket, count) in &l0_root_cause_counts {
        let max_allowed = ceiling_map.get(bucket.as_str()).copied().unwrap_or(0);
        assert!(
            *count <= max_allowed,
            "Root-cause bucket {bucket} regressed: got {count} > ceiling {max_allowed}"
        );
    }

    let l0_fn = l0_totals.fn_zero + l0_totals.fn_missed_target;
    let l1_fn = l1_totals.fn_zero + l1_totals.fn_missed_target;
    assert!(
        l0_fn <= MAX_L0_FALSE_NEGATIVES,
        "L0 false negatives regressed: {l0_fn} > ceiling {MAX_L0_FALSE_NEGATIVES}"
    );
    assert!(
        l1_fn <= MAX_L1_FALSE_NEGATIVES,
        "L1 false negatives regressed: {l1_fn} > ceiling {MAX_L1_FALSE_NEGATIVES}"
    );
}

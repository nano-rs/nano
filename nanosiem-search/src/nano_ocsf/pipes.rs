// SPDX-License-Identifier: AGPL-3.0-or-later

//! Composable Post-Pipeline nPL Execution Engine for `NanoOcsfBackend` (NAN-6007).
//!
//! Runs after the Two-Gear (`header-only` / `gear1-rust` / `gear2-duckdb`) scan/prefix
//! whenever a query uses analyst, detection, or correlation pipe commands that go beyond
//! `nano-spool`'s native `PipeStage` set:
//! - `streamstats` (`current=true|false`, `window=N`, `by ...`, running aggs over time-ordered rows)
//! - `rex` (`field=...`, `(?P<name>...)` / `(?<name>...)`, `max_match`, `mode=sed`, ReDoS-guarded)
//! - `spath` (`input=...`, `path=...`, `output=...`, top-level extraction when `path` omitted)
//! - `mvexpand` (`field=...`, optional `limit`, explodes arrays preserving sibling fields)
//! - `fillnull` (`value=...`, specified fields or all non-system columns, replaces null/missing/empty)
//! - `transaction` (`fields`, `maxspan`, `maxpause`, `maxevents`, `startswith`, `endswith`)
//! - `sequence` & `funnel` (ordered multi-stage pattern matching & dropper attribution)
//! - `anomaly` (z-score / MAD / IQR statistical outlier detection on numeric, agg, or categorical fields)
//! - `join`, `append`, and `IN [...]` subsearches (bounded depth `<= 2`, inheriting exact RBAC scope)
//! - Extended `stats` / `chart` / `timechart` / `eventstats` (`values`, `list`, `median`, `percXX`/`p50`/`p90`/`p95`/`p99`, `stdev`/`var`, `earliest`, `latest`, `first`, `last`, `range`, `mode`, conditional `count(eval(...))`/`sum(eval(...))`, expression args)
//! - Computed `where` predicates & rich `eval` functions (`case`, `coalesce`, `match`, `like`, `isnull`, `isnotnull`, `tonumber`, `tostring`, `len`, `lower`, `upper`, `substr`, `split`, `replace`, etc.)
//! - `format`, `return`, `risk` (RBA row scoring), `bin`, `fields -`, `lookup`, `inputlookup`, `prevalence`

use std::borrow::{Borrow, Cow};
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::DateTime;
use nano_spool::query::npl::{OptimizedNplPlan, PipeStage};
use nano_spool::types::{
    PrevalenceEntityKind, PrevalenceRecord, PrevalenceSnapshot, PrevalenceTrackingFlags,
};
use nanosiem_core::extensions::{AiClient, AiPipeCharge};
use nanosiem_core::inputlookup::{InputLookupFormat, InputLookupParams, UrlTemplate};
use nanosiem_core::query::{
    AggFunc as CoreAggFunc, Aggregation, BinSpan, Command, Comparator, Dataset, EvalExpression,
    FieldRename, JoinType, PrevalenceCondition, PrevalenceField, PrevalenceOperator,
    PrevalenceThreshold, Query, RexMode, SearchExpr, SortField, TableField, Value as CoreValue,
    WindowType,
};
use nanosiem_core::search::post_processing::condition::{
    evaluate_condition_on_json, validate_post_stage_condition, validate_post_stage_expression,
};
use nanosiem_core::search::post_processing::eval::{
    evaluate_eval_expression_with_budget, EvalStringBudget,
};
use nanosiem_core::search::query_processing::FUNNEL_DROPPER_FIELDS;
use nanosiem_core::search::{apply_post_prevalence_commands, QueryWarningOutput};
use nanosiem_core::{InputLookupService, LookupService};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::duckdb_pushdown::{
    command_pushable_to_duckdb_at_depth, in_subsearch_pushable_to_duckdb,
    search_expr_pushable_to_duckdb_at_depth, MAX_DUCKDB_SUBSEARCH_BRANCHES,
};
use super::fields::{format_epoch_ms_rfc3339, map_udm_to_ocsf_field};
use super::prevalence_extract::{
    extract_first_public_xff_value, is_web_json_row, normalize_prevalence_lookup_strict,
    OCSF_PARENT_PROCESS_COLUMNS, OCSF_PROCESS_COLUMNS, PREVALENCE_DOMAIN_COLUMNS,
    PREVALENCE_DST_IP_COLUMNS, PREVALENCE_HASH_COLUMNS, PREVALENCE_SRC_IP_COLUMNS,
    PREVALENCE_WEB_CLASSIFIER_COLUMNS,
};

/// Hard cap on nested subsearch recursion depth (`IN [...]`, `| join [...]`, `| append [...]`).
pub const MAX_SUBSEARCH_DEPTH: usize = 2;
/// Maximum distinct values extracted from an `IN [...]` subsearch.
pub const MAX_SUBSEARCH_VALUES: usize = 10_000;
/// Default cap on rows returned by a `join` / `append` subsearch.
pub const DEFAULT_SUBSEARCH_MAXOUT: usize = 10_000;
/// Safety ceiling on total expanded rows produced by `mvexpand`.
pub const MAX_MVEXPAND_TOTAL_ROWS: usize = 100_000;
/// Safety ceiling on total rows produced by a `join` (guards against `max=0` cartesian OOM).
pub const MAX_JOIN_OUTPUT_ROWS: usize = 100_000;
/// Maximum regex pattern length allowed in `rex` (ReDoS guard).
pub const MAX_REX_PATTERN_LEN: usize = 4_096;
/// Maximum matches extracted per row when `rex max_match=0` (unlimited) is requested.
pub const MAX_REX_MULTI_MATCHES: usize = 64;
/// Maximum group cardinality allowed in post-pipeline aggregations by default.
pub const MAX_POST_GROUPS: usize = 250_000;
/// Default maximum elements kept per group by `values()` and `list()` (matches `SearchQueryLimitsConfig`).
pub const DEFAULT_MAX_GROUP_ARRAY_SIZE: usize = 100;
/// Maximum byte length of a single `values()` / `list()` cell (`16 KiB`).
pub const MAX_VALUES_LIST_CELL_BYTES: usize = 16 * 1024;
/// Maximum cumulative byte budget for `values()` / `list()` outputs across a single stage (`64 MiB`).
pub const MAX_VALUES_LIST_STAGE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum resident byte budget enforced across `spath`, `mvexpand`, and `join` (`128 MiB`).
pub const MAX_POST_STAGE_RESIDENT_BYTES: usize = 128 * 1024 * 1024;
/// Maximum number of column indexes cached inside a single [`IndexedLookupTable`].
pub const MAX_INDEXED_LOOKUP_COLUMNS: usize = 16;
/// Maximum distinct column names recorded in `IndexedLookupTable::known_columns` before falling back.
const MAX_KNOWN_LOOKUP_COLUMNS: usize = 4_096;
/// Default cumulative resident byte budget for [`CoreLookupServiceProvider`] LRU cache (`128 MiB`).
pub const DEFAULT_MAX_LOOKUP_CACHE_BYTES: usize = 128 * 1024 * 1024;
/// Maximum distinct groups tracked by `apply_transaction_stage`.
const MAX_TRANSACTION_GROUPS: usize = 10_000;
/// Maximum cumulative byte budget for `apply_transaction_stage` groups & `_raw_events` (`24 MiB`).
const MAX_TRANSACTION_STAGE_BYTES: usize = 24 * 1024 * 1024;
/// Maximum distinct split series tracked in `apply_timechart_stage` before top-N selection.
const MAX_TIMECHART_SERIES_ENTRIES: usize = 10_000;
/// Maximum cumulative byte budget for `apply_timechart_stage` `series_counts` (`8 MiB`).
const MAX_TIMECHART_SERIES_BYTES: usize = 8 * 1024 * 1024;
/// Maximum cumulative group-key byte budget for `apply_stats_stage_with_limits` (`24 MiB`).
const MAX_STATS_GROUP_KEY_BYTES: usize = 24 * 1024 * 1024;
/// Maximum byte length of a single post-pipeline group key (`4 KiB`).
const MAX_GROUP_KEY_BYTES: usize = 4 * 1024;
/// Maximum cumulative group-key byte budget for `apply_top_rare_stage` (`16 MiB`).
const MAX_TOP_RARE_GROUP_KEY_BYTES: usize = 16 * 1024 * 1024;

/// Dynamically scaled lookup cache byte cap (`NANO_LOOKUP_CACHE_MAX_BYTES` when explicit,
/// else [`nano_budget::RuntimeResourceBudget::lookup_cache_max_bytes`], `clamp(5% RAM, 32 MiB, 4 GiB)`).
fn configured_lookup_cache_max_bytes() -> usize {
    if let Ok(raw) = std::env::var("NANO_LOOKUP_CACHE_MAX_BYTES") {
        if !nano_budget::is_auto_or_empty(&raw) {
            if let Some(bytes) = nano_budget::parse_human_memory_bytes(&raw) {
                if bytes > 0 {
                    return bytes;
                }
            }
        }
    }
    nano_budget::RuntimeResourceBudget::detect().lookup_cache_max_bytes()
}

/// Iteratively estimate the resident heap + inline byte footprint of a [`serde_json::Value`].
/// Uses an explicit stack to stay safe against deeply nested JSON payloads.
fn estimate_json_value_bytes(root: &Value) -> usize {
    let mut total = 0usize;
    let mut stack: Vec<&Value> = Vec::with_capacity(16);
    stack.push(root);
    while let Some(v) = stack.pop() {
        total = total.saturating_add(std::mem::size_of::<Value>());
        match v {
            Value::String(s) => {
                total = total.saturating_add(s.len());
            }
            Value::Array(arr) => {
                total = total.saturating_add(
                    arr.capacity()
                        .saturating_mul(std::mem::size_of::<Value>()),
                );
                for item in arr {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for (k, val) in map {
                    total = total.saturating_add(48usize.saturating_add(k.len()));
                    stack.push(val);
                }
            }
            _ => {}
        }
    }
    total
}

/// Truncate `s` on a valid UTF-8 character boundary to at most `max_bytes` bytes.
#[inline]
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Bound a post-pipeline group key to at most [`MAX_GROUP_KEY_BYTES`] (4 KiB) without silently
/// merging distinct >4 KiB values or dropping trailing group-by fields.
///
/// Keys already `<= MAX_GROUP_KEY_BYTES` are returned unchanged; longer keys preserve a valid
/// UTF-8 prefix plus `\x1f#h:<32-char 128-bit SHA-256 hex digest>` computed over the full key,
/// strictly fitting within `MAX_GROUP_KEY_BYTES`.
fn bound_group_key(key: String) -> String {
    const SUFFIX_BYTES: usize = 1 + 3 + 32; // "\x1f#h:" + 32 hex chars (128-bit hash)
    if key.len() <= MAX_GROUP_KEY_BYTES {
        return key;
    }
    let digest = Sha256::digest(key.as_bytes());
    let digest_bytes: &[u8] = digest.as_ref();
    let hash_hex = hex::encode(&digest_bytes[..16]);
    let prefix = truncate_utf8_bytes(&key, MAX_GROUP_KEY_BYTES - SUFFIX_BYTES);
    format!("{prefix}\x1f#h:{hash_hex}")
}

/// Shared zero-allocation empty index returned for absent lookup columns.
fn empty_lookup_index() -> Arc<HashMap<String, usize>> {
    static EMPTY: OnceLock<Arc<HashMap<String, usize>>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(HashMap::new())))
}

fn estimate_column_index_bytes(index: &HashMap<String, usize>) -> usize {
    let bucket_bytes = index
        .capacity()
        .saturating_mul(std::mem::size_of::<(String, usize)>().saturating_add(16));
    let key_bytes: usize = index.keys().map(String::len).sum();
    bucket_bytes.saturating_add(key_bytes)
}

thread_local! {
    static ACTIVE_POST_PIPE_CANCEL: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

struct PostPipeCancelResetGuard {
    previous: Option<Arc<AtomicBool>>,
}

impl Drop for PostPipeCancelResetGuard {
    fn drop(&mut self) {
        ACTIVE_POST_PIPE_CANCEL.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

/// Bind a cooperative cancellation flag for synchronous post-pipeline loops running on this thread.
pub fn with_scoped_post_pipe_cancel<R, F: FnOnce() -> R>(cancel: Arc<AtomicBool>, f: F) -> R {
    let previous = ACTIVE_POST_PIPE_CANCEL.with(|slot| slot.borrow_mut().replace(cancel));
    let _guard = PostPipeCancelResetGuard { previous };
    f()
}

/// Return a cloned handle to the active cooperative cancellation flag for synchronous
/// post-pipeline stages (e.g. `| resolve_identity` fallback scans) running on this thread.
pub(crate) fn current_post_pipe_cancel() -> Option<Arc<AtomicBool>> {
    ACTIVE_POST_PIPE_CANCEL.with(|slot| slot.borrow().as_ref().map(Arc::clone))
}

#[inline]
fn check_post_pipe_cancelled() -> Result<(), String> {
    let cancelled = ACTIVE_POST_PIPE_CANCEL.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|flag| flag.load(AtomicOrdering::Acquire))
    });
    if cancelled {
        Err("Query was cancelled".to_string())
    } else {
        Ok(())
    }
}

/// Callback used to execute nested subsearches through `NanoOcsfBackend` while preserving the
/// exact caller `ScopeSet` (RBAC fail-closed isolation) and recursion depth.
pub type SubsearchRunner<'a> =
    dyn Fn(&Query, Option<Dataset>, usize) -> Result<Vec<Value>, String> + 'a;

/// One composable stage in the pure-Rust post-pipeline executed after the Two-Gear prefix.
#[derive(Debug, Clone)]
pub enum PostPipeStage {
    /// Standard `nanosiem-core` AST command executed in-memory.
    Command(Command),
    /// `rex` carrying optional `max_match` captured during pre-parse normalization.
    Rex {
        field: Option<String>,
        pattern: String,
        mode: RexMode,
        max_match: Option<usize>,
    },
    /// `transaction` carrying optional `maxpause` captured during pre-parse normalization.
    Transaction {
        fields: Vec<String>,
        startswith: Option<SearchExpr>,
        endswith: Option<SearchExpr>,
        maxspan: Option<Duration>,
        maxpause: Option<Duration>,
        maxevents: Option<usize>,
    },
    /// `prevalence` stage appearing after the post-pipeline split point.
    Prevalence {
        field: Option<String>,
        conditions: Vec<PrevalenceCondition>,
    },
}

/// Per-column cached exact and lowercase match indexes (`match_key -> first row index`).
#[derive(Debug, Default)]
struct ColumnLookupIndex {
    exact: Option<Arc<HashMap<String, usize>>>,
    lowercase: Option<Arc<HashMap<String, usize>>>,
}

/// Pre-indexed, immutable lookup table cached behind `Arc<IndexedLookupTable>`.
///
/// Stores the canonical row slice once (eliminating per-query 10k-row `Vec<Value>` clones)
/// and caches up to [`MAX_INDEXED_LOOKUP_COLUMNS`] per-column exact + case-insensitive hash
/// indexes mapping match keys to row offsets so `| lookup` and `| inputlookup` enrichment
/// achieve O(1) zero-clone hits without leaking memory on absent or unbounded ad-hoc columns.
#[derive(Debug)]
pub struct IndexedLookupTable {
    rows: Vec<Value>,
    /// Primary key / first column from lookup table metadata (if known).
    primary_key: Option<String>,
    /// Optional upstream modification timestamp (epoch ms) for mtime-aware cache validation.
    mtime_ms: Option<i64>,
    /// Distinct non-null column names observed across `rows` (complete unless table has >4096 keys).
    known_columns: HashSet<String>,
    known_columns_complete: bool,
    /// Estimated heap footprint of `rows` alone (computed once at load time).
    rows_bytes: usize,
    /// Cached per-column hash indexes keyed by column name (capped at [`MAX_INDEXED_LOOKUP_COLUMNS`]).
    indexes: RwLock<HashMap<String, ColumnLookupIndex>>,
}

impl IndexedLookupTable {
    /// Wrap `rows` into a pre-indexable lookup table with no mtime metadata.
    pub fn from_rows(rows: Vec<Value>) -> Self {
        Self::from_rows_with_metadata(rows, &[], None)
    }

    /// Wrap `rows`, eagerly pre-building exact + case-insensitive hash indexes for every field
    /// in `preindex_fields` that actually exists in `rows`, and attaching optional upstream `mtime_ms`.
    pub fn from_rows_with_metadata(
        rows: Vec<Value>,
        preindex_fields: &[&str],
        mtime_ms: Option<i64>,
    ) -> Self {
        let mut known_columns: HashSet<String> = HashSet::new();
        let mut known_columns_complete = true;
        let mut rows_bytes = rows
            .capacity()
            .saturating_mul(std::mem::size_of::<Value>());
        for row in &rows {
            rows_bytes = rows_bytes.saturating_add(estimate_json_value_bytes(row));
            if let Some(obj) = row.as_object() {
                for (k, v) in obj {
                    if v.is_null() {
                        continue;
                    }
                    if known_columns_complete && !known_columns.contains(k) {
                        if known_columns.len() < MAX_KNOWN_LOOKUP_COLUMNS {
                            known_columns.insert(k.clone());
                        } else {
                            known_columns_complete = false;
                        }
                    }
                }
            }
        }

        let mut indexes = HashMap::new();
        let mut primary_key: Option<String> = None;
        for &field in preindex_fields {
            let trimmed = field.trim();
            if trimmed.is_empty() || indexes.contains_key(trimmed) {
                continue;
            }
            if primary_key.is_none() {
                primary_key = Some(trimmed.to_string());
            }
            if indexes.len() >= MAX_INDEXED_LOOKUP_COLUMNS {
                continue;
            }
            if known_columns_complete && !known_columns.contains(trimmed) {
                continue;
            }
            let exact_map = Self::build_column_index(&rows, trimmed, false);
            if exact_map.is_empty() {
                continue;
            }
            let lowercase_map = Self::build_column_index(&rows, trimmed, true);
            indexes.insert(
                trimmed.to_string(),
                ColumnLookupIndex {
                    exact: Some(Arc::new(exact_map)),
                    lowercase: Some(Arc::new(lowercase_map)),
                },
            );
        }
        Self {
            rows,
            primary_key,
            mtime_ms,
            known_columns,
            known_columns_complete,
            rows_bytes,
            indexes: RwLock::new(indexes),
        }
    }

    fn build_column_index(
        rows: &[Value],
        key_field: &str,
        case_insensitive: bool,
    ) -> HashMap<String, usize> {
        // Pass 1: count actual non-null matches so absent/sparse columns never pre-allocate
        // `rows.len()` buckets (e.g. 102.8 MiB for an absent column on a 1M-row table).
        let mut non_null_matches = 0usize;
        for row in rows {
            if let Some(obj) = row.as_object() {
                if obj.get(key_field).is_some_and(|v| !v.is_null()) {
                    non_null_matches += 1;
                }
            }
        }
        if non_null_matches == 0 {
            return HashMap::new();
        }
        let mut index = HashMap::with_capacity(non_null_matches);
        for (row_idx, row) in rows.iter().enumerate() {
            let Some(obj) = row.as_object() else {
                continue;
            };
            let Some(val) = obj.get(key_field).filter(|v| !v.is_null()) else {
                continue;
            };
            let kv = json_to_raw_string(val);
            let norm_key = if case_insensitive {
                kv.to_lowercase()
            } else {
                kv
            };
            index.entry(norm_key).or_insert(row_idx);
        }
        index.shrink_to_fit();
        index
    }

    /// Estimated total resident heap footprint of this lookup table (rows + cached column indexes).
    pub fn estimated_bytes(&self) -> usize {
        let mut total = self.rows_bytes;
        if let Ok(guard) = self.indexes.read() {
            for col in guard.values() {
                if let Some(ref exact) = col.exact {
                    total = total.saturating_add(estimate_column_index_bytes(exact));
                }
                if let Some(ref lower) = col.lowercase {
                    total = total.saturating_add(estimate_column_index_bytes(lower));
                }
            }
        }
        total
    }

    /// Number of distinct column entries currently cached in `self.indexes` (bounded `<= 16`).
    pub fn cached_index_count(&self) -> usize {
        self.indexes.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Borrow all canonical rows without cloning.
    #[inline]
    pub fn rows(&self) -> &[Value] {
        &self.rows
    }

    /// Number of rows stored in this lookup table.
    #[inline]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` if this lookup table has zero rows.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Optional upstream modification timestamp (epoch ms).
    #[inline]
    pub fn mtime_ms(&self) -> Option<i64> {
        self.mtime_ms
    }

    /// Primary key (or first column) reported by lookup table metadata, if known.
    #[inline]
    pub fn primary_key(&self) -> Option<&str> {
        self.primary_key.as_deref()
    }

    /// Effective default key column: metadata `primary_key` / first column, falling back
    /// to common indicator column names or the first key of the first row.
    pub fn effective_key_column(&self) -> Option<String> {
        if let Some(pk) = self.primary_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(pk.to_string());
        }
        if let Some(obj) = self.rows.first().and_then(Value::as_object) {
            for cand in ["indicator", "value", "ioc", "ip", "domain", "hash"] {
                if obj.contains_key(cand) {
                    return Some(cand.to_string());
                }
            }
            if let Some(first_key) = obj.keys().next() {
                return Some(first_key.clone());
            }
        }
        None
    }

    /// Return (building and memoizing once on first use, up to [`MAX_INDEXED_LOOKUP_COLUMNS`])
    /// the O(1) hash index for `(key_field, case_insensitive)`.
    ///
    /// Absent columns return a shared zero-allocation empty index without inserting into
    /// `self.indexes`. Beyond [`MAX_INDEXED_LOOKUP_COLUMNS`] cached columns, indexes are
    /// computed ad-hoc and returned without growing `self.indexes`.
    pub fn index_for(
        &self,
        key_field: &str,
        case_insensitive: bool,
    ) -> Arc<HashMap<String, usize>> {
        if self.known_columns_complete && !self.known_columns.contains(key_field) {
            return empty_lookup_index();
        }
        if let Ok(guard) = self.indexes.read() {
            if let Some(col_idx) = guard.get(key_field) {
                let slot = if case_insensitive {
                    &col_idx.lowercase
                } else {
                    &col_idx.exact
                };
                if let Some(existing) = slot {
                    return Arc::clone(existing);
                }
            }
        }
        // Build index strictly outside any lock.
        let built_map = Self::build_column_index(&self.rows, key_field, case_insensitive);
        if built_map.is_empty() {
            return empty_lookup_index();
        }
        let built = Arc::new(built_map);
        if let Ok(mut guard) = self.indexes.write() {
            if let Some(entry) = guard.get_mut(key_field) {
                let slot = if case_insensitive {
                    &mut entry.lowercase
                } else {
                    &mut entry.exact
                };
                if let Some(existing) = slot {
                    return Arc::clone(existing);
                }
                *slot = Some(Arc::clone(&built));
                return built;
            }
            if guard.len() < MAX_INDEXED_LOOKUP_COLUMNS {
                let mut entry = ColumnLookupIndex::default();
                if case_insensitive {
                    entry.lowercase = Some(Arc::clone(&built));
                } else {
                    entry.exact = Some(Arc::clone(&built));
                }
                guard.insert(key_field.to_string(), entry);
            }
        }
        built
    }

    /// Probe a previously obtained `index` for `key_value` with zero row cloning.
    #[inline]
    pub fn get_object_via_index<'a>(
        &'a self,
        index: &HashMap<String, usize>,
        key_value: &str,
        case_insensitive: bool,
    ) -> Option<&'a Map<String, Value>> {
        let row_idx = if !case_insensitive
            || (key_value.is_ascii() && !key_value.bytes().any(|b| b.is_ascii_uppercase()))
        {
            index.get(key_value).copied()
        } else {
            let lowered = key_value.to_lowercase();
            index.get(&lowered).copied()
        }?;
        self.rows.get(row_idx).and_then(Value::as_object)
    }

    /// Convenience O(1) lookup by `(key_field, key_value, case_insensitive)`.
    pub fn lookup_row(
        &self,
        key_field: &str,
        key_value: &str,
        case_insensitive: bool,
    ) -> Option<&Value> {
        let idx = self.index_for(key_field, case_insensitive);
        let row_idx = if !case_insensitive
            || (key_value.is_ascii() && !key_value.bytes().any(|b| b.is_ascii_uppercase()))
        {
            idx.get(key_value).copied()
        } else {
            idx.get(&key_value.to_lowercase()).copied()
        }?;
        self.rows.get(row_idx)
    }
}

/// Safe, zero-`unsafe` O(1) bounded LRU cache backed by an arena doubly-linked list + `HashMap`.
struct LruNode<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

struct BoundedLruCache<K, V> {
    capacity: usize,
    map: HashMap<K, usize>,
    nodes: Vec<Option<LruNode<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used
}

impl<K: Eq + Hash + Clone, V> BoundedLruCache<K, V> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: HashMap::with_capacity(capacity.min(256)),
            nodes: Vec::with_capacity(capacity.min(256)),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.map.len()
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_mut().expect("lru node present");
            (node.prev.take(), node.next.take())
        };
        match prev {
            Some(p) => self.nodes[p].as_mut().expect("prev node").next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.nodes[n].as_mut().expect("next node").prev = prev,
            None => self.tail = prev,
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let node = self.nodes[idx].as_mut().expect("lru node present");
            node.prev = None;
            node.next = old_head;
        }
        match old_head {
            Some(h) => self.nodes[h].as_mut().expect("old head").prev = Some(idx),
            None => self.tail = Some(idx),
        }
        self.head = Some(idx);
    }

    fn touch(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let &idx = self.map.get(key)?;
        self.touch(idx);
        self.nodes[idx].as_mut().map(|n| &mut n.value)
    }

    fn peek(&self, key: &K) -> Option<&V> {
        let &idx = self.map.get(key)?;
        self.nodes[idx].as_ref().map(|n| &n.value)
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.map.remove(key)?;
        self.unlink(idx);
        let node = self.nodes[idx].take()?;
        self.free.push(idx);
        Some(node.value)
    }

    fn pop_lru(&mut self) -> Option<(K, V)> {
        let tail_idx = self.tail?;
        self.unlink(tail_idx);
        let node = self.nodes[tail_idx].take()?;
        self.map.remove(&node.key);
        self.free.push(tail_idx);
        Some((node.key, node.value))
    }

    /// Insert or update `(key, value)` as MRU; evicts strictly the single LRU entry if at
    /// `self.capacity`, returning the evicted `(K, V)` if one was dropped.
    fn insert(&mut self, key: K, value: V) -> Option<(K, V)> {
        if self.capacity == 0 {
            return None;
        }
        if let Some(&idx) = self.map.get(&key) {
            if let Some(node) = self.nodes[idx].as_mut() {
                node.value = value;
            }
            self.touch(idx);
            return None;
        }
        let evicted = if self.map.len() >= self.capacity {
            self.pop_lru()
        } else {
            None
        };
        let idx = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(LruNode {
                key: key.clone(),
                value,
                prev: None,
                next: None,
            });
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(LruNode {
                key: key.clone(),
                value,
                prev: None,
                next: None,
            }));
            slot
        };
        self.map.insert(key, idx);
        self.push_front(idx);
        evicted
    }
}

/// Lightweight synchronous lookup table provider wired into [`NanoOcsfBackend`] and
/// [`PostPipeContext`] so `| lookup` and `| inputlookup` work natively in `nanostore` mode.
pub trait LookupTableProvider: Send + Sync {
    /// Resolve all rows for `table_name` (case-insensitive; may carry a `lookup://` prefix or
    /// external `http(s)://` URL when backed by [`InputLookupService`]).
    fn get_table(&self, table_name: &str) -> Option<Vec<Value>>;

    /// Resolve a tenant-isolated, pre-indexed, zero-clone `Arc<IndexedLookupTable>`.
    ///
    /// Default implementation wraps [`Self::get_table`] for custom/legacy providers;
    /// [`CoreLookupServiceProvider`] and [`InMemoryLookupProvider`] override this to serve
    /// cached `Arc<IndexedLookupTable>` snapshots with O(1) hits and zero row cloning.
    fn get_indexed_table(
        &self,
        tenant_id: &str,
        table_name: &str,
    ) -> Option<Arc<IndexedLookupTable>> {
        let _ = tenant_id;
        self.get_table(table_name)
            .map(|rows| Arc::new(IndexedLookupTable::from_rows(rows)))
    }

    /// Best-effort sorted list of available lookup table names for actionable error messages.
    fn list_table_names(&self) -> Vec<String> {
        Vec::new()
    }

    /// Execute `| inputlookup` with full command options (`format`, `timeout_secs`,
    /// `cache_ttl_secs`, `max_rows`, and `{field}` URL templates) when backed by an
    /// [`InputLookupService`]. Returns `None` to fall back to [`Self::get_indexed_table`].
    fn execute_inputlookup(
        &self,
        _tenant_id: &str,
        _rows: Vec<Value>,
        _params: &InputLookupParams,
    ) -> Option<Result<(Vec<Value>, Vec<String>), String>> {
        None
    }

    /// Evict any cached snapshots for `table_name` across all tenants so
    /// time-bounded allowlist row expirations take effect immediately (NAN-6447).
    fn invalidate_table(&self, _table_name: &str) {}
}

/// Thread-safe in-memory [`LookupTableProvider`] suitable for static enrichment tables,
/// embedded deployments, and deterministic unit/E2E tests.
#[derive(Debug, Default)]
pub struct InMemoryLookupProvider {
    tables: RwLock<HashMap<String, Arc<IndexedLookupTable>>>,
}

impl InMemoryLookupProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_map(tables: HashMap<String, Vec<Value>>) -> Self {
        let normalized = tables
            .into_iter()
            .map(|(k, v)| {
                (
                    normalize_lookup_table_key(&k),
                    Arc::new(IndexedLookupTable::from_rows(v)),
                )
            })
            .collect();
        Self {
            tables: RwLock::new(normalized),
        }
    }

    pub fn insert_table(&self, name: impl AsRef<str>, rows: Vec<Value>) {
        self.insert_table_with_primary_key(name, rows, None);
    }

    pub fn insert_table_with_primary_key(
        &self,
        name: impl AsRef<str>,
        rows: Vec<Value>,
        primary_key: Option<&str>,
    ) {
        let key = normalize_lookup_table_key(name.as_ref());
        let preindex: Vec<&str> = primary_key.into_iter().collect();
        if let Ok(mut guard) = self.tables.write() {
            guard.insert(
                key,
                Arc::new(IndexedLookupTable::from_rows_with_metadata(
                    rows, &preindex, None,
                )),
            );
        }
    }

    pub fn remove_table(&self, name: impl AsRef<str>) {
        let key = normalize_lookup_table_key(name.as_ref());
        if let Ok(mut guard) = self.tables.write() {
            guard.remove(&key);
        }
    }
}

impl LookupTableProvider for InMemoryLookupProvider {
    fn get_table(&self, table_name: &str) -> Option<Vec<Value>> {
        self.get_indexed_table("default", table_name)
            .map(|t| t.rows().to_vec())
    }

    fn get_indexed_table(
        &self,
        _tenant_id: &str,
        table_name: &str,
    ) -> Option<Arc<IndexedLookupTable>> {
        let key = normalize_lookup_table_key(table_name);
        let guard = self.tables.read().ok()?;
        guard.get(&key).cloned()
    }

    fn list_table_names(&self) -> Vec<String> {
        let Ok(guard) = self.tables.read() else {
            return Vec::new();
        };
        let mut names: Vec<String> = guard.keys().cloned().collect();
        names.sort();
        names
    }
}

/// Payload returned by a pluggable [`CoreLookupServiceProvider`] loader:
/// `(rows, preindex_key_fields, optional_mtime_ms)`.
pub type LookupLoaderPayload = (Vec<Value>, Vec<String>, Option<i64>);
/// Synchronous pluggable lookup loader (`(tenant_id, table_name) -> Option<LookupLoaderPayload>`).
pub type CustomLookupLoader =
    Arc<dyn Fn(&str, &str) -> Option<LookupLoaderPayload> + Send + Sync>;
/// Optional lightweight mtime probe (`(tenant_id, table_name) -> Option<i64>` epoch ms)
/// allowing immediate invalidation when upstream lookup metadata mutates within TTL.
pub type CustomLookupMtimeProbe = Arc<dyn Fn(&str, &str) -> Option<i64> + Send + Sync>;

struct CachedLookupEntry {
    fetched_at: Instant,
    mtime_ms: Option<i64>,
    estimated_bytes: usize,
    table: Arc<IndexedLookupTable>,
}

struct LookupCacheState {
    lru: BoundedLruCache<(String, String), CachedLookupEntry>,
    total_bytes: usize,
}

impl LookupCacheState {
    fn new(capacity: usize) -> Self {
        Self {
            lru: BoundedLruCache::new(capacity),
            total_bytes: 0,
        }
    }

    fn remove(&mut self, key: &(String, String)) -> Option<CachedLookupEntry> {
        let removed = self.lru.remove(key)?;
        self.total_bytes = self.total_bytes.saturating_sub(removed.estimated_bytes);
        Some(removed)
    }

    fn pop_lru(&mut self) -> Option<((String, String), CachedLookupEntry)> {
        let (k, v) = self.lru.pop_lru()?;
        self.total_bytes = self.total_bytes.saturating_sub(v.estimated_bytes);
        Some((k, v))
    }

    fn retain_keys<F: FnMut(&(String, String)) -> bool>(&mut self, mut keep: F) {
        let to_remove: Vec<(String, String)> = self
            .lru
            .map
            .keys()
            .filter(|k| !keep(k))
            .cloned()
            .collect();
        for key in to_remove {
            let _ = self.remove(&key);
        }
    }
}

/// PostgreSQL / [`InputLookupService`]-backed [`LookupTableProvider`] adapter with a true
/// bounded LRU cache of pre-indexed `Arc<IndexedLookupTable>` snapshots bounded by both table
/// count and cgroup-scaled resident bytes (`32 MiB` on `<= 5 GiB`, `DEFAULT_MAX_LOOKUP_CACHE_BYTES = 128 MiB`
/// above), preserving TTL, mtime validation, and strict per-tenant isolation so `| lookup` achieves
/// O(1) zero-clone hits.
pub struct CoreLookupServiceProvider {
    lookup_service: Option<Arc<LookupService>>,
    inputlookup_service: Option<Arc<InputLookupService>>,
    custom_loader: Option<CustomLookupLoader>,
    mtime_probe: Option<CustomLookupMtimeProbe>,
    runtime_handle: Option<tokio::runtime::Handle>,
    cache_ttl: Duration,
    max_cached_tables: usize,
    max_cached_bytes: usize,
    cache: Mutex<LookupCacheState>,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_evictions: AtomicU64,
}

impl CoreLookupServiceProvider {
    pub fn new(
        lookup_service: Option<Arc<LookupService>>,
        inputlookup_service: Option<Arc<InputLookupService>>,
    ) -> Self {
        const DEFAULT_MAX_CACHED_TABLES: usize = 64;
        Self {
            lookup_service,
            inputlookup_service,
            custom_loader: None,
            mtime_probe: None,
            runtime_handle: tokio::runtime::Handle::try_current().ok(),
            cache_ttl: Duration::from_secs(15),
            max_cached_tables: DEFAULT_MAX_CACHED_TABLES,
            max_cached_bytes: configured_lookup_cache_max_bytes(),
            cache: Mutex::new(LookupCacheState::new(DEFAULT_MAX_CACHED_TABLES)),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_evictions: AtomicU64::new(0),
        }
    }

    pub fn from_lookup_service(lookup_service: Arc<LookupService>) -> Self {
        Self::new(Some(lookup_service), None)
    }

    pub fn from_inputlookup_service(inputlookup_service: Arc<InputLookupService>) -> Self {
        Self::new(None, Some(inputlookup_service))
    }

    pub fn with_runtime_handle(mut self, handle: tokio::runtime::Handle) -> Self {
        self.runtime_handle = Some(handle);
        self
    }

    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// Configure the bounded LRU table capacity (default `64`; evicts strictly 1 LRU entry).
    pub fn with_max_cached_tables(mut self, max_cached_tables: usize) -> Self {
        self.max_cached_tables = max_cached_tables;
        self.cache = Mutex::new(LookupCacheState::new(max_cached_tables));
        self
    }

    /// Configure the cumulative resident byte budget across cached lookup tables (default `128 MiB`).
    pub fn with_max_cached_bytes(mut self, max_cached_bytes: usize) -> Self {
        self.max_cached_bytes = max_cached_bytes;
        self
    }

    /// Attach a custom tenant-aware loader (useful for embedded/file-backed sources and unit tests).
    pub fn with_custom_loader(mut self, loader: CustomLookupLoader) -> Self {
        self.custom_loader = Some(loader);
        self
    }

    /// Attach an optional lightweight mtime probe checked before serving a cached entry.
    pub fn with_mtime_probe(mut self, probe: CustomLookupMtimeProbe) -> Self {
        self.mtime_probe = Some(probe);
        self
    }

    /// Current number of cached `(tenant_id, table_name)` entries.
    pub fn cached_table_count(&self) -> usize {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).lru.len()
    }

    /// Current estimated resident bytes across all cached lookup tables.
    pub fn cached_bytes(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }

    /// Inspect whether `(tenant_id, table_name)` is currently resident in the LRU cache without
    /// perturbing LRU recency order.
    pub fn is_cached(&self, tenant_id: &str, table_name: &str) -> bool {
        let key = (
            normalize_lookup_tenant_id(tenant_id),
            normalize_lookup_table_key(table_name),
        );
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lru
            .peek(&key)
            .is_some()
    }

    /// Telemetry counter: total LRU cache hits.
    pub fn cache_hits(&self) -> u64 {
        self.cache_hits.load(AtomicOrdering::Relaxed)
    }

    /// Telemetry counter: total LRU cache misses.
    pub fn cache_misses(&self) -> u64 {
        self.cache_misses.load(AtomicOrdering::Relaxed)
    }

    /// Telemetry counter: total single-entry LRU evictions.
    pub fn cache_evictions(&self) -> u64 {
        self.cache_evictions.load(AtomicOrdering::Relaxed)
    }

    /// Explicitly invalidate one `(tenant_id, table_name)` cache entry.
    pub fn invalidate(&self, tenant_id: &str, table_name: &str) -> bool {
        let key = (
            normalize_lookup_tenant_id(tenant_id),
            normalize_lookup_table_key(table_name),
        );
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key)
            .is_some()
    }

    /// Explicitly invalidate all cached tables belonging to `tenant_id`.
    pub fn invalidate_tenant(&self, tenant_id: &str) {
        let norm_tenant = normalize_lookup_tenant_id(tenant_id);
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain_keys(|(t, _)| t != &norm_tenant);
    }

    /// Explicitly invalidate all cached entries for `table_name` across all tenants (NAN-6447).
    pub fn invalidate_table_all_tenants(&self, table_name: &str) {
        let norm_table = normalize_lookup_table_key(table_name);
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain_keys(|(_, tbl)| tbl != &norm_table);
    }

    fn resolve_runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        self.runtime_handle
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
    }

    fn load_indexed_for_tenant(
        &self,
        eff_tenant: &str,
        raw: &str,
        stale_entry: Option<&CachedLookupEntry>,
    ) -> Option<Arc<IndexedLookupTable>> {
        if let Some(ref loader) = self.custom_loader {
            if let Some((rows, preindex_fields, mtime_ms)) = loader(eff_tenant, raw) {
                if let (Some(prev), Some(cur_mtime)) = (stale_entry, mtime_ms) {
                    if prev.mtime_ms == Some(cur_mtime) {
                        return Some(Arc::clone(&prev.table));
                    }
                }
                let refs: Vec<&str> = preindex_fields.iter().map(String::as_str).collect();
                return Some(Arc::new(IndexedLookupTable::from_rows_with_metadata(
                    rows, &refs, mtime_ms,
                )));
            }
        }

        let handle = self.resolve_runtime_handle()?;
        let is_external_url = raw.starts_with("http://") || raw.starts_with("https://");

        let loaded: Option<Arc<IndexedLookupTable>> = if !is_external_url {
            if let Some(ref lookup_svc) = self.lookup_service {
                let svc = Arc::clone(lookup_svc);
                let name = raw
                    .strip_prefix("lookup://")
                    .or_else(|| raw.strip_prefix("LOOKUP://"))
                    .unwrap_or(raw)
                    .to_string();
                let prev_mtime = stale_entry.and_then(|e| e.mtime_ms);
                let prev_table = stale_entry.map(|e| Arc::clone(&e.table));
                let res = handle.block_on(async move {
                    let meta = svc.get_table(&name).await.ok();
                    let cur_mtime = meta.as_ref().map(|m| m.updated_at.timestamp_millis());
                    if let (Some(existing), Some(prev_m), Some(cur_m)) =
                        (prev_table, prev_mtime, cur_mtime)
                    {
                        if prev_m == cur_m {
                            return Ok(existing);
                        }
                    }
                    let primary_key = meta
                        .as_ref()
                        .and_then(|m| m.primary_key.clone())
                        .or_else(|| {
                            meta.as_ref()
                                .and_then(|m| m.columns.first().map(|c| c.name.clone()))
                        });
                    let rows = svc.read_all_rows(&name).await?;
                    let json_rows: Vec<Value> = rows
                        .into_iter()
                        .map(|row| Value::Object(row.into_iter().collect()))
                        .collect();
                    let key_refs: Vec<&str> = primary_key.as_deref().into_iter().collect();
                    Ok::<Arc<IndexedLookupTable>, nanosiem_core::LookupError>(Arc::new(
                        IndexedLookupTable::from_rows_with_metadata(json_rows, &key_refs, cur_mtime),
                    ))
                });
                match res {
                    Ok(indexed) => Some(indexed),
                    Err(err) => {
                        tracing::debug!(table = %raw, error = %err, "CoreLookupServiceProvider read_all_rows miss");
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        loaded.or_else(|| {
            if is_external_url && nanosiem_core::ai_provider::airgap_mode_enabled() {
                tracing::debug!(
                    target = %raw,
                    "Refusing external URL lookup in air-gapped mode (AIRGAP_MODE=true)"
                );
                return None;
            }
            let input_svc = self.inputlookup_service.as_ref()?;
            let url_str = if is_external_url || raw.to_ascii_lowercase().starts_with("lookup://") {
                raw.to_string()
            } else {
                format!("lookup://{raw}")
            };
            let params = InputLookupParams {
                url: UrlTemplate::new(&url_str),
                format: if url_str.to_ascii_lowercase().ends_with(".csv") {
                    InputLookupFormat::Csv
                } else {
                    InputLookupFormat::Json
                },
                key_field: None,
                timeout_secs: 15,
                max_rows: DEFAULT_SUBSEARCH_MAXOUT,
                cache_ttl_secs: self.cache_ttl.as_secs().clamp(1, u32::MAX as u64) as u32,
            };
            let svc = Arc::clone(input_svc);
            match handle.block_on(async move { svc.fetch_data_source(&params).await }) {
                Ok(rows) => Some(Arc::new(IndexedLookupTable::from_rows(rows))),
                Err(err) => {
                    tracing::debug!(target = %raw, error = %err, "CoreLookupServiceProvider fetch_data_source miss");
                    None
                }
            }
        })
    }
}

fn run_blocking_on_handle<F: std::future::Future>(
    handle: &tokio::runtime::Handle,
    fut: F,
) -> F::Output {
    let is_multi = tokio::runtime::Handle::try_current()
        .map(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        .unwrap_or(false);
    if is_multi {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        handle.block_on(fut)
    }
}

impl LookupTableProvider for CoreLookupServiceProvider {
    fn get_table(&self, table_name: &str) -> Option<Vec<Value>> {
        self.get_indexed_table("default", table_name)
            .map(|t| t.rows().to_vec())
    }

    fn list_table_names(&self) -> Vec<String> {
        let Some(ref svc) = self.lookup_service else {
            return Vec::new();
        };
        let Some(handle) = self.resolve_runtime_handle() else {
            return Vec::new();
        };
        let svc = Arc::clone(svc);
        match run_blocking_on_handle(&handle, async move { svc.list_tables().await }) {
            Ok(tables) => {
                let mut names: Vec<String> = tables.into_iter().map(|t| t.name).collect();
                names.sort();
                names
            }
            Err(_) => Vec::new(),
        }
    }

    fn invalidate_table(&self, table_name: &str) {
        self.invalidate_table_all_tenants(table_name);
    }

    fn execute_inputlookup(
        &self,
        _tenant_id: &str,
        rows: Vec<Value>,
        params: &InputLookupParams,
    ) -> Option<Result<(Vec<Value>, Vec<String>), String>> {
        let svc = self.inputlookup_service.as_ref()?;
        let url_trimmed = params.url.template.trim();
        let is_external_url = url_trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || url_trimmed
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
        if !is_external_url {
            return None;
        }
        if nanosiem_core::ai_provider::airgap_mode_enabled() {
            return Some(Err(
                "Outbound URL inputlookup is disabled in air-gapped mode (AIRGAP_MODE=true)"
                    .to_string(),
            ));
        }
        let handle = self.resolve_runtime_handle()?;
        let svc = Arc::clone(svc);
        let params_owned = params.clone();
        let res = run_blocking_on_handle(&handle, async move {
            if params_owned.key_field.is_some() {
                svc.enrich_results(rows, &params_owned)
                    .await
                    .map(|outcome| (outcome.results, outcome.warnings))
                    .map_err(|e| e.to_string())
            } else {
                svc.fetch_data_source(&params_owned)
                    .await
                    .map(|fetched| (fetched, Vec::new()))
                    .map_err(|e| e.to_string())
            }
        });
        Some(res)
    }

    fn get_indexed_table(
        &self,
        tenant_id: &str,
        table_name: &str,
    ) -> Option<Arc<IndexedLookupTable>> {
        let raw = table_name.trim();
        if raw.is_empty() {
            return None;
        }
        let eff_tenant = normalize_lookup_tenant_id(tenant_id);
        let table_key = normalize_lookup_table_key(raw);
        let cache_key = (eff_tenant.clone(), table_key);
        let now = Instant::now();

        let probed_mtime = self
            .mtime_probe
            .as_ref()
            .and_then(|probe| probe(&eff_tenant, raw));

        let mut stale_snapshot: Option<CachedLookupEntry> = None;
        if !self.cache_ttl.is_zero() && self.max_cached_tables > 0 && self.max_cached_bytes > 0 {
            let mut state = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.lru.get_mut(&cache_key) {
                let ttl_valid = now.duration_since(entry.fetched_at) < self.cache_ttl;
                let mtime_valid = match (probed_mtime, entry.mtime_ms) {
                    (Some(cur), Some(cached)) => cur == cached,
                    (Some(_), None) => false,
                    (None, _) => true,
                };
                if ttl_valid && mtime_valid {
                    self.cache_hits.fetch_add(1, AtomicOrdering::Relaxed);
                    return Some(Arc::clone(&entry.table));
                }
                stale_snapshot = Some(CachedLookupEntry {
                    fetched_at: entry.fetched_at,
                    mtime_ms: entry.mtime_ms,
                    estimated_bytes: entry.estimated_bytes,
                    table: Arc::clone(&entry.table),
                });
            }
        }

        self.cache_misses.fetch_add(1, AtomicOrdering::Relaxed);
        let loaded = self.load_indexed_for_tenant(&eff_tenant, raw, stale_snapshot.as_ref())?;

        if !self.cache_ttl.is_zero() && self.max_cached_tables > 0 && self.max_cached_bytes > 0 {
            let table_bytes = loaded.estimated_bytes();
            let mut state = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            // Remove any prior version of this key first so `total_bytes` stays exact.
            let _ = state.remove(&cache_key);
            if table_bytes <= self.max_cached_bytes {
                while state.lru.len() >= self.max_cached_tables
                    || (state.lru.len() > 0
                        && state.total_bytes.saturating_add(table_bytes) > self.max_cached_bytes)
                {
                    if state.pop_lru().is_some() {
                        self.cache_evictions.fetch_add(1, AtomicOrdering::Relaxed);
                    } else {
                        break;
                    }
                }
                let entry = CachedLookupEntry {
                    fetched_at: Instant::now(),
                    mtime_ms: loaded.mtime_ms().or(probed_mtime),
                    estimated_bytes: table_bytes,
                    table: Arc::clone(&loaded),
                };
                if let Some((_k, evicted)) = state.lru.insert(cache_key, entry) {
                    state.total_bytes = state.total_bytes.saturating_sub(evicted.estimated_bytes);
                    self.cache_evictions.fetch_add(1, AtomicOrdering::Relaxed);
                }
                state.total_bytes = state.total_bytes.saturating_add(table_bytes);
            }
        }
        Some(loaded)
    }
}

fn normalize_lookup_tenant_id(tenant_id: &str) -> String {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn normalize_lookup_table_key(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower
        .strip_prefix("lookup://")
        .unwrap_or(&lower)
        .to_string()
}

/// Execution context threaded through every post-pipeline stage.
pub struct PostPipeContext<'a> {
    pub now_ms: i64,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub subsearch_depth: usize,
    pub tenant_id: &'a str,
    pub prevalence: Option<&'a PrevalenceSnapshot>,
    /// Optional reference timestamp (UTC epoch ms) used in place of `now_ms` when
    /// evaluating `| prevalence *_first_seen` conditions (e.g., stepped historical
    /// backtest windows anchored to `window.end`, NAN-6428).
    pub prevalence_reference_ms: Option<i64>,
    /// Optional static lookup tables (`lowercase_table_name -> rows`) for `lookup` / `inputlookup`.
    pub lookups: Option<&'a HashMap<String, Vec<Value>>>,
    /// Optional dynamic [`LookupTableProvider`] (in-memory or PG-backed `LookupService`/`InputLookupService`).
    pub lookup_provider: Option<&'a dyn LookupTableProvider>,
    /// Subsearch executor that inherits caller RBAC scope and enforces `MAX_SUBSEARCH_DEPTH`.
    pub subsearch_runner: Option<&'a SubsearchRunner<'a>>,
}

impl<'a> PostPipeContext<'a> {
    pub fn standalone(now_ms: i64) -> Self {
        Self {
            now_ms,
            start_ms: None,
            end_ms: None,
            subsearch_depth: 0,
            tenant_id: "default",
            prevalence: None,
            prevalence_reference_ms: None,
            lookups: None,
            lookup_provider: None,
            subsearch_runner: None,
        }
    }

    /// Resolve a lookup table by name from either the static `lookups` map or `lookup_provider`.
    pub fn resolve_lookup_table(&self, table_name: &str) -> Option<Cow<'a, [Value]>> {
        let raw_key = table_name.trim().to_ascii_lowercase();
        let stripped_key = raw_key
            .strip_prefix("lookup://")
            .unwrap_or(&raw_key)
            .to_string();
        if let Some(map) = self.lookups {
            if let Some(rows) = map.get(&stripped_key).or_else(|| map.get(&raw_key)) {
                return Some(Cow::Borrowed(rows.as_slice()));
            }
        }
        if let Some(provider) = self.lookup_provider {
            if let Some(indexed) = provider.get_indexed_table(self.tenant_id, table_name) {
                return Some(Cow::Owned(indexed.rows().to_vec()));
            }
        }
        None
    }

    /// Resolve a pre-indexed, tenant-isolated `Arc<IndexedLookupTable>` with zero cloning on
    /// cached provider hits.
    pub fn resolve_indexed_lookup_table(&self, table_name: &str) -> Option<Arc<IndexedLookupTable>> {
        let raw_key = table_name.trim().to_ascii_lowercase();
        let stripped_key = raw_key
            .strip_prefix("lookup://")
            .unwrap_or(&raw_key)
            .to_string();
        if let Some(map) = self.lookups {
            if let Some(rows) = map.get(&stripped_key).or_else(|| map.get(&raw_key)) {
                return Some(Arc::new(IndexedLookupTable::from_rows(rows.clone())));
            }
        }
        if let Some(provider) = self.lookup_provider {
            return provider.get_indexed_table(self.tenant_id, table_name);
        }
        None
    }
}

/// Output produced by [`execute_post_pipeline`].
#[derive(Debug, Clone)]
pub struct PostPipeOutput {
    pub rows: Vec<Value>,
    pub column_order: Option<Vec<String>>,
    pub warnings: Vec<QueryWarningOutput>,
    pub rows_are_aggregated: bool,
}

/// Default prevalence rarity threshold (`host_count < 5`) used when no custom
/// admin setting has been loaded onto [`PostPipeRuntime`].
pub const DEFAULT_PREVALENCE_RARITY_THRESHOLD: u64 = 5;

/// Resolved identity enrichment record returned by an [`IdentityResolver`] for
/// `| resolve_identity` / `| resolve-identity` pipeline stages.
#[derive(Debug, Clone, Default)]
pub struct ResolvedIdentity {
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub fqdn: Option<String>,
    /// Raw telemetry `source_type` that produced the observation (e.g. `windows_dhcp`,
    /// `crowdstrike_fdr_aidmaster`, `windows_security`).
    pub source: Option<String>,
    /// Classified identity provenance: `"dhcp"`, `"fdr_aidmaster"`, `"edr_observed"`,
    /// `"auth_observed"`, `"network_observed"`, or `"static_asset"`.
    pub identity_source: Option<String>,
    pub observed_at: Option<String>,
    /// Effective confidence level (`"high"`, `"medium"`, `"low"`, `"ambiguous"`, `"stale"`).
    pub confidence: String,
    /// `true` when >=2 distinct non-DHCP hosts were observed on this IP inside `[-20m, +20m]`.
    pub reassignment_suspected: bool,
    /// Distance in seconds between the event timestamp and the winning identity interval.
    pub identity_gap_secs: Option<i64>,
    /// Deduplicated candidate hosts observed on this IP inside `[-20m, +20m]`.
    pub identity_candidates: Vec<nano_spool::storage::entity_directory::IdentityCandidate>,
    pub display_name: Option<String>,
    pub department: Option<String>,
    pub email: Option<String>,
    pub title: Option<String>,
}

/// Synchronous callback used by `| resolve_identity` stages to resolve an IP,
/// user, or hostname at `event_time_ms` within `max_age` under the caller's
/// `(ScopeSet, tenant_id)`.
pub type IdentityResolver<'a> =
    dyn Fn(&str, &str, i64, Duration) -> Option<ResolvedIdentity> + 'a;

/// Thread-safe shared [`IdentityResolver`] for thread-local scoped execution
/// across hot + cold post-pipeline paths.
pub type SharedIdentityResolver =
    Arc<dyn Fn(&str, &str, i64, Duration) -> Option<ResolvedIdentity> + Send + Sync>;

/// Single-pass batched temporal identity resolver used by `| resolve_identity`:
/// scans overlapping `nanostore` segments ONCE for all distinct entities in the
/// result set and returns per-entity sorted `(observed_ts_ms, quality_rank, ResolvedIdentity)`
/// timelines for exact millisecond ASOF lookup (zero entity cap, zero bucket coarsening).
pub type BatchIdentityResolver<'a> = dyn Fn(
        &str,
        &[String],
        i64,
        i64,
        Duration,
    ) -> HashMap<String, Vec<(i64, u8, ResolvedIdentity)>>
    + 'a;

/// Thread-safe shared [`BatchIdentityResolver`] for thread-local scoped execution.
pub type SharedBatchIdentityResolver = Arc<
    dyn Fn(&str, &[String], i64, i64, Duration) -> HashMap<String, Vec<(i64, u8, ResolvedIdentity)>>
        + Send
        + Sync,
>;

/// Auxiliary runtime services supplied alongside [`PostPipeContext`] without
/// altering [`PostPipeContext`]'s struct layout.
pub struct PostPipeRuntime<'a> {
    /// Configured `AiClient` (`AiPipeAgent` / `DeferredAiClient` / mock) for `| ai`.
    pub ai_client: Option<&'a dyn AiClient>,
    /// Tokio runtime handle used when running async `AiClient` enrichment from blocking workers.
    pub runtime_handle: Option<tokio::runtime::Handle>,
    /// Live per-key identity lease/observation resolver for `| resolve_identity` (tests / fallback).
    pub identity_resolver: Option<&'a IdentityResolver<'a>>,
    /// Single-pass batched temporal ASOF identity resolver for `| resolve_identity`.
    pub batch_identity_resolver: Option<&'a BatchIdentityResolver<'a>>,
    /// Configured prevalence rarity threshold (`host_count < rarity_threshold`).
    pub rarity_threshold: u64,
    /// Configured prevalence tracking toggles (`hash`, `domain`, `ip`).
    pub prevalence_tracking: PrevalenceTrackingFlags,
    /// Optional deterministic seed for `| sample` reservoir sampling (tests).
    pub sample_seed: Option<u64>,
    /// Requesting actor user id for per-user `| ai` caps/metering.
    pub actor_user_id: Option<uuid::Uuid>,
    /// Optional set of stage indices in `stages` whose `Command::Anomaly` should
    /// use Tukey IQR (`compute_tukey_iqr`) instead of Z-score / MAD.
    pub iqr_stages: Option<&'a HashSet<usize>>,
    /// Configured cap on elements kept per group by `values()` / `list()`.
    pub max_group_array_size: usize,
    /// Configured ceiling on total expanded rows produced by `mvexpand`.
    pub max_mvexpand_rows: usize,
    /// Configured ceiling on distinct groups in post-processing `stats` / `timechart` / `top` / `rare`.
    pub max_post_processing_groups: usize,
    /// Optional tenant-scoped GDPR Art. 17 tombstones + salt applied INSIDE `| resolve_identity`
    /// BEFORE downstream `| eval` stages can transform erased identity fields (Fable R1 P2-10).
    pub gdpr_redaction: Option<(
        &'a [nanosiem_core::search::external_executor::GdprTombstone],
        Option<&'a str>,
    )>,
}

impl Default for PostPipeRuntime<'_> {
    fn default() -> Self {
        Self {
            ai_client: None,
            runtime_handle: None,
            identity_resolver: None,
            batch_identity_resolver: None,
            rarity_threshold: DEFAULT_PREVALENCE_RARITY_THRESHOLD,
            prevalence_tracking: PrevalenceTrackingFlags::ALL,
            sample_seed: None,
            actor_user_id: None,
            iqr_stages: None,
            max_group_array_size: DEFAULT_MAX_GROUP_ARRAY_SIZE,
            max_mvexpand_rows: MAX_MVEXPAND_TOTAL_ROWS,
            max_post_processing_groups: MAX_POST_GROUPS,
            gdpr_redaction: None,
        }
    }
}

/// Owned runtime bundle installed in a thread-local guard via
/// [`with_scoped_post_pipe_runtime`] so callers that only pass [`PostPipeContext`]
/// (including cold-tier federated paths) automatically receive live `| ai`,
/// `| resolve_identity`, and configured prevalence rarity threshold.
#[derive(Clone)]
pub struct OwnedPostPipeRuntime {
    pub ai_client: Option<Arc<dyn AiClient>>,
    pub runtime_handle: Option<tokio::runtime::Handle>,
    pub identity_resolver: Option<SharedIdentityResolver>,
    pub batch_identity_resolver: Option<SharedBatchIdentityResolver>,
    pub rarity_threshold: u64,
    pub prevalence_tracking: PrevalenceTrackingFlags,
    pub sample_seed: Option<u64>,
    pub actor_user_id: Option<uuid::Uuid>,
    pub iqr_stages: Option<HashSet<usize>>,
    pub max_group_array_size: usize,
    pub max_mvexpand_rows: usize,
    pub max_post_processing_groups: usize,
    pub gdpr_redaction: Option<(
        Vec<nanosiem_core::search::external_executor::GdprTombstone>,
        Option<String>,
    )>,
}

impl Default for OwnedPostPipeRuntime {
    fn default() -> Self {
        Self {
            ai_client: None,
            runtime_handle: None,
            identity_resolver: None,
            batch_identity_resolver: None,
            rarity_threshold: DEFAULT_PREVALENCE_RARITY_THRESHOLD,
            prevalence_tracking: PrevalenceTrackingFlags::ALL,
            sample_seed: None,
            actor_user_id: None,
            iqr_stages: None,
            max_group_array_size: DEFAULT_MAX_GROUP_ARRAY_SIZE,
            max_mvexpand_rows: MAX_MVEXPAND_TOTAL_ROWS,
            max_post_processing_groups: MAX_POST_GROUPS,
            gdpr_redaction: None,
        }
    }
}

thread_local! {
    static ACTIVE_POST_PIPE_RUNTIME: RefCell<Option<OwnedPostPipeRuntime>> = const { RefCell::new(None) };
}

struct PostPipeRuntimeResetGuard {
    previous: Option<OwnedPostPipeRuntime>,
}

impl Drop for PostPipeRuntimeResetGuard {
    fn drop(&mut self) {
        ACTIVE_POST_PIPE_RUNTIME.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

/// Execute `f` with `runtime` installed as the active thread-local post-pipeline runtime.
/// Restores any previous runtime on return or unwind.
pub fn with_scoped_post_pipe_runtime<R, F: FnOnce() -> R>(
    runtime: OwnedPostPipeRuntime,
    f: F,
) -> R {
    let previous = ACTIVE_POST_PIPE_RUNTIME.with(|slot| slot.borrow_mut().replace(runtime));
    let _guard = PostPipeRuntimeResetGuard { previous };
    f()
}

/// Return a clone of any active thread-local GDPR redaction context so nested
/// `build_post_pipe_runtime` scopes never drop active GDPR tombstones.
pub(crate) fn active_post_pipe_gdpr_redaction() -> Option<(
    Vec<nanosiem_core::search::external_executor::GdprTombstone>,
    Option<String>,
)> {
    ACTIVE_POST_PIPE_RUNTIME.with(|slot| slot.borrow().as_ref().and_then(|r| r.gdpr_redaction.clone()))
}

/// Overlay `iqr_stages` (Wave A `Anomaly method=iqr` stage indices) onto the active
/// thread-local post-pipeline runtime without clobbering AI/identity/rarity fields.
pub fn with_scoped_iqr_stages<R, F: FnOnce() -> R>(stages: &HashSet<usize>, f: F) -> R {
    if stages.is_empty() {
        return f();
    }
    let mut updated = ACTIVE_POST_PIPE_RUNTIME
        .with(|slot| slot.borrow().clone())
        .unwrap_or_default();
    updated.iqr_stages = Some(stages.clone());
    with_scoped_post_pipe_runtime(updated, f)
}

// ============================================================================
// Row Conversion Helpers (Engine BTreeMap <-> Post-Pipeline JSON Value)
// ============================================================================

/// Convert an intermediate `nano-spool` row into a JSON object ready for post-pipeline stages.
///
/// Strips empty `""` fill placeholders on raw event rows (matching ClickHouse OCSF semantics)
/// while ensuring `timestamp` (ISO-8601 UTC), `event_time_ms`, `id`, `source_type`, and
/// `class_uid` are accessible to every downstream command (`eval`, `where`, `streamstats`,
/// `transaction`, `sequence`, `funnel`, `timechart`, etc.).
pub fn prepare_row_for_post_pipeline(
    row: &BTreeMap<String, Value>,
    is_raw_events: bool,
) -> Value {
    if !is_raw_events {
        let has_explicit_id = row.contains_key("id");
        let mut obj = Map::with_capacity(row.len() + 2);
        for (k, v) in row {
            if k.starts_with("__nano_pred_") {
                continue;
            }
            if !has_explicit_id && k == "_id" {
                obj.insert("id".to_string(), v.clone());
            } else {
                obj.insert(k.clone(), v.clone());
            }
        }
        if let Some(bucket_ms) = extract_i64_btree(row, "_time_bucket_ms") {
            let iso = format_epoch_ms_rfc3339(bucket_ms);
            obj.entry("time_bucket".to_string())
                .or_insert_with(|| Value::String(iso.clone()));
            obj.entry("_time".to_string())
                .or_insert_with(|| Value::String(iso));
        }
        return Value::Object(obj);
    }

    let mut obj = Map::with_capacity(row.len() + 5);
    for (k, v) in row {
        if matches!(k.as_str(), "ingest_time_ms" | "_json_meta") || k.starts_with("__nano_pred_") {
            continue;
        }
        if k == "unmapped_tail" {
            // Unpack any residual `unmapped_tail` JSON blob (e.g. non-scalar arrays under `unmapped.*`)
            // into dotted `unmapped.<key>` fields so `mvexpand` / `spath` / `eval` can access them.
            let parsed_tail = match v {
                Value::Object(m) => Some(m.clone()),
                Value::String(s) if s.trim().starts_with('{') => {
                    serde_json::from_str::<Value>(s.trim())
                        .ok()
                        .and_then(|val| val.as_object().cloned())
                }
                _ => None,
            };
            if let Some(tail_map) = parsed_tail {
                for (tk, tv) in tail_map {
                    if is_non_empty_json_value(&tv) {
                        let key = if tk.starts_with("unmapped.") {
                            tk
                        } else {
                            format!("unmapped.{tk}")
                        };
                        obj.entry(key).or_insert(tv);
                    }
                }
            }
            continue;
        }
        if k == "event_time_ms" || k == "_id" {
            obj.insert(k.clone(), v.clone());
            continue;
        }
        if is_non_empty_json_value(v) {
            obj.insert(k.clone(), v.clone());
        }
    }

    if let Some(id_val) = first_non_empty_str_btree(row, &["_id", "id", "metadata.uid"]) {
        obj.insert("id".to_string(), Value::String(id_val.to_string()));
    }
    if let Some(ms) =
        extract_i64_btree(row, "event_time_ms").or_else(|| extract_i64_btree(row, "time"))
    {
        obj.insert("event_time_ms".to_string(), Value::from(ms));
        obj.entry("timestamp".to_string())
            .or_insert_with(|| Value::String(format_epoch_ms_rfc3339(ms)));
    }
    if let Some(st) =
        first_non_empty_str_btree(row, &["source_type", "_source_type", "metadata.log_source"])
    {
        obj.entry("source_type".to_string())
            .or_insert_with(|| Value::String(st.to_string()));
    }
    if let Some(cls) = extract_i64_btree(row, "class_uid")
        .or_else(|| extract_i64_btree(row, "_class_uid"))
    {
        obj.entry("class_uid".to_string())
            .or_insert_with(|| Value::from(cls));
    }

    Value::Object(obj)
}

/// Move-semantics counterpart to [`prepare_row_for_post_pipeline`] that moves keys and `Value`s
/// directly out of an owned `BTreeMap` without cloning every cell.
pub fn prepare_row_for_post_pipeline_owned(
    row: BTreeMap<String, Value>,
    is_raw_events: bool,
) -> Value {
    if !is_raw_events {
        let bucket_ms = extract_i64_btree(&row, "_time_bucket_ms");
        let has_explicit_id = row.contains_key("id");
        let mut obj = Map::with_capacity(row.len() + 2);
        for (k, v) in row {
            if k.starts_with("__nano_pred_") {
                continue;
            }
            if !has_explicit_id && k == "_id" {
                obj.insert("id".to_string(), v);
            } else {
                obj.insert(k, v);
            }
        }
        if let Some(ms) = bucket_ms {
            let iso = format_epoch_ms_rfc3339(ms);
            obj.entry("time_bucket".to_string())
                .or_insert_with(|| Value::String(iso.clone()));
            obj.entry("_time".to_string())
                .or_insert_with(|| Value::String(iso));
        }
        return Value::Object(obj);
    }

    let id_val = first_non_empty_str_btree(&row, &["_id", "id", "metadata.uid"]).map(str::to_string);
    let ts_ms =
        extract_i64_btree(&row, "event_time_ms").or_else(|| extract_i64_btree(&row, "time"));
    let st_val = first_non_empty_str_btree(&row, &["source_type", "_source_type", "metadata.log_source"])
        .map(str::to_string);
    let cls_val = extract_i64_btree(&row, "class_uid").or_else(|| extract_i64_btree(&row, "_class_uid"));

    let mut obj = Map::with_capacity(row.len() + 5);
    for (k, v) in row {
        if matches!(k.as_str(), "ingest_time_ms" | "_json_meta") || k.starts_with("__nano_pred_") {
            continue;
        }
        if k == "unmapped_tail" {
            let parsed_tail = match v {
                Value::Object(m) => Some(m),
                Value::String(s) if s.trim().starts_with('{') => {
                    serde_json::from_str::<Value>(s.trim())
                        .ok()
                        .and_then(|val| match val {
                            Value::Object(m) => Some(m),
                            _ => None,
                        })
                }
                _ => None,
            };
            if let Some(tail_map) = parsed_tail {
                for (tk, tv) in tail_map {
                    if is_non_empty_json_value(&tv) {
                        let key = if tk.starts_with("unmapped.") {
                            tk
                        } else {
                            format!("unmapped.{tk}")
                        };
                        obj.entry(key).or_insert(tv);
                    }
                }
            }
            continue;
        }
        if k == "event_time_ms" || k == "_id" {
            obj.insert(k, v);
            continue;
        }
        if is_non_empty_json_value(&v) {
            obj.insert(k, v);
        }
    }

    if let Some(id) = id_val {
        obj.insert("id".to_string(), Value::String(id));
    }
    if let Some(ms) = ts_ms {
        obj.insert("event_time_ms".to_string(), Value::from(ms));
        obj.entry("timestamp".to_string())
            .or_insert_with(|| Value::String(format_epoch_ms_rfc3339(ms)));
    }
    if let Some(st) = st_val {
        obj.entry("source_type".to_string())
            .or_insert_with(|| Value::String(st));
    }
    if let Some(cls) = cls_val {
        obj.entry("class_uid".to_string())
            .or_insert_with(|| Value::from(cls));
    }

    Value::Object(obj)
}

/// Rewrite projected `event_time_ms` -> RFC3339 `"timestamp"` on explicit prefix `| table`
/// rows entering the post-pipeline (mirroring `cold_tier::normalize_table_projection_time`
/// and `backend::format_columnar_table_for_ui_impl`), without synthesizing raw-event envelope
/// fields (NAN-6241).
pub fn normalize_post_pipeline_table_time(row: &mut Value) {
    let Some(obj) = row.as_object_mut() else {
        return;
    };
    if obj.contains_key("timestamp") {
        return;
    }
    if let Some(ms) = obj.get("event_time_ms").and_then(json_to_i64) {
        obj.remove("event_time_ms");
        obj.insert(
            "timestamp".to_string(),
            Value::String(format_epoch_ms_rfc3339(ms)),
        );
    }
}

/// Strip internal storage-only keys (`_id`, `event_time_ms`, `ingest_time_ms`) from final UI rows
/// after post-pipeline execution while preserving all user/derived/filled columns verbatim.
pub fn finalize_post_pipeline_row_for_ui(mut row: Value, strip_internal_storage: bool) -> Value {
    if let Some(obj) = row.as_object_mut() {
        if strip_internal_storage {
            if !obj.contains_key("id") {
                if let Some(id_v) = obj.get("_id").cloned() {
                    if is_non_empty_json_value(&id_v) {
                        obj.insert("id".to_string(), id_v);
                    }
                }
            }
            if !obj.contains_key("timestamp") {
                if let Some(ms) = obj.get("event_time_ms").and_then(json_to_i64) {
                    obj.insert(
                        "timestamp".to_string(),
                        Value::String(format_epoch_ms_rfc3339(ms)),
                    );
                }
            }
            obj.remove("_id");
            obj.remove("event_time_ms");
            obj.remove("ingest_time_ms");
            obj.remove("_json_meta");
            obj.remove("unmapped_tail");
        }
    }
    row
}

// ============================================================================
// Subsearch Resolution (`IN [...]` / `NOT IN [...]`)
// ============================================================================

/// Returns `true` if `query` contains any `SearchExpr::InSubsearch` anywhere in its base search,
/// `| where` / `| transaction` / `| sequence` / `| funnel` predicates, or nested `| join` /
/// `| append` subsearches.
pub fn query_contains_in_subsearch(query: &Query) -> bool {
    match query {
        Query::Search(expr) => search_expr_has_in_subsearch(expr),
        Query::Piped { source, command } => {
            query_contains_in_subsearch(source)
                || match command {
                    Command::Where { condition } => search_expr_has_in_subsearch(condition),
                    Command::Transaction {
                        startswith,
                        endswith,
                        ..
                    } => {
                        startswith.as_ref().is_some_and(search_expr_has_in_subsearch)
                            || endswith.as_ref().is_some_and(search_expr_has_in_subsearch)
                    }
                    Command::Sequence { conditions, .. } => {
                        conditions.iter().any(search_expr_has_in_subsearch)
                    }
                    Command::Funnel { steps, .. } => steps
                        .iter()
                        .any(|(_, cond)| search_expr_has_in_subsearch(cond)),
                    Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
                        query_contains_in_subsearch(subsearch)
                    }
                    _ => false,
                }
        }
    }
}

fn search_expr_has_in_subsearch(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::InSubsearch { .. } => true,
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            search_expr_has_in_subsearch(l) || search_expr_has_in_subsearch(r)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => search_expr_has_in_subsearch(inner),
        _ => false,
    }
}

/// Walk `query` and resolve every `SearchExpr::InSubsearch` into a concrete `SearchExpr::InList`
/// by executing each inner subsearch via `ctx.subsearch_runner` (inheriting exact caller RBAC
/// `ScopeSet` and enforcing `MAX_SUBSEARCH_DEPTH`).
pub fn resolve_in_subsearches(
    query: &Query,
    ctx: &PostPipeContext<'_>,
) -> Result<Query, String> {
    match query {
        Query::Search(expr) => Ok(Query::Search(resolve_in_subsearches_expr(expr, ctx)?)),
        Query::Piped { source, command } => {
            let resolved_source = resolve_in_subsearches(source, ctx)?;
            let resolved_cmd = match command {
                Command::Where { condition } => Command::Where {
                    condition: resolve_in_subsearches_expr(condition, ctx)?,
                },
                Command::Transaction {
                    fields,
                    startswith,
                    endswith,
                    maxspan,
                    maxevents,
                } => Command::Transaction {
                    fields: fields.clone(),
                    startswith: startswith
                        .as_ref()
                        .map(|e| resolve_in_subsearches_expr(e, ctx))
                        .transpose()?,
                    endswith: endswith
                        .as_ref()
                        .map(|e| resolve_in_subsearches_expr(e, ctx))
                        .transpose()?,
                    maxspan: *maxspan,
                    maxevents: *maxevents,
                },
                Command::Sequence {
                    group_by,
                    maxspan,
                    conditions,
                    capture_fields,
                } => Command::Sequence {
                    group_by: group_by.clone(),
                    maxspan: *maxspan,
                    conditions: conditions
                        .iter()
                        .map(|c| resolve_in_subsearches_expr(c, ctx))
                        .collect::<Result<Vec<_>, _>>()?,
                    capture_fields: capture_fields.clone(),
                },
                Command::Funnel {
                    group_by,
                    window,
                    steps,
                } => Command::Funnel {
                    group_by: group_by.clone(),
                    window: *window,
                    steps: steps
                        .iter()
                        .map(|(name, cond)| {
                            Ok((name.clone(), resolve_in_subsearches_expr(cond, ctx)?))
                        })
                        .collect::<Result<Vec<_>, String>>()?,
                },
                other => other.clone(),
            };
            Ok(Query::Piped {
                source: Box::new(resolved_source),
                command: resolved_cmd,
            })
        }
    }
}

/// Selectively resolve `SearchExpr::InSubsearch` nodes in `query`:
/// - Enforces `MAX_SUBSEARCH_DEPTH` across ALL nested `InSubsearch`, `Join`, and `Append`
///   nodes (hard error if exceeded, even for DuckDB-eligible branches!).
/// - When `logs_dataset_eligible` is `true` and a `SearchExpr::InSubsearch` is eligible for
///   native Gear-2 DuckDB semi-join pushdown (`in_subsearch_pushable_to_duckdb`), leaves that
///   `SearchExpr::InSubsearch` node intact in the AST (recursing into its inner subsearch at
///   `depth + 1` in case a nested inner subsearch is cross-dataset or non-pushable!).
/// - Resolves all non-pushable / cross-dataset / non-logs `IN [...]` subsearches eagerly via
///   `ctx.subsearch_runner` exactly as `resolve_in_subsearches` does today.
/// - Also enforces that `SearchExpr::InSubsearch` inside non-pushable outer commands (like
///   `Transaction::startswith`, `Transaction::endswith`, `Sequence`, `Funnel`, or commands
///   after a non-pushable pipe stage!) is resolved eagerly instead of being left unresolved
///   for `pipes.rs`!
pub fn resolve_non_duckdb_in_subsearches(
    query: &mut Query,
    ctx: &PostPipeContext<'_>,
    logs_dataset_eligible: bool,
) -> Result<(), String> {
    validate_subsearch_depth(query, ctx.subsearch_depth)?;
    let mut remaining_branches = MAX_DUCKDB_SUBSEARCH_BRANCHES;
    resolve_non_duckdb_in_subsearches_at_depth(
        query,
        ctx,
        ctx.subsearch_depth,
        logs_dataset_eligible,
        &mut remaining_branches,
    )
}

fn validate_subsearch_depth_expr(expr: &SearchExpr, depth: usize) -> Result<(), String> {
    match expr {
        SearchExpr::InSubsearch { subsearch, .. } => {
            if depth >= MAX_SUBSEARCH_DEPTH {
                return Err(format!(
                    "Subsearch nesting depth exceeds maximum allowed depth ({MAX_SUBSEARCH_DEPTH})"
                ));
            }
            validate_subsearch_depth(subsearch, depth + 1)
        }
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            validate_subsearch_depth_expr(l, depth)?;
            validate_subsearch_depth_expr(r, depth)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            validate_subsearch_depth_expr(inner, depth)
        }
        _ => Ok(()),
    }
}

fn validate_subsearch_depth(query: &Query, depth: usize) -> Result<(), String> {
    match query {
        Query::Search(expr) => validate_subsearch_depth_expr(expr, depth),
        Query::Piped { source, command } => {
            validate_subsearch_depth(source, depth)?;
            match command {
                Command::Where { condition } => validate_subsearch_depth_expr(condition, depth),
                Command::Transaction {
                    startswith,
                    endswith,
                    ..
                } => {
                    if let Some(expr) = startswith {
                        validate_subsearch_depth_expr(expr, depth)?;
                    }
                    if let Some(expr) = endswith {
                        validate_subsearch_depth_expr(expr, depth)?;
                    }
                    Ok(())
                }
                Command::Sequence { conditions, .. } => {
                    for cond in conditions {
                        validate_subsearch_depth_expr(cond, depth)?;
                    }
                    Ok(())
                }
                Command::Funnel { steps, .. } => {
                    for (_, cond) in steps {
                        validate_subsearch_depth_expr(cond, depth)?;
                    }
                    Ok(())
                }
                Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
                    if depth >= MAX_SUBSEARCH_DEPTH {
                        return Err(format!(
                            "Subsearch nesting depth exceeds maximum allowed depth ({MAX_SUBSEARCH_DEPTH})"
                        ));
                    }
                    validate_subsearch_depth(subsearch, depth + 1)
                }
                _ => Ok(()),
            }
        }
    }
}

fn unwind_query_spine_mut(mut query: &mut Query) -> (&mut SearchExpr, Vec<&mut Command>) {
    let mut cmds = Vec::new();
    loop {
        match query {
            Query::Search(expr) => {
                cmds.reverse();
                return (expr, cmds);
            }
            Query::Piped { source, command } => {
                cmds.push(command);
                query = source.as_mut();
            }
        }
    }
}

fn resolve_non_duckdb_in_subsearches_at_depth(
    query: &mut Query,
    ctx: &PostPipeContext<'_>,
    depth: usize,
    logs_dataset_eligible: bool,
    remaining_branches: &mut usize,
) -> Result<(), String> {
    let (base_expr, cmds) = unwind_query_spine_mut(query);
    let mut still_in_duckdb_prefix = logs_dataset_eligible;

    if still_in_duckdb_prefix {
        let saved_branches = *remaining_branches;
        resolve_in_subsearches_expr_mut_selective(base_expr, ctx, depth, remaining_branches)?;
        if !search_expr_pushable_to_duckdb_at_depth(base_expr, depth) {
            *remaining_branches = saved_branches;
            resolve_in_subsearches_expr_mut_eager(base_expr, ctx, depth)?;
            still_in_duckdb_prefix = false;
        }
    } else {
        resolve_in_subsearches_expr_mut_eager(base_expr, ctx, depth)?;
    }

    for cmd in cmds {
        if still_in_duckdb_prefix {
            match cmd {
                Command::Where { condition } => {
                    let saved_branches = *remaining_branches;
                    resolve_in_subsearches_expr_mut_selective(
                        condition,
                        ctx,
                        depth,
                        remaining_branches,
                    )?;
                    if !search_expr_pushable_to_duckdb_at_depth(condition, depth) {
                        *remaining_branches = saved_branches;
                        resolve_in_subsearches_expr_mut_eager(condition, ctx, depth)?;
                        still_in_duckdb_prefix = false;
                    }
                }
                Command::Join { .. } => {
                    let eligible_join = matches!(
                        cmd,
                        Command::Join {
                            fields,
                            subsearch_dataset: None | Some(Dataset::Logs),
                            ..
                        } if !fields.is_empty()
                    );
                    if eligible_join && *remaining_branches >= 1 {
                        let saved_branches = *remaining_branches;
                        *remaining_branches = saved_branches - 1;
                        if let Command::Join { subsearch, .. } = cmd {
                            resolve_non_duckdb_in_subsearches_at_depth(
                                subsearch,
                                ctx,
                                depth + 1,
                                true,
                                remaining_branches,
                            )?;
                        }
                        if !command_pushable_to_duckdb_at_depth(cmd, depth) {
                            *remaining_branches = saved_branches;
                            still_in_duckdb_prefix = false;
                        }
                    } else {
                        still_in_duckdb_prefix = false;
                    }
                }
                Command::Transaction {
                    startswith,
                    endswith,
                    ..
                } => {
                    still_in_duckdb_prefix = false;
                    if let Some(expr) = startswith {
                        resolve_in_subsearches_expr_mut_eager(expr, ctx, depth)?;
                    }
                    if let Some(expr) = endswith {
                        resolve_in_subsearches_expr_mut_eager(expr, ctx, depth)?;
                    }
                }
                Command::Sequence { conditions, .. } => {
                    still_in_duckdb_prefix = false;
                    for cond in conditions {
                        resolve_in_subsearches_expr_mut_eager(cond, ctx, depth)?;
                    }
                }
                Command::Funnel { steps, .. } => {
                    still_in_duckdb_prefix = false;
                    for (_, cond) in steps {
                        resolve_in_subsearches_expr_mut_eager(cond, ctx, depth)?;
                    }
                }
                Command::Sample { .. } => {
                    // `backend.rs` splits at `| sample` so reservoir sampling runs in `pipes.rs`;
                    // any downstream `| where ... IN [...]` will run in `pipes.rs` as well.
                    still_in_duckdb_prefix = false;
                }
                other => {
                    if !command_pushable_to_duckdb_at_depth(other, depth) {
                        still_in_duckdb_prefix = false;
                    }
                }
            }
        } else {
            match cmd {
                Command::Where { condition } => {
                    resolve_in_subsearches_expr_mut_eager(condition, ctx, depth)?;
                }
                Command::Transaction {
                    startswith,
                    endswith,
                    ..
                } => {
                    if let Some(expr) = startswith {
                        resolve_in_subsearches_expr_mut_eager(expr, ctx, depth)?;
                    }
                    if let Some(expr) = endswith {
                        resolve_in_subsearches_expr_mut_eager(expr, ctx, depth)?;
                    }
                }
                Command::Sequence { conditions, .. } => {
                    for cond in conditions {
                        resolve_in_subsearches_expr_mut_eager(cond, ctx, depth)?;
                    }
                }
                Command::Funnel { steps, .. } => {
                    for (_, cond) in steps {
                        resolve_in_subsearches_expr_mut_eager(cond, ctx, depth)?;
                    }
                }
                _ => {}
            }
        }
    }

    Ok(())
}

fn resolve_in_subsearches_expr_mut_selective(
    expr: &mut SearchExpr,
    ctx: &PostPipeContext<'_>,
    depth: usize,
    remaining_branches: &mut usize,
) -> Result<(), String> {
    match expr {
        SearchExpr::InSubsearch {
            field,
            subsearch,
            negated,
            subsearch_dataset,
        } => {
            if depth >= MAX_SUBSEARCH_DEPTH {
                return Err(format!(
                    "Subsearch nesting depth exceeds maximum allowed depth ({MAX_SUBSEARCH_DEPTH})"
                ));
            }
            let saved_branches = *remaining_branches;
            if matches!(*subsearch_dataset, None | Some(Dataset::Logs)) && saved_branches >= 1 {
                *remaining_branches = saved_branches - 1;
                resolve_non_duckdb_in_subsearches_at_depth(
                    subsearch,
                    ctx,
                    depth + 1,
                    true,
                    remaining_branches,
                )?;
                if in_subsearch_pushable_to_duckdb(
                    field.as_str(),
                    subsearch.as_ref(),
                    *subsearch_dataset,
                    depth,
                ) {
                    return Ok(());
                }
                *remaining_branches = saved_branches;
            }
            let runner = ctx.subsearch_runner.ok_or_else(|| {
                "Subsearch execution requires a live NanoOcsfBackend runner".to_string()
            })?;
            let sub_rows = runner(subsearch, *subsearch_dataset, depth + 1)?;
            let (values, truncated) = extract_in_subsearch_values_checked(&sub_rows, field);
            if *negated && (truncated || sub_rows.len() >= MAX_SUBSEARCH_VALUES) {
                return Err(format!(
                    "`NOT IN [...]` eager subsearch reached the {MAX_SUBSEARCH_VALUES}-value cap; refusing to silently truncate exclusions (narrow the subsearch or use a DuckDB-pushable Logs subsearch)"
                ));
            }
            *expr = SearchExpr::InList {
                field: std::mem::take(field),
                values,
                negated: *negated,
            };
            Ok(())
        }
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            resolve_in_subsearches_expr_mut_selective(l, ctx, depth, remaining_branches)?;
            resolve_in_subsearches_expr_mut_selective(r, ctx, depth, remaining_branches)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            resolve_in_subsearches_expr_mut_selective(inner, ctx, depth, remaining_branches)
        }
        _ => Ok(()),
    }
}

fn resolve_in_subsearches_expr_mut_eager(
    expr: &mut SearchExpr,
    ctx: &PostPipeContext<'_>,
    depth: usize,
) -> Result<(), String> {
    match expr {
        SearchExpr::InSubsearch {
            field,
            subsearch,
            negated,
            subsearch_dataset,
        } => {
            if depth >= MAX_SUBSEARCH_DEPTH {
                return Err(format!(
                    "Subsearch nesting depth exceeds maximum allowed depth ({MAX_SUBSEARCH_DEPTH})"
                ));
            }
            let runner = ctx.subsearch_runner.ok_or_else(|| {
                "Subsearch execution requires a live NanoOcsfBackend runner".to_string()
            })?;
            let sub_rows = runner(subsearch, *subsearch_dataset, depth + 1)?;
            let (values, truncated) = extract_in_subsearch_values_checked(&sub_rows, field);
            if *negated && (truncated || sub_rows.len() >= MAX_SUBSEARCH_VALUES) {
                return Err(format!(
                    "`NOT IN [...]` eager subsearch reached the {MAX_SUBSEARCH_VALUES}-value cap; refusing to silently truncate exclusions (narrow the subsearch or use a DuckDB-pushable Logs subsearch)"
                ));
            }
            *expr = SearchExpr::InList {
                field: std::mem::take(field),
                values,
                negated: *negated,
            };
            Ok(())
        }
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            resolve_in_subsearches_expr_mut_eager(l, ctx, depth)?;
            resolve_in_subsearches_expr_mut_eager(r, ctx, depth)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            resolve_in_subsearches_expr_mut_eager(inner, ctx, depth)
        }
        _ => Ok(()),
    }
}

fn resolve_in_subsearches_expr(
    expr: &SearchExpr,
    ctx: &PostPipeContext<'_>,
) -> Result<SearchExpr, String> {
    let mut cloned = expr.clone();
    resolve_in_subsearches_expr_mut_eager(&mut cloned, ctx, ctx.subsearch_depth)?;
    Ok(cloned)
}

/// Extract deduplicated `CoreValue`s from subsearch rows for `field IN [...]`.
///
/// Lookup priority per row:
/// 1. Exact `field` key (or mapped OCSF alias)
/// 2. First non-system column if the subsearch projected a single column (e.g. `| return`, `| table`)
/// Extract deduplicated `CoreValue`s from subsearch rows for `field IN [...]`, also reporting
/// whether more than `MAX_SUBSEARCH_VALUES` distinct values were encountered.
fn extract_in_subsearch_values_checked(rows: &[Value], field: &str) -> (Vec<CoreValue>, bool) {
    let mapped = map_udm_to_ocsf_field(field);
    let mut seen = HashSet::new();
    let mut values = Vec::new();
    let mut truncated = false;

    for row in rows {
        let candidate: Option<Cow<'_, Value>> = resolve_row_field(row, field)
            .or_else(|| {
                if mapped.as_ref() != field {
                    resolve_row_field(row, mapped.as_ref())
                } else {
                    None
                }
            })
            .or_else(|| single_non_system_value(row).map(Cow::Borrowed));

        let Some(val) = candidate else {
            continue;
        };
        let before = values.len();
        push_core_values_from_json(val.as_ref(), &mut seen, &mut values);
        if values.len() > MAX_SUBSEARCH_VALUES {
            values.truncate(MAX_SUBSEARCH_VALUES);
            truncated = true;
            break;
        }
        if before == MAX_SUBSEARCH_VALUES && values.len() == MAX_SUBSEARCH_VALUES {
            // Check whether another unseen value would have exceeded the cap.
            continue;
        }
    }

    (values, truncated)
}

#[allow(dead_code)]
fn extract_in_subsearch_values(rows: &[Value], field: &str) -> Vec<CoreValue> {
    extract_in_subsearch_values_checked(rows, field).0
}

fn single_non_system_value(row: &Value) -> Option<&Value> {
    let obj = row.as_object()?;
    let mut found: Option<&Value> = None;
    for (k, v) in obj {
        if is_system_metadata_key(k) {
            continue;
        }
        if !v.is_null() {
            if found.is_some() {
                // Multiple non-system columns present: do not guess an unrelated column.
                return None;
            }
            found = Some(v);
        }
    }
    if found.is_some() {
        return found;
    }
    // When a subsearch explicitly projected a single `id` / `_id` column
    // (e.g. `metadata.correlation_uid IN [ search ... | table id ]`), preserve it
    // instead of stripping it as envelope metadata (NAN-6241).
    if obj.len() == 1 {
        if let Some((k, v)) = obj.iter().next() {
            if matches!(k.as_str(), "id" | "_id") && !v.is_null() {
                return Some(v);
            }
        }
    }
    None
}

fn push_core_values_from_json(
    val: &Value,
    seen: &mut HashSet<String>,
    out: &mut Vec<CoreValue>,
) {
    match val {
        Value::Null => {}
        Value::String(s) => {
            if !s.is_empty() && seen.insert(format!("s:{s}")) {
                out.push(CoreValue::String(s.clone()));
            }
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if seen.insert(format!("n:{n}")) {
                    out.push(CoreValue::Number(f));
                }
            }
        }
        Value::Bool(b) => {
            if seen.insert(format!("b:{b}")) {
                out.push(CoreValue::Bool(*b));
            }
        }
        Value::Array(items) => {
            for item in items {
                if out.len() >= MAX_SUBSEARCH_VALUES {
                    break;
                }
                push_core_values_from_json(item, seen, out);
            }
        }
        Value::Object(_) => {
            let s = val.to_string();
            if seen.insert(format!("o:{s}")) {
                out.push(CoreValue::String(s));
            }
        }
    }
}

// ============================================================================
// Main Composable Post-Pipeline Executor
// ============================================================================

/// Execute a sequence of [`PostPipeStage`]s over intermediate JSON rows.
///
/// Automatically picks up any [`OwnedPostPipeRuntime`] installed via
/// [`with_scoped_post_pipe_runtime`] on the current worker thread.
pub fn execute_post_pipeline(
    rows: Vec<Value>,
    stages: &[PostPipeStage],
    ctx: &PostPipeContext<'_>,
) -> Result<PostPipeOutput, String> {
    let active = ACTIVE_POST_PIPE_RUNTIME.with(|slot| slot.borrow().clone());
    if let Some(owned) = active {
        let resolver_fn = owned.identity_resolver.as_ref().map(|r| {
            let r = Arc::clone(r);
            move |field: &str, value: &str, ts_ms: i64, max_age: Duration| {
                r(field, value, ts_ms, max_age)
            }
        });
        let batch_resolver_fn = owned.batch_identity_resolver.as_ref().map(|r| {
            let r = Arc::clone(r);
            move |kind: &str,
                  values: &[String],
                  min_ts_ms: i64,
                  max_ts_ms: i64,
                  max_age: Duration| { r(kind, values, min_ts_ms, max_ts_ms, max_age) }
        });
        let runtime = PostPipeRuntime {
            ai_client: owned.ai_client.as_deref(),
            runtime_handle: owned.runtime_handle.clone(),
            identity_resolver: resolver_fn
                .as_ref()
                .map(|f| f as &IdentityResolver<'_>),
            batch_identity_resolver: batch_resolver_fn
                .as_ref()
                .map(|f| f as &BatchIdentityResolver<'_>),
            rarity_threshold: owned.rarity_threshold,
            prevalence_tracking: owned.prevalence_tracking,
            sample_seed: owned.sample_seed,
            actor_user_id: owned.actor_user_id,
            iqr_stages: owned.iqr_stages.as_ref(),
            max_group_array_size: owned.max_group_array_size,
            max_mvexpand_rows: owned.max_mvexpand_rows,
            max_post_processing_groups: owned.max_post_processing_groups,
            gdpr_redaction: owned
                .gdpr_redaction
                .as_ref()
                .map(|(t, s)| (t.as_slice(), s.as_deref())),
        };
        execute_post_pipeline_with_runtime(rows, stages, ctx, &runtime)
    } else {
        execute_post_pipeline_with_runtime(rows, stages, ctx, &PostPipeRuntime::default())
    }
}

/// Execute a sequence of [`PostPipeStage`]s with an explicit [`PostPipeRuntime`].
pub fn execute_post_pipeline_with_runtime(
    mut rows: Vec<Value>,
    stages: &[PostPipeStage],
    ctx: &PostPipeContext<'_>,
    runtime: &PostPipeRuntime<'_>,
) -> Result<PostPipeOutput, String> {
    let mut warnings: Vec<QueryWarningOutput> = Vec::new();
    let mut column_order: Option<Vec<String>> = None;
    let mut rows_are_aggregated = false;

    for (stage_idx, stage) in stages.iter().enumerate() {
        check_post_pipe_cancelled()?;
        match stage {
            PostPipeStage::Rex {
                field,
                pattern,
                mode,
                max_match,
            } => {
                rows = apply_rex_stage(rows, field.as_deref(), pattern, mode, *max_match)?;
            }
            PostPipeStage::Transaction {
                fields,
                startswith,
                endswith,
                maxspan,
                maxpause,
                maxevents,
            } => {
                rows = apply_transaction_stage(
                    rows,
                    fields,
                    startswith.as_ref(),
                    endswith.as_ref(),
                    *maxspan,
                    *maxpause,
                    *maxevents,
                    &mut warnings,
                )?;
                rows_are_aggregated = true;
            }
            PostPipeStage::Prevalence { field, conditions } => {
                rows = apply_prevalence_stage(
                    rows,
                    field.as_deref(),
                    conditions,
                    ctx,
                    runtime.rarity_threshold,
                    runtime.prevalence_tracking,
                );
            }
            PostPipeStage::Command(cmd) => match cmd {
                Command::StreamStats {
                    aggregations,
                    group_by,
                    current,
                    window,
                } => {
                    rows = apply_streamstats_stage(
                        rows,
                        aggregations,
                        group_by.as_deref(),
                        *current,
                        *window,
                        runtime.max_group_array_size.max(1),
                    )?;
                }
                Command::Rex {
                    field,
                    pattern,
                    mode,
                } => {
                    rows = apply_rex_stage(rows, field.as_deref(), pattern, mode, None)?;
                }
                Command::Spath {
                    input,
                    output,
                    path,
                } => {
                    rows = apply_spath_stage(
                        rows,
                        input.as_deref(),
                        output.as_deref(),
                        path.as_deref(),
                    )?;
                }
                Command::Mvexpand { field, limit } => {
                    let downstream_head = downstream_mvexpand_head_limit(&stages[stage_idx + 1..]);
                    rows = apply_mvexpand_stage_with_head(
                        rows,
                        field,
                        *limit,
                        runtime.max_mvexpand_rows.max(1),
                        downstream_head,
                        &mut warnings,
                    )?;
                }
                Command::Fillnull { value, fields } => {
                    rows = apply_fillnull_stage(rows, value, fields.as_deref());
                }
                Command::Transaction {
                    fields,
                    startswith,
                    endswith,
                    maxspan,
                    maxevents,
                } => {
                    rows = apply_transaction_stage(
                        rows,
                        fields,
                        startswith.as_ref(),
                        endswith.as_ref(),
                        *maxspan,
                        None,
                        *maxevents,
                        &mut warnings,
                    )?;
                    rows_are_aggregated = true;
                }
                Command::Sequence {
                    group_by,
                    maxspan,
                    conditions,
                    capture_fields,
                } => {
                    rows = apply_sequence_stage(
                        rows,
                        group_by,
                        *maxspan,
                        conditions,
                        capture_fields,
                    )?;
                    rows_are_aggregated = true;
                }
                Command::Funnel {
                    group_by,
                    window,
                    steps,
                } => {
                    rows = apply_funnel_stage(rows, group_by, *window, steps)?;
                    rows_are_aggregated = true;
                }
                Command::Anomaly {
                    field,
                    by_fields,
                    threshold,
                    method,
                } => {
                    let use_iqr = runtime
                        .iqr_stages
                        .is_some_and(|set| set.contains(&stage_idx));
                    rows = apply_anomaly_stage(
                        rows, field, by_fields, *threshold, *method, use_iqr,
                    )?;
                    rows_are_aggregated = true;
                }
                Command::Append { subsearch, maxout } => {
                    rows = apply_append_stage(rows, subsearch, *maxout, ctx, &mut warnings)?;
                }
                Command::Join {
                    join_type,
                    fields,
                    subsearch,
                    max,
                    overwrite,
                    maxout,
                    subsearch_dataset,
                } => {
                    rows = apply_join_stage(
                        rows,
                        *join_type,
                        fields,
                        subsearch,
                        *max,
                        *overwrite,
                        *maxout,
                        *subsearch_dataset,
                        ctx,
                        &mut warnings,
                    )?;
                }
                Command::Stats {
                    aggregations,
                    group_by,
                }
                | Command::Chart {
                    aggregations,
                    group_by,
                } => {
                    let max_groups = runtime.max_post_processing_groups.max(1);
                    let max_group_array = runtime.max_group_array_size.max(1);
                    let (out_rows, cols, capped) = apply_stats_stage_with_limits(
                        &rows,
                        aggregations,
                        group_by.as_deref(),
                        max_groups,
                        max_group_array,
                    )?;
                    rows = out_rows;
                    column_order = Some(cols);
                    rows_are_aggregated = true;
                    if capped {
                        warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "POST_PROCESSING_TRUNCATED".to_string(),
                            message: format!(
                                "Stats groups capped at {max_groups}; add filters to reduce cardinality"
                            ),
                            suggestion: Some("Narrow the search filter or time range".to_string()),
                            impact: Some("High-cardinality groups beyond cap were omitted".to_string()),
                        });
                    }
                }
                Command::EventStats {
                    aggregations,
                    group_by,
                } => {
                    rows = apply_eventstats_stage(
                        rows,
                        aggregations,
                        group_by.as_deref(),
                        runtime.max_group_array_size.max(1),
                    )?;
                }
                Command::Timechart {
                    span,
                    aggregations,
                    split_by,
                    limit,
                    useother,
                    ..
                } => {
                    let max_groups = runtime.max_post_processing_groups.max(1);
                    let (tc_rows, capped) = apply_timechart_stage(
                        &rows,
                        *span,
                        aggregations,
                        split_by,
                        *limit,
                        *useother,
                        max_groups,
                        runtime.max_group_array_size.max(1),
                    )?;
                    rows = tc_rows;
                    rows_are_aggregated = true;
                    if capped {
                        warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "POST_PROCESSING_TRUNCATED".to_string(),
                            message: format!(
                                "Timechart groups capped at {max_groups}; add filters or increase span"
                            ),
                            suggestion: Some("Narrow the search filter or increase timechart span".to_string()),
                            impact: Some("High-cardinality timechart buckets beyond cap were omitted".to_string()),
                        });
                    }
                }
                Command::Top {
                    field,
                    limit,
                    by_fields,
                    show_count,
                    show_percent,
                    inject_bounds,
                } => {
                    let max_groups = runtime.max_post_processing_groups.max(1);
                    let (top_rows, capped) = apply_top_rare_stage(
                        &rows,
                        field,
                        *limit,
                        by_fields,
                        *show_count,
                        *show_percent,
                        false,
                        *inject_bounds,
                        max_groups,
                    );
                    rows = top_rows;
                    rows_are_aggregated = true;
                    if capped {
                        warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "POST_PROCESSING_TRUNCATED".to_string(),
                            message: format!(
                                "Top groups capped at {max_groups}; add filters to reduce cardinality"
                            ),
                            suggestion: Some("Narrow the search filter or time range".to_string()),
                            impact: Some("High-cardinality values beyond cap were omitted".to_string()),
                        });
                    }
                }
                Command::Rare {
                    field,
                    limit,
                    by_fields,
                    show_count,
                    show_percent,
                    inject_bounds,
                } => {
                    let max_groups = runtime.max_post_processing_groups.max(1);
                    let (rare_rows, capped) = apply_top_rare_stage(
                        &rows,
                        field,
                        *limit,
                        by_fields,
                        *show_count,
                        *show_percent,
                        true,
                        *inject_bounds,
                        max_groups,
                    );
                    rows = rare_rows;
                    rows_are_aggregated = true;
                    if capped {
                        warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "POST_PROCESSING_TRUNCATED".to_string(),
                            message: format!(
                                "Rare groups capped at {max_groups}; add filters to reduce cardinality"
                            ),
                            suggestion: Some("Narrow the search filter or time range".to_string()),
                            impact: Some("High-cardinality values beyond cap were omitted".to_string()),
                        });
                    }
                }
                Command::Where { condition } => {
                    let resolved_cond = resolve_in_subsearches_expr(condition, ctx)?;
                    rows = apply_where_stage(rows, &resolved_cond)?;
                }
                Command::Eval { assignments } => {
                    rows = apply_eval_stage(rows, assignments)?;
                }
                Command::Sort { fields, limit } => {
                    apply_sort_stage(&mut rows, fields, *limit);
                }
                Command::Head { count } => {
                    rows.truncate(*count);
                }
                Command::Tail { count } => {
                    if rows.len() > *count {
                        let start = rows.len() - *count;
                        rows = rows.split_off(start);
                    }
                }
                Command::Reverse => {
                    rows.reverse();
                }
                Command::Sample { limit } => {
                    rows = apply_sample_stage(rows, *limit, runtime.sample_seed);
                }
                Command::Dedup { fields, keep_first } => {
                    rows = apply_dedup_stage(rows, fields, *keep_first);
                }
                Command::Rename { mappings } => {
                    apply_rename_stage(&mut rows, mappings);
                }
                Command::Table { fields } => {
                    let (projected, cols) = apply_table_stage(rows, fields);
                    rows = projected;
                    if !cols.is_empty() {
                        column_order = Some(cols);
                    }
                }
                Command::Fields { fields, keep } => {
                    rows = apply_fields_stage(rows, fields, *keep);
                    if *keep && !fields.is_empty() {
                        column_order = Some(
                            fields
                                .iter()
                                .filter(|f| !f.contains('*'))
                                .cloned()
                                .collect(),
                        );
                    }
                }
                Command::Bin {
                    span,
                    field,
                    alias,
                    ..
                } => {
                    rows = apply_bin_stage(rows, span, field.as_deref(), alias.as_deref())?;
                }
                Command::Format {
                    maxresults,
                    row_sep,
                    col_sep,
                } => {
                    rows = apply_format_stage(rows, *maxresults, row_sep, col_sep);
                    column_order = Some(vec!["search".to_string()]);
                    rows_are_aggregated = true;
                }
                Command::Return { count, fields } => {
                    let (ret_rows, cols) = apply_return_stage(rows, *count, fields);
                    rows = ret_rows;
                    if !cols.is_empty() {
                        column_order = Some(cols);
                    }
                    rows_are_aggregated = true;
                }
                Command::Risk {
                    score,
                    entity_field,
                    factor,
                    weight,
                } => {
                    rows = apply_risk_stage(
                        rows,
                        score,
                        entity_field.as_deref(),
                        factor.as_ref(),
                        *weight,
                    )?;
                }
                Command::Lookup {
                    table_name,
                    event_field,
                    key_field,
                    output_fields,
                    output_renames,
                    output_new,
                    case_insensitive,
                } => {
                    rows = apply_lookup_stage(
                        rows,
                        table_name,
                        event_field,
                        key_field,
                        output_fields.as_deref(),
                        output_renames,
                        *output_new,
                        *case_insensitive,
                        ctx,
                        &mut warnings,
                    )?;
                }
                Command::InputLookup {
                    url,
                    format,
                    key_field,
                    timeout_secs,
                    max_rows,
                    cache_ttl_secs,
                } => {
                    rows = apply_inputlookup_stage(
                        rows,
                        url,
                        *format,
                        key_field.as_deref(),
                        *timeout_secs,
                        *max_rows,
                        *cache_ttl_secs,
                        ctx,
                        &mut warnings,
                    )?;
                }
                Command::Prevalence { conditions, .. } => {
                    rows = apply_prevalence_stage(
                        rows,
                        None,
                        conditions,
                        ctx,
                        runtime.rarity_threshold,
                        runtime.prevalence_tracking,
                    );
                }
                Command::Output { .. }
                | Command::Asset { .. }
                | Command::Tree { .. }
                | Command::Cloud { .. }
                | Command::Lateral { .. }
                | Command::Retro { .. }
                | Command::Baseline { .. }
                | Command::Services
                | Command::Service { .. }
                | Command::Trace { .. }
                | Command::Metric { .. } => {
                    // Handled by view/engine dispatchers or safe no-op sink directive.
                }
                Command::ResolveIdentity { field, max_age } => {
                    rows = apply_resolve_identity_stage(
                        rows,
                        field,
                        *max_age,
                        ctx,
                        runtime,
                        &mut warnings,
                    )?;
                }
                Command::Ai { prompt, max_rows } => {
                    rows = apply_ai_stage(rows, prompt, *max_rows, runtime, &mut warnings);
                }
            },
        }
    }

    Ok(PostPipeOutput {
        rows,
        column_order,
        warnings,
        rows_are_aggregated,
    })
}

// ============================================================================
// Stage 1: `streamstats`
// ============================================================================

static SAMPLE_SEED_SEQ: AtomicU64 = AtomicU64::new(1);

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            return 0;
        }
        let bound = upper_exclusive as u64;
        // Lemire / rejection sampling to eliminate modulo bias.
        let threshold = (0u64.wrapping_sub(bound)) % bound;
        loop {
            let v = self.next_u64();
            if v >= threshold {
                return (v % bound) as usize;
            }
        }
    }
}

fn generate_os_sample_seed() -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = SAMPLE_SEED_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    hasher.write_u64(nanos);
    hasher.write_u64(seq);
    hasher.write_u32(std::process::id());
    hasher.finish()
}

/// Algorithm R uniform reservoir sampling (`| sample N`).
fn apply_sample_stage(rows: Vec<Value>, limit: usize, seed: Option<u64>) -> Vec<Value> {
    if limit == 0 {
        return Vec::new();
    }
    if rows.len() <= limit {
        return rows;
    }
    let mut rng = SplitMix64::new(seed.unwrap_or_else(generate_os_sample_seed));
    let mut iter = rows.into_iter();
    let mut reservoir: Vec<Value> = iter.by_ref().take(limit).collect();
    for (offset, row) in iter.enumerate() {
        let i = limit + offset;
        let j = rng.gen_range(i + 1);
        if j < limit {
            reservoir[j] = row;
        }
    }
    reservoir
}

fn resolve_identity_kind(field: &str) -> &'static str {
    let lc = field.trim().to_ascii_lowercase();
    if lc.contains("user") || lc.contains("account") || lc.contains("principal") {
        "user"
    } else if lc.contains("host") || lc.contains("device") || lc.contains("computer") {
        "host"
    } else {
        "ip"
    }
}

fn field_is_empty(obj: &Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

/// Fail-closed GDPR Art. 17 scrubbing for a resolved identity record (Fable R1 P2-10):
/// if ANY identity attribute (`lookup_key`, `ip`, `hostname`, `fqdn`, `user`, `display_name`,
/// `email`, `department`, `title`) OR ANY candidate (`hostname`, `user`) matches a tombstone,
/// drop the ENTIRE profile, candidates, and binding (`None`) BEFORE downstream `| eval` pipes
/// can read or transform any attribute of the erased subject.
pub(crate) fn scrub_resolved_identity_for_gdpr(
    lookup_key: Option<&str>,
    resolved: Option<ResolvedIdentity>,
    redactor: Option<&nanosiem_core::search::external_executor::GdprRedactor>,
) -> Option<ResolvedIdentity> {
    let mut id = resolved?;
    let Some(redactor) = redactor else {
        return Some(id);
    };
    // The whole profile goes, so only a certain match counts.
    let any_field_matches = lookup_key
        .is_some_and(|v| redactor.names_subject(v))
        || id
            .ip
            .as_deref()
            .is_some_and(|v| redactor.names_subject(v))
        || id
            .hostname
            .as_deref()
            .is_some_and(|v| redactor.names_subject(v))
        || id
            .fqdn
            .as_deref()
            .is_some_and(|v| redactor.names_subject(v))
        || id
            .user
            .as_deref()
            .is_some_and(|v| redactor.names_subject(v))
        || id
            .display_name
            .as_deref()
            .is_some_and(|v| redactor.names_subject(v))
        || id
            .email
            .as_deref()
            .is_some_and(|v| redactor.names_subject(v))
        || id
            .department
            .as_deref()
            .is_some_and(|v| redactor.names_subject(v))
        || id
            .title
            .as_deref()
            .is_some_and(|v| redactor.names_subject(v))
        || id.identity_candidates.iter().any(|c| {
            c.hostname
                .as_deref()
                .is_some_and(|v| redactor.names_subject(v))
                || c.user
                    .as_deref()
                    .is_some_and(|v| redactor.names_subject(v))
        });
    if any_field_matches {
        return None;
    }
    // A longer name with an erased one in it is masked before a later pipe can encode it.
    for value in [
        &mut id.ip,
        &mut id.hostname,
        &mut id.fqdn,
        &mut id.user,
        &mut id.display_name,
        &mut id.email,
        &mut id.department,
        &mut id.title,
    ] {
        value.iter_mut().for_each(|v| redactor.mask_in_place(v));
    }
    for candidate in &mut id.identity_candidates {
        candidate.hostname.iter_mut().for_each(|v| redactor.mask_in_place(v));
        candidate.user.iter_mut().for_each(|v| redactor.mask_in_place(v));
    }
    Some(id)
}

fn apply_resolve_identity_stage(
    mut rows: Vec<Value>,
    field: &str,
    max_age: Duration,
    ctx: &PostPipeContext<'_>,
    runtime: &PostPipeRuntime<'_>,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    check_post_pipe_cancelled()?;
    if runtime.batch_identity_resolver.is_none() && runtime.identity_resolver.is_none() {
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "RESOLVE_IDENTITY_UNAVAILABLE".to_string(),
            message: "Inline `| resolve_identity` was skipped because no identity resolver is attached".to_string(),
            suggestion: Some("Use `/api/identity/resolve` or attach an identity resolver on the query engine".to_string()),
            impact: Some("Identity columns were not enriched".to_string()),
        });
        return Ok(rows);
    }

    let redactor = runtime
        .gdpr_redaction
        .filter(|(tombstones, _)| !tombstones.is_empty())
        .map(|(tombstones, salt)| nanosiem_core::search::external_executor::GdprRedactor::new(tombstones, salt));
    let kind = resolve_identity_kind(field);
    let mapped = map_udm_to_ocsf_field(field);
    let max_age_ms = i64::try_from(max_age.as_millis()).unwrap_or(86_400_000);

    // Pre-extract `(raw_val, event_ts_ms)` once per row.
    let mut extracted: Vec<(Option<String>, i64)> = Vec::with_capacity(rows.len());
    let mut min_ts_ms = i64::MAX;
    let mut max_ts_ms = i64::MIN;
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut distinct_vals: Vec<String> = Vec::new();
    for row in &rows {
        let raw_val = resolve_row_field(row, field)
            .or_else(|| {
                if mapped.as_ref() != field {
                    resolve_row_field(row, mapped.as_ref())
                } else {
                    None
                }
            })
            .map(|v| json_to_raw_string(v.as_ref()))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let event_ts_ms = extract_row_timestamp_ms(row).unwrap_or(ctx.now_ms);
        if let Some(ref v) = raw_val {
            min_ts_ms = min_ts_ms.min(event_ts_ms);
            max_ts_ms = max_ts_ms.max(event_ts_ms);
            let lc = v.to_ascii_lowercase();
            if seen_keys.insert(lc) {
                distinct_vals.push(v.clone());
            }
        }
        extracted.push((raw_val, event_ts_ms));
    }

    // Fast path: single-pass batched temporal ASOF resolution (1 segment scan total,
    // zero entity cap, exact millisecond `ts <= event_ts_ms && ts >= event_ts_ms - max_age`).
    let batch_timelines = if !distinct_vals.is_empty() {
        check_post_pipe_cancelled()?;
        let out = runtime
            .batch_identity_resolver
            .map(|batch_fn| batch_fn(kind, &distinct_vals, min_ts_ms, max_ts_ms, max_age));
        check_post_pipe_cancelled()?;
        out
    } else {
        None
    };

    let mut fallback_memo: HashMap<(String, i64), Option<ResolvedIdentity>> = HashMap::new();

    for (idx, (row, (raw_val, event_ts_ms))) in
        rows.iter_mut().zip(extracted.into_iter()).enumerate()
    {
        if (idx & 63) == 0 {
            check_post_pipe_cancelled()?;
        }
        let resolved = match raw_val.as_deref() {
            Some(val) => {
                if let Some(ref timelines) = batch_timelines {
                    let lc = val.to_ascii_lowercase();
                    timelines.get(&lc).and_then(|timeline| {
                        let cut = timeline.partition_point(|(ts, _, _)| *ts <= event_ts_ms);
                        let min_allowed = if max_age_ms > 0 {
                            Some(event_ts_ms.saturating_sub(max_age_ms))
                        } else {
                            None
                        };
                        let mut best: Option<(u8, i64, &ResolvedIdentity)> = None;
                        for (ts, quality, id) in timeline[..cut].iter().rev() {
                            if min_allowed.is_some_and(|lo| *ts < lo) {
                                break;
                            }
                            let replace = match best {
                                None => true,
                                Some((bq, bts, _)) => (*quality, *ts) > (bq, bts),
                            };
                            if replace {
                                best = Some((*quality, *ts, id));
                                // Max quality is 3 (`ip` + `hostname` + `user`); since we iterate
                                // descending by `ts`, the first quality==3 hit is strictly optimal.
                                if *quality == 3 {
                                    break;
                                }
                            }
                        }
                        best.map(|(_, ts, id)| {
                            let mut out = id.clone();
                            let age_secs = (event_ts_ms - ts).max(0) / 1_000;
                            // Preserve EntityDirectorySnapshot's reassignment guard ("ambiguous" /
                            // "low") and non-DHCP gap-capped confidence — NEVER overwrite them
                            // upward with naive age-only logic.
                            let conf_rank = |c: &str| -> u8 {
                                match c {
                                    "ambiguous" => 0,
                                    "stale" => 1,
                                    "low" => 2,
                                    "medium" => 3,
                                    "high" => 4,
                                    _ => 5,
                                }
                            };
                            if out.reassignment_suspected || out.confidence == "ambiguous" {
                                if out.confidence.is_empty() {
                                    out.confidence = "ambiguous".to_string();
                                }
                            } else if let Some(ref id_src) = out.identity_source {
                                let eff_gap = out
                                    .identity_gap_secs
                                    .map(|g| g.max(age_secs))
                                    .unwrap_or(age_secs);
                                let age_cap = match id_src.as_str() {
                                    "static_asset" => "high",
                                    "dhcp" => match age_secs {
                                        s if s < 3_600 => "high",
                                        s if s < 14_400 => "medium",
                                        s if s < 86_400 => "low",
                                        _ => "stale",
                                    },
                                    "fdr_aidmaster" | "edr_observed" => match eff_gap {
                                        s if s <= 300 => "high",
                                        s if s <= 1_200 => "medium",
                                        s if s < 86_400 => "low",
                                        _ => "stale",
                                    },
                                    _ => match eff_gap {
                                        s if s <= 1_200 => "medium",
                                        s if s < 86_400 => "low",
                                        _ => "stale",
                                    },
                                };
                                if out.confidence.is_empty()
                                    || conf_rank(age_cap) < conf_rank(&out.confidence)
                                {
                                    out.confidence = age_cap.to_string();
                                }
                                if id_src != "static_asset" && out.identity_gap_secs.is_none() {
                                    out.identity_gap_secs = Some(eff_gap);
                                }
                            } else {
                                let age_conf = match age_secs {
                                    s if s < 3_600 => "high",
                                    s if s < 14_400 => "medium",
                                    s if s < 86_400 => "low",
                                    _ => "stale",
                                };
                                if out.confidence.is_empty()
                                    || conf_rank(age_conf) < conf_rank(&out.confidence)
                                {
                                    out.confidence = age_conf.to_string();
                                }
                            }
                            out
                        })
                    })
                } else if let Some(resolver) = runtime.identity_resolver {
                    check_post_pipe_cancelled()?;
                    let bucket = event_ts_ms.div_euclid(60_000);
                    let cache_key = (val.to_ascii_lowercase(), bucket);
                    let res = fallback_memo
                        .entry(cache_key)
                        .or_insert_with(|| resolver(kind, val, event_ts_ms, max_age))
                        .clone();
                    check_post_pipe_cancelled()?;
                    res
                } else {
                    None
                }
            }
            None => None,
        };

        // P2-10: Enforce GDPR tombstone redaction INSIDE `| resolve_identity` before emitting
        // any binding/profile fields so downstream `| eval x=base64_encode(user)` never sees
        // erased PII or unredacted profile attributes (`display_name`, `email`, `department`, `title`).
        let resolved = scrub_resolved_identity_for_gdpr(
            raw_val.as_deref(),
            resolved,
            redactor.as_ref(),
        );

        let Some(obj) = row.as_object_mut() else {
            continue;
        };

        match resolved {
            Some(id) => {
                match kind {
                    "ip" => {
                        if let Some(ref h) = id.hostname {
                            if field_is_empty(obj, "src_host") {
                                obj.insert("src_host".to_string(), Value::String(h.clone()));
                            }
                            if field_is_empty(obj, "device.hostname") {
                                obj.insert(
                                    "device.hostname".to_string(),
                                    Value::String(h.clone()),
                                );
                            }
                        }
                        if let Some(ref u) = id.user {
                            if field_is_empty(obj, "user") {
                                obj.insert("user".to_string(), Value::String(u.clone()));
                            }
                            if field_is_empty(obj, "actor.user.name") {
                                obj.insert(
                                    "actor.user.name".to_string(),
                                    Value::String(u.clone()),
                                );
                            }
                        }
                    }
                    "user" => {
                        if let Some(ref h) = id.hostname {
                            if field_is_empty(obj, "src_host") {
                                obj.insert("src_host".to_string(), Value::String(h.clone()));
                            }
                        }
                        if let Some(ref ip) = id.ip {
                            obj.insert("identity_ip".to_string(), Value::String(ip.clone()));
                        }
                    }
                    _ => {
                        if let Some(ref u) = id.user {
                            if field_is_empty(obj, "user") {
                                obj.insert("user".to_string(), Value::String(u.clone()));
                            }
                        }
                        if let Some(ref ip) = id.ip {
                            obj.insert("identity_ip".to_string(), Value::String(ip.clone()));
                        }
                    }
                }

                if let Some(dn) = id.display_name.as_deref().or(id.hostname.as_deref()).or(id.user.as_deref()) {
                    obj.insert("identity_name".to_string(), Value::String(dn.to_string()));
                }
                let id_type = match kind {
                    "user" => "user",
                    "host" => "host",
                    _ => if id.user.is_some() { "user" } else { "host" },
                };
                obj.insert("identity_type".to_string(), Value::String(id_type.to_string()));
                obj.insert(
                    "identity_criticality".to_string(),
                    Value::String("normal".to_string()),
                );

                // Emit prefixed identity attributes so multi-field or chained
                // `| resolve_identity src_ip | resolve_identity dest_ip | resolve_identity user`
                // preserves distinct namespaces (`src_identity_*`, `dest_identity_*`, `user_identity_*`).
                let field_lc = field.trim().to_ascii_lowercase();
                let prefix = if field_lc.starts_with("dest") || field_lc.starts_with("dst") {
                    Some("dest_identity")
                } else if field_lc.starts_with("src") {
                    Some("src_identity")
                } else if kind == "user" {
                    Some("user_identity")
                } else if kind == "host" {
                    Some("host_identity")
                } else {
                    None
                };
                let effective_confidence = if id.confidence.is_empty() {
                    if id.reassignment_suspected {
                        "ambiguous".to_string()
                    } else {
                        "low".to_string()
                    }
                } else {
                    id.confidence.clone()
                };
                let effective_source = id.identity_source.clone().or_else(|| id.source.clone());
                let candidates_json = if id.identity_candidates.is_empty() {
                    None
                } else {
                    serde_json::to_value(&id.identity_candidates).ok()
                };

                if let Some(pfx) = prefix {
                    if let Some(name) = id
                        .display_name
                        .as_deref()
                        .or(id.hostname.as_deref())
                        .or(id.user.as_deref())
                    {
                        obj.insert(format!("{pfx}_name"), Value::String(name.to_string()));
                    }
                    obj.insert(format!("{pfx}_type"), Value::String(id_type.to_string()));
                    obj.insert(
                        format!("{pfx}_criticality"),
                        Value::String("normal".to_string()),
                    );
                    obj.insert(
                        format!("{pfx}_confidence"),
                        Value::String(effective_confidence.clone()),
                    );
                    if let Some(ref src) = effective_source {
                        obj.insert(format!("{pfx}_source"), Value::String(src.clone()));
                    }
                    obj.insert(
                        format!("{pfx}_reassignment_suspected"),
                        Value::Bool(id.reassignment_suspected),
                    );
                    if let Some(gap) = id.identity_gap_secs {
                        obj.insert(format!("{pfx}_gap_secs"), Value::Number(gap.into()));
                    }
                    if let Some(ref cands) = candidates_json {
                        obj.insert(format!("{pfx}_candidates"), cands.clone());
                    }
                    if let Some(ref dept) = id.department {
                        obj.insert(format!("{pfx}_department"), Value::String(dept.clone()));
                    }
                    if let Some(ref email) = id.email {
                        obj.insert(format!("{pfx}_email"), Value::String(email.clone()));
                    }
                    if let Some(ref title) = id.title {
                        obj.insert(format!("{pfx}_title"), Value::String(title.clone()));
                    }
                    if let Some(ref h) = id.hostname {
                        obj.insert(format!("{pfx}_host"), Value::String(h.clone()));
                    }
                    if let Some(ref ip) = id.ip {
                        obj.insert(format!("{pfx}_ip"), Value::String(ip.clone()));
                    }
                }

                obj.insert(
                    "identity_confidence".to_string(),
                    Value::String(effective_confidence),
                );
                obj.insert(
                    "reassignment_suspected".to_string(),
                    Value::Bool(id.reassignment_suspected),
                );
                if let Some(gap) = id.identity_gap_secs {
                    obj.insert("identity_gap_secs".to_string(), Value::Number(gap.into()));
                }
                if let Some(cands) = candidates_json {
                    obj.insert("identity_candidates".to_string(), cands);
                }
                if let Some(obs) = id.observed_at {
                    obj.insert("identity_observed_at".to_string(), Value::String(obs));
                }
                if let Some(src) = effective_source {
                    obj.insert("identity_source".to_string(), Value::String(src));
                }
                if let Some(fqdn) = id.fqdn {
                    obj.insert("identity_fqdn".to_string(), Value::String(fqdn));
                }
                if let Some(dn) = id.display_name {
                    obj.insert("identity_display_name".to_string(), Value::String(dn.clone()));
                    obj.insert("user_identity_display_name".to_string(), Value::String(dn));
                }
                if let Some(dept) = id.department {
                    obj.insert("identity_department".to_string(), Value::String(dept.clone()));
                    obj.insert("user_identity_department".to_string(), Value::String(dept));
                }
                if let Some(email) = id.email {
                    obj.insert("identity_email".to_string(), Value::String(email.clone()));
                    obj.insert("user_identity_email".to_string(), Value::String(email));
                }
                if let Some(title) = id.title {
                    obj.insert("identity_title".to_string(), Value::String(title.clone()));
                    obj.insert("user_identity_title".to_string(), Value::String(title));
                }
            }
            None => {
                obj.insert(
                    "identity_confidence".to_string(),
                    Value::String("none".to_string()),
                );
            }
        }
    }

    Ok(rows)
}

fn tag_rows_ai_status(rows: &mut [Value], verdict: &str, reasoning: Option<&str>) {
    for row in rows {
        if let Some(obj) = row.as_object_mut() {
            obj.insert("ai_verdict".to_string(), Value::String(verdict.to_string()));
            if let Some(reason) = reasoning {
                obj.entry("ai_reasoning".to_string())
                    .or_insert_with(|| Value::String(reason.to_string()));
            }
        }
    }
}

fn block_on_ai_future<F, T>(runtime_handle: Option<&tokio::runtime::Handle>, fut: F) -> Result<T, String>
where
    F: std::future::Future<Output = T>,
{
    if let Ok(current) = tokio::runtime::Handle::try_current() {
        if matches!(
            current.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        ) {
            return Ok(tokio::task::block_in_place(|| current.block_on(fut)));
        }
        // Inside a `spawn_blocking` thread attached to a `current_thread` runtime
        // (e.g. embedded single-thread mode or `#[tokio::test]`), drive the future
        // on a dedicated lightweight local runtime so it never deadlocks or panics.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to create temporary runtime for | ai: {e}"))?;
        return Ok(rt.block_on(fut));
    }
    if let Some(handle) = runtime_handle {
        if matches!(
            handle.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        ) {
            return Ok(handle.block_on(fut));
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to create temporary runtime for | ai: {e}"))?;
    Ok(rt.block_on(fut))
}

fn apply_ai_stage(
    mut rows: Vec<Value>,
    prompt: &str,
    max_rows: usize,
    runtime: &PostPipeRuntime<'_>,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Vec<Value> {
    if rows.is_empty() {
        return rows;
    }

    let Some(client) = runtime.ai_client else {
        tag_rows_ai_status(&mut rows, "SKIPPED", None);
        warnings.push(QueryWarningOutput {
            severity: "info".to_string(),
            code: "AI_PIPE_SKIPPED".to_string(),
            message: "Inline `| ai` enrichment is unconfigured; rows tagged with ai_verdict=SKIPPED".to_string(),
            suggestion: None,
            impact: None,
        });
        return rows;
    };

    let capped_max = max_rows.clamp(1, 500);
    let actor = runtime.actor_user_id;
    let prompt_owned = prompt.to_string();
    let input_rows = rows.clone();

    let exec_result = block_on_ai_future(runtime.runtime_handle.as_ref(), async move {
        let run = async {
            match client.charge_ai_pipe_command().await {
                Ok(AiPipeCharge::Charged) => {}
                Ok(AiPipeCharge::Refused(reason)) => {
                    return Ok::<(Vec<Value>, Option<QueryWarningOutput>), String>((
                        {
                            let mut skipped = input_rows;
                            tag_rows_ai_status(&mut skipped, "SKIPPED", Some(&reason));
                            skipped
                        },
                        Some(QueryWarningOutput {
                            severity: "info".to_string(),
                            code: "AI_PIPE_SKIPPED".to_string(),
                            message: format!("Inline `| ai` skipped: {reason}"),
                            suggestion: None,
                            impact: None,
                        }),
                    ));
                }
                Err(e) => {
                    return Err(format!("AI metering failed: {e}"));
                }
            }

            let enriched = tokio::time::timeout(
                Duration::from_secs(90),
                client.enrich_rows(input_rows, &prompt_owned, capped_max),
            )
            .await
            .map_err(|_| "AI enrichment timed out after 90s".to_string())?
            .map_err(|e| format!("AI enrichment failed: {e}"))?;

            Ok((enriched, None))
        };

        if let Some(uid) = actor {
            nanosiem_core::search::request_actor::with_request_actor(uid, run).await
        } else {
            run.await
        }
    });

    match exec_result {
        Ok(Ok((mut enriched, maybe_warn))) => {
            if let Some(w) = maybe_warn {
                warnings.push(w);
            } else if enriched.len() > capped_max {
                for row in enriched.iter_mut().skip(capped_max) {
                    if let Some(obj) = row.as_object_mut() {
                        obj.entry("ai_verdict".to_string())
                            .or_insert_with(|| Value::String("SKIPPED".into()));
                    }
                }
            }
            if !client.is_available()
                && enriched
                    .iter()
                    .all(|r| r.get("ai_verdict").and_then(Value::as_str) == Some("SKIPPED"))
                && !warnings.iter().any(|w| w.code == "AI_PIPE_SKIPPED")
            {
                warnings.push(QueryWarningOutput {
                    severity: "info".to_string(),
                    code: "AI_PIPE_SKIPPED".to_string(),
                    message: "Inline `| ai` provider is unavailable; rows tagged with ai_verdict=SKIPPED".to_string(),
                    suggestion: None,
                    impact: None,
                });
            }
            enriched
        }
        Ok(Err(err_msg)) | Err(err_msg) => {
            tag_rows_ai_status(&mut rows, "ERROR", Some(&err_msg));
            warnings.push(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "AI_PIPE_ERROR".to_string(),
                message: err_msg,
                suggestion: Some("Verify AI provider configuration or narrow the input rows with `| head`".to_string()),
                impact: Some("Rows tagged with ai_verdict=ERROR".to_string()),
            });
            rows
        }
    }
}

fn apply_streamstats_stage(
    rows: Vec<Value>,
    aggregations: &[Aggregation],
    group_by: Option<&[String]>,
    current: bool,
    window: Option<usize>,
    max_group_array_size: usize,
) -> Result<Vec<Value>, String> {
    apply_streamstats_stage_with_budgets(
        rows,
        aggregations,
        group_by,
        current,
        window,
        max_group_array_size,
        MAX_VALUES_LIST_CELL_BYTES,
        MAX_VALUES_LIST_STAGE_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_streamstats_stage_with_budgets(
    mut rows: Vec<Value>,
    aggregations: &[Aggregation],
    group_by: Option<&[String]>,
    current: bool,
    window: Option<usize>,
    max_group_array_size: usize,
    max_cell_bytes: usize,
    max_stage_bytes: usize,
) -> Result<Vec<Value>, String> {
    if rows.is_empty() {
        return Ok(rows);
    }

    let max_group_array_size = max_group_array_size.max(1);
    let win_cap = window.filter(|&w| w > 0);

    // Order rows chronologically ascending (stable sort preserves arrival order on equal timestamps).
    rows.sort_by_key(|r| extract_row_timestamp_ms(r).unwrap_or(0));

    // Partition indices by group key while preserving chronological order inside each partition.
    let mut partitions: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, row) in rows.iter().enumerate() {
        if idx % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        let key = build_group_key(row, group_by);
        partitions.entry(key).or_default().push(idx);
    }

    // Pre-compute streamstats alias names matching ClickHouse `generate_streamstats_sql`.
    let aliases: Vec<String> = aggregations
        .iter()
        .map(streamstats_output_alias)
        .collect();

    // Pre-evaluate `agg.condition` and `agg.field_expr` ONCE across all rows in O(N) instead of
    // re-evaluating over O(N^2) prefix slices.
    let all_refs: Vec<&Value> = rows.iter().collect();
    let mut pre_evals: Vec<PreEvalStreamInput> = Vec::with_capacity(aggregations.len());
    for agg in aggregations {
        pre_evals.push(PreEvalStreamInput::prepare(&all_refs, agg)?);
    }

    // Compute per-row updates without borrowing `rows` mutably during reads.
    let mut updates: Vec<Vec<(String, Value)>> = vec![Vec::new(); rows.len()];
    let mut values_list_stage_bytes: usize = 0;

    let all_incremental = aggregations.iter().all(|a| {
        !matches!(a.func, CoreAggFunc::Sparkline | CoreAggFunc::Rate)
    });

    if all_incremental {
        let mut processed_rows = 0usize;
        for indices in partitions.values() {
            let mut accs: Vec<StreamAggAcc> = aggregations
                .iter()
                .zip(&pre_evals)
                .map(|(a, pe)| {
                    StreamAggAcc::new(
                        &a.func,
                        a.field.as_deref(),
                        win_cap,
                        max_group_array_size,
                        max_cell_bytes,
                        pe.is_unit_match(),
                    )
                })
                .collect();

            for (pos, &row_idx) in indices.iter().enumerate() {
                if processed_rows % 256 == 0 {
                    check_post_pipe_cancelled()?;
                }
                processed_rows += 1;
                let row = &rows[row_idx];
                let ts_ms = extract_row_timestamp_ms(row);

                if !current {
                    let mut row_updates = Vec::with_capacity(aggregations.len());
                    for ((acc, agg), alias) in accs.iter().zip(aggregations).zip(&aliases) {
                        let val = acc.value();
                        if matches!(agg.func, CoreAggFunc::Values | CoreAggFunc::List) {
                            let add = val.as_str().map_or(0, str::len);
                            values_list_stage_bytes = values_list_stage_bytes.saturating_add(add);
                            if values_list_stage_bytes > max_stage_bytes {
                                return Err(format!(
                                    "`streamstats` {}() cumulative output exceeded stage memory budget of {} bytes",
                                    agg.func.as_str(),
                                    max_stage_bytes
                                ));
                            }
                        }
                        row_updates.push((alias.clone(), val));
                    }
                    updates[row_idx] = row_updates;
                }

                for (acc, pe) in accs.iter_mut().zip(&pre_evals) {
                    let sample = pe.sample_for_row(row_idx, row);
                    acc.push(pos, ts_ms, sample);
                }

                if current {
                    let mut row_updates = Vec::with_capacity(aggregations.len());
                    for ((acc, agg), alias) in accs.iter().zip(aggregations).zip(&aliases) {
                        let val = acc.value();
                        if matches!(agg.func, CoreAggFunc::Values | CoreAggFunc::List) {
                            let add = val.as_str().map_or(0, str::len);
                            values_list_stage_bytes = values_list_stage_bytes.saturating_add(add);
                            if values_list_stage_bytes > max_stage_bytes {
                                return Err(format!(
                                    "`streamstats` {}() cumulative output exceeded stage memory budget of {} bytes",
                                    agg.func.as_str(),
                                    max_stage_bytes
                                ));
                            }
                        }
                        row_updates.push((alias.clone(), val));
                    }
                    updates[row_idx] = row_updates;
                }
            }
        }
    } else {
        // Fallback only for exotic `sparkline` / `rate` aggregations, with cancellation and
        // `values()`/`list()` cell + stage byte budgets enforced.
        let mut processed_rows = 0usize;
        for indices in partitions.values() {
            for (pos, &row_idx) in indices.iter().enumerate() {
                if processed_rows % 64 == 0 {
                    check_post_pipe_cancelled()?;
                }
                processed_rows += 1;
                let (win_start, win_end) = if current {
                    let end = pos + 1;
                    let start = match win_cap {
                        Some(w) => end.saturating_sub(w),
                        None => 0,
                    };
                    (start, end)
                } else {
                    let end = pos;
                    let start = match win_cap {
                        Some(w) => end.saturating_sub(w),
                        None => 0,
                    };
                    (start, end)
                };

                let slice_refs: Vec<&Value> = indices[win_start..win_end]
                    .iter()
                    .map(|&i| &rows[i])
                    .collect();

                let mut row_updates = Vec::with_capacity(aggregations.len());
                for (agg, alias) in aggregations.iter().zip(&aliases) {
                    let val = if slice_refs.is_empty() {
                        empty_window_value(&agg.func)
                    } else {
                        compute_rich_aggregation_with_budgets(
                            &slice_refs,
                            agg,
                            max_group_array_size,
                            max_cell_bytes,
                        )?
                    };
                    if matches!(agg.func, CoreAggFunc::Values | CoreAggFunc::List) {
                        let add = val.as_str().map_or(0, str::len);
                        values_list_stage_bytes = values_list_stage_bytes.saturating_add(add);
                        if values_list_stage_bytes > max_stage_bytes {
                            return Err(format!(
                                "`streamstats` {}() cumulative output exceeded stage memory budget of {} bytes",
                                agg.func.as_str(),
                                max_stage_bytes
                            ));
                        }
                    }
                    row_updates.push((alias.clone(), val));
                }
                updates[row_idx] = row_updates;
            }
        }
    }

    for (row, row_updates) in rows.iter_mut().zip(updates) {
        if let Some(obj) = row.as_object_mut() {
            for (k, v) in row_updates {
                obj.insert(k, v);
            }
        }
    }

    Ok(rows)
}

enum StreamRowSample<'a> {
    /// Row did not pass `agg.condition`; still advances a bounded sliding window slot.
    Excluded,
    /// Conditional aggregate with no field/expr (`count(eval(c))`, `sum(eval(c))`, `avg(eval(c))`).
    UnitMatch,
    /// Row passed and yielded an optional field/expression value (None = field absent or count(*)).
    Present(Option<Cow<'a, Value>>),
}

enum PreEvalStreamInput {
    DirectField {
        field: Option<String>,
        mapped: Option<String>,
    },
    ExprValues(Vec<Value>),
    NumericCondValues(Vec<Value>),
    Filtered {
        pass: Vec<bool>,
        inner: Option<Box<PreEvalStreamInput>>,
        unit_match: bool,
    },
}

impl PreEvalStreamInput {
    fn prepare(rows: &[&Value], agg: &Aggregation) -> Result<Self, String> {
        let base = if let Some(ref fexpr) = agg.field_expr {
            Self::ExprValues(eval_expr_batch(rows, fexpr)?)
        } else {
            let field = agg.field.as_deref().filter(|f| *f != "*").map(str::to_string);
            let mapped = field.as_deref().and_then(|f| {
                let m = map_udm_to_ocsf_field(f);
                if m.as_ref() != f {
                    Some(m.into_owned())
                } else {
                    None
                }
            });
            Self::DirectField { field, mapped }
        };

        let Some(ref cond_expr) = agg.condition else {
            return Ok(base);
        };
        let eval_results = eval_expr_batch(rows, cond_expr)?;
        let any_numeric = eval_results.iter().any(|v| v.is_number());
        if any_numeric
            && matches!(
                agg.func,
                CoreAggFunc::Sum
                    | CoreAggFunc::Avg
                    | CoreAggFunc::Min
                    | CoreAggFunc::Max
                    | CoreAggFunc::Median
                    | CoreAggFunc::Perc95
                    | CoreAggFunc::Percentile(_)
                    | CoreAggFunc::Stdev
                    | CoreAggFunc::Var
                    | CoreAggFunc::Range
            )
        {
            return Ok(Self::NumericCondValues(eval_results));
        }

        let pass: Vec<bool> = eval_results.iter().map(json_is_truthy).collect();
        let unit_match = agg.field.is_none() && agg.field_expr.is_none();
        Ok(Self::Filtered {
            pass,
            inner: if unit_match { None } else { Some(Box::new(base)) },
            unit_match,
        })
    }

    fn is_unit_match(&self) -> bool {
        matches!(self, Self::Filtered { unit_match: true, .. })
    }

    fn sample_for_row<'a>(&'a self, row_idx: usize, row: &'a Value) -> StreamRowSample<'a> {
        match self {
            Self::DirectField { field, mapped } => {
                let Some(f) = field.as_deref() else {
                    return StreamRowSample::Present(None);
                };
                let val = resolve_row_field(row, f)
                    .or_else(|| mapped.as_deref().and_then(|m| resolve_row_field(row, m)));
                StreamRowSample::Present(val)
            }
            Self::ExprValues(vals) | Self::NumericCondValues(vals) => {
                StreamRowSample::Present(vals.get(row_idx).map(Cow::Borrowed))
            }
            Self::Filtered {
                pass,
                inner,
                unit_match,
            } => {
                if !pass.get(row_idx).copied().unwrap_or(false) {
                    return StreamRowSample::Excluded;
                }
                if *unit_match {
                    StreamRowSample::UnitMatch
                } else if let Some(inner_src) = inner {
                    inner_src.sample_for_row(row_idx, row)
                } else {
                    StreamRowSample::Present(None)
                }
            }
        }
    }
}

/// Chunked sorted `f64` list supporting exact O(sqrt(N)) insert, remove, and linear-interpolation
/// percentile queries (`median`, `perc95`, `percXX`, `histogram_quantile`) for incremental
/// `streamstats` without O(N^2) prefix sorting.
struct SortedF64List {
    chunks: Vec<Vec<f64>>,
    len: usize,
}

impl SortedF64List {
    const MAX_CHUNK_LEN: usize = 512;

    fn new() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
        }
    }

    fn insert(&mut self, x: f64) {
        if x.is_nan() {
            return;
        }
        self.len += 1;
        if self.chunks.is_empty() {
            self.chunks.push(vec![x]);
            return;
        }
        let chunk_idx = match self
            .chunks
            .binary_search_by(|c| c[c.len() - 1].total_cmp(&x))
        {
            Ok(i) => i,
            Err(i) => i.min(self.chunks.len() - 1),
        };
        let chunk = &mut self.chunks[chunk_idx];
        let pos = chunk.partition_point(|&v| v.total_cmp(&x).is_lt());
        chunk.insert(pos, x);
        if chunk.len() > Self::MAX_CHUNK_LEN {
            let right = chunk.split_off(Self::MAX_CHUNK_LEN / 2);
            self.chunks.insert(chunk_idx + 1, right);
        }
    }

    fn remove(&mut self, x: f64) {
        if x.is_nan() || self.chunks.is_empty() {
            return;
        }
        let start_chunk = self
            .chunks
            .partition_point(|c| c[c.len() - 1].total_cmp(&x).is_lt());
        for ci in start_chunk..self.chunks.len() {
            let chunk = &mut self.chunks[ci];
            if chunk[0].total_cmp(&x).is_gt() {
                break;
            }
            if let Ok(pos) = chunk.binary_search_by(|v| v.total_cmp(&x)) {
                chunk.remove(pos);
                self.len = self.len.saturating_sub(1);
                if chunk.is_empty() {
                    self.chunks.remove(ci);
                }
                return;
            }
        }
    }

    fn nth(&self, mut idx: usize) -> f64 {
        for c in &self.chunks {
            if idx < c.len() {
                return c[idx];
            }
            idx -= c.len();
        }
        0.0
    }

    fn percentile(&self, p: f64) -> Option<f64> {
        if self.len == 0 {
            return None;
        }
        if self.len == 1 {
            return Some(self.nth(0));
        }
        let clamped = p.clamp(0.0, 100.0) / 100.0;
        let rank = clamped * (self.len - 1) as f64;
        let lower = rank.floor() as usize;
        let upper = rank.ceil() as usize;
        if lower == upper {
            Some(self.nth(lower))
        } else {
            let lo = self.nth(lower);
            let hi = self.nth(upper);
            let weight = rank - lower as f64;
            Some(lo + weight * (hi - lo))
        }
    }
}

fn format_bounded_values_btree(
    keys: &BTreeMap<String, usize>,
    max_items: usize,
    max_cell_bytes: usize,
) -> String {
    let mut joined = String::new();
    let mut count = 0usize;
    for k in keys.keys() {
        if count >= max_items {
            break;
        }
        let sep = if joined.is_empty() { 0 } else { 2 };
        if joined.is_empty() && k.len() > max_cell_bytes {
            joined.push_str(truncate_utf8_bytes(k, max_cell_bytes));
            break;
        }
        if joined.len().saturating_add(sep).saturating_add(k.len()) > max_cell_bytes {
            break;
        }
        if sep > 0 {
            joined.push_str(", ");
        }
        joined.push_str(k);
        count += 1;
    }
    joined
}

fn format_bounded_list_ring(
    ring: &VecDeque<Option<String>>,
    max_items: usize,
    max_cell_bytes: usize,
) -> String {
    let mut joined = String::new();
    let mut count = 0usize;
    for s in ring.iter().flatten() {
        if count >= max_items {
            break;
        }
        let sep = if joined.is_empty() { 0 } else { 2 };
        if joined.is_empty() && s.len() > max_cell_bytes {
            joined.push_str(truncate_utf8_bytes(s, max_cell_bytes));
            break;
        }
        if joined.len().saturating_add(sep).saturating_add(s.len()) > max_cell_bytes {
            break;
        }
        if sep > 0 {
            joined.push_str(", ");
        }
        joined.push_str(s);
        count += 1;
    }
    joined
}

enum StreamAggState {
    Count {
        n: u64,
        ring: VecDeque<bool>,
    },
    Sum {
        sum: f64,
        n: u64,
        ring: VecDeque<Option<f64>>,
        evictions: usize,
        unit_match: bool,
    },
    Avg {
        sum: f64,
        n: u64,
        ring: VecDeque<Option<f64>>,
        evictions: usize,
    },
    MinMax {
        is_max: bool,
        num_deque: VecDeque<(usize, f64)>,
        non_num_deque: VecDeque<(usize, Value)>,
        num_count: usize,
        non_empty_count: usize,
        ring_kind: VecDeque<(bool, bool)>,
    },
    Range {
        min_deque: VecDeque<(usize, f64)>,
        max_deque: VecDeque<(usize, f64)>,
        num_count: usize,
        ring_has_num: VecDeque<bool>,
    },
    First {
        unbounded: Option<Value>,
        bounded: VecDeque<(usize, Value)>,
    },
    Last {
        unbounded: Option<Value>,
        bounded: VecDeque<(usize, Value)>,
    },
    Earliest {
        timestamp_only: bool,
        unbounded_ts: Option<i64>,
        unbounded_val: Option<Value>,
        bounded: VecDeque<(usize, i64, Option<Value>)>,
    },
    Latest {
        timestamp_only: bool,
        unbounded_ts: Option<i64>,
        unbounded_val: Option<Value>,
        bounded: VecDeque<(usize, i64, Option<Value>)>,
    },
    Dc {
        seen: HashSet<String>,
        counts: HashMap<String, usize>,
        ring: VecDeque<Option<String>>,
    },
    Values {
        max_items: usize,
        max_cell_bytes: usize,
        uniq: BTreeSet<String>,
        cell_bytes: usize,
        cached: String,
        counts: BTreeMap<String, usize>,
        ring: VecDeque<Option<String>>,
    },
    List {
        max_items: usize,
        max_cell_bytes: usize,
        count: usize,
        joined: String,
        ring: VecDeque<Option<String>>,
    },
    Variance {
        is_stdev: bool,
        n: u64,
        mean: f64,
        m2: f64,
        ring: VecDeque<Option<f64>>,
        offset: Option<f64>,
        sum_d: f64,
        sum_d2: f64,
        evictions: usize,
    },
    Mode {
        counts: HashMap<String, (usize, Value)>,
        best_key: Option<String>,
        best_count: usize,
        ring: VecDeque<Option<String>>,
    },
    Percentile {
        p: f64,
        sorted: SortedF64List,
        ring: VecDeque<Option<f64>>,
    },
}

struct StreamAggAcc {
    func: CoreAggFunc,
    has_field: bool,
    window_cap: Option<usize>,
    window_rows: usize,
    state: StreamAggState,
}

impl StreamAggAcc {
    fn new(
        func: &CoreAggFunc,
        field: Option<&str>,
        window_cap: Option<usize>,
        max_group_array_size: usize,
        max_cell_bytes: usize,
        unit_match: bool,
    ) -> Self {
        let resolved_field = field.filter(|f| *f != "*");
        let timestamp_only = resolved_field.is_none()
            || resolved_field.is_some_and(|f| {
                matches!(f, "timestamp" | "_time" | "time" | "event_time_ms")
            });
        let ring_cap = window_cap.map_or(0, |w| w.min(1024));
        let state = match func {
            CoreAggFunc::Count => StreamAggState::Count {
                n: 0,
                ring: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::Sum => StreamAggState::Sum {
                sum: 0.0,
                n: 0,
                ring: VecDeque::with_capacity(ring_cap),
                evictions: 0,
                unit_match,
            },
            CoreAggFunc::Avg => StreamAggState::Avg {
                sum: 0.0,
                n: 0,
                ring: VecDeque::with_capacity(ring_cap),
                evictions: 0,
            },
            CoreAggFunc::Min => StreamAggState::MinMax {
                is_max: false,
                num_deque: VecDeque::new(),
                non_num_deque: VecDeque::new(),
                num_count: 0,
                non_empty_count: 0,
                ring_kind: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::Max => StreamAggState::MinMax {
                is_max: true,
                num_deque: VecDeque::new(),
                non_num_deque: VecDeque::new(),
                num_count: 0,
                non_empty_count: 0,
                ring_kind: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::Range => StreamAggState::Range {
                min_deque: VecDeque::new(),
                max_deque: VecDeque::new(),
                num_count: 0,
                ring_has_num: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::First => StreamAggState::First {
                unbounded: None,
                bounded: VecDeque::new(),
            },
            CoreAggFunc::Last => StreamAggState::Last {
                unbounded: None,
                bounded: VecDeque::new(),
            },
            CoreAggFunc::Earliest => StreamAggState::Earliest {
                timestamp_only,
                unbounded_ts: None,
                unbounded_val: None,
                bounded: VecDeque::new(),
            },
            CoreAggFunc::Latest => StreamAggState::Latest {
                timestamp_only,
                unbounded_ts: None,
                unbounded_val: None,
                bounded: VecDeque::new(),
            },
            CoreAggFunc::Dc | CoreAggFunc::EstDc => StreamAggState::Dc {
                seen: HashSet::new(),
                counts: HashMap::new(),
                ring: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::Values => StreamAggState::Values {
                max_items: max_group_array_size,
                max_cell_bytes,
                uniq: BTreeSet::new(),
                cell_bytes: 0,
                cached: String::new(),
                counts: BTreeMap::new(),
                ring: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::List => StreamAggState::List {
                max_items: max_group_array_size,
                max_cell_bytes,
                count: 0,
                joined: String::new(),
                ring: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::Var => StreamAggState::Variance {
                is_stdev: false,
                n: 0,
                mean: 0.0,
                m2: 0.0,
                ring: VecDeque::with_capacity(ring_cap),
                offset: None,
                sum_d: 0.0,
                sum_d2: 0.0,
                evictions: 0,
            },
            CoreAggFunc::Stdev => StreamAggState::Variance {
                is_stdev: true,
                n: 0,
                mean: 0.0,
                m2: 0.0,
                ring: VecDeque::with_capacity(ring_cap),
                offset: None,
                sum_d: 0.0,
                sum_d2: 0.0,
                evictions: 0,
            },
            CoreAggFunc::Mode => StreamAggState::Mode {
                counts: HashMap::new(),
                best_key: None,
                best_count: 0,
                ring: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::Median => StreamAggState::Percentile {
                p: 50.0,
                sorted: SortedF64List::new(),
                ring: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::Perc95 => StreamAggState::Percentile {
                p: 95.0,
                sorted: SortedF64List::new(),
                ring: VecDeque::with_capacity(ring_cap),
            },
            CoreAggFunc::Percentile(p) | CoreAggFunc::HistogramQuantile(p) => {
                StreamAggState::Percentile {
                    p: *p as f64,
                    sorted: SortedF64List::new(),
                    ring: VecDeque::with_capacity(ring_cap),
                }
            }
            _ => StreamAggState::Count {
                n: 0,
                ring: VecDeque::new(),
            },
        };
        Self {
            func: func.clone(),
            has_field: resolved_field.is_some(),
            window_cap,
            window_rows: 0,
            state,
        }
    }

    fn push(&mut self, seq: usize, ts_ms: Option<i64>, sample: StreamRowSample<'_>) {
        let win_cap = self.window_cap;
        self.window_rows = match win_cap {
            Some(w) => (self.window_rows + 1).min(w),
            None => self.window_rows + 1,
        };
        let min_valid_seq = win_cap.map(|w| seq.saturating_add(1).saturating_sub(w));

        let (excluded, unit_match, val_cow) = match sample {
            StreamRowSample::Excluded => (true, false, None),
            StreamRowSample::UnitMatch => (false, true, None),
            StreamRowSample::Present(v) => (false, false, v),
        };
        let val_opt = val_cow.as_deref();

        match &mut self.state {
            StreamAggState::Count { n, ring } => {
                let counted = !excluded
                    && (unit_match
                        || !self.has_field
                        || val_opt.is_some_and(is_non_empty_json_value));
                if let Some(w) = win_cap {
                    if ring.len() == w {
                        if ring.pop_front() == Some(true) {
                            *n = n.saturating_sub(1);
                        }
                    }
                    ring.push_back(counted);
                }
                if counted {
                    *n += 1;
                }
            }
            StreamAggState::Sum {
                sum,
                n,
                ring,
                evictions,
                ..
            } => {
                let x = if excluded {
                    None
                } else if unit_match {
                    Some(1.0)
                } else {
                    val_opt.and_then(json_to_f64)
                };
                if let Some(w) = win_cap {
                    if ring.len() == w {
                        if let Some(Some(old)) = ring.pop_front() {
                            *sum -= old;
                            *n = n.saturating_sub(1);
                            *evictions += 1;
                        }
                    }
                    ring.push_back(x);
                }
                if let Some(v) = x {
                    *sum += v;
                    *n += 1;
                }
                if let Some(w) = win_cap {
                    if *evictions >= w.max(1024) {
                        *sum = ring.iter().flatten().sum();
                        *evictions = 0;
                    }
                }
            }
            StreamAggState::Avg {
                sum,
                n,
                ring,
                evictions,
            } => {
                let x = if excluded {
                    None
                } else if unit_match {
                    Some(1.0)
                } else {
                    val_opt.and_then(json_to_f64)
                };
                if let Some(w) = win_cap {
                    if ring.len() == w {
                        if let Some(Some(old)) = ring.pop_front() {
                            *sum -= old;
                            *n = n.saturating_sub(1);
                            *evictions += 1;
                        }
                    }
                    ring.push_back(x);
                }
                if let Some(v) = x {
                    *sum += v;
                    *n += 1;
                }
                if let Some(w) = win_cap {
                    if *evictions >= w.max(1024) {
                        *sum = ring.iter().flatten().sum();
                        *evictions = 0;
                    }
                }
            }
            StreamAggState::MinMax {
                is_max,
                num_deque,
                non_num_deque,
                num_count,
                non_empty_count,
                ring_kind,
            } => {
                if let Some(min_s) = min_valid_seq {
                    while num_deque.front().is_some_and(|&(s, _)| s < min_s) {
                        num_deque.pop_front();
                    }
                    while non_num_deque.front().is_some_and(|(s, _)| *s < min_s) {
                        non_num_deque.pop_front();
                    }
                }
                let active_val = if excluded {
                    None
                } else {
                    val_opt.filter(|v| is_non_empty_json_value(v))
                };
                let num_opt = active_val.and_then(json_to_f64);
                let is_non_empty = active_val.is_some();
                let is_num = num_opt.is_some();

                if let Some(w) = win_cap {
                    if ring_kind.len() == w {
                        if let Some((was_ne, was_num)) = ring_kind.pop_front() {
                            if was_ne {
                                *non_empty_count = non_empty_count.saturating_sub(1);
                            }
                            if was_num {
                                *num_count = num_count.saturating_sub(1);
                            }
                        }
                    }
                    ring_kind.push_back((is_non_empty, is_num));
                }
                if is_non_empty {
                    *non_empty_count += 1;
                }
                if let Some(x) = num_opt {
                    *num_count += 1;
                    if win_cap.is_some() {
                        while let Some(&(_, back)) = num_deque.back() {
                            let pop = if *is_max { back <= x } else { back >= x };
                            if pop {
                                num_deque.pop_back();
                            } else {
                                break;
                            }
                        }
                        num_deque.push_back((seq, x));
                    } else if num_deque.front().is_none_or(|&(_, cur)| {
                        if *is_max {
                            x > cur
                        } else {
                            x < cur
                        }
                    }) {
                        num_deque.clear();
                        num_deque.push_back((seq, x));
                    }
                } else if let Some(v) = active_val {
                    if win_cap.is_some() {
                        while let Some((_, back)) = non_num_deque.back() {
                            let ord = cmp_json_values(back, v);
                            let pop = if *is_max { ord.is_le() } else { ord.is_ge() };
                            if pop {
                                non_num_deque.pop_back();
                            } else {
                                break;
                            }
                        }
                        non_num_deque.push_back((seq, v.clone()));
                    } else {
                        let replace = match non_num_deque.front() {
                            None => true,
                            Some((_, cur)) => {
                                let ord = cmp_json_values(v, cur);
                                if *is_max {
                                    ord.is_gt()
                                } else {
                                    ord.is_lt()
                                }
                            }
                        };
                        if replace {
                            non_num_deque.clear();
                            non_num_deque.push_back((seq, v.clone()));
                        }
                    }
                }
            }
            StreamAggState::Range {
                min_deque,
                max_deque,
                num_count,
                ring_has_num,
            } => {
                if let Some(min_s) = min_valid_seq {
                    while min_deque.front().is_some_and(|&(s, _)| s < min_s) {
                        min_deque.pop_front();
                    }
                    while max_deque.front().is_some_and(|&(s, _)| s < min_s) {
                        max_deque.pop_front();
                    }
                }
                let x = if excluded {
                    None
                } else {
                    val_opt.and_then(json_to_f64)
                };
                if let Some(w) = win_cap {
                    if ring_has_num.len() == w && ring_has_num.pop_front() == Some(true) {
                        *num_count = num_count.saturating_sub(1);
                    }
                    ring_has_num.push_back(x.is_some());
                }
                if let Some(v) = x {
                    *num_count += 1;
                    if win_cap.is_some() {
                        while min_deque.back().is_some_and(|&(_, b)| b >= v) {
                            min_deque.pop_back();
                        }
                        min_deque.push_back((seq, v));
                        while max_deque.back().is_some_and(|&(_, b)| b <= v) {
                            max_deque.pop_back();
                        }
                        max_deque.push_back((seq, v));
                    } else {
                        if min_deque.front().is_none_or(|&(_, cur)| v < cur) {
                            min_deque.clear();
                            min_deque.push_back((seq, v));
                        }
                        if max_deque.front().is_none_or(|&(_, cur)| v > cur) {
                            max_deque.clear();
                            max_deque.push_back((seq, v));
                        }
                    }
                }
            }
            StreamAggState::First { unbounded, bounded } => {
                if let Some(min_s) = min_valid_seq {
                    while bounded.front().is_some_and(|(s, _)| *s < min_s) {
                        bounded.pop_front();
                    }
                }
                if !excluded {
                    if let Some(v) = val_opt.filter(|v| is_non_empty_json_value(v)) {
                        if win_cap.is_some() {
                            bounded.push_back((seq, v.clone()));
                        } else if unbounded.is_none() {
                            *unbounded = Some(v.clone());
                        }
                    }
                }
            }
            StreamAggState::Last { unbounded, bounded } => {
                if let Some(min_s) = min_valid_seq {
                    while bounded.front().is_some_and(|(s, _)| *s < min_s) {
                        bounded.pop_front();
                    }
                }
                if !excluded {
                    if let Some(v) = val_opt.filter(|v| is_non_empty_json_value(v)) {
                        if win_cap.is_some() {
                            bounded.push_back((seq, v.clone()));
                        } else {
                            *unbounded = Some(v.clone());
                        }
                    }
                }
            }
            StreamAggState::Earliest {
                timestamp_only,
                unbounded_ts,
                unbounded_val,
                bounded,
            } => {
                if let Some(min_s) = min_valid_seq {
                    while bounded.front().is_some_and(|(s, _, _)| *s < min_s) {
                        bounded.pop_front();
                    }
                }
                if !excluded {
                    if *timestamp_only {
                        if let Some(t) = ts_ms {
                            if win_cap.is_some() {
                                // Monotonic deque on timestamp `t`: keep first seen on ties (`bt > t`).
                                while bounded.back().is_some_and(|&(_, bt, _)| bt > t) {
                                    bounded.pop_back();
                                }
                                bounded.push_back((seq, t, None));
                            } else if unbounded_ts.is_none_or(|cur| t < cur) {
                                *unbounded_ts = Some(t);
                            }
                        }
                    } else if let Some(v) = val_opt.filter(|v| is_non_empty_json_value(v)) {
                        let t = ts_ms.unwrap_or(i64::MAX);
                        if win_cap.is_some() {
                            while bounded.back().is_some_and(|&(_, bt, _)| bt > t) {
                                bounded.pop_back();
                            }
                            bounded.push_back((seq, t, Some(v.clone())));
                        } else if unbounded_ts.is_none_or(|cur| t < cur) {
                            *unbounded_ts = Some(t);
                            *unbounded_val = Some(v.clone());
                        }
                    }
                }
            }
            StreamAggState::Latest {
                timestamp_only,
                unbounded_ts,
                unbounded_val,
                bounded,
            } => {
                if let Some(min_s) = min_valid_seq {
                    while bounded.front().is_some_and(|(s, _, _)| *s < min_s) {
                        bounded.pop_front();
                    }
                }
                if !excluded {
                    if *timestamp_only {
                        if let Some(t) = ts_ms {
                            if win_cap.is_some() {
                                // Monotonic deque on timestamp `t`: keep last seen on ties (`bt <= t`).
                                while bounded.back().is_some_and(|&(_, bt, _)| bt <= t) {
                                    bounded.pop_back();
                                }
                                bounded.push_back((seq, t, None));
                            } else if unbounded_ts.is_none_or(|cur| t >= cur) {
                                *unbounded_ts = Some(t);
                            }
                        }
                    } else if let Some(v) = val_opt.filter(|v| is_non_empty_json_value(v)) {
                        let t = ts_ms.unwrap_or(i64::MIN);
                        if win_cap.is_some() {
                            while bounded.back().is_some_and(|&(_, bt, _)| bt <= t) {
                                bounded.pop_back();
                            }
                            bounded.push_back((seq, t, Some(v.clone())));
                        } else if unbounded_ts.is_none_or(|cur| t >= cur) {
                            *unbounded_ts = Some(t);
                            *unbounded_val = Some(v.clone());
                        }
                    }
                }
            }
            StreamAggState::Dc { seen, counts, ring } => {
                let s_opt = if excluded {
                    None
                } else {
                    val_opt
                        .filter(|v| is_non_empty_json_value(v))
                        .map(json_to_raw_string)
                        .filter(|s| !s.is_empty())
                };
                if let Some(w) = win_cap {
                    if ring.len() == w {
                        if let Some(Some(old)) = ring.pop_front() {
                            if let Some(cnt) = counts.get_mut(&old) {
                                if *cnt <= 1 {
                                    counts.remove(&old);
                                } else {
                                    *cnt -= 1;
                                }
                            }
                        }
                    }
                    if let Some(ref s) = s_opt {
                        *counts.entry(s.clone()).or_insert(0) += 1;
                    }
                    ring.push_back(s_opt);
                } else if let Some(s) = s_opt {
                    seen.insert(s);
                }
            }
            StreamAggState::Values {
                max_items,
                max_cell_bytes,
                uniq,
                cell_bytes,
                cached,
                counts,
                ring,
            } => {
                let s_opt = if excluded {
                    None
                } else {
                    val_opt
                        .filter(|v| is_non_empty_json_value(v))
                        .map(json_to_raw_string)
                        .filter(|s| !s.is_empty())
                };
                if let Some(w) = win_cap {
                    // Truncate individual strings > max_cell_bytes so the ring never buffers huge blobs.
                    let bounded_s = s_opt.map(|s| {
                        if s.len() > *max_cell_bytes {
                            truncate_utf8_bytes(&s, *max_cell_bytes).to_string()
                        } else {
                            s
                        }
                    });
                    if ring.len() == w {
                        if let Some(Some(old)) = ring.pop_front() {
                            if let Some(cnt) = counts.get_mut(&old) {
                                if *cnt <= 1 {
                                    counts.remove(&old);
                                } else {
                                    *cnt -= 1;
                                }
                            }
                        }
                    }
                    if let Some(ref s) = bounded_s {
                        *counts.entry(s.clone()).or_insert(0) += 1;
                    }
                    ring.push_back(bounded_s);
                } else if let Some(s) = s_opt {
                    if uniq.len() < *max_items && !uniq.contains(&s) {
                        let candidate = if uniq.is_empty() && s.len() > *max_cell_bytes {
                            Some(truncate_utf8_bytes(&s, *max_cell_bytes).to_string())
                        } else {
                            let sep = if uniq.is_empty() { 0 } else { 2 };
                            if cell_bytes.saturating_add(sep).saturating_add(s.len())
                                <= *max_cell_bytes
                            {
                                Some(s)
                            } else {
                                None
                            }
                        };
                        if let Some(item) = candidate {
                            let sep = if uniq.is_empty() { 0 } else { 2 };
                            *cell_bytes = cell_bytes.saturating_add(sep).saturating_add(item.len());
                            uniq.insert(item);
                            cached.clear();
                            for (i, u) in uniq.iter().enumerate() {
                                if i > 0 {
                                    cached.push_str(", ");
                                }
                                cached.push_str(u);
                            }
                        }
                    }
                }
            }
            StreamAggState::List {
                max_items,
                max_cell_bytes,
                count,
                joined,
                ring,
            } => {
                let s_opt = if excluded {
                    None
                } else {
                    val_opt
                        .filter(|v| is_non_empty_json_value(v))
                        .map(json_to_raw_string)
                        .filter(|s| !s.is_empty())
                };
                if let Some(w) = win_cap {
                    let bounded_s = s_opt.map(|s| {
                        if s.len() > *max_cell_bytes {
                            truncate_utf8_bytes(&s, *max_cell_bytes).to_string()
                        } else {
                            s
                        }
                    });
                    if ring.len() == w {
                        let _ = ring.pop_front();
                    }
                    ring.push_back(bounded_s);
                } else if let Some(s) = s_opt {
                    if *count < *max_items {
                        let sep = if joined.is_empty() { 0 } else { 2 };
                        if joined.is_empty() && s.len() > *max_cell_bytes {
                            joined.push_str(truncate_utf8_bytes(&s, *max_cell_bytes));
                            *count = *max_items;
                        } else if joined.len().saturating_add(sep).saturating_add(s.len())
                            <= *max_cell_bytes
                        {
                            if sep > 0 {
                                joined.push_str(", ");
                            }
                            joined.push_str(&s);
                            *count += 1;
                        } else {
                            *count = *max_items;
                        }
                    }
                }
            }
            StreamAggState::Variance {
                n,
                mean,
                m2,
                ring,
                offset,
                sum_d,
                sum_d2,
                evictions,
                ..
            } => {
                let x = if excluded {
                    None
                } else {
                    val_opt.and_then(json_to_f64)
                };
                if let Some(w) = win_cap {
                    if ring.len() == w {
                        if let Some(Some(old)) = ring.pop_front() {
                            if let Some(off) = *offset {
                                let d = old - off;
                                *sum_d -= d;
                                *sum_d2 -= d * d;
                            }
                            *n = n.saturating_sub(1);
                            *evictions += 1;
                        }
                    }
                    ring.push_back(x);
                    if let Some(v) = x {
                        let off = *offset.get_or_insert(v);
                        let d = v - off;
                        *sum_d += d;
                        *sum_d2 += d * d;
                        *n += 1;
                    }
                    if *n == 0 {
                        *offset = None;
                        *sum_d = 0.0;
                        *sum_d2 = 0.0;
                        *evictions = 0;
                    } else if *evictions >= w.max(1024) {
                        let first = ring.iter().flatten().next().copied();
                        *offset = first;
                        *sum_d = 0.0;
                        *sum_d2 = 0.0;
                        if let Some(off) = first {
                            for &v in ring.iter().flatten() {
                                let d = v - off;
                                *sum_d += d;
                                *sum_d2 += d * d;
                            }
                        }
                        *evictions = 0;
                    }
                } else if let Some(v) = x {
                    // Online Welford population variance (`m2 / n`).
                    *n += 1;
                    let delta = v - *mean;
                    *mean += delta / (*n as f64);
                    let delta2 = v - *mean;
                    *m2 += delta * delta2;
                }
            }
            StreamAggState::Mode {
                counts,
                best_key,
                best_count,
                ring,
            } => {
                let item = if excluded {
                    None
                } else {
                    val_opt
                        .filter(|v| is_non_empty_json_value(v))
                        .map(|v| (json_to_raw_string(v), v.clone()))
                };
                if let Some(w) = win_cap {
                    if ring.len() == w {
                        if let Some(Some(old_k)) = ring.pop_front() {
                            if let Some(entry) = counts.get_mut(&old_k) {
                                if entry.0 <= 1 {
                                    counts.remove(&old_k);
                                } else {
                                    entry.0 -= 1;
                                }
                            }
                        }
                    }
                    if let Some((k, v)) = item {
                        let entry = counts.entry(k.clone()).or_insert((0, v));
                        entry.0 += 1;
                        ring.push_back(Some(k));
                    } else {
                        ring.push_back(None);
                    }
                } else if let Some((k, v)) = item {
                    let entry = counts.entry(k.clone()).or_insert((0, v));
                    entry.0 += 1;
                    let c = entry.0;
                    let take = c > *best_count
                        || (c == *best_count
                            && best_key.as_ref().is_none_or(|bk| k < *bk));
                    if take {
                        *best_count = c;
                        *best_key = Some(k);
                    }
                }
            }
            StreamAggState::Percentile { sorted, ring, .. } => {
                let x = if excluded {
                    None
                } else {
                    val_opt.and_then(json_to_f64)
                };
                if let Some(w) = win_cap {
                    if ring.len() == w {
                        if let Some(Some(old)) = ring.pop_front() {
                            sorted.remove(old);
                        }
                    }
                    ring.push_back(x);
                }
                if let Some(v) = x {
                    sorted.insert(v);
                }
            }
        }
    }

    fn value(&self) -> Value {
        if self.window_rows == 0 {
            return empty_window_value(&self.func);
        }
        match &self.state {
            StreamAggState::Count { n, .. } => json!(*n),
            StreamAggState::Sum {
                sum,
                n,
                unit_match,
                ..
            } => {
                if *n > 0 {
                    f64_to_json(*sum)
                } else if *unit_match {
                    json!(0.0)
                } else {
                    Value::Null
                }
            }
            StreamAggState::Avg { sum, n, .. } => {
                if *n > 0 {
                    f64_to_json(*sum / *n as f64)
                } else {
                    Value::Null
                }
            }
            StreamAggState::MinMax {
                is_max,
                num_deque,
                non_num_deque,
                num_count,
                non_empty_count,
                ..
            } => {
                if *num_count > 0 && *num_count == *non_empty_count {
                    num_deque
                        .front()
                        .map(|&(_, v)| f64_to_json(v))
                        .unwrap_or(Value::Null)
                } else {
                    let num_cand = num_deque.front().map(|&(_, v)| f64_to_json(v));
                    let non_num_cand = non_num_deque.front().map(|(_, v)| v.clone());
                    match (num_cand, non_num_cand) {
                        (Some(n), Some(s)) => {
                            let ord = cmp_json_values(&n, &s);
                            let take_num = if *is_max { ord.is_ge() } else { ord.is_le() };
                            if take_num { n } else { s }
                        }
                        (Some(n), None) => n,
                        (None, Some(s)) => s,
                        (None, None) => Value::Null,
                    }
                }
            }
            StreamAggState::Range {
                min_deque,
                max_deque,
                num_count,
                ..
            } => {
                if *num_count == 0 {
                    Value::Null
                } else if let (Some(&(_, lo)), Some(&(_, hi))) =
                    (min_deque.front(), max_deque.front())
                {
                    f64_to_json(hi - lo)
                } else {
                    Value::Null
                }
            }
            StreamAggState::First { unbounded, bounded } => {
                if self.window_cap.is_some() {
                    bounded
                        .front()
                        .map(|(_, v)| v.clone())
                        .unwrap_or(Value::Null)
                } else {
                    unbounded.clone().unwrap_or(Value::Null)
                }
            }
            StreamAggState::Last { unbounded, bounded } => {
                if self.window_cap.is_some() {
                    bounded
                        .back()
                        .map(|(_, v)| v.clone())
                        .unwrap_or(Value::Null)
                } else {
                    unbounded.clone().unwrap_or(Value::Null)
                }
            }
            StreamAggState::Earliest {
                timestamp_only,
                unbounded_ts,
                unbounded_val,
                bounded,
            } => {
                if self.window_cap.is_some() {
                    if *timestamp_only {
                        bounded
                            .front()
                            .map(|&(_, ms, _)| Value::String(format_epoch_ms_rfc3339(ms)))
                            .unwrap_or(Value::Null)
                    } else {
                        bounded
                            .front()
                            .and_then(|(_, _, v)| v.clone())
                            .unwrap_or(Value::Null)
                    }
                } else if *timestamp_only {
                    unbounded_ts
                        .map(|ms| Value::String(format_epoch_ms_rfc3339(ms)))
                        .unwrap_or(Value::Null)
                } else {
                    unbounded_val.clone().unwrap_or(Value::Null)
                }
            }
            StreamAggState::Latest {
                timestamp_only,
                unbounded_ts,
                unbounded_val,
                bounded,
            } => {
                if self.window_cap.is_some() {
                    if *timestamp_only {
                        bounded
                            .front()
                            .map(|&(_, ms, _)| Value::String(format_epoch_ms_rfc3339(ms)))
                            .unwrap_or(Value::Null)
                    } else {
                        bounded
                            .front()
                            .and_then(|(_, _, v)| v.clone())
                            .unwrap_or(Value::Null)
                    }
                } else if *timestamp_only {
                    unbounded_ts
                        .map(|ms| Value::String(format_epoch_ms_rfc3339(ms)))
                        .unwrap_or(Value::Null)
                } else {
                    unbounded_val.clone().unwrap_or(Value::Null)
                }
            }
            StreamAggState::Dc { seen, counts, .. } => {
                if self.window_cap.is_some() {
                    json!(counts.len())
                } else {
                    json!(seen.len())
                }
            }
            StreamAggState::Values {
                max_items,
                max_cell_bytes,
                cached,
                counts,
                ..
            } => {
                if self.window_cap.is_some() {
                    Value::String(format_bounded_values_btree(
                        counts,
                        *max_items,
                        *max_cell_bytes,
                    ))
                } else {
                    Value::String(cached.clone())
                }
            }
            StreamAggState::List {
                max_items,
                max_cell_bytes,
                joined,
                ring,
                ..
            } => {
                if self.window_cap.is_some() {
                    Value::String(format_bounded_list_ring(ring, *max_items, *max_cell_bytes))
                } else {
                    Value::String(joined.clone())
                }
            }
            StreamAggState::Variance {
                is_stdev,
                n,
                m2,
                sum_d,
                sum_d2,
                ..
            } => {
                if *n == 0 {
                    return Value::Null;
                }
                let nf = *n as f64;
                let var = if self.window_cap.is_some() {
                    let mean_d = *sum_d / nf;
                    ((*sum_d2 / nf) - mean_d * mean_d).max(0.0)
                } else {
                    (*m2 / nf).max(0.0)
                };
                if *is_stdev {
                    json!(var.sqrt())
                } else {
                    json!(var)
                }
            }
            StreamAggState::Mode {
                counts, best_key, ..
            } => {
                if self.window_cap.is_some() {
                    counts
                        .iter()
                        .max_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| b.0.cmp(a.0)))
                        .map(|(_, (_, v))| v.clone())
                        .unwrap_or(Value::Null)
                } else {
                    best_key
                        .as_ref()
                        .and_then(|k| counts.get(k).map(|(_, v)| v.clone()))
                        .unwrap_or(Value::Null)
                }
            }
            StreamAggState::Percentile { p, sorted, .. } => sorted
                .percentile(*p)
                .map(f64_to_json)
                .unwrap_or(Value::Null),
        }
    }
}

fn streamstats_output_alias(agg: &Aggregation) -> String {
    if let Some(ref alias) = agg.alias {
        return alias.clone();
    }
    let func_name = agg.func.as_str();
    match &agg.field {
        Some(f) => format!("{func_name}_{f}"),
        None => func_name.to_string(),
    }
}

fn empty_window_value(func: &CoreAggFunc) -> Value {
    match func {
        CoreAggFunc::Count | CoreAggFunc::Dc | CoreAggFunc::EstDc => json!(0),
        CoreAggFunc::Values | CoreAggFunc::List => Value::String(String::new()),
        _ => Value::Null,
    }
}

// ============================================================================
// Stage 2: `rex` (ReDoS-guarded, named groups, max_match, mode=sed)
// ============================================================================

pub(crate) fn validate_rex_pattern_safety(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("`rex` pattern cannot be empty".to_string());
    }
    if pattern.len() > MAX_REX_PATTERN_LEN {
        return Err(format!(
            "`rex` pattern length ({}) exceeds maximum safety limit ({MAX_REX_PATTERN_LEN})",
            pattern.len()
        ));
    }
    // Reject pathological bounded quantifiers like `{100000}` that blow up NFA compilation size.
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'{' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'}' {
                j += 1;
            }
            if j < bytes.len() {
                let inner = &pattern[start..j];
                for part in inner.split(',') {
                    let trimmed = part.trim();
                    if let Ok(n) = trimmed.parse::<usize>() {
                        if n > 1_000 {
                            return Err(format!(
                                "`rex` quantifier `{{{inner}}}` exceeds safety limit of 1000"
                            ));
                        }
                    }
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

pub(super) fn extract_named_capture_groups(pattern: &str) -> Vec<String> {
    let mut names = Vec::new();
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0usize;
    let mut in_class = false;
    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == '[' && !in_class {
            in_class = true;
            i += 1;
            continue;
        }
        if chars[i] == ']' && in_class {
            in_class = false;
            i += 1;
            continue;
        }
        if !in_class && chars[i] == '(' && chars.get(i + 1) == Some(&'?') {
            let start = if chars.get(i + 2) == Some(&'P') && chars.get(i + 3) == Some(&'<') {
                Some(i + 4)
            } else if chars.get(i + 2) == Some(&'<')
                && !matches!(chars.get(i + 3), Some('=' | '!'))
            {
                Some(i + 3)
            } else {
                None
            };
            if let Some(mut j) = start {
                let mut name = String::new();
                while j < chars.len() && chars[j] != '>' {
                    name.push(chars[j]);
                    j += 1;
                }
                if j < chars.len() && chars[j] == '>' && !name.is_empty() && !names.contains(&name)
                {
                    names.push(name);
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    names
}

fn apply_rex_stage(
    rows: Vec<Value>,
    field: Option<&str>,
    pattern: &str,
    mode: &RexMode,
    max_match: Option<usize>,
) -> Result<Vec<Value>, String> {
    validate_rex_pattern_safety(pattern)?;
    if let RexMode::Sed {
        pattern: sed_pat, ..
    } = mode
    {
        validate_rex_pattern_safety(sed_pat)?;
    }

    let group_names = extract_named_capture_groups(pattern);

    // Validate pattern compiles cleanly even when `rows` is empty.
    let probe_cmd = Command::Rex {
        field: field.map(str::to_string),
        pattern: pattern.to_string(),
        mode: mode.clone(),
    };
    let _ = apply_post_prevalence_commands(Vec::new(), std::slice::from_ref(&probe_cmd))
        .map_err(|e| e.to_string())?;

    if rows.is_empty() {
        return Ok(rows);
    }

    // Resolve `field` row-awarely after checking rows: derived top-level keys created by
    // upstream `eval`/`spath`/`lookup` stay unprefixed, while bare vendor keys still fall
    // back to `unmapped.<field>` when absent at top level.
    let empty_created = HashSet::new();
    let resolved_field = field.map(|f| normalize_post_field_name_for_rows(f, &rows, &empty_created));
    let exec_cmd = Command::Rex {
        field: resolved_field.clone(),
        pattern: pattern.to_string(),
        mode: mode.clone(),
    };

    // Standard single-match extract, unnamed extract, or sed mode -> direct linear-time
    // `regex::Regex` execution via `nanosiem-core`'s post-processor.
    let wants_multi_match = matches!(mode, RexMode::Extract)
        && !group_names.is_empty()
        && matches!(max_match, Some(0) | Some(2..));

    if !wants_multi_match {
        let pp = apply_post_prevalence_commands(rows, &[exec_cmd]).map_err(|e| e.to_string())?;
        return Ok(pp.results);
    }

    // Multi-match named capture extraction (`max_match=0` or `max_match=N > 1`):
    // Hoist regex execution OUT of the per-row loop by batching ALL still-active rows per match
    // round (`0..max_iters`) into a single `apply_post_prevalence_commands` call (compiles the
    // regex at most `max_actual_matches + 1` times per stage instead of `rows * 64` = millions!).
    let max_iters = match max_match {
        Some(0) => MAX_REX_MULTI_MATCHES,
        Some(n) => n.min(MAX_REX_MULTI_MATCHES),
        None => 1,
    };
    let wrapped_pattern = format!("(?P<__nano_rex_full>{pattern})");
    let step_cmd = Command::Rex {
        field: Some("__nano_rex_src".to_string()),
        pattern: wrapped_pattern,
        mode: RexMode::Extract,
    };
    let src_field = resolved_field.as_deref().unwrap_or("message");

    struct ActiveRowState {
        row_idx: usize,
        text: String,
        cursor: usize,
        per_group: Vec<Vec<Value>>,
    }

    let mut out = rows;
    let mut active: Vec<ActiveRowState> = Vec::with_capacity(out.len());
    for (row_idx, row) in out.iter().enumerate() {
        if row.is_object() {
            if let Some(val) = resolve_row_field(row, src_field) {
                let text = match val.as_ref() {
                    Value::String(s) => s.clone(),
                    other if is_non_empty_json_value(other) => json_to_raw_string(other),
                    _ => String::new(),
                };
                if !text.is_empty() {
                    active.push(ActiveRowState {
                        row_idx,
                        text,
                        cursor: 0,
                        per_group: vec![Vec::new(); group_names.len()],
                    });
                }
            }
        }
    }

    let mut finished: Vec<ActiveRowState> = Vec::with_capacity(active.len());
    let mut extracted_stage_bytes = 0usize;
    for _ in 0..max_iters {
        check_post_pipe_cancelled()?;
        if active.is_empty() {
            break;
        }
        // Build ONE batched Vec<Value> across all active rows for this match depth so
        // `apply_post_prevalence_commands` compiles the regex ONCE for the entire wave!
        let batch_probe: Vec<Value> = active
            .iter()
            .map(|st| {
                let slice = st.text.get(st.cursor..).unwrap_or("");
                json!({ "__nano_rex_src": slice })
            })
            .collect();
        let pp = apply_post_prevalence_commands(batch_probe, std::slice::from_ref(&step_cmd))
            .map_err(|e| e.to_string())?;

        let mut next_active = Vec::with_capacity(active.len());
        for (mut st, matched_row) in active.into_iter().zip(pp.results.into_iter()) {
            let full_match = matched_row
                .get("__nano_rex_full")
                .and_then(Value::as_str)
                .unwrap_or("");
            if full_match.is_empty() {
                finished.push(st);
                continue;
            }
            for (g_idx, name) in group_names.iter().enumerate() {
                let cap = matched_row
                    .get(name.as_str())
                    .and_then(Value::as_str)
                    .unwrap_or("");
                extracted_stage_bytes =
                    extracted_stage_bytes.saturating_add(cap.len().saturating_add(56));
                if extracted_stage_bytes > MAX_POST_STAGE_RESIDENT_BYTES {
                    return Err(format!(
                        "`rex` multi-match output exceeded stage memory budget of {} bytes",
                        MAX_POST_STAGE_RESIDENT_BYTES
                    ));
                }
                st.per_group[g_idx].push(Value::String(cap.to_string()));
            }
            let slice = st.text.get(st.cursor..).unwrap_or("");
            let Some(rel_pos) = slice.find(full_match) else {
                finished.push(st);
                continue;
            };
            let advance = rel_pos + full_match.len();
            if advance == 0 {
                // Advance one UTF-8 scalar to prevent infinite loop on zero-width match.
                let next_char_len = slice.chars().next().map_or(1, char::len_utf8);
                st.cursor = st.cursor.saturating_add(next_char_len);
            } else {
                st.cursor = st.cursor.saturating_add(advance);
            }
            if st.cursor <= st.text.len() {
                next_active.push(st);
            } else {
                finished.push(st);
            }
        }
        active = next_active;
    }
    finished.extend(active);

    for st in finished {
        if let Some(obj) = out[st.row_idx].as_object_mut() {
            for (name, matches) in group_names.iter().zip(st.per_group.into_iter()) {
                let val = match matches.len() {
                    0 => Value::String(String::new()),
                    1 => matches.into_iter().next().unwrap(),
                    _ => Value::Array(matches),
                };
                obj.insert(name.clone(), val);
            }
        }
    }

    Ok(out)
}

// ============================================================================
// Stage 3: `spath`
// ============================================================================

fn apply_spath_stage(
    rows: Vec<Value>,
    input: Option<&str>,
    output: Option<&str>,
    path: Option<&str>,
) -> Result<Vec<Value>, String> {
    apply_spath_stage_with_budget(rows, input, output, path, MAX_POST_STAGE_RESIDENT_BYTES)
}

fn apply_spath_stage_with_budget(
    rows: Vec<Value>,
    input: Option<&str>,
    output: Option<&str>,
    path: Option<&str>,
    max_resident_bytes: usize,
) -> Result<Vec<Value>, String> {
    let mut out = Vec::with_capacity(rows.len());
    let mut resident_bytes = 0usize;

    for (idx, mut row) in rows.into_iter().enumerate() {
        if idx % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        // Pass raw `input` to `resolve_row_field`, which checks top-level derived keys first
        // before descending into JSON-encoded strings and `unmapped.*` fallbacks.
        let parsed_doc: Option<Value> = if let Some(field) = input {
            resolve_row_field(&row, field).and_then(|v| parse_json_or_clone(v.as_ref()))
        } else {
            // Default SPL/OCSF fallback chain: `raw_data` -> `event` -> `message` -> `unmapped` -> row itself.
            ["raw_data", "event", "message", "unmapped"]
                .iter()
                .find_map(|f| resolve_row_field(&row, f).and_then(|v| parse_json_or_clone(v.as_ref())))
                .or_else(|| Some(row.clone()))
        };

        if let (Some(doc), Some(obj)) = (parsed_doc, row.as_object_mut()) {
            match path {
                Some(p) => {
                    let extracted = navigate_spath(&doc, p).unwrap_or(Value::Null);
                    let target = output.unwrap_or(p);
                    obj.insert(target.to_string(), extracted);
                }
                None => {
                    if let Some(out_key) = output {
                        obj.insert(out_key.to_string(), doc);
                    } else if let Value::Object(map) = doc {
                        for (k, v) in map {
                            obj.insert(k, v);
                        }
                    }
                }
            }
        }

        let row_bytes = estimate_json_value_bytes(&row);
        resident_bytes = resident_bytes.saturating_add(row_bytes);
        if resident_bytes > max_resident_bytes {
            return Err(format!(
                "`spath` resident memory ({resident_bytes} bytes) exceeded safety budget of {max_resident_bytes} bytes; project fewer fields or specify an explicit `path=`"
            ));
        }
        out.push(row);
    }

    Ok(out)
}

fn parse_json_or_clone(v: &Value) -> Option<Value> {
    match v {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                serde_json::from_str::<Value>(trimmed).ok()
            } else {
                None
            }
        }
        Value::Object(_) | Value::Array(_) => Some(v.clone()),
        _ => None,
    }
}

/// Navigate a dotted/bracketed JSON path (`a.b.c`, `items[0].name`, `items.0.name`, `items{}.name`).
fn navigate_spath(doc: &Value, path: &str) -> Option<Value> {
    let segments = split_spath_segments(path);
    navigate_spath_segments(doc, &segments)
}

#[derive(Debug, Clone)]
enum SpathSeg {
    Key(String),
    Index(usize),
    Wildcard,
}

fn split_spath_segments(path: &str) -> Vec<SpathSeg> {
    let mut segs = Vec::new();
    for raw in path.split('.') {
        let part = raw.trim();
        if part.is_empty() {
            continue;
        }
        // Handle `items[0]`, `items{}`, `items{0}`, or bare `0`.
        if let Some((prefix, rest)) = part.split_once('{') {
            if !prefix.is_empty() {
                segs.push(SpathSeg::Key(prefix.to_string()));
            }
            let idx_str = rest.trim_end_matches('}').trim();
            if idx_str.is_empty() {
                segs.push(SpathSeg::Wildcard);
            } else if let Ok(idx) = idx_str.parse::<usize>() {
                segs.push(SpathSeg::Index(idx));
            }
        } else if let Some((prefix, rest)) = part.split_once('[') {
            if !prefix.is_empty() {
                segs.push(SpathSeg::Key(prefix.to_string()));
            }
            let idx_str = rest.trim_end_matches(']').trim();
            if idx_str.is_empty() || idx_str == "*" {
                segs.push(SpathSeg::Wildcard);
            } else if let Ok(idx) = idx_str.parse::<usize>() {
                segs.push(SpathSeg::Index(idx));
            }
        } else if let Ok(idx) = part.parse::<usize>() {
            segs.push(SpathSeg::Index(idx));
        } else {
            segs.push(SpathSeg::Key(part.to_string()));
        }
    }
    segs
}

fn navigate_spath_segments(cur: &Value, segs: &[SpathSeg]) -> Option<Value> {
    let Some((first, rest)) = segs.split_first() else {
        return Some(cur.clone());
    };
    match first {
        SpathSeg::Key(k) => {
            if let Value::Object(map) = cur {
                if let Some(child) = map.get(k) {
                    return navigate_spath_segments(child, rest);
                }
                // Also support flat dotted keys stored directly in an object (e.g. `user.name`).
                let remaining_dotted = std::iter::once(k.as_str())
                    .chain(rest.iter().filter_map(|s| match s {
                        SpathSeg::Key(sk) => Some(sk.as_str()),
                        _ => None,
                    }))
                    .collect::<Vec<_>>()
                    .join(".");
                if let Some(flat) = map.get(&remaining_dotted) {
                    return Some(flat.clone());
                }
                None
            } else if let Value::Array(arr) = cur {
                let collected: Vec<Value> = arr
                    .iter()
                    .filter_map(|el| navigate_spath_segments(el, segs))
                    .collect();
                (!collected.is_empty()).then_some(Value::Array(collected))
            } else {
                None
            }
        }
        SpathSeg::Index(idx) => {
            if let Value::Array(arr) = cur {
                arr.get(*idx)
                    .and_then(|el| navigate_spath_segments(el, rest))
            } else if let Value::Object(map) = cur {
                map.get(&idx.to_string())
                    .and_then(|el| navigate_spath_segments(el, rest))
            } else {
                None
            }
        }
        SpathSeg::Wildcard => {
            if let Value::Array(arr) = cur {
                let collected: Vec<Value> = arr
                    .iter()
                    .filter_map(|el| navigate_spath_segments(el, rest))
                    .collect();
                Some(Value::Array(collected))
            } else {
                navigate_spath_segments(cur, rest)
            }
        }
    }
}

// ============================================================================
// Stage 4: `mvexpand`
// ============================================================================

/// Remove a top-level or nested dotted field from `row` and return its previous value if present.
fn remove_row_field(row: &mut Value, field: &str) -> Option<Value> {
    let obj = row.as_object_mut()?;
    if let Some(removed) = obj.remove(field) {
        return Some(removed);
    }
    if !field.contains('.') {
        return None;
    }
    let parts: Vec<&str> = field.split('.').collect();
    let (last, parents) = parts.split_last()?;
    let mut cur = obj;
    for part in parents {
        cur = cur.get_mut(*part)?.as_object_mut()?;
    }
    cur.remove(*last)
}

/// Return `Some(count)` when `trailing_stages` reaches `| head <count>` across strictly 1:1,
/// order-preserving, non-filtering stages so `mvexpand` stops as soon as `count` expanded rows
/// are produced instead of expanding tens of thousands of discarded rows and blowing memory.
fn downstream_mvexpand_head_limit(trailing_stages: &[PostPipeStage]) -> Option<usize> {
    for st in trailing_stages {
        match st {
            PostPipeStage::Command(Command::Head { count }) => return Some(*count),
            PostPipeStage::Rex { .. }
            | PostPipeStage::Command(
                Command::Rex { .. }
                | Command::Spath { .. }
                | Command::Fillnull { .. }
                | Command::Eval { .. }
                | Command::Rename { .. }
                | Command::Table { .. }
                | Command::Fields { .. }
                | Command::Bin { .. },
            ) => continue,
            _ => return None,
        }
    }
    None
}

fn apply_mvexpand_stage_with_head(
    rows: Vec<Value>,
    field: &str,
    limit: Option<usize>,
    max_total_rows: usize,
    downstream_head: Option<usize>,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    apply_mvexpand_stage_with_budget_and_head(
        rows,
        field,
        limit,
        max_total_rows,
        MAX_POST_STAGE_RESIDENT_BYTES,
        downstream_head,
        warnings,
    )
}

#[cfg(test)]
fn apply_mvexpand_stage_with_budget(
    rows: Vec<Value>,
    field: &str,
    limit: Option<usize>,
    max_total_rows: usize,
    max_resident_bytes: usize,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    apply_mvexpand_stage_with_budget_and_head(
        rows,
        field,
        limit,
        max_total_rows,
        max_resident_bytes,
        None,
        warnings,
    )
}

fn apply_mvexpand_stage_with_budget_and_head(
    rows: Vec<Value>,
    field: &str,
    limit: Option<usize>,
    max_total_rows: usize,
    max_resident_bytes: usize,
    downstream_head: Option<usize>,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    if downstream_head == Some(0) {
        return Ok(Vec::new());
    }
    let resolved = map_udm_to_ocsf_field(field);
    let max_total_rows = max_total_rows.max(1);
    let stopped_by_head = downstream_head.is_some_and(|h| h <= max_total_rows);
    let effective_cap = downstream_head.map_or(max_total_rows, |h| max_total_rows.min(h));
    let mut out = Vec::with_capacity(rows.len().min(effective_cap));
    let mut truncated = false;
    let mut resident_bytes = 0usize;
    let mut expanded_ops = 0usize;

    'outer: for mut row in rows {
        if out.len() >= effective_cap {
            if !stopped_by_head {
                truncated = true;
            }
            break;
        }
        // Remove `field` first and ONLY fall back to removing its mapped OCSF alias lazily
        // when `field` itself is absent — so expanding a derived `foo` never deletes an
        // unrelated `unmapped.foo` on the same row while still stripping aliased arrays
        // (`src_ip` -> `src_endpoint.ip`) before cloning sibling rows.
        let Some(val) = remove_row_field(&mut row, field).or_else(|| {
            if resolved.as_ref() != field {
                remove_row_field(&mut row, resolved.as_ref())
            } else {
                None
            }
        }) else {
            continue;
        };

        let items_opt: Option<Vec<Value>> = match val {
            Value::Null => None,
            Value::Array(arr) => Some(arr),
            Value::String(ref s) if s.trim().starts_with('[') && s.trim().ends_with(']') => {
                match serde_json::from_str::<Value>(s.trim()) {
                    Ok(Value::Array(arr)) => Some(arr),
                    _ => Some(vec![val]),
                }
            }
            Value::String(ref s) if s.contains(',') => {
                let parts: Vec<Value> = s
                    .split(',')
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                    .map(|part| Value::String(part.to_string()))
                    .collect();
                if parts.is_empty() {
                    None
                } else {
                    Some(parts)
                }
            }
            other => Some(vec![other]),
        };

        let Some(items) = items_opt else {
            continue;
        };
        if items.is_empty() {
            continue;
        }

        // Estimate stripped sibling row size ONCE per input row instead of re-walking per clone.
        let base_row_bytes = estimate_json_value_bytes(&row);
        let key_overhead = 48usize.saturating_add(field.len());
        let per_row_cap = limit.unwrap_or(effective_cap);
        for item in items.into_iter().take(per_row_cap) {
            if expanded_ops % 256 == 0 {
                check_post_pipe_cancelled()?;
            }
            expanded_ops += 1;
            if out.len() >= effective_cap {
                if !stopped_by_head {
                    truncated = true;
                }
                break 'outer;
            }
            let item_bytes = estimate_json_value_bytes(&item);
            let next_bytes = resident_bytes
                .saturating_add(base_row_bytes)
                .saturating_add(key_overhead)
                .saturating_add(item_bytes);
            if next_bytes > max_resident_bytes {
                return Err(format!(
                    "`mvexpand {field}` resident memory ({next_bytes} bytes) exceeded safety budget of {max_resident_bytes} bytes; add a stricter filter, `fields` projection, or `limit=N`"
                ));
            }
            resident_bytes = next_bytes;
            let mut cloned = row.clone();
            if let Some(obj) = cloned.as_object_mut() {
                obj.insert(field.to_string(), item);
            }
            out.push(cloned);
        }
    }

    if truncated {
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "MVEXPAND_TRUNCATED".to_string(),
            message: format!(
                "`mvexpand {field}` reached the safety cap of {max_total_rows} expanded rows; remaining values were omitted"
            ),
            suggestion: Some("Add a stricter search filter or `limit=N` to `mvexpand`".to_string()),
            impact: Some("Results beyond the mvexpand row ceiling were truncated".to_string()),
        });
    }

    Ok(out)
}

// ============================================================================
// Stage 5: Real `fillnull`
// ============================================================================

fn apply_fillnull_stage(
    rows: Vec<Value>,
    fill_value: &str,
    fields: Option<&[String]>,
) -> Vec<Value> {
    if rows.is_empty() {
        return rows;
    }

    // Collect union of all non-system columns when `fields` is omitted so sparse rows also get filled.
    let target_columns: Vec<String> = match fields {
        Some(list) => list.to_vec(),
        None => {
            let mut cols = BTreeSet::new();
            for row in &rows {
                if let Some(obj) = row.as_object() {
                    for k in obj.keys() {
                        if !is_system_metadata_key(k) {
                            cols.insert(k.clone());
                        }
                    }
                }
            }
            cols.into_iter().collect()
        }
    };

    // Determine per-column fill value: coerce purely numeric `fill_value` to JSON number when
    // the column holds numeric values (or only nulls) so numeric aggregations/comparisons stay typed.
    let parsed_num_fill: Option<Value> = fill_value
        .trim()
        .parse::<i64>()
        .ok()
        .map(Value::from)
        .or_else(|| {
            fill_value
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(f64_to_json)
        });
    let mut col_fill_values: HashMap<String, Value> = HashMap::with_capacity(target_columns.len());
    for col in &target_columns {
        let mut saw_number = false;
        let mut saw_string = false;
        for row in &rows {
            if let Some(v) = row.as_object().and_then(|o| o.get(col)) {
                match v {
                    Value::Number(_) => saw_number = true,
                    Value::String(s) if !s.is_empty() => saw_string = true,
                    _ => {}
                }
            }
        }
        let chosen = if let Some(ref num_v) = parsed_num_fill {
            if saw_number && !saw_string {
                num_v.clone()
            } else {
                Value::String(fill_value.to_string())
            }
        } else {
            Value::String(fill_value.to_string())
        };
        col_fill_values.insert(col.clone(), chosen);
    }

    rows.into_iter()
        .map(|mut row| {
            if let Some(obj) = row.as_object_mut() {
                for col in &target_columns {
                    let needs_fill = match obj.get(col) {
                        None => true,
                        Some(Value::Null) => true,
                        Some(Value::String(s)) if s.is_empty() => true,
                        _ => false,
                    };
                    if needs_fill {
                        if let Some(fv) = col_fill_values.get(col) {
                            obj.insert(col.clone(), fv.clone());
                        }
                    }
                }
            }
            row
        })
        .collect()
}

// ============================================================================
// Stage 6: `transaction`
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn apply_transaction_stage(
    rows: Vec<Value>,
    fields: &[String],
    startswith: Option<&SearchExpr>,
    endswith: Option<&SearchExpr>,
    maxspan: Option<Duration>,
    maxpause: Option<Duration>,
    maxevents: Option<usize>,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    apply_transaction_stage_with_budgets(
        rows,
        fields,
        startswith,
        endswith,
        maxspan,
        maxpause,
        maxevents,
        MAX_TRANSACTION_GROUPS,
        MAX_TRANSACTION_STAGE_BYTES,
        warnings,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_transaction_stage_with_budgets(
    rows: Vec<Value>,
    fields: &[String],
    startswith: Option<&SearchExpr>,
    endswith: Option<&SearchExpr>,
    maxspan: Option<Duration>,
    maxpause: Option<Duration>,
    maxevents: Option<usize>,
    max_groups: usize,
    max_stage_bytes: usize,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }

    let max_groups = max_groups.max(1);
    let max_stage_bytes = max_stage_bytes.max(1);

    // Pre-compute startswith / endswith boolean masks over the full batch once.
    let start_mask = match startswith {
        Some(expr) => Some(eval_condition_mask(&rows, expr)?),
        None => None,
    };
    let end_mask = match endswith {
        Some(expr) => Some(eval_condition_mask(&rows, expr)?),
        None => None,
    };

    let maxspan_ms = maxspan.map(|d| d.as_millis() as i64);
    let maxpause_ms = maxpause.map(|d| d.as_millis() as i64);
    let max_ev = maxevents.unwrap_or(1_000).max(1);

    // Group row indices by the transaction fields (bounded by `max_groups` and
    // `max_stage_bytes` so high-cardinality keys cannot OOM the worker).
    let mut groups: BTreeMap<String, (Vec<(String, Value)>, Vec<usize>)> = BTreeMap::new();
    let mut group_bytes: usize = 0;
    let mut groups_truncated = false;
    for (idx, row) in rows.iter().enumerate() {
        let mut key_parts = Vec::with_capacity(fields.len());
        for f in fields {
            let v = resolve_row_field(row, f)
                .map(|v| json_to_raw_string(v.as_ref()))
                .unwrap_or_default();
            key_parts.push(v);
        }
        let key = bound_group_key(key_parts.join("\x1f"));
        if let Some(entry) = groups.get_mut(&key) {
            entry.1.push(idx);
            continue;
        }
        if groups.len() >= max_groups {
            groups_truncated = true;
            continue;
        }
        let mut field_vals = Vec::with_capacity(fields.len());
        let mut entry_bytes = key.len().saturating_add(64);
        for f in fields {
            let v = resolve_row_field(row, f)
                .map(Cow::into_owned)
                .unwrap_or(Value::Null);
            entry_bytes = entry_bytes
                .saturating_add(f.len())
                .saturating_add(estimate_json_value_bytes(&v))
                .saturating_add(32);
            field_vals.push((f.clone(), v));
        }
        if !groups.is_empty() && group_bytes.saturating_add(entry_bytes) > max_stage_bytes {
            groups_truncated = true;
            continue;
        }
        group_bytes = group_bytes.saturating_add(entry_bytes);
        groups.insert(key, (field_vals, vec![idx]));
    }

    let mut transactions: Vec<(i64, Value)> = Vec::new();
    let mut emitted_bytes: usize = 0;
    let mut raw_events_bytes: usize = 0;
    let mut transactions_truncated = false;
    let mut raw_events_truncated = false;

    for (_k, (group_vals, mut indices)) in groups {
        if emitted_bytes >= max_stage_bytes {
            transactions_truncated = true;
            break;
        }
        // Chronological order within each group.
        indices.sort_by_key(|&i| extract_row_timestamp_ms(&rows[i]).unwrap_or(0));

        let mut active: Vec<usize> = Vec::new();
        let mut active_start_ms: i64 = 0;
        let mut active_last_ms: i64 = 0;

        let emit_txn = |bucket: &[usize],
                        start_ms: i64,
                        end_ms: i64,
                        out: &mut Vec<(i64, Value)>,
                        emitted_bytes: &mut usize,
                        raw_events_bytes: &mut usize,
                        transactions_truncated: &mut bool,
                        raw_events_truncated: &mut bool| {
            if bucket.is_empty() {
                return;
            }
            if *emitted_bytes >= max_stage_bytes {
                *transactions_truncated = true;
                return;
            }
            let mut obj = Map::new();
            let mut txn_bytes = 256usize;
            for (f, v) in &group_vals {
                txn_bytes = txn_bytes
                    .saturating_add(f.len())
                    .saturating_add(estimate_json_value_bytes(v));
                obj.insert(f.clone(), v.clone());
            }
            let duration_secs = ((end_ms - start_ms).max(0)) / 1_000;
            let start_iso = format_epoch_ms_rfc3339(start_ms);
            let end_iso = format_epoch_ms_rfc3339(end_ms);

            let mut event_ids = Vec::with_capacity(bucket.len().min(1_024));
            let mut raw_events = Vec::with_capacity(bucket.len().min(1_024));
            for &ri in bucket {
                let r = &rows[ri];
                let eid = get_row_field(r, "id")
                    .or_else(|| get_row_field(r, "_id"))
                    .or_else(|| get_row_field(r, "metadata.uid"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("event-{ri}"));
                let eid_bytes = eid.len().saturating_add(std::mem::size_of::<Value>());
                if emitted_bytes
                    .saturating_add(txn_bytes)
                    .saturating_add(eid_bytes)
                    <= max_stage_bytes
                {
                    txn_bytes = txn_bytes.saturating_add(eid_bytes);
                    event_ids.push(Value::String(eid));
                } else {
                    *raw_events_truncated = true;
                }
                if *raw_events_bytes < max_stage_bytes {
                    let msg = get_row_field(r, "message")
                        .or_else(|| get_row_field(r, "process.cmd_line"))
                        .or_else(|| get_row_field(r, "activity_name"))
                        .map(json_to_raw_string)
                        .unwrap_or_default();
                    let msg_bytes = msg.len().saturating_add(std::mem::size_of::<Value>());
                    if raw_events_bytes.saturating_add(msg_bytes) <= max_stage_bytes
                        && emitted_bytes
                            .saturating_add(txn_bytes)
                            .saturating_add(msg_bytes)
                            <= max_stage_bytes
                    {
                        *raw_events_bytes = raw_events_bytes.saturating_add(msg_bytes);
                        txn_bytes = txn_bytes.saturating_add(msg_bytes);
                        raw_events.push(Value::String(msg));
                    } else {
                        *raw_events_bytes = max_stage_bytes;
                        *raw_events_truncated = true;
                    }
                } else {
                    *raw_events_truncated = true;
                }
            }

            obj.insert("eventcount".to_string(), json!(bucket.len()));
            obj.insert("duration".to_string(), json!(duration_secs));
            obj.insert("transaction_start".to_string(), Value::String(start_iso.clone()));
            obj.insert("transaction_end".to_string(), Value::String(end_iso));
            obj.insert("timestamp".to_string(), Value::String(start_iso));
            obj.insert("event_time_ms".to_string(), json!(start_ms));
            obj.insert("_events".to_string(), Value::Array(event_ids));
            obj.insert("_raw_events".to_string(), Value::Array(raw_events));
            *emitted_bytes = emitted_bytes.saturating_add(txn_bytes);
            out.push((start_ms, Value::Object(obj)));
        };

        for &idx in &indices {
            if emitted_bytes >= max_stage_bytes {
                transactions_truncated = true;
                break;
            }
            let ts = extract_row_timestamp_ms(&rows[idx]).unwrap_or(0);
            let is_start = start_mask.as_ref().is_some_and(|m| m[idx]);
            let is_end = end_mask.as_ref().is_some_and(|m| m[idx]);

            if active.is_empty() {
                if start_mask.is_some() && !is_start {
                    continue;
                }
                active.push(idx);
                active_start_ms = ts;
                active_last_ms = ts;
                if is_end {
                    emit_txn(
                        &active,
                        active_start_ms,
                        active_last_ms,
                        &mut transactions,
                        &mut emitted_bytes,
                        &mut raw_events_bytes,
                        &mut transactions_truncated,
                        &mut raw_events_truncated,
                    );
                    active.clear();
                }
                continue;
            }

            let span_exceeded = maxspan_ms.is_some_and(|ms| ts.saturating_sub(active_start_ms) > ms);
            let pause_exceeded =
                maxpause_ms.is_some_and(|ms| ts.saturating_sub(active_last_ms) > ms);
            let count_exceeded = active.len() >= max_ev;
            let force_split = span_exceeded || pause_exceeded || count_exceeded || is_start;

            if force_split {
                if end_mask.is_none() {
                    emit_txn(
                        &active,
                        active_start_ms,
                        active_last_ms,
                        &mut transactions,
                        &mut emitted_bytes,
                        &mut raw_events_bytes,
                        &mut transactions_truncated,
                        &mut raw_events_truncated,
                    );
                }
                active.clear();
                if start_mask.is_some() && !is_start {
                    continue;
                }
                active.push(idx);
                active_start_ms = ts;
                active_last_ms = ts;
                if is_end {
                    emit_txn(
                        &active,
                        active_start_ms,
                        active_last_ms,
                        &mut transactions,
                        &mut emitted_bytes,
                        &mut raw_events_bytes,
                        &mut transactions_truncated,
                        &mut raw_events_truncated,
                    );
                    active.clear();
                }
            } else {
                active.push(idx);
                active_last_ms = ts;
                if is_end {
                    emit_txn(
                        &active,
                        active_start_ms,
                        active_last_ms,
                        &mut transactions,
                        &mut emitted_bytes,
                        &mut raw_events_bytes,
                        &mut transactions_truncated,
                        &mut raw_events_truncated,
                    );
                    active.clear();
                }
            }
        }

        if !active.is_empty() && end_mask.is_none() {
            emit_txn(
                &active,
                active_start_ms,
                active_last_ms,
                &mut transactions,
                &mut emitted_bytes,
                &mut raw_events_bytes,
                &mut transactions_truncated,
                &mut raw_events_truncated,
            );
        }
    }

    if groups_truncated || transactions_truncated || raw_events_truncated {
        let mut reasons = Vec::new();
        if groups_truncated {
            reasons.push(format!(
                "distinct groups exceeded cap ({max_groups} groups / {max_stage_bytes} bytes)"
            ));
        }
        if transactions_truncated {
            reasons.push(format!(
                "emitted transactions exceeded stage budget ({max_stage_bytes} bytes)"
            ));
        }
        if raw_events_truncated {
            reasons.push(format!(
                "`_events`/`_raw_events` payloads exceeded stage budget ({max_stage_bytes} bytes)"
            ));
        }
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "TRANSACTION_TRUNCATED".to_string(),
            message: format!("Transaction output was truncated: {}", reasons.join("; ")),
            suggestion: Some(
                "Narrow the search filter, reduce the time range, or lower `maxspan`/`maxevents`"
                    .to_string(),
            ),
            impact: Some(
                "Some transaction groups, transactions, or attached raw events were omitted"
                    .to_string(),
            ),
        });
    }

    // Order transactions newest start first (matching ClickHouse `ORDER BY transaction_start DESC`).
    transactions.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(transactions.into_iter().map(|(_, v)| v).collect())
}

// ============================================================================
// Stage 7: `sequence` & `funnel`
// ============================================================================

fn apply_sequence_stage(
    rows: Vec<Value>,
    group_by: &[String],
    maxspan: Option<Duration>,
    conditions: &[SearchExpr],
    capture_fields: &[String],
) -> Result<Vec<Value>, String> {
    if conditions.is_empty() {
        return Err("`sequence` requires at least one step condition".to_string());
    }
    if rows.is_empty() {
        return Ok(Vec::new());
    }

    let n_steps = conditions.len();
    let maxspan_ms = maxspan.map(|d| d.as_millis() as i64);

    // Pre-compute match masks for each step condition across all rows once.
    let mut step_masks: Vec<Vec<bool>> = Vec::with_capacity(n_steps);
    let mut step_fields: Vec<Vec<String>> = Vec::with_capacity(n_steps);
    for cond in conditions {
        step_masks.push(eval_condition_mask(&rows, cond)?);
        let mut fields = extract_search_expr_fields(cond);
        for cf in capture_fields {
            if !fields.iter().any(|x| x.eq_ignore_ascii_case(cf)) {
                fields.push(cf.clone());
            }
        }
        step_fields.push(fields);
    }

    let group_opt = (!group_by.is_empty()).then_some(group_by);
    let mut groups: BTreeMap<String, (Vec<(String, Value)>, Vec<usize>)> = BTreeMap::new();
    for (idx, row) in rows.iter().enumerate() {
        // Only keep rows matching at least one step.
        if !step_masks.iter().any(|m| m[idx]) {
            continue;
        }
        let key = build_group_key(row, group_opt);
        let gvals: Vec<(String, Value)> = group_by
            .iter()
            .map(|f| {
                (
                    f.clone(),
                    resolve_row_field(row, f)
                        .map(Cow::into_owned)
                        .unwrap_or(Value::Null),
                )
            })
            .collect();
        groups
            .entry(key)
            .or_insert_with(|| (gvals, Vec::new()))
            .1
            .push(idx);
    }

    let mut out: Vec<(i64, Value)> = Vec::new();
    for (_key, (group_vals, mut indices)) in groups {
        indices.sort_by_key(|&i| extract_row_timestamp_ms(&rows[i]).unwrap_or(0));

        // Find all valid greedy runs anchored at each step-0 match; track earliest valid run
        // and count distinct completing events (exact NAN-3338 semantics).
        let mut first_run: Option<Vec<usize>> = None;
        let mut completed_end_events: HashSet<usize> = HashSet::new();

        for (start_pos, &start_idx) in indices.iter().enumerate() {
            if !step_masks[0][start_idx] {
                continue;
            }
            let start_ts = extract_row_timestamp_ms(&rows[start_idx]).unwrap_or(0);
            let mut run = Vec::with_capacity(n_steps);
            run.push(start_idx);

            let mut cur_pos = start_pos + 1;
            let mut ok = true;
            for step in 1..n_steps {
                let mut matched = None;
                while cur_pos < indices.len() {
                    let cand_idx = indices[cur_pos];
                    cur_pos += 1;
                    if step_masks[step][cand_idx] {
                        matched = Some(cand_idx);
                        break;
                    }
                }
                if let Some(m_idx) = matched {
                    run.push(m_idx);
                } else {
                    ok = false;
                    break;
                }
            }

            if !ok {
                continue;
            }
            let end_idx = *run.last().unwrap();
            let end_ts = extract_row_timestamp_ms(&rows[end_idx]).unwrap_or(0);
            if maxspan_ms.is_some_and(|ms| end_ts.saturating_sub(start_ts) > ms) {
                continue;
            }
            completed_end_events.insert(end_idx);
            if first_run.is_none() {
                first_run = Some(run);
            }
        }

        let Some(run) = first_run else {
            continue;
        };

        let mut obj = Map::new();
        for (f, v) in group_vals {
            obj.insert(f, v);
        }

        let step1_ms = extract_row_timestamp_ms(&rows[run[0]]).unwrap_or(0);
        let last_ms = extract_row_timestamp_ms(&rows[*run.last().unwrap()]).unwrap_or(step1_ms);
        for (step_idx, &ri) in run.iter().enumerate() {
            let step_num = step_idx + 1;
            let r = &rows[ri];
            let ts_ms = extract_row_timestamp_ms(r).unwrap_or(0);
            obj.insert(
                format!("step{step_num}_time"),
                Value::String(format_epoch_ms_rfc3339(ts_ms)),
            );
            let eid = get_row_field(r, "id")
                .or_else(|| get_row_field(r, "_id"))
                .or_else(|| get_row_field(r, "metadata.uid"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            obj.insert(format!("step{step_num}_event_id"), Value::String(eid));
            for f in &step_fields[step_idx] {
                let sanitized = f.replace('.', "_");
                let val = resolve_row_field(r, f)
                    .map(Cow::into_owned)
                    .unwrap_or(Value::Null);
                obj.insert(format!("step{step_num}_{sanitized}"), val);
            }
        }

        obj.insert(
            "sequence_count".to_string(),
            json!(completed_end_events.len()),
        );
        if let Some(span) = maxspan {
            obj.insert("maxspan_seconds".to_string(), json!(span.as_secs()));
        }
        obj.insert(
            "sequence_duration_seconds".to_string(),
            json!((last_ms - step1_ms).max(0) / 1_000),
        );
        let step1_iso = format_epoch_ms_rfc3339(step1_ms);
        obj.insert("timestamp".to_string(), Value::String(step1_iso));
        obj.insert("event_time_ms".to_string(), json!(step1_ms));

        out.push((step1_ms, Value::Object(obj)));
    }

    out.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(out.into_iter().map(|(_, v)| v).collect())
}

fn apply_funnel_stage(
    rows: Vec<Value>,
    group_by: &[String],
    window: Duration,
    steps: &[(String, SearchExpr)],
) -> Result<Vec<Value>, String> {
    if steps.is_empty() {
        return Err("`funnel` requires at least one step".to_string());
    }
    let n_steps = steps.len();
    let window_ms = window.as_millis() as i64;

    let mut step_masks: Vec<Vec<bool>> = Vec::with_capacity(n_steps);
    for (_, cond) in steps {
        step_masks.push(eval_condition_mask(&rows, cond)?);
    }

    let group_opt = (!group_by.is_empty()).then_some(group_by);
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, row) in rows.iter().enumerate() {
        let key = build_group_key(row, group_opt);
        groups.entry(key).or_default().push(idx);
    }

    struct EntityFunnelOutcome {
        max_level: usize,
        span_s: f64,
        last_row_idx: usize,
    }

    let mut outcomes: Vec<EntityFunnelOutcome> = Vec::with_capacity(groups.len());
    for mut indices in groups.into_values() {
        indices.sort_by_key(|&i| extract_row_timestamp_ms(&rows[i]).unwrap_or(0));
        let first_ts = extract_row_timestamp_ms(&rows[indices[0]]).unwrap_or(0);
        let last_ts = extract_row_timestamp_ms(&rows[*indices.last().unwrap()]).unwrap_or(first_ts);
        let last_row_idx = *indices.last().unwrap();

        // Exact `windowFunnel(window)` DP: track best chain start timestamp for each reached level.
        let mut best_start_for_level: Vec<Option<i64>> = vec![None; n_steps + 1];
        let mut max_level = 0usize;

        for &ri in &indices {
            let ts = extract_row_timestamp_ms(&rows[ri]).unwrap_or(0);
            // Update from highest level downward so a single event can't advance multiple levels at once.
            for lvl in (1..=n_steps).rev() {
                if !step_masks[lvl - 1][ri] {
                    continue;
                }
                if lvl == 1 {
                    best_start_for_level[1] = Some(ts);
                    max_level = max_level.max(1);
                } else if let Some(prev_start) = best_start_for_level[lvl - 1] {
                    if ts.saturating_sub(prev_start) <= window_ms {
                        let replace = best_start_for_level[lvl].is_none_or(|cur| prev_start > cur);
                        if replace {
                            best_start_for_level[lvl] = Some(prev_start);
                        }
                        max_level = max_level.max(lvl);
                    }
                }
            }
        }

        outcomes.push(EntityFunnelOutcome {
            max_level,
            span_s: ((last_ts - first_ts).max(0) as f64) / 1_000.0,
            last_row_idx,
        });
    }

    // Emit exactly N rows (1..=N), matching `generate_funnel_sql` + `build_funnel_view`.
    let stage1_count = outcomes.iter().filter(|o| o.max_level >= 1).count().max(1);
    let mut out = Vec::with_capacity(n_steps);
    for (idx, (step_name, _)) in steps.iter().enumerate() {
        let level = idx + 1;
        let count = outcomes.iter().filter(|o| o.max_level >= level).count() as u64;
        let droppers: Vec<&EntityFunnelOutcome> = outcomes
            .iter()
            .filter(|o| o.max_level == level)
            .collect();
        let dropper_count = droppers.len() as u64;

        let mut idle_vals: Vec<f64> = droppers.iter().map(|d| d.span_s).collect();
        let dropper_median_idle_s = compute_percentile(&mut idle_vals, 50.0).unwrap_or(0.0);

        let mut top_attrs: Vec<Value> = Vec::new();
        let denom = dropper_count.max(1) as f64;
        for &attr_field in FUNNEL_DROPPER_FIELDS {
            let mut counts: HashMap<String, u64> = HashMap::new();
            for d in &droppers {
                let row = &rows[d.last_row_idx];
                if let Some(val_str) = extract_funnel_dropper_attr(row, attr_field) {
                    *counts.entry(val_str).or_insert(0) += 1;
                }
            }
            if counts.is_empty() {
                continue;
            }
            let mut entries: Vec<(String, u64)> = counts.into_iter().collect();
            entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            entries.truncate(5);
            for (val, cnt) in entries {
                let pct = ((cnt as f64 / denom) * 1000.0).round() / 10.0;
                top_attrs.push(json!({
                    "field": attr_field,
                    "value": val,
                    "count": cnt,
                    "pct": pct,
                }));
            }
        }

        let conversion_pct = ((count as f64 / stage1_count as f64) * 1000.0).round() / 10.0;
        out.push(json!({
            "funnel_level": level,
            "step_name": step_name,
            "count": count,
            "conversion_pct": conversion_pct,
            "dropper_count": dropper_count,
            "dropper_median_idle_s": dropper_median_idle_s,
            "dropper_top_attrs": top_attrs,
        }));
    }

    Ok(out)
}

fn extract_funnel_dropper_attr(row: &Value, canonical_field: &str) -> Option<String> {
    let candidates: &[&str] = match canonical_field {
        "process_name" => &["process.name", "actor.process.name", "process_name"],
        "src_host" => &["device.hostname", "src_endpoint.hostname", "src_host"],
        "dest_host" => &["dst_endpoint.hostname", "dest_host"],
        "dest_ip" => &["dst_endpoint.ip", "dest_ip"],
        "dest_port" => &["dst_endpoint.port", "dest_port"],
        "user" => &["actor.user.name", "user.name", "user"],
        "action" => &["activity_name", "action"],
        other => {
            return resolve_row_field(row, other)
                .map(|v| json_to_raw_string(v.as_ref()))
                .filter(|s| !s.is_empty())
        }
    };
    for &c in candidates {
        if let Some(v) = resolve_row_field(row, c) {
            let s = json_to_raw_string(v.as_ref());
            if !s.is_empty() && s != "0" {
                return Some(s);
            }
        }
    }
    None
}

// ============================================================================
// Stage 8: `anomaly` (Z-score / MAD / IQR outlier detection)
// ============================================================================

/// Tukey IQR fence outlier scoring (`[Q1 - k * IQR, Q3 + k * IQR]`).
///
/// Returns `(score, is_anomaly)` where `score` is the distance outside `[Q1, Q3]`
/// normalized by `IQR` (0.0 inside `[Q1, Q3]` or when `IQR <= 1e-12`).
pub fn compute_tukey_iqr(val: f64, q1: f64, q3: f64, threshold: f64) -> (f64, bool) {
    let iqr = (q3 - q1).max(0.0);
    if iqr <= 1e-12 {
        return (0.0, false);
    }
    let k = if threshold.is_finite() && threshold > 0.0 {
        threshold
    } else {
        1.5
    };
    let dist = if val > q3 {
        val - q3
    } else if val < q1 {
        q1 - val
    } else {
        0.0
    };
    let score = dist / iqr;
    (score, dist > k * iqr)
}

fn apply_anomaly_stage(
    rows: Vec<Value>,
    field: &str,
    by_fields: &[String],
    threshold: f64,
    method: nanosiem_core::query::AnomalyMethod,
    use_iqr: bool,
) -> Result<Vec<Value>, String> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Aggregation-first syntax: `anomaly sum(traffic.bytes_out) by src_endpoint.ip`
    let (working_rows, target_col, score_group_by): (Vec<Value>, String, Vec<String>) =
        if let Some((agg_func_str, inner_arg)) = parse_inline_agg_call(field) {
            let agg = Aggregation {
                func: agg_func_str,
                field: (!inner_arg.is_empty()).then(|| inner_arg.to_string()),
                alias: Some("_anomaly_metric".to_string()),
                condition: None,
                field_expr: None,
            };
            let gb = (!by_fields.is_empty()).then_some(by_fields);
            let (agg_rows, _, _) = apply_stats_stage(&rows, &[agg], gb)?;
            // Score across the aggregated groups (global distribution across the by_fields groups).
            (agg_rows, "_anomaly_metric".to_string(), Vec::new())
        } else {
            // Check whether `field` carries numeric values in the input rows.
            // P0 #1 / Fable P3: `_anomaly_metric` is the synthetic numeric metric column emitted
            // by pushed-down `anomaly <agg>(...) by ...`. Never fall back to categorical frequency
            // counting when an aggregated metric is non-numeric (e.g. `min(user.name)`) or all-null;
            // return `[]` cleanly to match pre-pushdown behavior 100%.
            let any_numeric = rows.iter().any(|r| {
                resolve_row_field(r, field)
                    .as_deref()
                    .and_then(json_to_f64)
                    .is_some()
            });
            if any_numeric || field == "_anomaly_metric" {
                (rows, field.to_string(), by_fields.to_vec())
            } else {
                // Categorical field: count occurrences per `(by_fields, field)` pair, keeping one
                // representative row per pair and scoring `_anomaly_count`.
                let mut pair_fields = by_fields.to_vec();
                pair_fields.push(field.to_string());
                let mut pair_counts: HashMap<String, (Value, u64)> = HashMap::new();
                for row in rows {
                    let key = build_group_key(&row, Some(&pair_fields));
                    let entry = pair_counts.entry(key).or_insert_with(|| (row, 0));
                    entry.1 += 1;
                }
                let counted: Vec<Value> = pair_counts
                    .into_values()
                    .map(|(mut r, cnt)| {
                        if let Some(obj) = r.as_object_mut() {
                            obj.insert("_anomaly_count".to_string(), json!(cnt));
                        }
                        r
                    })
                    .collect();
                (counted, "_anomaly_count".to_string(), by_fields.to_vec())
            }
        };

    // Group rows by `score_group_by` and collect numeric samples per group.
    let gb_opt = (!score_group_by.is_empty()).then_some(score_group_by.as_slice());
    let mut group_values: HashMap<String, Vec<f64>> = HashMap::new();
    for row in &working_rows {
        if let Some(v) = resolve_row_field(row, &target_col)
            .as_deref()
            .and_then(json_to_f64)
        {
            let gk = build_group_key(row, gb_opt);
            group_values.entry(gk).or_default().push(v);
        }
    }

    struct GroupStats {
        mean: f64,
        stddev: f64,
        median: f64,
        mad: f64,
        q1: f64,
        q3: f64,
        iqr: f64,
    }

    let mut stats_by_group: HashMap<String, GroupStats> = HashMap::new();
    for (gk, mut vals) in group_values {
        if vals.is_empty() {
            continue;
        }
        let n = vals.len() as f64;
        let mean = vals.iter().sum::<f64>() / n;
        let var = vals.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
        let stddev = var.sqrt();
        let median = compute_percentile(&mut vals, 50.0).unwrap_or(mean);
        let q1 = compute_percentile(&mut vals, 25.0).unwrap_or(median);
        let q3 = compute_percentile(&mut vals, 75.0).unwrap_or(median);
        let iqr = (q3 - q1).max(0.0);
        let mut abs_devs: Vec<f64> = vals.iter().map(|x| (x - median).abs()).collect();
        let mad = compute_percentile(&mut abs_devs, 50.0).unwrap_or(0.0);
        stats_by_group.insert(
            gk,
            GroupStats {
                mean,
                stddev,
                median,
                mad,
                q1,
                q3,
                iqr,
            },
        );
    }

    let mut scored: Vec<(f64, Value)> = Vec::new();
    for mut row in working_rows {
        let Some(val) = resolve_row_field(&row, &target_col)
            .as_deref()
            .and_then(json_to_f64)
        else {
            continue;
        };
        let gk = build_group_key(&row, gb_opt);
        let Some(st) = stats_by_group.get(&gk) else {
            continue;
        };

        let (score, is_anomaly) = if use_iqr {
            compute_tukey_iqr(val, st.q1, st.q3, threshold)
        } else {
            match method {
                nanosiem_core::query::AnomalyMethod::ZScore => {
                    let z = if st.stddev > 1e-12 {
                        (val - st.mean).abs() / st.stddev
                    } else {
                        0.0
                    };
                    let flag = st.stddev > 1e-12 && (val - st.mean).abs() > threshold * st.stddev;
                    (z, flag)
                }
                nanosiem_core::query::AnomalyMethod::Mad => {
                    let scaled_mad = st.mad * 1.4826;
                    if scaled_mad > 1e-12 {
                        let s = (val - st.median).abs() / scaled_mad;
                        (s, s > threshold)
                    } else if st.iqr > 1e-12 {
                        // Robust IQR fallback when MAD collapses to 0 on discrete/stepped distributions.
                        compute_tukey_iqr(val, st.q1, st.q3, 1.5)
                    } else {
                        (0.0, false)
                    }
                }
            }
        };

        if !is_anomaly {
            continue;
        }
        if let Some(obj) = row.as_object_mut() {
            if use_iqr {
                obj.insert("median_val".to_string(), json!(st.median));
                obj.insert("q1_val".to_string(), json!(st.q1));
                obj.insert("q3_val".to_string(), json!(st.q3));
                obj.insert("iqr_val".to_string(), json!(st.iqr));
            } else {
                match method {
                    nanosiem_core::query::AnomalyMethod::ZScore => {
                        obj.insert("avg_val".to_string(), json!(st.mean));
                        obj.insert("stddev_val".to_string(), json!(st.stddev));
                    }
                    nanosiem_core::query::AnomalyMethod::Mad => {
                        obj.insert("median_val".to_string(), json!(st.median));
                        obj.insert("mad_val".to_string(), json!(st.mad));
                        obj.insert("iqr_val".to_string(), json!(st.iqr));
                    }
                }
            }
            obj.insert("anomaly_score".to_string(), json!(score));
            obj.insert("is_anomaly".to_string(), json!(1));
        }
        scored.push((score, row));
    }

    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    Ok(scored.into_iter().map(|(_, r)| r).collect())
}

pub(super) fn parse_inline_agg_call(spec: &str) -> Option<(CoreAggFunc, &str)> {
    let open = spec.find('(')?;
    let close = spec.rfind(')')?;
    if close < open {
        return None;
    }
    let fn_name = spec[..open].trim().to_ascii_lowercase();
    let arg = spec[open + 1..close].trim();
    let func = match fn_name.as_str() {
        "count" => CoreAggFunc::Count,
        "sum" => CoreAggFunc::Sum,
        "avg" => CoreAggFunc::Avg,
        "min" => CoreAggFunc::Min,
        "max" => CoreAggFunc::Max,
        "dc" | "distinct_count" => CoreAggFunc::Dc,
        "median" => CoreAggFunc::Median,
        "stdev" | "stddev" => CoreAggFunc::Stdev,
        _ => return None,
    };
    Some((func, arg))
}

// ============================================================================
// Stage 9: `append` & `join` (Subsearches with Depth Limit & Inherited RBAC)
// ============================================================================

fn apply_append_stage(
    mut rows: Vec<Value>,
    subsearch: &Query,
    maxout: Option<usize>,
    ctx: &PostPipeContext<'_>,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    if ctx.subsearch_depth >= MAX_SUBSEARCH_DEPTH {
        return Err(format!(
            "`append` subsearch depth exceeds maximum allowed depth ({MAX_SUBSEARCH_DEPTH})"
        ));
    }
    let runner = ctx.subsearch_runner.ok_or_else(|| {
        "`append` subsearch execution requires a live NanoOcsfBackend runner".to_string()
    })?;
    let cap = maxout
        .unwrap_or(DEFAULT_SUBSEARCH_MAXOUT)
        .min(DEFAULT_SUBSEARCH_MAXOUT.saturating_mul(5));
    let mut sub_rows = runner(subsearch, None, ctx.subsearch_depth + 1)?;
    // Carbon-29 P1-6 / Carbon-37 P1-2: cap both individual subsearch rows and total combined
    // rows across chained `| append` stages to prevent unbounded RAM growth.
    const MAX_APPEND_COMBINED_ROWS: usize = 100_000;
    let remaining_budget = MAX_APPEND_COMBINED_ROWS.saturating_sub(rows.len());
    let effective_cap = cap.min(remaining_budget);
    if sub_rows.len() > effective_cap {
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "APPEND_SUBSEARCH_TRUNCATED".to_string(),
            message: format!(
                "`append` subsearch returned {} rows and was capped at {effective_cap}",
                sub_rows.len()
            ),
            suggestion: Some("Narrow the subsearch filter or raise `maxout`".to_string()),
            impact: Some("Additional subsearch rows beyond the append row cap were omitted".to_string()),
        });
        sub_rows.truncate(effective_cap);
    }
    rows.extend(sub_rows);
    Ok(rows)
}

#[allow(clippy::too_many_arguments)]
fn apply_join_stage(
    rows: Vec<Value>,
    join_type: JoinType,
    fields: &[String],
    subsearch: &Query,
    max_per_key: usize,
    overwrite: bool,
    maxout: Option<usize>,
    subsearch_dataset: Option<Dataset>,
    ctx: &PostPipeContext<'_>,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    apply_join_stage_with_budget(
        rows,
        join_type,
        fields,
        subsearch,
        max_per_key,
        overwrite,
        maxout,
        subsearch_dataset,
        ctx,
        MAX_POST_STAGE_RESIDENT_BYTES,
        warnings,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_join_stage_with_budget(
    rows: Vec<Value>,
    join_type: JoinType,
    fields: &[String],
    subsearch: &Query,
    max_per_key: usize,
    overwrite: bool,
    maxout: Option<usize>,
    subsearch_dataset: Option<Dataset>,
    ctx: &PostPipeContext<'_>,
    max_resident_bytes: usize,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    if fields.is_empty() {
        return Err("`join` requires at least one join key field".to_string());
    }
    if ctx.subsearch_depth >= MAX_SUBSEARCH_DEPTH {
        return Err(format!(
            "`join` subsearch depth exceeds maximum allowed depth ({MAX_SUBSEARCH_DEPTH})"
        ));
    }
    let runner = ctx.subsearch_runner.ok_or_else(|| {
        "`join` subsearch execution requires a live NanoOcsfBackend runner".to_string()
    })?;
    let cap = maxout.unwrap_or(DEFAULT_SUBSEARCH_MAXOUT);
    let mut right_rows = runner(subsearch, subsearch_dataset, ctx.subsearch_depth + 1)?;
    if right_rows.len() > cap {
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "JOIN_SUBSEARCH_TRUNCATED".to_string(),
            message: format!(
                "`join` subsearch returned {} rows and was capped at maxout={cap}",
                right_rows.len()
            ),
            suggestion: Some("Narrow or pre-aggregate the join subsearch".to_string()),
            impact: Some("Right-side rows beyond maxout were excluded from the join".to_string()),
        });
        right_rows.truncate(cap);
    }

    // Index right-side rows by canonical join key tuple and estimate right-side resident bytes.
    let mut right_index: HashMap<String, Vec<usize>> = HashMap::new();
    let mut right_row_bytes: Vec<usize> = Vec::with_capacity(right_rows.len());
    let mut right_total_bytes = 0usize;
    for (r_idx, r_row) in right_rows.iter().enumerate() {
        if r_idx % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        let rb = estimate_json_value_bytes(r_row);
        right_row_bytes.push(rb);
        right_total_bytes = right_total_bytes.saturating_add(rb);
        if right_total_bytes > max_resident_bytes {
            return Err(format!(
                "`join` right-side subsearch resident memory ({right_total_bytes} bytes) exceeded safety budget of {max_resident_bytes} bytes; reduce `maxout` or pre-aggregate the subsearch"
            ));
        }
        let Some(k) = build_join_key(r_row, fields) else {
            continue;
        };
        let bucket = right_index.entry(k).or_default();
        if max_per_key == 0 || bucket.len() < max_per_key {
            bucket.push(r_idx);
        }
    }

    let mut matched_right_indices: HashSet<usize> = HashSet::new();
    let mut out = Vec::with_capacity(rows.len());
    let mut join_output_truncated = false;
    let mut out_resident_bytes = 0usize;
    let mut join_ops = 0usize;

    for left_row in rows {
        if join_ops % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        if out.len() >= MAX_JOIN_OUTPUT_ROWS {
            join_output_truncated = true;
            break;
        }
        let left_bytes = estimate_json_value_bytes(&left_row);
        let matched = build_join_key(&left_row, fields)
            .and_then(|k| right_index.get(&k));

        match matched {
            Some(r_indices) if !r_indices.is_empty() => {
                for &r_idx in r_indices {
                    if join_ops % 256 == 0 {
                        check_post_pipe_cancelled()?;
                    }
                    join_ops += 1;
                    if out.len() >= MAX_JOIN_OUTPUT_ROWS {
                        join_output_truncated = true;
                        break;
                    }
                    let est_merged = left_bytes.saturating_add(right_row_bytes[r_idx]);
                    let projected_total = out_resident_bytes
                        .saturating_add(est_merged)
                        .saturating_add(right_total_bytes);
                    if projected_total > max_resident_bytes {
                        return Err(format!(
                            "`join` resident memory ({projected_total} bytes) exceeded safety budget of {max_resident_bytes} bytes; use `max=1`, project fewer fields, or pre-aggregate join inputs"
                        ));
                    }
                    matched_right_indices.insert(r_idx);
                    let merged = merge_join_rows(&left_row, &right_rows[r_idx], overwrite);
                    out_resident_bytes =
                        out_resident_bytes.saturating_add(estimate_json_value_bytes(&merged));
                    out.push(merged);
                }
            }
            _ => {
                join_ops += 1;
                if matches!(join_type, JoinType::Left | JoinType::Outer) {
                    let projected_total = out_resident_bytes
                        .saturating_add(left_bytes)
                        .saturating_add(right_total_bytes);
                    if projected_total > max_resident_bytes {
                        return Err(format!(
                            "`join` resident memory ({projected_total} bytes) exceeded safety budget of {max_resident_bytes} bytes; project fewer fields or narrow the search window"
                        ));
                    }
                    out_resident_bytes = out_resident_bytes.saturating_add(left_bytes);
                    out.push(left_row);
                }
            }
        }
    }

    if join_type == JoinType::Outer {
        for (r_idx, r_row) in right_rows.into_iter().enumerate() {
            if r_idx % 256 == 0 {
                check_post_pipe_cancelled()?;
            }
            if out.len() >= MAX_JOIN_OUTPUT_ROWS {
                join_output_truncated = true;
                break;
            }
            if !matched_right_indices.contains(&r_idx) {
                let rb = right_row_bytes[r_idx];
                let projected = out_resident_bytes.saturating_add(rb);
                if projected > max_resident_bytes {
                    return Err(format!(
                        "`join` resident memory ({projected} bytes) exceeded safety budget of {max_resident_bytes} bytes"
                    ));
                }
                out_resident_bytes = projected;
                out.push(r_row);
            }
        }
    }

    if join_output_truncated {
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "JOIN_OUTPUT_TRUNCATED".to_string(),
            message: format!(
                "`join` reached the safety cap of {MAX_JOIN_OUTPUT_ROWS} output rows; remaining matches were omitted"
            ),
            suggestion: Some("Use `max=1` or pre-aggregate join inputs before joining".to_string()),
            impact: Some("Output rows beyond the join ceiling were truncated".to_string()),
        });
    }

    Ok(out)
}

fn build_join_key(row: &Value, fields: &[String]) -> Option<String> {
    let mut parts = Vec::with_capacity(fields.len());
    for f in fields {
        let mapped = map_udm_to_ocsf_field(f);
        let val = resolve_row_field(row, f)
            .or_else(|| {
                if mapped.as_ref() != f {
                    resolve_row_field(row, mapped.as_ref())
                } else {
                    None
                }
            })?;
        if val.is_null() {
            return None;
        }
        let s = json_to_raw_string(val.as_ref());
        if s.is_empty() {
            return None;
        }
        parts.push(s);
    }
    Some(parts.join("\x1f"))
}

fn merge_join_rows(left: &Value, right: &Value, overwrite: bool) -> Value {
    let mut merged = match left.as_object() {
        Some(m) => m.clone(),
        None => Map::new(),
    };
    if let Some(rmap) = right.as_object() {
        for (k, v) in rmap {
            if is_internal_only_join_key(k) {
                continue;
            }
            if overwrite {
                if !v.is_null() {
                    merged.insert(k.clone(), v.clone());
                }
            } else {
                let keep_left = merged.get(k).is_some_and(is_non_empty_json_value);
                if !keep_left && !v.is_null() {
                    merged.insert(k.clone(), v.clone());
                }
            }
        }
    }
    Value::Object(merged)
}

fn is_internal_only_join_key(key: &str) -> bool {
    matches!(key, "_id" | "_json_meta" | "unmapped_tail")
}

// ============================================================================
// Stage 10: Rich `stats` / `eventstats` / `timechart` / `top` / `rare`
// ============================================================================

pub fn apply_stats_stage(
    rows: &[Value],
    aggregations: &[Aggregation],
    group_by: Option<&[String]>,
) -> Result<(Vec<Value>, Vec<String>, bool), String> {
    apply_stats_stage_with_limits(
        rows,
        aggregations,
        group_by,
        MAX_POST_GROUPS,
        DEFAULT_MAX_GROUP_ARRAY_SIZE,
    )
}

pub fn apply_stats_stage_with_limits(
    rows: &[Value],
    aggregations: &[Aggregation],
    group_by: Option<&[String]>,
    max_groups: usize,
    max_group_array_size: usize,
) -> Result<(Vec<Value>, Vec<String>, bool), String> {
    let max_groups = max_groups.max(1);
    let max_group_array_size = max_group_array_size.max(1);
    let mut disambiguated = aggregations.to_vec();
    Aggregation::disambiguate_default_aliases(&mut disambiguated);

    let mut cols: Vec<String> = Vec::new();
    if let Some(gb) = group_by {
        for g in gb {
            cols.push(g.clone());
        }
    }
    for agg in &disambiguated {
        cols.push(agg.output_alias());
    }

    if rows.is_empty() && group_by.is_some_and(|g| !g.is_empty()) {
        return Ok((Vec::new(), cols, false));
    }
    if rows.is_empty() {
        let mut obj = Map::new();
        for agg in &disambiguated {
            let val = match agg.func {
                CoreAggFunc::Count | CoreAggFunc::Dc | CoreAggFunc::EstDc => json!(0),
                CoreAggFunc::Values | CoreAggFunc::List => Value::String(String::new()),
                _ => Value::Null,
            };
            obj.insert(agg.output_alias(), val);
        }
        return Ok((vec![Value::Object(obj)], cols, false));
    }

    let mut groups: BTreeMap<String, (Vec<(String, Value)>, Vec<&Value>)> = BTreeMap::new();
    let mut group_key_bytes: usize = 0;
    let mut capped = false;
    for row in rows {
        let key = bound_group_key(build_group_key(row, group_by));
        if let Some(entry) = groups.get_mut(&key) {
            entry.1.push(row);
            continue;
        }
        if groups.len() >= max_groups {
            capped = true;
            continue;
        }
        let gvals: Vec<(String, Value)> = match group_by {
            Some(fields) => fields
                .iter()
                .map(|f| {
                    let v = match resolve_row_field(row, f) {
                        Some(cow) => match cow.as_ref() {
                            Value::String(s) if s.len() > MAX_GROUP_KEY_BYTES => {
                                Value::String(truncate_utf8_bytes(s, MAX_GROUP_KEY_BYTES).to_string())
                            }
                            _ => cow.into_owned(),
                        },
                        None => Value::Null,
                    };
                    (f.clone(), v)
                })
                .collect(),
            None => Vec::new(),
        };
        let entry_bytes = key.len().saturating_add(64).saturating_add(
            gvals
                .iter()
                .map(|(f, v)| {
                    f.len()
                        .saturating_add(estimate_json_value_bytes(v))
                        .saturating_add(32)
                })
                .sum::<usize>(),
        );
        if !groups.is_empty()
            && group_key_bytes.saturating_add(entry_bytes) > MAX_STATS_GROUP_KEY_BYTES
        {
            capped = true;
            continue;
        }
        group_key_bytes = group_key_bytes.saturating_add(entry_bytes);
        groups.insert(key, (gvals, vec![row]));
    }

    let mut out = Vec::with_capacity(groups.len());
    let mut values_list_stage_bytes = 0usize;
    for (g_idx, (_key, (gvals, group_rows))) in groups.into_iter().enumerate() {
        if g_idx % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        let mut obj = Map::new();
        for (f, v) in gvals {
            obj.insert(f, v);
        }
        for agg in &disambiguated {
            let val = compute_rich_aggregation_with_limit(&group_rows, agg, max_group_array_size)?;
            if matches!(agg.func, CoreAggFunc::Values | CoreAggFunc::List) {
                let add = val.as_str().map_or(0, str::len);
                values_list_stage_bytes = values_list_stage_bytes.saturating_add(add);
                if values_list_stage_bytes > MAX_VALUES_LIST_STAGE_BYTES {
                    return Err(format!(
                        "`stats` {}() cumulative output exceeded stage memory budget of {} bytes",
                        agg.func.as_str(),
                        MAX_VALUES_LIST_STAGE_BYTES
                    ));
                }
            }
            obj.insert(agg.output_alias(), val);
        }
        out.push(Value::Object(obj));
    }
    // Wave 6B: groups in key order (ascending, missing last) like Gear-1 / Gear-2, not in the
    // text order of the internal group key ("10" before "5").
    if let Some(gb) = group_by.filter(|g| !g.is_empty()) {
        out.sort_by(|a, b| {
            for f in gb {
                let o = json_group_value_cmp(a.get(f), b.get(f));
                if o != std::cmp::Ordering::Equal {
                    return o;
                }
            }
            std::cmp::Ordering::Equal
        });
    }

    Ok((out, cols, capped))
}

/// Group-key order shared with Gear-1 (`TypedCell::cmp_sort`) and Gear-2 (`ORDER BY ...
/// ASC`): numbers numerically (exact for integers), text bytewise, mixed kinds by their text.
/// A missing value is the empty text (as Gear-1 and Gear-2 store it), so it sorts first.
pub(crate) fn json_group_value_cmp(a: Option<&Value>, b: Option<&Value>) -> std::cmp::Ordering {
    let empty = Value::String(String::new());
    let a = a.filter(|v| !v.is_null()).unwrap_or(&empty);
    let b = b.filter(|v| !v.is_null()).unwrap_or(&empty);
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            let xi = x.as_i64().map(i128::from).or_else(|| x.as_u64().map(i128::from));
            let yi = y.as_i64().map(i128::from).or_else(|| y.as_u64().map(i128::from));
            match (xi, yi) {
                (Some(xi), Some(yi)) => xi.cmp(&yi),
                _ => x.as_f64().unwrap_or(0.0).total_cmp(&y.as_f64().unwrap_or(0.0)),
            }
        }
        (Value::String(x), Value::String(y)) => x.cmp(y),
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (x, y) => {
            let t = |v: &Value| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            t(x).cmp(&t(y))
        }
    }
}

fn apply_eventstats_stage(
    rows: Vec<Value>,
    aggregations: &[Aggregation],
    group_by: Option<&[String]>,
    max_group_array_size: usize,
) -> Result<Vec<Value>, String> {
    apply_eventstats_stage_with_budgets(
        rows,
        aggregations,
        group_by,
        max_group_array_size,
        MAX_VALUES_LIST_CELL_BYTES,
        MAX_VALUES_LIST_STAGE_BYTES,
    )
}

fn apply_eventstats_stage_with_budgets(
    mut rows: Vec<Value>,
    aggregations: &[Aggregation],
    group_by: Option<&[String]>,
    max_group_array_size: usize,
    max_cell_bytes: usize,
    max_stage_bytes: usize,
) -> Result<Vec<Value>, String> {
    if rows.is_empty() {
        return Ok(rows);
    }
    let mut disambiguated = aggregations.to_vec();
    Aggregation::disambiguate_default_aliases(&mut disambiguated);

    let mut partitions: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, row) in rows.iter().enumerate() {
        if idx % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        partitions
            .entry(build_group_key(row, group_by))
            .or_default()
            .push(idx);
    }

    let mut computed: HashMap<String, Vec<(String, Value)>> = HashMap::new();
    let mut values_list_stage_bytes = 0usize;
    for (p_idx, (k, idxs)) in partitions.iter().enumerate() {
        if p_idx % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        let refs: Vec<&Value> = idxs.iter().map(|&i| &rows[i]).collect();
        let mut vals = Vec::with_capacity(disambiguated.len());
        for agg in &disambiguated {
            let val = compute_rich_aggregation_with_budgets(
                &refs,
                agg,
                max_group_array_size,
                max_cell_bytes,
            )?;
            if matches!(agg.func, CoreAggFunc::Values | CoreAggFunc::List) {
                // `eventstats` clones this cell into every row of the partition — charge the
                // total cloned footprint BEFORE mutating rows so 50k×16KiB fails fast.
                let cell_len = val.as_str().map_or(0, str::len);
                let fanout_bytes = idxs.len().saturating_mul(cell_len);
                values_list_stage_bytes = values_list_stage_bytes.saturating_add(fanout_bytes);
                if values_list_stage_bytes > max_stage_bytes {
                    return Err(format!(
                        "`eventstats` {}() cumulative output ({values_list_stage_bytes} bytes) exceeded stage memory budget of {max_stage_bytes} bytes",
                        agg.func.as_str(),
                    ));
                }
            }
            vals.push((agg.output_alias(), val));
        }
        computed.insert(k.clone(), vals);
    }

    let mut written = 0usize;
    for (k, idxs) in partitions {
        if let Some(vals) = computed.get(&k) {
            for idx in idxs {
                if written % 256 == 0 {
                    check_post_pipe_cancelled()?;
                }
                written += 1;
                if let Some(obj) = rows[idx].as_object_mut() {
                    for (col, val) in vals {
                        obj.insert(col.clone(), val.clone());
                    }
                }
            }
        }
    }

    Ok(rows)
}

fn apply_timechart_stage(
    rows: &[Value],
    span: Duration,
    aggregations: &[Aggregation],
    split_by: &[String],
    limit: Option<usize>,
    useother: bool,
    max_groups: usize,
    max_group_array_size: usize,
) -> Result<(Vec<Value>, bool), String> {
    let max_groups = max_groups.max(1);
    let max_group_array_size = max_group_array_size.max(1);
    let span_ms = (span.as_millis() as i64).max(1_000);
    let mut disambiguated = aggregations.to_vec();
    Aggregation::disambiguate_default_aliases(&mut disambiguated);

    let mut capped = false;
    // Optional top-N split series folding when `split_by` and `limit` are set.
    // Bounded at `MAX_TIMECHART_SERIES_ENTRIES` (10,000) / `MAX_TIMECHART_SERIES_BYTES` (8 MiB)
    // BEFORE top-series selection so high-cardinality split columns cannot OOM the worker.
    let top_series: Option<HashSet<String>> = if let (Some(split_col), Some(lim)) =
        (split_by.first(), limit)
    {
        let mut series_counts: HashMap<String, usize> = HashMap::new();
        let mut series_bytes: usize = 0;
        for row in rows {
            let s = bound_group_key(
                resolve_row_field(row, split_col)
                    .map(|v| json_to_raw_string(v.as_ref()))
                    .unwrap_or_default(),
            );
            if let Some(cnt) = series_counts.get_mut(&s) {
                *cnt += 1;
            } else {
                let add_bytes = s.len().saturating_add(64);
                if series_counts.len() >= MAX_TIMECHART_SERIES_ENTRIES
                    || (!series_counts.is_empty()
                        && series_bytes.saturating_add(add_bytes) > MAX_TIMECHART_SERIES_BYTES)
                {
                    capped = true;
                    continue;
                }
                series_bytes = series_bytes.saturating_add(add_bytes);
                series_counts.insert(s, 1);
            }
        }
        let mut ranked: Vec<(String, usize)> = series_counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(lim);
        Some(ranked.into_iter().map(|(s, _)| s).collect())
    } else {
        None
    };

    let mut groups: BTreeMap<(i64, Vec<String>), (bool, Vec<&Value>)> = BTreeMap::new();
    let mut group_key_bytes: usize = 0;
    for row in rows {
        let Some(ts_ms) = extract_row_timestamp_ms(row) else {
            continue;
        };
        let bucket_ms = ts_ms.div_euclid(span_ms) * span_ms;
        let mut split_vals = Vec::with_capacity(split_by.len());
        let mut drop_row = false;
        let mut folded_other = false;
        for (i, col) in split_by.iter().enumerate() {
            let mut v = bound_group_key(
                resolve_row_field(row, col)
                    .map(|v| json_to_raw_string(v.as_ref()))
                    .unwrap_or_default(),
            );
            if i == 0 {
                if let Some(ref allowed) = top_series {
                    if !allowed.contains(&v) {
                        if useother {
                            v = "OTHER".to_string();
                            folded_other = true;
                        } else {
                            drop_row = true;
                            break;
                        }
                    }
                }
            }
            split_vals.push(v);
        }
        if !drop_row {
            let gkey = (bucket_ms, split_vals);
            if let Some(entry) = groups.get_mut(&gkey) {
                entry.0 |= folded_other;
                entry.1.push(row);
                continue;
            }
            if groups.len() >= max_groups {
                capped = true;
                continue;
            }
            let key_bytes = 64usize.saturating_add(
                gkey.1
                    .iter()
                    .map(|s| s.len().saturating_add(std::mem::size_of::<String>()))
                    .sum::<usize>(),
            );
            if !groups.is_empty()
                && group_key_bytes.saturating_add(key_bytes) > MAX_STATS_GROUP_KEY_BYTES
            {
                capped = true;
                continue;
            }
            group_key_bytes = group_key_bytes.saturating_add(key_bytes);
            groups.insert(gkey, (folded_other, vec![row]));
        }
    }

    let mut out = Vec::with_capacity(groups.len());
    let mut values_list_stage_bytes = 0usize;
    for (g_idx, ((bucket_ms, _split_vals), (folded_other, group_rows))) in
        groups.into_iter().enumerate()
    {
        if g_idx % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        let iso = format_epoch_ms_rfc3339(bucket_ms);
        let mut obj = Map::new();
        obj.insert("_time_bucket_ms".to_string(), json!(bucket_ms));
        obj.insert("time_bucket".to_string(), Value::String(iso.clone()));
        obj.insert("_time".to_string(), Value::String(iso.clone()));
        obj.insert("time".to_string(), Value::String(iso));
        for (i, col) in split_by.iter().enumerate() {
            let display = if i == 0 && folded_other {
                "OTHER".to_string()
            } else {
                group_rows
                    .first()
                    .and_then(|r| resolve_row_field(r, col))
                    .map(|v| json_to_raw_string(v.as_ref()))
                    .unwrap_or_default()
            };
            obj.insert(col.clone(), Value::String(display));
        }
        for agg in &disambiguated {
            let val = compute_rich_aggregation_with_limit(&group_rows, agg, max_group_array_size)?;
            if matches!(agg.func, CoreAggFunc::Values | CoreAggFunc::List) {
                let add = val.as_str().map_or(0, str::len);
                values_list_stage_bytes = values_list_stage_bytes.saturating_add(add);
                if values_list_stage_bytes > MAX_VALUES_LIST_STAGE_BYTES {
                    return Err(format!(
                        "`timechart` {}() cumulative output exceeded stage memory budget of {} bytes",
                        agg.func.as_str(),
                        MAX_VALUES_LIST_STAGE_BYTES
                    ));
                }
            }
            obj.insert(agg.output_alias(), val);
        }
        out.push(Value::Object(obj));
    }

    Ok((out, capped))
}

#[allow(clippy::too_many_arguments)]
fn apply_top_rare_stage(
    rows: &[Value],
    field: &str,
    limit: usize,
    by_fields: &[String],
    show_count: bool,
    show_percent: bool,
    is_rare: bool,
    inject_bounds: bool,
    max_groups: usize,
) -> (Vec<Value>, bool) {
    let max_groups = max_groups.max(1);
    let mut key_fields = by_fields.to_vec();
    key_fields.push(field.to_string());

    let extract_row_pos_ts = |row: &Value| -> Option<i64> {
        for key in ["event_time_ms", "timestamp", "_time", "time"] {
            let Some(val) = resolve_row_field(row, key) else {
                continue;
            };
            match val.as_ref() {
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        if i > 0 {
                            return Some(if i < 100_000_000_000 {
                                i.saturating_mul(1_000)
                            } else {
                                i
                            });
                        }
                    } else if let Some(f) = n.as_f64() {
                        if f.is_finite() && f > 0.0 {
                            let i = f as i64;
                            if i > 0 {
                                return Some(if i < 100_000_000_000 {
                                    i.saturating_mul(1_000)
                                } else {
                                    i
                                });
                            }
                        }
                    }
                }
                Value::String(s) => {
                    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s.trim()) {
                        let ms = dt.timestamp_millis();
                        if ms > 0 {
                            return Some(ms);
                        }
                    }
                }
                _ => {}
            }
        }
        None
    };

    let mut counts: HashMap<String, (Vec<(String, Value)>, u64, Option<i64>)> = HashMap::new();
    let mut group_key_bytes: usize = 0;
    let mut total = 0u64;
    let mut capped = false;
    for row in rows {
        let Some(fv) = resolve_row_field(row, field) else {
            continue;
        };
        if !is_non_empty_json_value(fv.as_ref()) {
            continue;
        }
        total += 1;
        let row_ts = if inject_bounds {
            extract_row_pos_ts(row)
        } else {
            None
        };
        let gk = bound_group_key(build_group_key(row, Some(&key_fields)));
        if let Some(entry) = counts.get_mut(&gk) {
            entry.1 += 1;
            if let Some(ts) = row_ts {
                entry.2 = Some(entry.2.map_or(ts, |prev| prev.max(ts)));
            }
            continue;
        }
        if counts.len() >= max_groups {
            capped = true;
            continue;
        }
        let vals: Vec<(String, Value)> = key_fields
            .iter()
            .map(|f| {
                let v = match resolve_row_field(row, f) {
                    Some(cow) => match cow.as_ref() {
                        Value::String(s) if s.len() > MAX_GROUP_KEY_BYTES => {
                            Value::String(truncate_utf8_bytes(s, MAX_GROUP_KEY_BYTES).to_string())
                        }
                        _ => cow.into_owned(),
                    },
                    None => Value::Null,
                };
                (f.clone(), v)
            })
            .collect();
        let entry_bytes = gk.len().saturating_add(64).saturating_add(
            vals.iter()
                .map(|(f, v)| {
                    f.len()
                        .saturating_add(estimate_json_value_bytes(v))
                        .saturating_add(32)
                })
                .sum::<usize>(),
        );
        if !counts.is_empty()
            && group_key_bytes.saturating_add(entry_bytes) > MAX_TOP_RARE_GROUP_KEY_BYTES
        {
            capped = true;
            continue;
        }
        group_key_bytes = group_key_bytes.saturating_add(entry_bytes);
        counts.insert(gk, (vals, 1, row_ts));
    }

    let mut ranked: Vec<(Vec<(String, Value)>, u64, Option<i64>)> = counts.into_values().collect();
    if is_rare {
        ranked.sort_by(|a, b| a.1.cmp(&b.1));
    } else {
        ranked.sort_by(|a, b| b.1.cmp(&a.1));
    }
    ranked.truncate(limit);

    let denom = total.max(1) as f64;
    let out = ranked
        .into_iter()
        .map(|(vals, cnt, max_ts)| {
            let mut obj = Map::new();
            for (k, v) in vals {
                obj.insert(k, v);
            }
            if show_count {
                obj.insert("count".to_string(), json!(cnt));
            }
            if show_percent {
                obj.insert("percent".to_string(), json!((cnt as f64 / denom) * 100.0));
            }
            if inject_bounds {
                if let Some(ts) = max_ts {
                    obj.insert(super::detections::INTERNAL_MAX_TS_COL.to_string(), json!(ts));
                }
            }
            Value::Object(obj)
        })
        .collect();
    (out, capped)
}

/// Compute ANY `nanosiem_core::query::Aggregation` (including `values`, `list`, `median`,
/// `percXX`/`perc95`, `stdev`/`var`, `earliest`, `latest`, `first`, `last`, `range`, `mode`,
/// conditional `func(eval(...))`, and expression arguments `func(expr)`).
pub fn compute_rich_aggregation(rows: &[&Value], agg: &Aggregation) -> Result<Value, String> {
    compute_rich_aggregation_with_limit(rows, agg, DEFAULT_MAX_GROUP_ARRAY_SIZE)
}

pub fn compute_rich_aggregation_with_limit(
    rows: &[&Value],
    agg: &Aggregation,
    max_group_array_size: usize,
) -> Result<Value, String> {
    compute_rich_aggregation_with_budgets(
        rows,
        agg,
        max_group_array_size,
        MAX_VALUES_LIST_CELL_BYTES,
    )
}

fn compute_rich_aggregation_with_budgets(
    rows: &[&Value],
    agg: &Aggregation,
    max_group_array_size: usize,
    max_cell_bytes: usize,
) -> Result<Value, String> {
    let max_group_array_size = max_group_array_size.max(1);
    // Evaluate `agg.condition` (`func(eval(expr))`):
    // - For explicit `field` / `field_expr` + `condition`: treat `condition` as a boolean row
    //   filter (`FILTER (WHERE cond)`).
    // - For fieldless `func(eval(expr))` (where the parser stores `eval(expr)` in `agg.condition`
    //   with `field = None`, `field_expr = None`):
    //   - `count(eval(cond))` counts rows where `cond` is truthy.
    //   - `sum(eval(expr))` / `avg(eval(expr))` aggregate numeric values directly when numeric,
    //     or fall back to truthy count semantics for boolean expressions like `sum(eval(status_id=2))`.
    //   - `dc(eval(expr))` / `estdc` / `values` / `list` / `min` / `max` / `median` / `perc*` /
    //     `stdev` / `var` / `range` / `first` / `last` / `earliest` / `latest` / `mode` evaluate
    //     `cond_expr` as the value expression directly (skipping `null` / empty `""`, P1-03)!
    let mut pre_eval_values: Option<Vec<Value>> = None;
    if let Some(ref cond_expr) = agg.condition {
        let eval_results = eval_expr_batch(rows, cond_expr)?;
        if agg.field.is_none() && agg.field_expr.is_none() {
            match agg.func {
                CoreAggFunc::Count => {
                    let count = eval_results.iter().filter(|ev| json_is_truthy(ev)).count();
                    return Ok(json!(count));
                }
                CoreAggFunc::Sum | CoreAggFunc::Avg => {
                    if eval_results.iter().any(|v| v.is_number()) {
                        let mut nums: Vec<f64> =
                            eval_results.iter().filter_map(json_to_f64).collect();
                        return Ok(compute_numeric_agg(&agg.func, &mut nums));
                    }
                    let matched_count = eval_results.iter().filter(|ev| json_is_truthy(ev)).count();
                    return Ok(match agg.func {
                        CoreAggFunc::Sum => json!(matched_count as f64),
                        CoreAggFunc::Avg => {
                            if matched_count == 0 {
                                Value::Null
                            } else {
                                json!(1.0)
                            }
                        }
                        _ => unreachable!(),
                    });
                }
                CoreAggFunc::Sparkline => {
                    let matched_rows: Vec<&Value> = rows
                        .iter()
                        .zip(&eval_results)
                        .filter(|(_, ev)| json_is_truthy(ev))
                        .map(|(r, _)| *r)
                        .collect();
                    let unconditional = Aggregation {
                        condition: None,
                        ..agg.clone()
                    };
                    return compute_rich_aggregation_with_budgets(
                        &matched_rows,
                        &unconditional,
                        max_group_array_size,
                        max_cell_bytes,
                    );
                }
                _ => {
                    // P1-03: `dc(eval(expr))`, `values(eval(expr))`, `list(eval(expr))`,
                    // `min/max/median/stdev/first/last/earliest/latest/mode(eval(expr))` treat
                    // `cond_expr` as the value expression!
                    pre_eval_values = Some(eval_results);
                }
            }
        } else {
            let matched_rows: Vec<&Value> = rows
                .iter()
                .zip(&eval_results)
                .filter(|(_, ev)| json_is_truthy(ev))
                .map(|(r, _)| *r)
                .collect();
            let unconditional = Aggregation {
                condition: None,
                ..agg.clone()
            };
            return compute_rich_aggregation_with_budgets(
                &matched_rows,
                &unconditional,
                max_group_array_size,
                max_cell_bytes,
            );
        }
    }

    // Fast streaming path for `values()` and `list()` when reading a direct field: avoids cloning
    // every row's field into `extracted_values` and stops immediately at `max_group_array_size`
    // or `max_cell_bytes` (`16 KiB`).
    if pre_eval_values.is_none()
        && agg.field_expr.is_none()
        && matches!(agg.func, CoreAggFunc::Values | CoreAggFunc::List)
    {
        let Some(ref field) = agg.field else {
            return Ok(Value::String(String::new()));
        };
        if field == "*" {
            return Ok(Value::String(String::new()));
        }
        let mapped = map_udm_to_ocsf_field(field);
        let mapped_ref = (mapped.as_ref() != field).then_some(mapped.as_ref());
        return match agg.func {
            CoreAggFunc::Values => {
                let mut uniq: BTreeSet<String> = BTreeSet::new();
                let mut cell_bytes = 0usize;
                let mut push_elem = |item: &Value| -> bool {
                    if uniq.len() >= max_group_array_size {
                        return false;
                    }
                    if !is_non_empty_json_value(item) {
                        return true;
                    }
                    let s = json_to_raw_string(item);
                    if s.is_empty() || uniq.contains(&s) {
                        return true;
                    }
                    let sep = if uniq.is_empty() { 0 } else { 2 };
                    if uniq.is_empty() && s.len() > max_cell_bytes {
                        uniq.insert(truncate_utf8_bytes(&s, max_cell_bytes).to_string());
                        return false;
                    }
                    if cell_bytes.saturating_add(sep).saturating_add(s.len()) > max_cell_bytes {
                        return false;
                    }
                    cell_bytes = cell_bytes.saturating_add(sep).saturating_add(s.len());
                    uniq.insert(s);
                    uniq.len() < max_group_array_size
                };
                if max_group_array_size > 0 {
                    'rows_values: for r in rows {
                        let Some(v) = resolve_row_field(r, field)
                            .or_else(|| mapped_ref.and_then(|m| resolve_row_field(r, m)))
                        else {
                            continue;
                        };
                        match v.as_ref() {
                            Value::Array(items) => {
                                for item in items {
                                    if !push_elem(item) {
                                        break 'rows_values;
                                    }
                                }
                            }
                            other => {
                                if !push_elem(other) {
                                    break 'rows_values;
                                }
                            }
                        }
                    }
                }
                let joined: Vec<String> = uniq.into_iter().collect();
                Ok(Value::String(joined.join(", ")))
            }
            CoreAggFunc::List => {
                let mut joined = String::new();
                let mut count = 0usize;
                let mut push_elem = |item: &Value| -> bool {
                    if count >= max_group_array_size {
                        return false;
                    }
                    if !is_non_empty_json_value(item) {
                        return true;
                    }
                    let s = json_to_raw_string(item);
                    if s.is_empty() {
                        return true;
                    }
                    let sep = if joined.is_empty() { 0 } else { 2 };
                    if joined.is_empty() && s.len() > max_cell_bytes {
                        joined.push_str(truncate_utf8_bytes(&s, max_cell_bytes));
                        return false;
                    }
                    if joined.len().saturating_add(sep).saturating_add(s.len()) > max_cell_bytes {
                        return false;
                    }
                    if sep > 0 {
                        joined.push_str(", ");
                    }
                    joined.push_str(&s);
                    count += 1;
                    count < max_group_array_size
                };
                if max_group_array_size > 0 {
                    'rows_list: for r in rows {
                        let Some(v) = resolve_row_field(r, field)
                            .or_else(|| mapped_ref.and_then(|m| resolve_row_field(r, m)))
                        else {
                            continue;
                        };
                        match v.as_ref() {
                            Value::Array(items) => {
                                for item in items {
                                    if !push_elem(item) {
                                        break 'rows_list;
                                    }
                                }
                            }
                            other => {
                                if !push_elem(other) {
                                    break 'rows_list;
                                }
                            }
                        }
                    }
                }
                Ok(Value::String(joined))
            }
            _ => unreachable!(),
        };
    }

    // Collect values per row: from `pre_eval_values` (fieldless `func(eval(expr))`), `field_expr`,
    // or `field`.
    let has_value_expr = pre_eval_values.is_some() || agg.field_expr.is_some();
    let extracted_values: Vec<Value> = if let Some(vals) = pre_eval_values {
        vals
    } else if let Some(ref fexpr) = agg.field_expr {
        eval_expr_batch(rows, fexpr)?
    } else if let Some(ref field) = agg.field {
        if field == "*" {
            return Ok(json!(rows.len()));
        }
        let mapped = map_udm_to_ocsf_field(field);
        rows.iter()
            .map(|r| {
                resolve_row_field(r, field)
                    .or_else(|| {
                        if mapped.as_ref() != field {
                            resolve_row_field(r, mapped.as_ref())
                        } else {
                            None
                        }
                    })
                    .map(Cow::into_owned)
                    .unwrap_or(Value::Null)
            })
            .collect()
    } else {
        Vec::new()
    };

    match agg.func {
        CoreAggFunc::Count => {
            if agg.field.is_none() && agg.field_expr.is_none() {
                Ok(json!(rows.len()))
            } else {
                let n = extracted_values
                    .iter()
                    .filter(|v| is_non_empty_json_value(v))
                    .count();
                Ok(json!(n))
            }
        }
        CoreAggFunc::Dc | CoreAggFunc::EstDc => {
            let mut set = HashSet::new();
            for v in &extracted_values {
                match v {
                    Value::Array(items) => {
                        for item in items {
                            if is_non_empty_json_value(item) {
                                set.insert(json_to_raw_string(item));
                            }
                        }
                    }
                    other if is_non_empty_json_value(other) => {
                        set.insert(json_to_raw_string(other));
                    }
                    _ => {}
                }
            }
            Ok(json!(set.len()))
        }
        CoreAggFunc::Sum
        | CoreAggFunc::Avg
        | CoreAggFunc::Median
        | CoreAggFunc::Perc95
        | CoreAggFunc::Percentile(_)
        | CoreAggFunc::HistogramQuantile(_)
        | CoreAggFunc::Stdev
        | CoreAggFunc::Var
        | CoreAggFunc::Range => {
            let mut nums: Vec<f64> = Vec::with_capacity(extracted_values.len());
            for v in &extracted_values {
                match v {
                    Value::Array(items) => {
                        for item in items {
                            if let Some(n) = json_to_f64(item) {
                                nums.push(n);
                            }
                        }
                    }
                    other => {
                        if let Some(n) = json_to_f64(other) {
                            nums.push(n);
                        }
                    }
                }
            }
            Ok(compute_numeric_agg(&agg.func, &mut nums))
        }
        CoreAggFunc::Min => {
            let mut flat: Vec<&Value> = Vec::with_capacity(extracted_values.len());
            for v in &extracted_values {
                match v {
                    Value::Array(items) => {
                        for item in items {
                            if is_non_empty_json_value(item) {
                                flat.push(item);
                            }
                        }
                    }
                    other if is_non_empty_json_value(other) => flat.push(other),
                    _ => {}
                }
            }
            let nums: Vec<f64> = flat.iter().filter_map(|v| json_to_f64(v)).collect();
            if !nums.is_empty() && nums.len() == flat.len() {
                Ok(nums
                    .into_iter()
                    .min_by(|a, b| a.total_cmp(b))
                    .map(f64_to_json)
                    .unwrap_or(Value::Null))
            } else {
                Ok(flat
                    .into_iter()
                    .min_by(|a, b| cmp_json_values(a, b))
                    .cloned()
                    .unwrap_or(Value::Null))
            }
        }
        CoreAggFunc::Max => {
            let mut flat: Vec<&Value> = Vec::with_capacity(extracted_values.len());
            for v in &extracted_values {
                match v {
                    Value::Array(items) => {
                        for item in items {
                            if is_non_empty_json_value(item) {
                                flat.push(item);
                            }
                        }
                    }
                    other if is_non_empty_json_value(other) => flat.push(other),
                    _ => {}
                }
            }
            let nums: Vec<f64> = flat.iter().filter_map(|v| json_to_f64(v)).collect();
            if !nums.is_empty() && nums.len() == flat.len() {
                Ok(nums
                    .into_iter()
                    .max_by(|a, b| a.total_cmp(b))
                    .map(f64_to_json)
                    .unwrap_or(Value::Null))
            } else {
                Ok(flat
                    .into_iter()
                    .max_by(|a, b| cmp_json_values(a, b))
                    .cloned()
                    .unwrap_or(Value::Null))
            }
        }
        CoreAggFunc::Values => {
            let mut uniq: BTreeSet<String> = BTreeSet::new();
            let mut cell_bytes = 0usize;
            let mut push_elem = |item: &Value| -> bool {
                if uniq.len() >= max_group_array_size {
                    return false;
                }
                if !is_non_empty_json_value(item) {
                    return true;
                }
                let s = json_to_raw_string(item);
                if s.is_empty() || uniq.contains(&s) {
                    return true;
                }
                let sep = if uniq.is_empty() { 0 } else { 2 };
                if uniq.is_empty() && s.len() > max_cell_bytes {
                    uniq.insert(truncate_utf8_bytes(&s, max_cell_bytes).to_string());
                    return false;
                }
                if cell_bytes.saturating_add(sep).saturating_add(s.len()) > max_cell_bytes {
                    return false;
                }
                cell_bytes = cell_bytes.saturating_add(sep).saturating_add(s.len());
                uniq.insert(s);
                true
            };
            'vals_loop: for v in &extracted_values {
                match v {
                    Value::Array(items) => {
                        for item in items {
                            if !push_elem(item) {
                                break 'vals_loop;
                            }
                        }
                    }
                    other => {
                        if !push_elem(other) {
                            break 'vals_loop;
                        }
                    }
                }
            }
            let joined: Vec<String> = uniq.into_iter().collect();
            Ok(Value::String(joined.join(", ")))
        }
        CoreAggFunc::List => {
            let mut joined = String::new();
            let mut count = 0usize;
            let mut push_elem = |item: &Value| -> bool {
                if count >= max_group_array_size {
                    return false;
                }
                if !is_non_empty_json_value(item) {
                    return true;
                }
                let s = json_to_raw_string(item);
                if s.is_empty() {
                    return true;
                }
                let sep = if joined.is_empty() { 0 } else { 2 };
                if joined.is_empty() && s.len() > max_cell_bytes {
                    joined.push_str(truncate_utf8_bytes(&s, max_cell_bytes));
                    return false;
                }
                if joined.len().saturating_add(sep).saturating_add(s.len()) > max_cell_bytes {
                    return false;
                }
                if sep > 0 {
                    joined.push_str(", ");
                }
                joined.push_str(&s);
                count += 1;
                true
            };
            'list_loop: for v in &extracted_values {
                match v {
                    Value::Array(items) => {
                        for item in items {
                            if !push_elem(item) {
                                break 'list_loop;
                            }
                        }
                    }
                    other => {
                        if !push_elem(other) {
                            break 'list_loop;
                        }
                    }
                }
            }
            Ok(Value::String(joined))
        }
        CoreAggFunc::First => Ok(extracted_values
            .into_iter()
            .find(is_non_empty_json_value)
            .unwrap_or(Value::Null)),
        CoreAggFunc::Last => Ok(extracted_values
            .into_iter()
            .rev()
            .find(is_non_empty_json_value)
            .unwrap_or(Value::Null)),
        CoreAggFunc::Earliest => {
            if (!has_value_expr && agg.field.is_none())
                || agg
                    .field
                    .as_deref()
                    .is_some_and(|f| matches!(f, "timestamp" | "_time" | "time" | "event_time_ms"))
            {
                let min_ms = rows
                    .iter()
                    .filter_map(|r| extract_row_timestamp_ms(r))
                    .min();
                return Ok(min_ms
                    .map(|ms| Value::String(format_epoch_ms_rfc3339(ms)))
                    .unwrap_or(Value::Null));
            }
            let best = rows
                .iter()
                .zip(extracted_values)
                .filter(|(_, v)| is_non_empty_json_value(v))
                .min_by_key(|(r, _)| extract_row_timestamp_ms(r).unwrap_or(i64::MAX))
                .map(|(_, v)| v)
                .unwrap_or(Value::Null);
            Ok(best)
        }
        CoreAggFunc::Latest => {
            if (!has_value_expr && agg.field.is_none())
                || agg
                    .field
                    .as_deref()
                    .is_some_and(|f| matches!(f, "timestamp" | "_time" | "time" | "event_time_ms"))
            {
                let max_ms = rows
                    .iter()
                    .filter_map(|r| extract_row_timestamp_ms(r))
                    .max();
                return Ok(max_ms
                    .map(|ms| Value::String(format_epoch_ms_rfc3339(ms)))
                    .unwrap_or(Value::Null));
            }
            let best = rows
                .iter()
                .zip(extracted_values)
                .filter(|(_, v)| is_non_empty_json_value(v))
                .max_by_key(|(r, _)| extract_row_timestamp_ms(r).unwrap_or(i64::MIN))
                .map(|(_, v)| v)
                .unwrap_or(Value::Null);
            Ok(best)
        }
        CoreAggFunc::Mode => {
            let mut freq: HashMap<String, (usize, Value)> = HashMap::new();
            for v in extracted_values {
                if !is_non_empty_json_value(&v) {
                    continue;
                }
                let k = json_to_raw_string(&v);
                freq.entry(k).or_insert((0, v)).0 += 1;
            }
            let best = freq
                .into_iter()
                .max_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| b.0.cmp(&a.0)))
                .map(|(_, (_, v))| v)
                .unwrap_or(Value::Null);
            Ok(best)
        }
        CoreAggFunc::Sparkline => {
            let timestamps: Vec<i64> = rows
                .iter()
                .filter_map(|r| extract_row_timestamp_ms(r))
                .collect();
            if timestamps.is_empty() {
                return Ok(json!([]));
            }
            let min_t = *timestamps.iter().min().unwrap();
            let max_t = *timestamps.iter().max().unwrap();
            let bins = 12usize;
            let mut buckets = vec![0u64; bins];
            let span = (max_t - min_t).max(1) as f64;
            for t in timestamps {
                let pos = ((((t - min_t) as f64) / span) * (bins as f64 - 1.0)).round() as usize;
                buckets[pos.min(bins - 1)] += 1;
            }
            Ok(json!(buckets))
        }
        CoreAggFunc::Rate => {
            let nums: Vec<f64> = extracted_values.iter().filter_map(json_to_f64).collect();
            if nums.len() < 2 {
                return Ok(json!(0.0));
            }
            let ts: Vec<i64> = rows
                .iter()
                .filter_map(|r| extract_row_timestamp_ms(r))
                .collect();
            let dt_s = if let (Some(&lo), Some(&hi)) = (ts.iter().min(), ts.iter().max()) {
                ((hi - lo) as f64 / 1_000.0).max(1.0)
            } else {
                1.0
            };
            let delta = (nums.last().unwrap() - nums.first().unwrap()).max(0.0);
            Ok(json!(delta / dt_s))
        }
    }
}

fn compute_numeric_agg(func: &CoreAggFunc, nums: &mut [f64]) -> Value {
    if nums.is_empty() {
        return match func {
            CoreAggFunc::Sum => json!(0.0),
            _ => Value::Null,
        };
    }
    match func {
        CoreAggFunc::Sum => f64_to_json(nums.iter().sum::<f64>()),
        CoreAggFunc::Avg => f64_to_json(nums.iter().sum::<f64>() / nums.len() as f64),
        CoreAggFunc::Min => nums
            .iter()
            .copied()
            .min_by(|a, b| a.total_cmp(b))
            .map(f64_to_json)
            .unwrap_or(Value::Null),
        CoreAggFunc::Max => nums
            .iter()
            .copied()
            .max_by(|a, b| a.total_cmp(b))
            .map(f64_to_json)
            .unwrap_or(Value::Null),
        CoreAggFunc::Median => compute_percentile(nums, 50.0)
            .map(f64_to_json)
            .unwrap_or(Value::Null),
        CoreAggFunc::Perc95 => compute_percentile(nums, 95.0)
            .map(f64_to_json)
            .unwrap_or(Value::Null),
        CoreAggFunc::Percentile(p) | CoreAggFunc::HistogramQuantile(p) => {
            compute_percentile(nums, *p as f64)
                .map(f64_to_json)
                .unwrap_or(Value::Null)
        }
        CoreAggFunc::Var => {
            let n = nums.len() as f64;
            let mean = nums.iter().sum::<f64>() / n;
            let var = nums.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
            json!(var)
        }
        CoreAggFunc::Stdev => {
            let n = nums.len() as f64;
            let mean = nums.iter().sum::<f64>() / n;
            let var = nums.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
            json!(var.sqrt())
        }
        CoreAggFunc::Range => {
            let lo = nums
                .iter()
                .copied()
                .min_by(|a, b| a.total_cmp(b))
                .unwrap_or(0.0);
            let hi = nums
                .iter()
                .copied()
                .max_by(|a, b| a.total_cmp(b))
                .unwrap_or(0.0);
            f64_to_json(hi - lo)
        }
        _ => Value::Null,
    }
}

/// Exact linear-interpolation percentile (`p` in `0.0..=100.0`).
pub fn compute_percentile(values: &mut [f64], p: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.total_cmp(b));
    if values.len() == 1 {
        return Some(values[0]);
    }
    let clamped = p.clamp(0.0, 100.0) / 100.0;
    let rank = clamped * (values.len() - 1) as f64;
    let lower = rank.floor() as usize;
    let upper = rank.ceil() as usize;
    if lower == upper {
        Some(values[lower])
    } else {
        let weight = rank - lower as f64;
        Some(values[lower] + weight * (values[upper] - values[lower]))
    }
}

// ============================================================================
// Stage 11: `where`, `eval`, `sort`, `dedup`, `rename`, `table`, `fields`, `bin`
// ============================================================================

fn json_value_typeof(v: Option<&Value>) -> &'static str {
    match v {
        None | Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "bool",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
}

fn eval_expr_contains_typeof(expr: &EvalExpression) -> bool {
    match expr {
        EvalExpression::FunctionCall { name, args } => {
            name.eq_ignore_ascii_case("typeof") || args.iter().any(eval_expr_contains_typeof)
        }
        EvalExpression::BinaryOp { left, right, .. } => {
            eval_expr_contains_typeof(left) || eval_expr_contains_typeof(right)
        }
        EvalExpression::Field(_) | EvalExpression::Literal(_) => false,
    }
}

fn search_expr_contains_typeof(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            search_expr_contains_typeof(l) || search_expr_contains_typeof(r)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => search_expr_contains_typeof(inner),
        SearchExpr::FunctionFilter { function, .. }
        | SearchExpr::FieldFunctionFilter { function, .. }
        | SearchExpr::BooleanFunction(function)
        | SearchExpr::EvalPredicate(function) => eval_expr_contains_typeof(function),
        _ => false,
    }
}

fn resolve_typeof_in_eval_expr(row: &Value, expr: &EvalExpression) -> Result<EvalExpression, String> {
    match expr {
        EvalExpression::FunctionCall { name, args } if name.eq_ignore_ascii_case("typeof") => {
            if args.len() != 1 {
                return Err("typeof() requires 1 argument".to_string());
            }
            let arg = resolve_typeof_in_eval_expr(row, &args[0])?;
            let ty = match &arg {
                EvalExpression::Literal(CoreValue::Bool(_)) => "bool",
                EvalExpression::Literal(CoreValue::Number(_)) => "number",
                EvalExpression::Literal(
                    CoreValue::String(_)
                    | CoreValue::Ip(_)
                    | CoreValue::Regex(_)
                    | CoreValue::Interval(_, _),
                ) => "string",
                EvalExpression::Field(fname) => {
                    let mapped = map_udm_to_ocsf_field(fname);
                    let val = resolve_row_field(row, fname).or_else(|| {
                        if mapped.as_ref() != fname {
                            resolve_row_field(row, mapped.as_ref())
                        } else {
                            None
                        }
                    });
                    json_value_typeof(val.as_deref())
                }
                other => {
                    let computed = row.as_object().and_then(|obj| {
                        let mut budget = EvalStringBudget::for_row();
                        evaluate_eval_expression_with_budget(other, obj, &mut budget)
                    });
                    json_value_typeof(computed.as_ref())
                }
            };
            Ok(EvalExpression::Literal(CoreValue::String(ty.to_string())))
        }
        EvalExpression::FunctionCall { name, args } => {
            let mut out_args = Vec::with_capacity(args.len());
            for a in args {
                out_args.push(resolve_typeof_in_eval_expr(row, a)?);
            }
            Ok(EvalExpression::FunctionCall {
                name: name.clone(),
                args: out_args,
            })
        }
        EvalExpression::BinaryOp { left, op, right } => Ok(EvalExpression::BinaryOp {
            left: Box::new(resolve_typeof_in_eval_expr(row, left)?),
            op: *op,
            right: Box::new(resolve_typeof_in_eval_expr(row, right)?),
        }),
        other => Ok(other.clone()),
    }
}

fn resolve_typeof_in_search_expr(row: &Value, expr: &SearchExpr) -> Result<SearchExpr, String> {
    match expr {
        SearchExpr::And(l, r) => Ok(SearchExpr::And(
            Box::new(resolve_typeof_in_search_expr(row, l)?),
            Box::new(resolve_typeof_in_search_expr(row, r)?),
        )),
        SearchExpr::Or(l, r) => Ok(SearchExpr::Or(
            Box::new(resolve_typeof_in_search_expr(row, l)?),
            Box::new(resolve_typeof_in_search_expr(row, r)?),
        )),
        SearchExpr::Not(inner) => Ok(SearchExpr::Not(Box::new(resolve_typeof_in_search_expr(
            row, inner,
        )?))),
        SearchExpr::Group(inner) => Ok(SearchExpr::Group(Box::new(
            resolve_typeof_in_search_expr(row, inner)?,
        ))),
        SearchExpr::FunctionFilter {
            function,
            op,
            value,
        } => Ok(SearchExpr::FunctionFilter {
            function: resolve_typeof_in_eval_expr(row, function)?,
            op: *op,
            value: value.clone(),
        }),
        SearchExpr::FieldFunctionFilter {
            field,
            op,
            function,
        } => Ok(SearchExpr::FieldFunctionFilter {
            field: field.clone(),
            op: *op,
            function: resolve_typeof_in_eval_expr(row, function)?,
        }),
        SearchExpr::BooleanFunction(e) => Ok(SearchExpr::BooleanFunction(
            resolve_typeof_in_eval_expr(row, e)?,
        )),
        SearchExpr::EvalPredicate(e) => {
            Ok(SearchExpr::EvalPredicate(resolve_typeof_in_eval_expr(row, e)?))
        }
        other => Ok(other.clone()),
    }
}

fn apply_where_stage(rows: Vec<Value>, condition: &SearchExpr) -> Result<Vec<Value>, String> {
    // Normalize `eval` / `where` predicates (including legacy UDM aliases while preserving
    // eval-created / already-OCSF fields) and delegate directly to `nanosiem-core`'s
    // battle-tested `apply_post_prevalence_commands` (full ClickHouse parity for computed
    // predicates like `bytes_out > bytes_in * 2`, `len(cmd) > 100`, `match`, `like`, `case`,
    // `coalesce`, `isnull`, `isnotnull`, `tonumber`, `tostring`, `cidrmatch`, etc.!).
    let norm = normalize_search_expr_aliases_for_rows(condition, &rows);
    if search_expr_contains_typeof(&norm) {
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let resolved_cond = resolve_typeof_in_search_expr(&row, &norm)?;
            let cmd = Command::Where {
                condition: resolved_cond,
            };
            let pp = apply_post_prevalence_commands(vec![row], &[cmd]).map_err(|e| e.to_string())?;
            out.extend(pp.results);
        }
        return Ok(out);
    }
    let cmd = Command::Where { condition: norm };
    let pp = apply_post_prevalence_commands(rows, &[cmd]).map_err(|e| e.to_string())?;
    Ok(pp.results)
}

fn apply_eval_stage(
    rows: Vec<Value>,
    assignments: &[nanosiem_core::query::EvalAssignment],
) -> Result<Vec<Value>, String> {
    let mut created_in_stage: HashSet<String> = HashSet::new();
    let normalized: Vec<nanosiem_core::query::EvalAssignment> = assignments
        .iter()
        .map(|a| {
            let expr = normalize_eval_expr_aliases_for_rows(&a.expression, &rows, &created_in_stage);
            created_in_stage.insert(a.field.trim().to_string());
            nanosiem_core::query::EvalAssignment {
                field: a.field.clone(),
                expression: expr,
            }
        })
        .collect();
    if normalized
        .iter()
        .any(|a| eval_expr_contains_typeof(&a.expression))
    {
        let mut budget = EvalStringBudget::for_stage();
        let mut out = Vec::with_capacity(rows.len());
        for (idx, mut row) in rows.into_iter().enumerate() {
            if idx % 256 == 0 {
                check_post_pipe_cancelled()?;
            }
            budget.begin_row();
            for a in &normalized {
                let resolved_expr = resolve_typeof_in_eval_expr(&row, &a.expression)?;
                if let EvalExpression::Literal(CoreValue::String(s)) = resolved_expr {
                    if let Some(obj) = row.as_object_mut() {
                        obj.insert(a.field.clone(), Value::String(s));
                    }
                } else {
                    validate_post_stage_expression(&resolved_expr).map_err(|e| e.to_string())?;
                    if let Some(obj) = row.as_object_mut() {
                        let val =
                            evaluate_eval_expression_with_budget(&resolved_expr, obj, &mut budget);
                        if let Some(err_msg) = budget.exceeded_error() {
                            return Err(err_msg.to_string());
                        }
                        obj.insert(a.field.clone(), val.unwrap_or(Value::Null));
                    }
                }
            }
            out.push(row);
        }
        return Ok(out);
    }
    let cmd = Command::Eval {
        assignments: normalized,
    };
    let pp = apply_post_prevalence_commands(rows, &[cmd]).map_err(|e| e.to_string())?;
    Ok(pp.results)
}

/// Evaluate an `EvalExpression` over a slice of row references in-place with zero row cloning.
fn eval_expr_batch(rows: &[&Value], expr: &EvalExpression) -> Result<Vec<Value>, String> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let empty_created = HashSet::new();
    let normalized = normalize_eval_expr_aliases_for_rows(expr, rows, &empty_created);
    let has_typeof = eval_expr_contains_typeof(&normalized);
    if !has_typeof {
        validate_post_stage_expression(&normalized).map_err(|e| e.to_string())?;
    }
    let mut budget = EvalStringBudget::for_stage();
    let mut out = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        if idx % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        budget.begin_row();
        let val = if has_typeof {
            let resolved = resolve_typeof_in_eval_expr(row, &normalized)?;
            validate_post_stage_expression(&resolved).map_err(|e| e.to_string())?;
            row.as_object().and_then(|obj| {
                evaluate_eval_expression_with_budget(&resolved, obj, &mut budget)
            })
        } else {
            row.as_object().and_then(|obj| {
                evaluate_eval_expression_with_budget(&normalized, obj, &mut budget)
            })
        };
        if let Some(err_msg) = budget.exceeded_error() {
            return Err(err_msg.to_string());
        }
        out.push(val.unwrap_or(Value::Null));
    }
    Ok(out)
}

/// Evaluate a `SearchExpr` across every row in `rows` in-place with zero row cloning,
/// returning a `Vec<bool>` mask in one pass.
pub fn eval_condition_mask(rows: &[Value], condition: &SearchExpr) -> Result<Vec<bool>, String> {
    let norm = normalize_search_expr_aliases_for_rows(condition, rows);
    let has_typeof = search_expr_contains_typeof(&norm);
    if !has_typeof {
        // Validate condition syntax, functions, CIDRs, and regexes up front even on empty input.
        validate_post_stage_condition(&norm).map_err(|e| e.to_string())?;
    }
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut mask = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        if idx % 256 == 0 {
            check_post_pipe_cancelled()?;
        }
        let passed = if has_typeof {
            let resolved = resolve_typeof_in_search_expr(row, &norm)?;
            validate_post_stage_condition(&resolved).map_err(|e| e.to_string())?;
            evaluate_condition_on_json(&resolved, row)
        } else {
            evaluate_condition_on_json(&norm, row)
        };
        mask.push(passed);
    }
    Ok(mask)
}

fn normalize_eval_expr_aliases_for_rows<R: Borrow<Value>>(
    expr: &EvalExpression,
    rows: &[R],
    created_in_stage: &HashSet<String>,
) -> EvalExpression {
    match expr {
        EvalExpression::Field(f) => EvalExpression::Field(normalize_post_field_name_for_rows(
            f,
            rows,
            created_in_stage,
        )),
        EvalExpression::Literal(v) => EvalExpression::Literal(v.clone()),
        EvalExpression::BinaryOp { left, op, right } => EvalExpression::BinaryOp {
            left: Box::new(normalize_eval_expr_aliases_for_rows(
                left,
                rows,
                created_in_stage,
            )),
            op: *op,
            right: Box::new(normalize_eval_expr_aliases_for_rows(
                right,
                rows,
                created_in_stage,
            )),
        },
        EvalExpression::FunctionCall { name, args } => {
            let lower = name.to_ascii_lowercase();
            let norm_args: Vec<EvalExpression> = args
                .iter()
                .map(|a| normalize_eval_expr_aliases_for_rows(a, rows, created_in_stage))
                .collect();
            match lower.as_str() {
                "true" if norm_args.is_empty() => EvalExpression::Literal(CoreValue::Bool(true)),
                "false" if norm_args.is_empty() => EvalExpression::Literal(CoreValue::Bool(false)),
                // Keep `case(c1, v1, ..., [default])` flat so `nanosiem-core` evaluates it
                // iteratively in O(1) stack depth (eliminates 45k-deep nested `if(...)` SIGSEGV).
                _ => EvalExpression::FunctionCall {
                    name: name.clone(),
                    args: norm_args,
                },
            }
        }
    }
}

fn is_negated_comparator(op: Comparator) -> bool {
    matches!(
        op,
        Comparator::Ne
            | Comparator::NotContains
            | Comparator::NotStartsWith
            | Comparator::NotEndsWith
            | Comparator::NotLike
            | Comparator::NotRegex
    )
}

fn rows_contain_key<R: Borrow<Value>>(rows: &[R], key: &str) -> bool {
    rows.iter()
        .any(|r| r.borrow().as_object().is_some_and(|o| o.contains_key(key)))
}

/// Return the leading object root of a dotted field path (`root.sub...`) when it
/// can name a derived/nested row object (excluding the reserved `unmapped` and
/// `ext` spill namespaces, matching `get_row_field`, `Fable R2 P1-3`).
fn derived_object_root(key: &str) -> Option<&str> {
    key.split_once('.').map(|(root, _)| root).filter(|root| {
        !root.is_empty()
            && !root.eq_ignore_ascii_case("unmapped")
            && !root.eq_ignore_ascii_case("ext")
    })
}

/// Returns `true` when `key` exists verbatim as a top-level key in any row OR when
/// `key` is a dotted path (`root.sub...`) whose non-`unmapped`/`ext` root exists as a
/// JSON object in any row (e.g. `| spath output=j` followed by `j.user.type`, or
/// OTel `attributes.env` over `{"attributes": {"env": "prod"}}`, `Fable R2 P1-3`).
fn rows_contain_key_or_object_root<R: Borrow<Value>>(rows: &[R], key: &str) -> bool {
    let dot_root = derived_object_root(key);
    rows.iter().any(|r| {
        r.borrow().as_object().is_some_and(|o| {
            o.contains_key(key)
                || dot_root.is_some_and(|root| o.get(root).is_some_and(Value::is_object))
        })
    })
}

fn post_filter_candidate_fields<R: Borrow<Value>>(field: &str, rows: &[R]) -> Vec<String> {
    let trimmed = field.trim();
    if trimmed.is_empty() || rows_contain_key_or_object_root(rows, trimmed) {
        return vec![trimmed.to_string()];
    }
    if matches!(trimmed, "user" | "username" | "src_user") {
        let has_actor = rows_contain_key(rows, "actor.user.name");
        let has_user = rows_contain_key(rows, "user.name");
        return match (has_actor, has_user) {
            (true, true) => vec!["actor.user.name".to_string(), "user.name".to_string()],
            (false, true) => vec!["user.name".to_string()],
            _ => vec!["actor.user.name".to_string()],
        };
    }
    if trimmed == "domain" {
        let has_dns = rows_contain_key(rows, "query.hostname");
        let has_http = rows_contain_key(rows, "http_request.url.hostname");
        return match (has_dns, has_http) {
            (true, true) => vec![
                "query.hostname".to_string(),
                "http_request.url.hostname".to_string(),
            ],
            (false, true) => vec!["http_request.url.hostname".to_string()],
            _ => vec!["query.hostname".to_string()],
        };
    }
    vec![normalize_post_field_name(trimmed)]
}

fn normalize_search_expr_aliases_for_rows<R: Borrow<Value>>(
    expr: &SearchExpr,
    rows: &[R],
) -> SearchExpr {
    let empty_created = HashSet::new();
    match expr {
        SearchExpr::FieldFilter { field, op, value } => {
            let candidates = post_filter_candidate_fields(field, rows);
            if candidates.len() == 2 {
                let left = Box::new(SearchExpr::FieldFilter {
                    field: candidates[0].clone(),
                    op: *op,
                    value: value.clone(),
                });
                let right = Box::new(SearchExpr::FieldFilter {
                    field: candidates[1].clone(),
                    op: *op,
                    value: value.clone(),
                });
                if is_negated_comparator(*op) {
                    SearchExpr::Group(Box::new(SearchExpr::And(left, right)))
                } else {
                    SearchExpr::Group(Box::new(SearchExpr::Or(left, right)))
                }
            } else {
                SearchExpr::FieldFilter {
                    field: candidates.into_iter().next().unwrap_or_else(|| normalize_post_field_name(field)),
                    op: *op,
                    value: value.clone(),
                }
            }
        }
        SearchExpr::InList {
            field,
            values,
            negated,
        } => {
            let candidates = post_filter_candidate_fields(field, rows);
            if candidates.len() == 2 {
                let left = Box::new(SearchExpr::InList {
                    field: candidates[0].clone(),
                    values: values.clone(),
                    negated: *negated,
                });
                let right = Box::new(SearchExpr::InList {
                    field: candidates[1].clone(),
                    values: values.clone(),
                    negated: *negated,
                });
                if *negated {
                    SearchExpr::Group(Box::new(SearchExpr::And(left, right)))
                } else {
                    SearchExpr::Group(Box::new(SearchExpr::Or(left, right)))
                }
            } else {
                SearchExpr::InList {
                    field: candidates.into_iter().next().unwrap_or_else(|| normalize_post_field_name(field)),
                    values: values.clone(),
                    negated: *negated,
                }
            }
        }
        SearchExpr::FunctionFilter {
            function,
            op,
            value,
        } => SearchExpr::FunctionFilter {
            function: normalize_eval_expr_aliases_for_rows(function, rows, &empty_created),
            op: *op,
            value: value.clone(),
        },
        SearchExpr::FieldFunctionFilter {
            field,
            op,
            function,
        } => SearchExpr::FieldFunctionFilter {
            field: normalize_post_field_name_for_rows(field, rows, &empty_created),
            op: *op,
            function: normalize_eval_expr_aliases_for_rows(function, rows, &empty_created),
        },
        SearchExpr::BooleanFunction(f) => SearchExpr::BooleanFunction(
            normalize_eval_expr_aliases_for_rows(f, rows, &empty_created),
        ),
        SearchExpr::EvalPredicate(f) => SearchExpr::EvalPredicate(
            normalize_eval_expr_aliases_for_rows(f, rows, &empty_created),
        ),
        SearchExpr::And(l, r) => SearchExpr::And(
            Box::new(normalize_search_expr_aliases_for_rows(l, rows)),
            Box::new(normalize_search_expr_aliases_for_rows(r, rows)),
        ),
        SearchExpr::Or(l, r) => SearchExpr::Or(
            Box::new(normalize_search_expr_aliases_for_rows(l, rows)),
            Box::new(normalize_search_expr_aliases_for_rows(r, rows)),
        ),
        SearchExpr::Not(inner) => {
            SearchExpr::Not(Box::new(normalize_search_expr_aliases_for_rows(inner, rows)))
        }
        SearchExpr::Group(inner) => {
            SearchExpr::Group(Box::new(normalize_search_expr_aliases_for_rows(inner, rows)))
        }
        other => other.clone(),
    }
}

fn normalize_post_field_name_for_rows<R: Borrow<Value>>(
    field: &str,
    rows: &[R],
    created_in_stage: &HashSet<String>,
) -> String {
    let trimmed = field.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Preserve eval-created / already-present top-level keys AND dotted paths into
    // derived/nested JSON objects (e.g. `spath output=j` -> `j.user.type`, OTel
    // `attributes.env`, `A3.9` + `Fable R2 P1-3`).
    if created_in_stage.contains(trimmed)
        || derived_object_root(trimmed).is_some_and(|root| created_in_stage.contains(root))
        || rows_contain_key_or_object_root(rows, trimmed)
    {
        return trimmed.to_string();
    }
    if matches!(trimmed, "user" | "username" | "src_user") {
        if rows_contain_key(rows, "user.name") && !rows_contain_key(rows, "actor.user.name") {
            return "user.name".to_string();
        }
    }
    if trimmed == "domain"
        && rows_contain_key(rows, "http_request.url.hostname")
        && !rows_contain_key(rows, "query.hostname")
    {
        return "http_request.url.hostname".to_string();
    }
    normalize_post_field_name(trimmed)
}

fn normalize_post_field_name(field: &str) -> String {
    let trimmed = field.trim();
    match trimmed {
        "_time" | "time" | "timestamp" => "timestamp".to_string(),
        "_id" | "id" => "id".to_string(),
        "_raw" => "raw_data".to_string(),
        "sourcetype" => "source_type".to_string(),
        other => map_udm_to_ocsf_field(other).into_owned(),
    }
}

fn apply_sort_stage(rows: &mut Vec<Value>, fields: &[SortField], limit: Option<usize>) {
    rows.sort_by(|a, b| {
        for sf in fields {
            let av = resolve_row_field(a, &sf.field);
            let bv = resolve_row_field(b, &sf.field);
            // Carbon-13 P1-9: match DuckDB `NULLS LAST` on BOTH ascending and descending sorts
            // (previously `cmp.reverse()` flipped missing/NULL values to sort FIRST on DESC).
            let ordered = match (av.as_deref(), bv.as_deref()) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(x), Some(y)) => {
                    let c = cmp_json_values(x, y);
                    if sf.descending { c.reverse() } else { c }
                }
            };
            if ordered != Ordering::Equal {
                return ordered;
            }
        }
        Ordering::Equal
    });
    if let Some(n) = limit {
        rows.truncate(n);
    }
}

fn apply_dedup_stage(rows: Vec<Value>, fields: &[String], keep_first: bool) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let iter: Box<dyn Iterator<Item = Value>> = if keep_first {
        Box::new(rows.into_iter())
    } else {
        Box::new(rows.into_iter().rev())
    };
    for row in iter {
        let key = build_group_key(&row, Some(fields));
        if seen.insert(key) {
            out.push(row);
        }
    }
    if !keep_first {
        out.reverse();
    }
    out
}

fn apply_rename_stage(rows: &mut [Value], mappings: &[FieldRename]) {
    for row in rows {
        if let Some(obj) = row.as_object_mut() {
            for m in mappings {
                let is_id_alias =
                    m.from.eq_ignore_ascii_case("id") || m.from.eq_ignore_ascii_case("_id");
                let mut moved = false;
                if let Some(val) = obj.remove(&m.from) {
                    obj.insert(m.to.clone(), val);
                    moved = true;
                } else {
                    let norm = normalize_post_field_name(&m.from);
                    if norm != m.from {
                        if let Some(val) = obj.remove(&norm) {
                            obj.insert(m.to.clone(), val);
                            moved = true;
                        }
                    }
                    if !moved {
                        let mapped = map_udm_to_ocsf_field(&m.from);
                        if mapped.as_ref() != m.from && mapped.as_ref() != norm {
                            if let Some(val) = obj.remove(mapped.as_ref()) {
                                obj.insert(m.to.clone(), val);
                                moved = true;
                            }
                        }
                    }
                    if !moved && is_id_alias {
                        if let Some(val) = obj.remove("id").or_else(|| obj.remove("_id")) {
                            obj.insert(m.to.clone(), val);
                            moved = true;
                        }
                    }
                }
                // When `id` or `_id` is renamed away, also drop its paired envelope copy so
                // `finalize_post_pipeline_row_for_ui` never resurrects `"id"` from `"_id"` (NAN-6241).
                if moved && is_id_alias {
                    if !m.to.eq_ignore_ascii_case("_id") {
                        obj.remove("_id");
                    }
                    if !m.to.eq_ignore_ascii_case("id") {
                        obj.remove("id");
                    }
                }
            }
        }
    }
}

fn apply_table_stage(rows: Vec<Value>, fields: &[TableField]) -> (Vec<Value>, Vec<String>) {
    if fields.len() == 1 && fields[0].name == "*" {
        return (rows, Vec::new());
    }
    let mut col_order = Vec::new();
    for tf in fields {
        if !tf.name.contains('*') {
            col_order.push(tf.alias.clone().unwrap_or_else(|| tf.name.clone()));
        }
    }
    let projected = rows
        .into_iter()
        .map(|row| {
            let mut new_obj = Map::new();
            for tf in fields {
                if tf.name == "*" {
                    if let Some(m) = row.as_object() {
                        for (k, v) in m {
                            new_obj.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                    continue;
                }
                if tf.name.contains('*') {
                    if let Some(m) = row.as_object() {
                        for (k, v) in m {
                            if glob_matches(&tf.name, k) {
                                new_obj.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    continue;
                }
                let out_name = tf.alias.as_deref().unwrap_or(&tf.name);
                let val = resolve_row_field(&row, &tf.name)
                    .or_else(|| resolve_row_field(&row, &normalize_post_field_name(&tf.name)))
                    .map(Cow::into_owned)
                    .unwrap_or(Value::Null);
                new_obj.insert(out_name.to_string(), val);
            }
            Value::Object(new_obj)
        })
        .collect();
    (projected, col_order)
}

fn apply_fields_stage(rows: Vec<Value>, fields: &[String], keep: bool) -> Vec<Value> {
    rows.into_iter()
        .map(|row| {
            let Some(obj) = row.as_object() else {
                return row;
            };
            let mut new_obj = Map::new();
            if keep {
                for f in fields {
                    if f.contains('*') {
                        for (k, v) in obj {
                            if glob_matches(f, k) {
                                new_obj.insert(k.clone(), v.clone());
                            }
                        }
                    } else if let Some(v) = resolve_row_field(&row, f)
                        .or_else(|| resolve_row_field(&row, &normalize_post_field_name(f)))
                    {
                        new_obj.insert(f.clone(), v.into_owned());
                    }
                }
            } else {
                for (k, v) in obj {
                    let excluded = fields.iter().any(|f| {
                        if f.contains('*') {
                            glob_matches(f, k)
                        } else if f == k {
                            true
                        } else if (f.eq_ignore_ascii_case("id") || f.eq_ignore_ascii_case("_id"))
                            && (k == "id" || k == "_id")
                        {
                            // Dropping `id` or `_id` (case-insensitive) must drop both paired
                            // envelope keys so `finalize_post_pipeline_row_for_ui` never
                            // resurrects `"id"` from `"_id"` (NAN-6241).
                            true
                        } else if !obj.contains_key(f) {
                            let norm = normalize_post_field_name(f);
                            if norm != *f && norm == *k {
                                true
                            } else {
                                let mapped = map_udm_to_ocsf_field(f);
                                mapped.as_ref() != f && mapped.as_ref() == k
                            }
                        } else {
                            false
                        }
                    });
                    if !excluded {
                        new_obj.insert(k.clone(), v.clone());
                    }
                }
            }
            Value::Object(new_obj)
        })
        .collect()
}

fn apply_bin_stage(
    rows: Vec<Value>,
    span: &BinSpan,
    field: Option<&str>,
    alias: Option<&str>,
) -> Result<Vec<Value>, String> {
    match span {
        BinSpan::Time(dur) => {
            let span_ms = (dur.as_millis() as i64).max(1_000);
            let out_col = alias
                .or(field)
                .unwrap_or("time_bucket")
                .to_string();
            Ok(rows
                .into_iter()
                .map(|mut row| {
                    if let Some(ts_ms) = extract_row_timestamp_ms(&row) {
                        let bucket_ms = ts_ms.div_euclid(span_ms) * span_ms;
                        let iso = format_epoch_ms_rfc3339(bucket_ms);
                        if let Some(obj) = row.as_object_mut() {
                            obj.insert(out_col.clone(), Value::String(iso.clone()));
                            obj.insert("time_bucket".to_string(), Value::String(iso));
                            obj.insert("_time_bucket_ms".to_string(), json!(bucket_ms));
                        }
                    }
                    row
                })
                .collect())
        }
        BinSpan::Numeric(step) => {
            if *step <= 0.0 || !step.is_finite() {
                return Err("`bin` numeric span must be positive".to_string());
            }
            let src = field.ok_or_else(|| "Numeric `bin` requires a field name".to_string())?;
            let out_col = alias.unwrap_or(src).to_string();
            Ok(rows
                .into_iter()
                .map(|mut row| {
                    if let Some(v) = resolve_row_field(&row, src).as_deref().and_then(json_to_f64) {
                        let binned = (v / *step).floor() * *step;
                        if let Some(obj) = row.as_object_mut() {
                            obj.insert(out_col.clone(), f64_to_json(binned));
                        }
                    }
                    row
                })
                .collect())
        }
        BinSpan::Bins(n) => {
            let bins = (*n).max(1) as i64;
            let ts_list: Vec<i64> = rows
                .iter()
                .filter_map(extract_row_timestamp_ms)
                .collect();
            let span_ms = match (ts_list.iter().min(), ts_list.iter().max()) {
                (Some(&lo), Some(&hi)) if hi > lo => ((hi - lo) / bins).max(1_000),
                _ => 60_000,
            };
            let out_col = alias.or(field).unwrap_or("time_bucket").to_string();
            Ok(rows
                .into_iter()
                .map(|mut row| {
                    if let Some(ts_ms) = extract_row_timestamp_ms(&row) {
                        let bucket_ms = ts_ms.div_euclid(span_ms) * span_ms;
                        let iso = format_epoch_ms_rfc3339(bucket_ms);
                        if let Some(obj) = row.as_object_mut() {
                            obj.insert(out_col.clone(), Value::String(iso.clone()));
                            obj.insert("time_bucket".to_string(), Value::String(iso));
                            obj.insert("_time_bucket_ms".to_string(), json!(bucket_ms));
                        }
                    }
                    row
                })
                .collect())
        }
    }
}

// ============================================================================
// Stage 12: `format`, `return`, `risk`, `lookup`, `inputlookup`, `prevalence`
// ============================================================================

fn apply_format_stage(
    rows: Vec<Value>,
    maxresults: Option<usize>,
    row_sep: &str,
    col_sep: &str,
) -> Vec<Value> {
    let cap = maxresults.unwrap_or(100);
    let mut formatted_rows = Vec::new();
    for row in rows.into_iter().take(cap) {
        let Some(obj) = row.as_object() else {
            continue;
        };
        let mut pairs = Vec::new();
        for (k, v) in obj {
            if is_system_metadata_key(k) || !is_non_empty_json_value(v) {
                continue;
            }
            let escaped = json_to_raw_string(v).replace('"', "\\\"");
            pairs.push(format!("{k}=\"{escaped}\""));
        }
        if !pairs.is_empty() {
            formatted_rows.push(format!("( {} )", pairs.join(col_sep)));
        }
    }
    let search_str = formatted_rows.join(row_sep);
    vec![json!({ "search": search_str })]
}

fn apply_return_stage(
    rows: Vec<Value>,
    count: usize,
    fields: &[String],
) -> (Vec<Value>, Vec<String>) {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        if out.len() >= count {
            break;
        }
        let mut obj = Map::new();
        if fields.is_empty() {
            if let Some(m) = row.as_object() {
                for (k, v) in m {
                    if !is_system_metadata_key(k) {
                        obj.insert(k.clone(), v.clone());
                    }
                }
            }
        } else {
            for f in fields {
                if let Some(v) = resolve_row_field(&row, f) {
                    obj.insert(f.clone(), v.into_owned());
                }
            }
        }
        if obj.is_empty() {
            continue;
        }
        let val = Value::Object(obj);
        if seen.insert(val.to_string()) {
            out.push(val);
        }
    }
    (out, fields.to_vec())
}

fn apply_risk_stage(
    rows: Vec<Value>,
    score: &nanosiem_core::query::RiskScoreExpr,
    entity_field: Option<&str>,
    factor: Option<&EvalExpression>,
    weight: Option<f64>,
) -> Result<Vec<Value>, String> {
    let cmd = Command::Risk {
        score: score.clone(),
        entity_field: entity_field.map(str::to_string),
        factor: factor.cloned(),
        weight,
    };
    let pp = apply_post_prevalence_commands(rows, &[cmd]).map_err(|e| e.to_string())?;
    Ok(pp.results)
}

fn lookup_event_field_value<'a>(obj: &'a Map<String, Value>, event_field: &str) -> Option<&'a Value> {
    if let Some(v) = obj.get(event_field) {
        return (!v.is_null()).then_some(v);
    }
    let mut parts = event_field.split('.');
    let first = obj.get(parts.next()?)?;
    let v = parts.try_fold(first, |value, part| value.get(part))?;
    (!v.is_null()).then_some(v)
}

fn insert_indexed_lookup_output(
    obj: &mut Map<String, Value>,
    event_field: &str,
    output_fields: Option<&[String]>,
    output_renames: &[FieldRename],
    output_new: bool,
    source: &str,
    value: Value,
) {
    let target = output_renames
        .iter()
        .find(|r| r.from == source)
        .map_or(source, |r| r.to.as_str());
    let explicit = output_fields
        .is_some_and(|fields| fields.iter().any(|field| field == source));
    if !explicit
        && event_field
            .strip_prefix(target)
            .is_some_and(|rest| rest.starts_with('.'))
    {
        return;
    }
    if output_new && lookup_event_field_value(obj, target).is_some() {
        return;
    }
    obj.insert(target.to_string(), value);
}

/// `true` when a lookup target is an address to download, not the name of a stored table.
pub(crate) fn is_external_lookup_url(target: &str) -> bool {
    let trimmed = target.trim();
    trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn check_external_lookup_airgap(target: &str, air_gapped: bool) -> Result<(), String> {
    if air_gapped && is_external_lookup_url(target) {
        return Err(
            "Outbound URL lookups are disabled in air-gapped mode (AIRGAP_MODE=true)".to_string(),
        );
    }
    Ok(())
}

fn apply_lookup_stage(
    mut rows: Vec<Value>,
    table_name: &str,
    event_field: &str,
    key_field: &str,
    output_fields: Option<&[String]>,
    output_renames: &[FieldRename],
    output_new: bool,
    case_insensitive: bool,
    ctx: &PostPipeContext<'_>,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    check_external_lookup_airgap(
        table_name,
        nanosiem_core::ai_provider::airgap_mode_enabled(),
    )?;

    let effective_event_field = Command::lookup_event_field(event_field, key_field);
    let mapped_event_field = map_udm_to_ocsf_field(&effective_event_field).into_owned();
    let resolved_event_field = if mapped_event_field != effective_event_field
        && rows
            .iter()
            .any(|r| r.get(&mapped_event_field).is_some() && r.get(&effective_event_field).is_none())
    {
        mapped_event_field
    } else {
        effective_event_field
    };

    if let Some(indexed_table) = ctx.resolve_indexed_lookup_table(table_name) {
        let effective_key_field: Cow<'_, str> = if key_field.trim().is_empty() {
            Cow::Owned(
                indexed_table
                    .effective_key_column()
                    .unwrap_or_else(|| "indicator".to_string()),
            )
        } else {
            Cow::Borrowed(key_field)
        };
        // Resolve empty-string sentinels emitted by auto-key `ioc in lookup("<table>")` lowering.
        let resolved_output_fields: Option<Vec<String>> = output_fields.map(|fields| {
            fields
                .iter()
                .map(|f| {
                    if f.is_empty() {
                        effective_key_field.as_ref().to_string()
                    } else {
                        f.clone()
                    }
                })
                .collect()
        });
        let resolved_output_renames: Vec<FieldRename> = output_renames
            .iter()
            .map(|r| FieldRename {
                from: if r.from.is_empty() {
                    effective_key_field.as_ref().to_string()
                } else {
                    r.from.clone()
                },
                to: r.to.clone(),
            })
            .collect();
        let eff_output_fields = resolved_output_fields.as_deref();

        // Zero-clone O(1) enrichment directly against cached `Arc<IndexedLookupTable>`!
        let index = indexed_table.index_for(effective_key_field.as_ref(), case_insensitive);
        for row in rows.iter_mut() {
            let key_str: String = match resolve_row_field(row, &resolved_event_field) {
                Some(v) => match v.as_ref() {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    Value::Array(items) => match items.first() {
                        Some(first) if is_non_empty_json_value(first) => json_to_raw_string(first),
                        _ => continue,
                    },
                    _ => continue,
                },
                None => continue,
            };
            let Some(obj) = row.as_object_mut() else {
                continue;
            };
            if let Some(matched_row) =
                indexed_table.get_object_via_index(&index, key_str.as_str(), case_insensitive)
            {
                match eff_output_fields {
                    Some(fields) => {
                        for field_name in fields {
                            let value = matched_row
                                .get(field_name)
                                .cloned()
                                .unwrap_or(Value::Null);
                            insert_indexed_lookup_output(
                                obj,
                                &resolved_event_field,
                                eff_output_fields,
                                &resolved_output_renames,
                                output_new,
                                field_name,
                                value,
                            );
                        }
                    }
                    None => {
                        for (field_name, field_value) in matched_row {
                            insert_indexed_lookup_output(
                                obj,
                                &resolved_event_field,
                                eff_output_fields,
                                &resolved_output_renames,
                                output_new,
                                field_name,
                                field_value.clone(),
                            );
                        }
                    }
                }
            } else if let Some(fields) = eff_output_fields {
                for field_name in fields {
                    insert_indexed_lookup_output(
                        obj,
                        &resolved_event_field,
                        eff_output_fields,
                        &resolved_output_renames,
                        output_new,
                        field_name,
                        Value::Null,
                    );
                }
            }
        }
        return Ok(rows);
    }

    // When a real lookup provider or lookup map is attached, referencing a nonexistent table
    // must fail loudly with an actionable list of available tables instead of silently passing
    // unenriched rows through.
    if ctx.lookup_provider.is_some() || ctx.lookups.is_some() {
        let mut available: BTreeSet<String> = BTreeSet::new();
        if let Some(map) = ctx.lookups {
            for k in map.keys() {
                available.insert(k.clone());
            }
        }
        if let Some(provider) = ctx.lookup_provider {
            for name in provider.list_table_names() {
                available.insert(name);
            }
        }
        let avail_list: Vec<String> = available.into_iter().collect();
        return if avail_list.is_empty() {
            Err(format!(
                "Lookup table '{table_name}' does not exist (no lookup tables are currently defined)."
            ))
        } else {
            Err(format!(
                "Lookup table '{table_name}' does not exist. Available lookup tables: {}",
                avail_list.join(", ")
            ))
        };
    }

    warnings.push(QueryWarningOutput {
        severity: "info".to_string(),
        code: "LOOKUP_UNAVAILABLE".to_string(),
        message: format!(
            "Lookup table '{table_name}' is not loaded in stateless nano-ocsf mode; passing {} rows through unenriched",
            rows.len()
        ),
        suggestion: Some(
            "Register lookup rows via NanoOcsfBackend::with_lookup_provider or join against an indexed OCSF source with `| join`".to_string(),
        ),
        impact: Some("Lookup output columns were not appended".to_string()),
    });
    Ok(rows)
}

#[allow(clippy::too_many_arguments)]
fn apply_inputlookup_stage(
    mut rows: Vec<Value>,
    url: &UrlTemplate,
    format: InputLookupFormat,
    key_field: Option<&str>,
    timeout_secs: u32,
    max_rows: usize,
    cache_ttl_secs: u32,
    ctx: &PostPipeContext<'_>,
    warnings: &mut Vec<QueryWarningOutput>,
) -> Result<Vec<Value>, String> {
    let target = url.template.as_str();
    check_external_lookup_airgap(target, nanosiem_core::ai_provider::airgap_mode_enabled())?;

    let params = InputLookupParams {
        url: url.clone(),
        format,
        key_field: key_field.map(str::to_string),
        timeout_secs,
        max_rows,
        cache_ttl_secs,
    };

    if let Some(provider) = ctx.lookup_provider {
        if let Some(exec_res) = provider.execute_inputlookup(ctx.tenant_id, rows.clone(), &params) {
            let (out_rows, exec_warnings) = exec_res?;
            for msg in exec_warnings {
                warnings.push(QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "INPUTLOOKUP_WARNING".to_string(),
                    message: msg,
                    suggestion: None,
                    impact: None,
                });
            }
            return Ok(out_rows);
        }
    }

    if let Some(indexed_table) = ctx.resolve_indexed_lookup_table(target) {
        let table_rows = indexed_table.rows();
        if table_rows.len() > max_rows {
            warnings.push(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "INPUTLOOKUP_TRUNCATED".to_string(),
                message: format!(
                    "`inputlookup {target}` returned {} rows and was capped at max_rows={max_rows}",
                    table_rows.len()
                ),
                suggestion: Some("Raise `max_rows` on `inputlookup` or filter the lookup source".to_string()),
                impact: Some("Lookup rows beyond max_rows were omitted".to_string()),
            });
        }
        if let Some(kf) = key_field {
            if table_rows.len() <= max_rows {
                // Zero-clone O(1) enrichment via cached `IndexedLookupTable` index!
                let index = indexed_table.index_for(kf, false);
                for row in &mut rows {
                    if let Some(kv) = resolve_row_field(row, kf).map(|v| json_to_raw_string(v.as_ref())) {
                        if let Some(found) = indexed_table.get_object_via_index(&index, &kv, false) {
                            if let Some(obj) = row.as_object_mut() {
                                for (k, v) in found {
                                    if k != kf {
                                        obj.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                // Capped enrichment mode when table exceeds `max_rows`.
                let mut index: HashMap<String, &Map<String, Value>> = HashMap::new();
                for tr in table_rows.iter().take(max_rows) {
                    if let Some(obj) = tr.as_object() {
                        if let Some(kv) = obj.get(kf).map(json_to_raw_string) {
                            index.entry(kv).or_insert(obj);
                        }
                    }
                }
                for row in &mut rows {
                    if let Some(kv) = resolve_row_field(row, kf).map(|v| json_to_raw_string(v.as_ref())) {
                        if let Some(found) = index.get(&kv) {
                            if let Some(obj) = row.as_object_mut() {
                                for (k, v) in *found {
                                    if k != kf {
                                        obj.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return Ok(rows);
        } else {
            return Ok(table_rows.iter().take(max_rows).cloned().collect());
        }
    }

    // Match `apply_lookup_stage`: when a real lookup provider or lookup map is attached and the
    // caller referenced a named lookup table (not an external HTTP(S) URL), fail loudly with an
    // actionable list of available tables instead of returning a misleading "stateless mode" 200.
    let target_trimmed = target.trim();
    let is_external_url = target_trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || target_trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    if !is_external_url && (ctx.lookup_provider.is_some() || ctx.lookups.is_some()) {
        let mut available: BTreeSet<String> = BTreeSet::new();
        if let Some(map) = ctx.lookups {
            for k in map.keys() {
                available.insert(k.clone());
            }
        }
        if let Some(provider) = ctx.lookup_provider {
            for name in provider.list_table_names() {
                available.insert(name);
            }
        }
        let display_target = if target_trimmed
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("lookup://"))
        {
            &target_trimmed[9..]
        } else {
            target_trimmed
        };
        let avail_list: Vec<String> = available.into_iter().collect();
        return if avail_list.is_empty() {
            Err(format!(
                "Lookup table '{display_target}' does not exist (no lookup tables are currently defined)."
            ))
        } else {
            Err(format!(
                "Lookup table '{display_target}' does not exist. Available lookup tables: {}",
                avail_list.join(", ")
            ))
        };
    }

    warnings.push(QueryWarningOutput {
        severity: "info".to_string(),
        code: "INPUTLOOKUP_UNAVAILABLE".to_string(),
        message: format!(
            "Inputlookup source '{target}' is not configured in stateless nano-ocsf mode"
        ),
        suggestion: Some(
            "Configure lookup table data or query OCSF sources directly".to_string(),
        ),
        impact: Some(if key_field.is_some() {
            "Rows passed through without external lookup enrichment".to_string()
        } else {
            "Returned empty result set".to_string()
        }),
    });
    Ok(if key_field.is_some() {
        rows
    } else {
        Vec::new()
    })
}

fn collect_row_field_strings<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) if !s.trim().is_empty() => out.push(s.as_str()),
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if !s.trim().is_empty() {
                        out.push(s);
                    }
                }
            }
        }
        _ => {}
    }
}

fn apply_prevalence_stage(
    rows: Vec<Value>,
    target_field: Option<&str>,
    conditions: &[PrevalenceCondition],
    ctx: &PostPipeContext<'_>,
    rarity_threshold: u64,
    tracking: PrevalenceTrackingFlags,
) -> Vec<Value> {
    let Some(snap) = ctx.prevalence else {
        // Fail closed when filter conditions are present so missing/warming/RBAC-withheld
        // snapshots never cause detection alert storms.
        return if conditions.is_empty() {
            rows
        } else {
            Vec::new()
        };
    };
    let kind_enabled = |k: PrevalenceEntityKind| tracking.allows_kind(k) && snap.tracks_kind(k);

    let mut out = Vec::with_capacity(rows.len());
    for mut row in rows {
        let is_web = is_web_json_row(&row);
        let mut host_count: Option<u64> = None;
        let mut first_seen_ms: Option<i64> = None;
        let mut event_count: Option<u64> = None;
        let mut per_kind: HashMap<PrevalenceEntityKind, (u64, Option<i64>, u64)> = HashMap::new();

        let mut record_hit =
            |kind: PrevalenceEntityKind, hc: u64, fs: Option<i64>, ec: u64| {
                if host_count.is_none_or(|cur| hc < cur) {
                    host_count = Some(hc);
                    first_seen_ms = fs;
                    event_count = Some(ec);
                }
                per_kind
                    .entry(kind)
                    .and_modify(|cur| {
                        if hc < cur.0
                            || (hc == cur.0
                                && fs.unwrap_or(i64::MAX) > cur.1.unwrap_or(i64::MAX))
                        {
                            *cur = (hc, fs, ec);
                        }
                    })
                    .or_insert((hc, fs, ec));
            };

        let mut probe_normalized = |kind: PrevalenceEntityKind, norm: &str| {
            if norm.is_empty() || !kind_enabled(kind) {
                return;
            }
            if let Some(rec) = snap.lookup_record_for_tenant(ctx.tenant_id, kind, norm) {
                record_hit(
                    kind,
                    rec.host_count as u64,
                    Some(rec.first_seen_ms),
                    rec.event_count,
                );
            } else {
                // Valid normalized entity for a tracked kind absent from the tenant's
                // snapshot/disk index -> NOVEL (`host_count = 1`), matching Gear-1 parity.
                record_hit(kind, 1, None, 0);
            }
        };

        if let Some(tf) = target_field {
            let lower_tf = tf.to_ascii_lowercase();
            let mut kind = if lower_tf.contains("registered_domain") || lower_tf.contains("etld") {
                PrevalenceEntityKind::RegisteredDomain
            } else if lower_tf.contains("parent_child") || lower_tf.contains("parent->child") {
                PrevalenceEntityKind::ParentChildProcess
            } else if lower_tf == "process.name"
                || lower_tf == "process_name"
                || lower_tf == "process.file.name"
                || lower_tf == "process.file.path"
                || lower_tf == "actor.process.name"
                || lower_tf == "actor.process.file.name"
                || lower_tf == "actor.process.file.path"
            {
                PrevalenceEntityKind::ProcessName
            } else if lower_tf.contains("web_src_ip")
                || lower_tf.contains("x_forwarded_for")
                || lower_tf.contains("client_ip")
            {
                PrevalenceEntityKind::WebSrcIp
            } else if lower_tf == "src_endpoint.ip" || lower_tf.contains("src_ip") {
                PrevalenceEntityKind::SrcIp
            } else if lower_tf.contains("ip") {
                PrevalenceEntityKind::DestIp
            } else if lower_tf.contains("hash") {
                PrevalenceEntityKind::FileHash
            } else {
                PrevalenceEntityKind::Domain
            };
            // On bare (non-filter) `| prevalence src_endpoint.ip`, route web rows to `WebSrcIp`.
            if conditions.is_empty() && kind == PrevalenceEntityKind::SrcIp && is_web {
                kind = PrevalenceEntityKind::WebSrcIp;
            }

            if let Some(val) = resolve_row_field(&row, tf) {
                if kind == PrevalenceEntityKind::WebSrcIp {
                    if let Some(ip) = extract_first_public_xff_value(val.as_ref()) {
                        probe_normalized(kind, &ip);
                    }
                } else {
                    let mut raw_values = Vec::new();
                    collect_row_field_strings(val.as_ref(), &mut raw_values);
                    for raw in raw_values {
                        if let Some(norm) = normalize_prevalence_lookup_strict(kind, raw) {
                            probe_normalized(kind, &norm);
                        }
                    }
                }
            }
        } else {
            let mut probe_cols: Vec<(&str, PrevalenceEntityKind)> = Vec::with_capacity(24);
            if kind_enabled(PrevalenceEntityKind::FileHash) {
                for &col in PREVALENCE_HASH_COLUMNS {
                    probe_cols.push((col, PrevalenceEntityKind::FileHash));
                }
            }
            if kind_enabled(PrevalenceEntityKind::Domain) {
                for &col in PREVALENCE_DOMAIN_COLUMNS {
                    probe_cols.push((col, PrevalenceEntityKind::Domain));
                }
            }
            if kind_enabled(PrevalenceEntityKind::RegisteredDomain) {
                for &col in PREVALENCE_DOMAIN_COLUMNS {
                    probe_cols.push((col, PrevalenceEntityKind::RegisteredDomain));
                }
            }
            if kind_enabled(PrevalenceEntityKind::DestIp) {
                for &col in PREVALENCE_DST_IP_COLUMNS {
                    probe_cols.push((col, PrevalenceEntityKind::DestIp));
                }
            }
            // Non-web rows ONLY probe `SrcIp`; web rows ONLY probe `WebSrcIp` below.
            if !is_web && kind_enabled(PrevalenceEntityKind::SrcIp) {
                for &col in PREVALENCE_SRC_IP_COLUMNS {
                    probe_cols.push((col, PrevalenceEntityKind::SrcIp));
                }
            }
            if kind_enabled(PrevalenceEntityKind::ProcessName) {
                for &col in OCSF_PROCESS_COLUMNS {
                    probe_cols.push((col, PrevalenceEntityKind::ProcessName));
                }
            }

            for (col, kind) in probe_cols {
                let Some(val) = resolve_row_field(&row, col) else {
                    continue;
                };
                let mut raw_values = Vec::new();
                collect_row_field_strings(val.as_ref(), &mut raw_values);
                for raw in raw_values {
                    if let Some(norm) = normalize_prevalence_lookup_strict(kind, raw) {
                        probe_normalized(kind, &norm);
                    }
                }
            }

            // Probe `WebSrcIp` ONLY on web rows (`is_web_json_row`): prefer
            // `http_request.x_forwarded_for` first public hop, falling back to
            // `src_endpoint.ip` only when XFF carries no public IP.
            if is_web && kind_enabled(PrevalenceEntityKind::WebSrcIp) {
                let web_ip = get_row_field(&row, "http_request.x_forwarded_for")
                    .and_then(extract_first_public_xff_value)
                    .or_else(|| {
                        get_row_field(&row, "src_endpoint.ip")
                            .and_then(extract_first_public_xff_value)
                    });
                if let Some(ip) = web_ip {
                    probe_normalized(PrevalenceEntityKind::WebSrcIp, &ip);
                }
            }

            // Probe `ParentChildProcess` across all `OCSF_PARENT_PROCESS_COLUMNS` and
            // `OCSF_PROCESS_COLUMNS` (including `*.file.name` and `*.file.path`).
            if kind_enabled(PrevalenceEntityKind::ParentChildProcess) {
                let child = OCSF_PROCESS_COLUMNS.iter().find_map(|&col| {
                    let s = get_row_field(&row, col)?.as_str()?;
                    nano_spool::types::normalize_process_basename(s)?;
                    Some(s)
                });
                if let Some(c) = child {
                    let pair = OCSF_PARENT_PROCESS_COLUMNS.iter().find_map(|&col| {
                        let p = get_row_field(&row, col)?.as_str()?;
                        nano_spool::types::format_parent_child_process(p, c)
                    });
                    if let Some(pair) = pair {
                        probe_normalized(PrevalenceEntityKind::ParentChildProcess, &pair);
                    }
                }
            }
        }

        if let Some(obj) = row.as_object_mut() {
            if let Some(hc) = host_count {
                let eff_threshold = rarity_threshold.max(1);
                let eff_threshold_u32 = u32::try_from(eff_threshold).unwrap_or(u32::MAX);
                let hc_u32 = u32::try_from(hc).unwrap_or(u32::MAX);
                obj.insert("prevalence_host_count".to_string(), json!(hc));
                obj.insert("host_count".to_string(), json!(hc));
                obj.insert("is_rare".to_string(), json!(hc < eff_threshold));
                obj.insert(
                    "prevalence_rarity".to_string(),
                    Value::String(
                        PrevalenceRecord::rarity_label_for_host_count(hc_u32, eff_threshold_u32)
                            .to_string(),
                    ),
                );
            }
            if let Some(fs) = first_seen_ms {
                obj.insert("prevalence_first_seen_ms".to_string(), json!(fs));
                obj.insert(
                    "prevalence_first_seen".to_string(),
                    Value::String(format_epoch_ms_rfc3339(fs)),
                );
            }
            if let Some(ec) = event_count {
                obj.insert("total_occurrences".to_string(), json!(ec));
            }
        }

        let prevalence_now_ms = ctx.prevalence_reference_ms.unwrap_or(ctx.now_ms);
        let anchored_ref_ms = ctx.prevalence_reference_ms;
        let passes = conditions.iter().all(|c| {
            // Novel artifact extracted on the row (`fs == None`) uses effective `first_seen_ms`
            // of `prevalence_now_ms` (matching Gear-1 parity), while rows lacking an artifact of the
            // condition's kind evaluate to `None` -> `false`.
            let lhs = match c.field {
                PrevalenceField::HashPrevalence => per_kind
                    .get(&PrevalenceEntityKind::FileHash)
                    .map(|(hc, _, _)| *hc as i64),
                PrevalenceField::HashFirstSeen => per_kind
                    .get(&PrevalenceEntityKind::FileHash)
                    .map(|(_, fs, _)| fs.unwrap_or(prevalence_now_ms)),
                PrevalenceField::DomainPrevalence => per_kind
                    .get(&PrevalenceEntityKind::Domain)
                    .map(|(hc, _, _)| *hc as i64),
                PrevalenceField::DomainFirstSeen => per_kind
                    .get(&PrevalenceEntityKind::Domain)
                    .map(|(_, fs, _)| fs.unwrap_or(prevalence_now_ms)),
                PrevalenceField::RegisteredDomainPrevalence => per_kind
                    .get(&PrevalenceEntityKind::RegisteredDomain)
                    .map(|(hc, _, _)| *hc as i64),
                PrevalenceField::RegisteredDomainFirstSeen => per_kind
                    .get(&PrevalenceEntityKind::RegisteredDomain)
                    .map(|(_, fs, _)| fs.unwrap_or(prevalence_now_ms)),
                PrevalenceField::IpPrevalence => per_kind
                    .get(&PrevalenceEntityKind::DestIp)
                    .map(|(hc, _, _)| *hc as i64),
                PrevalenceField::IpFirstSeen => per_kind
                    .get(&PrevalenceEntityKind::DestIp)
                    .map(|(_, fs, _)| fs.unwrap_or(prevalence_now_ms)),
                PrevalenceField::SrcIpPrevalence => per_kind
                    .get(&PrevalenceEntityKind::SrcIp)
                    .map(|(hc, _, _)| *hc as i64),
                PrevalenceField::SrcIpFirstSeen => per_kind
                    .get(&PrevalenceEntityKind::SrcIp)
                    .map(|(_, fs, _)| fs.unwrap_or(prevalence_now_ms)),
                PrevalenceField::WebSrcIpPrevalence => per_kind
                    .get(&PrevalenceEntityKind::WebSrcIp)
                    .map(|(hc, _, _)| *hc as i64),
                PrevalenceField::WebSrcIpFirstSeen => per_kind
                    .get(&PrevalenceEntityKind::WebSrcIp)
                    .map(|(_, fs, _)| fs.unwrap_or(prevalence_now_ms)),
                PrevalenceField::ProcessPrevalence => per_kind
                    .get(&PrevalenceEntityKind::ProcessName)
                    .map(|(hc, _, _)| *hc as i64),
                PrevalenceField::ProcessFirstSeen => per_kind
                    .get(&PrevalenceEntityKind::ProcessName)
                    .map(|(_, fs, _)| fs.unwrap_or(prevalence_now_ms)),
                PrevalenceField::ParentChildPrevalence => per_kind
                    .get(&PrevalenceEntityKind::ParentChildProcess)
                    .map(|(hc, _, _)| *hc as i64),
                PrevalenceField::ParentChildFirstSeen => per_kind
                    .get(&PrevalenceEntityKind::ParentChildProcess)
                    .map(|(_, fs, _)| fs.unwrap_or(prevalence_now_ms)),
            };
            let Some(l) = lhs else {
                return false;
            };
            let r = match &c.threshold {
                PrevalenceThreshold::Count(n) => *n as i64,
                PrevalenceThreshold::Duration(d) => {
                    // NAN-6428 (Fable P1-3): clamp `u128` ms to `i64::MAX` matching `adapter.rs`
                    // so extreme durations cannot wrap negative and invert the filter.
                    let dur_ms = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
                    prevalence_now_ms.saturating_sub(dur_ms)
                }
            };
            let is_first_seen = c.field.is_timestamp_field();
            match c.operator {
                PrevalenceOperator::Lt => l < r,
                PrevalenceOperator::Lte => l <= r,
                // NAN-6428 (Fable P1-1): symmetric with Gear-1 — when anchored to a historical
                // backtest window end (`Some(ref_ms)`), reject `first_seen_ms > ref_ms` so records
                // whose snapshot history starts after `ref_ms` never spuriously match earlier
                // windows. Live mode (`None`) keeps tolerating slight positive host clock skew.
                PrevalenceOperator::Gt => {
                    l > r && (!is_first_seen || anchored_ref_ms.is_none_or(|ref_ms| l <= ref_ms))
                }
                PrevalenceOperator::Gte => {
                    l >= r && (!is_first_seen || anchored_ref_ms.is_none_or(|ref_ms| l <= ref_ms))
                }
                PrevalenceOperator::Eq => l == r,
                PrevalenceOperator::Ne => l != r,
            }
        });

        if passes {
            out.push(row);
        }
    }
    out
}

// ============================================================================
// Shared Field / JSON / Comparison Helpers
// ============================================================================

/// Read a field from a JSON row, tolerating flat dotted keys (`"process.name"`), legacy UDM
/// aliases (`"src_ip"` -> `"src_endpoint.ip"`, `"user"` -> `"actor.user.name"` / `"user.name"`),
/// and nested objects (`{"process": {"name": "..."}}`).
pub fn get_row_field<'a>(row: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(v) = row.get(path) {
        return Some(v);
    }
    if path.contains('.') && !path.starts_with("ext.") {
        if let Some(v) = path.split('.').try_fold(row, |cur, seg| cur.get(seg)) {
            return Some(v);
        }
    }
    let norm = normalize_post_field_name(path);
    if norm != path {
        if let Some(v) = row.get(&norm) {
            return Some(v);
        }
    }
    let mapped = map_udm_to_ocsf_field(path);
    if mapped.as_ref() != path {
        if let Some(v) = row.get(mapped.as_ref()) {
            return Some(v);
        }
        if mapped.contains('.') {
            if let Some(v) = mapped.split('.').try_fold(row, |cur, seg| cur.get(seg)) {
                return Some(v);
            }
        }
    }
    if matches!(path.trim(), "user" | "username" | "src_user") {
        if let Some(v) = row.get("user.name") {
            return Some(v);
        }
    }
    if path.trim() == "domain" {
        if let Some(v) = row.get("http_request.url.hostname") {
            return Some(v);
        }
    }
    match path.trim() {
        "prevalence_dst_ip" => {
            if let Some(v) = row.get("prevalence_dest_ip") {
                return Some(v);
            }
        }
        "prevalence_domain" => {
            if let Some(v) = row.get("prevalence_dest_domain") {
                return Some(v);
            }
        }
        "prevalence_file_hash" => {
            if let Some(v) = row.get("prevalence_process_hash") {
                return Some(v);
            }
        }
        _ => {}
    }
    if path.contains('.') {
        return path.split('.').try_fold(row, |cur, seg| cur.get(seg));
    }
    None
}

fn try_parse_primitive_json_array_val(s: &str) -> Option<Vec<Value>> {
    let trimmed = s.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return None;
    }
    let parsed: Value = serde_json::from_str(trimmed).ok()?;
    let Value::Array(items) = parsed else {
        return None;
    };
    if items.is_empty()
        || !items
            .iter()
            .all(|v| matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_)))
    {
        return None;
    }
    Some(items)
}

/// Owned/borrowed field resolver extending [`get_row_field`] to transparently descend through
/// intermediate arrays of objects, JSON-encoded string containers (e.g.
/// `unmapped.authorization_info = "[{\"granted\":true,...}]"`), primitive JSON-array strings
/// (`unmapped.user_groups = "[\"system:masters\",\"ops\"]"`), and bare `unmapped.*` vendor
/// fallbacks.
pub fn resolve_row_field<'a>(row: &'a Value, path: &str) -> Option<Cow<'a, Value>> {
    let expand_prim_arr = path == "unmapped"
        || path.starts_with("unmapped.")
        || path == "ext"
        || path.starts_with("ext.")
        || nano_spool::query::compat::CompatAdapter::is_bare_unmapped_fallback_eligible(path);
    let direct = get_row_field(row, path);
    if let Some(v) = direct {
        if !v.is_null() && v.as_str() != Some("") {
            if expand_prim_arr {
                if let Value::String(s) = v {
                    if let Some(items) = try_parse_primitive_json_array_val(s) {
                        return Some(Cow::Owned(Value::Array(items)));
                    }
                }
            }
            return Some(Cow::Borrowed(v));
        }
    }
    let vals = nano_spool::query::compat::CompatAdapter::extract_values_from_json(
        row,
        path,
        nano_spool::types::OcsfVersion::V1_9,
        0,
        None,
    );
    match vals.len() {
        0 => direct.map(Cow::Borrowed),
        1 => {
            let single = vals.into_iter().next().unwrap();
            if expand_prim_arr {
                if let Some(items) = try_parse_primitive_json_array_val(&single) {
                    return Some(Cow::Owned(Value::Array(items)));
                }
            }
            Some(Cow::Owned(Value::String(single)))
        }
        _ => Some(Cow::Owned(Value::Array(
            vals.into_iter().map(Value::String).collect(),
        ))),
    }
}

pub fn extract_row_timestamp_ms(row: &Value) -> Option<i64> {
    if let Some(ms) = row.get("event_time_ms").and_then(json_to_i64) {
        return Some(ms);
    }
    if let Some(ms) = row.get("_time_bucket_ms").and_then(json_to_i64) {
        return Some(ms);
    }
    for key in ["timestamp", "_time", "time"] {
        if let Some(v) = row.get(key) {
            if let Some(ms) = json_to_i64(v) {
                return Some(if ms.abs() < 10_000_000_000 {
                    ms.saturating_mul(1_000)
                } else {
                    ms
                });
            }
            if let Some(s) = v.as_str() {
                if let Ok(dt) = DateTime::parse_from_rfc3339(s.trim()) {
                    return Some(dt.timestamp_millis());
                }
            }
        }
    }
    None
}

fn build_group_key(row: &Value, group_by: Option<&[String]>) -> String {
    let Some(fields) = group_by else {
        return String::new();
    };
    if fields.is_empty() {
        return String::new();
    }
    fields
        .iter()
        .map(|f| {
            resolve_row_field(row, f)
                .map(|v| json_to_raw_string(v.as_ref()))
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join("\x1f")
}

fn extract_search_expr_fields(expr: &SearchExpr) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(e: &SearchExpr, out: &mut Vec<String>) {
        match e {
            SearchExpr::FieldFilter { field, .. }
            | SearchExpr::InList { field, .. }
            | SearchExpr::FieldFunctionFilter { field, .. }
            | SearchExpr::InSubsearch { field, .. } => {
                if !out.contains(field) {
                    out.push(field.clone());
                }
            }
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
                walk(l, out);
                walk(r, out);
            }
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => walk(inner, out),
            _ => {}
        }
    }
    walk(expr, &mut out);
    out
}

fn is_system_metadata_key(key: &str) -> bool {
    key.starts_with('_')
        || matches!(
            key,
            "id" | "timestamp" | "event_time_ms" | "ingest_time_ms" | "class_uid"
        )
}

fn is_non_empty_json_value(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

fn json_is_truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => {
            let t = s.trim();
            !t.is_empty() && !t.eq_ignore_ascii_case("false") && t != "0"
        }
        _ => false,
    }
}

pub fn json_to_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                t.parse::<f64>().ok().filter(|f| f.is_finite())
            }
        }
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

fn json_to_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn f64_to_json(v: f64) -> Value {
    if !v.is_finite() {
        return Value::Null;
    }
    if v.fract() == 0.0 && v >= i64::MIN as f64 && v <= i64::MAX as f64 {
        json!(v as i64)
    } else {
        json!(v)
    }
}

pub fn json_to_raw_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

/// Total order over JSON cells for `sort`, `top` and the min/max style commands.
///
/// Numbers (and numeric strings) compare as numbers, everything else as text. Comparing each
/// PAIR by whichever rule fits it is not a total order: `"10" < "5a"` (text), `"5a" < "9"`
/// (text) but `"9" < "10"` (number) is a cycle, and Rust's sort panics on it. So every value
/// first gets one rank, and only values of the same rank are compared with each other:
/// empty/null, text that sorts before the digits (`"-"`, `"(none)"`), numbers, other text.
fn cmp_json_values(a: &Value, b: &Value) -> Ordering {
    enum Key {
        Number(f64),
        Text(u8, String),
    }
    fn key(v: &Value) -> Key {
        if let Some(f) = json_to_f64(v) {
            return Key::Number(f);
        }
        let raw = json_to_raw_string(v);
        let rank = if raw.is_empty() {
            0
        } else if raw.as_str() < "0" {
            1
        } else {
            3
        };
        Key::Text(rank, raw)
    }
    const NUMBER_RANK: u8 = 2;
    match (key(a), key(b)) {
        // `json_to_f64` only returns finite numbers, so `partial_cmp` is total here.
        (Key::Number(fa), Key::Number(fb)) => fa.partial_cmp(&fb).unwrap_or(Ordering::Equal),
        (Key::Number(_), Key::Text(rank, _)) => NUMBER_RANK.cmp(&rank),
        (Key::Text(rank, _), Key::Number(_)) => rank.cmp(&NUMBER_RANK),
        (Key::Text(ra, sa), Key::Text(rb, sb)) => ra.cmp(&rb).then_with(|| sa.cmp(&sb)),
    }
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let first = parts[0];
    let last = parts[parts.len() - 1];
    if !text.starts_with(first) || text.len() < first.len() + last.len() || !text.ends_with(last) {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(at) => rest = &rest[at + mid.len()..],
            None => return false,
        }
    }
    true
}

fn extract_i64_btree(row: &BTreeMap<String, Value>, key: &str) -> Option<i64> {
    row.get(key).and_then(json_to_i64)
}

fn first_non_empty_str_btree<'a>(
    row: &'a BTreeMap<String, Value>,
    keys: &[&str],
) -> Option<&'a str> {
    for &k in keys {
        if let Some(Value::String(s)) = row.get(k) {
            if !s.is_empty() {
                return Some(s.as_str());
            }
        }
    }
    None
}

fn eval_expr_needs_post_pipeline_depth(expr: &EvalExpression, depth: usize) -> bool {
    if depth > 128 {
        return true;
    }
    let next = depth + 1;
    match expr {
        EvalExpression::Field(_) | EvalExpression::Literal(_) => false,
        EvalExpression::BinaryOp { left, right, .. } => {
            eval_expr_needs_post_pipeline_depth(left, next)
                || eval_expr_needs_post_pipeline_depth(right, next)
        }
        EvalExpression::FunctionCall { name, args } => {
            let lname = name.to_ascii_lowercase();
            if !nano_spool::query::npl::is_native_eval_function(&lname) {
                return true;
            }
            // P1-03: Unified capability check across BOTH standalone `eval` and nested aggregate
            // `eval`/`condition` expressions — functions requiring literal arguments in Gear-2
            // DuckDB SQL (`date_trunc`, `date_part`) spill cleanly to the post pipeline. Dynamic
            // `cidrmatch`/`cidr_match` (with >= 2 args) is natively supported by BOTH Gear-1 AND
            // Gear-2 DuckDB (`NanoCidrMatchUdf` / `nano_cidr_match`), so keep it native!
            let dynamic_arg_spill = match lname.as_str() {
                "date_trunc" | "datetrunc" | "date_part" | "datepart" => {
                    !matches!(args.first(), Some(EvalExpression::Literal(CoreValue::String(_))))
                }
                "cidrmatch" | "cidr_match" => args.len() < 2,
                _ => false,
            };
            dynamic_arg_spill
                || args
                    .iter()
                    .any(|a| eval_expr_needs_post_pipeline_depth(a, next))
        }
    }
}

/// Unified native-eval capability check shared by standalone `| eval` (`adapter.rs`) and nested
/// aggregate `eval` / `condition` expressions (`pipes.rs`, P1-03).
///
/// Returns `true` whenever `expr` calls ANY function not natively implemented with zero drift in
/// `nano-spool` OR passes dynamic arguments to functions requiring literal args in Gear-2 DuckDB.
pub fn eval_expr_needs_post_pipeline(expr: &EvalExpression) -> bool {
    eval_expr_needs_post_pipeline_depth(expr, 0)
}

/// Returns `true` when an `EvalExpression` inside `count(eval(...))` (or any conditional
/// aggregation) is natively translatable into `nano-spool` Gear-1/Gear-2 (`T2.3`, P1-03).
pub fn eval_expr_is_native_count_eval_filter(expr: &EvalExpression) -> bool {
    !eval_expr_needs_post_pipeline(expr)
}

/// Helper used by tests and `adapter.rs` to check whether a `Command` uses extended stats
/// aggregations not natively executed by `nano-spool` Gear-1/Gear-2.
pub fn aggregations_need_post_pipeline(aggs: &[Aggregation]) -> bool {
    aggs.iter().any(|agg| {
        if let Some(ref expr) = agg.field_expr {
            if eval_expr_needs_post_pipeline(expr) {
                return true;
            }
        }
        if let Some(ref cond) = agg.condition {
            if eval_expr_needs_post_pipeline(cond) {
                return true;
            }
        }
        !matches!(
            agg.func,
            CoreAggFunc::Count
                | CoreAggFunc::Dc
                | CoreAggFunc::EstDc
                | CoreAggFunc::Sum
                | CoreAggFunc::Avg
                | CoreAggFunc::Min
                | CoreAggFunc::Max
                | CoreAggFunc::Earliest
                | CoreAggFunc::Latest
                | CoreAggFunc::First
                | CoreAggFunc::Last
                | CoreAggFunc::Stdev
                | CoreAggFunc::Var
                | CoreAggFunc::Range
                | CoreAggFunc::Values
                | CoreAggFunc::List
                | CoreAggFunc::Median
                | CoreAggFunc::Perc95
                | CoreAggFunc::Percentile(_)
                | CoreAggFunc::HistogramQuantile(_)
        )
    })
}

/// Returns `true` if a `Command` requires the pure-Rust post-pipeline (`pipes.rs`).
pub fn command_needs_post_pipeline(cmd: &Command) -> bool {
    match cmd {
        Command::StreamStats { .. }
        | Command::Spath { .. }
        | Command::Mvexpand { .. }
        | Command::Transaction { .. }
        | Command::Sequence { .. }
        | Command::Funnel { .. }
        | Command::Anomaly { .. }
        | Command::Append { .. }
        | Command::Join { .. }
        | Command::Format { .. }
        | Command::Return { .. }
        | Command::Risk { .. }
        | Command::Lookup { .. }
        | Command::InputLookup { .. }
        | Command::Ai { .. } => true,
        Command::Fields { fields, keep: false } => fields.iter().any(|f| f.contains('*')),
        Command::Fillnull { .. } | Command::Rex { .. } => false,
        Command::Stats { aggregations, .. }
        | Command::Chart { aggregations, .. }
        | Command::Timechart { aggregations, .. }
        | Command::EventStats { aggregations, .. } => {
            aggregations_need_post_pipeline(aggregations)
        }
        Command::Bin { window_type, .. } => !matches!(window_type, WindowType::Tumbling),
        _ => false,
    }
}

const PREVALENCE_OUTPUT_COLUMNS: &[&str] = &[
    "host_count",
    "is_rare",
    "prevalence_score",
    "prevalence_type",
    "prevalence_artifact",
    "total_occurrences",
    "first_seen",
    "last_seen",
    "hash_prevalence",
    "hash_first_seen",
    "domain_prevalence",
    "domain_first_seen",
    "registered_domain_prevalence",
    "registered_domain_first_seen",
    "ip_prevalence",
    "ip_first_seen",
    "src_ip_prevalence",
    "src_ip_first_seen",
    "web_src_ip_prevalence",
    "web_src_ip_first_seen",
    "process_prevalence",
    "process_first_seen",
    "parent_child_prevalence",
    "parent_child_first_seen",
];

/// Collect `(non_rename_derived, rename_targets)` produced by native prefix [`PipeStage`]s
/// so downstream post-pipeline required-column planning:
/// - Skips fields computed by prefix `eval`/`stats`/`eventstats`/`timechart`/`top`/`rare`/
///   `bin`/`rex`/`prevalence`/`fillnull` (preventing phantom `unmapped.<derived>` scans and
///   unnecessary `unmapped_tail` decompression).
/// - Keeps prefix `rename` targets unprefixed so reverse-walk rename back-propagation matches
///   `required_columns.contains(new)` and pulls the pre-rename storage source column into
///   `required_columns`.
pub fn collect_prefix_stage_derived_fields(
    stages: &[PipeStage],
) -> (HashSet<String>, HashSet<String>) {
    let mut non_rename_derived = HashSet::new();
    let mut rename_targets = HashSet::new();
    for stage in stages {
        match stage {
            PipeStage::Eval { target, .. } => {
                non_rename_derived.insert(target.clone());
                rename_targets.remove(target);
            }
            PipeStage::Rename(mappings) => {
                for (old, new) in mappings {
                    if non_rename_derived.contains(old) {
                        non_rename_derived.insert(new.clone());
                        rename_targets.remove(new);
                    } else {
                        rename_targets.insert(new.clone());
                        non_rename_derived.remove(new);
                    }
                }
            }
            PipeStage::Stats { aggs, .. } | PipeStage::Eventstats { aggs, .. } => {
                for a in aggs {
                    non_rename_derived.insert(a.alias.clone());
                    rename_targets.remove(&a.alias);
                }
            }
            PipeStage::Timechart { aggs, .. } => {
                for col in ["time_bucket", "_time"] {
                    non_rename_derived.insert(col.to_string());
                    rename_targets.remove(col);
                }
                for a in aggs {
                    non_rename_derived.insert(a.alias.clone());
                    rename_targets.remove(&a.alias);
                }
            }
            PipeStage::Top { show_percent, .. } => {
                non_rename_derived.insert("count".to_string());
                rename_targets.remove("count");
                if *show_percent {
                    non_rename_derived.insert("percent".to_string());
                    rename_targets.remove("percent");
                }
            }
            PipeStage::Rare { .. } => {
                for col in ["count", "percent"] {
                    non_rename_derived.insert(col.to_string());
                    rename_targets.remove(col);
                }
            }
            PipeStage::Bin { field, alias, .. } => {
                if let Some(a) = alias {
                    non_rename_derived.insert(a.clone());
                    rename_targets.remove(a);
                } else if matches!(
                    field.as_str(),
                    "event_time_ms" | "time" | "_time" | "timestamp"
                ) {
                    non_rename_derived.insert("time_bucket".to_string());
                    rename_targets.remove("time_bucket");
                }
            }
            PipeStage::Rex {
                pattern,
                sed_replacement,
                ..
            } => {
                if sed_replacement.is_none() {
                    let caps = extract_named_capture_groups(pattern);
                    if caps.is_empty() {
                        non_rename_derived.insert("rex_matches".to_string());
                        rename_targets.remove("rex_matches");
                    } else {
                        for g in caps {
                            rename_targets.remove(&g);
                            non_rename_derived.insert(g);
                        }
                    }
                }
            }
            PipeStage::Prevalence { .. } => {
                for &col in PREVALENCE_OUTPUT_COLUMNS {
                    non_rename_derived.insert(col.to_string());
                    rename_targets.remove(col);
                }
            }
            PipeStage::FillNull { fields, .. } => {
                for f in fields {
                    non_rename_derived.insert(f.clone());
                    rename_targets.remove(f);
                }
            }
            PipeStage::Where(_)
            | PipeStage::DropColumns(_)
            | PipeStage::Dedup { .. }
            | PipeStage::Sort(_)
            | PipeStage::Head(_)
            | PipeStage::Table(_)
            | PipeStage::Join { .. }
            | PipeStage::AsofJoin { .. } => {}
        }
    }
    (non_rename_derived, rename_targets)
}

/// Merge post-pipeline required columns into `exec_plan` using prefix-stage derived-field
/// tracking and reverse-walk `Rename` back-propagation, then remove synthetic post-rename
/// target names that were not real pre-rename storage columns.
pub fn apply_post_stage_required_columns(
    exec_plan: &mut OptimizedNplPlan,
    post_stages: &[PostPipeStage],
) {
    let (prefix_derived, prefix_rename_targets) =
        collect_prefix_stage_derived_fields(&exec_plan.stages);
    let pre_existing_req = exec_plan.required_columns.clone();
    let pre_existing_pre = exec_plan.pre_join_columns.clone();
    let mut synthetic_req: HashSet<String> = HashSet::new();
    let mut synthetic_pre: HashSet<String> = HashSet::new();

    for col in collect_post_stage_required_fields_with_derived(
        post_stages,
        &prefix_derived,
        &prefix_rename_targets,
    ) {
        let is_rename_target = prefix_rename_targets.contains(&col);
        if exec_plan.required_columns.insert(col.clone())
            && is_rename_target
            && !pre_existing_req.contains(&col)
        {
            synthetic_req.insert(col.clone());
        }
        if exec_plan.pre_join_columns.insert(col.clone())
            && is_rename_target
            && !pre_existing_pre.contains(&col)
        {
            synthetic_pre.insert(col);
        }
    }

    // Back-propagate post-stage required columns through prefix `Rename` stages
    // (walking in reverse to handle chained renames) BEFORE disabling `select_all_fields`,
    // because `optimize_plan` left `old` out of `required_columns` while
    // `select_all_fields` was `true`.
    for stage in exec_plan.stages.iter().rev() {
        if let PipeStage::Rename(mappings) = stage {
            for (old, new) in mappings.iter().rev() {
                let hit_req = exec_plan.required_columns.contains(new);
                let hit_pre = exec_plan.pre_join_columns.contains(new);
                if hit_req || hit_pre {
                    let old_is_chained_target = prefix_rename_targets.contains(old);
                    if old != new {
                        if synthetic_req.remove(new) {
                            exec_plan.required_columns.remove(new);
                        }
                        if synthetic_pre.remove(new) {
                            exec_plan.pre_join_columns.remove(new);
                        }
                    }
                    if exec_plan.required_columns.insert(old.clone())
                        && old_is_chained_target
                        && !pre_existing_req.contains(old)
                    {
                        synthetic_req.insert(old.clone());
                    }
                    if exec_plan.pre_join_columns.insert(old.clone())
                        && old_is_chained_target
                        && !pre_existing_pre.contains(old)
                    {
                        synthetic_pre.insert(old.clone());
                    }
                }
            }
        }
    }
}

/// Collect ALL OCSF column names explicitly referenced by post-pipeline stages (including
/// `where`, `eval`, `stats`, `timechart`, `top`, `rare`, `dedup`, `sort`, `join`, `lookup`,
/// `sequence`, `funnel`, `anomaly`, `transaction`, `mvexpand`, `spath`, `rex`, `fillnull`,
/// `table`, `fields`, `rename`, `risk`, `bin`, `prevalence`) so the prefix scan materializes
/// every referenced scalar & Dremel array leaf column instead of pruning them away as `null`.
pub fn collect_post_stage_required_fields(stages: &[PostPipeStage]) -> Vec<String> {
    let empty = HashSet::new();
    collect_post_stage_required_fields_with_derived(stages, &empty, &empty)
}

/// Like [`collect_post_stage_required_fields`], seeded with fields already derived by
/// prefix stages (`initial_derived`) and prefix `rename` targets (`initial_rename_targets`):
/// - Fields in `initial_derived` are skipped so references never map through
///   `map_udm_to_ocsf_field` into phantom `unmapped.<derived>` storage requests.
/// - Fields in `initial_rename_targets` emit their raw target name so callers can
///   back-propagate them through prefix `Rename` stages to the real source column.
pub fn collect_post_stage_required_fields_with_derived(
    stages: &[PostPipeStage],
    initial_derived: &HashSet<String>,
    initial_rename_targets: &HashSet<String>,
) -> Vec<String> {
    fn insert_field(
        out: &mut BTreeSet<String>,
        field: &str,
        derived: &HashSet<String>,
        rename_targets: &HashSet<String>,
    ) {
        let trimmed = field.trim();
        if trimmed.is_empty()
            || trimmed == "*"
            || trimmed.contains('*')
            || derived.contains(trimmed)
            || derived_object_root(trimmed).is_some_and(|root| derived.contains(root))
        {
            return;
        }
        if rename_targets.contains(trimmed) {
            out.insert(trimmed.to_string());
            return;
        }
        let mapped = map_udm_to_ocsf_field(trimmed).into_owned();
        out.insert(mapped);
        if matches!(trimmed, "user" | "username" | "src_user") {
            out.insert("user.name".to_string());
        } else if trimmed == "domain" {
            out.insert("http_request.url.hostname".to_string());
        }
    }

    fn collect_eval_fields(
        expr: &EvalExpression,
        out: &mut BTreeSet<String>,
        derived: &HashSet<String>,
        rename_targets: &HashSet<String>,
    ) {
        match expr {
            EvalExpression::Field(f) => insert_field(out, f, derived, rename_targets),
            EvalExpression::Literal(_) => {}
            EvalExpression::BinaryOp { left, right, .. } => {
                collect_eval_fields(left, out, derived, rename_targets);
                collect_eval_fields(right, out, derived, rename_targets);
            }
            EvalExpression::FunctionCall { args, .. } => {
                for a in args {
                    collect_eval_fields(a, out, derived, rename_targets);
                }
            }
        }
    }

    fn collect_search_fields(
        expr: &SearchExpr,
        out: &mut BTreeSet<String>,
        derived: &HashSet<String>,
        rename_targets: &HashSet<String>,
    ) {
        match expr {
            SearchExpr::FieldFilter { field, .. }
            | SearchExpr::InList { field, .. }
            | SearchExpr::InSubsearch { field, .. } => {
                insert_field(out, field, derived, rename_targets)
            }
            SearchExpr::FieldFunctionFilter {
                field, function, ..
            } => {
                insert_field(out, field, derived, rename_targets);
                collect_eval_fields(function, out, derived, rename_targets);
            }
            SearchExpr::FunctionFilter { function, .. } => {
                collect_eval_fields(function, out, derived, rename_targets)
            }
            SearchExpr::BooleanFunction(e) | SearchExpr::EvalPredicate(e) => {
                collect_eval_fields(e, out, derived, rename_targets)
            }
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
                collect_search_fields(l, out, derived, rename_targets);
                collect_search_fields(r, out, derived, rename_targets);
            }
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
                collect_search_fields(inner, out, derived, rename_targets)
            }
            SearchExpr::Keyword(_)
            | SearchExpr::LiteralComparison { .. }
            | SearchExpr::IocMatch { .. } => {}
        }
    }

    fn collect_agg_fields(
        aggs: &[Aggregation],
        out: &mut BTreeSet<String>,
        derived: &HashSet<String>,
        rename_targets: &HashSet<String>,
    ) {
        for agg in aggs {
            if let Some(ref f) = agg.field {
                insert_field(out, f, derived, rename_targets);
            }
            if let Some(ref expr) = agg.field_expr {
                collect_eval_fields(expr, out, derived, rename_targets);
            }
            if let Some(ref cond) = agg.condition {
                collect_eval_fields(cond, out, derived, rename_targets);
            }
            if matches!(
                agg.func,
                CoreAggFunc::Earliest
                    | CoreAggFunc::Latest
                    | CoreAggFunc::Sparkline
                    | CoreAggFunc::Rate
            ) {
                out.insert("event_time_ms".to_string());
            }
        }
    }

    fn record_agg_outputs(aggs: &[Aggregation], derived: &mut HashSet<String>) {
        for agg in aggs {
            if let Some(ref alias) = agg.alias {
                derived.insert(alias.clone());
            }
            let func_name = agg.func.as_str();
            derived.insert(func_name.to_string());
            if let Some(ref f) = agg.field {
                if f != "*" {
                    derived.insert(format!("{func_name}_{f}"));
                    derived.insert(format!("{func_name}({f})"));
                }
            }
        }
    }

    fn collect_prevalence_fields(
        field: Option<&str>,
        conditions: &[PrevalenceCondition],
        fields: &mut BTreeSet<String>,
        derived: &HashSet<String>,
        rename_targets: &HashSet<String>,
    ) {
        if let Some(f) = field {
            insert_field(fields, f, derived, rename_targets);
            // Bare `| prevalence src_endpoint.ip` routes web rows to `WebSrcIp`, so retain web classifiers.
            let lower_f = f.to_ascii_lowercase();
            if lower_f == "src_endpoint.ip" || lower_f.contains("src_ip") {
                for &col in PREVALENCE_WEB_CLASSIFIER_COLUMNS {
                    fields.insert(col.to_string());
                }
            }
        }
        if field.is_none() && conditions.is_empty() {
            for &col in PREVALENCE_HASH_COLUMNS
                .iter()
                .chain(PREVALENCE_DOMAIN_COLUMNS.iter())
                .chain(PREVALENCE_DST_IP_COLUMNS.iter())
                .chain(PREVALENCE_SRC_IP_COLUMNS.iter())
                .chain(PREVALENCE_WEB_CLASSIFIER_COLUMNS.iter())
                .chain(OCSF_PROCESS_COLUMNS.iter())
                .chain(OCSF_PARENT_PROCESS_COLUMNS.iter())
            {
                fields.insert(col.to_string());
            }
            return;
        }
        for cond in conditions {
            match cond.field {
                PrevalenceField::HashPrevalence | PrevalenceField::HashFirstSeen => {
                    for &col in PREVALENCE_HASH_COLUMNS {
                        fields.insert(col.to_string());
                    }
                }
                PrevalenceField::DomainPrevalence
                | PrevalenceField::DomainFirstSeen
                | PrevalenceField::RegisteredDomainPrevalence
                | PrevalenceField::RegisteredDomainFirstSeen => {
                    for &col in PREVALENCE_DOMAIN_COLUMNS {
                        fields.insert(col.to_string());
                    }
                }
                PrevalenceField::IpPrevalence | PrevalenceField::IpFirstSeen => {
                    for &col in PREVALENCE_DST_IP_COLUMNS {
                        fields.insert(col.to_string());
                    }
                }
                PrevalenceField::SrcIpPrevalence
                | PrevalenceField::SrcIpFirstSeen
                | PrevalenceField::WebSrcIpPrevalence
                | PrevalenceField::WebSrcIpFirstSeen => {
                    for &col in PREVALENCE_SRC_IP_COLUMNS
                        .iter()
                        .chain(PREVALENCE_WEB_CLASSIFIER_COLUMNS.iter())
                    {
                        fields.insert(col.to_string());
                    }
                }
                PrevalenceField::ProcessPrevalence | PrevalenceField::ProcessFirstSeen => {
                    for &col in OCSF_PROCESS_COLUMNS {
                        fields.insert(col.to_string());
                    }
                }
                PrevalenceField::ParentChildPrevalence
                | PrevalenceField::ParentChildFirstSeen => {
                    for &col in OCSF_PROCESS_COLUMNS
                        .iter()
                        .chain(OCSF_PARENT_PROCESS_COLUMNS.iter())
                    {
                        fields.insert(col.to_string());
                    }
                }
            }
        }
    }

    let mut fields = BTreeSet::new();
    let mut derived: HashSet<String> = initial_derived.clone();
    let rename_targets = initial_rename_targets;
    for stage in stages {
        match stage {
            PostPipeStage::Rex { field, pattern, .. } => {
                insert_field(
                    &mut fields,
                    field.as_deref().unwrap_or("message"),
                    &derived,
                    rename_targets,
                );
                for g in extract_named_capture_groups(pattern) {
                    derived.insert(g);
                }
            }
            PostPipeStage::Transaction {
                fields: tx_fields,
                startswith,
                endswith,
                ..
            } => {
                fields.insert("event_time_ms".to_string());
                for f in tx_fields {
                    insert_field(&mut fields, f, &derived, rename_targets);
                }
                if let Some(sw) = startswith {
                    collect_search_fields(sw, &mut fields, &derived, rename_targets);
                }
                if let Some(ew) = endswith {
                    collect_search_fields(ew, &mut fields, &derived, rename_targets);
                }
                for out_col in ["duration", "eventcount", "closed_txn"] {
                    derived.insert(out_col.to_string());
                }
            }
            PostPipeStage::Prevalence { field, conditions } => {
                collect_prevalence_fields(
                    field.as_deref(),
                    conditions,
                    &mut fields,
                    &derived,
                    rename_targets,
                );
                for &out_col in PREVALENCE_OUTPUT_COLUMNS {
                    derived.insert(out_col.to_string());
                }
            }
            PostPipeStage::Command(cmd) => match cmd {
                Command::Where { condition } => {
                    collect_search_fields(condition, &mut fields, &derived, rename_targets)
                }
                Command::Eval { assignments } => {
                    for a in assignments {
                        collect_eval_fields(&a.expression, &mut fields, &derived, rename_targets);
                        derived.insert(a.field.clone());
                    }
                }
                Command::Mvexpand { field, .. } => {
                    insert_field(&mut fields, field, &derived, rename_targets)
                }
                Command::Spath {
                    input,
                    output,
                    path,
                } => {
                    if let Some(f) = input {
                        insert_field(&mut fields, f, &derived, rename_targets);
                    } else {
                        fields.insert("raw_data".to_string());
                        fields.insert("message".to_string());
                    }
                    if let Some(out_col) = output.as_deref().or(path.as_deref()) {
                        derived.insert(out_col.to_string());
                    }
                }
                Command::Rex { field, pattern, .. } => {
                    insert_field(
                        &mut fields,
                        field.as_deref().unwrap_or("message"),
                        &derived,
                        rename_targets,
                    );
                    for g in extract_named_capture_groups(pattern) {
                        derived.insert(g);
                    }
                }
                Command::Stats {
                    aggregations,
                    group_by,
                }
                | Command::Chart {
                    aggregations,
                    group_by,
                }
                | Command::EventStats {
                    aggregations,
                    group_by,
                }
                | Command::StreamStats {
                    aggregations,
                    group_by,
                    ..
                } => {
                    collect_agg_fields(aggregations, &mut fields, &derived, rename_targets);
                    if let Some(gb) = group_by {
                        for g in gb {
                            insert_field(&mut fields, g, &derived, rename_targets);
                        }
                    }
                    record_agg_outputs(aggregations, &mut derived);
                }
                Command::Timechart {
                    aggregations,
                    split_by,
                    ..
                } => {
                    fields.insert("event_time_ms".to_string());
                    collect_agg_fields(aggregations, &mut fields, &derived, rename_targets);
                    for s in split_by {
                        insert_field(&mut fields, s, &derived, rename_targets);
                    }
                    record_agg_outputs(aggregations, &mut derived);
                    derived.insert("time_bucket".to_string());
                    derived.insert("_time".to_string());
                }
                Command::Top {
                    field,
                    by_fields,
                    inject_bounds,
                    ..
                }
                | Command::Rare {
                    field,
                    by_fields,
                    inject_bounds,
                    ..
                } => {
                    insert_field(&mut fields, field, &derived, rename_targets);
                    for bf in by_fields {
                        insert_field(&mut fields, bf, &derived, rename_targets);
                    }
                    if *inject_bounds {
                        fields.insert("event_time_ms".to_string());
                        derived.insert(super::detections::INTERNAL_MAX_TS_COL.to_string());
                    }
                    derived.insert("count".to_string());
                    derived.insert("percent".to_string());
                }
                Command::Dedup { fields: dfs, .. } => {
                    for f in dfs {
                        insert_field(&mut fields, f, &derived, rename_targets);
                    }
                }
                Command::Sort { fields: sfs, .. } => {
                    for sf in sfs {
                        insert_field(&mut fields, &sf.field, &derived, rename_targets);
                    }
                }
                Command::Table { fields: tfs } => {
                    for tf in tfs {
                        insert_field(&mut fields, &tf.name, &derived, rename_targets);
                        if let Some(ref alias) = tf.alias {
                            derived.insert(alias.clone());
                        }
                    }
                }
                Command::Fields { fields: flds, .. } => {
                    for f in flds {
                        insert_field(&mut fields, f, &derived, rename_targets);
                    }
                }
                Command::Rename { mappings } => {
                    for m in mappings {
                        insert_field(&mut fields, &m.from, &derived, rename_targets);
                        derived.insert(m.to.clone());
                    }
                }
                Command::Fillnull {
                    fields: Some(flds), ..
                } => {
                    for f in flds {
                        insert_field(&mut fields, f, &derived, rename_targets);
                    }
                }
                Command::Bin { field, alias, .. } => {
                    if let Some(f) = field {
                        insert_field(&mut fields, f, &derived, rename_targets);
                    } else {
                        fields.insert("event_time_ms".to_string());
                    }
                    derived.insert(
                        alias
                            .clone()
                            .or_else(|| field.clone())
                            .unwrap_or_else(|| "time_bucket".to_string()),
                    );
                }
                Command::Transaction {
                    fields: tx_fields,
                    startswith,
                    endswith,
                    ..
                } => {
                    fields.insert("event_time_ms".to_string());
                    for f in tx_fields {
                        insert_field(&mut fields, f, &derived, rename_targets);
                    }
                    if let Some(sw) = startswith {
                        collect_search_fields(sw, &mut fields, &derived, rename_targets);
                    }
                    if let Some(ew) = endswith {
                        collect_search_fields(ew, &mut fields, &derived, rename_targets);
                    }
                    for out_col in ["duration", "eventcount", "closed_txn"] {
                        derived.insert(out_col.to_string());
                    }
                }
                Command::Sequence {
                    group_by,
                    conditions,
                    capture_fields,
                    ..
                } => {
                    fields.insert("event_time_ms".to_string());
                    for g in group_by {
                        insert_field(&mut fields, g, &derived, rename_targets);
                    }
                    for c in conditions {
                        collect_search_fields(c, &mut fields, &derived, rename_targets);
                    }
                    for cf in capture_fields {
                        insert_field(&mut fields, cf, &derived, rename_targets);
                    }
                }
                Command::Funnel {
                    group_by, steps, ..
                } => {
                    fields.insert("event_time_ms".to_string());
                    for g in group_by {
                        insert_field(&mut fields, g, &derived, rename_targets);
                    }
                    for (_, step) in steps {
                        collect_search_fields(step, &mut fields, &derived, rename_targets);
                    }
                }
                Command::Anomaly {
                    field, by_fields, ..
                } => {
                    if let Some((_, arg)) = parse_inline_agg_call(field) {
                        insert_field(&mut fields, arg, &derived, rename_targets);
                    } else {
                        insert_field(&mut fields, field, &derived, rename_targets);
                    }
                    for bf in by_fields {
                        insert_field(&mut fields, bf, &derived, rename_targets);
                    }
                    for out_col in [
                        "anomaly_score",
                        "is_anomaly",
                        "avg_val",
                        "stddev_val",
                        "median_val",
                        "mad_val",
                    ] {
                        derived.insert(out_col.to_string());
                    }
                }
                Command::Join { fields: jfs, .. } => {
                    for f in jfs {
                        insert_field(&mut fields, f, &derived, rename_targets);
                    }
                }
                Command::Lookup {
                    event_field,
                    key_field,
                    output_fields,
                    output_renames,
                    ..
                } => {
                    let ef = Command::lookup_event_field(event_field, key_field);
                    insert_field(&mut fields, &ef, &derived, rename_targets);
                    if let Some(ofs) = output_fields {
                        for f in ofs {
                            derived.insert(f.clone());
                        }
                    }
                    for r in output_renames {
                        derived.insert(r.to.clone());
                    }
                }
                Command::InputLookup {
                    key_field: Some(kf),
                    ..
                } => {
                    insert_field(&mut fields, kf, &derived, rename_targets);
                }
                Command::Prevalence { conditions, .. } => {
                    collect_prevalence_fields(None, conditions, &mut fields, &derived, rename_targets);
                    for &out_col in PREVALENCE_OUTPUT_COLUMNS {
                        derived.insert(out_col.to_string());
                    }
                }
                Command::Risk {
                    score,
                    entity_field,
                    factor,
                    ..
                } => {
                    if let nanosiem_core::query::RiskScoreExpr::Dynamic(expr) = score {
                        collect_eval_fields(expr, &mut fields, &derived, rename_targets);
                    }
                    if let Some(ef) = entity_field {
                        insert_field(&mut fields, ef, &derived, rename_targets);
                    }
                    if let Some(fac) = factor {
                        collect_eval_fields(fac, &mut fields, &derived, rename_targets);
                    }
                    for out_col in [
                        "risk_score",
                        "raw_risk_score",
                        "risk_entity",
                        "risk_level",
                        "risk_factors",
                    ] {
                        derived.insert(out_col.to_string());
                    }
                }
                Command::ResolveIdentity { field, .. } => {
                    insert_field(&mut fields, field, &derived, rename_targets);
                }
                _ => {}
            },
        }
    }
    fields.into_iter().collect()
}

fn eval_expr_requires_unprojected_fields(expr: &EvalExpression) -> bool {
    match expr {
        EvalExpression::Field(f) => f.contains('*'),
        EvalExpression::Literal(_) => false,
        EvalExpression::BinaryOp { left, right, .. } => {
            eval_expr_requires_unprojected_fields(left)
                || eval_expr_requires_unprojected_fields(right)
        }
        EvalExpression::FunctionCall { name, args } => {
            name.eq_ignore_ascii_case("searchmatch")
                || args.iter().any(eval_expr_requires_unprojected_fields)
        }
    }
}

fn search_expr_requires_unprojected_fields(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::Keyword(_) | SearchExpr::IocMatch { .. } => true,
        SearchExpr::FieldFilter { field, .. }
        | SearchExpr::InList { field, .. }
        | SearchExpr::InSubsearch { field, .. } => field.contains('*'),
        SearchExpr::FieldFunctionFilter {
            field, function, ..
        } => field.contains('*') || eval_expr_requires_unprojected_fields(function),
        SearchExpr::FunctionFilter { function, .. } => {
            eval_expr_requires_unprojected_fields(function)
        }
        SearchExpr::BooleanFunction(e) | SearchExpr::EvalPredicate(e) => {
            eval_expr_requires_unprojected_fields(e)
        }
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            search_expr_requires_unprojected_fields(l) || search_expr_requires_unprojected_fields(r)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            search_expr_requires_unprojected_fields(inner)
        }
        SearchExpr::LiteralComparison { .. } => false,
    }
}

fn aggs_require_unprojected_fields(aggs: &[Aggregation]) -> bool {
    aggs.iter().any(|a| {
        let wild_field = a.field.as_deref().is_some_and(|f| {
            // Only bare `count(*)` needs zero columns; `count(foo*)` or `values(*)` needs all.
            f.contains('*') && !(matches!(a.func, CoreAggFunc::Count) && f == "*")
        });
        let expr_unproj = a
            .field_expr
            .as_ref()
            .is_some_and(eval_expr_requires_unprojected_fields);
        let cond_unproj = a
            .condition
            .as_ref()
            .is_some_and(eval_expr_requires_unprojected_fields);
        wild_field || expr_unproj || cond_unproj
    })
}

/// Returns `true` when `stages` is guaranteed to discard all unreferenced columns before emitting
/// output (e.g. `| sample 50 | stats count by class_uid`, `| sample 100 | table src_ip, host`,
/// `| resolve_identity user | stats count by identity_dept`), allowing the prefix scan to safely
/// disable `select_all_fields` and avoid materializing wide columns such as `raw_data`.
pub fn post_stages_have_closed_projection(stages: &[PostPipeStage]) -> bool {
    for stage in stages {
        match stage {
            PostPipeStage::Rex { field, .. } => {
                if field.as_deref().is_some_and(|f| f.contains('*')) {
                    return false;
                }
                continue;
            }
            PostPipeStage::Transaction { .. } | PostPipeStage::Prevalence { .. } => return false,
            PostPipeStage::Command(cmd) => match cmd {
                Command::Stats {
                    aggregations,
                    group_by,
                }
                | Command::Chart {
                    aggregations,
                    group_by,
                } => {
                    let wild_gb = group_by
                        .as_deref()
                        .is_some_and(|gb| gb.iter().any(|g| g.contains('*')));
                    return !aggs_require_unprojected_fields(aggregations) && !wild_gb;
                }
                Command::Timechart {
                    aggregations,
                    split_by,
                    ..
                } => {
                    let wild_split = split_by.iter().any(|g| g.contains('*'));
                    return !aggs_require_unprojected_fields(aggregations) && !wild_split;
                }
                Command::Top {
                    field, by_fields, ..
                }
                | Command::Rare {
                    field, by_fields, ..
                } => {
                    return !field.contains('*') && by_fields.iter().all(|f| !f.contains('*'));
                }
                Command::Table { fields } => {
                    return !fields.is_empty() && fields.iter().all(|f| !f.name.contains('*'));
                }
                Command::Fields {
                    keep: true,
                    fields,
                } => {
                    return !fields.is_empty() && fields.iter().all(|f| !f.contains('*'));
                }
                Command::Sample { .. }
                | Command::Head { .. }
                | Command::Tail { .. }
                | Command::Reverse => continue,
                Command::Eval { assignments } => {
                    if assignments
                        .iter()
                        .any(|a| eval_expr_requires_unprojected_fields(&a.expression))
                    {
                        return false;
                    }
                    continue;
                }
                Command::Rename { mappings } => {
                    if mappings.iter().any(|m| m.from.contains('*')) {
                        return false;
                    }
                    continue;
                }
                Command::Bin { field, .. } => {
                    if field.as_deref().is_some_and(|f| f.contains('*')) {
                        return false;
                    }
                    continue;
                }
                Command::Sort { fields, .. } => {
                    if fields.iter().any(|sf| sf.field.contains('*')) {
                        return false;
                    }
                    continue;
                }
                Command::Mvexpand { field, .. } => {
                    if field.contains('*') {
                        return false;
                    }
                    continue;
                }
                Command::Rex { field, .. } => {
                    if field.as_deref().is_some_and(|f| f.contains('*')) {
                        return false;
                    }
                    continue;
                }
                Command::Lookup {
                    event_field,
                    key_field,
                    ..
                } => {
                    if Command::lookup_event_field(event_field, key_field).contains('*') {
                        return false;
                    }
                    continue;
                }
                Command::ResolveIdentity { field, .. } => {
                    if field.contains('*') {
                        return false;
                    }
                    continue;
                }
                Command::EventStats {
                    aggregations,
                    group_by,
                }
                | Command::StreamStats {
                    aggregations,
                    group_by,
                    ..
                } => {
                    let wild_gb = group_by
                        .as_deref()
                        .is_some_and(|gb| gb.iter().any(|g| g.contains('*')));
                    if aggs_require_unprojected_fields(aggregations) || wild_gb {
                        return false;
                    }
                    continue;
                }
                Command::Fillnull {
                    fields: Some(flds),
                    ..
                } => {
                    if flds.iter().any(|f| f.contains('*')) {
                        return false;
                    }
                    continue;
                }
                Command::Dedup { fields, .. }
                    if !fields.is_empty() && fields.iter().all(|f| !f.contains('*')) =>
                {
                    continue;
                }
                Command::Where { condition }
                    if !search_expr_requires_unprojected_fields(condition) =>
                {
                    continue;
                }
                _ => return false,
            },
        }
    }
    false
}

/// Evaluate whether a `Command::Where` predicate cannot be lowered to `FilterExpr` and must
/// execute in the post-pipeline (e.g. `bytes_out > bytes_in * 2`, `len(cmd) > 100`, `case(...)`).
pub fn search_expr_has_computed_predicate(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::EvalPredicate(_)
        | SearchExpr::FieldFunctionFilter { .. }
        | SearchExpr::FunctionFilter { .. } => true,
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            search_expr_has_computed_predicate(l) || search_expr_has_computed_predicate(r)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            search_expr_has_computed_predicate(inner)
        }
        SearchExpr::FieldFilter {
            op: Comparator::Eq | Comparator::Ne,
            ..
        } => false,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// f286: `sort` must never see a cycle (`"10" < "5a" < "9" < "10"`), or the standard
    /// library's sort panics and the search fails.
    #[test]
    fn f286_mixed_number_and_text_cells_have_a_total_order() {
        let vals: Vec<Value> = vec![
            json!("10"), json!("5a"), json!("9"), json!(10), json!(9.5), json!("-"), json!(""),
            Value::Null, json!("NaN"), json!("inf"), json!(true), json!("abc"), json!("-3"),
            json!("1e3"), json!(["x"]), json!({"k": 1}), json!(" 7 "), json!("(none)"),
            json!(-0.0), json!(0),
        ];
        for a in &vals {
            for b in &vals {
                assert_eq!(cmp_json_values(a, b), cmp_json_values(b, a).reverse(), "{a} vs {b}");
                for c in &vals {
                    if cmp_json_values(a, b).is_le() && cmp_json_values(b, c).is_le() {
                        assert!(cmp_json_values(a, c).is_le(), "cycle: {a} <= {b} <= {c}");
                    }
                }
            }
        }
        // Large mixed column: the shape that made `sort_by` panic.
        let mut col: Vec<Value> = (0..2_000u32)
            .map(|i| match i % 3 {
                0 => json!((i * 7919 % 1000).to_string()),
                1 => json!(format!("{}a", i * 104_729 % 1000)),
                _ => json!(i * 31 % 1000),
            })
            .collect();
        col.sort_by(cmp_json_values);

        // The visible order of ordinary columns is unchanged.
        let mut nums = vec![json!("10"), json!(9), json!(""), json!("2"), json!("-")];
        nums.sort_by(cmp_json_values);
        assert_eq!(nums, vec![json!(""), json!("-"), json!("2"), json!(9), json!("10")]);
        let mut text = vec![json!("web"), Value::Null, json!("app"), json!("7zip.exe")];
        text.sort_by(cmp_json_values);
        assert_eq!(text, vec![Value::Null, json!("7zip.exe"), json!("app"), json!("web")]);
    }
    use nanosiem_core::parse_query;
    use nanosiem_core::query::BinaryOperator;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    fn unwind_cmds(q: &Query) -> Vec<PostPipeStage> {
        let mut cmds = Vec::new();
        let mut cur = q;
        while let Query::Piped { source, command } = cur {
            cmds.push(PostPipeStage::Command(command.clone()));
            cur = source;
        }
        cmds.reverse();
        cmds
    }

    fn run_query_on_rows(
        query_str: &str,
        rows: Vec<Value>,
        ctx: &PostPipeContext<'_>,
    ) -> Result<PostPipeOutput, String> {
        let ast = parse_query(query_str).map_err(|e| e.message)?;
        let stages = unwind_cmds(&ast);
        execute_post_pipeline(rows, &stages, ctx)
    }

    #[test]
    fn streamstats_running_window_current_and_grouped_aggs() {
        let rows = vec![
            json!({"event_time_ms": 1_000, "device.hostname": "h1", "bytes": 10}),
            json!({"event_time_ms": 2_000, "device.hostname": "h1", "bytes": 20}),
            json!({"event_time_ms": 3_000, "device.hostname": "h1", "bytes": 30}),
            json!({"event_time_ms": 1_500, "device.hostname": "h2", "bytes": 100}),
            json!({"event_time_ms": 2_500, "device.hostname": "h2", "bytes": 200}),
        ];
        let ctx = PostPipeContext::standalone(10_000);

        // current=true, window=2, by device.hostname
        let out = run_query_on_rows(
            "* | streamstats current=true window=2 count as rc, sum(bytes) as rsum, avg(bytes) as ravg, min(bytes) as rmin, max(bytes) as rmax, first(bytes) as rfirst, last(bytes) as rlast, dc(bytes) as rdc by device.hostname",
            rows.clone(),
            &ctx,
        )
        .unwrap();
        let h1: Vec<&Value> = out
            .rows
            .iter()
            .filter(|r| r["device.hostname"] == "h1")
            .collect();
        assert_eq!(h1.len(), 3);
        assert_eq!(h1[0]["rc"], json!(1));
        assert_eq!(h1[0]["rsum"], json!(10));
        assert_eq!(h1[1]["rc"], json!(2));
        assert_eq!(h1[1]["rsum"], json!(30));
        assert_eq!(h1[1]["ravg"], json!(15));
        // Window=2 at 3rd row covers [20, 30]
        assert_eq!(h1[2]["rc"], json!(2));
        assert_eq!(h1[2]["rsum"], json!(50));
        assert_eq!(h1[2]["rmin"], json!(20));
        assert_eq!(h1[2]["rmax"], json!(30));
        assert_eq!(h1[2]["rfirst"], json!(20));
        assert_eq!(h1[2]["rlast"], json!(30));
        assert_eq!(h1[2]["rdc"], json!(2));

        // current=false excludes current row
        let out_prev = run_query_on_rows(
            "* | streamstats current=false count as prev_cnt, sum(bytes) as prev_sum by device.hostname",
            rows,
            &ctx,
        )
        .unwrap();
        let h2: Vec<&Value> = out_prev
            .rows
            .iter()
            .filter(|r| r["device.hostname"] == "h2")
            .collect();
        assert_eq!(h2[0]["prev_cnt"], json!(0));
        assert_eq!(h2[1]["prev_cnt"], json!(1));
        assert_eq!(h2[1]["prev_sum"], json!(100));
    }

    #[test]
    fn rex_named_captures_max_match_sed_and_redos_guard() {
        let rows = vec![
            json!({"message": "user=alice ip=10.1.2.3 ip=10.4.5.6"}),
            json!({"message": "user=bob ip=192.168.1.9"}),
        ];
        let ctx = PostPipeContext::standalone(10_000);

        // (?P<name>...) named capture extraction
        let out = run_query_on_rows(
            r#"* | rex field=message "user=(?P<acct>\w+)\s+ip=(?P<first_ip>[0-9.]+)""#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(out.rows[0]["acct"], json!("alice"));
        assert_eq!(out.rows[0]["first_ip"], json!("10.1.2.3"));
        assert_eq!(out.rows[1]["acct"], json!("bob"));

        // (?<name>...) modern capture syntax + max_match=0 multi-match extraction
        let multi = execute_post_pipeline(
            rows.clone(),
            &[PostPipeStage::Rex {
                field: Some("message".to_string()),
                pattern: r"ip=(?<ip>[0-9.]+)".to_string(),
                mode: RexMode::Extract,
                max_match: Some(0),
            }],
            &ctx,
        )
        .unwrap();
        assert_eq!(multi.rows[0]["ip"], json!(["10.1.2.3", "10.4.5.6"]));
        assert_eq!(multi.rows[1]["ip"], json!("192.168.1.9"));

        // mode=sed replacement
        let sed_out = run_query_on_rows(
            r#"* | rex field=message mode=sed "s/ip=[0-9.]+/ip=REDACTED/g""#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(
            sed_out.rows[0]["message"],
            json!("user=alice ip=REDACTED ip=REDACTED")
        );

        // ReDoS guards reject excessive pattern length and huge repetition quantifiers
        let long_pat = "a".repeat(MAX_REX_PATTERN_LEN + 10);
        let err_len = execute_post_pipeline(
            rows.clone(),
            &[PostPipeStage::Rex {
                field: Some("message".to_string()),
                pattern: long_pat,
                mode: RexMode::Extract,
                max_match: None,
            }],
            &ctx,
        );
        assert!(err_len.is_err());

        let err_quant = execute_post_pipeline(
            rows,
            &[PostPipeStage::Rex {
                field: Some("message".to_string()),
                pattern: r"(?P<x>a{1,5000})".to_string(),
                mode: RexMode::Extract,
                max_match: None,
            }],
            &ctx,
        );
        assert!(err_quant.is_err());
    }

    #[test]
    fn spath_nested_path_output_and_top_level_extraction() {
        let rows = vec![json!({
            "message": r#"{"auth":{"user":"alice","roles":["admin","secops"]},"score":95}"#,
            "device.hostname": "wkstn-01"
        })];
        let ctx = PostPipeContext::standalone(10_000);

        // Nested path with output alias
        let out_nested = run_query_on_rows(
            r#"* | spath input=message path="auth.roles[1]" output=second_role"#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(out_nested.rows[0]["second_role"], json!("secops"));

        // No path => extracts top-level keys into row
        let out_top = run_query_on_rows(r#"* | spath input=message"#, rows, &ctx).unwrap();
        assert_eq!(out_top.rows[0]["score"], json!(95));
        assert_eq!(out_top.rows[0]["auth"]["user"], json!("alice"));
    }

    #[test]
    fn mvexpand_explodes_array_with_limit_and_preserves_siblings() {
        let rows = vec![
            json!({"device.hostname": "h1", "tags": ["t1", "t2", "t3"], "count": 42}),
            json!({"device.hostname": "h2", "tags": "single", "count": 7}),
        ];
        let ctx = PostPipeContext::standalone(10_000);

        let out = run_query_on_rows("* | mvexpand tags limit=2", rows, &ctx).unwrap();
        assert_eq!(out.rows.len(), 3);
        assert_eq!(out.rows[0]["tags"], json!("t1"));
        assert_eq!(out.rows[0]["device.hostname"], json!("h1"));
        assert_eq!(out.rows[0]["count"], json!(42));
        assert_eq!(out.rows[1]["tags"], json!("t2"));
        assert_eq!(out.rows[1]["count"], json!(42));
        assert_eq!(out.rows[2]["device.hostname"], json!("h2"));
        assert_eq!(out.rows[2]["tags"], json!("single"));
    }

    #[test]
    fn fillnull_replaces_null_missing_and_empty_for_named_and_all_columns() {
        let rows = vec![
            json!({"_id": "id-1", "event_time_ms": 1000, "user.name": "alice", "dst_endpoint.ip": null, "status": "", "bytes": 42}),
            json!({"_id": "id-2", "event_time_ms": 2000, "user.name": "", "bytes": null}),
        ];
        let ctx = PostPipeContext::standalone(10_000);

        // Named fields
        let out_named = run_query_on_rows(
            r#"* | fillnull value="unknown" user.name, dst_endpoint.ip"#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(out_named.rows[0]["user.name"], json!("alice"));
        assert_eq!(out_named.rows[0]["dst_endpoint.ip"], json!("unknown"));
        assert_eq!(out_named.rows[1]["user.name"], json!("unknown"));
        assert_eq!(out_named.rows[1]["dst_endpoint.ip"], json!("unknown"));
        // Unspecified field stays untouched
        assert_eq!(out_named.rows[0]["status"], json!(""));

        // All non-system columns: numeric columns get typed `0`, string columns get `"0"`
        let out_all = run_query_on_rows(r#"* | fillnull value=0"#, rows, &ctx).unwrap();
        assert_eq!(out_all.rows[1]["bytes"], json!(0));
        assert_eq!(out_all.rows[0]["dst_endpoint.ip"], json!("0"));
        assert_eq!(out_all.rows[0]["status"], json!("0"));
        assert_eq!(out_all.rows[1]["user.name"], json!("0"));
        // System fields preserved
        assert_eq!(out_all.rows[0]["_id"], json!("id-1"));
        assert_eq!(out_all.rows[0]["event_time_ms"], json!(1000));
    }

    #[test]
    fn transaction_sessionizes_with_maxspan_maxpause_startswith_endswith() {
        let rows = vec![
            json!({"id": "e1", "event_time_ms": 1_000, "user.name": "alice", "action": "login"}),
            json!({"id": "e2", "event_time_ms": 10_000, "user.name": "alice", "action": "read"}),
            json!({"id": "e3", "event_time_ms": 20_000, "user.name": "alice", "action": "logout"}),
            // Gap of 100s > maxpause(30s) starts a new transaction
            json!({"id": "e4", "event_time_ms": 120_000, "user.name": "alice", "action": "login"}),
            json!({"id": "e5", "event_time_ms": 125_000, "user.name": "alice", "action": "logout"}),
        ];
        let ctx = PostPipeContext::standalone(200_000);

        let stage = PostPipeStage::Transaction {
            fields: vec!["user.name".to_string()],
            startswith: Some(SearchExpr::FieldFilter {
                field: "action".to_string(),
                op: Comparator::Eq,
                value: CoreValue::String("login".to_string()),
            }),
            endswith: Some(SearchExpr::FieldFilter {
                field: "action".to_string(),
                op: Comparator::Eq,
                value: CoreValue::String("logout".to_string()),
            }),
            maxspan: Some(Duration::from_secs(300)),
            maxpause: Some(Duration::from_secs(30)),
            maxevents: None,
        };
        let out = execute_post_pipeline(rows, &[stage], &ctx).unwrap();
        // Ordered newest transaction start first (matching ClickHouse ORDER BY transaction_start DESC)
        assert_eq!(out.rows.len(), 2);
        assert_eq!(out.rows[0]["eventcount"], json!(2));
        assert_eq!(out.rows[0]["duration"], json!(5));
        assert_eq!(out.rows[0]["_events"].as_array().unwrap().len(), 2);
        assert_eq!(out.rows[1]["eventcount"], json!(3));
        assert_eq!(out.rows[1]["duration"], json!(19));
        assert_eq!(out.rows[1]["_events"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn sequence_and_funnel_ordered_pattern_matching() {
        let rows = vec![
            // h1 completes all 3 steps within 60s
            json!({"event_time_ms": 10_000, "device.hostname": "h1", "stage": "download", "actor.user.name": "alice"}),
            json!({"event_time_ms": 30_000, "device.hostname": "h1", "stage": "exec", "actor.user.name": "alice"}),
            json!({"event_time_ms": 50_000, "device.hostname": "h1", "stage": "exfil", "actor.user.name": "alice"}),
            // h2 drops after step 1
            json!({"event_time_ms": 15_000, "device.hostname": "h2", "stage": "download", "actor.user.name": "bob"}),
        ];
        let ctx = PostPipeContext::standalone(100_000);

        let seq_out = run_query_on_rows(
            r#"* | sequence by device.hostname maxspan=5m [stage="download"] [stage="exec"] [stage="exfil"]"#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(seq_out.rows.len(), 1);
        assert_eq!(seq_out.rows[0]["device.hostname"], json!("h1"));
        assert_eq!(seq_out.rows[0]["sequence_duration_seconds"], json!(40));

        let funnel_out = run_query_on_rows(
            r#"* | funnel by device.hostname window=5m [stage="download"] [stage="exec"] [stage="exfil"]"#,
            rows,
            &ctx,
        )
        .unwrap();
        assert_eq!(funnel_out.rows.len(), 3);
        assert_eq!(funnel_out.rows[0]["count"], json!(2));
        assert_eq!(funnel_out.rows[1]["count"], json!(1));
        assert_eq!(funnel_out.rows[2]["count"], json!(1));
    }

    #[test]
    fn anomaly_zscore_mad_iqr_and_agg_first() {
        // 9 normal values (~100) + 1 extreme outlier (10_000)
        let mut rows = Vec::new();
        for i in 0..9 {
            rows.push(json!({
                "event_time_ms": (i as i64) * 1000,
                "device.hostname": format!("h{i}"),
                "traffic.bytes_out": 100 + (i % 3) * 2
            }));
        }
        rows.push(json!({
            "event_time_ms": 10_000,
            "device.hostname": "h_outlier",
            "traffic.bytes_out": 10_000
        }));
        let ctx = PostPipeContext::standalone(20_000);

        let z_out = run_query_on_rows(
            "* | anomaly traffic.bytes_out threshold=2.0 method=zscore",
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert!(
            z_out.rows.iter().any(|r| r["device.hostname"] == "h_outlier"),
            "expected h_outlier to be flagged: {:?}",
            z_out.rows
        );

        let mad_out = run_query_on_rows(
            "* | anomaly traffic.bytes_out threshold=1.5 method=mad",
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert!(
            mad_out
                .rows
                .iter()
                .any(|r| r["device.hostname"] == "h_outlier"),
            "expected h_outlier in MAD/IQR anomalies: {:?}",
            mad_out.rows
        );

        // Agg-first anomaly: `anomaly count() by device.hostname`
        let mut agg_rows = Vec::new();
        for h in 0..8 {
            for _ in 0..2 {
                agg_rows.push(json!({"device.hostname": format!("norm-{h}")}));
            }
        }
        for _ in 0..40 {
            agg_rows.push(json!({"device.hostname": "noisy-host"}));
        }
        let agg_out = run_query_on_rows(
            "* | anomaly count() by device.hostname threshold=2.0",
            agg_rows,
            &ctx,
        )
        .unwrap();
        assert!(
            agg_out
                .rows
                .iter()
                .any(|r| r["device.hostname"] == "noisy-host"),
            "expected noisy-host in agg-first anomalies: {:?}",
            agg_out.rows
        );
    }

    #[test]
    fn stats_rich_aggregations_and_conditional_eval() {
        let rows = vec![
            json!({"event_time_ms": 1000, "device.hostname": "h1", "process.name": "cmd.exe", "bytes": 10, "bytes_in": 5, "status": "ok"}),
            json!({"event_time_ms": 2000, "device.hostname": "h1", "process.name": "powershell.exe", "bytes": 20, "bytes_in": 10, "status": "err"}),
            json!({"event_time_ms": 3000, "device.hostname": "h1", "process.name": "cmd.exe", "bytes": 30, "bytes_in": 15, "status": "err"}),
            json!({"event_time_ms": 4000, "device.hostname": "h1", "process.name": "whoami.exe", "bytes": 100, "bytes_in": 50, "status": "ok"}),
        ];
        let ctx = PostPipeContext::standalone(10_000);

        let out = run_query_on_rows(
            r#"* | stats values(process.name) as uniq_procs, list(process.name) as all_procs, median(bytes) as med, perc95(bytes) as p95, stdev(bytes) as sd, earliest(process.name) as first_proc, latest(process.name) as last_proc, count(eval(status="err")) as err_cnt, sum(eval(if(status="err", bytes, 0))) as err_bytes by device.hostname"#,
            rows,
            &ctx,
        )
        .unwrap();
        assert_eq!(out.rows.len(), 1);
        let r = &out.rows[0];
        assert_eq!(r["uniq_procs"], json!("cmd.exe, powershell.exe, whoami.exe"));
        assert_eq!(
            r["all_procs"],
            json!("cmd.exe, powershell.exe, cmd.exe, whoami.exe")
        );
        assert_eq!(r["med"], json!(25));
        assert!(r["p95"].as_f64().unwrap() >= 85.0);
        assert!(r["sd"].as_f64().unwrap() > 30.0);
        assert_eq!(r["first_proc"], json!("cmd.exe"));
        assert_eq!(r["last_proc"], json!("whoami.exe"));
        assert_eq!(r["err_cnt"], json!(2));
        assert_eq!(r["err_bytes"], json!(50));
    }

    #[test]
    fn computed_where_and_rich_eval_functions() {
        let rows = vec![
            json!({"bytes_out": 500, "bytes_in": 100, "cmd": "powershell.exe -enc AAAA", "opt": null}),
            json!({"bytes_out": 50, "bytes_in": 100, "cmd": "ls", "opt": "present"}),
        ];
        let ctx = PostPipeContext::standalone(10_000);

        let out = run_query_on_rows(
            r#"* | eval tier=case(bytes_out > 400, "high", true(), "low"), fb=coalesce(opt, "fallback"), is_ps=match(cmd, "powershell"), lk=like(cmd, "%enc%"), was_null=isnull(opt), has_cmd=isnotnull(cmd), n=tonumber("42"), s=tostring(bytes_in), l=len(cmd), lo=lower("ABC"), up=upper("xyz"), sub=substr(cmd, 0, 10), parts=split(cmd, " "), rep=replace(cmd, "AAAA", "BBBB") | where bytes_out > bytes_in * 2 AND len(cmd) > 10"#,
            rows,
            &ctx,
        )
        .unwrap();
        assert_eq!(out.rows.len(), 1);
        let r = &out.rows[0];
        assert_eq!(r["tier"], json!("high"));
        assert_eq!(r["fb"], json!("fallback"));
        assert_eq!(r["is_ps"], json!(true));
        assert_eq!(r["lk"], json!(true));
        assert_eq!(r["was_null"], json!(true));
        assert_eq!(r["has_cmd"], json!(true));
        assert_eq!(r["n"], json!(42.0));
        assert_eq!(r["s"], json!("100"));
        assert_eq!(r["l"], json!(24));
        assert_eq!(r["lo"], json!("abc"));
        assert_eq!(r["up"], json!("XYZ"));
        assert_eq!(r["sub"], json!("powershell"));
        assert_eq!(r["parts"], json!(["powershell.exe", "-enc", "AAAA"]));
        assert_eq!(r["rep"], json!("powershell.exe -enc BBBB"));
    }

    #[test]
    fn join_append_and_in_subsearch_with_depth_cap() {
        let left_rows = vec![
            json!({"device.hostname": "wkstn-01", "process.name": "cmd.exe"}),
            json!({"device.hostname": "wkstn-02", "process.name": "bash"}),
        ];
        let calls = AtomicUsize::new(0);
        let runner = |_sub: &Query, _ds: Option<Dataset>, depth: usize| -> Result<Vec<Value>, String> {
            calls.fetch_add(1, AtomicOrdering::SeqCst);
            if depth > MAX_SUBSEARCH_DEPTH {
                return Err(format!("depth {depth} exceeds max"));
            }
            Ok(vec![json!({"device.hostname": "wkstn-01", "owner": "alice"})])
        };
        let ctx = PostPipeContext {
            subsearch_runner: Some(&runner),
            ..PostPipeContext::standalone(10_000)
        };

        // Inner join keeps only matching row
        let inner = run_query_on_rows(
            "* | join type=inner device.hostname [class_uid=3002]",
            left_rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(inner.rows.len(), 1);
        assert_eq!(inner.rows[0]["owner"], json!("alice"));

        // Left join preserves unmatched rows
        let left = run_query_on_rows(
            "* | join type=left device.hostname [class_uid=3002]",
            left_rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(left.rows.len(), 2);
        assert_eq!(left.rows[0]["owner"], json!("alice"));
        assert!(left.rows[1].get("owner").is_none());

        // Append unions rows
        let app = run_query_on_rows("* | append [class_uid=3002]", left_rows, &ctx).unwrap();
        assert_eq!(app.rows.len(), 3);
        assert_eq!(app.rows[2]["owner"], json!("alice"));

        // IN [...] subsearch resolves to InList
        let in_ast = parse_query("device.hostname IN [class_uid=3002 | table device.hostname]").unwrap();
        assert!(query_contains_in_subsearch(&in_ast));
        let resolved = resolve_in_subsearches(&in_ast, &ctx).unwrap();
        assert!(!query_contains_in_subsearch(&resolved));
        match resolved {
            Query::Search(SearchExpr::InList { field, values, negated }) => {
                assert_eq!(field, "device.hostname");
                assert!(!negated);
                assert_eq!(values.len(), 1);
            }
            other => panic!("expected InList, got {other:?}"),
        }

        // Recursion depth guard rejects depth >= MAX_SUBSEARCH_DEPTH
        let deep_ctx = PostPipeContext {
            subsearch_depth: MAX_SUBSEARCH_DEPTH,
            subsearch_runner: Some(&runner),
            ..PostPipeContext::standalone(10_000)
        };
        assert!(resolve_in_subsearches(&in_ast, &deep_ctx).is_err());
        assert!(calls.load(AtomicOrdering::SeqCst) >= 4);
    }

    #[test]
    fn format_return_risk_and_lookup_inputlookup_graceful() {
        let rows = vec![
            json!({"src_endpoint.ip": "10.0.0.1", "user.name": "alice"}),
            json!({"src_endpoint.ip": "10.0.0.2", "user.name": "bob"}),
        ];
        let mut lookups = HashMap::new();
        lookups.insert(
            "asset_owners".to_string(),
            vec![json!({"ip": "10.0.0.1", "dept": "finance"})],
        );
        let ctx_loaded = PostPipeContext {
            lookups: Some(&lookups),
            ..PostPipeContext::standalone(10_000)
        };

        // format
        let fmt = run_query_on_rows("* | format", rows.clone(), &ctx_loaded).unwrap();
        assert_eq!(fmt.rows.len(), 1);
        let search_str = fmt.rows[0]["search"].as_str().unwrap();
        assert!(search_str.contains("10.0.0.1") && search_str.contains("OR"));

        // return
        let ret = run_query_on_rows("* | return 1 src_endpoint.ip", rows.clone(), &ctx_loaded).unwrap();
        assert_eq!(ret.rows.len(), 1);
        assert_eq!(ret.rows[0]["src_endpoint.ip"], json!("10.0.0.1"));

        // risk row scoring (chained)
        let risk = run_query_on_rows(
            "* | risk score=30 entity=user.name | risk score=20 entity=user.name",
            rows.clone(),
            &ctx_loaded,
        )
        .unwrap();
        assert_eq!(risk.rows[0]["risk_score"], json!(50));
        assert_eq!(risk.rows[0]["risk_entity"], json!("alice"));

        // lookup with loaded table enriches rows cleanly (`lookup <table> <event_field> AS <key_field>`)
        let lkp_ok = run_query_on_rows(
            "* | lookup asset_owners src_endpoint.ip AS ip OUTPUT dept",
            rows.clone(),
            &ctx_loaded,
        )
        .unwrap();
        assert_eq!(lkp_ok.rows[0]["dept"], json!("finance"));
        assert!(lkp_ok.warnings.is_empty());

        // lookup without loaded table passes through gracefully with warning (never crashes)
        let ctx_empty = PostPipeContext::standalone(10_000);
        let lkp_miss = run_query_on_rows(
            "* | lookup missing_table src_endpoint.ip AS ip OUTPUT dept",
            rows.clone(),
            &ctx_empty,
        )
        .unwrap();
        assert_eq!(lkp_miss.rows.len(), 2);
        assert_eq!(lkp_miss.warnings.len(), 1);
        assert_eq!(lkp_miss.warnings[0].code, "LOOKUP_UNAVAILABLE");

        // inputlookup loaded vs missing
        let in_ok = run_query_on_rows("* | inputlookup asset_owners", vec![], &ctx_loaded).unwrap();
        assert_eq!(in_ok.rows.len(), 1);
        assert_eq!(in_ok.rows[0]["dept"], json!("finance"));

        let in_miss = run_query_on_rows("* | inputlookup missing_table", vec![], &ctx_empty).unwrap();
        assert!(in_miss.rows.is_empty());
        assert_eq!(in_miss.warnings.len(), 1);
        assert_eq!(in_miss.warnings[0].code, "INPUTLOOKUP_UNAVAILABLE");
    }

    #[test]
    fn wave_b_sample_reservoir_sampling_is_not_head_and_deterministic_with_seed() {
        let rows: Vec<Value> = (0..200)
            .map(|i| json!({"idx": i, "host": format!("h-{i}")}))
            .collect();
        let parsed = nanosiem_core::query::parse_query("* | sample 10").unwrap();
        let stages = unwind_cmds(&parsed);
        let ctx = PostPipeContext::standalone(10_000);

        let rt1 = PostPipeRuntime {
            sample_seed: Some(0x5eed_cafe_1234_5678),
            ..PostPipeRuntime::default()
        };
        let rt2 = PostPipeRuntime {
            sample_seed: Some(0x5eed_cafe_1234_5678),
            ..PostPipeRuntime::default()
        };
        let rt3 = PostPipeRuntime {
            sample_seed: Some(0xdead_beef_9999_0001),
            ..PostPipeRuntime::default()
        };

        let out1 = execute_post_pipeline_with_runtime(rows.clone(), &stages, &ctx, &rt1).unwrap();
        let out2 = execute_post_pipeline_with_runtime(rows.clone(), &stages, &ctx, &rt2).unwrap();
        let out3 = execute_post_pipeline_with_runtime(rows.clone(), &stages, &ctx, &rt3).unwrap();

        assert_eq!(out1.rows.len(), 10);
        assert_eq!(out1.rows, out2.rows, "same seed must reproduce identical reservoir sample");
        assert_ne!(out1.rows, out3.rows, "different seeds must draw different reservoir samples");

        let indices: Vec<u64> = out1
            .rows
            .iter()
            .map(|r| r["idx"].as_u64().unwrap())
            .collect();
        let unique: std::collections::HashSet<u64> = indices.iter().copied().collect();
        assert_eq!(unique.len(), 10, "reservoir sample must not duplicate rows");
        assert!(
            indices.iter().any(|&i| i >= 10),
            "reservoir sample must draw beyond head(10), got {indices:?}"
        );

        // When limit >= rows.len(), all rows are preserved.
        let small = rows[..5].to_vec();
        let out_small = execute_post_pipeline_with_runtime(small, &stages, &ctx, &rt1).unwrap();
        assert_eq!(out_small.rows.len(), 5);
    }

    #[test]
    fn wave_b_prevalence_honors_configured_rarity_threshold() {
        use nano_spool::types::{PrevalenceEntityKind, PrevalenceRecord, PrevalenceSnapshot};

        let mut entries = HashMap::new();
        entries.insert(
            (PrevalenceEntityKind::Domain, "rare-ish.example".to_string()),
            PrevalenceRecord {
                host_count: 3,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_000,
                event_count: 12,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::Domain, "medium.example".to_string()),
            PrevalenceRecord {
                host_count: 7,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_000,
                event_count: 40,
            },
        );
        let snap = PrevalenceSnapshot {
            snapshot_sha256: "test".to_string(),
            revision: "1".to_string(),
            built_at_ms: 10_000,
            window_days: 7,
            entries,
            tenant_entries: HashMap::new(),
            ..Default::default()
        };
        let rows = vec![
            json!({"query.hostname": "rare-ish.example"}),
            json!({"query.hostname": "medium.example"}),
        ];
        let stages = vec![PostPipeStage::Prevalence {
            field: Some("query.hostname".to_string()),
            conditions: vec![],
        }];
        let ctx = PostPipeContext {
            prevalence: Some(&snap),
            ..PostPipeContext::standalone(10_000)
        };

        // Threshold = 2: neither host_count=3 nor host_count=7 is rare.
        let rt_low = PostPipeRuntime {
            rarity_threshold: 2,
            ..PostPipeRuntime::default()
        };
        let res_low =
            execute_post_pipeline_with_runtime(rows.clone(), &stages, &ctx, &rt_low).unwrap();
        assert_eq!(res_low.rows[0]["is_rare"], json!(false));
        assert_eq!(res_low.rows[1]["is_rare"], json!(false));

        // Threshold = 5: host_count=3 is rare, host_count=7 is not.
        let rt_mid = PostPipeRuntime {
            rarity_threshold: 5,
            ..PostPipeRuntime::default()
        };
        let res_mid =
            execute_post_pipeline_with_runtime(rows.clone(), &stages, &ctx, &rt_mid).unwrap();
        assert_eq!(res_mid.rows[0]["is_rare"], json!(true));
        assert_eq!(res_mid.rows[1]["is_rare"], json!(false));

        // Threshold = 10: both host_count=3 and host_count=7 are rare.
        let rt_high = PostPipeRuntime {
            rarity_threshold: 10,
            ..PostPipeRuntime::default()
        };
        let res_high =
            execute_post_pipeline_with_runtime(rows.clone(), &stages, &ctx, &rt_high).unwrap();
        assert_eq!(res_high.rows[0]["is_rare"], json!(true));
        assert_eq!(res_high.rows[0]["prevalence_rarity"], json!("rare"));
        assert_eq!(res_high.rows[1]["is_rare"], json!(true));
        assert_eq!(res_high.rows[1]["prevalence_rarity"], json!("rare"));

        // Threshold = 3: host_count = 7 is NOT rare (`uncommon`).
        let rt_three = PostPipeRuntime {
            rarity_threshold: 3,
            ..PostPipeRuntime::default()
        };
        let res_three = execute_post_pipeline_with_runtime(rows, &stages, &ctx, &rt_three).unwrap();
        assert_eq!(res_three.rows[1]["is_rare"], json!(false));
        assert_eq!(res_three.rows[1]["prevalence_rarity"], json!("uncommon"));
    }

    #[test]
    fn prevalence_pipes_suppresses_disabled_domain_tracking_while_keeping_hash_and_ip() {
        use nano_spool::types::{
            PrevalenceEntityKind, PrevalenceRecord, PrevalenceSnapshot, PrevalenceTrackingFlags,
        };

        let hash_val = "b".repeat(64);
        let mut entries = HashMap::new();
        entries.insert(
            (PrevalenceEntityKind::Domain, "suppressed.example".to_string()),
            PrevalenceRecord {
                host_count: 2,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_000,
                event_count: 5,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::FileHash, hash_val.clone()),
            PrevalenceRecord {
                host_count: 4,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_000,
                event_count: 8,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::DestIp, "198.51.100.88".to_string()),
            PrevalenceRecord {
                host_count: 7,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_000,
                event_count: 20,
            },
        );
        let snap = PrevalenceSnapshot {
            snapshot_sha256: "test-toggle".to_string(),
            revision: "1".to_string(),
            built_at_ms: 10_000,
            window_days: 30,
            entries,
            tenant_entries: HashMap::new(),
            ..Default::default()
        };
        let ctx = PostPipeContext {
            prevalence: Some(&snap),
            ..PostPipeContext::standalone(10_000)
        };
        let rt_dom_off = PostPipeRuntime {
            rarity_threshold: 10,
            prevalence_tracking: PrevalenceTrackingFlags::new(true, false, true),
            ..PostPipeRuntime::default()
        };

        // Explicit domain lookup is suppressed when domain tracking is disabled.
        let dom_rows = vec![json!({"query.hostname": "suppressed.example"})];
        let explicit_dom = vec![PostPipeStage::Prevalence {
            field: Some("query.hostname".to_string()),
            conditions: vec![],
        }];
        let dom_res =
            execute_post_pipeline_with_runtime(dom_rows.clone(), &explicit_dom, &ctx, &rt_dom_off)
                .unwrap();
        assert!(dom_res.rows[0].get("prevalence_host_count").is_none());
        assert!(dom_res.rows[0].get("is_rare").is_none());

        // Bare `| prevalence` skips disabled domain and enriches hash/IP cleanly.
        let bare = vec![PostPipeStage::Prevalence {
            field: None,
            conditions: vec![],
        }];
        let bare_dom_only =
            execute_post_pipeline_with_runtime(dom_rows, &bare, &ctx, &rt_dom_off).unwrap();
        assert!(bare_dom_only.rows[0].get("prevalence_host_count").is_none());

        let mixed_rows = vec![
            json!({"query.hostname": "suppressed.example", "file.hashes.value": hash_val}),
            json!({"query.hostname": "suppressed.example", "dst_endpoint.ip": "198.51.100.88"}),
        ];
        let mixed_res =
            execute_post_pipeline_with_runtime(mixed_rows, &bare, &ctx, &rt_dom_off).unwrap();
        assert_eq!(mixed_res.rows[0]["prevalence_host_count"], json!(4));
        assert_eq!(mixed_res.rows[0]["is_rare"], json!(true));
        assert_eq!(mixed_res.rows[0]["prevalence_rarity"], json!("rare"));
        assert_eq!(mixed_res.rows[1]["prevalence_host_count"], json!(7));
        assert_eq!(mixed_res.rows[1]["is_rare"], json!(true));
        assert_eq!(mixed_res.rows[1]["prevalence_rarity"], json!("rare"));
    }

    #[test]
    fn v261_prevalence_stage_evaluates_multi_kind_and_web_src_ip_accurately() {
        use nano_spool::types::PrevalenceRecord;

        let mut entries = HashMap::new();
        entries.insert(
            (PrevalenceEntityKind::ProcessName, "evil_dropper.exe".to_string()),
            PrevalenceRecord {
                host_count: 2,
                is_exact: true,
                first_seen_ms: 9_500,
                last_seen_ms: 9_900,
                event_count: 4,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::ProcessName, "cmd.exe".to_string()),
            PrevalenceRecord {
                host_count: 500,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_900,
                event_count: 20_000,
            },
        );
        entries.insert(
            (
                PrevalenceEntityKind::ParentChildProcess,
                "winword.exe->evil_dropper.exe".to_string(),
            ),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: 9_800,
                last_seen_ms: 9_900,
                event_count: 2,
            },
        );
        entries.insert(
            (
                PrevalenceEntityKind::ParentChildProcess,
                "explorer.exe->evil_dropper.exe".to_string(),
            ),
            PrevalenceRecord {
                host_count: 10,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_900,
                event_count: 100,
            },
        );
        entries.insert(
            (
                PrevalenceEntityKind::ParentChildProcess,
                "winword.exe->cmd.exe".to_string(),
            ),
            PrevalenceRecord {
                host_count: 2,
                is_exact: true,
                first_seen_ms: 9_700,
                last_seen_ms: 9_900,
                event_count: 3,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::Domain, "cdn.common.example".to_string()),
            PrevalenceRecord {
                host_count: 400,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_900,
                event_count: 10_000,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::RegisteredDomain, "common.example".to_string()),
            PrevalenceRecord {
                host_count: 450,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_900,
                event_count: 15_000,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::WebSrcIp, "198.51.100.77".to_string()),
            PrevalenceRecord {
                host_count: 2,
                is_exact: true,
                first_seen_ms: 9_600,
                last_seen_ms: 9_900,
                event_count: 5,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::WebSrcIp, "203.0.113.88".to_string()),
            PrevalenceRecord {
                host_count: 50,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_900,
                event_count: 500,
            },
        );

        let snap = PrevalenceSnapshot {
            snapshot_sha256: "test-v261".to_string(),
            revision: "1".to_string(),
            built_at_ms: 10_000,
            window_days: 7,
            entries,
            tenant_entries: HashMap::new(),
            ..Default::default()
        };
        let ctx = PostPipeContext {
            prevalence: Some(&snap),
            ..PostPipeContext::standalone(10_000)
        };

        // 1. Multi-kind AND condition: `process_prevalence < 3 AND parent_child_prevalence <= 2`
        let proc_rows = vec![
            json!({
                "id": "both-rare",
                "process.parent_process.name": "winword.exe",
                "process.name": "evil_dropper.exe",
                "query.hostname": "cdn.common.example"
            }),
            json!({
                "id": "proc-rare-pair-common",
                "process.parent_process.name": "explorer.exe",
                "process.name": "evil_dropper.exe"
            }),
            json!({
                "id": "proc-common-pair-rare",
                "process.parent_process.name": "winword.exe",
                "process.name": "cmd.exe"
            }),
        ];
        let multi_res = run_query_on_rows(
            "class_uid=1007 | prevalence process_prevalence < 3 AND parent_child_prevalence <= 2",
            proc_rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(multi_res.rows.len(), 1);
        assert_eq!(multi_res.rows[0]["id"], json!("both-rare"));
        assert_eq!(multi_res.rows[0]["host_count"], json!(1));
        assert_eq!(multi_res.rows[0]["is_rare"], json!(true));

        // 2. Per-kind isolation: common domain (hc=400) MUST NOT pass `domain_prevalence < 5`
        //    even though the same row has a rare parent->child (hc=1) and rare process (hc=2)!
        let dom_res = run_query_on_rows(
            "* | prevalence domain_prevalence < 5",
            proc_rows,
            &ctx,
        )
        .unwrap();
        assert!(dom_res.rows.is_empty());

        // 3. `web_src_ip_prevalence < 5` with XFF multi-hop (private + public) AND src_endpoint.ip fallback
        let web_rows = vec![
            json!({
                "id": "xff-rare",
                "http_request.x_forwarded_for": "10.0.0.5, 198.51.100.77, 203.0.113.88",
                "src_endpoint.ip": "203.0.113.88"
            }),
            json!({
                "id": "xff-common",
                "http_request.x_forwarded_for": "203.0.113.88",
                "src_endpoint.ip": "198.51.100.77"
            }),
            json!({
                "id": "src-fallback-rare",
                "http_request.x_forwarded_for": "10.0.0.9",
                "src_endpoint.ip": "198.51.100.77"
            }),
        ];
        let web_res = run_query_on_rows(
            "* | prevalence web_src_ip_prevalence < 5",
            web_rows,
            &ctx,
        )
        .unwrap();
        let web_ids: Vec<&str> = web_res
            .rows
            .iter()
            .filter_map(|r| r["id"].as_str())
            .collect();
        assert_eq!(web_ids, vec!["xff-rare", "src-fallback-rare"]);
    }

    #[test]
    fn prevalence_stage_fails_closed_on_missing_snapshot_and_enforces_web_novel_and_kind_isolation()
    {
        use nano_spool::types::PrevalenceRecord;

        let sample_rows = vec![
            json!({
                "id": "r1",
                "query.hostname": "abc.google.com",
                "process.file.path": r"C:\Users\alice\AppData\Local\Temp\novel_beacon.exe"
            }),
            json!({
                "id": "r2",
                "class_uid": 4002,
                "http_request.http_method": "GET",
                "src_endpoint.ip": "198.51.100.12"
            }),
        ];

        // 1. P0 #2: Missing snapshot MUST fail closed (0 rows) when filter conditions exist,
        //    while bare `| prevalence` passes rows through unenriched.
        let no_snap_ctx = PostPipeContext::standalone(10_000);
        let filtered_no_snap = run_query_on_rows(
            "* | prevalence process_prevalence <= 1",
            sample_rows.clone(),
            &no_snap_ctx,
        )
        .unwrap();
        assert!(
            filtered_no_snap.rows.is_empty(),
            "filtered prevalence with missing snapshot must fail closed"
        );
        let bare_no_snap = execute_post_pipeline_with_runtime(
            sample_rows.clone(),
            &[PostPipeStage::Prevalence {
                field: None,
                conditions: vec![],
            }],
            &no_snap_ctx,
            &PostPipeRuntime::default(),
        )
        .unwrap();
        assert_eq!(bare_no_snap.rows.len(), 2);

        // Build a snapshot tracking all 8 kinds.
        let mut entries = HashMap::new();
        entries.insert(
            (PrevalenceEntityKind::RegisteredDomain, "google.com".to_string()),
            PrevalenceRecord {
                host_count: 5_000,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_900,
                event_count: 100_000,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::SrcIp, "198.51.100.12".to_string()),
            PrevalenceRecord {
                host_count: 2,
                is_exact: true,
                first_seen_ms: 9_000,
                last_seen_ms: 9_900,
                event_count: 4,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::WebSrcIp, "198.51.100.12".to_string()),
            PrevalenceRecord {
                host_count: 2,
                is_exact: true,
                first_seen_ms: 9_000,
                last_seen_ms: 9_900,
                event_count: 4,
            },
        );
        entries.insert(
            (PrevalenceEntityKind::ProcessName, "cmd.exe".to_string()),
            PrevalenceRecord {
                host_count: 500,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_900,
                event_count: 10_000,
            },
        );
        entries.insert(
            (
                PrevalenceEntityKind::ParentChildProcess,
                "explorer.exe->cmd.exe".to_string(),
            ),
            PrevalenceRecord {
                host_count: 400,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_900,
                event_count: 8_000,
            },
        );

        let snap = PrevalenceSnapshot {
            snapshot_sha256: "test-isolation".to_string(),
            revision: "1".to_string(),
            built_at_ms: 10_000,
            window_days: 7,
            entries,
            tenant_entries: HashMap::new(),
            ..Default::default()
        };
        let ctx = PostPipeContext {
            prevalence: Some(&snap),
            ..PostPipeContext::standalone(10_000)
        };

        // (a) `registered_domain_prevalence < 5` MUST NOT match a row whose registered domain
        //     `google.com` is ubiquitous (5000) even though subdomain `abc.google.com` is novel (1).
        let subdomain_row = vec![json!({
            "id": "google-sub",
            "query.hostname": "abc.google.com"
        })];
        let reg_res = run_query_on_rows(
            "* | prevalence registered_domain_prevalence < 5",
            subdomain_row.clone(),
            &ctx,
        )
        .unwrap();
        assert!(
            reg_res.rows.is_empty(),
            "registered_domain_prevalence < 5 must not match common google.com (hc=5000)"
        );
        let dom_res = run_query_on_rows(
            "* | prevalence domain_prevalence < 5",
            subdomain_row,
            &ctx,
        )
        .unwrap();
        assert_eq!(dom_res.rows.len(), 1);
        assert_eq!(dom_res.rows[0]["id"], json!("google-sub"));

        // (b) `src_ip_prevalence < 5` MUST NOT match a web row (`class_uid=4002`),
        //     even though `198.51.100.12` has hc=2 in both SrcIp and WebSrcIp!
        let mixed_ip_rows = vec![
            json!({
                "id": "web-row",
                "class_uid": 4002,
                "http_request.http_method": "GET",
                "src_endpoint.ip": "198.51.100.12"
            }),
            json!({
                "id": "ssh-row",
                "class_uid": 4001,
                "src_endpoint.ip": "198.51.100.12"
            }),
            json!({
                "id": "dns-row",
                "class_uid": 4003,
                "src_endpoint.ip": "198.51.100.12"
            }),
        ];
        let src_ip_res = run_query_on_rows(
            "* | prevalence src_ip_prevalence < 5",
            mixed_ip_rows.clone(),
            &ctx,
        )
        .unwrap();
        let src_ids: Vec<&str> = src_ip_res
            .rows
            .iter()
            .filter_map(|r| r["id"].as_str())
            .collect();
        assert_eq!(src_ids, vec!["ssh-row", "dns-row"]);

        // (c) `web_src_ip_prevalence < 5` MUST NOT match non-web SSH/DNS rows!
        let web_ip_res = run_query_on_rows(
            "* | prevalence web_src_ip_prevalence < 5",
            mixed_ip_rows,
            &ctx,
        )
        .unwrap();
        let web_only_ids: Vec<&str> = web_ip_res
            .rows
            .iter()
            .filter_map(|r| r["id"].as_str())
            .collect();
        assert_eq!(web_only_ids, vec!["web-row"]);

        // (d) `process_prevalence <= 1` matches a novel process extracted from `process.file.path`
        //     when `snap.tracks_kind(ProcessName)` is true!
        let proc_path_rows = vec![
            json!({
                "id": "novel-from-path",
                "process.file.path": r"C:\Users\alice\AppData\Local\Temp\novel_beacon.exe",
                "actor.process.file.path": r"C:\Program Files\Office\WINWORD.EXE"
            }),
            json!({
                "id": "common-cmd",
                "process.file.path": r"C:\Windows\System32\cmd.exe"
            }),
        ];
        let proc_res = run_query_on_rows(
            "* | prevalence process_prevalence <= 1",
            proc_path_rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(proc_res.rows.len(), 1);
        assert_eq!(proc_res.rows[0]["id"], json!("novel-from-path"));
        assert_eq!(proc_res.rows[0]["prevalence_host_count"], json!(1));

        // Parent->child also extracts from `actor.process.file.path` + `process.file.path`.
        let pc_res = run_query_on_rows(
            "* | prevalence parent_child_prevalence <= 1",
            proc_path_rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(pc_res.rows.len(), 1);
        assert_eq!(pc_res.rows[0]["id"], json!("novel-from-path"));

        // On an N-1 snapshot without ProcessName entries (`!snap.tracks_kind(ProcessName)`),
        // `process_prevalence <= 1` MUST fail closed (0 rows) rather than inventing NOVEL hits!
        let mut legacy_entries = HashMap::new();
        legacy_entries.insert(
            (PrevalenceEntityKind::Domain, "google.com".to_string()),
            PrevalenceRecord {
                host_count: 5_000,
                is_exact: true,
                first_seen_ms: 1_000,
                last_seen_ms: 9_900,
                event_count: 100_000,
            },
        );
        let legacy_snap = PrevalenceSnapshot {
            snapshot_sha256: "test-n-minus-1".to_string(),
            revision: "1".to_string(),
            built_at_ms: 10_000,
            window_days: 7,
            entries: legacy_entries,
            tenant_entries: HashMap::new(),
            ..Default::default()
        };
        assert!(!legacy_snap.tracks_kind(PrevalenceEntityKind::ProcessName));
        let legacy_ctx = PostPipeContext {
            prevalence: Some(&legacy_snap),
            ..PostPipeContext::standalone(10_000)
        };
        let legacy_proc_res = run_query_on_rows(
            "* | prevalence process_prevalence <= 1",
            proc_path_rows,
            &legacy_ctx,
        )
        .unwrap();
        assert!(
            legacy_proc_res.rows.is_empty(),
            "N-1 snapshot without ProcessName must fail closed"
        );
    }

    #[test]
    fn prevalence_novel_first_seen_uses_now_ms_and_missing_kind_returns_false() {
        use nano_spool::types::PrevalenceRecord;

        let now_ms = 1_750_000_000_000_i64;
        let old_ms = now_ms - 10 * 24 * 3_600 * 1_000;
        let mut entries = HashMap::new();
        entries.insert(
            (PrevalenceEntityKind::ProcessName, "cmd.exe".to_string()),
            PrevalenceRecord {
                host_count: 500,
                is_exact: true,
                first_seen_ms: old_ms,
                last_seen_ms: now_ms - 1_000,
                event_count: 1_000,
            },
        );
        let snap = PrevalenceSnapshot {
            snapshot_sha256: "test-novel-first-seen".to_string(),
            revision: "1".to_string(),
            built_at_ms: now_ms,
            window_days: 30,
            entries,
            tenant_entries: HashMap::new(),
            ..Default::default()
        };
        let ctx = PostPipeContext {
            prevalence: Some(&snap),
            ..PostPipeContext::standalone(now_ms)
        };
        let rows = vec![
            json!({"id": "novel-proc", "process.name": "brand_new_dropper.exe"}),
            json!({"id": "old-proc", "process.name": "cmd.exe"}),
            json!({"id": "no-proc-field", "dst_endpoint.ip": "8.8.8.8"}),
        ];
        let res = run_query_on_rows(
            "* | prevalence process_first_seen > now() - 24h",
            rows,
            &ctx,
        )
        .unwrap();
        let ids: Vec<&str> = res.rows.iter().filter_map(|r| r["id"].as_str()).collect();
        assert_eq!(
            ids,
            vec!["novel-proc"],
            "novel extracted artifact must treat first_seen as now_ms while old and missing-kind rows are excluded"
        );
    }

    #[test]
    fn prevalence_pipes_honors_prevalence_reference_ms_override() {
        use nano_spool::types::PrevalenceRecord;

        let wall_now_ms = 1_750_000_000_000_i64;
        let t0 = wall_now_ms - 3 * 86_400_000;
        let mut entries = HashMap::new();
        entries.insert(
            (
                PrevalenceEntityKind::RegisteredDomain,
                "hist-beacon.example".to_string(),
            ),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: t0,
                last_seen_ms: t0 + 1_000,
                event_count: 1,
            },
        );
        let snap = PrevalenceSnapshot {
            snapshot_sha256: "test-ref-ms".to_string(),
            revision: "1".to_string(),
            built_at_ms: wall_now_ms,
            window_days: 30,
            entries,
            tenant_entries: HashMap::new(),
            ..Default::default()
        };
        let rows = vec![json!({
            "id": "hist-row",
            "query.hostname": "c2.hist-beacon.example",
        })];

        let ctx_wall = PostPipeContext {
            prevalence: Some(&snap),
            ..PostPipeContext::standalone(wall_now_ms)
        };
        let wall_res = run_query_on_rows(
            "* | prevalence registered_domain_first_seen > now() - 65m",
            rows.clone(),
            &ctx_wall,
        )
        .unwrap();
        assert!(wall_res.rows.is_empty());

        let ctx_hist = PostPipeContext {
            prevalence: Some(&snap),
            prevalence_reference_ms: Some(t0 + 30 * 60 * 1_000),
            ..PostPipeContext::standalone(wall_now_ms)
        };
        let hist_res = run_query_on_rows(
            "* | prevalence registered_domain_first_seen > now() - 65m",
            rows.clone(),
            &ctx_hist,
        )
        .unwrap();
        assert_eq!(hist_res.rows.len(), 1);
        assert_eq!(hist_res.rows[0]["id"], json!("hist-row"));

        // Fable P1-1: anchored `ref_ms` BEFORE record's `first_seen_ms` MUST return 0 rows for Gt/Gte,
        // while live mode (`prevalence_reference_ms: None`) tolerates slight positive host clock skew.
        let ctx_pre_history = PostPipeContext {
            prevalence: Some(&snap),
            prevalence_reference_ms: Some(t0 - 2 * 86_400_000),
            ..PostPipeContext::standalone(wall_now_ms)
        };
        for q in [
            "* | prevalence registered_domain_first_seen > now() - 65m",
            "* | prevalence registered_domain_first_seen >= now() - 65m",
        ] {
            let pre_res = run_query_on_rows(q, rows.clone(), &ctx_pre_history).unwrap();
            assert!(
                pre_res.rows.is_empty(),
                "anchored ref_ms before first_seen_ms must reject `{q}`"
            );
        }
        let ctx_live_skew = PostPipeContext {
            prevalence: Some(&snap),
            ..PostPipeContext::standalone(t0 - 5_000)
        };
        let live_skew_res = run_query_on_rows(
            "* | prevalence registered_domain_first_seen > now() - 65m",
            rows.clone(),
            &ctx_live_skew,
        )
        .unwrap();
        assert_eq!(live_skew_res.rows.len(), 1);

        // Fable P1-3: extreme `Duration` must clamp to `i64::MAX` rather than wrapping negative.
        let huge_cond = vec![PrevalenceCondition {
            field: PrevalenceField::RegisteredDomainFirstSeen,
            operator: PrevalenceOperator::Gt,
            threshold: PrevalenceThreshold::Duration(std::time::Duration::from_secs(
                10_000_000_000_000_000,
            )),
        }];
        let huge_out = apply_prevalence_stage(
            rows,
            None,
            &huge_cond,
            &ctx_hist,
            DEFAULT_PREVALENCE_RARITY_THRESHOLD,
            PrevalenceTrackingFlags::ALL,
        );
        assert_eq!(
            huge_out.len(),
            1,
            "extreme duration must saturate lower bound to i64::MIN, not wrap negative and invert filter"
        );
    }

    #[test]
    fn wave_b_mvexpand_handles_json_arrays_and_comma_delimited_strings() {
        let rows = vec![
            json!({"id": 1, "tags": ["alpha", "beta"]}),
            json!({"id": 2, "tags": "gamma, delta, epsilon"}),
            json!({"id": 3, "tags": "[\"zeta\",\"eta\"]"}),
            json!({"id": 4, "tags": "single"}),
        ];
        let ctx = PostPipeContext::standalone(10_000);
        let out = run_query_on_rows("* | mvexpand tags", rows, &ctx).unwrap();
        let vals: Vec<(i64, String)> = out
            .rows
            .iter()
            .map(|r| {
                (
                    r["id"].as_i64().unwrap(),
                    r["tags"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            vals,
            vec![
                (1, "alpha".to_string()),
                (1, "beta".to_string()),
                (2, "gamma".to_string()),
                (2, "delta".to_string()),
                (2, "epsilon".to_string()),
                (3, "zeta".to_string()),
                (3, "eta".to_string()),
                (4, "single".to_string()),
            ]
        );
    }

    #[test]
    fn wave_b_resolve_identity_single_and_prefixed_multi_field_enrichment() {
        let resolver = |kind: &str, value: &str, _event_time_ms: i64, _max_age: Duration| {
            match (kind, value) {
                ("ip", "10.0.1.50") => Some(ResolvedIdentity {
                    ip: Some("10.0.1.50".to_string()),
                    hostname: Some("wkstn-fin-01.corp.local".to_string()),
                    fqdn: Some("wkstn-fin-01.corp.local".to_string()),
                    user: Some("alice".to_string()),
                    display_name: Some("Alice Finance".to_string()),
                    department: Some("Finance".to_string()),
                    email: Some("alice@corp.local".to_string()),
                    title: Some("Controller".to_string()),
                    confidence: "high".to_string(),
                    observed_at: Some("2026-11-27T12:00:00Z".to_string()),
                    source: Some("windows_security".to_string()),
                    ..ResolvedIdentity::default()
                }),
                ("ip", "10.0.2.90") => Some(ResolvedIdentity {
                    ip: Some("10.0.2.90".to_string()),
                    hostname: Some("db-prod-01.corp.local".to_string()),
                    fqdn: Some("db-prod-01.corp.local".to_string()),
                    user: Some("svc_db".to_string()),
                    display_name: Some("Prod DB Service".to_string()),
                    department: Some("Engineering".to_string()),
                    email: None,
                    title: None,
                    confidence: "medium".to_string(),
                    observed_at: Some("2026-11-27T11:00:00Z".to_string()),
                    source: Some("dhcp".to_string()),
                    ..ResolvedIdentity::default()
                }),
                _ => None,
            }
        };

        let rt = PostPipeRuntime {
            identity_resolver: Some(&resolver),
            ..PostPipeRuntime::default()
        };
        let ctx = PostPipeContext::standalone(10_000);
        let rows = vec![
            json!({"src_endpoint.ip": "10.0.1.50", "dst_endpoint.ip": "10.0.2.90"}),
            json!({"src_endpoint.ip": "192.0.2.254", "dst_endpoint.ip": "198.51.100.1"}),
        ];

        // Chain resolving both src and dest IPs produces unprefixed + prefixed identity fields!
        let parsed = nanosiem_core::query::parse_query(
            "* | resolve_identity src_endpoint.ip | resolve_identity dst_endpoint.ip",
        )
        .unwrap();
        let stages = unwind_cmds(&parsed);
        let out = execute_post_pipeline_with_runtime(rows, &stages, &ctx, &rt).unwrap();

        assert_eq!(out.rows.len(), 2);
        let r0 = &out.rows[0];
        assert_eq!(r0["src_host"], json!("wkstn-fin-01.corp.local"));
        assert_eq!(r0["src_identity_name"], json!("Alice Finance"));
        assert_eq!(r0["src_identity_department"], json!("Finance"));
        assert_eq!(r0["dest_identity_name"], json!("Prod DB Service"));
        assert_eq!(r0["dest_identity_department"], json!("Engineering"));
        assert_eq!(r0["identity_name"], json!("Prod DB Service"));

        // Unresolvable row passes through gracefully without error or synthetic identity.
        let r1 = &out.rows[1];
        assert!(r1.get("src_identity_name").is_none());
        assert!(r1.get("dest_identity_name").is_none());
    }

    #[test]
    fn fable_p2_10_resolve_identity_redacts_before_eval_base64_and_drops_entire_profile() {
        let resolver = |kind: &str, value: &str, _ts_ms: i64, _max_age: Duration| -> Option<ResolvedIdentity> {
            if kind == "ip" && value == "10.0.1.50" {
                Some(ResolvedIdentity {
                    ip: Some("10.0.1.50".to_string()),
                    hostname: Some("wkstn-fin-01".to_string()),
                    fqdn: Some("wkstn-fin-01.corp.local".to_string()),
                    user: Some("erased.alice".to_string()),
                    display_name: Some("Alice Hidden".to_string()),
                    department: Some("Executive".to_string()),
                    email: Some("a.hidden@corp.local".to_string()),
                    title: Some("CFO".to_string()),
                    confidence: "high".to_string(),
                    observed_at: Some("2026-12-14T12:00:00Z".to_string()),
                    source: Some("dhcp".to_string()),
                    ..ResolvedIdentity::default()
                })
            } else {
                None
            }
        };
        let tombstones = vec![nanosiem_core::search::external_executor::GdprTombstone {
            tenant_id: "default".to_string(),
            subject_identifier: "erased.alice".to_string(),
            subject_hash: None,
            subject_type: "username".to_string(),
            request_id: uuid::Uuid::nil(),
        }];
        let rt = PostPipeRuntime {
            identity_resolver: Some(&resolver),
            gdpr_redaction: Some((&tombstones, None)),
            ..PostPipeRuntime::default()
        };
        let ctx = PostPipeContext::standalone(10_000);
        let rows = vec![json!({"src_endpoint.ip": "10.0.1.50"})];
        let parsed = nanosiem_core::query::parse_query(
            "* | resolve_identity src_endpoint.ip | eval exfil=base64_encode(user)",
        )
        .unwrap();
        let stages = unwind_cmds(&parsed);
        let out = execute_post_pipeline_with_runtime(rows, &stages, &ctx, &rt).unwrap();
        let r0 = &out.rows[0];
        assert_eq!(r0["identity_confidence"], json!("none"));
        assert!(r0.get("user").is_none());
        assert!(r0.get("actor.user.name").is_none());
        assert!(r0.get("identity_display_name").is_none());
        assert!(r0.get("identity_email").is_none());
        assert!(r0.get("identity_department").is_none());
        assert!(r0.get("identity_title").is_none());
        assert!(r0.get("src_host").is_none());
        let exfil = r0.get("exfil").and_then(Value::as_str).unwrap_or("");
        assert!(
            !exfil.contains("ZXJhc2VkLmFsaWNl"),
            "downstream | eval base64_encode(user) must NEVER see erased user: {r0:?}"
        );
    }

    /// NAN-6331: only a certain match drops a resolved identity.
    #[test]
    fn a_longer_name_keeps_its_resolved_identity() {
        let tombstones = [nanosiem_core::search::external_executor::GdprTombstone {
            tenant_id: "default".to_string(),
            subject_identifier: "bob".to_string(),
            subject_hash: None,
            subject_type: "username".to_string(),
            request_id: uuid::Uuid::nil(),
        }];
        let resolve = |user: &str| {
            let identity = ResolvedIdentity { user: Some(user.to_string()), ..ResolvedIdentity::default() };
            scrub_resolved_identity_for_gdpr(None, Some(identity), Some(&nanosiem_core::search::external_executor::GdprRedactor::new(&tombstones, None)))
        };
        assert!(resolve("BOB").is_none());
        let kept = resolve("bob.smith").expect("bob.smith is someone else");
        assert_eq!(kept.user.as_deref(), Some("[REDACTED:GDPR].smith"));
    }

    #[test]
    fn resolve_identity_preserves_reassignment_guard_and_candidates_without_age_override() {
        let event_ts_ms: i64 = 1_770_000_600_000;
        let obs_ts_ms: i64 = event_ts_ms - 60_000; // 1 minute ago (age-only would falsely say "high")
        let candidates = vec![
            nano_spool::storage::entity_directory::IdentityCandidate {
                hostname: Some("laptop-a".to_string()),
                user: Some("alice".to_string()),
                source: Some("crowdstrike_fdr_aidmaster".to_string()),
                identity_source: "fdr_aidmaster".to_string(),
                priority: 85,
                valid_from_ms: event_ts_ms - 600_000,
                valid_to_ms: event_ts_ms - 600_000,
                gap_secs: 600,
            },
            nano_spool::storage::entity_directory::IdentityCandidate {
                hostname: Some("laptop-b".to_string()),
                user: Some("bob".to_string()),
                source: Some("crowdstrike_fdr_aidmaster".to_string()),
                identity_source: "fdr_aidmaster".to_string(),
                priority: 85,
                valid_from_ms: event_ts_ms + 480_000,
                valid_to_ms: event_ts_ms + 480_000,
                gap_secs: 480,
            },
        ];
        let batch_resolver = move |kind: &str,
                                   _vals: &[String],
                                   _min_ts: i64,
                                   _max_ts: i64,
                                   _max_age: Duration| {
            let mut map = HashMap::new();
            if kind == "ip" {
                map.insert(
                    "10.50.1.77".to_string(),
                    vec![(
                        obs_ts_ms,
                        3u8,
                        ResolvedIdentity {
                            ip: Some("10.50.1.77".to_string()),
                            hostname: Some("laptop-a".to_string()),
                            user: Some("alice".to_string()),
                            source: Some("crowdstrike_fdr_aidmaster".to_string()),
                            identity_source: Some("fdr_aidmaster".to_string()),
                            confidence: "ambiguous".to_string(),
                            reassignment_suspected: true,
                            identity_gap_secs: Some(600),
                            identity_candidates: candidates.clone(),
                            ..ResolvedIdentity::default()
                        },
                    )],
                );
            }
            map
        };

        let rt = PostPipeRuntime {
            batch_identity_resolver: Some(&batch_resolver),
            ..PostPipeRuntime::default()
        };
        let ctx = PostPipeContext::standalone(10_000);
        let rows = vec![json!({
            "src_endpoint.ip": "10.50.1.77",
            "event_time_ms": event_ts_ms
        })];
        let parsed =
            nanosiem_core::query::parse_query("* | resolve_identity src_endpoint.ip").unwrap();
        let stages = unwind_cmds(&parsed);
        let out = execute_post_pipeline_with_runtime(rows, &stages, &ctx, &rt).unwrap();

        assert_eq!(out.rows.len(), 1);
        let r = &out.rows[0];
        assert_eq!(r["identity_source"], json!("fdr_aidmaster"));
        assert_eq!(r["identity_confidence"], json!("ambiguous"));
        assert_eq!(r["reassignment_suspected"], json!(true));
        assert_eq!(r["identity_gap_secs"], json!(600));
        assert_eq!(r["identity_candidates"].as_array().unwrap().len(), 2);
        assert_eq!(r["src_identity_source"], json!("fdr_aidmaster"));
        assert_eq!(r["src_identity_confidence"], json!("ambiguous"));
        assert_eq!(r["src_identity_reassignment_suspected"], json!(true));
        assert_eq!(r["src_identity_gap_secs"], json!(600));
        assert_eq!(r["src_identity_candidates"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn wave_b_ai_pipe_enriches_rows_with_live_client_and_degrades_gracefully_when_unconfigured() {
        struct MockAiClient;
        impl nanosiem_core::extensions::AiClient for MockAiClient {
            fn is_available(&self) -> bool {
                true
            }
            fn complete<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _messages: Vec<nanosiem_core::extensions::AiMessage>,
                _system_prompt: &'life1 str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<String, nanosiem_core::extensions::ExtensionError>,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { Ok("ok".to_string()) })
            }
            fn enrich_rows<'life0, 'life1, 'async_trait>(
                &'life0 self,
                mut rows: Vec<Value>,
                prompt: &'life1 str,
                max_rows: usize,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<Vec<Value>, nanosiem_core::extensions::ExtensionError>,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    for (idx, row) in rows.iter_mut().enumerate() {
                        if let Some(obj) = row.as_object_mut() {
                            if idx < max_rows {
                                obj.insert("ai_verdict".into(), json!("MALICIOUS"));
                                obj.insert("ai_confidence".into(), json!(0.95));
                                obj.insert(
                                    "ai_reasoning".into(),
                                    json!(format!("triaged: {prompt}")),
                                );
                            } else {
                                obj.insert("ai_verdict".into(), json!("SKIPPED"));
                            }
                        }
                    }
                    Ok(rows)
                })
            }
        }

        let handle = tokio::runtime::Handle::current();
        let rows = vec![
            json!({"process.name": "mimikatz.exe"}),
            json!({"process.name": "notepad.exe"}),
        ];
        let parsed = nanosiem_core::query::parse_query(
            r#"* | ai prompt="Classify threat" max_rows=1"#,
        )
        .unwrap();
        let stages = unwind_cmds(&parsed);

        // 1. Unconfigured AI degrades gracefully to SKIPPED with AI_UNAVAILABLE warning.
        let uncfg_res = tokio::task::spawn_blocking({
            let rows = rows.clone();
            let stages = stages.clone();
            move || {
                let ctx = PostPipeContext::standalone(10_000);
                execute_post_pipeline(rows, &stages, &ctx)
            }
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(uncfg_res.rows[0]["ai_verdict"], json!("SKIPPED"));
        assert!(uncfg_res.warnings.iter().any(|w| w.code == "AI_PIPE_SKIPPED"));

        // 2. Configured AiClient runs real enrichment and enforces max_rows=1.
        let client: Arc<dyn nanosiem_core::extensions::AiClient> = Arc::new(MockAiClient);
        let live_res = tokio::task::spawn_blocking(move || {
            let ctx = PostPipeContext::standalone(10_000);
            let rt = PostPipeRuntime {
                ai_client: Some(client.as_ref()),
                runtime_handle: Some(handle),
                ..PostPipeRuntime::default()
            };
            execute_post_pipeline_with_runtime(rows, &stages, &ctx, &rt)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(live_res.rows[0]["ai_verdict"], json!("MALICIOUS"));
        assert_eq!(live_res.rows[0]["ai_confidence"], json!(0.95));
        assert_eq!(live_res.rows[1]["ai_verdict"], json!("SKIPPED"));
        assert!(live_res.warnings.is_empty());
    }

    #[test]
    fn wave_b_tukey_iqr_and_typeof_eval_where_functions() {
        // 1. Tukey IQR helper & anomaly IQR stage integration.
        let (score_norm, is_anom_norm) = compute_tukey_iqr(12.0, 10.0, 20.0, 1.5);
        assert!(!is_anom_norm);
        assert!(score_norm <= 1.5);

        let (score_hi, is_anom_hi) = compute_tukey_iqr(50.0, 10.0, 20.0, 1.5);
        assert!(is_anom_hi);
        assert!((score_hi - 3.0).abs() < 1e-6);

        let (score_zero_iqr, is_anom_zero) = compute_tukey_iqr(10.0, 10.0, 10.0, 1.5);
        assert!(!is_anom_zero);
        assert_eq!(score_zero_iqr, 0.0);

        let anom_rows = vec![
            json!({"v": 10.0}),
            json!({"v": 11.0}),
            json!({"v": 12.0}),
            json!({"v": 13.0}),
            json!({"v": 14.0}),
            json!({"v": 200.0}),
        ];
        let parsed_anom =
            nanosiem_core::query::parse_query("* | anomaly v threshold=1.5").unwrap();
        let anom_stages = unwind_cmds(&parsed_anom);
        let mut iqr_set = std::collections::HashSet::new();
        iqr_set.insert(0usize);
        let rt_iqr = PostPipeRuntime {
            iqr_stages: Some(&iqr_set),
            ..PostPipeRuntime::default()
        };
        let ctx = PostPipeContext::standalone(10_000);
        let anom_out =
            execute_post_pipeline_with_runtime(anom_rows, &anom_stages, &ctx, &rt_iqr).unwrap();
        assert_eq!(anom_out.rows.len(), 1, "IQR anomaly filter must retain only the outlier");
        assert_eq!(anom_out.rows[0]["v"], json!(200.0));
        assert_eq!(anom_out.rows[0]["is_anomaly"], json!(1));

        // 2. `typeof(v)` in `| eval` and `| where`.
        let rows = vec![
            json!({"n": 42, "s": "hi", "b": true, "a": [1, 2], "o": {"k": 1}}),
            json!({"n": "not_num", "s": "lo", "b": false}),
        ];
        let eval_out = run_query_on_rows(
            "* | eval tn=typeof(n), ts=typeof(s), tb=typeof(b), ta=typeof(a), to=typeof(o), tm=typeof(missing) | where typeof(n)=\"number\"",
            rows,
            &ctx,
        )
        .unwrap();
        assert_eq!(eval_out.rows.len(), 1);
        assert_eq!(eval_out.rows[0]["tn"], json!("number"));
        assert_eq!(eval_out.rows[0]["ts"], json!("string"));
        assert_eq!(eval_out.rows[0]["tb"], json!("bool"));
        assert_eq!(eval_out.rows[0]["ta"], json!("array"));
        assert_eq!(eval_out.rows[0]["to"], json!("object"));
        assert_eq!(eval_out.rows[0]["tm"], json!("null"));
    }

    #[test]
    fn core_lookup_provider_true_lru_eviction_zero_clone_and_tenant_isolation() {
        use std::sync::atomic::AtomicI64;

        let load_calls = Arc::new(AtomicU64::new(0));
        let mtime_a = Arc::new(AtomicI64::new(1_000));
        let mtime_b = Arc::new(AtomicI64::new(2_000));

        let loader_calls = Arc::clone(&load_calls);
        let loader_mtime_a = Arc::clone(&mtime_a);
        let loader_mtime_b = Arc::clone(&mtime_b);
        let loader: CustomLookupLoader = Arc::new(move |tenant: &str, table: &str| {
            loader_calls.fetch_add(1, AtomicOrdering::SeqCst);
            let mtime = if tenant == "tenant-b" {
                loader_mtime_b.load(AtomicOrdering::SeqCst)
            } else {
                loader_mtime_a.load(AtomicOrdering::SeqCst)
            };
            let rows = vec![
                json!({
                    "ip": "10.0.0.1",
                    "owner": format!("{tenant}:{table}:v{mtime}"),
                    "host": "App-Server-01",
                }),
                json!({
                    "ip": "10.0.0.2",
                    "owner": format!("{tenant}:{table}:secondary"),
                    "host": "DB-Server-02",
                }),
            ];
            Some((rows, vec!["ip".to_string()], Some(mtime)))
        });

        let probe_mtime_a = Arc::clone(&mtime_a);
        let probe_mtime_b = Arc::clone(&mtime_b);
        let probe: CustomLookupMtimeProbe = Arc::new(move |tenant: &str, _table: &str| {
            if tenant == "tenant-b" {
                Some(probe_mtime_b.load(AtomicOrdering::SeqCst))
            } else {
                Some(probe_mtime_a.load(AtomicOrdering::SeqCst))
            }
        });

        let provider = CoreLookupServiceProvider::new(None, None)
            .with_cache_ttl(Duration::from_secs(60))
            .with_max_cached_tables(4)
            .with_custom_loader(loader)
            .with_mtime_probe(probe);

        // 1. Fill to capacity (4 tables): t0, t1, t2, t3.
        let t0 = provider.get_indexed_table("tenant-a", "t0").unwrap();
        let _t1 = provider.get_indexed_table("tenant-a", "t1").unwrap();
        let _t2 = provider.get_indexed_table("tenant-a", "t2").unwrap();
        let _t3 = provider.get_indexed_table("tenant-a", "t3").unwrap();
        assert_eq!(provider.cached_table_count(), 4);
        assert_eq!(provider.cache_evictions(), 0);
        assert_eq!(load_calls.load(AtomicOrdering::SeqCst), 4);

        // 2. Touch t0: zero-clone Arc reuse + promotes t0 to MRU (making t1 the single LRU victim).
        let t0_hit = provider.get_indexed_table("tenant-a", "t0").unwrap();
        assert!(
            Arc::ptr_eq(&t0, &t0_hit),
            "cache hit must return exact same Arc<IndexedLookupTable> without cloning rows"
        );
        // Pre-built exact and case-insensitive indexes must also be reused by exact Arc pointer!
        let idx_exact_1 = t0.index_for("ip", false);
        let idx_exact_2 = t0_hit.index_for("ip", false);
        assert!(Arc::ptr_eq(&idx_exact_1, &idx_exact_2));
        let idx_ci_1 = t0.index_for("host", true);
        let idx_ci_2 = t0_hit.index_for("host", true);
        assert!(Arc::ptr_eq(&idx_ci_1, &idx_ci_2));
        assert_eq!(load_calls.load(AtomicOrdering::SeqCst), 4);
        assert_eq!(provider.cache_hits(), 1);

        // 3. Insert t4 -> MUST evict strictly the single LRU entry (t1), NEVER cliff-evicting!
        let _t4 = provider.get_indexed_table("tenant-a", "t4").unwrap();
        assert_eq!(
            provider.cached_table_count(),
            4,
            "true LRU must retain 4 entries, never cliff-clearing the cache"
        );
        assert_eq!(provider.cache_evictions(), 1);
        assert!(provider.is_cached("tenant-a", "t0"), "recently touched t0 must survive");
        assert!(!provider.is_cached("tenant-a", "t1"), "untouched LRU t1 must be evicted");
        assert!(provider.is_cached("tenant-a", "t2"), "t2 must survive");
        assert!(provider.is_cached("tenant-a", "t3"), "t3 must survive");
        assert!(provider.is_cached("tenant-a", "t4"), "t4 must be cached");

        // 4. Tenant isolation: tenant-a and tenant-b querying the SAME table name `t0`
        //    must NEVER share an Arc or cross-contaminate enrichment data.
        let t0_tenant_b = provider.get_indexed_table("tenant-b", "t0").unwrap();
        assert!(!Arc::ptr_eq(&t0, &t0_tenant_b));
        assert_eq!(
            t0.lookup_row("ip", "10.0.0.1", false).unwrap()["owner"],
            json!("tenant-a:t0:v1000")
        );
        assert_eq!(
            t0_tenant_b.lookup_row("ip", "10.0.0.1", false).unwrap()["owner"],
            json!("tenant-b:t0:v2000")
        );

        // 5. End-to-end `| lookup` post-pipeline uses tenant-scoped zero-clone IndexedLookupTable
        //    and supports exact, case-insensitive, OUTPUT, and OUTPUTNEW semantics.
        let mut ctx_a = PostPipeContext::standalone(10_000);
        ctx_a.tenant_id = "tenant-a";
        ctx_a.lookup_provider = Some(&provider);

        let mut ctx_b = PostPipeContext::standalone(10_000);
        ctx_b.tenant_id = "tenant-b";
        ctx_b.lookup_provider = Some(&provider);

        let loads_before = load_calls.load(AtomicOrdering::SeqCst);
        let out_a = run_query_on_rows(
            "* | lookup t0 src_endpoint.ip AS ip OUTPUT owner AS asset_owner",
            vec![
                json!({"src_endpoint.ip": "10.0.0.1"}),
                json!({"src_endpoint.ip": "10.9.9.9"}),
            ],
            &ctx_a,
        )
        .unwrap();
        let out_b = run_query_on_rows(
            "* | lookup t0 src_endpoint.ip AS ip OUTPUT owner AS asset_owner",
            vec![json!({"src_endpoint.ip": "10.0.0.1"})],
            &ctx_b,
        )
        .unwrap();
        // Verify case-insensitive lookup & OUTPUTNEW semantics using cached lowercase index.
        let out_ci = run_query_on_rows(
            "* | lookup t0 device.hostname AS host OUTPUTNEW owner CASE_INSENSITIVE",
            vec![
                json!({"device.hostname": "app-server-01"}),
                json!({"device.hostname": "db-server-02", "owner": "keep-existing"}),
            ],
            &ctx_a,
        )
        .unwrap();
        assert_eq!(
            load_calls.load(AtomicOrdering::SeqCst),
            loads_before,
            "lookup stage must hit cached Arc<IndexedLookupTable> with 0 backend reloads"
        );
        assert_eq!(out_a.rows[0]["asset_owner"], json!("tenant-a:t0:v1000"));
        assert_eq!(out_a.rows[1]["asset_owner"], Value::Null);
        assert_eq!(out_b.rows[0]["asset_owner"], json!("tenant-b:t0:v2000"));
        assert_eq!(out_ci.rows[0]["owner"], json!("tenant-a:t0:v1000"));
        assert_eq!(out_ci.rows[1]["owner"], json!("keep-existing"));

        // 6. mtime advance invalidates ONLY tenant-a's cached table immediately (within TTL),
        //    leaving tenant-b's cached Arc completely untouched.
        mtime_a.store(1_001, AtomicOrdering::SeqCst);
        let t0_refreshed = provider.get_indexed_table("tenant-a", "t0").unwrap();
        assert!(!Arc::ptr_eq(&t0, &t0_refreshed));
        assert_eq!(
            t0_refreshed.lookup_row("ip", "10.0.0.1", false).unwrap()["owner"],
            json!("tenant-a:t0:v1001")
        );
        let t0_b_still_cached = provider.get_indexed_table("tenant-b", "t0").unwrap();
        assert!(
            Arc::ptr_eq(&t0_tenant_b, &t0_b_still_cached),
            "tenant-a mtime change must not invalidate tenant-b"
        );

        // 7. TTL expiration triggers reload cleanly.
        let short_loads = Arc::new(AtomicU64::new(0));
        let sl = Arc::clone(&short_loads);
        let ttl_provider = CoreLookupServiceProvider::new(None, None)
            .with_cache_ttl(Duration::from_millis(15))
            .with_custom_loader(Arc::new(move |_t, _name| {
                let n = sl.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                Some((vec![json!({"k": "1", "v": n})], vec!["k".into()], None))
            }));
        let first = ttl_provider.get_indexed_table("default", "ephemeral").unwrap();
        assert_eq!(first.rows()[0]["v"], json!(1));
        std::thread::sleep(Duration::from_millis(25));
        let second = ttl_provider.get_indexed_table("default", "ephemeral").unwrap();
        assert_eq!(second.rows()[0]["v"], json!(2));
        assert_eq!(short_loads.load(AtomicOrdering::SeqCst), 2);

        // 8. NAN-6447: invalidate_table evicts only the expired allowlist table across all tenants.
        let allow_provider = CoreLookupServiceProvider::new(None, None).with_custom_loader(
            Arc::new(|tenant, name| {
                Some((
                    vec![json!({"k": format!("{tenant}:{name}")})],
                    vec!["k".into()],
                    None,
                ))
            }),
        );
        let _ = allow_provider.get_indexed_table("tenant-a", "allowlist_ips");
        let _ = allow_provider.get_indexed_table("tenant-b", "allowlist_ips");
        let _ = allow_provider.get_indexed_table("tenant-a", "other_table");
        assert!(allow_provider.is_cached("tenant-a", "allowlist_ips"));
        assert!(allow_provider.is_cached("tenant-b", "allowlist_ips"));
        assert!(allow_provider.is_cached("tenant-a", "other_table"));
        LookupTableProvider::invalidate_table(&allow_provider, "allowlist_ips");
        assert!(!allow_provider.is_cached("tenant-a", "allowlist_ips"));
        assert!(!allow_provider.is_cached("tenant-b", "allowlist_ips"));
        assert!(allow_provider.is_cached("tenant-a", "other_table"));
    }

    #[test]
    fn a3_9_post_stage_where_and_eval_resolve_udm_aliases_and_preserve_eval_fields() {
        let ctx = PostPipeContext {
            now_ms: 1_767_500_000_000,
            start_ms: None,
            end_ms: None,
            subsearch_depth: 0,
            tenant_id: "default",
            prevalence: None,
            prevalence_reference_ms: None,
            lookups: None,
            lookup_provider: None,
            subsearch_runner: None,
        };
        let rows = vec![
            json!({
                "src_endpoint.ip": "10.0.0.5",
                "dst_endpoint.ip": "192.168.1.10",
                "process.name": "powershell.exe",
                "user.name": "alice",
                "device.hostname": "wkstn-01",
                "timestamp": "2026-11-29T12:00:00Z",
            }),
            json!({
                "src_endpoint.ip": "10.0.0.99",
                "dst_endpoint.ip": "192.168.1.20",
                "process.name": "cmd.exe",
                "user.name": "bob",
                "device.hostname": "wkstn-02",
                "timestamp": "2026-11-29T12:01:00Z",
            }),
        ];

        // 1. Post-stage `where src_ip="10.0.0.5"` matches native OCSF `src_endpoint.ip`.
        let out_where =
            run_query_on_rows(r#"* | eval tag="ok" | where src_ip="10.0.0.5""#, rows.clone(), &ctx)
                .unwrap();
        assert_eq!(out_where.rows.len(), 1);
        assert_eq!(out_where.rows[0]["src_endpoint.ip"], json!("10.0.0.5"));

        // 2. Post-stage `eval` resolves UDM aliases (`src_ip`, `process_name`, `user`, `host`).
        let out_eval = run_query_on_rows(
            r#"* | eval ip_copy=src_ip, proc_copy=process_name, who=user, h=host | where who="alice""#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(out_eval.rows.len(), 1);
        assert_eq!(out_eval.rows[0]["ip_copy"], json!("10.0.0.5"));
        assert_eq!(out_eval.rows[0]["proc_copy"], json!("powershell.exe"));
        assert_eq!(out_eval.rows[0]["who"], json!("alice"));
        assert_eq!(out_eval.rows[0]["h"], json!("wkstn-01"));

        // 3. Eval-created fields with UDM names MUST be preserved instead of overwritten by OCSF mapping!
        let out_custom = run_query_on_rows(
            r#"* | eval src_ip="custom-eval-ip" | where src_ip="custom-eval-ip""#,
            rows,
            &ctx,
        )
        .unwrap();
        assert_eq!(out_custom.rows.len(), 2);
        assert_eq!(out_custom.rows[0]["src_ip"], json!("custom-eval-ip"));
    }

    #[test]
    fn rc16_post_pipe_runtime_enforces_query_safety_limits() {
        let ctx = PostPipeContext::standalone(10_000);
        let rows: Vec<Value> = (0..10)
            .map(|i| {
                json!({
                    "grp": format!("g{i}"),
                    "val": format!("v{i}"),
                    "tags": ["a", "b", "c"],
                })
            })
            .collect();

        let rt = PostPipeRuntime {
            max_group_array_size: 3,
            max_mvexpand_rows: 5,
            max_post_processing_groups: 4,
            ..Default::default()
        };

        // 1. max_group_array_size caps values() and list()
        let stages_vals =
            unwind_cmds(&parse_query("* | stats values(val) as vals, list(val) as lst").unwrap());
        let out_vals =
            execute_post_pipeline_with_runtime(rows.clone(), &stages_vals, &ctx, &rt).unwrap();
        assert_eq!(out_vals.rows.len(), 1);
        let vals_str = out_vals.rows[0]["vals"].as_str().unwrap();
        assert_eq!(vals_str.split(", ").count(), 3);
        let list_str = out_vals.rows[0]["lst"].as_str().unwrap();
        assert_eq!(list_str.split(", ").count(), 3);

        // 2. max_post_processing_groups caps stats groups and emits warning
        let stages_grp = unwind_cmds(&parse_query("* | stats count by grp").unwrap());
        let out_grp =
            execute_post_pipeline_with_runtime(rows.clone(), &stages_grp, &ctx, &rt).unwrap();
        assert_eq!(out_grp.rows.len(), 4);
        assert!(out_grp.warnings.iter().any(|w| w.code == "POST_PROCESSING_TRUNCATED"));

        // 3. max_mvexpand_rows caps expanded rows and emits warning
        let stages_mv = unwind_cmds(&parse_query("* | mvexpand tags").unwrap());
        let out_mv = execute_post_pipeline_with_runtime(rows, &stages_mv, &ctx, &rt).unwrap();
        assert_eq!(out_mv.rows.len(), 5);
        assert!(out_mv.warnings.iter().any(|w| w.code == "MVEXPAND_TRUNCATED"));
    }

    #[test]
    fn lookup_fails_with_available_tables_and_inputlookup_forwards_format_and_timeout() {
        let provider = InMemoryLookupProvider::new();
        provider.insert_table_with_primary_key(
            "known_hosts",
            vec![json!({ "fqdn": "evil.example", "risk": "high" })],
            Some("fqdn"),
        );
        let mut ctx = PostPipeContext::standalone(10_000);
        ctx.lookup_provider = Some(&provider);

        // 1. Missing lookup table on a live provider must return an explicit error listing available tables.
        let err = run_query_on_rows(
            "* | lookup nonexistent_tbl src_endpoint.ip AS ip OUTPUT owner",
            vec![json!({ "src_endpoint.ip": "10.0.0.1" })],
            &ctx,
        )
        .expect_err("missing lookup table on attached provider must error");
        assert!(err.contains("nonexistent_tbl"), "{err}");
        assert!(err.contains("known_hosts"), "{err}");

        // 2. Auto-key `Command::Lookup` (empty `key_field` from `ioc in lookup("known_hosts")`)
        //    resolves using `primary_key` (`fqdn`) rather than hardcoded `"indicator"`.
        let auto_stage = PostPipeStage::Command(Command::Lookup {
            table_name: "known_hosts".to_string(),
            event_field: "query.hostname".to_string(),
            key_field: String::new(),
            output_fields: Some(vec![String::new()]),
            output_renames: vec![FieldRename {
                from: String::new(),
                to: "__ioc_lkp_0".to_string(),
            }],
            output_new: false,
            case_insensitive: true,
        });
        let auto_res = execute_post_pipeline(
            vec![json!({ "query.hostname": "evil.example" })],
            &[auto_stage],
            &ctx,
        )
        .unwrap();
        assert_eq!(auto_res.rows[0]["__ioc_lkp_0"], json!("evil.example"));

        // 3. `| inputlookup` forwards explicit `format`, `timeout_secs`, `cache_ttl_secs`, and `max_rows`
        //    to `LookupTableProvider::execute_inputlookup`.
        struct CapturingInputLookupProvider {
            captured: Mutex<Option<InputLookupParams>>,
        }
        impl LookupTableProvider for CapturingInputLookupProvider {
            fn get_table(&self, _name: &str) -> Option<Vec<Value>> {
                None
            }
            fn execute_inputlookup(
                &self,
                _tenant_id: &str,
                _rows: Vec<Value>,
                params: &InputLookupParams,
            ) -> Option<Result<(Vec<Value>, Vec<String>), String>> {
                *self.captured.lock().unwrap() = Some(params.clone());
                Some(Ok((vec![json!({ "ip": "198.51.100.7" })], Vec::new())))
            }
        }
        let cap_provider = CapturingInputLookupProvider {
            captured: Mutex::new(None),
        };
        let mut cap_ctx = PostPipeContext::standalone(10_000);
        cap_ctx.lookup_provider = Some(&cap_provider);

        let in_res = run_query_on_rows(
            r#"* | inputlookup url="https://feeds.example/list" format=csv timeout=7 max_rows=42 cache_ttl=120"#,
            vec![],
            &cap_ctx,
        )
        .unwrap();
        assert_eq!(in_res.rows.len(), 1);
        let seen = cap_provider.captured.lock().unwrap().clone().unwrap();
        assert_eq!(seen.format, InputLookupFormat::Csv);
        assert_eq!(seen.timeout_secs, 7);
        assert_eq!(seen.max_rows, 42);
        assert_eq!(seen.cache_ttl_secs, 120);
    }

    #[test]
    fn external_lookup_airgap_guard_blocks_http_and_https_but_allows_internal_tables() {
        for url in [
            "https://feeds.example/iocs.csv",
            "http://feeds.example/iocs.json",
            "HTTPS://FEEDS.EXAMPLE/UPPER.CSV",
            "  https://feeds.example/padded  ",
        ] {
            assert!(check_external_lookup_airgap(url, false).is_ok());
            let err = check_external_lookup_airgap(url, true)
                .expect_err("external URL must be refused when air-gapped");
            assert!(err.contains("AIRGAP_MODE"), "got: {err}");
        }

        for internal in ["known_hosts", "lookup://known_hosts", "ioc_watchlist"] {
            assert!(check_external_lookup_airgap(internal, true).is_ok());
        }
    }

    #[test]
    fn case_45k_pairs_through_apply_eval_stage_does_not_stack_overflow() {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let mut args = Vec::with_capacity(90_001);
                for _ in 0..45_000 {
                    args.push(EvalExpression::Literal(CoreValue::Number(0.0)));
                    args.push(EvalExpression::Literal(CoreValue::Number(1.0)));
                }
                args.push(EvalExpression::Literal(CoreValue::String(
                    "default_ok".to_string(),
                )));
                let assignment = nanosiem_core::query::EvalAssignment {
                    field: "tier".to_string(),
                    expression: EvalExpression::FunctionCall {
                        name: "case".to_string(),
                        args,
                    },
                };

                // Even with 0 matching rows (the exact #484 #3 crash trigger), must not overflow.
                let empty_out = apply_eval_stage(Vec::new(), std::slice::from_ref(&assignment))
                    .expect("empty rows with 45k-pair case must succeed without stack overflow");
                assert!(empty_out.is_empty());

                // With a real row, evaluates flatly to the trailing odd fallback value.
                let rows = vec![json!({ "id": 1 })];
                let out = apply_eval_stage(rows, &[assignment])
                    .expect("45k-pair case eval must succeed without stack overflow");
                assert_eq!(out[0]["tier"], json!("default_ok"));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn streamstats_incremental_ring_buffer_parity_caps_and_cancel() {
        let ctx = PostPipeContext::standalone(100_000);
        let rows = vec![
            json!({"event_time_ms": 1_000, "host": "h1", "bytes": 10, "cmd": "a", "status_id": 2}),
            json!({"event_time_ms": 2_000, "host": "h1", "bytes": 20, "cmd": "b", "status_id": 1}),
            json!({"event_time_ms": 3_000, "host": "h1", "bytes": 40, "cmd": "a", "status_id": 2}),
            json!({"event_time_ms": 4_000, "host": "h1", "bytes": 80, "cmd": "c", "status_id": 2}),
            json!({"event_time_ms": 5_000, "host": "h1", "bytes": 100, "cmd": "b", "status_id": 1}),
        ];

        // 1. Unbounded incremental parity across values/list/median/perc95/stdev/var/range/earliest/latest/mode/conditional
        let out = run_query_on_rows(
            "* | streamstats values(cmd) as v, list(cmd) as l, median(bytes) as med, perc95(bytes) as p95, stdev(bytes) as sd, range(bytes) as rng, earliest(cmd) as ec, latest(cmd) as lc, count(eval(status_id=2)) as fails by host",
            rows.clone(),
            &ctx,
        )
        .unwrap()
        .rows;
        assert_eq!(out[4]["v"], json!("a, b, c"));
        assert_eq!(out[4]["l"], json!("a, b, a, c, b"));
        assert_eq!(out[4]["med"], json!(40));
        assert_eq!(out[4]["rng"], json!(90));
        assert_eq!(out[4]["ec"], json!("a"));
        assert_eq!(out[4]["lc"], json!("b"));
        assert_eq!(out[4]["fails"], json!(3));
        assert!((out[4]["p95"].as_f64().unwrap() - 96.0).abs() < 1e-6);
        // Population stdev of [10,20,40,80,100]: mean=50, var=(1600+900+100+900+2500)/5=1200, sd=sqrt(1200)
        assert!((out[4]["sd"].as_f64().unwrap() - 1200_f64.sqrt()).abs() < 1e-6);

        // 2. Bounded sliding window=3 with current=true & current=false
        let win_out = run_query_on_rows(
            "* | streamstats current=true window=3 values(cmd) as v, list(cmd) as l, median(bytes) as med, range(bytes) as rng, count(eval(status_id=2)) as fails by host",
            rows.clone(),
            &ctx,
        )
        .unwrap()
        .rows;
        // At index 4 (bytes [40,80,100], cmd [a,c,b], status_id [2,2,1]):
        assert_eq!(win_out[4]["v"], json!("a, b, c"));
        assert_eq!(win_out[4]["l"], json!("a, c, b"));
        assert_eq!(win_out[4]["med"], json!(80));
        assert_eq!(win_out[4]["rng"], json!(60));
        assert_eq!(win_out[4]["fails"], json!(2));

        let prev_win = run_query_on_rows(
            "* | streamstats current=false window=2 sum(bytes) as ps, median(bytes) as pmed by host",
            rows,
            &ctx,
        )
        .unwrap()
        .rows;
        assert!(prev_win[0]["ps"].is_null());
        assert_eq!(prev_win[1]["ps"], json!(10));
        assert_eq!(prev_win[2]["ps"], json!(30));
        assert_eq!(prev_win[3]["ps"], json!(60)); // window [20, 40]
        assert_eq!(prev_win[3]["pmed"], json!(30));

        // 2b. Mixed numeric->string->numeric min/max + bounded earliest/latest tie-breaking
        let mixed_rows = vec![
            json!({ "event_time_ms": 100, "v": 10, "tag": "t100_a" }),
            json!({ "event_time_ms": 100, "v": 2, "tag": "t100_b" }),
            json!({ "event_time_ms": 200, "v": "beta", "tag": "t200" }),
            json!({ "event_time_ms": 300, "v": 5, "tag": "t300" }),
            json!({ "event_time_ms": 400, "v": 1, "tag": "t400" }),
        ];
        let mixed_unbounded = run_query_on_rows(
            "* | streamstats min(v) as mn, max(v) as mx",
            mixed_rows.clone(),
            &ctx,
        )
        .unwrap()
        .rows;
        assert_eq!(mixed_unbounded[1]["mn"], json!(2));
        assert_eq!(mixed_unbounded[1]["mx"], json!(10));
        // Once "beta" arrives, earlier numeric min (2) is preserved and beats "beta" lexicographically
        assert_eq!(mixed_unbounded[2]["mn"], json!(2));
        assert_eq!(mixed_unbounded[2]["mx"], json!("beta"));

        let mixed_bounded = run_query_on_rows(
            "* | streamstats window=2 min(v) as mn, max(v) as mx, earliest(tag) as ea, latest(tag) as la",
            mixed_rows,
            &ctx,
        )
        .unwrap()
        .rows;
        // row 1: window [100(t100_a, 10), 100(t100_b, 2)] -> tie keeps first for earliest, last for latest
        assert_eq!(mixed_bounded[1]["mn"], json!(2));
        assert_eq!(mixed_bounded[1]["mx"], json!(10));
        assert_eq!(mixed_bounded[1]["ea"], json!("t100_a"));
        assert_eq!(mixed_bounded[1]["la"], json!("t100_b"));
        // row 2: window [100(t100_b, 2), 200(t200, "beta")]
        assert_eq!(mixed_bounded[2]["mn"], json!(2));
        assert_eq!(mixed_bounded[2]["mx"], json!("beta"));
        assert_eq!(mixed_bounded[2]["ea"], json!("t100_b"));
        assert_eq!(mixed_bounded[2]["la"], json!("t200"));
        // row 4: window [300(5), 400(1)] -> "beta" evicted, returns numeric min/max
        assert_eq!(mixed_bounded[4]["mn"], json!(1));
        assert_eq!(mixed_bounded[4]["mx"], json!(5));

        // Direct monotonic deque check for bounded earliest/latest on out-of-order timestamps + ties
        let mut ea_acc = StreamAggAcc::new(&CoreAggFunc::Earliest, Some("tag"), Some(2), 100, 1024, false);
        let mut la_acc = StreamAggAcc::new(&CoreAggFunc::Latest, Some("tag"), Some(2), 100, 1024, false);
        let samples = [
            (300i64, json!("t300")),
            (100i64, json!("t100_a")),
            (100i64, json!("t100_b")),
            (200i64, json!("t200")),
        ];
        let mut ea_vals = Vec::new();
        let mut la_vals = Vec::new();
        for (seq, (ts, tag)) in samples.iter().enumerate() {
            ea_acc.push(seq, Some(*ts), StreamRowSample::Present(Some(Cow::Borrowed(tag))));
            la_acc.push(seq, Some(*ts), StreamRowSample::Present(Some(Cow::Borrowed(tag))));
            ea_vals.push(ea_acc.value());
            la_vals.push(la_acc.value());
        }
        assert_eq!(ea_vals, vec![json!("t300"), json!("t100_a"), json!("t100_a"), json!("t100_b")]);
        assert_eq!(la_vals, vec![json!("t300"), json!("t300"), json!("t100_b"), json!("t200")]);

        // 3. O(N) performance & 16 KiB per-cell cap over 2,000 rows with wide values() strings
        let wide_rows: Vec<Value> = (0..2_000)
            .map(|i| {
                json!({
                    "event_time_ms": (i as i64) * 10,
                    "host": "h1",
                    "bytes": i,
                    "cmd": format!("c{i:04}_{}", "K".repeat(1024)),
                })
            })
            .collect();
        let wide_out = run_query_on_rows(
            "* | streamstats values(cmd) as cmds, median(bytes) as med by host",
            wide_rows.clone(),
            &ctx,
        )
        .expect("2,000 rows incremental streamstats must stay under 64 MiB and finish fast")
        .rows;
        assert!(wide_out[1999]["cmds"].as_str().unwrap().len() <= MAX_VALUES_LIST_CELL_BYTES);
        assert_eq!(wide_out[1999]["med"], json!(999.5));

        // 4. Cumulative stage byte budget stops values()/list() explosion across rows
        let vals_agg = Aggregation {
            func: CoreAggFunc::Values,
            field: Some("cmd".to_string()),
            alias: Some("cmds".to_string()),
            condition: None,
            field_expr: None,
        };
        let err = apply_streamstats_stage_with_budgets(
            wide_rows.clone(),
            &[vals_agg],
            None,
            true,
            None,
            100,
            MAX_VALUES_LIST_CELL_BYTES,
            64 * 1024,
        )
        .expect_err("streamstats cumulative stage budget must reject");
        assert!(err.contains("stage memory budget"), "got: {err}");

        // 5. Cooperative cancellation aborts immediately
        let cancel = Arc::new(AtomicBool::new(true));
        let cancelled_err = with_scoped_post_pipe_cancel(cancel, || {
            run_query_on_rows(
                "* | streamstats values(cmd) as cmds by host",
                wide_rows,
                &ctx,
            )
        })
        .expect_err("pre-cancelled streamstats must abort");
        assert!(cancelled_err.to_ascii_lowercase().contains("cancel"), "got: {cancelled_err}");
    }

    #[test]
    fn eventstats_values_list_enforces_cell_and_stage_byte_budgets() {
        let rows: Vec<Value> = (0..100)
            .map(|i| json!({ "host": "h1", "msg": format!("m{i:03}_{}", "M".repeat(2048)) }))
            .collect();
        let vals_agg = Aggregation {
            func: CoreAggFunc::Values,
            field: Some("msg".to_string()),
            alias: Some("msgs".to_string()),
            condition: None,
            field_expr: None,
        };

        // 16 KiB per-cell cap bounds each row's eventstats values() cell
        let ok = apply_eventstats_stage_with_budgets(
            rows.clone(),
            std::slice::from_ref(&vals_agg),
            Some(&["host".to_string()]),
            100,
            MAX_VALUES_LIST_CELL_BYTES,
            MAX_VALUES_LIST_STAGE_BYTES,
        )
        .expect("100 rows x <=16 KiB <= 64 MiB succeeds");
        let cell_len = ok[0]["msgs"].as_str().unwrap().len();
        assert!(cell_len > 0 && cell_len <= MAX_VALUES_LIST_CELL_BYTES);

        // Fan-out across rows (`rows.len() * cell_len`) exceeds tight stage budget BEFORE cloning
        let err = apply_eventstats_stage_with_budgets(
            rows,
            &[vals_agg],
            Some(&["host".to_string()]),
            100,
            MAX_VALUES_LIST_CELL_BYTES,
            32 * 1024,
        )
        .expect_err("eventstats fan-out over stage byte budget must fail fast");
        assert!(err.contains("stage memory budget"), "got: {err}");
    }

    #[test]
    fn mvexpand_strips_aliased_array_and_spath_mvexpand_join_enforce_byte_budgets() {
        // 1. `mvexpand` via UDM alias (`src_ip` -> `src_endpoint.ip`) strips BOTH keys before cloning
        let mut warnings = Vec::new();
        let aliased_rows = vec![json!({
            "src_endpoint.ip": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
            "host": "web01"
        })];
        let expanded = apply_mvexpand_stage_with_budget(
            aliased_rows,
            "src_ip",
            None,
            100,
            MAX_POST_STAGE_RESIDENT_BYTES,
            &mut warnings,
        )
        .expect("aliased mvexpand succeeds");
        assert_eq!(expanded.len(), 3);
        for (i, row) in expanded.iter().enumerate() {
            assert_eq!(row["src_ip"], json!(format!("10.0.0.{}", i + 1)));
            assert!(
                row.get("src_endpoint.ip").is_none(),
                "mapped alias array must be stripped before cloning sibling rows: {row}"
            );
        }

        // 2. `mvexpand` resident byte budget rejects wide row blowup cleanly
        let wide_mv_rows = vec![json!({
            "items": (0..50).map(|i| format!("item_{i}")).collect::<Vec<_>>(),
            "blob": "X".repeat(8 * 1024),
        })];
        let err = apply_mvexpand_stage_with_budget(
            wide_mv_rows.clone(),
            "items",
            None,
            100_000,
            64 * 1024,
            &mut warnings,
        )
        .expect_err("mvexpand exceeding resident byte budget must error");
        assert!(err.contains("resident memory"), "got: {err}");

        // 2b. `mvexpand | head 3` stops after 3 expanded rows (stays well under the 64 KiB budget!)
        let mut head_warnings = Vec::new();
        let bounded = apply_mvexpand_stage_with_budget_and_head(
            wide_mv_rows,
            "items",
            None,
            100_000,
            64 * 1024,
            Some(3),
            &mut head_warnings,
        )
        .expect("mvexpand with downstream head=3 must stop early under 64 KiB budget");
        assert_eq!(bounded.len(), 3);
        assert!(
            head_warnings.is_empty(),
            "downstream head stop must not emit spurious MVEXPAND_TRUNCATED: {head_warnings:?}"
        );

        // 3. `spath` resident byte budget rejects DOM expansion blowup cleanly
        let big_json = format!(r#"{{"payload":"{}"}}"#, "P".repeat(16 * 1024));
        let spath_rows = vec![
            json!({ "raw_data": big_json }),
            json!({ "raw_data": big_json }),
            json!({ "raw_data": big_json }),
        ];
        let err = apply_spath_stage_with_budget(spath_rows, None, None, None, 32 * 1024)
            .expect_err("spath exceeding resident byte budget must error");
        assert!(err.contains("resident memory"), "got: {err}");

        // 4. `join` resident byte budget rejects wide cartesian explosion cleanly
        let left_rows: Vec<Value> = (0..10)
            .map(|_| json!({ "k": "same", "lblob": "L".repeat(4 * 1024) }))
            .collect();
        let right_rows: Vec<Value> = (0..10)
            .map(|_| json!({ "k": "same", "rblob": "R".repeat(4 * 1024) }))
            .collect();
        let runner = move |_q: &Query, _ds: Option<Dataset>, _depth: usize| Ok(right_rows.clone());
        let mut join_ctx = PostPipeContext::standalone(10_000);
        join_ctx.subsearch_runner = Some(&runner);
        let sub = parse_query("*").unwrap();
        let err = apply_join_stage_with_budget(
            left_rows,
            JoinType::Inner,
            &["k".to_string()],
            &sub,
            0,
            false,
            Some(100),
            None,
            &join_ctx,
            64 * 1024,
            &mut warnings,
        )
        .expect_err("join max=0 cartesian blowup exceeding resident byte budget must error");
        assert!(err.contains("resident memory"), "got: {err}");
    }

    #[test]
    fn eval_condition_mask_and_eval_expr_batch_evaluate_in_place() {
        let rows = vec![
            json!({ "actor.user.name": "alice", "bytes": 100 }),
            json!({ "actor.user.name": "bob", "bytes": 500 }),
            json!({ "actor.user.name": "carol", "bytes": 200 }),
        ];

        // UDM alias `user` resolves to `actor.user.name` in-place with zero row cloning
        let Query::Piped {
            command: Command::Where { condition },
            ..
        } = parse_query(r#"* | where user="alice" OR bytes > 400"#).unwrap()
        else {
            panic!("expected where");
        };
        let mask = eval_condition_mask(&rows, &condition).unwrap();
        assert_eq!(mask, vec![true, true, false]);

        // Empty input still validates invalid regexes up front
        let Query::Piped {
            command: Command::Where {
                condition: bad_re,
            },
            ..
        } = parse_query(r#"* | where match(user, "(")"#).unwrap()
        else {
            panic!("expected where");
        };
        assert!(eval_condition_mask(&[], &bad_re).is_err());

        // `eval_expr_batch` evaluates flat `case(...)` directly against `&Value` refs
        let refs: Vec<&Value> = rows.iter().collect();
        let case_expr = EvalExpression::FunctionCall {
            name: "case".to_string(),
            args: vec![
                EvalExpression::BinaryOp {
                    left: Box::new(EvalExpression::Field("bytes".to_string())),
                    op: BinaryOperator::Gt,
                    right: Box::new(EvalExpression::Literal(CoreValue::Number(300.0))),
                },
                EvalExpression::Literal(CoreValue::String("big".to_string())),
                EvalExpression::Literal(CoreValue::String("small".to_string())),
            ],
        };
        let batch = eval_expr_batch(&refs, &case_expr).unwrap();
        assert_eq!(batch, vec![json!("small"), json!("big"), json!("small")]);
    }

    #[test]
    fn indexed_lookup_table_absent_columns_zero_leak_16_col_cap_and_provider_byte_budget() {
        // 1. Table with 2,000 rows and only 2 distinct values in `tier` + 20 existing columns `c0..c20`
        let rows: Vec<Value> = (0..2_000)
            .map(|i| {
                let mut m = Map::new();
                m.insert("tier".to_string(), json!(if i % 2 == 0 { "gold" } else { "silver" }));
                for c in 0..20 {
                    m.insert(format!("c{c}"), json!(format!("v{c}_{}", i % 5)));
                }
                Value::Object(m)
            })
            .collect();
        let table = IndexedLookupTable::from_rows(rows);

        // Querying 50 absent columns must allocate 0 buckets and never insert into `self.indexes`
        for i in 0..50 {
            let idx = table.index_for(&format!("bogus_col_{i}"), false);
            assert!(idx.is_empty());
            assert_eq!(idx.capacity(), 0, "absent column index must allocate zero buckets");
        }
        assert_eq!(
            table.cached_index_count(),
            0,
            "absent columns must never grow self.indexes"
        );

        // Low-cardinality column calls shrink_to_fit() -> capacity << 2,000
        let tier_idx = table.index_for("tier", false);
        assert_eq!(tier_idx.len(), 2);
        assert!(
            tier_idx.capacity() < 64,
            "shrink_to_fit must reclaim over-allocated buckets (got cap={})",
            tier_idx.capacity()
        );

        // Querying 20 existing columns caps cached_index_count <= MAX_INDEXED_LOOKUP_COLUMNS (16)
        // while still returning accurate ad-hoc indexes for columns 17..20.
        for c in 0..20 {
            let col = format!("c{c}");
            let idx = table.index_for(&col, false);
            assert_eq!(idx.len(), 5, "column {col} must still resolve accurately");
        }
        assert_eq!(
            table.cached_index_count(),
            MAX_INDEXED_LOOKUP_COLUMNS,
            "cached column indexes must be capped at 16"
        );

        // 2. CoreLookupServiceProvider byte budget evicts LRU tables & skips oversized single table
        let loader: CustomLookupLoader = Arc::new(|_tenant, name| {
            let row_payload = if name == "giant" {
                "G".repeat(64 * 1024)
            } else {
                "T".repeat(8 * 1024)
            };
            Some((
                vec![json!({ "ip": "10.0.0.1", "pad": row_payload })],
                vec!["ip".to_string()],
                Some(1),
            ))
        });
        let provider = CoreLookupServiceProvider::new(None, None)
            .with_max_cached_tables(64)
            .with_max_cached_bytes(20 * 1024)
            .with_custom_loader(loader);

        assert!(provider.get_indexed_table("t1", "tbl_a").is_some());
        assert!(provider.is_cached("t1", "tbl_a"));
        let bytes_after_a = provider.cached_bytes();
        assert!(bytes_after_a > 0 && bytes_after_a <= 20 * 1024);

        // Second ~9 KiB table fits (total ~18 KiB <= 20 KiB) or evicts tbl_a if > 20 KiB;
        // third table MUST evict LRU so cached_bytes() always stays <= 20 KiB.
        assert!(provider.get_indexed_table("t1", "tbl_b").is_some());
        assert!(provider.cached_bytes() <= 20 * 1024);
        assert!(provider.get_indexed_table("t1", "tbl_c").is_some());
        assert!(provider.cached_bytes() <= 20 * 1024);
        assert!(provider.cache_evictions() >= 1);

        // Oversized single table (> 20 KiB) is returned to caller without being cached
        let giant = provider.get_indexed_table("t1", "giant").expect("giant loads");
        assert_eq!(giant.len(), 1);
        assert!(!provider.is_cached("t1", "giant"));
        assert!(provider.cached_bytes() <= 20 * 1024);

        // Invalidating remaining tables brings cached_bytes() back to 0
        provider.invalidate_tenant("t1");
        assert_eq!(provider.cached_bytes(), 0);
    }

    #[test]
    fn fable_p2_6_transaction_emits_truncation_warning_when_caps_trip() {
        let fields = vec!["device.hostname".to_string()];

        // 1. Uncapped transaction produces zero warnings.
        let small_rows = vec![
            json!({ "device.hostname": "h1", "event_time_ms": 1_000, "message": "a" }),
            json!({ "device.hostname": "h2", "event_time_ms": 2_000, "message": "b" }),
        ];
        let mut ok_warnings = Vec::new();
        let ok_txns = apply_transaction_stage_with_budgets(
            small_rows,
            &fields,
            None,
            None,
            None,
            None,
            None,
            10,
            MAX_TRANSACTION_STAGE_BYTES,
            &mut ok_warnings,
        )
        .unwrap();
        assert_eq!(ok_txns.len(), 2);
        assert!(ok_warnings.is_empty(), "uncapped transaction must not warn: {ok_warnings:?}");

        // 2. Group cardinality cap trips (`max_groups = 2` with 4 distinct hosts) -> `TRANSACTION_TRUNCATED`.
        let many_group_rows: Vec<Value> = (0..4)
            .map(|i| {
                json!({
                    "device.hostname": format!("host-{i}"),
                    "event_time_ms": 1_000 + i * 1_000,
                    "message": "ev",
                })
            })
            .collect();
        let mut grp_warnings = Vec::new();
        let grp_txns = apply_transaction_stage_with_budgets(
            many_group_rows,
            &fields,
            None,
            None,
            None,
            None,
            None,
            2,
            MAX_TRANSACTION_STAGE_BYTES,
            &mut grp_warnings,
        )
        .unwrap();
        assert_eq!(grp_txns.len(), 2);
        assert!(
            grp_warnings
                .iter()
                .any(|w| w.code == "TRANSACTION_TRUNCATED" && w.message.contains("distinct groups")),
            "exceeding max_groups must emit TRANSACTION_TRUNCATED warning, got: {grp_warnings:?}"
        );

        // 3. Stage byte budget drops emitted transactions (all 4 groups fit in group_bytes,
        //    then emitted transaction bytes exceed 1,024) -> `TRANSACTION_TRUNCATED`.
        let byte_txn_rows: Vec<Value> = (0..4)
            .map(|i| {
                json!({
                    "device.hostname": format!("bhost-{i}"),
                    "event_time_ms": 1_000 + i * 1_000,
                    "message": "M".repeat(300),
                })
            })
            .collect();
        let mut txn_warnings = Vec::new();
        let byte_txns = apply_transaction_stage_with_budgets(
            byte_txn_rows,
            &fields,
            None,
            None,
            None,
            None,
            None,
            100,
            1_024,
            &mut txn_warnings,
        )
        .unwrap();
        assert!(byte_txns.len() < 4);
        assert!(
            txn_warnings.iter().any(|w| {
                w.code == "TRANSACTION_TRUNCATED" && w.message.contains("emitted transactions")
            }),
            "exceeding stage byte budget for transactions must emit TRANSACTION_TRUNCATED, got: {txn_warnings:?}"
        );

        // 4. Stage byte budget drops `_raw_events` inside a single transaction -> `TRANSACTION_TRUNCATED`.
        let raw_ev_rows: Vec<Value> = (0..3)
            .map(|i| {
                json!({
                    "device.hostname": "single-host",
                    "event_time_ms": 1_000 + i * 100,
                    "message": "R".repeat(400),
                })
            })
            .collect();
        let mut raw_warnings = Vec::new();
        let raw_txns = apply_transaction_stage_with_budgets(
            raw_ev_rows,
            &fields,
            None,
            None,
            None,
            None,
            None,
            100,
            600,
            &mut raw_warnings,
        )
        .unwrap();
        assert_eq!(raw_txns.len(), 1);
        assert!(
            raw_warnings
                .iter()
                .any(|w| w.code == "TRANSACTION_TRUNCATED" && w.message.contains("_raw_events")),
            "dropping _raw_events due to byte budget must emit TRANSACTION_TRUNCATED, got: {raw_warnings:?}"
        );

        // 5. End-to-end `execute_post_pipeline` surfaces `TRANSACTION_TRUNCATED` on BOTH
        //    `PostPipeStage::Transaction` and `Command::Transaction` when `MAX_TRANSACTION_GROUPS` trips.
        let over_cap_rows: Vec<Value> = (0..(MAX_TRANSACTION_GROUPS + 2))
            .map(|i| {
                json!({
                    "device.hostname": format!("h{i}"),
                    "event_time_ms": 1_000 + (i as i64),
                })
            })
            .collect();
        let ctx = PostPipeContext::standalone(100_000);
        let stage_out = execute_post_pipeline(
            over_cap_rows.clone(),
            &[PostPipeStage::Transaction {
                fields: fields.clone(),
                startswith: None,
                endswith: None,
                maxspan: None,
                maxpause: None,
                maxevents: None,
            }],
            &ctx,
        )
        .unwrap();
        assert_eq!(stage_out.rows.len(), MAX_TRANSACTION_GROUPS);
        assert!(
            stage_out
                .warnings
                .iter()
                .any(|w| w.code == "TRANSACTION_TRUNCATED"),
            "PostPipeStage::Transaction must emit TRANSACTION_TRUNCATED, got: {:?}",
            stage_out.warnings
        );

        let cmd_out = execute_post_pipeline(
            over_cap_rows,
            &[PostPipeStage::Command(Command::Transaction {
                fields,
                startswith: None,
                endswith: None,
                maxspan: None,
                maxevents: None,
            })],
            &ctx,
        )
        .unwrap();
        assert_eq!(cmd_out.rows.len(), MAX_TRANSACTION_GROUPS);
        assert!(
            cmd_out
                .warnings
                .iter()
                .any(|w| w.code == "TRANSACTION_TRUNCATED"),
            "Command::Transaction must emit TRANSACTION_TRUNCATED, got: {:?}",
            cmd_out.warnings
        );
    }

    #[test]
    fn fable_p2_7_bound_group_key_preserves_distinct_over_4kib_keys_and_trailing_fields() {
        // 1. Direct unit checks on `bound_group_key`.
        let short = "short_key\x1fhost-1".to_string();
        assert_eq!(bound_group_key(short.clone()), short);

        let shared_prefix = "A".repeat(4_993);
        let cmd_a = format!("{shared_prefix}__ALPHA");
        let cmd_b = format!("{shared_prefix}__BRAVO");
        assert_eq!(cmd_a.len(), 5_000);
        assert_eq!(cmd_b.len(), 5_000);

        let ka = bound_group_key(format!("{cmd_a}\x1fhost-1"));
        let kb = bound_group_key(format!("{cmd_b}\x1fhost-1"));
        let kc = bound_group_key(format!("{cmd_a}\x1fhost-2"));
        assert!(ka.len() <= MAX_GROUP_KEY_BYTES);
        assert!(kb.len() <= MAX_GROUP_KEY_BYTES);
        assert!(kc.len() <= MAX_GROUP_KEY_BYTES);
        assert!(ka.contains("\x1f#h:"));
        assert_ne!(ka, kb, "keys differing only after byte 4,096 must NOT collide");
        assert_ne!(ka, kc, "keys differing only in trailing group-by field must NOT collide");
        assert_ne!(kb, kc);

        let utf8_key = bound_group_key("🔥".repeat(1_500));
        assert!(utf8_key.len() <= MAX_GROUP_KEY_BYTES);
        assert!(utf8_key.contains("\x1f#h:"));

        // 2. End-to-end checks across all 4 stages (`stats`, `transaction`, `timechart`, `top/rare`)
        //    with two 5,000-byte command lines differing only after byte 4,096 + second group-by
        //    field `device.hostname`.
        let rows = vec![
            json!({
                "process.cmd_line": cmd_a,
                "device.hostname": "host-1",
                "event_time_ms": 60_000,
                "message": "m1",
            }),
            json!({
                "process.cmd_line": cmd_a,
                "device.hostname": "host-1",
                "event_time_ms": 61_000,
                "message": "m2",
            }),
            json!({
                "process.cmd_line": cmd_b,
                "device.hostname": "host-1",
                "event_time_ms": 62_000,
                "message": "m3",
            }),
            json!({
                "process.cmd_line": cmd_a,
                "device.hostname": "host-2",
                "event_time_ms": 63_000,
                "message": "m4",
            }),
        ];
        let count_agg = vec![Aggregation {
            func: CoreAggFunc::Count,
            field: None,
            alias: Some("count".to_string()),
            condition: None,
            field_expr: None,
        }];
        let group_fields = vec!["process.cmd_line".to_string(), "device.hostname".to_string()];

        // (a) `stats`
        let (stats_rows, _, stats_capped) = apply_stats_stage_with_limits(
            &rows,
            &count_agg,
            Some(&group_fields),
            MAX_POST_GROUPS,
            DEFAULT_MAX_GROUP_ARRAY_SIZE,
        )
        .unwrap();
        assert!(!stats_capped);
        assert_eq!(
            stats_rows.len(),
            3,
            "stats must keep all 3 distinct >4KiB + trailing-hostname groups separate: {stats_rows:?}"
        );
        let mut stats_counts: Vec<u64> = stats_rows
            .iter()
            .map(|r| r["count"].as_u64().unwrap())
            .collect();
        stats_counts.sort_unstable();
        assert_eq!(stats_counts, vec![1, 1, 2]);
        let hosts: BTreeSet<&str> = stats_rows
            .iter()
            .filter_map(|r| r["device.hostname"].as_str())
            .collect();
        assert_eq!(hosts, BTreeSet::from(["host-1", "host-2"]));

        // (b) `transaction`
        let mut txn_warnings = Vec::new();
        let txn_rows = apply_transaction_stage(
            rows.clone(),
            &group_fields,
            None,
            None,
            None,
            None,
            None,
            &mut txn_warnings,
        )
        .unwrap();
        assert!(txn_warnings.is_empty());
        assert_eq!(
            txn_rows.len(),
            3,
            "transaction must keep all 3 distinct >4KiB + trailing-hostname groups separate"
        );
        let mut txn_counts: Vec<u64> = txn_rows
            .iter()
            .map(|r| r["eventcount"].as_u64().unwrap())
            .collect();
        txn_counts.sort_unstable();
        assert_eq!(txn_counts, vec![1, 1, 2]);

        // (c) `timechart` (including `limit = Some(5)` exercising `top_series` + main `groups`)
        let (tc_rows, tc_capped) = apply_timechart_stage(
            &rows,
            Duration::from_secs(3_600),
            &count_agg,
            &group_fields,
            Some(5),
            true,
            MAX_POST_GROUPS,
            DEFAULT_MAX_GROUP_ARRAY_SIZE,
        )
        .unwrap();
        assert!(!tc_capped);
        assert_eq!(
            tc_rows.len(),
            3,
            "timechart must keep all 3 distinct >4KiB + trailing-hostname series separate"
        );
        let mut tc_counts: Vec<u64> = tc_rows
            .iter()
            .map(|r| r["count"].as_u64().unwrap())
            .collect();
        tc_counts.sort_unstable();
        assert_eq!(tc_counts, vec![1, 1, 2]);

        // (d) `top` & `rare` (with 5,000-byte `process.cmd_line` first in `by_fields` and
        //     `device.hostname` trailing, plus reversed order)
        for is_rare in [false, true] {
            let (tr_rows, tr_capped) = apply_top_rare_stage(
                &rows,
                "device.hostname",
                10,
                &["process.cmd_line".to_string()],
                true,
                false,
                is_rare,
                false,
                MAX_POST_GROUPS,
            );
            assert!(!tr_capped);
            assert_eq!(
                tr_rows.len(),
                3,
                "top/rare (is_rare={is_rare}) must keep all 3 distinct >4KiB + trailing-hostname groups separate"
            );
            let mut tr_counts: Vec<u64> = tr_rows
                .iter()
                .map(|r| r["count"].as_u64().unwrap())
                .collect();
            tr_counts.sort_unstable();
            assert_eq!(tr_counts, vec![1, 1, 2]);
        }
    }

    #[test]
    fn inputlookup_missing_table_errors_when_lookup_catalog_is_configured() {
        let mut lookups = HashMap::new();
        lookups.insert(
            "asset_owners".to_string(),
            vec![json!({"ip": "10.0.0.1", "dept": "finance"})],
        );
        let mut ctx_loaded = PostPipeContext::standalone(10_000);
        ctx_loaded.lookups = Some(&lookups);

        let err = run_query_on_rows("* | inputlookup nonexistent_table", vec![], &ctx_loaded)
            .expect_err("missing named table with configured lookup catalog must fail loudly");
        assert!(
            err.contains("Lookup table 'nonexistent_table' does not exist")
                && err.contains("asset_owners"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn post_stages_closed_projection_distinguishes_agg_from_raw_and_keyword() {
        let stages_of = |q: &str| -> Vec<PostPipeStage> {
            let parsed = parse_query(q).unwrap();
            unwind_cmds(&parsed)
        };
        assert!(post_stages_have_closed_projection(&stages_of(
            "* | sample 50 | stats count by class_uid"
        )));
        assert!(post_stages_have_closed_projection(&stages_of(
            "* | sample 100 | where class_uid=1001 | table src_ip, host"
        )));
        assert!(post_stages_have_closed_projection(&stages_of(
            "* | resolve_identity user | stats count by identity_dept"
        )));
        assert!(!post_stages_have_closed_projection(&stages_of(
            "* | sample 50"
        )));
        assert!(!post_stages_have_closed_projection(&stages_of(
            "* | sample 50 | table *"
        )));
        assert!(!post_stages_have_closed_projection(&stages_of(
            "* | sample 50 | where \"error\" | stats count"
        )));
        // P1 #1: `searchmatch(...)` inspects arbitrary row fields at runtime -> must NOT prune!
        assert!(!post_stages_have_closed_projection(&stages_of(
            r#"* | sample 50 | where searchmatch("src_endpoint.ip=10.0.0.1") | stats count"#
        )));
        assert!(!post_stages_have_closed_projection(&stages_of(
            r#"* | sample 50 | eval hit=if(searchmatch("process.name=powershell.exe"), 1, 0) | stats sum(hit)"#
        )));
        assert!(!post_stages_have_closed_projection(&stages_of(
            r#"* | sample 50 | stats count(eval(searchmatch("error")))"#
        )));
        // P2 #6: wildcard field patterns other than bare `count(*)` must stay unprojected.
        assert!(post_stages_have_closed_projection(&[
            PostPipeStage::Command(Command::Stats {
                aggregations: vec![Aggregation {
                    func: CoreAggFunc::Count,
                    field: Some("*".to_string()),
                    alias: None,
                    condition: None,
                    field_expr: None,
                }],
                group_by: None,
            })
        ]));
        assert!(!post_stages_have_closed_projection(&[
            PostPipeStage::Command(Command::Stats {
                aggregations: vec![Aggregation {
                    func: CoreAggFunc::Count,
                    field: Some("src_*".to_string()),
                    alias: None,
                    condition: None,
                    field_expr: None,
                }],
                group_by: None,
            })
        ]));
    }

    #[test]
    fn anomaly_non_numeric_and_null_pushed_down_metric_returns_empty() {
        let ctx = PostPipeContext::standalone(10_000);

        // Construct a skewed string distribution (5 unique rare names + 50 rows sharing "outlier")
        // where categorical frequency counting WOULD flag a bogus `_anomaly_count = 50` outlier.
        let mut raw_rows = Vec::new();
        for i in 0..5usize {
            raw_rows.push(json!({
                "src_endpoint.ip": format!("10.0.0.{i}"),
                "user.name": format!("rare_user_{i}"),
            }));
        }
        for i in 0..50usize {
            raw_rows.push(json!({
                "src_endpoint.ip": format!("10.0.1.{i}"),
                "user.name": "skewed_outlier_user",
            }));
        }

        // 1. Pre-pushdown inline aggregation `anomaly min(user.name) by src_endpoint.ip` yields [].
        let inline_out =
            run_query_on_rows("* | anomaly min(user.name) by src_endpoint.ip", raw_rows, &ctx)
                .unwrap();
        assert!(
            inline_out.rows.is_empty(),
            "inline non-numeric `anomaly min(user.name) by src_endpoint.ip` must return [], got {:?}",
            inline_out.rows
        );

        // 2. Pushed-down pre-aggregated string `_anomaly_metric` rows MUST ALSO yield [] across
        //    ZScore, MAD, and IQR (never falling back to categorical `_anomaly_count`).
        let mut preagg_str_rows = Vec::new();
        for i in 0..5usize {
            preagg_str_rows.push(json!({
                "src_endpoint.ip": format!("10.0.0.{i}"),
                "_anomaly_metric": format!("rare_user_{i}"),
            }));
        }
        for i in 0..50usize {
            preagg_str_rows.push(json!({
                "src_endpoint.ip": format!("10.0.1.{i}"),
                "_anomaly_metric": "skewed_outlier_user",
            }));
        }
        for (method, use_iqr) in [
            (nanosiem_core::query::AnomalyMethod::ZScore, false),
            (nanosiem_core::query::AnomalyMethod::Mad, false),
            (nanosiem_core::query::AnomalyMethod::Mad, true),
        ] {
            let res = apply_anomaly_stage(
                preagg_str_rows.clone(),
                "_anomaly_metric",
                &[],
                2.0,
                method,
                use_iqr,
            )
            .unwrap();
            assert!(
                res.is_empty(),
                "pushed-down string `_anomaly_metric` (method={method:?}, iqr={use_iqr}) must return [], got {res:?}"
            );
        }

        // 3. Pushed-down all-null `_anomaly_metric` rows (e.g. `anomaly avg(missing) by src_endpoint.ip`)
        //    must also yield [] cleanly.
        let preagg_null_rows: Vec<Value> = (0..10usize)
            .map(|i| {
                json!({
                    "src_endpoint.ip": format!("10.0.2.{i}"),
                    "_anomaly_metric": Value::Null,
                })
            })
            .collect();
        let null_res = apply_anomaly_stage(
            preagg_null_rows,
            "_anomaly_metric",
            &[],
            2.0,
            nanosiem_core::query::AnomalyMethod::ZScore,
            false,
        )
        .unwrap();
        assert!(
            null_res.is_empty(),
            "pushed-down all-null `_anomaly_metric` must return [], got {null_res:?}"
        );

        // 4. Genuine non-synthetic categorical fields STILL use categorical frequency scoring.
        let mut cat_rows = Vec::new();
        for i in 0..5usize {
            cat_rows.push(json!({"user.name": format!("rare_user_{i}")}));
        }
        for _ in 0..50usize {
            cat_rows.push(json!({"user.name": "skewed_outlier_user"}));
        }
        let cat_res = apply_anomaly_stage(
            cat_rows,
            "user.name",
            &[],
            2.0,
            nanosiem_core::query::AnomalyMethod::ZScore,
            false,
        )
        .unwrap();
        assert_eq!(cat_res.len(), 1);
        assert_eq!(cat_res[0]["user.name"], json!("skewed_outlier_user"));
        assert_eq!(cat_res[0]["_anomaly_count"], json!(50));
    }

    #[test]
    fn rename_and_fields_drop_fallback_to_canonical_ocsf_for_udm_aliases() {
        let ctx = PostPipeContext::standalone(10_000);

        // Canonical OCSF row emitted by pushed-down `stats count by src_ip` / `anomaly count() by src_ip`.
        let canonical_rows = vec![json!({
            "src_endpoint.ip": "10.0.0.42",
            "count": 17,
        })];

        // 1. `| rename src_ip as client` falls back to canonical `src_endpoint.ip`.
        let renamed = run_query_on_rows(
            "* | rename src_ip as client",
            canonical_rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(renamed.rows.len(), 1);
        assert_eq!(renamed.rows[0]["client"], json!("10.0.0.42"));
        assert_eq!(renamed.rows[0]["count"], json!(17));
        assert!(renamed.rows[0].get("src_endpoint.ip").is_none());
        assert!(renamed.rows[0].get("src_ip").is_none());

        // 2. `| fields - src_ip` falls back to dropping canonical `src_endpoint.ip`.
        let dropped = run_query_on_rows("* | fields - src_ip", canonical_rows, &ctx).unwrap();
        assert_eq!(dropped.rows.len(), 1);
        assert_eq!(dropped.rows[0]["count"], json!(17));
        assert!(dropped.rows[0].get("src_endpoint.ip").is_none());

        // 3. Exact key precedence: when an exact `src_ip` key exists alongside `src_endpoint.ip`,
        //    operate on `src_ip` only and leave `src_endpoint.ip` intact.
        let both_rows = vec![json!({
            "src_ip": "192.0.2.1",
            "src_endpoint.ip": "10.0.0.42",
            "count": 5,
        })];
        let renamed_both = run_query_on_rows(
            "* | rename src_ip as client",
            both_rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(renamed_both.rows[0]["client"], json!("192.0.2.1"));
        assert_eq!(renamed_both.rows[0]["src_endpoint.ip"], json!("10.0.0.42"));
        assert!(renamed_both.rows[0].get("src_ip").is_none());

        let dropped_both = run_query_on_rows("* | fields - src_ip", both_rows, &ctx).unwrap();
        assert!(dropped_both.rows[0].get("src_ip").is_none());
        assert_eq!(dropped_both.rows[0]["src_endpoint.ip"], json!("10.0.0.42"));
        assert_eq!(dropped_both.rows[0]["count"], json!(5));
    }

    #[test]
    fn resolve_non_duckdb_in_subsearches_preserves_eligible_logs_semi_join() {
        let calls = AtomicUsize::new(0);
        let runner = |_sub: &Query, _ds: Option<Dataset>, _depth: usize| -> Result<Vec<Value>, String> {
            calls.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(vec![json!({"file.hashes.value": "abc123"})])
        };
        let ctx = PostPipeContext {
            subsearch_runner: Some(&runner),
            ..PostPipeContext::standalone(10_000)
        };

        // 1. Single eligible logs `IN [...]` stays intact without calling `subsearch_runner`.
        let mut q = parse_query(
            "class_uid=1007 process.file.hashes.value IN [class_uid=4009 | fields file.hashes.value]",
        )
        .unwrap();
        resolve_non_duckdb_in_subsearches(&mut q, &ctx, true).unwrap();
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            0,
            "DuckDB-eligible IN [...] must NOT invoke subsearch_runner"
        );
        assert!(
            query_contains_in_subsearch(&q),
            "DuckDB-eligible IN [...] must remain SearchExpr::InSubsearch in AST"
        );

        // 2. Nested depth-2 DuckDB-eligible `IN [ ... IN [...] ]` also stays intact (0 runner calls).
        let mut q_nested = parse_query(
            "class_uid=1007 process.file.hashes.value IN [class_uid=4009 device.hostname IN [class_uid=3002 | fields device.hostname] | fields file.hashes.value]",
        )
        .unwrap();
        resolve_non_duckdb_in_subsearches(&mut q_nested, &ctx, true).unwrap();
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 0);
        assert!(query_contains_in_subsearch(&q_nested));

        // 3. When `logs_dataset_eligible == false` (e.g. non-logs outer dataset), the exact same
        //    query IS eagerly resolved via `subsearch_runner`.
        let mut q_non_logs = parse_query(
            "class_uid=1007 process.file.hashes.value IN [class_uid=4009 | fields file.hashes.value]",
        )
        .unwrap();
        resolve_non_duckdb_in_subsearches(&mut q_non_logs, &ctx, false).unwrap();
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
        assert!(!query_contains_in_subsearch(&q_non_logs));
    }

    #[test]
    fn resolve_non_duckdb_in_subsearches_eagerly_resolves_cross_dataset_and_non_pushable() {
        let calls = AtomicUsize::new(0);
        let runner = |_sub: &Query, ds: Option<Dataset>, _depth: usize| -> Result<Vec<Value>, String> {
            calls.fetch_add(1, AtomicOrdering::SeqCst);
            if ds == Some(Dataset::Spans) {
                Ok(vec![json!({"device.hostname": "api-01"})])
            } else {
                Ok(vec![json!({"file.hashes.value": "hash-rare"})])
            }
        };
        let ctx = PostPipeContext {
            subsearch_runner: Some(&runner),
            ..PostPipeContext::standalone(10_000)
        };

        // 1. Cross-dataset `dataset=spans` IN [...] is eagerly resolved to InList.
        let mut q_spans =
            parse_query(r#"class_uid=1007 device.hostname IN [dataset=spans service="api"]"#)
                .unwrap();
        resolve_non_duckdb_in_subsearches(&mut q_spans, &ctx, true).unwrap();
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
        assert!(!query_contains_in_subsearch(&q_spans));

        // 2. Non-pushable `[class_uid=4009 | prevalence enrich=true]` is eagerly resolved to InList.
        let mut q_prev = parse_query(
            "class_uid=1007 process.file.hashes.value IN [class_uid=4009 | prevalence enrich=true]",
        )
        .unwrap();
        resolve_non_duckdb_in_subsearches(&mut q_prev, &ctx, true).unwrap();
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 2);
        assert!(!query_contains_in_subsearch(&q_prev));

        // 3. Hybrid nesting: DuckDB-eligible outer logs `IN [...]` whose inner subsearch contains
        //    a cross-dataset `dataset=spans` `IN [...]` resolves ONLY the inner spans subsearch
        //    into `InList` and leaves the outer logs `IN [...]` intact for DuckDB!
        let mut q_hybrid = parse_query(
            r#"class_uid=1007 process.file.hashes.value IN [class_uid=4009 device.hostname IN [dataset=spans service="api"] | fields file.hashes.value]"#,
        )
        .unwrap();
        resolve_non_duckdb_in_subsearches(&mut q_hybrid, &ctx, true).unwrap();
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            3,
            "only the inner cross-dataset spans IN [...] should call subsearch_runner"
        );
        match &q_hybrid {
            Query::Search(SearchExpr::And(_, rhs)) => match rhs.as_ref() {
                SearchExpr::InSubsearch { subsearch, .. } => {
                    assert!(
                        !query_contains_in_subsearch(subsearch),
                        "inner cross-dataset IN [...] inside outer InSubsearch must be resolved"
                    );
                }
                other => panic!("expected outer InSubsearch to stay intact, got {other:?}"),
            },
            other => panic!("unexpected outer AST: {other:?}"),
        }
    }

    #[test]
    fn resolve_non_duckdb_in_subsearches_resolves_after_non_pushable_stage_and_in_transaction() {
        let calls = AtomicUsize::new(0);
        let runner = |_sub: &Query, _ds: Option<Dataset>, _depth: usize| -> Result<Vec<Value>, String> {
            calls.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(vec![json!({"src_endpoint.ip": "10.0.0.99"})])
        };
        let ctx = PostPipeContext {
            subsearch_runner: Some(&runner),
            ..PostPipeContext::standalone(10_000)
        };

        // 1. `IN [subsearch]` AFTER a non-pushable `| rex` stage MUST be eagerly resolved so
        //    `pipes.rs` never sees an unresolved `SearchExpr::InSubsearch`.
        let mut q_after_rex = parse_query(
            r#"class_uid=1007 | rex field=message "(?<tok>\w+)" | where src_endpoint.ip IN [class_uid=4002 | fields src_endpoint.ip]"#,
        )
        .unwrap();
        resolve_non_duckdb_in_subsearches(&mut q_after_rex, &ctx, true).unwrap();
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
        assert!(
            !query_contains_in_subsearch(&q_after_rex),
            "IN [...] after non-pushable | rex must be eagerly resolved"
        );

        // 2. `IN [subsearch]` inside `Transaction::startswith` MUST be eagerly resolved.
        let mut q_txn = parse_query(
            "class_uid=1007 | transaction device.hostname startswith=(src_endpoint.ip IN [class_uid=4002 | fields src_endpoint.ip])",
        )
        .unwrap();
        resolve_non_duckdb_in_subsearches(&mut q_txn, &ctx, true).unwrap();
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 2);
        assert!(
            !query_contains_in_subsearch(&q_txn),
            "IN [...] inside Transaction::startswith must be eagerly resolved"
        );

        // 3. Branch budget overflow: 17 DuckDB-eligible `IN [...]` predicates in base search keep
        //    the first 16 intact for DuckDB and eagerly resolve the 17th via `subsearch_runner`.
        let mut parts = Vec::with_capacity(MAX_DUCKDB_SUBSEARCH_BRANCHES + 1);
        for _ in 0..=MAX_DUCKDB_SUBSEARCH_BRANCHES {
            parts.push("src_endpoint.ip IN [class_uid=4002 | fields src_endpoint.ip]");
        }
        let mut q_overflow = parse_query(&parts.join(" AND ")).unwrap();
        let before_calls = calls.load(AtomicOrdering::SeqCst);
        resolve_non_duckdb_in_subsearches(&mut q_overflow, &ctx, true).unwrap();
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst) - before_calls,
            1,
            "only the 17th overflowing IN [...] branch should be resolved eagerly"
        );
    }

    #[test]
    fn resolve_non_duckdb_in_subsearches_enforces_max_depth_even_when_duckdb_pushable() {
        let calls = AtomicUsize::new(0);
        let runner = |_sub: &Query, _ds: Option<Dataset>, _depth: usize| -> Result<Vec<Value>, String> {
            calls.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(vec![json!({"device.hostname": "wkstn-01"})])
        };
        let ctx = PostPipeContext {
            subsearch_runner: Some(&runner),
            ..PostPipeContext::standalone(10_000)
        };

        // 1. Depth 3 all-DuckDB-pushable nested `IN [ ... IN [ ... IN [...] ] ]` returns hard Err.
        let mut q_deep_in = parse_query(
            "class_uid=1007 device.hostname IN [class_uid=4009 device.hostname IN [class_uid=3002 device.hostname IN [class_uid=4001 | fields device.hostname] | fields device.hostname] | fields device.hostname]",
        )
        .unwrap();
        let err = resolve_non_duckdb_in_subsearches(&mut q_deep_in, &ctx, true)
            .expect_err("depth 3 nested IN subsearch must hard-error even when DuckDB-pushable");
        assert!(err.contains("depth"), "unexpected error: {err}");
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            0,
            "depth violation must fail fast before invoking subsearch_runner"
        );

        // 2. Depth 3 mixed `Join` + `IN` + `IN` returns hard Err.
        let mut q_deep_mixed = parse_query(
            "class_uid=1007 | join device.hostname [class_uid=4009 src_endpoint.ip IN [class_uid=3002 user.name IN [class_uid=4001 | fields user.name] | fields src_endpoint.ip]]",
        )
        .unwrap();
        assert!(resolve_non_duckdb_in_subsearches(&mut q_deep_mixed, &ctx, true).is_err());

        // 3. Depth 3 nested `Join` -> `Join` -> `Join` returns hard Err.
        let mut q_deep_join = parse_query(
            "class_uid=1007 | join device.hostname [class_uid=4009 | join device.hostname [class_uid=3002 | join device.hostname [class_uid=4001]]]",
        )
        .unwrap();
        assert!(resolve_non_duckdb_in_subsearches(&mut q_deep_join, &ctx, true).is_err());

        // 4. Caller already at `MAX_SUBSEARCH_DEPTH` with a single DuckDB-pushable `IN [...]` returns hard Err.
        let deep_ctx = PostPipeContext {
            subsearch_depth: MAX_SUBSEARCH_DEPTH,
            subsearch_runner: Some(&runner),
            ..PostPipeContext::standalone(10_000)
        };
        let mut q_single = parse_query(
            "class_uid=1007 process.file.hashes.value IN [class_uid=4009 | fields file.hashes.value]",
        )
        .unwrap();
        assert!(resolve_non_duckdb_in_subsearches(&mut q_single, &deep_ctx, true).is_err());
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 0);
    }

    #[test]
    fn eager_not_in_subsearch_refuses_silent_10k_truncation() {
        let runner = |_sub: &Query, _ds: Option<Dataset>, _depth: usize| -> Result<Vec<Value>, String> {
            let mut rows = Vec::with_capacity(MAX_SUBSEARCH_VALUES + 1);
            for i in 0..=MAX_SUBSEARCH_VALUES {
                rows.push(json!({"user.name": format!("user_{i}")}));
            }
            Ok(rows)
        };
        let ctx = PostPipeContext {
            subsearch_runner: Some(&runner),
            ..PostPipeContext::standalone(10_000)
        };

        // Cross-dataset (`logs_dataset_eligible = false`) forces eager resolution:
        // `NOT IN` hitting 10,000 cap MUST error instead of silently truncating exclusions!
        let mut q_not_in = parse_query(
            "class_uid=3002 user.name NOT IN [class_uid=1007 | fields user.name]",
        )
        .unwrap();
        let err = resolve_non_duckdb_in_subsearches(&mut q_not_in, &ctx, false)
            .expect_err("eager NOT IN subsearch hitting 10k cap must fail loudly");
        assert!(
            err.contains("NOT IN") && err.contains("10000"),
            "unexpected error: {err}"
        );

        // Positive `IN` continues to resolve cleanly under the same cap.
        let mut q_in = parse_query(
            "class_uid=3002 user.name IN [class_uid=1007 | fields user.name]",
        )
        .unwrap();
        resolve_non_duckdb_in_subsearches(&mut q_in, &ctx, false).unwrap();
    }

    #[test]
    fn bare_vendor_review_rex_spath_mvexpand_and_required_fields_regressions() {
        use nanosiem_core::query::parse_query;

        // 1. P0 #1: `eval -> spath` and `rex -> spath` MUST read derived top-level keys, not `unmapped.<derived>`.
        let eval_spath_rows = vec![json!({
            "message": "hello",
            "unmapped.vendor_blob": "{\"k\":\"from_vendor\"}"
        })];
        let q1 = parse_query(r#"* | eval my_blob="{\"k\":\"from_eval\"}" | spath input=my_blob path=k output=extracted"#).unwrap();
        let stages1 = unwind_cmds(&q1);
        let res1 = execute_post_pipeline(eval_spath_rows, &stages1, &PostPipeContext::standalone(100))
            .expect("eval -> spath succeeds");
        assert_eq!(res1.rows[0]["extracted"], json!("from_eval"));

        // `spath` on bare vendor field still resolves `unmapped.vendor_blob`!
        let q1b = parse_query(r#"* | spath input=vendor_blob path=k output=extracted_vendor"#).unwrap();
        let stages1b = unwind_cmds(&q1b);
        let res1b = execute_post_pipeline(
            vec![json!({ "unmapped.vendor_blob": "{\"k\":\"from_vendor\"}" })],
            &stages1b,
            &PostPipeContext::standalone(100),
        )
        .expect("bare vendor spath succeeds");
        assert_eq!(res1b.rows[0]["extracted_vendor"], json!("from_vendor"));

        // `rex -> spath`
        let q1c = parse_query(r#"* | rex field=message "payload=(?<raw_json>\{.*\})" | spath input=raw_json path=role output=parsed_role"#).unwrap();
        let stages1c = unwind_cmds(&q1c);
        let res1c = execute_post_pipeline(
            vec![json!({ "message": "payload={\"role\":\"admin\"}" })],
            &stages1c,
            &PostPipeContext::standalone(100),
        )
        .expect("rex -> spath succeeds");
        assert_eq!(res1c.rows[0]["parsed_role"], json!("admin"));

        // 2. P0 #1: `eval -> rex` (extract, mode=sed, and max_match=0) reads derived key!
        let q2 = parse_query(r#"* | eval tmp_line="u=alice v=bob" | rex field=tmp_line "u=(?<who>\w+)""#).unwrap();
        let stages2 = unwind_cmds(&q2);
        let res2 = execute_post_pipeline(
            vec![json!({ "message": "unused" })],
            &stages2,
            &PostPipeContext::standalone(100),
        )
        .expect("eval -> rex extract succeeds");
        assert_eq!(res2.rows[0]["who"], json!("alice"));

        let q2_sed = parse_query(r#"* | eval tmp_line="secret=1234" | rex field=tmp_line mode=sed "s/1234/REDACTED/""#).unwrap();
        let stages2_sed = unwind_cmds(&q2_sed);
        let res2_sed = execute_post_pipeline(
            vec![json!({ "message": "unused" })],
            &stages2_sed,
            &PostPipeContext::standalone(100),
        )
        .expect("eval -> rex sed succeeds");
        assert_eq!(res2_sed.rows[0]["tmp_line"], json!("secret=REDACTED"));

        let q2_multi = parse_query(r#"* | eval tmp_line="a=1 a=2 a=3""#).unwrap();
        let mut stages2_multi = unwind_cmds(&q2_multi);
        stages2_multi.push(PostPipeStage::Rex {
            field: Some("tmp_line".to_string()),
            pattern: r"a=(?P<num>\d+)".to_string(),
            mode: RexMode::Extract,
            max_match: Some(0),
        });
        let res2_multi = execute_post_pipeline(
            vec![json!({ "message": "unused" })],
            &stages2_multi,
            &PostPipeContext::standalone(100),
        )
        .expect("eval -> rex max_match=0 succeeds");
        assert_eq!(res2_multi.rows[0]["num"], json!(["1", "2", "3"]));

        // `rex` on bare vendor field still resolves `unmapped.vendor_msg`!
        let q2_vendor = parse_query(r#"* | rex field=vendor_msg "code=(?<err_code>\d+)""#).unwrap();
        let stages2_vendor = unwind_cmds(&q2_vendor);
        let res2_vendor = execute_post_pipeline(
            vec![json!({ "unmapped.vendor_msg": "code=503" })],
            &stages2_vendor,
            &PostPipeContext::standalone(100),
        )
        .expect("bare vendor rex succeeds");
        assert_eq!(res2_vendor.rows[0]["err_code"], json!("503"));

        // 3. P1 #5: `collect_post_stage_required_fields` does NOT map derived fields to `unmapped.<derived>`.
        let q3 = parse_query(
            r#"* | eval computed_val=message | rex field=computed_val "(?<cap_x>\w+)" | where cap_x="ok" | table computed_val, cap_x, gcp_resource_type"#,
        )
        .unwrap();
        let stages3 = unwind_cmds(&q3);
        let required = collect_post_stage_required_fields(&stages3);
        assert!(required.contains(&"message".to_string()), "{required:?}");
        assert!(
            required.contains(&"unmapped.gcp_resource_type".to_string()),
            "{required:?}"
        );
        assert!(
            !required.iter().any(|c| c.contains("computed_val") || c.contains("cap_x")),
            "derived fields must never request unmapped.* storage columns: {required:?}"
        );

        // 4. P2 #11: `mvexpand` on derived `foo` preserves unrelated `unmapped.foo` on the same row!
        let mut warnings = Vec::new();
        let mv_rows = vec![json!({
            "foo": ["x", "y"],
            "unmapped.foo": "keep_me"
        })];
        let expanded = apply_mvexpand_stage_with_budget(
            mv_rows,
            "foo",
            None,
            100,
            MAX_POST_STAGE_RESIDENT_BYTES,
            &mut warnings,
        )
        .expect("mvexpand derived foo succeeds");
        assert_eq!(expanded.len(), 2);
        assert_eq!(expanded[0]["foo"], json!("x"));
        assert_eq!(expanded[0]["unmapped.foo"], json!("keep_me"));
        assert_eq!(expanded[1]["foo"], json!("y"));
        assert_eq!(expanded[1]["unmapped.foo"], json!("keep_me"));
    }

    #[test]
    fn fable_r2_p1_3_dotted_access_into_derived_and_nested_objects_in_where_eval_rex() {
        fn unwind_cmds(q: &Query) -> Vec<PostPipeStage> {
            match q {
                Query::Search(_) => Vec::new(),
                Query::Piped { source, command } => {
                    let mut out = unwind_cmds(source);
                    out.push(PostPipeStage::Command(command.clone()));
                    out
                }
            }
        }

        let raw_payload = r#"{"user":{"type":"Root","name":"admin"},"msg":"hello world"}"#;
        let non_matching_payload = r#"{"user":{"type":"IAMUser","name":"bob"},"msg":"bye now"}"#;

        // 1. `* | spath input=raw_data output=j | where j.user.type="Root"` matches the row!
        let q_where = parse_query(
            r#"* | spath input=raw_data output=j | where j.user.type="Root""#,
        )
        .unwrap();
        let res_where = execute_post_pipeline(
            vec![
                json!({ "id": "1", "raw_data": raw_payload }),
                json!({ "id": "2", "raw_data": non_matching_payload }),
            ],
            &unwind_cmds(&q_where),
            &PostPipeContext::standalone(100),
        )
        .expect("spath -> where j.user.type succeeds");
        assert_eq!(res_where.rows.len(), 1, "expected 1 matching row, got {:?}", res_where.rows);
        assert_eq!(res_where.rows[0]["id"], json!("1"));

        // 2. `* | spath input=raw_data output=j | eval t=j.user.type` produces `"Root"`!
        let q_eval =
            parse_query(r#"* | spath input=raw_data output=j | eval t=j.user.type"#).unwrap();
        let res_eval = execute_post_pipeline(
            vec![json!({ "raw_data": raw_payload })],
            &unwind_cmds(&q_eval),
            &PostPipeContext::standalone(100),
        )
        .expect("spath -> eval t=j.user.type succeeds");
        assert_eq!(res_eval.rows.len(), 1);
        assert_eq!(res_eval.rows[0]["t"], json!("Root"));

        // 3. `* | spath input=raw_data output=j | rex field=j.msg "(?P<word>\w+)"` extracts cleanly!
        let q_rex = parse_query(
            r#"* | spath input=raw_data output=j | rex field=j.msg "(?P<word>\w+)""#,
        )
        .unwrap();
        let res_rex = execute_post_pipeline(
            vec![json!({ "raw_data": raw_payload })],
            &unwind_cmds(&q_rex),
            &PostPipeContext::standalone(100),
        )
        .expect("spath -> rex field=j.msg succeeds");
        assert_eq!(res_rex.rows.len(), 1);
        assert_eq!(res_rex.rows[0]["word"], json!("hello"));

        // 4. Nested OTel `attributes.env="prod"` over rows with `{"attributes": {"env": "prod"}}`!
        let q_otel = parse_query(r#"attributes.env="prod""#).unwrap();
        let otel_expr = match q_otel {
            Query::Search(expr) => expr,
            other => panic!("expected Search query, got {other:?}"),
        };
        let otel_rows = vec![
            json!({ "span_id": "s1", "attributes": { "env": "prod", "region": "us-east-1" } }),
            json!({ "span_id": "s2", "attributes": { "env": "staging" } }),
        ];
        let mask = eval_condition_mask(&otel_rows, &otel_expr).expect("otel filter succeeds");
        assert_eq!(mask, vec![true, false]);

        // 5. Bare vendor dotted path inside `unmapped` still resolves to `unmapped.<path>`
        //    (and `unmapped` itself is never mistaken for a derived object root).
        let q_vendor = parse_query(r#"* | where vendor_ctx.tier="gold""#).unwrap();
        let res_vendor = execute_post_pipeline(
            vec![
                json!({ "id": "v1", "unmapped": { "vendor_ctx": { "tier": "gold" } } }),
                json!({ "id": "v2", "unmapped": { "vendor_ctx": { "tier": "silver" } } }),
            ],
            &unwind_cmds(&q_vendor),
            &PostPipeContext::standalone(100),
        )
        .expect("bare vendor nested path in unmapped still matches");
        assert_eq!(res_vendor.rows.len(), 1);
        assert_eq!(res_vendor.rows[0]["id"], json!("v1"));

        // 6. `collect_post_stage_required_fields` must NOT emit phantom `unmapped.j.user.type`
        //    when `j` was derived by an upstream `spath output=j` stage.
        let required_spath = collect_post_stage_required_fields(&unwind_cmds(&q_where));
        assert!(
            required_spath.contains(&"raw_data".to_string()),
            "spath input=raw_data must still be requested: {required_spath:?}"
        );
        assert!(
            !required_spath.iter().any(|c| c.contains("j.user.type")),
            "derived object path `j.user.type` must not request phantom unmapped column: {required_spath:?}"
        );

        // 7. Reserved `ext.` spill namespace is excluded from derived-object root detection,
        //    so `ext.vendor_key` still maps to `unmapped.vendor_key`.
        assert_eq!(derived_object_root("ext.vendor_key"), None);
        assert_eq!(derived_object_root("unmapped.vendor_key"), None);
        assert_eq!(derived_object_root("j.user.type"), Some("j"));
    }

    #[test]
    fn builtin_dns_tunneling_hunt_pivots_execute_end_to_end_on_routeros_rows() {
        // Verbatim pivot queries from `nanosiem-hunts/src/templates/dns_tunneling.ocsf.md`
        // (`dns_parent_domain_shape` + `dns_tunnel_candidate_queries`), verifying `registered_domain`,
        // `mvindex(split(...), 0)`, `entropy`, `median`, `eventstats`, and `streamstats` end-to-end
        // on nano/spool (`pipes.rs` -> `post_processing::eval`).
        let shape_query = r#"class_uid=4003 query.hostname!="" | eval qtype=upper(tostring(query.type)), parent_domain=registered_domain(query.hostname), lbl=mvindex(split(query.hostname, "."), 0), lbl_len=len(lbl), name_len=len(query.hostname), ent=entropy(lbl), is_txt_null=if(qtype="TXT" OR qtype="NULL", 1, 0), is_apex=if(parent_domain==query.hostname, 1, 0) | where parent_domain!="" AND is_apex=0 | stats dc(query.hostname) AS distinct_names, count AS queries, sum(is_txt_null) AS txt_null_queries, avg(name_len) AS avg_name_length, median(lbl_len) AS median_label_length, max(lbl_len) AS max_label_length, avg(ent) AS label_entropy_bits, dc(src_endpoint.ip) AS source_ips, values(src_endpoint.hostname) AS source_hosts, values(src_endpoint.ip) AS source_ip_sample, min(timestamp) AS first_seen, max(timestamp) AS last_seen by parent_domain | eval txt_null_share=round(txt_null_queries / queries, 3), label_entropy_bits=round(label_entropy_bits, 3), avg_name_length=round(avg_name_length, 1) | where distinct_names>=20 AND (if(median_label_length>=25, 1, 0) + if(label_entropy_bits>=4.0, 1, 0) + if(txt_null_share>=0.5, 1, 0))>=2 | sort -distinct_names, parent_domain | head 200"#;
        let candidate_query = r#"class_uid=4003 query.hostname!="" | eval qtype=upper(tostring(query.type)), parent_domain=registered_domain(query.hostname), lbl=mvindex(split(query.hostname, "."), 0), lbl_len=len(lbl), is_apex=if(parent_domain==query.hostname, 1, 0) | where parent_domain!="" | eval sub_name=if(is_apex=0, query.hostname, ""), sub=if(is_apex=0, 1, 0), sub_txt_null=if(is_apex=0 AND (qtype="TXT" OR qtype="NULL"), 1, 0), sub_lbl_len=if(is_apex=0, lbl_len, null()), sub_ent=if(is_apex=0, entropy(lbl), null()) | eventstats dc(sub_name) AS distinct_names, sum(sub) AS queries, sum(sub_txt_null) AS txt_null_queries, median(sub_lbl_len) AS median_label_length, avg(sub_ent) AS label_entropy_bits by parent_domain | eval txt_null_share=round(txt_null_queries / queries, 3), label_entropy_bits=round(label_entropy_bits, 3) | where distinct_names>=20 AND (if(median_label_length>=25, 1, 0) + if(label_entropy_bits>=4.0, 1, 0) + if(txt_null_share>=0.5, 1, 0))>=2 | eventstats count AS in_source by parent_domain, src_endpoint.hostname, src_endpoint.ip | streamstats count AS seq_in_source by parent_domain, src_endpoint.hostname, src_endpoint.ip | where seq_in_source>in_source - 25 | table id, timestamp, src_endpoint.hostname, src_endpoint.ip, query.hostname, qtype, parent_domain, lbl_len | sort parent_domain, src_endpoint.hostname, -timestamp | head 200"#;

        // Build 22 high-entropy TXT tunneling queries (>= 25 chars, 5.0 bits entropy)
        // under `exfil-rc1-demo.example`, plus benign `api.github.com` A lookups,
        // lowercase + mixed-case apex queries, and a raw IP (which must be excluded from stats).
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let mut rows: Vec<Value> = Vec::new();
        for i in 0..22usize {
            // Deterministic 32-char high-entropy label (32 distinct base36 chars -> 5.0 bits)
            let mut lbl = String::with_capacity(32);
            for j in 0..32usize {
                let idx = (j + i) % alphabet.len();
                lbl.push(alphabet[idx] as char);
            }
            rows.push(json!({
                "id": format!("dns_tun_{i:02}"),
                "timestamp": format!("2026-12-18T01:00:{i:02}Z"),
                "class_uid": 4003,
                "metadata.log_source": "routeros",
                "src_endpoint.ip": "192.168.1.100",
                "src_endpoint.hostname": "mikrotik-lan-host",
                "query.hostname": format!("{lbl}.exfil-rc1-demo.example"),
                "query.type": "TXT",
            }));
        }
        // Benign normal traffic + lowercase apex + mixed-case apex + raw IP
        for i in 0..5usize {
            rows.push(json!({
                "id": format!("dns_ok_{i:02}"),
                "timestamp": format!("2026-12-18T01:01:{i:02}Z"),
                "class_uid": 4003,
                "metadata.log_source": "routeros",
                "src_endpoint.ip": "192.168.1.25",
                "src_endpoint.hostname": "workstation-1",
                "query.hostname": "api.github.com",
                "query.type": "A",
            }));
        }
        rows.push(json!({
            "id": "dns_apex_lower",
            "timestamp": "2026-12-18T01:02:00Z",
            "class_uid": 4003,
            "metadata.log_source": "routeros",
            "src_endpoint.ip": "192.168.1.100",
            "src_endpoint.hostname": "mikrotik-lan-host",
            "query.hostname": "exfil-rc1-demo.example",
            "query.type": "TXT",
        }));
        rows.push(json!({
            "id": "dns_apex_mixed",
            "timestamp": "2026-12-18T01:02:01Z",
            "class_uid": 4003,
            "metadata.log_source": "routeros",
            "src_endpoint.ip": "192.168.1.100",
            "src_endpoint.hostname": "mikrotik-lan-host",
            "query.hostname": "EXFIL-RC1-DEMO.EXAMPLE",
            "query.type": "TXT",
        }));
        rows.push(json!({
            "id": "dns_ip",
            "timestamp": "2026-12-18T01:02:02Z",
            "class_uid": 4003,
            "metadata.log_source": "routeros",
            "src_endpoint.ip": "192.168.1.100",
            "src_endpoint.hostname": "mikrotik-lan-host",
            "query.hostname": "192.168.1.1",
            "query.type": "A",
        }));

        let ctx = PostPipeContext::standalone(200);

        // Pivot 1: `dns_parent_domain_shape` (excludes both lowercase & mixed-case apex queries, benign, and IP)
        let shape_out = run_query_on_rows(shape_query, rows.clone(), &ctx)
            .expect("dns_parent_domain_shape pivot must execute cleanly on nano/spool");
        assert_eq!(shape_out.rows.len(), 1, "expected only tunnel parent domain: {:?}", shape_out.rows);
        let hit = &shape_out.rows[0];
        assert_eq!(hit["parent_domain"], json!("exfil-rc1-demo.example"));
        assert_eq!(hit["distinct_names"], json!(22));
        assert_eq!(hit["txt_null_share"], json!(1.0));
        assert!(hit["median_label_length"].as_f64().unwrap() >= 32.0);
        assert!(hit["label_entropy_bits"].as_f64().unwrap() >= 4.0);

        // Pivot 2: `dns_tunnel_candidate_queries` (keeps all rows of the flagged parent domain up to 25/source:
        // 22 tunnel subdomains + 1 lowercase apex row = 23 rows; mixed-case apex groups separately with 0 subs)
        let cand_out = run_query_on_rows(candidate_query, rows, &ctx)
            .expect("dns_tunnel_candidate_queries pivot must execute cleanly on nano/spool");
        assert_eq!(
            cand_out.rows.len(),
            23,
            "expected 22 tunnel queries + 1 lowercase apex row for the flagged parent: {:?}",
            cand_out.rows.len()
        );
        assert!(
            cand_out
                .rows
                .iter()
                .all(|r| r["parent_domain"] == json!("exfil-rc1-demo.example"))
        );
        assert!(
            cand_out
                .rows
                .iter()
                .filter(|r| r["id"].as_str().is_some_and(|id| id.starts_with("dns_tun_")))
                .count()
                == 22,
            "all 22 tunnel candidate rows must be preserved"
        );
    }

    #[test]
    fn regression_pipes_resolve_row_field_json_strings_arrays_and_in_subsearch() {
        let rows = vec![
            json!({
                "timestamp": "2026-12-18T01:00:00Z",
                "event_time_ms": 1_766_019_600_000i64,
                "device.hostname": "host-1",
                "unmapped": {
                    "authorization_info": "[{\"granted\":true,\"permission\":\"compute.firewalls.delete\",\"cost\":10},{\"granted\":true,\"permission\":\"iam.roles.update\",\"cost\":20}]",
                    "user_groups": "[\"system:masters\",\"ops\"]",
                    "req": "{\"user\":\"alice\",\"latency\":150,\"msg\":\"user=alice action=allow\"}"
                }
            }),
            json!({
                "timestamp": "2026-12-18T01:01:00Z",
                "event_time_ms": 1_766_019_660_000i64,
                "device.hostname": "host-2",
                "unmapped": {
                    "authorization_info": "[{\"granted\":false,\"permission\":\"storage.buckets.get\",\"cost\":5}]",
                    "user_groups": "[\"ops\",\"dev\"]",
                    "req": "{\"user\":\"bob\",\"latency\":50,\"msg\":\"user=bob action=deny\"}"
                }
            }),
        ];
        let ctx = PostPipeContext::standalone(200);

        // 1. `stats values(...) dc(...) sum(...) count` over JSON-encoded strings & primitive arrays!
        let out_stats = run_query_on_rows(
            r#"* | stats count, dc(unmapped.user_groups) as unique_groups, values(unmapped.user_groups) as groups, sum(unmapped.authorization_info.cost) as total_cost"#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(out_stats.rows.len(), 1);
        assert_eq!(out_stats.rows[0]["count"], json!(2));
        assert_eq!(out_stats.rows[0]["unique_groups"], json!(3));
        assert_eq!(out_stats.rows[0]["total_cost"].as_f64(), Some(35.0));
        let groups_debug = format!("{:?}", out_stats.rows[0]["groups"]);
        assert!(
            groups_debug.contains("system:masters")
                && groups_debug.contains("ops")
                && groups_debug.contains("dev"),
            "stats values() must flatten JSON primitive array elements: {groups_debug}"
        );

        // 2. `sort` & `streamstats` & `bin` & `rex` & `spath` & `return` over JSON-encoded strings!
        let out_sort = run_query_on_rows(
            r#"* | sort -unmapped.req.latency | head 1"#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(out_sort.rows[0]["device.hostname"], json!("host-1"));

        let out_rex = run_query_on_rows(
            r#"* | rex field=unmapped.req.msg "action=(?<extracted_action>\w+)" | sort device.hostname"#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(out_rex.rows[0]["extracted_action"], json!("allow"));
        assert_eq!(out_rex.rows[1]["extracted_action"], json!("deny"));

        let out_stream = run_query_on_rows(
            r#"* | streamstats sum(unmapped.req.latency) as cum_lat | sort device.hostname"#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(out_stream.rows[1]["cum_lat"].as_f64(), Some(200.0));

        let out_return = run_query_on_rows(
            r#"* | return 2 unmapped.req.user"#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert_eq!(out_return.rows.len(), 2);
        assert_eq!(out_return.rows[0]["unmapped.req.user"], json!("alice"));

        // 3. `timechart` split-by on JSON-encoded string field
        let out_tc = run_query_on_rows(
            r#"* | timechart span=1h count by unmapped.req.user"#,
            rows.clone(),
            &ctx,
        )
        .unwrap();
        assert!(
            out_tc.rows.iter().any(|r| r.get("alice").is_some())
                || out_tc.rows.iter().any(|r| r.get("unmapped.req.user") == Some(&json!("alice"))),
            "timechart split-by must resolve JSON-encoded string field: {:?}",
            out_tc.rows
        );

        // 4. `extract_in_subsearch_values_checked` must NOT fall back to an arbitrary wrong column
        //    when a multi-column subsearch lacks the target field, AND must resolve JSON-string fields!
        let multi_col_rows = vec![json!({
            "other_col_a": "wrong-a",
            "other_col_b": "wrong-b",
        })];
        let (vals_wrong, _) = extract_in_subsearch_values_checked(&multi_col_rows, "target_field");
        assert!(
            vals_wrong.is_empty(),
            "IN [subsearch] must NOT pick an unrelated column when >1 non-system columns exist: {vals_wrong:?}"
        );
        let json_sub_rows = vec![json!({
            "unmapped": { "req": "{\"user\":\"alice\"}" },
            "other": "ignored"
        })];
        let (vals_json, _) = extract_in_subsearch_values_checked(&json_sub_rows, "unmapped.req.user");
        assert_eq!(vals_json, vec![nanosiem_core::query::Value::String("alice".to_string())]);
    }
}

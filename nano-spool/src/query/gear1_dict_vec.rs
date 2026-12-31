// SPDX-License-Identifier: AGPL-3.0-or-later

//! Gear-1 Tier 3.2 Dictionary-Direct Vectorized `Eval`/`Rex`/`FillNull` & `u16` Rank-Map `Sort`:
//!
//! 1. **Dictionary-Direct Vectorized Pre-Agg `Eval` / `Rex` / `FillNull`:**
//!    - Analyzes `EvalExpr` ASTs once per query ([`analyze_dict_eval_expr`],
//!      [`single_source_field`]) to identify pure deterministic expressions depending on at most
//!      one column (excluding non-deterministic functions like `now()`).
//!    - When a stripe column is backed by `ColumnValues::DictStrings { dict, codes }` (or an
//!      earlier [`DictOverlayCol`]) and `dict.len() <= MAX_DICT_DIRECT_LEN` with
//!      `dict.len() * 2 <= total_hits`, evaluates the expression lazily **at most once per unique
//!      seen dictionary entry** (plus at most once for absent/null rows) across ALL micro-chunks
//!      of the stripe via [`StripeDictEvalCache`], respecting [`EvalStringBudget`], the `1 MiB`
//!      regex DFA cap, `GEAR1_PRE_AGG_CHUNK_HARD_BYTES`, and [`Gear1ByteBudget`].
//!    - Stores results as compact [`DictOverlayCol`] (`Arc<Vec<TypedCell>>` + `Arc<Vec<u16>>`
//!      codes) so downstream `Where`, `Stats`, `Timechart`, `Top`, `Rare`, `Dedup`, and `Sort`
//!      read/group directly by `u16` code with ZERO per-row `String` cloning!
//!
//! 2. **`u16` Dictionary Rank-Map Top-K `Sort` ([`DictRankMap`]):**
//!    - Pre-ranks a stripe's `DictStrings` dictionary (or homogeneous [`DictOverlayCol`]) into
//!      order-preserving `u16` ranks matching `TypedCell::cmp_sort` 1:1 (`O(|dict| log |dict|)`
//!      once per stripe, zero `String` clones).
//!    - Inside per-stripe bounded Top-K selection, compares rows via `u16` ranks ([`RankedRow`],
//!      [`RankedRow2`], [`BoundedCustomMaxHeap`]), materializing `TypedCell::Str` ONLY for the
//!      `<= head_k` local stripe winners that enter the global cross-stripe merge!

use crate::query::compat::json_value_to_canonical_string;
use crate::query::gear1::{
    eval_rex_named_cells, eval_rex_unnamed_cell, owned_json_value_to_typed_cell,
    typed_cell_heap_bytes, TypedCell, GEAR1_PRE_AGG_CHUNK_HARD_BYTES,
};
use crate::query::gear1_dc::Gear1ByteBudget;
use crate::query::npl::{
    bounded_rex_sed_replace, EvalExpr, EvalStringBudget, MAX_EVAL_ROW_GROWTH_BYTES,
    MAX_EVAL_STRING_GROWTH_BYTES,
};
use crate::storage::dremel::PresenceBitmap;
use std::cmp::Ordering as CmpOrdering;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

/// Maximum dictionary cardinality eligible for dictionary-direct vectorized `Eval`/`Rex`/`FillNull`.
pub(crate) const MAX_DICT_DIRECT_LEN: usize = 2_048;

/// Sentinel code in [`DictOverlayCol::codes`] indicating an unset/non-surviving slot (`TypedCell::Null`).
pub(crate) const DICT_OVERLAY_UNSET_CODE: u16 = u16::MAX;

/// Maximum dictionary cardinality eligible for `u16` [`DictRankMap`] (reserves 1 slot for absent
/// string/null rank while staying strictly inside `0..=u16::MAX`).
pub(crate) const MAX_RANK_MAP_DICT_LEN: usize = (u16::MAX as usize) - 1;

static NULL_TYPED_CELL: TypedCell = TypedCell::Null;

#[cfg(test)]
pub(crate) mod test_counters {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(crate) static GLOBAL_DICT_DIRECT_EVAL_CALLS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static GLOBAL_ROW_BY_ROW_EVAL_CALLS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static GLOBAL_DICT_DIRECT_REX_CALLS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static GLOBAL_DICT_DIRECT_FILLNULL_OPS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static GLOBAL_DICT_OVERLAY_GROUP_CHUNKS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static GLOBAL_DICT_RANK_SORT_STRIPES: AtomicU64 = AtomicU64::new(0);

    thread_local! {
        static TL_DICT_DIRECT_EVAL_CALLS: Cell<u64> = const { Cell::new(0) };
        static TL_ROW_BY_ROW_EVAL_CALLS: Cell<u64> = const { Cell::new(0) };
        static TL_DICT_DIRECT_REX_CALLS: Cell<u64> = const { Cell::new(0) };
        static TL_DICT_DIRECT_FILLNULL_OPS: Cell<u64> = const { Cell::new(0) };
        static TL_DICT_OVERLAY_GROUP_CHUNKS: Cell<u64> = const { Cell::new(0) };
        static TL_DICT_RANK_SORT_STRIPES: Cell<u64> = const { Cell::new(0) };
    }

    pub(crate) fn reset_tl() {
        TL_DICT_DIRECT_EVAL_CALLS.with(|c| c.set(0));
        TL_ROW_BY_ROW_EVAL_CALLS.with(|c| c.set(0));
        TL_DICT_DIRECT_REX_CALLS.with(|c| c.set(0));
        TL_DICT_DIRECT_FILLNULL_OPS.with(|c| c.set(0));
        TL_DICT_OVERLAY_GROUP_CHUNKS.with(|c| c.set(0));
        TL_DICT_RANK_SORT_STRIPES.with(|c| c.set(0));
    }

    #[inline]
    pub(crate) fn inc_dict_eval(n: u64) {
        GLOBAL_DICT_DIRECT_EVAL_CALLS.fetch_add(n, Ordering::Relaxed);
        TL_DICT_DIRECT_EVAL_CALLS.with(|c| c.set(c.get().saturating_add(n)));
    }

    #[inline]
    pub(crate) fn inc_row_eval(n: u64) {
        GLOBAL_ROW_BY_ROW_EVAL_CALLS.fetch_add(n, Ordering::Relaxed);
        TL_ROW_BY_ROW_EVAL_CALLS.with(|c| c.set(c.get().saturating_add(n)));
    }

    #[inline]
    pub(crate) fn inc_dict_rex(n: u64) {
        GLOBAL_DICT_DIRECT_REX_CALLS.fetch_add(n, Ordering::Relaxed);
        TL_DICT_DIRECT_REX_CALLS.with(|c| c.set(c.get().saturating_add(n)));
    }

    #[inline]
    pub(crate) fn inc_dict_fillnull(n: u64) {
        GLOBAL_DICT_DIRECT_FILLNULL_OPS.fetch_add(n, Ordering::Relaxed);
        TL_DICT_DIRECT_FILLNULL_OPS.with(|c| c.set(c.get().saturating_add(n)));
    }

    #[inline]
    pub(crate) fn inc_dict_overlay_group_chunk() {
        GLOBAL_DICT_OVERLAY_GROUP_CHUNKS.fetch_add(1, Ordering::Relaxed);
        TL_DICT_OVERLAY_GROUP_CHUNKS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[inline]
    pub(crate) fn inc_dict_rank_sort_stripe() {
        GLOBAL_DICT_RANK_SORT_STRIPES.fetch_add(1, Ordering::Relaxed);
        TL_DICT_RANK_SORT_STRIPES.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(crate) fn tl_dict_eval_calls() -> u64 {
        TL_DICT_DIRECT_EVAL_CALLS.with(Cell::get)
    }

    pub(crate) fn tl_row_eval_calls() -> u64 {
        TL_ROW_BY_ROW_EVAL_CALLS.with(Cell::get)
    }

    pub(crate) fn tl_dict_rex_calls() -> u64 {
        TL_DICT_DIRECT_REX_CALLS.with(Cell::get)
    }

    pub(crate) fn tl_dict_fillnull_ops() -> u64 {
        TL_DICT_DIRECT_FILLNULL_OPS.with(Cell::get)
    }

    pub(crate) fn tl_dict_overlay_group_chunks() -> u64 {
        TL_DICT_OVERLAY_GROUP_CHUNKS.with(Cell::get)
    }

    #[allow(dead_code)]
    pub(crate) fn tl_dict_rank_sort_stripes() -> u64 {
        TL_DICT_RANK_SORT_STRIPES.with(Cell::get)
    }
}

// ============================================================================
// Part 1: Pure Single-Field EvalExpr Analyzer
// ============================================================================

/// Pre-compiled dictionary-direct eligibility classification for a `PipeStage::Eval` expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DictEvalPlan {
    /// Pure deterministic expression referencing ZERO columns (e.g. `eval tag = "prod"`).
    /// Evaluates once per stripe (`O(1)`).
    Constant,
    /// Pure deterministic expression referencing exactly ONE unique column name (which may appear
    /// multiple times in the AST, e.g. `if(user.name == "root", upper(user.name), lower(user.name))`).
    SingleField(String),
    /// Ineligible for dictionary-direct evaluation (references `>= 2` distinct fields, invokes a
    /// non-deterministic/unknown function such as `now()`/`random()`, or exceeds max AST depth).
    Ineligible,
}

/// Explicit allowlist of pure, deterministic `EvalExpr` functions eligible for dictionary-direct
/// evaluation. Mirrors `npl::is_native_eval_function` strictly MINUS non-deterministic / clock /
/// row-order functions (`now`, `random`, etc.) so future stateful/non-deterministic functions
/// can NEVER silently be memoized across rows.
#[inline]
pub(crate) fn is_pure_dict_eval_function(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        // Control / null / boolean
        "if"
            | "iif"
            | "case"
            | "isnull"
            | "is_null"
            | "isnotnull"
            | "is_not_null"
            | "not"
            | "coalesce"
            | "nvl"
            | "nullif"
            | "in"
            | "null"
            | "true"
            | "false"
            // Type conversion & inspection
            | "tostring"
            | "to_string"
            | "tonumber"
            | "to_number"
            | "tofloat"
            | "to_float"
            | "tofloatorzero"
            | "tofloat64orzero"
            | "to_float_or_zero"
            | "tolong"
            | "toint"
            | "to_int"
            | "tointorzero"
            | "to_int_or_zero"
            | "toint64orzero"
            | "toint32orzero"
            | "to_int32_or_zero"
            | "typeof"
            | "type"
            // Math
            | "round"
            | "abs"
            | "floor"
            | "ceil"
            | "ceiling"
            | "min"
            | "least"
            | "max"
            | "greatest"
            | "sqrt"
            | "pow"
            | "power"
            | "log"
            | "ln"
            | "log10"
            // String & pattern
            | "concat"
            | "contains"
            | "icontains"
            | "startswith"
            | "starts_with"
            | "endswith"
            | "ends_with"
            | "like"
            | "match"
            | "regex_match"
            | "regexp_extract"
            | "replace"
            | "split"
            | "mvindex"
            | "mvcount"
            | "mvjoin"
            | "mvfind"
            | "lower"
            | "tolower"
            | "upper"
            | "toupper"
            | "len"
            | "length"
            | "trim"
            | "ltrim"
            | "rtrim"
            | "substr"
            | "substring"
            | "reverse"
            // Security, encoding, hashing, entropy & network
            | "sha256"
            | "md5"
            | "entropy"
            | "shannon_entropy"
            | "base64_encode"
            | "base64encode"
            | "base64_decode"
            | "base64decode"
            | "hex_decode"
            | "hexdecode"
            | "fromhex"
            | "extract_tld"
            | "extracttld"
            | "extract_domain"
            | "extractdomain"
            | "is_rfc1918"
            | "is_private_ip"
            | "isprivateip"
            | "is_public_ip"
            | "ispublicip"
            | "is_loopback"
            | "isloopback"
            | "ip_version"
            | "cidrmatch"
            | "cidr_match"
            | "defang"
            | "refang"
            | "urlencode"
            | "url_encode"
            | "urldecode"
            | "url_decode"
            // Deterministic time transforms ONLY (explicitly excludes `now`!)
            | "date_trunc"
            | "datetrunc"
            | "date_part"
            | "datepart"
            | "strftime"
            | "to_char"
            | "strptime"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleFieldWalk<'a> {
    NoneYet,
    One(&'a str),
    Ineligible,
}

fn walk_single_source_field<'a>(
    expr: &'a EvalExpr,
    state: &mut SingleFieldWalk<'a>,
    depth: usize,
) {
    if matches!(*state, SingleFieldWalk::Ineligible) {
        return;
    }
    if depth > EvalExpr::MAX_EVAL_DEPTH {
        *state = SingleFieldWalk::Ineligible;
        return;
    }
    let next = depth + 1;
    match expr {
        EvalExpr::Field(f) => match *state {
            SingleFieldWalk::NoneYet => *state = SingleFieldWalk::One(f.as_str()),
            SingleFieldWalk::One(prev) if prev == f.as_str() => {}
            _ => *state = SingleFieldWalk::Ineligible,
        },
        EvalExpr::StrLit(_) | EvalExpr::NumLit(_) | EvalExpr::BoolLit(_) => {}
        EvalExpr::Unary { expr, .. } => walk_single_source_field(expr, state, next),
        EvalExpr::Binary { left, right, .. } => {
            walk_single_source_field(left, state, next);
            walk_single_source_field(right, state, next);
        }
        EvalExpr::FuncCall { name, args } => {
            if !is_pure_dict_eval_function(name) {
                *state = SingleFieldWalk::Ineligible;
                return;
            }
            for a in args {
                walk_single_source_field(a, state, next);
                if matches!(*state, SingleFieldWalk::Ineligible) {
                    return;
                }
            }
        }
    }
}

/// If `expr` is pure/deterministic and references exactly ONE unique column name, returns
/// `Some(field_name)`. Returns `None` for constant expressions, multi-field expressions, or
/// expressions containing non-deterministic/unknown functions (`now()`, `random()`, etc.).
#[allow(dead_code)]
pub(crate) fn single_source_field(expr: &EvalExpr) -> Option<&str> {
    let mut state = SingleFieldWalk::NoneYet;
    walk_single_source_field(expr, &mut state, 0);
    match state {
        SingleFieldWalk::One(f) => Some(f),
        SingleFieldWalk::NoneYet | SingleFieldWalk::Ineligible => None,
    }
}

/// Full pre-compilation analysis for a `PipeStage::Eval` expression.
pub(crate) fn analyze_dict_eval_expr(expr: &EvalExpr) -> DictEvalPlan {
    let mut state = SingleFieldWalk::NoneYet;
    walk_single_source_field(expr, &mut state, 0);
    match state {
        SingleFieldWalk::NoneYet => DictEvalPlan::Constant,
        SingleFieldWalk::One(f) => DictEvalPlan::SingleField(f.to_string()),
        SingleFieldWalk::Ineligible => DictEvalPlan::Ineligible,
    }
}

/// Returns `true` when dictionary-direct evaluation saves real work over row-by-row evaluation:
/// `total_hits >= 2`, `dict_len <= MAX_DICT_DIRECT_LEN (2,048)`, and `dict_len * 2 <= total_hits`.
#[inline]
pub(crate) fn dict_direct_worthwhile(dict_len: usize, total_hits: usize) -> bool {
    total_hits >= 2
        && dict_len <= MAX_DICT_DIRECT_LEN
        && dict_len.saturating_mul(2) <= total_hits
}

// ============================================================================
// Part 2: Compact DictOverlayCol & Stripe-Scoped Dict Eval Cache
// ============================================================================

/// Collision-free provenance tag identifying the exact prefix stage & output sub-channel that
/// created a [`DictOverlayCol`] so downstream chaining never aliases code spaces (`P2-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DictOverlayOrigin {
    /// Single-output stage (`Eval`, `Rex` sed, `Rex` unnamed): `(op_idx)`.
    Single(u32),
    /// Named-capture `Rex` output: `(op_idx, capture_group_idx)`.
    RexNamed(u32, u32),
    /// `FillNull` per-field output: `(op_idx, field_sub_idx)`.
    FillNull(u32, u32),
}

/// Compact dictionary-encoded scratch column (`T3.2`): stores ONE [`TypedCell`] per unique
/// evaluated output entry (deduplicated / strictly bijective, shared zero-copy via `Arc` across
/// chunks of a stripe) and ONE `u16` code per chunk hit (`2 B/row`, ZERO per-row `String` cloning!).
#[derive(Debug, Clone)]
pub(crate) struct DictOverlayCol {
    /// Dense bijective table of deduplicated evaluated output cells indexed by `code as usize`.
    pub(crate) dict_vals: Arc<Vec<TypedCell>>,
    /// Chunk-slot-indexed `u16` code (`0..dict_vals.len()`, or [`DICT_OVERLAY_UNSET_CODE`]).
    pub(crate) codes: Arc<Vec<u16>>,
    /// Collision-free provenance tag identifying the stable code space for chaining.
    pub(crate) origin: DictOverlayOrigin,
}

impl DictOverlayCol {
    /// Look up the [`TypedCell`] for chunk `slot` without cloning.
    #[inline]
    pub(crate) fn get_cell(&self, slot: usize) -> Option<&TypedCell> {
        let code = *self.codes.get(slot)?;
        if code == DICT_OVERLAY_UNSET_CODE {
            Some(&NULL_TYPED_CELL)
        } else {
            self.dict_vals.get(code as usize)
        }
    }
}

/// Borrowed dictionary-backed input column for a dict-direct prefix stage.
pub(crate) enum DictEvalSource<'a> {
    /// Stripe-constant scalar value (e.g. `source_type` on single-source stripe, dropped column,
    /// or zero-field constant `EvalExpr`).
    Constant(&'a str),
    /// Base `ColumnValues::DictStrings` physical column (`O(1)` code lookup per stripe row).
    BaseDict {
        dict: &'a [String],
        codes: &'a [u16],
        presence: &'a PresenceBitmap,
        all_present: bool,
    },
    /// Upstream [`DictOverlayCol`] created by an earlier dict-direct stage in the same prefix
    /// (`O(1)` code lookup per chunk slot, enabling chained `eval dom=... | eval lc=lower(dom)`!).
    OverlayDict(&'a DictOverlayCol),
}

impl DictEvalSource<'_> {
    #[inline]
    fn source_tag(&self) -> DictSourceTag {
        match self {
            Self::Constant(_) => DictSourceTag::Constant,
            Self::BaseDict { .. } => DictSourceTag::BaseColumn,
            Self::OverlayDict(col) => DictSourceTag::OverlayOp(col.origin),
        }
    }

    #[inline]
    pub(crate) fn dict_len_for_gate(&self) -> usize {
        match self {
            Self::Constant(_) => 1,
            Self::BaseDict { dict, .. } => dict.len(),
            Self::OverlayDict(col) => col.dict_vals.len().max(1),
        }
    }

    #[inline]
    fn src_table_len(&self) -> usize {
        match self {
            Self::Constant(_) => 1,
            Self::BaseDict { dict, .. } => dict.len(),
            Self::OverlayDict(col) => col.dict_vals.len(),
        }
    }

    /// Resolve the source dictionary code for surviving row `(r, slot)`.
    /// Returns `None` when the row is absent/unset.
    #[inline]
    fn code_for_row(&self, r: usize, slot: usize) -> Option<usize> {
        match self {
            Self::Constant(_) => Some(0),
            Self::BaseDict {
                dict,
                codes,
                presence,
                all_present,
            } => {
                if (*all_present || presence.get(r)) && r < codes.len() {
                    let c = codes[r] as usize;
                    (c < dict.len()).then_some(c)
                } else {
                    None
                }
            }
            Self::OverlayDict(col) => {
                let c = *col.codes.get(slot)?;
                if c == DICT_OVERLAY_UNSET_CODE {
                    None
                } else {
                    let idx = c as usize;
                    (idx < col.dict_vals.len()).then_some(idx)
                }
            }
        }
    }

    /// Resolve the canonical scalar string fed to `EvalExpr` / `Rex` lookup closures for `src_code`,
    /// matching `SegmentStripeView::resolve_scalar` 1:1.
    #[inline]
    fn scalar_for_code(&self, src_code: usize) -> std::borrow::Cow<'_, str> {
        match self {
            Self::Constant(s) => std::borrow::Cow::Borrowed(*s),
            Self::BaseDict { dict, .. } => std::borrow::Cow::Borrowed(dict[src_code].as_str()),
            Self::OverlayDict(col) => typed_cell_to_eval_cow(&col.dict_vals[src_code]),
        }
    }

    /// Resolve the untyped [`TypedCell`] for `src_code` (used by `FillNull`).
    #[inline]
    fn typed_cell_for_code(&self, src_code: usize) -> TypedCell {
        match self {
            Self::Constant(s) => TypedCell::Str((*s).to_string()),
            Self::BaseDict { dict, .. } => TypedCell::Str(dict[src_code].clone()),
            Self::OverlayDict(col) => col.dict_vals[src_code].clone(),
        }
    }
}

/// Convert a [`TypedCell`] to the exact string returned by `SegmentStripeView::resolve_scalar`.
#[inline]
fn typed_cell_to_eval_cow(cell: &TypedCell) -> std::borrow::Cow<'_, str> {
    match cell {
        TypedCell::Str(s) => std::borrow::Cow::Borrowed(s.as_str()),
        TypedCell::Null | TypedCell::JsonNull | TypedCell::Absent => {
            std::borrow::Cow::Borrowed("")
        }
        other => std::borrow::Cow::Owned(json_value_to_canonical_string(&other.to_json_value())),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DictSourceTag {
    Constant,
    BaseColumn,
    OverlayOp(DictOverlayOrigin),
}

/// Compact hash-indexed deduplicator over `outputs[g]` guaranteeing strictly bijective
/// `out_code <-> TypedCell` mapping with ZERO `TypedCell` or `String` cloning (`P1-1`).
#[derive(Default)]
struct DictValDedup {
    first: HashMap<u64, u16>,
    overflow: Vec<(u64, u16)>,
}

impl DictValDedup {
    #[inline]
    fn hash_cell(cell: &TypedCell) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        cell.hash(&mut hasher);
        hasher.finish()
    }

    #[inline]
    fn find(&self, vals: &[TypedCell], cell: &TypedCell, hash: u64) -> Option<u16> {
        let &first_idx = self.first.get(&hash)?;
        if vals.get(first_idx as usize).is_some_and(|v| v == cell) {
            return Some(first_idx);
        }
        for &(oh, oidx) in &self.overflow {
            if oh == hash && vals.get(oidx as usize).is_some_and(|v| v == cell) {
                return Some(oidx);
            }
        }
        None
    }

    #[inline]
    fn insert(&mut self, hash: u64, idx: u16) {
        if self.first.contains_key(&hash) {
            self.overflow.push((hash, idx));
        } else {
            self.first.insert(hash, idx);
        }
    }
}

/// Intern `cell` into `(vals, dedup)`, reusing an existing `u16` code whenever an equal
/// [`TypedCell`] was already emitted (guaranteeing strict bijection for `OverlayDict16`).
/// Enforces `heap_budget.is_exceeded()`, `u16` code-space bounds (`< DICT_OVERLAY_UNSET_CODE`),
/// and `GEAR1_PRE_AGG_CHUNK_HARD_BYTES` uniformly across all dict-direct operators (`P1-1`, `P2-5`).
#[inline]
#[allow(clippy::too_many_arguments)]
fn intern_dedup_cell(
    vals: &mut Vec<TypedCell>,
    dedup: &mut DictValDedup,
    cell: TypedCell,
    heap_budget: &Gear1ByteBudget,
    charged_bytes: usize,
    overlay_charged: usize,
    pending_charge: &mut usize,
) -> Option<u16> {
    let hash = DictValDedup::hash_cell(&cell);
    if let Some(existing) = dedup.find(vals, &cell, hash) {
        return Some(existing);
    }
    let cell_bytes = typed_cell_heap_bytes(&cell)
        .saturating_add(std::mem::size_of::<TypedCell>())
        .saturating_add(24);
    let next_pending = pending_charge.saturating_add(cell_bytes);
    if heap_budget.is_exceeded()
        || vals.len() >= (DICT_OVERLAY_UNSET_CODE as usize)
        || charged_bytes
            .saturating_add(overlay_charged)
            .saturating_add(next_pending)
            > GEAR1_PRE_AGG_CHUNK_HARD_BYTES
    {
        return None;
    }
    *pending_charge = next_pending;
    let idx = vals.len() as u16;
    dedup.insert(hash, idx);
    vals.push(cell);
    Some(idx)
}

struct CachedDictOp {
    source_tag: DictSourceTag,
    /// Per-output `src_code (0..src_dict_len) -> dense output code` (`DICT_OVERLAY_UNSET_CODE` = unevaluated).
    src_to_out: Vec<Vec<u16>>,
    /// Per-output code for absent/unset rows (`DICT_OVERLAY_UNSET_CODE` = unevaluated).
    absent_out: Vec<u16>,
    /// Output value dictionaries (1 for `Eval`/`Rex-sed`/`Rex-unnamed`/`FillNull`, `N` for named `Rex`).
    /// Between chunks, all `Arc`s have `strong_count == 1`, so `Arc::make_mut` mutates in-place!
    outputs: Vec<Arc<Vec<TypedCell>>>,
    /// Per-output deduplication tables guaranteeing bijective `out_code <-> TypedCell` (`P1-1`).
    dedup: Vec<DictValDedup>,
    /// Whether this entry tracks per-source `EvalStringBudget` debits (`Eval`, `Rex` sed).
    track_budget: bool,
    /// Per-source-code `EvalStringBudget` debit (`usize::MAX` means zero out the row budget).
    /// Tracked per *source* code (not output code) so two inputs deduplicating to the same output
    /// cell with different string growth still debit exact per-row budgets (`P1-1`).
    spent_per_src: Vec<usize>,
    /// `EvalStringBudget` debit for absent/unset source rows.
    absent_spent: usize,
    /// True iff any evaluated source entry spent `> 0` budget bytes (O(1) fast skip of row-budget loop).
    any_budget_spent: bool,
    /// Cached `FillNull` replacement slots (string fill vs numeric fill).
    fill_str_out: u16,
    fill_num_out: u16,
}

impl CachedDictOp {
    fn new(
        source_tag: DictSourceTag,
        src_len: usize,
        num_outputs: usize,
        track_budget: bool,
    ) -> Self {
        let outputs = (0..num_outputs).map(|_| Arc::new(Vec::new())).collect();
        let src_to_out = (0..num_outputs)
            .map(|_| vec![DICT_OVERLAY_UNSET_CODE; src_len])
            .collect();
        let absent_out = vec![DICT_OVERLAY_UNSET_CODE; num_outputs];
        let dedup = (0..num_outputs).map(|_| DictValDedup::default()).collect();
        let spent_per_src = if track_budget {
            vec![0usize; src_len]
        } else {
            Vec::new()
        };
        Self {
            source_tag,
            src_to_out,
            absent_out,
            outputs,
            dedup,
            track_budget,
            spent_per_src,
            absent_spent: 0,
            any_budget_spent: false,
            fill_str_out: DICT_OVERLAY_UNSET_CODE,
            fill_num_out: DICT_OVERLAY_UNSET_CODE,
        }
    }

    fn estimated_overhead_bytes(&self) -> usize {
        let src_map_bytes = self
            .src_to_out
            .iter()
            .map(|v| v.len().saturating_mul(std::mem::size_of::<u16>()))
            .fold(0usize, usize::saturating_add);
        let spent_bytes = self
            .spent_per_src
            .len()
            .saturating_mul(std::mem::size_of::<usize>());
        let out_vec_bytes = self
            .outputs
            .len()
            .saturating_mul(std::mem::size_of::<Vec<TypedCell>>());
        src_map_bytes
            .saturating_add(spent_bytes)
            .saturating_add(out_vec_bytes)
    }
}

enum CachedOpSlot {
    Empty,
    Single(CachedDictOp),
    Multi(Vec<Option<CachedDictOp>>),
}

/// Stripe-scoped cache for dictionary-direct pre-agg `Eval`/`Rex`/`FillNull` execution (`T3.2`).
///
/// Created ONCE per stripe and dropped as soon as the stripe task finishes, releasing 100% of
/// its charged heap bytes back to [`Gear1ByteBudget`] via its [`Drop`] impl. Sharing this cache
/// across the `1,024`-row micro-chunks of an `8,192`-row stripe guarantees every unique dictionary
/// entry is evaluated **at most once per stripe** (`<= dict.len() + 1` evaluations total!).
pub(crate) struct StripeDictEvalCache<'b> {
    slots: Vec<CachedOpSlot>,
    heap_budget: &'b Gear1ByteBudget,
    charged_bytes: usize,
    #[cfg(test)]
    pub(crate) eval_calls: usize,
    #[cfg(test)]
    pub(crate) rex_calls: usize,
}

impl<'b> StripeDictEvalCache<'b> {
    pub(crate) fn new(num_ops: usize, heap_budget: &'b Gear1ByteBudget) -> Self {
        let mut slots = Vec::with_capacity(num_ops);
        for _ in 0..num_ops {
            slots.push(CachedOpSlot::Empty);
        }
        Self {
            slots,
            heap_budget,
            charged_bytes: 0,
            #[cfg(test)]
            eval_calls: 0,
            #[cfg(test)]
            rex_calls: 0,
        }
    }

    /// Total heap bytes currently charged by this stripe-local cache against `heap_budget`.
    #[inline]
    pub(crate) fn charged_bytes(&self) -> usize {
        self.charged_bytes
    }

    /// Charge `delta` bytes against BOTH `GEAR1_PRE_AGG_CHUNK_HARD_BYTES` (combined with the
    /// active chunk overlay's bytes) AND the shared [`Gear1ByteBudget`].
    #[inline]
    fn charge_delta(&mut self, delta: usize, overlay_charged: usize) -> bool {
        if self.heap_budget.is_exceeded() {
            return false;
        }
        if delta == 0 {
            return true;
        }
        let next_self = self.charged_bytes.saturating_add(delta);
        if next_self.saturating_add(overlay_charged) > GEAR1_PRE_AGG_CHUNK_HARD_BYTES {
            return false;
        }
        // Use atomic `try_charge` so failed charges NEVER mutate `used` (preventing any
        // over-release on `Drop` under concurrent worker contention).
        if !self.heap_budget.try_charge(delta) {
            return false;
        }
        self.charged_bytes = next_self;
        true
    }

    /// Borrow or initialize the [`CachedDictOp`] for `(op_idx, sub_idx)`.
    /// Returns `None` if memory charging fails (caller escalates cleanly to Gear-2).
    #[allow(clippy::too_many_arguments)]
    fn get_or_init_entry(
        &mut self,
        op_idx: usize,
        sub_idx: Option<usize>,
        source_tag: DictSourceTag,
        src_len: usize,
        num_outputs: usize,
        track_budget: bool,
        overlay_charged: usize,
    ) -> Option<&mut CachedDictOp> {
        if op_idx >= self.slots.len() {
            self.slots.resize_with(op_idx + 1, || CachedOpSlot::Empty);
        }
        let need_reset = match (&self.slots[op_idx], sub_idx) {
            (CachedOpSlot::Single(c), None) => {
                c.source_tag != source_tag
                    || c.outputs.len() != num_outputs
                    || c.track_budget != track_budget
            }
            (CachedOpSlot::Multi(v), Some(si)) => v
                .get(si)
                .and_then(|o| o.as_ref())
                .is_none_or(|c| {
                    c.source_tag != source_tag
                        || c.outputs.len() != num_outputs
                        || c.track_budget != track_budget
                }),
            _ => true,
        };
        if need_reset {
            let entry = CachedDictOp::new(source_tag, src_len, num_outputs, track_budget);
            let delta = entry.estimated_overhead_bytes();
            if !self.charge_delta(delta, overlay_charged) {
                return None;
            }
            match sub_idx {
                None => self.slots[op_idx] = CachedOpSlot::Single(entry),
                Some(si) => {
                    if !matches!(self.slots[op_idx], CachedOpSlot::Multi(_)) {
                        self.slots[op_idx] = CachedOpSlot::Multi(Vec::new());
                    }
                    if let CachedOpSlot::Multi(ref mut v) = self.slots[op_idx] {
                        if si >= v.len() {
                            v.resize_with(si + 1, || None);
                        }
                        v[si] = Some(entry);
                    }
                }
            }
        } else {
            let cur_len = match (&self.slots[op_idx], sub_idx) {
                (CachedOpSlot::Single(c), None) => c.src_to_out.first().map_or(0, Vec::len),
                (CachedOpSlot::Multi(v), Some(si)) => v[si]
                    .as_ref()
                    .and_then(|c| c.src_to_out.first())
                    .map_or(0, Vec::len),
                _ => 0,
            };
            if src_len > cur_len {
                let grow = src_len - cur_len;
                let delta = grow
                    .saturating_mul(num_outputs)
                    .saturating_mul(std::mem::size_of::<u16>())
                    .saturating_add(if track_budget {
                        grow.saturating_mul(std::mem::size_of::<usize>())
                    } else {
                        0
                    });
                if !self.charge_delta(delta, overlay_charged) {
                    return None;
                }
                match (&mut self.slots[op_idx], sub_idx) {
                    (CachedOpSlot::Single(c), None) => {
                        for m in &mut c.src_to_out {
                            m.resize(src_len, DICT_OVERLAY_UNSET_CODE);
                        }
                        if c.track_budget {
                            c.spent_per_src.resize(src_len, 0);
                        }
                    }
                    (CachedOpSlot::Multi(v), Some(si)) => {
                        if let Some(c) = v[si].as_mut() {
                            for m in &mut c.src_to_out {
                                m.resize(src_len, DICT_OVERLAY_UNSET_CODE);
                            }
                            if c.track_budget {
                                c.spent_per_src.resize(src_len, 0);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        match (&mut self.slots[op_idx], sub_idx) {
            (CachedOpSlot::Single(c), None) => Some(c),
            (CachedOpSlot::Multi(v), Some(si)) => v[si].as_mut(),
            _ => None,
        }
    }

    /// True if `(op_idx, sub_idx)` already has a matching cached dictionary table for this stripe
    /// (so tiny tail chunks still hit the cache in O(1) instead of falling back to row-by-row!).
    #[inline]
    pub(crate) fn has_cached(&self, op_idx: usize, sub_idx: Option<usize>, source: &DictEvalSource<'_>) -> bool {
        let tag = source.source_tag();
        match (self.slots.get(op_idx), sub_idx) {
            (Some(CachedOpSlot::Single(c)), None) => c.source_tag == tag,
            (Some(CachedOpSlot::Multi(v)), Some(si)) => {
                v.get(si).and_then(|o| o.as_ref()).is_some_and(|c| c.source_tag == tag)
            }
            _ => false,
        }
    }

    /// Evaluate a pure `<= 1`-field `EvalExpr` over `surviving` rows using dictionary-direct
    /// memoization with deduplicated (bijective) output codes and per-source budget tracking!
    ///
    /// Returns:
    /// - `Some(col)` with compact [`DictOverlayCol`] (debited against `row_budgets`),
    /// - `None` if memory exceeds `GEAR1_PRE_AGG_CHUNK_HARD_BYTES` or `heap_budget` (escalate!).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn eval_expr_chunk(
        &mut self,
        op_idx: usize,
        expr: &EvalExpr,
        source: &DictEvalSource<'_>,
        chunk_len: usize,
        surviving: &[(u32, u32)],
        row_budgets: &mut [EvalStringBudget],
        all_row_budgets_ge_expr_cap: &mut bool,
        all_row_budgets_unmodified: &mut bool,
        overlay_charged: usize,
    ) -> Option<DictOverlayCol> {
        let src_tag = source.source_tag();
        let src_len = source.src_table_len();
        let mut codes = vec![DICT_OVERLAY_UNSET_CODE; chunk_len];
        let mut pending_charge = 0usize;

        // First make sure the cache slot exists (charging its tiny index-table overhead).
        self.get_or_init_entry(op_idx, None, src_tag, src_len, 1, true, overlay_charged)?;

        let mut new_evals = 0u64;
        let dict_vals_arc: Arc<Vec<TypedCell>>;
        {
            let CachedOpSlot::Single(ref mut entry) = self.slots[op_idx] else {
                unreachable!()
            };
            let vals_mut = Arc::make_mut(&mut entry.outputs[0]);
            let dedup = &mut entry.dedup[0];
            let src_to_out = &mut entry.src_to_out[0];
            for &(r_u32, slot_u32) in surviving {
                let r = r_u32 as usize;
                let slot = slot_u32 as usize;
                let out_code = match source.code_for_row(r, slot) {
                    Some(sc) => {
                        let existing = src_to_out[sc];
                        if existing != DICT_OVERLAY_UNSET_CODE {
                            existing
                        } else {
                            let s = source.scalar_for_code(sc);
                            let mut b = EvalStringBudget::per_expr();
                            let val = expr.eval_to_json_value_with_budget(
                                &|_| s.as_ref().to_owned(),
                                &mut b,
                            );
                            new_evals += 1;
                            let spent = MAX_EVAL_STRING_GROWTH_BYTES.saturating_sub(b.remaining());
                            if spent > 0 {
                                entry.any_budget_spent = true;
                            }
                            let cell = owned_json_value_to_typed_cell(val);
                            let idx = intern_dedup_cell(
                                vals_mut,
                                dedup,
                                cell,
                                self.heap_budget,
                                self.charged_bytes,
                                overlay_charged,
                                &mut pending_charge,
                            )?;
                            entry.spent_per_src[sc] = spent;
                            src_to_out[sc] = idx;
                            idx
                        }
                    }
                    None => {
                        if entry.absent_out[0] != DICT_OVERLAY_UNSET_CODE {
                            entry.absent_out[0]
                        } else {
                            let mut b = EvalStringBudget::per_expr();
                            let val = expr.eval_to_json_value_with_budget(
                                &|_| String::new(),
                                &mut b,
                            );
                            new_evals += 1;
                            let spent = MAX_EVAL_STRING_GROWTH_BYTES.saturating_sub(b.remaining());
                            if spent > 0 {
                                entry.any_budget_spent = true;
                            }
                            let cell = owned_json_value_to_typed_cell(val);
                            let idx = intern_dedup_cell(
                                vals_mut,
                                dedup,
                                cell,
                                self.heap_budget,
                                self.charged_bytes,
                                overlay_charged,
                                &mut pending_charge,
                            )?;
                            entry.absent_spent = spent;
                            entry.absent_out[0] = idx;
                            idx
                        }
                    }
                };
                codes[slot] = out_code;
            }
            if entry.any_budget_spent {
                for &(r_u32, slot_u32) in surviving {
                    let r = r_u32 as usize;
                    let slot = slot_u32 as usize;
                    let spent = match source.code_for_row(r, slot) {
                        Some(sc) => entry.spent_per_src[sc],
                        None => entry.absent_spent,
                    };
                    if spent > 0 {
                        let rem = row_budgets[slot].remaining().saturating_sub(spent);
                        row_budgets[slot] = EvalStringBudget::with_limit(rem);
                        *all_row_budgets_unmodified = false;
                        if rem < MAX_EVAL_STRING_GROWTH_BYTES {
                            *all_row_budgets_ge_expr_cap = false;
                        }
                    }
                }
            }
            dict_vals_arc = Arc::clone(&entry.outputs[0]);
        }

        #[cfg(test)]
        if new_evals > 0 {
            self.eval_calls += new_evals as usize;
            test_counters::inc_dict_eval(new_evals);
        }
        #[cfg(not(test))]
        let _ = new_evals;

        if !self.charge_delta(pending_charge, overlay_charged) {
            return None;
        }
        Some(DictOverlayCol {
            dict_vals: dict_vals_arc,
            codes: Arc::new(codes),
            origin: DictOverlayOrigin::Single(u32::try_from(op_idx).unwrap_or(u32::MAX)),
        })
    }

    /// Evaluate `PipeStage::Rex` (`mode=sed`) over a dictionary-backed field (`O(|dict|)` regex
    /// runs instead of `O(hits)`). Preserves fail-closed `None -> TypedCell::Null` + zeroing
    /// `row_budgets[slot]` on budget overflow, with deduplicated output codes and per-source debit!
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn eval_rex_sed_chunk(
        &mut self,
        op_idx: usize,
        regex: &regex::Regex,
        replacement: &str,
        source: &DictEvalSource<'_>,
        chunk_len: usize,
        surviving: &[(u32, u32)],
        row_budgets: &mut [EvalStringBudget],
        all_row_budgets_ge_expr_cap: &mut bool,
        all_row_budgets_unmodified: &mut bool,
        overlay_charged: usize,
    ) -> Option<DictOverlayCol> {
        let src_tag = source.source_tag();
        let src_len = source.src_table_len();
        let mut codes = vec![DICT_OVERLAY_UNSET_CODE; chunk_len];
        let mut pending_charge = 0usize;

        self.get_or_init_entry(op_idx, None, src_tag, src_len, 1, true, overlay_charged)?;

        let mut new_calls = 0u64;
        let dict_vals_arc: Arc<Vec<TypedCell>>;
        {
            let CachedOpSlot::Single(ref mut entry) = self.slots[op_idx] else {
                unreachable!()
            };
            let vals_mut = Arc::make_mut(&mut entry.outputs[0]);
            let dedup = &mut entry.dedup[0];
            let src_to_out = &mut entry.src_to_out[0];
            for &(r_u32, slot_u32) in surviving {
                let r = r_u32 as usize;
                let slot = slot_u32 as usize;
                let out_code = match source.code_for_row(r, slot) {
                    Some(sc) => {
                        let existing = src_to_out[sc];
                        if existing != DICT_OVERLAY_UNSET_CODE {
                            existing
                        } else {
                            let s = source.scalar_for_code(sc);
                            let mut b = EvalStringBudget::per_expr();
                            new_calls += 1;
                            let (cell, spent) =
                                match bounded_rex_sed_replace(regex, s.as_ref(), replacement, &mut b)
                                {
                                    Some(replaced) => {
                                        let sp = MAX_EVAL_STRING_GROWTH_BYTES
                                            .saturating_sub(b.remaining());
                                        (TypedCell::Str(replaced), sp)
                                    }
                                    None => (TypedCell::Null, usize::MAX),
                                };
                            if spent > 0 {
                                entry.any_budget_spent = true;
                            }
                            let idx = intern_dedup_cell(
                                vals_mut,
                                dedup,
                                cell,
                                self.heap_budget,
                                self.charged_bytes,
                                overlay_charged,
                                &mut pending_charge,
                            )?;
                            entry.spent_per_src[sc] = spent;
                            src_to_out[sc] = idx;
                            idx
                        }
                    }
                    None => {
                        if entry.absent_out[0] != DICT_OVERLAY_UNSET_CODE {
                            entry.absent_out[0]
                        } else {
                            let mut b = EvalStringBudget::per_expr();
                            new_calls += 1;
                            let (cell, spent) =
                                match bounded_rex_sed_replace(regex, "", replacement, &mut b) {
                                    Some(replaced) => {
                                        let sp = MAX_EVAL_STRING_GROWTH_BYTES
                                            .saturating_sub(b.remaining());
                                        (TypedCell::Str(replaced), sp)
                                    }
                                    None => (TypedCell::Null, usize::MAX),
                                };
                            if spent > 0 {
                                entry.any_budget_spent = true;
                            }
                            let idx = intern_dedup_cell(
                                vals_mut,
                                dedup,
                                cell,
                                self.heap_budget,
                                self.charged_bytes,
                                overlay_charged,
                                &mut pending_charge,
                            )?;
                            entry.absent_spent = spent;
                            entry.absent_out[0] = idx;
                            idx
                        }
                    }
                };
                codes[slot] = out_code;
            }
            if entry.any_budget_spent {
                for &(r_u32, slot_u32) in surviving {
                    let r = r_u32 as usize;
                    let slot = slot_u32 as usize;
                    let spent = match source.code_for_row(r, slot) {
                        Some(sc) => entry.spent_per_src[sc],
                        None => entry.absent_spent,
                    };
                    if spent > 0 {
                        let rem = row_budgets[slot].remaining().saturating_sub(spent);
                        row_budgets[slot] = EvalStringBudget::with_limit(rem);
                        *all_row_budgets_unmodified = false;
                        if rem < MAX_EVAL_STRING_GROWTH_BYTES {
                            *all_row_budgets_ge_expr_cap = false;
                        }
                    }
                }
            }
            dict_vals_arc = Arc::clone(&entry.outputs[0]);
        }

        #[cfg(test)]
        if new_calls > 0 {
            self.rex_calls += new_calls as usize;
            test_counters::inc_dict_rex(new_calls);
        }
        #[cfg(not(test))]
        let _ = new_calls;

        if !self.charge_delta(pending_charge, overlay_charged) {
            return None;
        }
        Some(DictOverlayCol {
            dict_vals: dict_vals_arc,
            codes: Arc::new(codes),
            origin: DictOverlayOrigin::Single(u32::try_from(op_idx).unwrap_or(u32::MAX)),
        })
    }

    /// Evaluate unnamed `PipeStage::Rex` (`rex_matches`) over a dictionary-backed field.
    /// Caller must verify `all_row_budgets_unmodified` (`budget.remaining() == MAX_EVAL_ROW_GROWTH_BYTES`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn eval_rex_unnamed_chunk(
        &mut self,
        op_idx: usize,
        regex: &regex::Regex,
        max_match: usize,
        source: &DictEvalSource<'_>,
        chunk_len: usize,
        surviving: &[(u32, u32)],
        overlay_charged: usize,
    ) -> Option<DictOverlayCol> {
        let src_tag = source.source_tag();
        let src_len = source.src_table_len();
        let mut codes = vec![DICT_OVERLAY_UNSET_CODE; chunk_len];
        let mut pending_charge = 0usize;

        self.get_or_init_entry(op_idx, None, src_tag, src_len, 1, false, overlay_charged)?;

        let mut new_calls = 0u64;
        let dict_vals_arc: Arc<Vec<TypedCell>>;
        {
            let CachedOpSlot::Single(ref mut entry) = self.slots[op_idx] else {
                unreachable!()
            };
            let vals_mut = Arc::make_mut(&mut entry.outputs[0]);
            let dedup = &mut entry.dedup[0];
            let src_to_out = &mut entry.src_to_out[0];
            for &(r_u32, slot_u32) in surviving {
                let r = r_u32 as usize;
                let slot = slot_u32 as usize;
                let out_code = match source.code_for_row(r, slot) {
                    Some(sc) => {
                        let existing = src_to_out[sc];
                        if existing != DICT_OVERLAY_UNSET_CODE {
                            existing
                        } else {
                            let s = source.scalar_for_code(sc);
                            let mut b = EvalStringBudget::with_limit(MAX_EVAL_ROW_GROWTH_BYTES);
                            new_calls += 1;
                            let cell = eval_rex_unnamed_cell(regex, s.as_ref(), max_match, &mut b);
                            let idx = intern_dedup_cell(
                                vals_mut,
                                dedup,
                                cell,
                                self.heap_budget,
                                self.charged_bytes,
                                overlay_charged,
                                &mut pending_charge,
                            )?;
                            src_to_out[sc] = idx;
                            idx
                        }
                    }
                    None => {
                        if entry.absent_out[0] != DICT_OVERLAY_UNSET_CODE {
                            entry.absent_out[0]
                        } else {
                            let mut b = EvalStringBudget::with_limit(MAX_EVAL_ROW_GROWTH_BYTES);
                            new_calls += 1;
                            let cell = eval_rex_unnamed_cell(regex, "", max_match, &mut b);
                            let idx = intern_dedup_cell(
                                vals_mut,
                                dedup,
                                cell,
                                self.heap_budget,
                                self.charged_bytes,
                                overlay_charged,
                                &mut pending_charge,
                            )?;
                            entry.absent_out[0] = idx;
                            idx
                        }
                    }
                };
                codes[slot] = out_code;
            }
            dict_vals_arc = Arc::clone(&entry.outputs[0]);
        }

        #[cfg(test)]
        if new_calls > 0 {
            self.rex_calls += new_calls as usize;
            test_counters::inc_dict_rex(new_calls);
        }
        #[cfg(not(test))]
        let _ = new_calls;

        if !self.charge_delta(pending_charge, overlay_charged) {
            return None;
        }
        Some(DictOverlayCol {
            dict_vals: dict_vals_arc,
            codes: Arc::new(codes),
            origin: DictOverlayOrigin::Single(u32::try_from(op_idx).unwrap_or(u32::MAX)),
        })
    }

    /// Evaluate named-capture `PipeStage::Rex` over a dictionary-backed field (`O(|dict|)` regex
    /// executions producing bijective per-capture-group [`DictOverlayCol`]s!).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn eval_rex_named_chunk(
        &mut self,
        op_idx: usize,
        regex: &regex::Regex,
        capture_names: &[String],
        max_match: usize,
        source: &DictEvalSource<'_>,
        chunk_len: usize,
        surviving: &[(u32, u32)],
        overlay_charged: usize,
    ) -> Option<Vec<DictOverlayCol>> {
        let num_caps = capture_names.len();
        if num_caps == 0 {
            return Some(Vec::new());
        }
        let src_tag = source.source_tag();
        let src_len = source.src_table_len();
        let mut group_codes: Vec<Vec<u16>> = (0..num_caps)
            .map(|_| vec![DICT_OVERLAY_UNSET_CODE; chunk_len])
            .collect();
        let mut pending_charge = 0usize;

        self.get_or_init_entry(
            op_idx,
            None,
            src_tag,
            src_len,
            num_caps,
            false,
            overlay_charged,
        )?;

        let mut new_calls = 0u64;
        let out_arcs: Vec<Arc<Vec<TypedCell>>>;
        {
            let CachedOpSlot::Single(ref mut entry) = self.slots[op_idx] else {
                unreachable!()
            };
            let mut tmp_codes = vec![DICT_OVERLAY_UNSET_CODE; num_caps];
            for &(r_u32, slot_u32) in surviving {
                let r = r_u32 as usize;
                let slot = slot_u32 as usize;
                match source.code_for_row(r, slot) {
                    Some(sc) => {
                        if entry.src_to_out[0][sc] == DICT_OVERLAY_UNSET_CODE {
                            let s = source.scalar_for_code(sc);
                            let mut b = EvalStringBudget::with_limit(MAX_EVAL_ROW_GROWTH_BYTES);
                            new_calls += 1;
                            let extracted = eval_rex_named_cells(
                                regex,
                                capture_names,
                                s.as_ref(),
                                max_match,
                                &mut b,
                            );
                            for (g_i, cell) in extracted.into_iter().enumerate() {
                                let vals_mut = Arc::make_mut(&mut entry.outputs[g_i]);
                                let idx = intern_dedup_cell(
                                    vals_mut,
                                    &mut entry.dedup[g_i],
                                    cell,
                                    self.heap_budget,
                                    self.charged_bytes,
                                    overlay_charged,
                                    &mut pending_charge,
                                )?;
                                tmp_codes[g_i] = idx;
                            }
                            for (g_i, &idx) in tmp_codes.iter().enumerate() {
                                entry.src_to_out[g_i][sc] = idx;
                            }
                        }
                        for g_i in 0..num_caps {
                            group_codes[g_i][slot] = entry.src_to_out[g_i][sc];
                        }
                    }
                    None => {
                        if entry.absent_out[0] == DICT_OVERLAY_UNSET_CODE {
                            let mut b = EvalStringBudget::with_limit(MAX_EVAL_ROW_GROWTH_BYTES);
                            new_calls += 1;
                            let extracted = eval_rex_named_cells(
                                regex,
                                capture_names,
                                "",
                                max_match,
                                &mut b,
                            );
                            for (g_i, cell) in extracted.into_iter().enumerate() {
                                let vals_mut = Arc::make_mut(&mut entry.outputs[g_i]);
                                let idx = intern_dedup_cell(
                                    vals_mut,
                                    &mut entry.dedup[g_i],
                                    cell,
                                    self.heap_budget,
                                    self.charged_bytes,
                                    overlay_charged,
                                    &mut pending_charge,
                                )?;
                                tmp_codes[g_i] = idx;
                            }
                            for (g_i, &idx) in tmp_codes.iter().enumerate() {
                                entry.absent_out[g_i] = idx;
                            }
                        }
                        for g_i in 0..num_caps {
                            group_codes[g_i][slot] = entry.absent_out[g_i];
                        }
                    }
                }
            }
            out_arcs = entry.outputs.iter().map(Arc::clone).collect();
        }

        #[cfg(test)]
        if new_calls > 0 {
            self.rex_calls += new_calls as usize;
            test_counters::inc_dict_rex(new_calls);
        }
        #[cfg(not(test))]
        let _ = new_calls;

        if !self.charge_delta(pending_charge, overlay_charged) {
            return None;
        }
        let op_u32 = u32::try_from(op_idx).unwrap_or(u32::MAX);
        Some(
            out_arcs
                .into_iter()
                .zip(group_codes)
                .enumerate()
                .map(|(g_i, (dict_vals, codes))| DictOverlayCol {
                    dict_vals,
                    codes: Arc::new(codes),
                    origin: DictOverlayOrigin::RexNamed(
                        op_u32,
                        u32::try_from(g_i).unwrap_or(u32::MAX),
                    ),
                })
                .collect(),
        )
    }

    /// Evaluate `PipeStage::FillNull` for one dictionary-backed field (`O(|dict|)` string copies
    /// instead of `O(hits)`), never using `num_fill` on physical `BaseDict` / non-numeric columns
    /// and inspecting the full cached dictionary on `OverlayDict` to avoid chunk/Pass-2 splits!
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn eval_fillnull_chunk(
        &mut self,
        op_idx: usize,
        field_sub_idx: usize,
        value: &str,
        num_fill: Option<&TypedCell>,
        force_str_fill: bool,
        source: &DictEvalSource<'_>,
        chunk_len: usize,
        surviving: &[(u32, u32)],
        overlay_charged: usize,
    ) -> Option<DictOverlayCol> {
        let src_tag = source.source_tag();
        let src_len = source.src_table_len();
        let mut codes = vec![DICT_OVERLAY_UNSET_CODE; chunk_len];
        let mut pending_charge = 0usize;

        // `P1-3`: Physical `BaseDict` (`Utf8`) columns ALWAYS fill as strings (matching
        // `execute_gear1_scan` & Gear-2 DuckDB), even if the active chunk or Pass-2 winning subset
        // is 100% absent. For `OverlayDict(col)`, inspect the entire cached stripe dictionary
        // (including `TypedCell::Str("")` from string-producing evals) in addition to `surviving`.
        let use_num_fill = if num_fill.is_some() && !force_str_fill {
            match source {
                DictEvalSource::BaseDict { .. } => false,
                DictEvalSource::Constant(s) => s.is_empty(),
                DictEvalSource::OverlayDict(col) => !col.dict_vals.iter().any(|c| {
                    matches!(
                        c,
                        TypedCell::Str(_)
                            | TypedCell::Bool(_)
                            | TypedCell::StrList(_)
                            | TypedCell::JsonArray(_)
                    )
                }),
            }
        } else {
            false
        };

        self.get_or_init_entry(
            op_idx,
            Some(field_sub_idx),
            src_tag,
            src_len,
            1,
            false,
            overlay_charged,
        )?;

        let dict_vals_arc: Arc<Vec<TypedCell>>;
        {
            let CachedOpSlot::Multi(ref mut vec) = self.slots[op_idx] else {
                unreachable!()
            };
            let entry = vec[field_sub_idx].as_mut().unwrap();
            let vals_mut = Arc::make_mut(&mut entry.outputs[0]);
            let dedup = &mut entry.dedup[0];
            let src_to_out = &mut entry.src_to_out[0];

            let get_fill_code = |vals_mut: &mut Vec<TypedCell>,
                                 dedup: &mut DictValDedup,
                                 fill_str_out: &mut u16,
                                 fill_num_out: &mut u16,
                                 pending_charge: &mut usize|
             -> Option<u16> {
                let slot_ref = if use_num_fill {
                    fill_num_out
                } else {
                    fill_str_out
                };
                if *slot_ref != DICT_OVERLAY_UNSET_CODE {
                    return Some(*slot_ref);
                }
                let cell = if use_num_fill {
                    num_fill
                        .cloned()
                        .unwrap_or_else(|| TypedCell::Str(value.to_string()))
                } else {
                    TypedCell::Str(value.to_string())
                };
                let idx = intern_dedup_cell(
                    vals_mut,
                    dedup,
                    cell,
                    self.heap_budget,
                    self.charged_bytes,
                    overlay_charged,
                    pending_charge,
                )?;
                *slot_ref = idx;
                Some(idx)
            };

            for &(r_u32, slot_u32) in surviving {
                let r = r_u32 as usize;
                let slot = slot_u32 as usize;
                let out_code = match source.code_for_row(r, slot) {
                    Some(sc) => {
                        let is_empty_or_null = match source {
                            DictEvalSource::Constant(s) => s.is_empty(),
                            DictEvalSource::BaseDict { dict, .. } => dict[sc].is_empty(),
                            DictEvalSource::OverlayDict(col) => {
                                col.dict_vals[sc].is_null_or_empty_str()
                            }
                        };
                        if is_empty_or_null {
                            get_fill_code(
                                vals_mut,
                                dedup,
                                &mut entry.fill_str_out,
                                &mut entry.fill_num_out,
                                &mut pending_charge,
                            )?
                        } else {
                            let existing = src_to_out[sc];
                            if existing != DICT_OVERLAY_UNSET_CODE {
                                existing
                            } else {
                                let cell = source.typed_cell_for_code(sc);
                                let idx = intern_dedup_cell(
                                    vals_mut,
                                    dedup,
                                    cell,
                                    self.heap_budget,
                                    self.charged_bytes,
                                    overlay_charged,
                                    &mut pending_charge,
                                )?;
                                src_to_out[sc] = idx;
                                idx
                            }
                        }
                    }
                    None => get_fill_code(
                        vals_mut,
                        dedup,
                        &mut entry.fill_str_out,
                        &mut entry.fill_num_out,
                        &mut pending_charge,
                    )?,
                };
                codes[slot] = out_code;
            }
            dict_vals_arc = Arc::clone(&entry.outputs[0]);
        }

        #[cfg(test)]
        test_counters::inc_dict_fillnull(1);

        if !self.charge_delta(pending_charge, overlay_charged) {
            return None;
        }
        Some(DictOverlayCol {
            dict_vals: dict_vals_arc,
            codes: Arc::new(codes),
            origin: DictOverlayOrigin::FillNull(
                u32::try_from(op_idx).unwrap_or(u32::MAX),
                u32::try_from(field_sub_idx).unwrap_or(u32::MAX),
            ),
        })
    }
}

impl Drop for StripeDictEvalCache<'_> {
    fn drop(&mut self) {
        if self.charged_bytes > 0 {
            self.heap_budget.release(self.charged_bytes);
            self.charged_bytes = 0;
        }
    }
}

// ============================================================================
// Part 3: u16 Dictionary Rank-Map & Bounded Top-K Heaps for Sort+Head
// ============================================================================

/// Order-preserving `u16` rank table built ONCE per stripe (`O(|dict| log |dict|)`, 0 `String`
/// clones!) so Top-K selection compares rows by `u16` rank instead of resolving & cloning
/// `TypedCell::Str` per row!
///
/// Invariant: for any two rows `a, b`, `rank(a).cmp(&rank(b))` is **100% identical** to
/// `TypedCell::cmp_sort(cell(a), cell(b), descending)` — smaller rank ALWAYS comes earlier
/// (is better) in target output order, equal values ALWAYS share the exact same rank, and
/// `Null`/absent placement matches `TypedCell::resolve_from_view` + `TypedCell::cmp_sort` 1:1!
#[derive(Debug, Clone)]
pub(crate) struct DictRankMap {
    ranks: Vec<u16>,
    absent_rank: u16,
}

impl DictRankMap {
    /// Build an exact `u16` rank map for a `ColumnValues::DictStrings` (`DataType::Utf8`) column.
    ///
    /// Note: in Gear-1 `TypedCell::resolve_from_view`, an absent `Utf8` row resolves to
    /// `TypedCell::Str("")` (NOT `TypedCell::Null`), which sorts FIRST in ASC (`"" < any non-empty`)
    /// and LAST in DESC, and ties identically with any present `""` entry in `dict`!
    pub(crate) fn from_dict_strings(dict: &[String], descending: bool) -> Option<Self> {
        if dict.len() > MAX_RANK_MAP_DICT_LEN {
            return None;
        }
        if dict.is_empty() {
            return Some(Self {
                ranks: Vec::new(),
                absent_rank: 0,
            });
        }
        let mut order: Vec<u16> = (0..dict.len() as u16).collect();
        order.sort_unstable_by(|&a, &b| {
            let ord = dict[a as usize].as_str().cmp(dict[b as usize].as_str());
            if descending {
                ord.reverse()
            } else {
                ord
            }
        });

        let mut ranks = vec![0u16; dict.len()];
        let absent_rank: u16;
        if !descending {
            // In ASC order, `""` is the absolute minimum `&str` (rank 0).
            let has_empty = dict[order[0] as usize].is_empty();
            absent_rank = 0;
            let mut cur_rank: u16 = if has_empty { 0 } else { 1 };
            for (pos, &idx) in order.iter().enumerate() {
                if pos > 0 && dict[idx as usize] != dict[order[pos - 1] as usize] {
                    cur_rank += 1;
                }
                ranks[idx as usize] = cur_rank;
            }
        } else {
            // In DESC order, `""` is the absolute maximum (worst) `&str`.
            let mut cur_rank: u16 = 0;
            for (pos, &idx) in order.iter().enumerate() {
                if pos > 0 && dict[idx as usize] != dict[order[pos - 1] as usize] {
                    cur_rank += 1;
                }
                ranks[idx as usize] = cur_rank;
            }
            let has_empty = dict[*order.last().unwrap() as usize].is_empty();
            absent_rank = if has_empty { cur_rank } else { cur_rank + 1 };
        }
        Some(Self { ranks, absent_rank })
    }

    /// Build an exact `u16` rank map for a [`DictOverlayCol`]'s `&[TypedCell]` dictionary.
    ///
    /// Preserves `NULLS LAST` (even on `descending == true`) matching `TypedCell::cmp_sort` 1:1.
    /// Returns `None` if `dict_vals` mixes incompatible non-null value families (e.g. `I64` and
    /// `Str`, where fallback string comparison could break strict weak ordering).
    pub(crate) fn from_typed_cells(dict_vals: &[TypedCell], descending: bool) -> Option<Self> {
        if dict_vals.len() > MAX_RANK_MAP_DICT_LEN {
            return None;
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Family {
            Str,
            Num,
            Bool,
            StrList,
            JsonArray,
        }
        let mut family: Option<Family> = None;
        for c in dict_vals {
            if c.is_null() {
                continue;
            }
            let f = match c {
                TypedCell::Str(_) => Family::Str,
                TypedCell::I64(_) | TypedCell::U64(_) | TypedCell::F64(_) => Family::Num,
                TypedCell::Bool(_) => Family::Bool,
                TypedCell::StrList(_) => Family::StrList,
                TypedCell::JsonArray(_) => Family::JsonArray,
                TypedCell::Null | TypedCell::JsonNull | TypedCell::Absent => continue,
            };
            match family {
                None => family = Some(f),
                Some(prev) if prev == f => {}
                Some(_) => return None,
            }
        }
        if dict_vals.is_empty() {
            return Some(Self {
                ranks: Vec::new(),
                absent_rank: 0,
            });
        }
        let mut order: Vec<u16> = (0..dict_vals.len() as u16).collect();
        order.sort_unstable_by(|&a, &b| {
            dict_vals[a as usize].cmp_sort(&dict_vals[b as usize], descending)
        });
        let mut ranks = vec![0u16; dict_vals.len()];
        let mut cur_rank: u16 = 0;
        for (pos, &idx) in order.iter().enumerate() {
            if pos > 0
                && dict_vals[idx as usize].cmp_sort(&dict_vals[order[pos - 1] as usize], descending)
                    != CmpOrdering::Equal
            {
                cur_rank += 1;
            }
            ranks[idx as usize] = cur_rank;
        }
        // `DICT_OVERLAY_UNSET_CODE` maps to `TypedCell::Null` (NULLS LAST in both ASC and DESC).
        let last_is_null = dict_vals[*order.last().unwrap() as usize].is_null();
        let absent_rank = if last_is_null { cur_rank } else { cur_rank + 1 };
        Some(Self { ranks, absent_rank })
    }

    /// Look up the `u16` sort rank for stripe row `r` on a `DictStrings` column (`0` allocs!).
    #[inline]
    pub(crate) fn rank_at(
        &self,
        codes: &[u16],
        presence: &PresenceBitmap,
        all_present: bool,
        r: usize,
    ) -> u16 {
        if (all_present || presence.get(r)) && r < codes.len() {
            let code = codes[r] as usize;
            if code < self.ranks.len() {
                return self.ranks[code];
            }
        }
        self.absent_rank
    }

    /// Look up the `u16` sort rank for a [`DictOverlayCol`] code (`0` allocs!).
    #[inline]
    pub(crate) fn rank_for_overlay_code(&self, code: u16) -> u16 {
        if code == DICT_OVERLAY_UNSET_CODE {
            return self.absent_rank;
        }
        let idx = code as usize;
        if idx < self.ranks.len() {
            self.ranks[idx]
        } else {
            self.absent_rank
        }
    }

    #[inline]
    #[cfg(test)]
    pub(crate) fn absent_rank(&self) -> u16 {
        self.absent_rank
    }
}

/// Compact 8-byte `Copy` entry for single-key dictionary-ranked Top-K selection (`T3.2`).
/// Derived `Ord` orders `(rank, row_idx)` ascending so a `BinaryHeap<RankedRow>` keeps the
/// WORST row (largest rank, then largest `row_idx`) at `heap.peek()`!
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RankedRow {
    pub(crate) rank: u16,
    pub(crate) row_idx: u32,
}

/// Compact 8-byte `Copy` entry for 2-key all-dictionary-ranked Top-K selection (`T3.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RankedRow2 {
    pub(crate) rank0: u16,
    pub(crate) rank1: u16,
    pub(crate) row_idx: u32,
}

/// Bounded binary max-heap supporting a custom comparator closure (`cmp(&a, &b)` in target sort
/// order where `Less` = better / comes earlier, `Greater` = worse / sits at root).
///
/// Enables zero-`String`-clone multi-key stripe Top-K selection where key 0 and/or secondary keys
/// are [`DictRankMap`]s and secondary keys are resolved lazily ONLY on primary-key ties!
pub(crate) struct BoundedCustomMaxHeap<T> {
    data: Vec<T>,
    cap: usize,
}

impl<T> BoundedCustomMaxHeap<T> {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            data: Vec::with_capacity(cap),
            cap,
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    #[inline]
    pub(crate) fn is_full(&self) -> bool {
        self.data.len() >= self.cap
    }

    #[inline]
    pub(crate) fn peek(&self) -> Option<&T> {
        self.data.first()
    }

    /// Push `item` into the bounded Top-K heap using `cmp` (`Less` = better, `Greater` = worse).
    #[inline]
    pub(crate) fn push_with<F>(&mut self, item: T, cmp: &F)
    where
        F: Fn(&T, &T) -> CmpOrdering,
    {
        if self.cap == 0 {
            return;
        }
        if self.data.len() < self.cap {
            let idx = self.data.len();
            self.data.push(item);
            self.sift_up(idx, cmp);
        } else if cmp(&item, &self.data[0]) == CmpOrdering::Less {
            self.data[0] = item;
            self.sift_down(0, cmp);
        }
    }

    /// Replace the root (when caller already proved `item < peek()`) and restore heap order.
    #[inline]
    pub(crate) fn replace_root<F>(&mut self, item: T, cmp: &F)
    where
        F: Fn(&T, &T) -> CmpOrdering,
    {
        debug_assert!(!self.data.is_empty());
        self.data[0] = item;
        self.sift_down(0, cmp);
    }

    #[inline]
    pub(crate) fn into_vec(self) -> Vec<T> {
        self.data
    }

    #[inline]
    fn sift_up<F>(&mut self, mut idx: usize, cmp: &F)
    where
        F: Fn(&T, &T) -> CmpOrdering,
    {
        while idx > 0 {
            let parent = (idx - 1) >> 1;
            if cmp(&self.data[idx], &self.data[parent]) == CmpOrdering::Greater {
                self.data.swap(idx, parent);
                idx = parent;
            } else {
                break;
            }
        }
    }

    #[inline]
    fn sift_down<F>(&mut self, mut idx: usize, cmp: &F)
    where
        F: Fn(&T, &T) -> CmpOrdering,
    {
        let len = self.data.len();
        loop {
            let left = (idx << 1) + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let mut largest = left;
            if right < len && cmp(&self.data[right], &self.data[left]) == CmpOrdering::Greater {
                largest = right;
            }
            if cmp(&self.data[largest], &self.data[idx]) == CmpOrdering::Greater {
                self.data.swap(idx, largest);
                idx = largest;
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::npl::{BinOp, UnaryOp};

    #[test]
    fn single_source_field_analyzer_accepts_pure_single_and_rejects_multi_or_impure() {
        // Pure single-field nested composition: lower(extract_domain(url.hostname))
        let nested = EvalExpr::FuncCall {
            name: "lower".into(),
            args: vec![EvalExpr::FuncCall {
                name: "extract_domain".into(),
                args: vec![EvalExpr::Field("http_request.url.hostname".into())],
            }],
        };
        assert_eq!(
            single_source_field(&nested),
            Some("http_request.url.hostname")
        );
        assert_eq!(
            analyze_dict_eval_expr(&nested),
            DictEvalPlan::SingleField("http_request.url.hostname".into())
        );

        // Same field referenced multiple times in `if(user == "root", upper(user), lower(user))`
        let repeated = EvalExpr::FuncCall {
            name: "if".into(),
            args: vec![
                EvalExpr::Binary {
                    op: BinOp::Eq,
                    left: Box::new(EvalExpr::Field("user.name".into())),
                    right: Box::new(EvalExpr::StrLit("root".into())),
                },
                EvalExpr::FuncCall {
                    name: "upper".into(),
                    args: vec![EvalExpr::Field("user.name".into())],
                },
                EvalExpr::FuncCall {
                    name: "lower".into(),
                    args: vec![EvalExpr::Field("user.name".into())],
                },
            ],
        };
        assert_eq!(single_source_field(&repeated), Some("user.name"));

        // Constant expression (0 fields)
        let const_expr = EvalExpr::FuncCall {
            name: "sha256".into(),
            args: vec![EvalExpr::StrLit("hello".into())],
        };
        assert_eq!(single_source_field(&const_expr), None);
        assert_eq!(analyze_dict_eval_expr(&const_expr), DictEvalPlan::Constant);

        // Multi-field expression -> Ineligible
        let multi = EvalExpr::Binary {
            op: BinOp::Concat,
            left: Box::new(EvalExpr::Field("user.name".into())),
            right: Box::new(EvalExpr::Field("device.hostname".into())),
        };
        assert_eq!(single_source_field(&multi), None);
        assert_eq!(analyze_dict_eval_expr(&multi), DictEvalPlan::Ineligible);

        // Non-deterministic `now()` -> Ineligible (even when combined with 1 field!)
        let impure_now = EvalExpr::Binary {
            op: BinOp::Concat,
            left: Box::new(EvalExpr::Field("user.name".into())),
            right: Box::new(EvalExpr::FuncCall {
                name: "now".into(),
                args: vec![],
            }),
        };
        assert_eq!(single_source_field(&impure_now), None);
        assert_eq!(analyze_dict_eval_expr(&impure_now), DictEvalPlan::Ineligible);

        // Unknown / `random()` -> Ineligible
        let impure_rand = EvalExpr::FuncCall {
            name: "random".into(),
            args: vec![EvalExpr::Field("user.name".into())],
        };
        assert_eq!(single_source_field(&impure_rand), None);
        assert_eq!(
            analyze_dict_eval_expr(&impure_rand),
            DictEvalPlan::Ineligible
        );

        // Unary + pure network predicate: !is_private_ip(src_endpoint.ip)
        let unary_pure = EvalExpr::Unary {
            op: UnaryOp::Not,
            expr: Box::new(EvalExpr::FuncCall {
                name: "is_private_ip".into(),
                args: vec![EvalExpr::Field("src_endpoint.ip".into())],
            }),
        };
        assert_eq!(single_source_field(&unary_pure), Some("src_endpoint.ip"));

        // Worthwhile gate check
        assert!(!dict_direct_worthwhile(10, 1));
        assert!(!dict_direct_worthwhile(500, 500));
        assert!(!dict_direct_worthwhile(2_049, 8_192));
        assert!(dict_direct_worthwhile(20, 8_192));
        assert!(dict_direct_worthwhile(2_048, 4_096));
    }

    #[test]
    fn dict_rank_map_strings_matches_typed_cell_cmp_sort_1_to_1() {
        // Includes empty string, mixed case, duplicates, ASCII punctuation, and UTF-8.
        let dict_with_empty: Vec<String> = vec![
            "zebra".into(),
            "".into(),
            "apple".into(),
            "Apple".into(),
            "apple".into(), // duplicate!
            "éclair".into(),
            "001".into(),
        ];
        let dict_without_empty: Vec<String> = vec![
            "zebra".into(),
            "apple".into(),
            "Apple".into(),
            "001".into(),
        ];

        for dict in [&dict_with_empty, &dict_without_empty] {
            for descending in [false, true] {
                let rm = DictRankMap::from_dict_strings(dict, descending).unwrap();
                // Build representative cells: each dict entry + absent (`""`).
                let mut cells: Vec<TypedCell> = dict.iter().cloned().map(TypedCell::Str).collect();
                cells.push(TypedCell::Str(String::new())); // absent row representation!
                let ranks: Vec<u16> = (0..dict.len())
                    .map(|i| rm.ranks[i])
                    .chain(std::iter::once(rm.absent_rank()))
                    .collect();

                for i in 0..cells.len() {
                    for j in 0..cells.len() {
                        assert_eq!(
                            ranks[i].cmp(&ranks[j]),
                            cells[i].cmp_sort(&cells[j], descending),
                            "mismatch for ({:?}, {:?}) descending={descending}",
                            cells[i],
                            cells[j]
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn dict_rank_map_typed_cells_preserves_nulls_last_and_rejects_mixed_families() {
        let cells = vec![
            TypedCell::Str("zeta".into()),
            TypedCell::JsonNull,
            TypedCell::Str(String::new()),
            TypedCell::Str("alpha".into()),
            TypedCell::Null,
            TypedCell::Str("alpha".into()),
        ];
        for descending in [false, true] {
            let rm = DictRankMap::from_typed_cells(&cells, descending).unwrap();
            // Compare all pairs including `DICT_OVERLAY_UNSET_CODE` (`TypedCell::Null`).
            let mut ext_cells = cells.clone();
            ext_cells.push(TypedCell::Null);
            let ext_ranks: Vec<u16> = (0..cells.len())
                .map(|i| rm.rank_for_overlay_code(i as u16))
                .chain(std::iter::once(
                    rm.rank_for_overlay_code(DICT_OVERLAY_UNSET_CODE),
                ))
                .collect();
            for i in 0..ext_cells.len() {
                for j in 0..ext_cells.len() {
                    assert_eq!(
                        ext_ranks[i].cmp(&ext_ranks[j]),
                        ext_cells[i].cmp_sort(&ext_cells[j], descending),
                        "TypedCell rank mismatch ({:?}, {:?}) desc={descending}",
                        ext_cells[i],
                        ext_cells[j]
                    );
                }
            }
        }

        // Mixed numeric + string family must safely decline ranking (returns None).
        let mixed = vec![TypedCell::I64(2), TypedCell::Str("10".into())];
        assert!(DictRankMap::from_typed_cells(&mixed, false).is_none());
    }

    #[test]
    fn bounded_custom_max_heap_selects_exact_top_k() {
        let values: Vec<(u16, i64, u32)> = (0..500u32)
            .map(|r| (((r * 37) % 13) as u16, ((r * 19) % 29) as i64 - 14, r))
            .collect();
        let cmp = |a: &usize, b: &usize| values[*a].cmp(&values[*b]);
        let k = 25usize;
        let mut heap = BoundedCustomMaxHeap::with_capacity(k);
        for idx in 0..values.len() {
            heap.push_with(idx, &cmp);
        }
        assert_eq!(heap.len(), k);
        let mut got = heap.into_vec();
        got.sort_by(&cmp);

        let mut expected: Vec<usize> = (0..values.len()).collect();
        expected.sort_by(&cmp);
        expected.truncate(k);
        assert_eq!(got, expected);
    }

    #[test]
    fn dict_overlay_origin_is_collision_free_beyond_op_39() {
        use std::collections::HashSet;
        // Previously `op_idx * 257 + sub + 10_000/20_000` collided at `op_idx = 39`
        // (`39 * 257 + 10_000 == 20_023 == 0 * 257 + 23 + 20_000`).
        let mut seen: HashSet<DictOverlayOrigin> = HashSet::new();
        for op in 0..80u32 {
            assert!(seen.insert(DictOverlayOrigin::Single(op)));
            for sub in 0..32u32 {
                assert!(seen.insert(DictOverlayOrigin::RexNamed(op, sub)));
                assert!(seen.insert(DictOverlayOrigin::FillNull(op, sub)));
            }
        }
        assert_ne!(
            DictOverlayOrigin::RexNamed(39, 0),
            DictOverlayOrigin::FillNull(0, 23)
        );
    }

    #[test]
    fn dict_val_dedup_and_per_source_budget_debit_exactness() {
        // Two distinct source strings with vastly different net string growth that produce the
        // EXACT SAME output `TypedCell::Str("aaaaa")`:
        // - `sc = 0` (`"a".repeat(25_000)`): `concat(u, u, u)` grows by 50,000 B -> substr -> `"aaaaa"`
        // - `sc = 1` (`"a".repeat(10)`):     `concat(u, u, u)` grows by 20 B     -> substr -> `"aaaaa"`
        // Output codes MUST deduplicate to length 1 (bijective), while per-row budgets MUST debit
        // per *source* code (50,000 B vs 20 B)!
        let dict = vec!["a".repeat(25_000), "a".repeat(10)];
        let codes: Vec<u16> = vec![0, 1, 0, 1];
        let presence = PresenceBitmap::new_all_true(4);
        let source = DictEvalSource::BaseDict {
            dict: &dict,
            codes: &codes,
            presence: &presence,
            all_present: true,
        };
        let expr = EvalExpr::FuncCall {
            name: "substr".into(),
            args: vec![
                EvalExpr::FuncCall {
                    name: "concat".into(),
                    args: vec![
                        EvalExpr::Field("user.name".into()),
                        EvalExpr::Field("user.name".into()),
                        EvalExpr::Field("user.name".into()),
                    ],
                },
                EvalExpr::NumLit(1.0),
                EvalExpr::NumLit(5.0),
            ],
        };
        let budget = Gear1ByteBudget::new(16 * 1024 * 1024);
        let mut cache = StripeDictEvalCache::new(1, &budget);
        let surviving: Vec<(u32, u32)> = (0..4u32).map(|i| (i, i)).collect();
        let mut row_budgets = vec![EvalStringBudget::per_row(); 4];
        let mut all_ge = true;
        let mut all_unmod = true;

        let col = cache
            .eval_expr_chunk(
                0,
                &expr,
                &source,
                4,
                &surviving,
                &mut row_budgets,
                &mut all_ge,
                &mut all_unmod,
                0,
            )
            .expect("eval_expr_chunk should succeed");

        assert_eq!(
            col.dict_vals.as_slice(),
            &[TypedCell::Str("aaaaa".into())],
            "identical outputs from different inputs must deduplicate to a single bijective code"
        );
        assert_eq!(col.codes.as_slice(), &[0, 0, 0, 0]);
        assert!(!all_unmod);
        assert_eq!(
            row_budgets[0].remaining(),
            MAX_EVAL_ROW_GROWTH_BYTES - 50_000,
            "25 KiB source row must debit 50,000 B net growth"
        );
        assert_eq!(
            row_budgets[1].remaining(),
            MAX_EVAL_ROW_GROWTH_BYTES - 20,
            "10 B source row must debit only 20 B net growth despite sharing out_code 0"
        );
        assert_eq!(row_budgets[2].remaining(), row_budgets[0].remaining());
        assert_eq!(row_budgets[3].remaining(), row_budgets[1].remaining());

        // Second chunk hitting the cache MUST still debit per-source budgets accurately!
        let mut row_budgets2 = vec![EvalStringBudget::per_row(); 4];
        let col2 = cache
            .eval_expr_chunk(
                0,
                &expr,
                &source,
                4,
                &surviving,
                &mut row_budgets2,
                &mut all_ge,
                &mut all_unmod,
                0,
            )
            .expect("cached chunk should succeed");
        assert_eq!(col2.dict_vals.len(), 1);
        assert_eq!(row_budgets2[0].remaining(), MAX_EVAL_ROW_GROWTH_BYTES - 50_000);
        assert_eq!(row_budgets2[1].remaining(), MAX_EVAL_ROW_GROWTH_BYTES - 20);
        drop(col);
        drop(col2);
        drop(cache);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn eval_fillnull_chunk_enforces_exceeded_budget_on_non_empty_branch() {
        let dict = vec!["alice".to_string(), "bob".to_string()];
        let codes: Vec<u16> = vec![0, 1];
        let presence = PresenceBitmap::new_all_true(2);
        let source = DictEvalSource::BaseDict {
            dict: &dict,
            codes: &codes,
            presence: &presence,
            all_present: true,
        };
        let budget = Gear1ByteBudget::new(64);
        let mut cache = StripeDictEvalCache::new(1, &budget);
        let surviving = vec![(0u32, 0u32), (1u32, 1u32)];
        // Trip the budget externally before evaluating non-empty BaseDict values.
        assert!(!budget.try_charge(128));
        assert!(budget.is_exceeded());
        let out = cache.eval_fillnull_chunk(0, 0, "NONE", None, true, &source, 2, &surviving, 0);
        assert!(
            out.is_none(),
            "eval_fillnull_chunk non-empty branch must bail out immediately when heap_budget is exceeded"
        );
        drop(cache);
        assert_eq!(budget.used(), 0);
    }
}

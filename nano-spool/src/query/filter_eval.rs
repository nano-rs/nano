// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unified `npl-filter` — Zero Semantic Drift across Tier-0 Ingest, Gear-1 Rust, and Gear-2 DuckDB.
//!
//! Canonical Value Model:
//! - Missing scalar fields and JSON `null` ALWAYS materialize as `""` (empty string, never SQL NULL).
//! - Comparisons are strictly 2-valued (`true` / `false`), so `NOT` and `!=` produce 0 discrepancies
//!   across Tier-0 JSON evaluation, Gear-1 vectorized stripe evaluation, and Gear-2 DuckDB SQL.
//! - `ArrayElemMatch` evaluates ALL predicates on the EXACT SAME array element index (zero cross-element
//!   false positives on `enrichments[]` / `file.hashes[]`).
//! - Mandatory literal & trigram extraction via `regex_syntax::hir::literal::Extractor` + HIR inner-literal
//!   walking lets `BinaryFuse8` filters prune regexes (`H4`) automatically with 0% false negatives.

use crate::query::compat::{
    extract_array_elems_owned, extract_json_leaf_strings, find_json_string_parent_col,
    json_value_to_canonical_string, CompatAdapter, ValueTransform,
};
use crate::storage::dremel::{
    is_reserved_stripe_column, normalize_array_path, physical_array_key, ColumnDtype, COL_ID,
    COL_JSON_META, PRIMITIVE_ELEM_LEAF, UNMAPPED_TAIL_COLUMN,
};
use crate::storage::filter::{
    hash_trigram, is_legacy_trigram_indexed_path, is_v1_trigram_indexed_path, StripeFilters,
    TRIGRAM_INDEX_VERSION_V1, TRIGRAM_INDEX_VERSION_V2,
};
use crate::storage::reader::SegmentReader;
use crate::storage::writer::{
    decode_i64_ordered, ColumnChunkMeta, ColumnCodec, StripeDirectory,
};
use crate::storage::{PresenceBitmap, MAX_PROMOTED_NON_UNMAPPED_COLS};
use crate::types::{CmpOp, FilterExpr, OcsfVersion};
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use anyhow::{anyhow, Result};
use regex_automata::meta::Regex as MetaRegex;
use regex_automata::util::syntax::Config as SyntaxConfig;
use regex_syntax::hir::{self, literal, Hir, HirKind, Look};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::Arc;

/// Largest set of literals (total bytes) for which `aho_corasick` may pick a full DFA. A DFA needs
/// up to 1 KiB per literal byte, so one 256 KiB keyword would cost hundreds of MiB per stripe
/// (f114). 8 KiB is far above real keyword lists: 100 keywords of 80 characters.
const MAX_DFA_LITERAL_BYTES: usize = 8 * 1024;

/// Build the literal matcher for a query filter. Every filter is accepted; a very large literal
/// set gets an automaton whose memory grows linearly with the input.
pub(crate) fn build_literal_matcher<P: AsRef<[u8]>>(
    ascii_case_insensitive: bool,
    literals: &[P],
) -> std::result::Result<AhoCorasick, aho_corasick::BuildError> {
    let total: usize = literals.iter().map(|p| p.as_ref().len()).sum();
    let kind = (total > MAX_DFA_LITERAL_BYTES).then_some(AhoCorasickKind::ContiguousNFA);
    AhoCorasick::builder()
        .ascii_case_insensitive(ascii_case_insensitive)
        .kind(kind)
        .build(literals)
}

/// Maximum `InSet` / `Or` branch cardinality eligible for per-value `BinaryFuse8` stripe pruning.
/// Above 64 elements, `BinaryFuse8`'s ~0.39% FP rate causes `1 - (1 - 1/256)^N` to approach 100%
/// while burning O(N) hash probes per stripe; fall back to `PruningPlan::AlwaysScan` and let our
/// `O(1)` `HashSet` + zero-alloc `Cow<&str>` stripe scan evaluate rows directly!
pub const MAX_PRUNABLE_IN_SET_LEN: usize = 64;

/// Tokenize text identically to `OCSF-Seg v1`'s field-agnostic raw-token `BinaryFuse8`:
/// split on non-ASCII-alphanumeric bytes, ASCII-lowercased, NEVER dropping `>40B` tokens
/// (SHA-256 hashes, UUIDs, Base64 blobs, ARNs stay intact!).
pub fn extract_raw_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_alphanumeric() {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            out.push(text[s..i].to_ascii_lowercase());
        }
    }
    if let Some(s) = start {
        out.push(text[s..].to_ascii_lowercase());
    }
    out
}

/// Extract strictly interior tokens (bounded on BOTH left and right by non-alnum chars) from a
/// substring/regex literal. Guaranteed 0% false-negative against raw-token `BinaryFuse8`!
pub fn extract_bounded_interior_tokens(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    if bytes.len() < 3 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_alphanumeric() {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if s > 0 && !bytes[s - 1].is_ascii_alphanumeric() {
                out.push(text[s..i].to_ascii_lowercase());
            }
        }
    }
    out
}

/// Extract all 3-byte ASCII-lowercased trigrams from a string (matching `OCSF-Seg v1`'s targeted
/// trigram `BinaryFuse8`).
pub fn extract_trigrams(text: &str) -> Vec<[u8; 3]> {
    let lower = text.to_ascii_lowercase();
    let b = lower.as_bytes();
    if b.len() < 3 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(b.len() - 2);
    for w in b.windows(3) {
        out.push([w[0], w[1], w[2]]);
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Boolean pruning tree evaluated against a stripe's dual `BinaryFuse8` filters.
///
/// Always sound (0% false negatives): returning `true` means "stripe MAY match (must scan)";
/// returning `false` means "stripe is GUARANTEED to have 0 matches (safe to skip)".
#[derive(Debug, Clone)]
pub enum PruningPlan {
    /// Cannot safely prune (e.g. inside `NOT`, `!=`, numeric/enum `Eq`, empty/anchorless regex).
    AlwaysScan,
    /// Exact whitespace-free scalar value (`<= 128B`) MUST exist in raw-token `BinaryFuse8` (`SEED_EXACT_VALUE`).
    ExactValue(String),
    /// Every token MUST exist in the field-agnostic raw-token `BinaryFuse8` (`SEED_RAW_TOKEN`).
    AllRawTokens(Vec<String>),
    /// Every trigram MUST exist in the targeted trigram `BinaryFuse8` (`SEED_TRIGRAM`).
    AllTrigrams(Vec<[u8; 3]>),
    /// All child plans must pass (stripe pruned if ANY child returns false).
    And(Vec<PruningPlan>),
    /// At least one child plan must pass (stripe pruned only if ALL children return false).
    Or(Vec<PruningPlan>),
}

impl PruningPlan {
    /// Evaluate whether a stripe MAY match given `BinaryFuse8` membership checks for tokens and trigrams.
    pub fn may_match<FT, FG>(&self, has_token: &FT, has_trigram: &FG) -> bool
    where
        FT: Fn(&str) -> bool,
        FG: Fn(&[u8; 3]) -> bool,
    {
        self.may_match_full(has_token, &|_| true, has_trigram)
    }

    /// Evaluate whether a stripe MAY match given full `BinaryFuse8` checks (raw tokens, exact
    /// whitespace-free scalar values `<= 128B`, and targeted trigrams).
    pub fn may_match_full<FT, FV, FG>(
        &self,
        has_token: &FT,
        has_exact_value: &FV,
        has_trigram: &FG,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
        FG: Fn(&[u8; 3]) -> bool,
    {
        match self {
            Self::AlwaysScan => true,
            Self::ExactValue(val) => {
                if val.is_empty() {
                    return true;
                }
                has_exact_value(val)
            }
            Self::AllRawTokens(tokens) => {
                if tokens.is_empty() {
                    return true;
                }
                tokens.iter().all(|t| has_token(t))
            }
            Self::AllTrigrams(tris) => {
                if tris.is_empty() {
                    return true;
                }
                tris.iter().all(|g| has_trigram(g))
            }
            Self::And(children) => children
                .iter()
                .all(|c| c.may_match_full(has_token, has_exact_value, has_trigram)),
            Self::Or(children) => {
                if children.is_empty() {
                    return true;
                }
                children
                    .iter()
                    .any(|c| c.may_match_full(has_token, has_exact_value, has_trigram))
            }
        }
    }

    /// Collect all mandatory raw tokens (flat diagnostic view for debugging/tests).
    pub fn collect_tokens(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::AllRawTokens(t) => out.extend(t.iter().cloned()),
            Self::And(cs) | Self::Or(cs) => {
                for c in cs {
                    c.collect_tokens(out);
                }
            }
            Self::AlwaysScan | Self::ExactValue(_) | Self::AllTrigrams(_) => {}
        }
    }

    /// Collect all mandatory exact scalar values (flat diagnostic view for debugging/tests).
    pub fn collect_exact_values(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::ExactValue(v) => {
                out.insert(v.clone());
            }
            Self::And(cs) | Self::Or(cs) => {
                for c in cs {
                    c.collect_exact_values(out);
                }
            }
            Self::AlwaysScan | Self::AllRawTokens(_) | Self::AllTrigrams(_) => {}
        }
    }

    /// Collect all mandatory trigrams (flat diagnostic view for debugging/tests).
    pub fn collect_trigrams(&self, out: &mut BTreeSet<[u8; 3]>) {
        match self {
            Self::AllTrigrams(g) => out.extend(g.iter().copied()),
            Self::And(cs) | Self::Or(cs) => {
                for c in cs {
                    c.collect_trigrams(out);
                }
            }
            Self::AlwaysScan | Self::ExactValue(_) | Self::AllRawTokens(_) => {}
        }
    }

    /// Returns `true` iff this pruning plan contains at least one raw-token / exact-value
    /// condition capable of rejecting a segment/stripe even when all trigram probes return `true`.
    #[inline]
    pub fn can_prune_with_raw_tokens_only(&self) -> bool {
        !self.may_match_full(&|_| false, &|_| false, &|_| true)
    }
}

/// Longest mandatory literal kept for the prefilter and pruning (R3-a4-8).
const MAX_MANDATORY_LITERAL_BYTES: usize = 256;

/// Longest regular expression a query may use, in bytes (R3-a4-8). Far above any real rule;
/// a longer pattern is refused with a clear error in every gear instead of compiling for
/// seconds. IOC lists belong in `IN (...)`, a lookup or a feed, not in one regex.
pub const MAX_REGEX_PATTERN_BYTES: usize = 32 * 1024;

/// Compiled-size limit for one regex (the NFA), so a short pattern with huge counted
/// repetition (`a{1000}{1000}`) is refused instead of using memory and time (R3-a4-8).
pub const MAX_REGEX_COMPILED_BYTES: usize = 8 * 1024 * 1024;

/// Most regular expressions one filter may compile (f081). Each may use up to
/// [`MAX_REGEX_COMPILED_BYTES`], so without an aggregate cap one query with thousands of
/// `field=/.../` terms compiled thousands of engines. Real rules use a handful.
pub const MAX_REGEXES_PER_FILTER: usize = 64;

/// Total regex pattern bytes one filter may compile (f081), on top of the per-pattern cap.
pub const MAX_REGEX_TOTAL_PATTERN_BYTES: usize = 4 * MAX_REGEX_PATTERN_BYTES;

/// Running regex count / pattern bytes for one [`CompiledFilter::compile`] (f081).
#[derive(Debug, Default)]
struct RegexBudget {
    count: usize,
    pattern_bytes: usize,
}

impl RegexBudget {
    /// Charge one predicate against the budget BEFORE it is compiled; non-regex ops are free.
    fn charge(&mut self, op: &CmpOp, value: &str) -> Result<()> {
        if !matches!(op, CmpOp::Regex | CmpOp::RegexIgnoreCase) {
            return Ok(());
        }
        self.count += 1;
        self.pattern_bytes = self.pattern_bytes.saturating_add(value.len());
        if self.count > MAX_REGEXES_PER_FILTER {
            return Err(anyhow!(
                "filter uses more than {MAX_REGEXES_PER_FILTER} regular expressions; \
                 combine them into one pattern or use IN (...) / a lookup"
            ));
        }
        if self.pattern_bytes > MAX_REGEX_TOTAL_PATTERN_BYTES {
            return Err(anyhow!(
                "filter regular expressions total more than {MAX_REGEX_TOTAL_PATTERN_BYTES} bytes"
            ));
        }
        Ok(())
    }
}

/// Pre-compiled regex with SIMD `aho-corasick` (Teddy) literal prefilter + linear-time `regex-automata`.
#[derive(Debug, Clone)]
pub struct CompiledRegex {
    pub pattern: String,
    pub case_insensitive: bool,
    /// Optional SIMD Teddy prefilter over mandatory prefix/inner literal alternatives.
    prefilter: Option<AhoCorasick>,
    /// Linear-time DFA/NFA meta regex engine.
    regex: MetaRegex,
    /// Mandatory literal sets extracted from HIR (conjunction of disjunctions: every group must have
    /// at least one literal present in any matching haystack).
    mandatory_literal_groups: Vec<Vec<String>>,
    /// Sound whole raw-token groups extracted from anchored/delimited HIR literals (conjunction of
    /// disjunctions of required `splitByNonAlpha` tokens — e.g. `^admin/.*`, `^/admin$`,
    /// `^/admin\b.*`, `^(powershell|pwsh)\.exe` — 0% FN even on legacy segments!).
    anchored_token_groups: Vec<Vec<Vec<String>>>,
}

impl CompiledRegex {
    pub fn compile(pattern: &str, case_insensitive: bool) -> Result<Self> {
        if pattern.len() > MAX_REGEX_PATTERN_BYTES {
            return Err(anyhow!(
                "regular expression is {} bytes; the maximum is {MAX_REGEX_PATTERN_BYTES} bytes",
                pattern.len()
            ));
        }
        let regex = MetaRegex::builder()
            .syntax(SyntaxConfig::new().case_insensitive(case_insensitive))
            .configure(
                MetaRegex::config()
                    .nfa_size_limit(Some(MAX_REGEX_COMPILED_BYTES))
                    .onepass_size_limit(Some(MAX_REGEX_COMPILED_BYTES))
                    .dfa_size_limit(Some(MAX_REGEX_COMPILED_BYTES)),
            )
            .build(pattern)
            .map_err(|e| anyhow!("invalid regex `{pattern}`: {e}"))?;

        let hir = regex_syntax::ParserBuilder::new()
            .case_insensitive(case_insensitive)
            .build()
            .parse(pattern)
            .map_err(|e| anyhow!("regex syntax error `{pattern}`: {e}"))?;

        let mandatory_literal_groups = extract_mandatory_hir_literal_groups(&hir);
        let anchored_token_groups = extract_anchored_hir_token_groups(&hir);

        // Pick the best literal group (highest min literal length, reasonable cardinality <= 64)
        // for our SIMD Aho-Corasick Teddy prefilter!
        // Always use ASCII case-insensitive matching in the prefilter so inline `(?i)` flags inside
        // patterns never cause false negatives; `MetaRegex` enforces exact case sensitivity afterwards.
        let prefilter = choose_best_prefilter_group(&mandatory_literal_groups)
            .and_then(|lits| {
                build_literal_matcher(true, lits)
                    .ok()
            });

        Ok(Self {
            pattern: pattern.to_string(),
            case_insensitive,
            prefilter,
            regex,
            mandatory_literal_groups,
            anchored_token_groups,
        })
    }

    #[inline]
    pub fn is_match(&self, haystack: &str) -> bool {
        if let Some(ref ac) = self.prefilter {
            if haystack.is_ascii() && !ac.is_match(haystack) {
                return false;
            }
        }
        self.regex.is_match(haystack)
    }

    /// Build a sound (0% FN) `PruningPlan` from the mandatory HIR literal groups and
    /// boundary-verified anchored raw-token groups.
    pub fn pruning_plan(&self, trigram_indexed_field: bool) -> PruningPlan {
        let mut conj = Vec::new();
        for group in &self.mandatory_literal_groups {
            let mut disj = Vec::new();
            let mut group_prunable = true;
            for lit in group {
                if !lit.is_ascii() || could_be_json_number_substring(lit) {
                    group_prunable = false;
                    break;
                }
                let mut lit_checks = Vec::new();
                if trigram_indexed_field {
                    let tris = extract_trigrams(lit);
                    if !tris.is_empty() {
                        lit_checks.push(PruningPlan::AllTrigrams(tris));
                    }
                }
                let bounded = extract_bounded_interior_tokens(lit);
                if !bounded.is_empty() {
                    lit_checks.push(PruningPlan::AllRawTokens(bounded));
                }
                if lit_checks.is_empty() {
                    group_prunable = false;
                    break;
                }
                disj.push(if lit_checks.len() == 1 {
                    lit_checks.pop().unwrap()
                } else {
                    PruningPlan::And(lit_checks)
                });
            }
            if group_prunable && !disj.is_empty() {
                conj.push(if disj.len() == 1 {
                    disj.pop().unwrap()
                } else {
                    PruningPlan::Or(disj)
                });
            }
        }
        for tok_group in &self.anchored_token_groups {
            let mut disj = Vec::new();
            let mut group_ok = true;
            for branch_toks in tok_group {
                if branch_toks.is_empty() {
                    group_ok = false;
                    break;
                }
                disj.push(PruningPlan::AllRawTokens(branch_toks.clone()));
            }
            if group_ok && !disj.is_empty() {
                conj.push(if disj.len() == 1 {
                    disj.pop().unwrap()
                } else {
                    PruningPlan::Or(disj)
                });
            }
        }
        if conj.is_empty() {
            PruningPlan::AlwaysScan
        } else if conj.len() == 1 {
            conj.pop().unwrap()
        } else {
            PruningPlan::And(conj)
        }
    }
}

/// Extract whole `splitByNonAlpha` ASCII-lowercased tokens from `text` whose left and right
/// boundaries are proven either by adjacent non-alnum chars inside `text` OR by regex anchors /
/// boundary assertions (`left_bounded` at byte 0, `right_bounded` at `text.len()`).
fn extract_bounded_tokens_with_anchors(
    text: &str,
    left_bounded: bool,
    right_bounded: bool,
) -> Vec<String> {
    if text.is_empty()
        || !text.is_ascii()
        || could_be_json_number_substring(text)
        || is_likely_json_number_or_bool(text)
    {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_alphanumeric() {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            let lb = (s > 0 && !bytes[s - 1].is_ascii_alphanumeric()) || (s == 0 && left_bounded);
            if lb {
                let tok = text[s..i].to_ascii_lowercase();
                if !could_be_json_number_substring(&tok) && !is_likely_json_number_or_bool(&tok) {
                    out.push(tok);
                }
            }
        }
    }
    if let Some(s) = start {
        let lb = (s > 0 && !bytes[s - 1].is_ascii_alphanumeric()) || (s == 0 && left_bounded);
        if lb && right_bounded {
            let tok = text[s..].to_ascii_lowercase();
            if !could_be_json_number_substring(&tok) && !is_likely_json_number_or_bool(&tok) {
                out.push(tok);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn range_overlaps_ascii_alnum_char(lo: char, hi: char) -> bool {
    !(hi < '0' || lo > '9')
        || !(hi < 'A' || lo > 'Z')
        || !(hi < 'a' || lo > 'z')
        || (lo <= '\u{017f}' && '\u{017f}' <= hi)
        || (lo <= '\u{212a}' && '\u{212a}' <= hi)
}

fn range_overlaps_ascii_alnum_byte(lo: u8, hi: u8) -> bool {
    !(hi < b'0' || lo > b'9') || !(hi < b'A' || lo > b'Z') || !(hi < b'a' || lo > b'z')
}

fn hir_is_guaranteed_non_alnum_char(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Literal(hir::Literal(bytes)) => {
            !bytes.is_empty() && bytes.iter().all(|b| !b.is_ascii_alphanumeric())
        }
        HirKind::Class(hir::Class::Unicode(cls)) => {
            !cls.iter().next().is_none()
                && cls
                    .iter()
                    .all(|r| !range_overlaps_ascii_alnum_char(r.start(), r.end()))
        }
        HirKind::Class(hir::Class::Bytes(cls)) => {
            !cls.iter().next().is_none()
                && cls
                    .iter()
                    .all(|r| !range_overlaps_ascii_alnum_byte(r.start(), r.end()))
        }
        HirKind::Capture(cap) => hir_is_guaranteed_non_alnum_char(&cap.sub),
        HirKind::Repetition(rep) => rep.min >= 1 && hir_is_guaranteed_non_alnum_char(&rep.sub),
        _ => false,
    }
}

/// True iff matching `hir` guarantees the character immediately AFTER `hir` is preceded by
/// start-of-string or a non-ASCII-alphanumeric byte (`splitByNonAlpha` left boundary).
fn hir_guarantees_left_boundary_after(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Look(
            Look::Start
            | Look::StartLF
            | Look::StartCRLF
            | Look::WordAscii
            | Look::WordUnicode
            | Look::WordStartAscii
            | Look::WordStartUnicode,
        ) => true,
        HirKind::Literal(hir::Literal(bytes)) => {
            bytes.last().is_some_and(|b| !b.is_ascii_alphanumeric())
        }
        HirKind::Class(_) => hir_is_guaranteed_non_alnum_char(hir),
        HirKind::Capture(cap) => hir_guarantees_left_boundary_after(&cap.sub),
        HirKind::Repetition(rep) => rep.min >= 1 && hir_guarantees_left_boundary_after(&rep.sub),
        HirKind::Concat(subs) => subs
            .last()
            .is_some_and(hir_guarantees_left_boundary_after),
        HirKind::Alternation(alts) => {
            !alts.is_empty() && alts.iter().all(hir_guarantees_left_boundary_after)
        }
        _ => false,
    }
}

/// True iff matching `hir` guarantees the character immediately BEFORE `hir` is followed by
/// end-of-string or a non-ASCII-alphanumeric byte (`splitByNonAlpha` right boundary).
fn hir_guarantees_right_boundary_before(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Look(
            Look::End
            | Look::EndLF
            | Look::EndCRLF
            | Look::WordAscii
            | Look::WordUnicode
            | Look::WordEndAscii
            | Look::WordEndUnicode,
        ) => true,
        HirKind::Literal(hir::Literal(bytes)) => {
            bytes.first().is_some_and(|b| !b.is_ascii_alphanumeric())
        }
        HirKind::Class(_) => hir_is_guaranteed_non_alnum_char(hir),
        HirKind::Capture(cap) => hir_guarantees_right_boundary_before(&cap.sub),
        HirKind::Repetition(rep) => rep.min >= 1 && hir_guarantees_right_boundary_before(&rep.sub),
        HirKind::Concat(subs) => subs
            .first()
            .is_some_and(hir_guarantees_right_boundary_before),
        HirKind::Alternation(alts) => {
            !alts.is_empty() && alts.iter().all(hir_guarantees_right_boundary_before)
        }
        _ => false,
    }
}

fn flatten_concat_items<'a>(hir: &'a Hir, out: &mut Vec<&'a Hir>) {
    match hir.kind() {
        HirKind::Capture(cap) => flatten_concat_items(&cap.sub, out),
        HirKind::Concat(subs) => {
            for s in subs {
                flatten_concat_items(s, out);
            }
        }
        _ => out.push(hir),
    }
}

/// Extract sound anchored/delimited whole raw-token groups (conjunction of disjunctions) from an HIR.
fn extract_anchored_hir_token_groups(hir: &Hir) -> Vec<Vec<Vec<String>>> {
    let mut out = Vec::new();
    collect_anchored_token_groups(hir, false, false, &mut out);
    out.sort();
    out.dedup();
    out
}

fn collect_anchored_token_groups(
    hir: &Hir,
    left_ctx: bool,
    right_ctx: bool,
    out: &mut Vec<Vec<Vec<String>>>,
) {
    match hir.kind() {
        HirKind::Capture(cap) => collect_anchored_token_groups(&cap.sub, left_ctx, right_ctx, out),
        HirKind::Repetition(rep) => {
            if rep.min >= 1 {
                let inner_lb = left_ctx && rep.max == Some(1);
                let inner_rb = right_ctx && rep.max == Some(1);
                collect_anchored_token_groups(&rep.sub, inner_lb, inner_rb, out);
            }
        }
        HirKind::Concat(_) => {
            let mut items = Vec::new();
            flatten_concat_items(hir, &mut items);
            let mut i = 0usize;
            while i < items.len() {
                if let Some(first) = extract_single_ci_or_literal(items[i]) {
                    let run_start = i;
                    let mut run = first;
                    i += 1;
                    while i < items.len() {
                        if let Some(next) = extract_single_ci_or_literal(items[i]) {
                            run.push_str(&next);
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    let run_end = i;
                    if run.len() > MAX_MANDATORY_LITERAL_BYTES {
                        continue;
                    }
                    let lb = if run_start == 0 {
                        left_ctx
                    } else {
                        hir_guarantees_left_boundary_after(items[run_start - 1])
                    };
                    let rb = if run_end == items.len() {
                        right_ctx
                    } else {
                        hir_guarantees_right_boundary_before(items[run_end])
                    };
                    let toks = extract_bounded_tokens_with_anchors(&run, lb, rb);
                    if !toks.is_empty() {
                        out.push(vec![toks]);
                    }
                } else {
                    let lb = if i == 0 {
                        left_ctx
                    } else {
                        hir_guarantees_left_boundary_after(items[i - 1])
                    };
                    let rb = if i + 1 == items.len() {
                        right_ctx
                    } else {
                        hir_guarantees_right_boundary_before(items[i + 1])
                    };
                    collect_anchored_token_groups(items[i], lb, rb, out);
                    i += 1;
                }
            }
        }
        HirKind::Alternation(alts) => {
            if alts.is_empty() || alts.len() > 32 {
                return;
            }
            let mut branches: Vec<Vec<String>> = Vec::with_capacity(alts.len());
            for alt in alts {
                let mut sub_groups = Vec::new();
                collect_anchored_token_groups(alt, left_ctx, right_ctx, &mut sub_groups);
                // Pick one guaranteed single-branch token vector if present on this alternative.
                let best = sub_groups
                    .into_iter()
                    .filter(|g| g.len() == 1 && !g[0].is_empty())
                    .map(|mut g| g.pop().unwrap())
                    .max_by_key(|toks| toks.iter().map(|t| t.len()).max().unwrap_or(0));
                match best {
                    Some(toks) => branches.push(toks),
                    None => return,
                }
            }
            if !branches.is_empty() && branches.len() <= 64 {
                branches.sort();
                branches.dedup();
                out.push(branches);
            }
        }
        _ => {
            if let Some(lit) = extract_single_ci_or_literal(hir) {
                if lit.len() <= MAX_MANDATORY_LITERAL_BYTES {
                    let toks = extract_bounded_tokens_with_anchors(&lit, left_ctx, right_ctx);
                    if !toks.is_empty() {
                        out.push(vec![toks]);
                    }
                }
            }
        }
    }
}

/// Extract mandatory literal groups from a `regex_syntax::hir::Hir`.
///
/// Combines `regex_syntax::hir::literal::Extractor` (prefix & suffix extraction) with a recursive
/// walk over `HirKind::Concat` / `HirKind::Capture` / `HirKind::Alternation` so inner literals
/// inside `.*ExecutionPolicy\s+Bypass.*` or `(?i)powershell.*(-enc|-encodedcommand)` are extracted
/// with 100% soundness.
fn extract_mandatory_hir_literal_groups(hir: &Hir) -> Vec<Vec<String>> {
    let mut groups: Vec<Vec<String>> = Vec::new();

    // 1. Standard Extractor (Prefix + Suffix)
    for kind in [literal::ExtractKind::Prefix, literal::ExtractKind::Suffix] {
        let seq = literal::Extractor::new()
            .kind(kind)
            .limit_total(64)
            .limit_class(16)
            .extract(hir);
        if let Some(lits) = seq_to_nonempty_strings(&seq) {
            groups.push(lits);
        }
    }

    // 2. Recursive inner-literal walk across Concat/Capture/Repetition/Alternation
    collect_inner_literal_groups(hir, &mut groups);

    // R3-a4-8: keep only a prefix of very long literals. A prefix of a mandatory literal is
    // mandatory too (and its trigrams and bounded tokens are a subset), so pruning stays sound,
    // while the case-insensitive Aho-Corasick prefilter build, which grew with the square of the
    // literal length (50k chars took ~75 s), stays tiny.
    for g in &mut groups {
        for lit in g.iter_mut() {
            if lit.len() > MAX_MANDATORY_LITERAL_BYTES {
                let mut cut = MAX_MANDATORY_LITERAL_BYTES;
                while !lit.is_char_boundary(cut) {
                    cut -= 1;
                }
                lit.truncate(cut);
            }
        }
    }

    // Deduplicate identical groups
    for g in &mut groups {
        g.sort();
        g.dedup();
    }
    groups.sort();
    groups.dedup();
    groups
}

fn seq_to_nonempty_strings(seq: &literal::Seq) -> Option<Vec<String>> {
    let lits = seq.literals()?;
    if lits.is_empty() || lits.len() > 64 {
        return None;
    }
    let mut out = Vec::with_capacity(lits.len());
    for lit in lits {
        let bytes = lit.as_bytes();
        if bytes.is_empty() {
            return None; // An empty alternative means this seq is not mandatory
        }
        let s = std::str::from_utf8(bytes).ok()?;
        out.push(s.to_string());
    }
    Some(out)
}

fn collect_inner_literal_groups(hir: &Hir, out: &mut Vec<Vec<String>>) {
    match hir.kind() {
        HirKind::Literal(hir::Literal(bytes)) => {
            if let Ok(s) = std::str::from_utf8(bytes) {
                if s.len() >= 2 {
                    out.push(vec![s.to_string()]);
                }
            }
        }
        HirKind::Capture(cap) => collect_inner_literal_groups(&cap.sub, out),
        HirKind::Concat(subs) => {
            // Merge consecutive pure ASCII/UTF-8 literals and case-insensitive single-char classes
            // (which regex_syntax produces when case_insensitive=true!) into contiguous literal runs!
            let mut run = String::new();
            for sub in subs {
                if let Some(ch_or_str) = extract_single_ci_or_literal(sub) {
                    run.push_str(&ch_or_str);
                } else {
                    if run.len() >= 2 {
                        out.push(vec![run.clone()]);
                    }
                    run.clear();
                    collect_inner_literal_groups(sub, out);
                }
            }
            if run.len() >= 2 {
                out.push(vec![run]);
            }
        }
        HirKind::Repetition(rep) => {
            if rep.min >= 1 {
                collect_inner_literal_groups(&rep.sub, out);
            }
        }
        HirKind::Alternation(alts) => {
            if alts.is_empty() || alts.len() > 32 {
                return;
            }
            // If EVERY branch yields at least one mandatory literal, their union is a mandatory
            // disjunction group!
            let mut branch_lits = Vec::new();
            for alt in alts {
                let mut sub_groups = Vec::new();
                collect_inner_literal_groups(alt, &mut sub_groups);
                // Also try prefix extractor on each branch
                let seq = literal::Extractor::new().limit_total(16).extract(alt);
                if let Some(lits) = seq_to_nonempty_strings(&seq) {
                    sub_groups.push(lits);
                }
                let best = sub_groups
                    .into_iter()
                    .max_by_key(|g| g.iter().map(|s| s.len()).min().unwrap_or(0));
                match best {
                    Some(g) if !g.is_empty() => branch_lits.extend(g),
                    _ => return, // One branch has no literal -> alternation is not prunable
                }
            }
            if !branch_lits.is_empty() && branch_lits.len() <= 64 {
                out.push(branch_lits);
            }
        }
        _ => {}
    }
}

/// Helper: when `regex_syntax` compiles a case-insensitive literal like `(?i)powershell` or
/// `(?i)bypass`, it emits `Class(Unicode([s..s, S..S, \u{017f}..\u{017f}]))` (including Unicode
/// case-fold partners like long-s `ſ` and Kelvin `K`). Collapse single-letter case-folded classes
/// back to their canonical ASCII lowercase letter so inner literals stay intact!
fn extract_single_ci_or_literal(hir: &Hir) -> Option<String> {
    match hir.kind() {
        HirKind::Literal(hir::Literal(bytes)) => std::str::from_utf8(bytes).ok().map(|s| s.to_string()),
        HirKind::Class(hir::Class::Unicode(cls)) => {
            let mut canonical: Option<char> = None;
            for range in cls.iter() {
                if range.start() != range.end() {
                    return None;
                }
                let c = range.start();
                let lc = if c.is_ascii() {
                    c.to_ascii_lowercase()
                } else if c == '\u{017f}' {
                    // Unicode Latin small letter long s (`ſ`) — case-folds to `'s'`
                    's'
                } else if c == '\u{212a}' {
                    // Unicode Kelvin sign (`K`) — case-folds to `'k'`
                    'k'
                } else {
                    return None;
                };
                match canonical {
                    None => canonical = Some(lc),
                    Some(prev) if prev == lc => {}
                    Some(_) => return None,
                }
            }
            canonical.map(|c| c.to_string())
        }
        HirKind::Class(hir::Class::Bytes(cls)) => {
            let mut canonical: Option<u8> = None;
            for range in cls.iter() {
                if range.start() != range.end() {
                    return None;
                }
                let b = range.start();
                if !b.is_ascii() {
                    return None;
                }
                let lb = b.to_ascii_lowercase();
                match canonical {
                    None => canonical = Some(lb),
                    Some(prev) if prev == lb => {}
                    Some(_) => return None,
                }
            }
            canonical.map(|b| (b as char).to_string())
        }
        HirKind::Capture(cap) => extract_single_ci_or_literal(&cap.sub),
        _ => None,
    }
}

fn choose_best_prefilter_group(groups: &[Vec<String>]) -> Option<&[String]> {
    groups
        .iter()
        .filter(|g| !g.is_empty() && g.len() <= 32)
        .filter(|g| g.iter().all(|s| s.len() >= 2))
        .max_by_key(|g| {
            let min_len = g.iter().map(|s| s.len()).min().unwrap_or(0);
            // Prefer longer minimum literal length, break ties by smaller cardinality
            (min_len, usize::MAX - g.len())
        })
        .map(|g| g.as_slice())
}

/// Parsed numeric RHS literal preserving exact 128-bit integer precision (no `> 2^53` f64 truncation!).
#[derive(Debug, Clone, Copy)]
pub enum NumericLit {
    Int(i128),
    Float(f64),
}

/// Pre-compiled case-insensitive + numeric-aware `IN (...)` set shared via `Arc` across
/// `CompiledOp::InSet` and `CiOp::InSetCi` so multi-column IOC queries build ONE `HashSet` per
/// unique indicator bucket and evaluate every lookup in `O(1)` (Opus 5.5 H1/H2/M2/L2).
#[derive(Debug)]
pub struct CompiledInSet {
    /// Lowercased unique members for `O(1)` case-insensitive lookup.
    pub lower: HashSet<String>,
    /// Original normalized members retained ONLY when `<= MAX_PRUNABLE_IN_SET_LEN` for `BinaryFuse8`
    /// stripe pruning (empty for large sets -> zero extra memory).
    pub pruning_values: Vec<String>,
    /// True iff every member in `lower` is pure ASCII (enables zero-alloc 128B stack lowering).
    pub all_ascii: bool,
    /// Pre-parsed numeric members for semantic numeric equality (`"080" == "80" == "80.0"`).
    pub nums: Vec<NumericLit>,
    /// Members containing `'/'` (only populated for potential IP/CIDR entries; empty on non-CIDR feeds).
    pub slash_members: Vec<String>,
}

impl CompiledInSet {
    pub fn from_normalized<I>(values: I) -> Self
    where
        I: IntoIterator<Item = String>,
    {
        let iter = values.into_iter();
        let (lo, _) = iter.size_hint();
        let mut lower = HashSet::with_capacity(lo);
        let mut pruning_values = Vec::new();
        let mut keep_pruning = true;
        let mut all_ascii = true;
        let mut nums = Vec::new();
        let mut slash_members = Vec::new();

        for v in iter {
            let lv = if v.is_ascii() {
                v.to_ascii_lowercase()
            } else {
                all_ascii = false;
                v.to_lowercase()
            };
            if lower.insert(lv) {
                if let Some(n) = parse_numeric_lit(v.trim()) {
                    nums.push(n);
                }
                if v.contains('/') {
                    slash_members.push(v.clone());
                }
                if keep_pruning {
                    if pruning_values.len() < MAX_PRUNABLE_IN_SET_LEN {
                        pruning_values.push(v);
                    } else {
                        pruning_values.clear();
                        pruning_values.shrink_to_fit();
                        keep_pruning = false;
                    }
                }
            }
        }

        Self {
            lower,
            pruning_values,
            all_ascii,
            nums,
            slash_members,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.lower.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.lower.is_empty()
    }

    /// `O(1)` case-insensitive + numeric-aware membership check (zero heap alloc for ASCII `<= 128B`).
    #[inline]
    pub fn contains_ci(&self, val: &str) -> bool {
        if !self.nums.is_empty()
            && parse_numeric_lit(val.trim()).is_some()
            && self.nums.iter().any(|&n| numeric_eq(val, n) == Some(true))
        {
            return true;
        }
        if self.all_ascii && val.is_ascii() {
            if val.len() <= 128 {
                let mut buf = [0u8; 128];
                for (dst, &b) in buf.iter_mut().zip(val.as_bytes().iter()) {
                    *dst = b.to_ascii_lowercase();
                }
                std::str::from_utf8(&buf[..val.len()]).is_ok_and(|s| self.lower.contains(s))
            } else {
                self.lower.contains(&val.to_ascii_lowercase())
            }
        } else {
            self.lower.contains(&val.to_lowercase())
        }
    }
}

/// Pre-compiled comparison operator with SIMD `aho-corasick` / `regex-automata` / `O(1)` `HashSet` acceleration.
#[derive(Debug, Clone)]
pub enum CompiledOp {
    Eq(String),
    Neq(String),
    /// Lowered `InList` / `FilterExpr::InSet` / same-field `Or` of `Eq` predicates -> `O(1)`
    /// case-insensitive hash lookup with `O(1)` `Arc` sharing across columns!
    InSet(Arc<CompiledInSet>),
    Contains { needle: String, ac: Option<AhoCorasick> },
    ContainsIgnoreCase { needle_lower: String, is_ascii: bool, ac: Option<AhoCorasick> },
    Regex(CompiledRegex),
    Gt { raw: String, num: Option<NumericLit> },
    Gte { raw: String, num: Option<NumericLit> },
    Lt { raw: String, num: Option<NumericLit> },
    Lte { raw: String, num: Option<NumericLit> },
}

impl CompiledOp {
    /// Compile an operator for a specific OCSF `field`, applying [`CompatAdapter::normalize_enum_value`]
    /// on equality/inequality predicates so `status_id="Success"` matches `status_id=1` cleanly.
    pub fn compile_for_field(field: &str, op: &CmpOp, value: &str) -> Result<Self> {
        match op {
            CmpOp::Eq => Ok(Self::Eq(CompatAdapter::normalize_enum_value(field, value))),
            CmpOp::Neq => Ok(Self::Neq(CompatAdapter::normalize_enum_value(field, value))),
            _ => Self::compile(op, value),
        }
    }

    pub fn compile(op: &CmpOp, value: &str) -> Result<Self> {
        Ok(match op {
            CmpOp::Eq => Self::Eq(value.to_string()),
            CmpOp::Neq => Self::Neq(value.to_string()),
            CmpOp::Contains => {
                let ac = if value.is_empty() {
                    None
                } else {
                    Some(build_literal_matcher(false, &[value])?)
                };
                Self::Contains {
                    needle: value.to_string(),
                    ac,
                }
            }
            CmpOp::ContainsIgnoreCase => {
                let needle_lower = value.to_lowercase();
                let is_ascii = value.is_ascii() && needle_lower.is_ascii();
                let ac = if needle_lower.is_empty() || !is_ascii {
                    None
                } else {
                    Some(
                        build_literal_matcher(true, &[&needle_lower])?,
                    )
                };
                Self::ContainsIgnoreCase {
                    needle_lower,
                    is_ascii,
                    ac,
                }
            }
            CmpOp::Regex => Self::Regex(CompiledRegex::compile(value, false)?),
            CmpOp::RegexIgnoreCase => Self::Regex(CompiledRegex::compile(value, true)?),
            CmpOp::Gt => Self::Gt {
                raw: value.to_string(),
                num: parse_numeric_lit(value),
            },
            CmpOp::Gte => Self::Gte {
                raw: value.to_string(),
                num: parse_numeric_lit(value),
            },
            CmpOp::Lt => Self::Lt {
                raw: value.to_string(),
                num: parse_numeric_lit(value),
            },
            CmpOp::Lte => Self::Lte {
                raw: value.to_string(),
                num: parse_numeric_lit(value),
            },
        })
    }

    /// Evaluate this operator against a single canonical (`""`-normalized) string value.
    #[inline]
    pub fn eval_str(&self, val: &str) -> bool {
        match self {
            Self::Eq(rhs) => semantic_eq(val, rhs, parse_numeric_lit(rhs)),
            Self::Neq(rhs) => !semantic_eq(val, rhs, parse_numeric_lit(rhs)),
            Self::InSet(set) => set.contains_ci(val),
            Self::Contains { needle, ac } => {
                if needle.is_empty() {
                    true
                } else if let Some(ac) = ac {
                    ac.is_match(val)
                } else {
                    val.contains(needle.as_str())
                }
            }
            Self::ContainsIgnoreCase {
                needle_lower,
                is_ascii,
                ac,
            } => {
                if needle_lower.is_empty() {
                    true
                } else if *is_ascii && val.is_ascii() {
                    if let Some(ac) = ac {
                        ac.is_match(val)
                    } else {
                        val.to_ascii_lowercase().contains(needle_lower.as_str())
                    }
                } else {
                    // Full Unicode case-folding parity with DuckDB `lower(...)`!
                    val.to_lowercase().contains(needle_lower.as_str())
                }
            }
            Self::Regex(re) => re.is_match(val),
            Self::Gt { raw, num } => eval_ord(val, raw, *num, |o| o.is_gt()),
            Self::Gte { raw, num } => eval_ord(val, raw, *num, |o| o.is_ge()),
            Self::Lt { raw, num } => eval_ord(val, raw, *num, |o| o.is_lt()),
            Self::Lte { raw, num } => eval_ord(val, raw, *num, |o| o.is_le()),
        }
    }
}

/// Round 3 #8 parity rule for `=` / `!=` / `IN`, shared by every gear: numeric when both sides
/// parse as finite numbers (exact for integers, so `5 == 5.0 == "5"`), otherwise
/// case-insensitive text equality.
#[inline]
pub fn semantic_eq(val: &str, rhs: &str, rhs_num: Option<NumericLit>) -> bool {
    if let Some(rn) = rhs_num {
        if let Some(eq) = numeric_eq(val, rn) {
            return eq;
        }
    }
    if val.is_ascii() && rhs.is_ascii() {
        val.eq_ignore_ascii_case(rhs)
    } else {
        val.to_lowercase() == rhs.to_lowercase()
    }
}

/// `Some(equal)` when `val` parses as a finite number, else `None`.
#[inline]
pub fn numeric_eq(val: &str, rhs: NumericLit) -> Option<bool> {
    let t = val.trim();
    if t.is_empty() {
        return None;
    }
    match rhs {
        NumericLit::Int(ri) => match t.parse::<i128>() {
            Ok(li) => Some(li == ri),
            Err(_) => parse_finite_f64(t).map(|lf| lf == ri as f64),
        },
        NumericLit::Float(rf) => parse_finite_f64(t).map(|lf| lf == rf),
    }
}

#[inline]
pub fn parse_finite_f64(s: &str) -> Option<f64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let v = trimmed.parse::<f64>().ok()?;
    if v.is_finite() {
        Some(v)
    } else {
        None
    }
}

/// Parse an exact 128-bit integer first (preserving `> 2^53` precision), falling back to finite `f64`.
#[inline]
pub fn parse_numeric_lit(s: &str) -> Option<NumericLit> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(i) = trimmed.parse::<i128>() {
        return Some(NumericLit::Int(i));
    }
    parse_finite_f64(trimmed).map(NumericLit::Float)
}

#[inline]
fn eval_ord<F>(val: &str, rhs_raw: &str, rhs_num: Option<NumericLit>, pred: F) -> bool
where
    F: FnOnce(std::cmp::Ordering) -> bool,
{
    match rhs_num {
        Some(NumericLit::Int(ri)) => {
            // Canonical rule shared with DuckDB `HUGEINT` / `DOUBLE` comparison:
            // missing/non-numeric value evaluates to FALSE; exact i128 avoids >2^53 truncation!
            let trimmed = val.trim();
            if let Ok(li) = trimmed.parse::<i128>() {
                pred(li.cmp(&ri))
            } else if let Some(lf) = parse_finite_f64(trimmed) {
                lf.partial_cmp(&(ri as f64)).map(pred).unwrap_or(false)
            } else {
                // Round 3 #8: not both numeric -> lexicographic; a missing value never orders.
                !val.is_empty() && pred(val.cmp(rhs_raw))
            }
        }
        Some(NumericLit::Float(rf)) => {
            let Some(lf) = parse_finite_f64(val) else {
                return !val.is_empty() && pred(val.cmp(rhs_raw));
            };
            lf.partial_cmp(&rf).map(pred).unwrap_or(false)
        }
        // R3-a4-9: a missing value never orders against text either (`v < "abc"`).
        None => !val.is_empty() && pred(val.cmp(rhs_raw)),
    }
}

/// Pre-compiled `FilterExpr` tree ready for Tier-0 JSON eval, Gear-1 stripe eval, and `BinaryFuse8` pruning.
/// Convert a bare keyword containing `*`/`?` wildcards (`powershell*.exe`, `cmd?exe`) into an
/// unanchored dotall regex pattern (`(?s)...`) for case-insensitive matching across all engines.
pub fn keyword_glob_regex_pattern(needle: &str) -> String {
    let mut re = String::with_capacity(needle.len() + 8);
    re.push_str("(?s)");
    for ch in needle.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            other => re.push_str(&regex::escape(&other.to_string())),
        }
    }
    re
}

/// Compile a bare wildcard keyword (`*`/`?`) into a bounded case-insensitive dotall `Regex`.
/// Returns `None` when `needle_lower` contains no wildcards or fails size limits.
pub fn compile_keyword_glob_regex(needle_lower: &str) -> Option<Arc<regex::Regex>> {
    if !needle_lower.contains(['*', '?']) {
        return None;
    }
    let pat = keyword_glob_regex_pattern(needle_lower);
    regex::RegexBuilder::new(&pat)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .ok()
        .map(Arc::new)
}

#[derive(Debug, Clone)]
pub enum CompiledFilterNode {
    Compare {
        field: String,
        op: CompiledOp,
    },
    ArrayElemMatch {
        array_path: String,
        predicates: Vec<(String, CompiledOp)>,
    },
    Keyword {
        needle_lower: String,
        ac: Option<AhoCorasick>,
        /// Present when `needle_lower` contains bare interior wildcards (`*` / `?`, e.g.
        /// `powershell*.exe`, `cmd?exe`), compiled as an unanchored case-insensitive dotall regex.
        glob_re: Option<Arc<regex::Regex>>,
    },
    And(Vec<CompiledFilterNode>),
    Or(Vec<CompiledFilterNode>),
    Not(Box<CompiledFilterNode>),
    True,
}

/// Per-stripe schema-verified `BinaryFuse8` refutation plan for the inner expression of `Not(...)`.
///
/// Unlike bare `Keyword` predicates (which are field-agnostic and always sound over `StripeFilters`),
/// field-targeted `Compare` and `ArrayElemMatch` predicates MUST be verified against `StripeDirectory`
/// before accepting a `BinaryFuse8` refutation so parent objects, array containers, non-string
/// columns, polymorphic columns, and spilled/metadata JSON fields can NEVER cause a false-positive
/// proven-TRUE decision!
#[derive(Debug, Clone)]
enum NotFusePlan {
    AlwaysScan,
    Keyword(PruningPlan),
    CompareField {
        field: String,
        plan: PruningPlan,
        /// Used instead of `plan` when a candidate column may hold JSON text
        /// ([`FuseRefute::RawTokensOnly`]). `AlwaysScan` when that is not provably safe.
        json_text_plan: PruningPlan,
    },
    ArrayElemField {
        array_path: String,
        sub: String,
        plan: PruningPlan,
    },
    And(Vec<NotFusePlan>),
    Or(Vec<NotFusePlan>),
}

/// Precomputed per-node plan for proving a stripe 100% TRUE (0% false positives) via
/// `StripeDirectory` column zone maps (0 I/O) and `BinaryFuse8` refutation of `Not(...)` subtrees.
#[derive(Debug, Clone)]
enum ProvenTrueNode {
    AlwaysTrue,
    Never,
    ZoneCompare,
    Not {
        has_zone_refute: bool,
        fuse_plan: NotFusePlan,
    },
    And(Vec<ProvenTrueNode>),
    Or(Vec<ProvenTrueNode>),
}

/// One candidate value inside an [`IdFilterPlan::MetadataUid`] predicate.
#[derive(Debug, Clone)]
struct MetadataUidEntry {
    /// Parsed 16-byte UUID iff the value is a canonical 36-char hyphenated UUID (`8-4-4-4-12`).
    uuid: Option<[u8; 16]>,
    /// Sound raw-token + exact-value pruning plan for non-elided vendor `metadata.uid` strings
    /// (`metadata.uid != _id`), which are ALWAYS indexed in `raw_token_filter`.
    vendor_plan: PruningPlan,
}

/// Dedicated exact-UUID / `metadata.uid` pruning plan routed through segment/stripe `id_filter`
/// (`BinaryFuse16` + `id_ranges`) rather than relying solely on `raw_token_filter` (`NAN-6526`).
#[derive(Debug, Clone)]
enum IdFilterPlan {
    AlwaysScan,
    /// Exact `_id` / `id` (`COL_ID`) equality or bounded `IN` set against canonical UUIDs.
    PureId(Vec<[u8; 16]>),
    /// Exact `metadata.uid` equality or bounded `IN` set (handles BOTH elided `uid_eq_id` rows
    /// via `id_filter` AND non-equal vendor `metadata.uid` rows via `raw_token_filter`).
    MetadataUid(Vec<MetadataUidEntry>),
    And(Vec<IdFilterPlan>),
    Or(Vec<IdFilterPlan>),
}

/// Top-level compiled filter combining fast evaluation + precomputed `BinaryFuse8` pruning plans
/// (`pruning` = legacy-safe v0 plan; `pruning_v1` = extended 19-path L2/cold plan;
/// `pruning_v2` = v2 all-string & `Keyword` trigram plan), sound tri-state proven-TRUE plans
/// (`proven_true` / `proven_true_v1` / `proven_true_v2`) for `NOT(...)` fast paths, and
/// dedicated `id_filter_plan` routing for `_id` / `metadata.uid`.
#[derive(Debug, Clone)]
pub struct CompiledFilter {
    pub root: CompiledFilterNode,
    /// Legacy-safe (`trigram_index_version == 0`) pruning plan restricting trigram checks strictly
    /// to the original 13 `LEGACY_TRIGRAM_HUNT_PATHS` (0% FN on pre-rc.17 segments!).
    pub pruning: PruningPlan,
    /// Version-1 (`trigram_index_version == 1`, L2/cold filter diet) pruning plan restricting
    /// trigram checks to the 19 extended `TRIGRAM_HUNT_PATHS` + OCSF compat aliases (strict
    /// superset of the 13 legacy paths; bare `Keyword` & non-hunt paths fall back cleanly to scan).
    pub pruning_v1: PruningPlan,
    /// Version-2 (`trigram_index_version >= 2`, hot L0/L1 segments) pruning plan unlocking
    /// `AllTrigrams` across all string leaves (e.g. `http_request.url.path=/admin*`, `user_agent`,
    /// `dst_endpoint.hostname`) and bare `Keyword` substrings (`len >= 3`, e.g. `CurrentVersion`).
    pub pruning_v2: PruningPlan,
    /// Schema-guarded positive `BinaryFuse8`/`BinaryFuse16` pruning plans (P1-21): verify via
    /// `StripeDirectory` that every field-targeted predicate resolves to a proven scalar string
    /// column before accepting a raw-token / exact-value / trigram rejection so nested JSON
    /// objects (e.g. `actor.process.file` serialized with key `"path"`) are NEVER falsely pruned.
    schema_pruning: NotFusePlan,
    schema_pruning_v1: NotFusePlan,
    schema_pruning_v2: NotFusePlan,
    proven_true: ProvenTrueNode,
    proven_true_v1: ProvenTrueNode,
    proven_true_v2: ProvenTrueNode,
    id_filter_plan: IdFilterPlan,
    pub original: FilterExpr,
}

/// Abstraction over a decoded stripe's columns so `filter_eval.rs` runs vectorized evaluation without
/// tight coupling to storage internals (implemented by `gear1.rs` over `OCSF-Seg v1` stripes and by
/// unit tests over in-memory columnar fixtures).
pub trait StripeColumnView {
    /// Return the canonical (`""`-normalized) scalar string value for `(logical_field, row_idx)`.
    fn scalar_value(&self, field: &str, row_idx: usize) -> String;

    /// Zero-allocation scalar borrow fast path (overridden by `SegmentStripeView` to borrow
    /// directly from decoded UTF-8 columns without per-row `String` allocation).
    #[inline]
    fn scalar_value_cow(&self, field: &str, row_idx: usize) -> Cow<'_, str> {
        Cow::Owned(self.scalar_value(field, row_idx))
    }

    /// Return the element count for a nested array-of-structs `(array_path, row_idx)`.
    fn array_len(&self, array_path: &str, row_idx: usize) -> usize;

    /// Return the canonical (`""`-normalized) sub-field value for `(array_path, row_idx, elem_idx, sub_field)`.
    fn array_elem_value(
        &self,
        array_path: &str,
        row_idx: usize,
        elem_idx: usize,
        sub_field: &str,
    ) -> String;

    /// Check whether a bare `Keyword` matches ANY searchable string field on `row_idx`.
    fn row_matches_keyword(&self, row_idx: usize, predicate: &dyn Fn(&str) -> bool) -> bool;

    /// Optional comparison hook for dotted array-leaf fields (e.g. `file.hashes.value` without
    /// explicit `[]`). Returns `Some(matched)` when `field` resolves to a Dremel array leaf
    /// (containment semantics across elements; `""` if empty), or `None` to fall back to scalar.
    fn eval_array_leaf_compare(
        &self,
        _field: &str,
        _row_idx: usize,
        _op: &CompiledOp,
    ) -> Option<bool> {
        None
    }

    /// Optional fast-path borrow of a direct, non-polymorphic `ColumnValues::DictStrings`
    /// scalar column `(dict, codes, presence)` so filters evaluate leaf predicates ONCE per
    /// dictionary entry (`<= 4,096`) instead of per row (`8,192`).
    #[inline]
    fn dict_string_column(&self, _field: &str) -> Option<(&[String], &[u16], &PresenceBitmap)> {
        None
    }

    /// Optional fast-path borrow of a stripe-constant scalar value (e.g. single-source `source_type`,
    /// single-entry `class_name`, or provably absent non-unmapped scalar column -> `""`).
    #[inline]
    fn constant_scalar_value(&self, _field: &str) -> Option<&str> {
        None
    }

    /// Optional fast-path borrow of a non-polymorphic `ColumnValues::Int64` slice (`CP-5`).
    #[inline]
    fn int64_column(&self, _field: &str) -> Option<(&[i64], &PresenceBitmap)> {
        None
    }

    /// Optional fast-path borrow of a non-polymorphic `ColumnValues::UInt64` slice (`CP-5`).
    #[inline]
    fn uint64_column(&self, _field: &str) -> Option<(&[u64], &PresenceBitmap)> {
        None
    }

    /// Optional fast-path borrow of a non-polymorphic `ColumnValues::Float64` slice (`CP-5`).
    #[inline]
    fn float64_column(&self, _field: &str) -> Option<(&[f64], &PresenceBitmap)> {
        None
    }

    /// Optional fast-path borrow of a non-polymorphic `ColumnValues::Bool` slice (`CP-5`).
    #[inline]
    fn bool_column(&self, _field: &str) -> Option<(&[bool], &PresenceBitmap)> {
        None
    }

    /// Optional fast-path borrow of a non-polymorphic `ColumnValues::Ipv4` packed `u32` slice (`CP-4`).
    #[inline]
    fn ipv4_column(&self, _field: &str) -> Option<(&[u32], &PresenceBitmap)> {
        None
    }
}

impl CompiledFilter {
    /// Compile a `FilterExpr` into an accelerated `CompiledFilter` with Teddy prefilters, linear-time
    /// `regex-automata`, and a sound `BinaryFuse8` pruning plan.
    pub fn compile(expr: &FilterExpr) -> Result<Self> {
        let mut memo: HashMap<(usize, u8), Arc<CompiledInSet>> = HashMap::new();
        let mut regex_budget = RegexBudget::default();
        let root = compile_node_memo(expr, &mut memo, &mut regex_budget)?;
        let pruning = build_pruning_plan_with_version(&root, 0);
        let pruning_v1 = build_pruning_plan_with_version(&root, TRIGRAM_INDEX_VERSION_V1);
        let pruning_v2 = build_pruning_plan_with_version(&root, TRIGRAM_INDEX_VERSION_V2);
        let schema_pruning = build_schema_pruning_plan_with_version(&root, 0);
        let schema_pruning_v1 =
            build_schema_pruning_plan_with_version(&root, TRIGRAM_INDEX_VERSION_V1);
        let schema_pruning_v2 =
            build_schema_pruning_plan_with_version(&root, TRIGRAM_INDEX_VERSION_V2);
        let proven_true = build_proven_true_plan(&root, 0);
        let proven_true_v1 = build_proven_true_plan(&root, TRIGRAM_INDEX_VERSION_V1);
        let proven_true_v2 = build_proven_true_plan(&root, TRIGRAM_INDEX_VERSION_V2);
        let id_filter_plan = build_id_filter_plan(&root);
        Ok(Self {
            root,
            pruning,
            pruning_v1,
            pruning_v2,
            schema_pruning,
            schema_pruning_v1,
            schema_pruning_v2,
            proven_true,
            proven_true_v1,
            proven_true_v2,
            id_filter_plan,
            original: expr.clone(),
        })
    }

    /// Evaluate against a raw JSON object (Tier-0 ingest / verification). Missing fields materialize as `""`.
    pub fn eval_json(&self, doc: &Value) -> bool {
        eval_node_json(&self.root, doc, None)
    }

    /// Evaluate against a raw JSON object with `ocsf-compat` resolution (`1.8/1.9 <-> 2.0+`).
    pub fn eval_json_with_compat(
        &self,
        doc: &Value,
        version: OcsfVersion,
        class_uid: u32,
        source_type: Option<&str>,
    ) -> bool {
        eval_node_json(&self.root, doc, Some((version, class_uid, source_type)))
    }

    /// Vectorized evaluation over a stripe's columns. Returns sorted matching `row_idx` values.
    ///
    /// Pass `active_rows = Some(&indices)` to evaluate only over a pre-filtered RBAC / selection vector.
    pub fn eval_stripe(
        &self,
        view: &dyn StripeColumnView,
        row_count: usize,
        active_rows: Option<&[u32]>,
    ) -> Vec<u32> {
        match &self.root {
            CompiledFilterNode::True => match active_rows {
                Some(rows) => rows.to_vec(),
                None => (0..row_count as u32).collect(),
            },
            _ => {
                let mut matches = Vec::new();
                match active_rows {
                    Some(rows) => {
                        for &r in rows {
                            if eval_node_stripe(&self.root, view, r as usize) {
                                matches.push(r);
                            }
                        }
                    }
                    None => {
                        for r in 0..row_count {
                            if eval_node_stripe(&self.root, view, r) {
                                matches.push(r as u32);
                            }
                        }
                    }
                }
                matches
            }
        }
    }

    /// Evaluate stripe-level `BinaryFuse8` pruning plan. Returns `false` iff guaranteed 0 matches.
    pub fn may_match_stripe<FT, FG>(&self, has_token: FT, has_trigram: FG) -> bool
    where
        FT: Fn(&str) -> bool,
        FG: Fn(&[u8; 3]) -> bool,
    {
        self.pruning.may_match(&has_token, &has_trigram)
    }

    /// Evaluate stripe-level `BinaryFuse8` pruning plan with full exact-value support (`<0.4%` FP on IPs/UUIDs/hashes).
    ///
    /// Defaults safely to the legacy (`trigram_index_version == 0`) pruning plan so callers that do
    /// not inspect `SegmentFooter::trigram_index_version` never false-negative on pre-rc.17 segments.
    pub fn may_match_stripe_full<FT, FV, FG>(
        &self,
        has_token: FT,
        has_exact_value: FV,
        has_trigram: FG,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
        FG: Fn(&[u8; 3]) -> bool,
    {
        self.pruning
            .may_match_full(&has_token, &has_exact_value, &has_trigram)
    }

    /// Return the sound [`PruningPlan`] for a segment with `SegmentFooter::trigram_index_version`.
    #[inline]
    pub fn pruning_for_version(&self, trigram_index_version: u8) -> &PruningPlan {
        if trigram_index_version >= TRIGRAM_INDEX_VERSION_V2 {
            &self.pruning_v2
        } else if trigram_index_version >= TRIGRAM_INDEX_VERSION_V1 {
            &self.pruning_v1
        } else {
            &self.pruning
        }
    }

    /// Version-aware stripe pruning against `BinaryFuse8` membership checks (`0%` FN across
    /// legacy `trigram_index_version == 0`, L2/cold `== 1`, and hot full-JSON `>= 2` segments).
    pub fn may_match_stripe_with_version<FT, FV, FG>(
        &self,
        trigram_index_version: u8,
        has_token: FT,
        has_exact_value: FV,
        has_trigram: FG,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
        FG: Fn(&[u8; 3]) -> bool,
    {
        self.pruning_for_version(trigram_index_version)
            .may_match_full(&has_token, &has_exact_value, &has_trigram)
    }

    #[inline]
    fn schema_pruning_for_version(&self, trigram_index_version: u8) -> &NotFusePlan {
        if trigram_index_version >= TRIGRAM_INDEX_VERSION_V2 {
            &self.schema_pruning_v2
        } else if trigram_index_version >= TRIGRAM_INDEX_VERSION_V1 {
            &self.schema_pruning_v1
        } else {
            &self.schema_pruning
        }
    }

    /// Zero-I/O check whether this filter has at least one schema-safe `BinaryFuse8` pruning
    /// condition on `s_dir` (P1-21: returns `false` when targeted fields are JSON objects/arrays
    /// or non-string/spilled columns in `s_dir`).
    ///
    /// Conservatively assumes the parent segment may have spilled root columns when callers do
    /// not pass segment-level schema state; prefer [`Self::can_prune_stripe_with_schema_for_segment`]
    /// when a `SegmentReader` is available.
    #[inline]
    pub fn can_prune_stripe_with_schema(
        &self,
        s_dir: &StripeDirectory,
        trigram_index_version: u8,
    ) -> bool {
        self.can_prune_stripe_with_schema_for_segment(s_dir, trigram_index_version, true)
    }

    /// Segment-aware counterpart to [`Self::can_prune_stripe_with_schema`] (Fable P1-1 / CRE P0-3):
    /// threads `segment_may_have_spilled_root` (`SegmentReader::may_have_spilled_root_columns()`)
    /// so `< 480`-column OCSF 1.x segments with `unmapped_tail` remain bloom-prunable while
    /// `>= 480`-column multi-stripe segments conservatively refuse refutation on stripes carrying
    /// `unmapped_tail` even if that stripe has `< 480` local columns.
    #[inline]
    pub fn can_prune_stripe_with_schema_for_segment(
        &self,
        s_dir: &StripeDirectory,
        trigram_index_version: u8,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        self.schema_pruning_for_version(trigram_index_version)
            .can_refute_in_stripe(s_dir, segment_may_have_spilled_root)
    }

    /// Schema-guarded stripe pruning against `StripeDirectory` + `StripeFilters` (P1-21):
    /// refuses to prune field-targeted predicates unless `s_dir` proves the field is a plain
    /// scalar string leaf (never a nested JSON object whose keys are omitted from raw postings).
    ///
    /// Conservatively assumes `segment_may_have_spilled_root = true` when callers do not pass
    /// segment-level schema state; prefer [`Self::may_match_stripe_with_schema_for_segment`]
    /// when a `SegmentReader` is available.
    #[inline]
    pub fn may_match_stripe_with_schema(
        &self,
        s_dir: &StripeDirectory,
        filters: &StripeFilters,
        trigram_index_version: u8,
    ) -> bool {
        self.may_match_stripe_with_schema_for_segment(s_dir, filters, trigram_index_version, true)
    }

    /// Segment-aware counterpart to [`Self::may_match_stripe_with_schema`] (Fable P1-1 / CRE P0-3).
    #[inline]
    pub fn may_match_stripe_with_schema_for_segment(
        &self,
        s_dir: &StripeDirectory,
        filters: &StripeFilters,
        trigram_index_version: u8,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        self.schema_pruning_for_version(trigram_index_version)
            .may_match_in_stripe(s_dir, filters, segment_may_have_spilled_root)
    }

    /// Build a schema-free packfile-safe pruning plan (`PruningPlan`) that never emits
    /// `ExactValue` (`required_values`) or `AllTrigrams` (`required_trigrams`) for `unmapped`,
    /// `unmapped.*`, `ext`, `ext.*`, bare-unmapped-eligible names, or dotted paths that may live
    /// inside JSON-encoded string columns (preserving `AllRawTokens` where 0% FN holds).
    pub fn packfile_pruning_plan(&self) -> PruningPlan {
        build_packfile_pruning_plan(&self.root)
    }

    /// Zero-I/O check whether segment-level raw-token `BinaryFuse16` pruning is schema-safe
    /// across EVERY stripe of a segment (P1-21 + Fable P1-1 / CRE P0-3).
    #[inline]
    pub fn can_prune_segment_raw_tokens(&self, stripes: &[StripeDirectory]) -> bool {
        self.can_prune_segment_raw_tokens_for_segment(
            stripes,
            stripes_may_have_spilled_root(stripes),
        )
    }

    /// Segment-aware O(1)-flag counterpart to [`Self::can_prune_segment_raw_tokens`] using
    /// precomputed `SegmentReader::may_have_spilled_root_columns()`.
    #[inline]
    pub fn can_prune_segment_raw_tokens_for_segment(
        &self,
        stripes: &[StripeDirectory],
        segment_may_have_spilled_root: bool,
    ) -> bool {
        self.schema_pruning
            .can_prune_raw_tokens_in_segment(stripes, segment_may_have_spilled_root)
    }

    /// Schema-guarded segment-level raw-token `BinaryFuse16` pruning check (P1-21 + Fable P1-1).
    /// Returns `false` iff guaranteed 0 matches across all stripes with 0% false negatives even
    /// for nested JSON object key searches and multi-stripe spilled root fields.
    #[inline]
    pub fn may_match_segment_raw_tokens<FT, FV>(
        &self,
        stripes: &[StripeDirectory],
        has_token: FT,
        has_exact_value: FV,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
    {
        self.may_match_segment_raw_tokens_for_segment(
            stripes,
            stripes_may_have_spilled_root(stripes),
            has_token,
            has_exact_value,
        )
    }

    /// Segment-aware O(1)-flag counterpart to [`Self::may_match_segment_raw_tokens`] using
    /// precomputed `SegmentReader::may_have_spilled_root_columns()`.
    #[inline]
    pub fn may_match_segment_raw_tokens_for_segment<FT, FV>(
        &self,
        stripes: &[StripeDirectory],
        segment_may_have_spilled_root: bool,
        has_token: FT,
        has_exact_value: FV,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
    {
        self.schema_pruning.may_match_raw_tokens_in_segment(
            stripes,
            segment_may_have_spilled_root,
            &has_token,
            &has_exact_value,
        )
    }

    /// Zero-I/O per-stripe column zone-map & enum-bitmask pruning check against `StripeDirectory`
    /// (`min_u64`/`max_u64`/`small_int_mask`). Call BEFORE fetching `StripeFilters`!
    #[inline]
    pub fn may_match_stripe_zone_map(&self, s_dir: &StripeDirectory) -> bool {
        self.may_match_stripe_zone_map_for_segment(s_dir, false)
    }

    /// Segment-aware counterpart to [`Self::may_match_stripe_zone_map`] taking
    /// `SegmentReader::may_have_spilled_root_columns()`.
    #[inline]
    pub fn may_match_stripe_zone_map_for_segment(
        &self,
        s_dir: &StripeDirectory,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        stripe_column_zone_map_may_match_for_segment(s_dir, self, segment_may_have_spilled_root)
    }

    #[inline]
    fn proven_true_plan_for_version(&self, trigram_index_version: u8) -> &ProvenTrueNode {
        if trigram_index_version >= TRIGRAM_INDEX_VERSION_V2 {
            &self.proven_true_v2
        } else if trigram_index_version >= TRIGRAM_INDEX_VERSION_V1 {
            &self.proven_true_v1
        } else {
            &self.proven_true
        }
    }

    /// Returns `true` iff this filter has a non-trivial `_id` / `metadata.uid` `id_filter` plan.
    #[inline]
    pub fn has_id_filter_plan(&self) -> bool {
        !matches!(self.id_filter_plan, IdFilterPlan::AlwaysScan)
    }

    /// Zero-I/O segment-level `_id` / `metadata.uid` pruning via `SegmentReader::may_contain_id`
    /// (`0%` FN: prunes `metadata.uid` at segment level ONLY when every stripe is proven
    /// `ExclusiveEqId` via `ALL_UID_EQ_ID_MARK` or absence of vendor `metadata.uid`).
    #[inline]
    pub fn may_match_segment_id_filter_zero_io(&self, seg: &SegmentReader) -> bool {
        self.id_filter_plan.may_match_segment_zero_io(seg)
    }

    /// Zero-I/O check whether reading `seg_raw_filter` can prune `MixedOrLegacyString`
    /// `metadata.uid` predicates on `seg` (returns `false` when `id_filter` already matched
    /// so we never waste an I/O read on a segment that must scan anyway).
    #[inline]
    pub fn can_prune_segment_id_filter_with_raw(&self, seg: &SegmentReader) -> bool {
        self.id_filter_plan.can_prune_segment_with_raw(seg)
    }

    /// Combined segment-level `id_filter` + `seg_raw_filter` pruning for `metadata.uid` on
    /// segments with mixed/legacy `metadata.uid` columns (`0%` FN across both `uid_eq_id` and
    /// non-equal vendor `metadata.uid` values).
    #[inline]
    pub fn may_match_segment_id_filter_with_raw<FT, FV>(
        &self,
        seg: &SegmentReader,
        has_token: FT,
        has_exact_value: FV,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
    {
        self.id_filter_plan
            .may_match_segment_with_raw(seg, &has_token, &has_exact_value)
    }

    /// Zero-I/O per-stripe `_id` / `metadata.uid` pruning via `SegmentReader::may_contain_id_in_stripe`
    /// (`0%` FN: prunes `metadata.uid` in 0 I/O when `s_dir` is `ExclusiveEqId`).
    #[inline]
    pub fn may_match_stripe_id_filter_zero_io(
        &self,
        seg: &SegmentReader,
        s_dir: &StripeDirectory,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        self.id_filter_plan
            .may_match_stripe_zero_io(seg, s_dir, segment_may_have_spilled_root)
    }

    /// Zero-I/O gate: returns `true` iff fetching `StripeFilters` for `s_dir` can soundly prune
    /// a `MixedOrLegacyString` `metadata.uid` predicate (when `id_filter` did not hit).
    #[inline]
    pub fn can_prune_stripe_id_filter_with_filters(
        &self,
        seg: &SegmentReader,
        s_dir: &StripeDirectory,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        self.id_filter_plan
            .can_prune_stripe_with_filters(seg, s_dir, segment_may_have_spilled_root)
    }

    /// Combined per-stripe `id_filter` + `StripeFilters` pruning for `metadata.uid` (`0%` FN on
    /// both elided `uid_eq_id` rows and non-equal vendor `metadata.uid` rows).
    #[inline]
    pub fn may_match_stripe_id_filter_with_filters(
        &self,
        seg: &SegmentReader,
        s_dir: &StripeDirectory,
        filters: &StripeFilters,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        self.id_filter_plan.may_match_stripe_with_filters(
            seg,
            s_dir,
            filters,
            segment_may_have_spilled_root,
        )
    }

    /// Returns `true` iff this filter has a sound `Not(...)` `BinaryFuse8` proven-TRUE plan that
    /// can prove stripes 100% matching by reading `StripeFilters` (for `trigram_index_version`).
    ///
    /// Always call on the unwidened `CompiledFilter` (e.g. `CiCompiledFilter::inner`), NEVER on
    /// `widened_inner` where CIDR/non-ASCII predicates were replaced with `FilterExpr::True`.
    #[inline]
    pub fn can_prove_true_from_filters(&self, trigram_index_version: u8) -> bool {
        self.proven_true_plan_for_version(trigram_index_version)
            .needs_filters_for_proof()
    }

    /// Zero-I/O check: returns `true` iff EVERY row in `s_dir` is mathematically guaranteed to
    /// match this filter from `StripeDirectory` zone maps alone (0% false positives).
    #[inline]
    pub fn proven_true_stripe_zone_map(&self, s_dir: &StripeDirectory) -> bool {
        self.proven_true_stripe_zone_map_for_segment(s_dir, false)
    }

    /// Segment-aware counterpart to [`Self::proven_true_stripe_zone_map`] taking
    /// `SegmentReader::may_have_spilled_root_columns()`.
    #[inline]
    pub fn proven_true_stripe_zone_map_for_segment(
        &self,
        s_dir: &StripeDirectory,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        eval_proven_true_zone_only(
            &self.proven_true,
            &self.root,
            s_dir,
            segment_may_have_spilled_root,
        )
    }

    /// Zero-I/O per-stripe gate: returns `true` iff fetching `StripeFilters` for `s_dir` can
    /// prove 100% of rows match (and zone maps alone haven't already failed a sibling `AND`
    /// conjunct, such as a straddling time bound!).
    ///
    /// Conservatively assumes `segment_may_have_spilled_root = true`; prefer
    /// [`Self::can_prove_true_stripe_with_filters_for_segment`] when a `SegmentReader` is available.
    #[inline]
    pub fn can_prove_true_stripe_with_filters(
        &self,
        s_dir: &StripeDirectory,
        trigram_index_version: u8,
    ) -> bool {
        self.can_prove_true_stripe_with_filters_for_segment(s_dir, trigram_index_version, true)
    }

    /// Segment-aware counterpart to [`Self::can_prove_true_stripe_with_filters`].
    #[inline]
    pub fn can_prove_true_stripe_with_filters_for_segment(
        &self,
        s_dir: &StripeDirectory,
        trigram_index_version: u8,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        let plan = self.proven_true_plan_for_version(trigram_index_version);
        plan.needs_filters_for_proof()
            && !eval_proven_true_zone_only(
                plan,
                &self.root,
                s_dir,
                segment_may_have_spilled_root,
            )
            && eval_proven_true_possible_with_filters(
                plan,
                &self.root,
                s_dir,
                segment_may_have_spilled_root,
            )
    }

    /// Sound tri-state proven-TRUE check against `StripeDirectory` zone maps + `StripeFilters`
    /// (`BinaryFuse8` raw-token + exact-value + version-aware trigram filters).
    ///
    /// **Strict 0.000% false-positive guarantee:** if this returns `true`, EVERY row in `s_dir`
    /// MUST satisfy `self` (including under `CiCompiledFilter` case-insensitive + CIDR semantics),
    /// enabling Gear-1 to skip filter-column decompression and emit O(1) counts/histograms!
    ///
    /// Conservatively assumes `segment_may_have_spilled_root = true`; prefer
    /// [`Self::proven_true_stripe_with_version_for_segment`] when a `SegmentReader` is available.
    #[inline]
    pub fn proven_true_stripe_with_version(
        &self,
        s_dir: &StripeDirectory,
        filters: &StripeFilters,
        trigram_index_version: u8,
    ) -> bool {
        self.proven_true_stripe_with_version_for_segment(
            s_dir,
            filters,
            trigram_index_version,
            true,
        )
    }

    /// Segment-aware counterpart to [`Self::proven_true_stripe_with_version`].
    #[inline]
    pub fn proven_true_stripe_with_version_for_segment(
        &self,
        s_dir: &StripeDirectory,
        filters: &StripeFilters,
        trigram_index_version: u8,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        eval_proven_true_with_filters(
            self.proven_true_plan_for_version(trigram_index_version),
            &self.root,
            s_dir,
            filters,
            segment_may_have_spilled_root,
        )
    }

    /// Return all logical scalar fields referenced by this filter.
    pub fn referenced_scalar_fields(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        collect_scalar_fields(&self.original, &mut out);
        out
    }

    /// Return all nested array paths referenced by `ArrayElemMatch` (or `arr[].sub` compares).
    pub fn referenced_array_paths(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        collect_array_paths(&self.original, &mut out);
        out
    }

    /// Return a map of `array_path -> set of referenced child leaf columns` so storage can read
    /// ONLY the needed child columns via `read_array_struct_columns` (skipping unused siblings!).
    /// An empty child key (`""`) denotes a primitive array element (`"$value"`).
    pub fn referenced_array_columns(&self) -> std::collections::BTreeMap<String, BTreeSet<String>> {
        let mut out = std::collections::BTreeMap::new();
        collect_array_columns(&self.original, &mut out);
        out
    }

    /// True if the filter includes a bare `Keyword` that searches across all text fields.
    pub fn needs_all_text(&self) -> bool {
        has_keyword(&self.original)
    }

    /// If the top-level filter is an `AND` containing BOTH non-keyword conjuncts and at least one
    /// keyword-bearing conjunct, split into `(non_keyword_prefilter, keyword_postfilter)` so
    /// stripe scans can evaluate cheap scalar/array conjuncts BEFORE decompressing every text
    /// column and array in the stripe!
    pub fn split_non_keyword_prefilter(&self) -> Option<(CompiledFilter, CompiledFilter)> {
        let FilterExpr::And(children) = &self.original else {
            return None;
        };
        let mut non_kw = Vec::new();
        let mut kw = Vec::new();
        for c in children {
            if has_keyword(c) {
                kw.push(c.clone());
            } else {
                non_kw.push(c.clone());
            }
        }
        if non_kw.is_empty() || kw.is_empty() {
            return None;
        }
        let pre_expr = if non_kw.len() == 1 {
            non_kw.pop().unwrap()
        } else {
            FilterExpr::And(non_kw)
        };
        let post_expr = if kw.len() == 1 {
            kw.pop().unwrap()
        } else {
            FilterExpr::And(kw)
        };
        let pre = CompiledFilter::compile(&pre_expr).ok()?;
        let post = CompiledFilter::compile(&post_expr).ok()?;
        Some((pre, post))
    }

    /// If the top-level filter is an `AND` containing BOTH cheap selective scalar conjuncts
    /// (e.g. `process.name = "net.exe"`, `status_id = 2`, `src_endpoint.ip IN (...)`) AND
    /// expensive text/regex/contains/bulk-text/array conjuncts on additional columns (e.g.
    /// `process.cmd_line =~ /.../i`, `message contains "..."`), split into
    /// `(cheap_prefilter, expensive_postfilter)` so stripe scans load & evaluate ONLY the cheap
    /// columns first and skip decompressing heavy columns completely on 0-hit stripes.
    pub fn split_selective_prefilter(&self) -> Option<(CompiledFilter, CompiledFilter)> {
        if !matches!(self.original, FilterExpr::And(_)) || self.needs_all_text() {
            return None;
        }
        let mut flat = Vec::new();
        flatten_and_exprs(&self.original, &mut flat);
        if flat.len() < 2 {
            return None;
        }

        let mut cheap = Vec::new();
        let mut expensive = Vec::new();
        let mut has_selective_cheap = false;
        for c in flat {
            if is_expensive_conjunct(c) {
                expensive.push(c.clone());
            } else {
                let (is_cheap, is_selective) = classify_cheap_conjunct(c);
                if is_cheap {
                    cheap.push(c.clone());
                    has_selective_cheap |= is_selective;
                } else {
                    expensive.push(c.clone());
                }
            }
        }
        if cheap.is_empty() || expensive.is_empty() || !has_selective_cheap {
            return None;
        }
        let cheap_expr = if cheap.len() == 1 {
            cheap.pop().unwrap()
        } else {
            FilterExpr::And(cheap)
        };
        let exp_expr = if expensive.len() == 1 {
            expensive.pop().unwrap()
        } else {
            FilterExpr::And(expensive)
        };
        let cheap_cf = CompiledFilter::compile(&cheap_expr).ok()?;
        let exp_cf = CompiledFilter::compile(&exp_expr).ok()?;

        // Only split when the expensive phase actually avoids loading at least one column or array
        // not already needed by the cheap phase.
        let cheap_scalars = cheap_cf.referenced_scalar_fields();
        let avoids_scalar = exp_cf
            .referenced_scalar_fields()
            .iter()
            .any(|f| !cheap_scalars.contains(f));
        let avoids_array = !exp_cf.referenced_array_paths().is_empty();
        if !avoids_scalar && !avoids_array {
            return None;
        }
        Some((cheap_cf, exp_cf))
    }
}

fn flatten_and_exprs<'a>(expr: &'a FilterExpr, out: &mut Vec<&'a FilterExpr>) {
    match expr {
        FilterExpr::And(children) => {
            for c in children {
                flatten_and_exprs(c, out);
            }
        }
        other => out.push(other),
    }
}

fn is_heavy_bulk_text_field(field: &str) -> bool {
    matches!(
        field,
        "raw_data"
            | "message"
            | "unmapped_tail"
            | "process.cmd_line"
            | "process.command_line"
            | "actor.process.cmd_line"
            | "actor.process.command_line"
            | "process.parent_process.cmd_line"
            | "process.parent_process.command_line"
            | "http_request.url.url_string"
            | "http_request.url.full_url"
            | "url.url_string"
            | "url.full_url"
    )
}

fn is_time_bound_field(field: &str) -> bool {
    matches!(
        field,
        "event_time_ms"
            | "_event_time_ms"
            | "time"
            | "ingest_time_ms"
            | "_ingest_time_ms"
    )
}

/// Returns `(is_cheap_scalar, is_selective_non_time)` for a top-level `AND` conjunct.
fn classify_cheap_conjunct(expr: &FilterExpr) -> (bool, bool) {
    match expr {
        FilterExpr::True => (true, false),
        FilterExpr::Compare { field, op, .. } => {
            if split_array_bracket_path(field).is_some() || is_heavy_bulk_text_field(field) {
                return (false, false);
            }
            match op {
                CmpOp::Eq => (true, !is_time_bound_field(field)),
                CmpOp::Neq | CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte => {
                    (true, !is_time_bound_field(field))
                }
                CmpOp::Contains
                | CmpOp::ContainsIgnoreCase
                | CmpOp::Regex
                | CmpOp::RegexIgnoreCase => (false, false),
            }
        }
        FilterExpr::InSet { field, .. } => {
            if split_array_bracket_path(field).is_some() || is_heavy_bulk_text_field(field) {
                (false, false)
            } else {
                (true, !is_time_bound_field(field))
            }
        }
        FilterExpr::Or(children) if !children.is_empty() && children.len() <= 16 => {
            let mut all_cheap = true;
            let mut any_selective = false;
            for c in children {
                let (cheap, sel) = classify_cheap_conjunct(c);
                if !cheap {
                    all_cheap = false;
                    break;
                }
                any_selective |= sel;
            }
            (all_cheap, all_cheap && any_selective)
        }
        FilterExpr::Not(inner) => {
            let (cheap, _) = classify_cheap_conjunct(inner);
            (cheap, false)
        }
        FilterExpr::Keyword(_)
        | FilterExpr::ArrayElemMatch { .. }
        | FilterExpr::And(_)
        | FilterExpr::Or(_) => (false, false),
    }
}

fn is_expensive_conjunct(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Compare { field, op, .. } => {
            matches!(
                op,
                CmpOp::Contains
                    | CmpOp::ContainsIgnoreCase
                    | CmpOp::Regex
                    | CmpOp::RegexIgnoreCase
            ) || is_heavy_bulk_text_field(field)
                || split_array_bracket_path(field).is_some()
        }
        FilterExpr::ArrayElemMatch { .. } | FilterExpr::Keyword(_) => true,
        FilterExpr::And(cs) | FilterExpr::Or(cs) => cs.iter().any(is_expensive_conjunct),
        FilterExpr::Not(inner) => is_expensive_conjunct(inner),
        FilterExpr::InSet { field, .. } => {
            is_heavy_bulk_text_field(field) || split_array_bracket_path(field).is_some()
        }
        FilterExpr::True => false,
    }
}

/// Heuristic per-row evaluation cost for short-circuit `AND` ordering (cheapest first!).
fn compiled_node_cost(node: &CompiledFilterNode) -> u32 {
    match node {
        CompiledFilterNode::True => 0,
        CompiledFilterNode::Compare { field, op } => {
            if split_array_bracket_path(field).is_some() {
                return 30;
            }
            match op {
                CompiledOp::Eq(_)
                | CompiledOp::Neq(_)
                | CompiledOp::Gt { .. }
                | CompiledOp::Gte { .. }
                | CompiledOp::Lt { .. }
                | CompiledOp::Lte { .. } => 1,
                CompiledOp::InSet(_) => 2,
                CompiledOp::Contains { .. } | CompiledOp::ContainsIgnoreCase { .. } => 10,
                CompiledOp::Regex(_) => 20,
            }
        }
        CompiledFilterNode::ArrayElemMatch { .. } => 35,
        CompiledFilterNode::Not(inner) => compiled_node_cost(inner).saturating_add(1),
        CompiledFilterNode::Or(children) => children
            .iter()
            .map(compiled_node_cost)
            .max()
            .unwrap_or(0)
            .saturating_add(2),
        CompiledFilterNode::And(children) => {
            children.iter().map(compiled_node_cost).max().unwrap_or(0)
        }
        CompiledFilterNode::Keyword { .. } => 100,
    }
}

fn flatten_or_refs<'a>(expr: &'a FilterExpr, out: &mut Vec<&'a FilterExpr>) {
    match expr {
        FilterExpr::Or(children) => {
            for c in children {
                flatten_or_refs(c, out);
            }
        }
        other => out.push(other),
    }
}

/// Discriminant matching [`CompatAdapter::normalize_enum_value`] so columns that share an
/// `Arc<Vec<String>>` and the same enum-normalization rule reuse ONE `Arc<CompiledInSet>` (Opus 5.5 M2).
#[inline]
fn enum_norm_memo_tag(field: &str) -> u8 {
    match field {
        "status_id" => 1,
        "disposition_id" => 2,
        "action_id" => 3,
        "severity_id" => 4,
        "auth_factor.type_id" => 5,
        _ => 0,
    }
}

fn compile_node_memo(
    expr: &FilterExpr,
    memo: &mut HashMap<(usize, u8), Arc<CompiledInSet>>,
    regex_budget: &mut RegexBudget,
) -> Result<CompiledFilterNode> {
    Ok(match expr {
        FilterExpr::Compare { field, op, value } => {
            regex_budget.charge(op, value)?;
            CompiledFilterNode::Compare {
                field: field.clone(),
                op: CompiledOp::compile_for_field(field, op, value)?,
            }
        }
        FilterExpr::InSet { field, values } => {
            if values.is_empty() {
                CompiledFilterNode::Not(Box::new(CompiledFilterNode::True))
            } else if values.len() == 1 {
                CompiledFilterNode::Compare {
                    field: field.clone(),
                    op: CompiledOp::compile_for_field(field, &CmpOp::Eq, &values[0])?,
                }
            } else {
                let key = (Arc::as_ptr(values) as usize, enum_norm_memo_tag(field));
                let compiled_set = if let Some(existing) = memo.get(&key) {
                    Arc::clone(existing)
                } else {
                    let built = Arc::new(CompiledInSet::from_normalized(
                        values
                            .iter()
                            .map(|v| CompatAdapter::normalize_enum_value(field, v)),
                    ));
                    memo.insert(key, Arc::clone(&built));
                    built
                };
                if compiled_set.len() == 1 && compiled_set.pruning_values.len() == 1 {
                    CompiledFilterNode::Compare {
                        field: field.clone(),
                        op: CompiledOp::Eq(compiled_set.pruning_values[0].clone()),
                    }
                } else {
                    CompiledFilterNode::Compare {
                        field: field.clone(),
                        op: CompiledOp::InSet(compiled_set),
                    }
                }
            }
        }
        FilterExpr::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let mut compiled_preds = Vec::with_capacity(predicates.len());
            for (sub, op, val) in predicates {
                regex_budget.charge(op, val)?;
                let eff_field = if sub.is_empty() {
                    array_path.as_str()
                } else {
                    sub.as_str()
                };
                compiled_preds.push((
                    sub.clone(),
                    CompiledOp::compile_for_field(eff_field, op, val)?,
                ));
            }
            CompiledFilterNode::ArrayElemMatch {
                array_path: array_path.clone(),
                predicates: compiled_preds,
            }
        }
        FilterExpr::Keyword(kw) => {
            let needle_lower = kw.to_lowercase();
            let glob_re = compile_keyword_glob_regex(&needle_lower);
            let is_ascii = kw.is_ascii() && needle_lower.is_ascii();
            let ac = if glob_re.is_some() || needle_lower.is_empty() || !is_ascii {
                None
            } else {
                Some(
                    build_literal_matcher(true, &[&needle_lower])?,
                )
            };
            CompiledFilterNode::Keyword {
                needle_lower,
                ac,
                glob_re,
            }
        }
        FilterExpr::And(children) => {
            let mut out = Vec::with_capacity(children.len());
            for c in children {
                out.push(compile_node_memo(c, memo, regex_budget)?);
            }
            // Short-circuit cheapest predicates first (exact scalar/dict compares -> InSet -> OR of compares
            // -> contains/regex/array -> Keyword LAST).
            out.sort_by_key(compiled_node_cost);
            CompiledFilterNode::And(out)
        }
        FilterExpr::Or(children) => {
            // Flatten nested `Or`s and lower same-field `Eq` chains (e.g. 10,000-element watchlist
            // `InList` compiled into `Or`) into a single `O(1)` `CompiledOp::InSet(Arc<CompiledInSet>)`!
            let mut flat = Vec::with_capacity(children.len());
            for c in children {
                flatten_or_refs(c, &mut flat);
            }
            let mut eq_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut other_nodes: Vec<CompiledFilterNode> = Vec::new();
            for item in flat {
                match item {
                    FilterExpr::Compare {
                        field,
                        op: CmpOp::Eq,
                        value,
                    } => {
                        let norm_val = CompatAdapter::normalize_enum_value(field, value);
                        eq_groups.entry(field.clone()).or_default().push(norm_val);
                    }
                    other => {
                        other_nodes.push(compile_node_memo(other, memo, regex_budget)?);
                    }
                }
            }
            let mut out = Vec::with_capacity(eq_groups.len() + other_nodes.len());
            for (field, vals) in eq_groups {
                let compiled_set = CompiledInSet::from_normalized(vals);
                if compiled_set.len() == 1 && compiled_set.pruning_values.len() == 1 {
                    out.push(CompiledFilterNode::Compare {
                        field,
                        op: CompiledOp::Eq(compiled_set.pruning_values[0].clone()),
                    });
                } else {
                    out.push(CompiledFilterNode::Compare {
                        field,
                        op: CompiledOp::InSet(Arc::new(compiled_set)),
                    });
                }
            }
            out.extend(other_nodes);
            out.sort_by_key(compiled_node_cost);
            if out.len() == 1 {
                out.pop().unwrap()
            } else {
                CompiledFilterNode::Or(out)
            }
        }
        FilterExpr::Not(inner) => CompiledFilterNode::Not(Box::new(compile_node_memo(inner, memo, regex_budget)?)),
        FilterExpr::True => CompiledFilterNode::True,
    })
}

fn is_legacy_trigram_indexed(clean_field: &str) -> bool {
    is_legacy_trigram_indexed_path(clean_field) || CompatAdapter::is_trigram_indexed(clean_field)
}

fn is_v1_trigram_indexed(clean_field: &str) -> bool {
    is_v1_trigram_indexed_path(clean_field) || is_legacy_trigram_indexed(clean_field)
}

#[inline]
fn field_trigram_indexed_for_version(clean_field: &str, trigram_index_version: u8) -> bool {
    if trigram_index_version >= TRIGRAM_INDEX_VERSION_V2 {
        true
    } else if trigram_index_version >= TRIGRAM_INDEX_VERSION_V1 {
        is_v1_trigram_indexed(clean_field)
    } else {
        is_legacy_trigram_indexed(clean_field)
    }
}

fn build_pruning_plan_with_version(
    node: &CompiledFilterNode,
    trigram_index_version: u8,
) -> PruningPlan {
    let v2 = trigram_index_version >= TRIGRAM_INDEX_VERSION_V2;
    match node {
        CompiledFilterNode::True | CompiledFilterNode::Not(_) => PruningPlan::AlwaysScan,
        CompiledFilterNode::Keyword {
            needle_lower,
            glob_re,
            ..
        } => {
            if glob_re.is_some() {
                // Bare wildcard keyword (`powershell*.exe`, `cmd?exe`): NEVER hash `*`/`?`
                // into tokens/trigrams! On v2 segments we can still prune safely using only
                // trigrams from literal non-numeric ASCII pieces >= 3 chars.
                if !v2 {
                    return PruningPlan::AlwaysScan;
                }
                let mut all_tris: Vec<[u8; 3]> = Vec::new();
                for piece in needle_lower.split(['*', '?']) {
                    if piece.len() < 3
                        || !piece.is_ascii()
                        || is_likely_json_number_or_bool(piece)
                        || could_be_json_number_substring(piece)
                        || could_be_uuid_substring(piece)
                    {
                        continue;
                    }
                    all_tris.extend(extract_trigrams(piece));
                }
                all_tris.sort_unstable();
                all_tris.dedup();
                return if all_tris.is_empty() {
                    PruningPlan::AlwaysScan
                } else {
                    PruningPlan::AllTrigrams(all_tris)
                };
            }
            if !needle_lower.is_ascii()
                || is_likely_json_number_or_bool(needle_lower)
                || (v2 && could_be_json_number_substring(needle_lower))
                || could_be_uuid_substring(needle_lower)
            {
                return PruningPlan::AlwaysScan;
            }
            let mut checks = Vec::new();
            // Keyword is a SUBSTRING search (`contains(lower(s), lower(needle))`), so ONLY tokens
            // strictly bounded on BOTH sides by non-alnum chars are guaranteed to exist as whole
            // raw tokens in `BinaryFuse8` (prevents false negatives on `"powersh"` / `"198.51.10"`!).
            let toks = extract_bounded_interior_tokens(needle_lower);
            if !toks.is_empty() {
                checks.push(PruningPlan::AllRawTokens(toks));
            }
            if v2 {
                // On `trigram_index_version >= 2` segments, ALL string leaves (plus `source_type`,
                // `ocsf_version`, and `"true"`/`"false"` bools) are trigram-indexed with a safe
                // `MatchAll` cap fallback, so bare keywords (`len >= 3`, e.g. `"CurrentVersion"`)
                // prune via `AllTrigrams` with 0% false negatives!
                let tris = extract_trigrams(needle_lower);
                if !tris.is_empty() {
                    checks.push(PruningPlan::AllTrigrams(tris));
                }
            }
            if checks.is_empty() {
                PruningPlan::AlwaysScan
            } else if checks.len() == 1 {
                checks.pop().unwrap()
            } else {
                PruningPlan::And(checks)
            }
        }
        CompiledFilterNode::Compare { field, op } => {
            // Strip `[]` suffix for trigram-path check if present
            let clean_field = field.replace("[]", "");
            if is_non_string_or_transformed_field(&clean_field) {
                return PruningPlan::AlwaysScan;
            }
            let trigram_ok = field_trigram_indexed_for_version(&clean_field, trigram_index_version);
            build_op_pruning_plan(op, trigram_ok)
        }
        CompiledFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let clean_arr = array_path.replace("[]", "");
            if array_elem_container_unsafe_for_pruning(&clean_arr) {
                return PruningPlan::AlwaysScan;
            }
            let mut plans = Vec::new();
            for (sub, op) in predicates {
                if array_elem_leaf_unsafe_for_pruning(&clean_arr, sub) {
                    continue;
                }
                let p = build_op_pruning_plan(op, v2);
                if !matches!(p, PruningPlan::AlwaysScan) {
                    plans.push(p);
                }
            }
            if plans.is_empty() {
                PruningPlan::AlwaysScan
            } else if plans.len() == 1 {
                plans.pop().unwrap()
            } else {
                PruningPlan::And(plans)
            }
        }
        CompiledFilterNode::And(children) => {
            let plans: Vec<PruningPlan> = children
                .iter()
                .map(|c| build_pruning_plan_with_version(c, trigram_index_version))
                .filter(|p| !matches!(p, PruningPlan::AlwaysScan))
                .collect();
            if plans.is_empty() {
                PruningPlan::AlwaysScan
            } else if plans.len() == 1 {
                plans.into_iter().next().unwrap()
            } else {
                PruningPlan::And(plans)
            }
        }
        CompiledFilterNode::Or(children) => {
            if children.is_empty() || children.len() > MAX_PRUNABLE_IN_SET_LEN {
                return PruningPlan::AlwaysScan;
            }
            let plans: Vec<PruningPlan> = children
                .iter()
                .map(|c| build_pruning_plan_with_version(c, trigram_index_version))
                .collect();
            if plans.iter().any(|p| matches!(p, PruningPlan::AlwaysScan)) {
                PruningPlan::AlwaysScan
            } else {
                PruningPlan::Or(plans)
            }
        }
    }
}

/// Evaluate version-aware stripe `BinaryFuse8` pruning against `StripeFilters` (`T1.4`).
///
/// - On `trigram_index_version >= 2` segments: unlocks `AllTrigrams` for `Keyword` substrings
///   (`len >= 3`, e.g. `"CurrentVersion"`) and all string paths (`http_request.url.path=/admin*`,
///   `user_agent`, `dst_endpoint.hostname`, etc.).
/// - On legacy `trigram_index_version < 2` segments: restricts trigram pruning strictly to the
///   original 13 `LEGACY_TRIGRAM_HUNT_PATHS` (0% false negatives on pre-rc.17 segments!).
#[inline]
pub fn eval_stripe_pruning_with_version(
    filter: &CompiledFilter,
    filters: &StripeFilters,
    trigram_index_version: u8,
) -> bool {
    filter.may_match_stripe_with_version(
        trigram_index_version,
        |tok| filters.may_contain_token(tok),
        |val| filters.may_contain_value(val),
        |tri| filters.trigram_filter.contains_hash(hash_trigram(*tri)),
    )
}

/// Schema-guarded version-aware stripe `BinaryFuse8` pruning against `StripeDirectory` +
/// `StripeFilters` (`T1.4`, P1-21).
///
/// Only accepts raw-token / exact-value / trigram rejections on field-targeted predicates when
/// `s_dir` proves the target field is a scalar string leaf (not a nested JSON object/array whose
/// serialized key bytes are absent from raw-token postings). Conservatively assumes
/// `segment_may_have_spilled_root = true` when segment context is unavailable; prefer
/// [`eval_stripe_pruning_with_schema_for_segment`] when a `SegmentReader` is in scope.
#[inline]
pub fn eval_stripe_pruning_with_schema(
    s_dir: &StripeDirectory,
    filter: &CompiledFilter,
    filters: &StripeFilters,
    trigram_index_version: u8,
) -> bool {
    eval_stripe_pruning_with_schema_for_segment(s_dir, filter, filters, trigram_index_version, true)
}

/// Segment-aware counterpart to [`eval_stripe_pruning_with_schema`] (Fable P1-1 / CRE P0-3).
#[inline]
pub fn eval_stripe_pruning_with_schema_for_segment(
    s_dir: &StripeDirectory,
    filter: &CompiledFilter,
    filters: &StripeFilters,
    trigram_index_version: u8,
    segment_may_have_spilled_root: bool,
) -> bool {
    filter.may_match_stripe_with_schema_for_segment(
        s_dir,
        filters,
        trigram_index_version,
        segment_may_have_spilled_root,
    )
}

/// Combined stripe-pruning entrypoint: runs 0-I/O column zone-map pruning first, then
/// schema-guarded version-aware `StripeFilters` (`BinaryFuse8` raw-token + trigram) pruning.
#[inline]
pub fn eval_stripe_pruning_full(
    s_dir: &StripeDirectory,
    filter: &CompiledFilter,
    filters: &StripeFilters,
    trigram_index_version: u8,
) -> bool {
    eval_stripe_pruning_full_for_segment(s_dir, filter, filters, trigram_index_version, true)
}

/// Segment-aware counterpart to [`eval_stripe_pruning_full`].
#[inline]
pub fn eval_stripe_pruning_full_for_segment(
    s_dir: &StripeDirectory,
    filter: &CompiledFilter,
    filters: &StripeFilters,
    trigram_index_version: u8,
    segment_may_have_spilled_root: bool,
) -> bool {
    stripe_column_zone_map_may_match_for_segment(s_dir, filter, segment_may_have_spilled_root)
        && eval_stripe_pruning_with_schema_for_segment(
            s_dir,
            filter,
            filters,
            trigram_index_version,
            segment_may_have_spilled_root,
        )
}

// ============================================================================
// Sound Tri-State Proven-TRUE Plans (`NOT(...)` BinaryFuse8 + Zone-Map Fast Path)
// ============================================================================

#[inline]
fn btree_has_prefix<V>(map: &BTreeMap<String, V>, prefix: &str) -> bool {
    map.range::<str, _>((std::ops::Bound::Included(prefix), std::ops::Bound::Unbounded))
        .next()
        .is_some_and(|(k, _)| k.starts_with(prefix))
}

#[inline]
fn stripe_col_present_and_non_all_null(s_dir: &StripeDirectory, col: &str) -> bool {
    s_dir
        .columns
        .get(col)
        .is_some_and(|m| m.null_count != Some(s_dir.row_count))
}

#[inline]
fn is_promoted_non_unmapped_col_name(c: &str) -> bool {
    !c.starts_with('_')
        && c != UNMAPPED_TAIL_COLUMN
        && c != "unmapped"
        && !c.starts_with("unmapped.")
}

#[inline]
fn stripe_near_promoted_cap(s_dir: &StripeDirectory) -> bool {
    let non_unmapped_scalars = s_dir
        .columns
        .keys()
        .filter(|c| is_promoted_non_unmapped_col_name(c.as_str()))
        .count();
    let floor = MAX_PROMOTED_NON_UNMAPPED_COLS.saturating_sub(32);
    non_unmapped_scalars.saturating_add(s_dir.arrays.len()) >= floor || s_dir.has_arrays_as_json()
}

/// Segment-wide conservative check across `&[StripeDirectory]`: returns `true` when the union of
/// distinct promoted non-`unmapped` scalar columns and array paths across ALL stripes reaches
/// `MAX_PROMOTED_NON_UNMAPPED_COLS - 32` (`480`), mirroring
/// `SegmentReader::may_have_spilled_root_columns`.
fn stripes_may_have_spilled_root(stripes: &[StripeDirectory]) -> bool {
    if stripes.is_empty() {
        return false;
    }
    if stripes.len() == 1 {
        return stripe_near_promoted_cap(&stripes[0]);
    }
    let floor = MAX_PROMOTED_NON_UNMAPPED_COLS.saturating_sub(32);
    if stripes.iter().any(stripe_near_promoted_cap) {
        return true;
    }
    let mut seen_scalars: HashSet<&str> = HashSet::new();
    let mut seen_arrays: HashSet<&str> = HashSet::new();
    for s_dir in stripes {
        for c in s_dir.columns.keys() {
            if is_promoted_non_unmapped_col_name(c.as_str()) {
                seen_scalars.insert(c.as_str());
            }
        }
        for a in s_dir.arrays.keys() {
            seen_arrays.insert(a.as_str());
        }
        if seen_scalars.len().saturating_add(seen_arrays.len()) >= floor {
            return true;
        }
    }
    false
}

/// Collect the exhaustive superset of physical candidate paths for `field` across OCSF 1.x & 2.0
/// (plus DNS class 4003 for `url.hostname` / `http_request.url.hostname`), plus whether any
/// candidate requires `unmapped_tail` or applies a non-identity `ValueTransform`.
fn collect_compat_candidates(field: &str) -> (Vec<String>, bool, bool) {
    let mut candidates: Vec<String> = Vec::new();
    let mut any_needs_unmapped_tail = false;
    let mut any_transformed = false;
    let class_uids: &[u32] = if matches!(field, "url.hostname" | "http_request.url.hostname") {
        &[0, 4003]
    } else {
        &[0]
    };
    for &ver in &[OcsfVersion::V1_10, OcsfVersion::V2_0] {
        for &cls in class_uids {
            let rf = CompatAdapter::resolve_field(field, ver, cls, None);
            if rf.needs_unmapped_tail {
                any_needs_unmapped_tail = true;
            }
            for cand in rf.candidates {
                if cand.transform != ValueTransform::Identity {
                    any_transformed = true;
                }
                if !candidates.iter().any(|p| p == &cand.physical_path) {
                    candidates.push(cand.physical_path);
                }
            }
        }
    }
    (candidates, any_needs_unmapped_tail, any_transformed)
}

fn array_elem_field_safe_for_fuse_refute(
    s_dir: &StripeDirectory,
    array_path: &str,
    sub: &str,
) -> bool {
    let norm_arr = normalize_array_path(array_path);
    let norm_arr = if s_dir.arrays.contains_key(norm_arr) {
        norm_arr
    } else {
        physical_array_key(norm_arr, s_dir.arrays.keys()).unwrap_or(norm_arr)
    };
    if norm_arr == "unmapped"
        || norm_arr.starts_with("unmapped.")
        || sub.starts_with("unmapped.")
        || CompatAdapter::is_bare_unmapped_fallback_eligible(norm_arr)
    {
        return false;
    }
    let has_unmapped_tail = stripe_col_present_and_non_all_null(s_dir, UNMAPPED_TAIL_COLUMN);
    let has_json_meta = stripe_col_present_and_non_all_null(s_dir, COL_JSON_META);
    if let Some(arr_dir) = s_dir.arrays.get(norm_arr) {
        if arr_dir.columns.contains_key(COL_JSON_META) {
            return false;
        }
        let nested_prefix = format!("{norm_arr}[].");
        if sub.is_empty() {
            if btree_has_prefix(&s_dir.arrays, &nested_prefix) {
                return false;
            }
            return arr_dir.columns.len() == 1
                && arr_dir
                    .columns
                    .get(PRIMITIVE_ELEM_LEAF)
                    .is_some_and(|m| m.dtype == ColumnDtype::String && !m.is_polymorphic);
        }
        let sub_dot = format!("{sub}.");
        let sub_bracket = format!("{sub}[");
        if btree_has_prefix(&arr_dir.columns, &sub_dot) {
            return false;
        }
        for (k, _) in s_dir
            .arrays
            .range::<str, _>((
                std::ops::Bound::Included(nested_prefix.as_str()),
                std::ops::Bound::Unbounded,
            ))
            .take_while(|(k, _)| k.starts_with(&nested_prefix))
        {
            let rel = &k[nested_prefix.len()..];
            if rel == sub
                || rel.starts_with(&sub_dot)
                || rel.starts_with(&sub_bracket)
                || (sub.starts_with(rel) && sub.as_bytes().get(rel.len()) == Some(&b'.'))
            {
                return false;
            }
        }
        match arr_dir.columns.get(sub) {
            Some(meta) => meta.dtype == ColumnDtype::String && !meta.is_polymorphic,
            None => {
                !has_unmapped_tail
                    && !has_json_meta
                    && !arr_dir.columns.contains_key(PRIMITIVE_ELEM_LEAF)
                    && find_json_string_parent_col(sub, |prefix| arr_dir.columns.contains_key(prefix))
                        .is_none()
            }
        }
    } else {
        let arr_dot = format!("{norm_arr}.");
        let arr_bracket = format!("{norm_arr}[");
        !s_dir.columns.contains_key(norm_arr)
            && !btree_has_prefix(&s_dir.columns, &arr_dot)
            && !btree_has_prefix(&s_dir.arrays, &arr_dot)
            && !btree_has_prefix(&s_dir.arrays, &arr_bracket)
            && !has_unmapped_tail
            && !has_json_meta
    }
}

/// Which `BinaryFuse8`/`BinaryFuse16` checks may reject a field compare in one stripe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FuseRefute {
    /// Nothing may be concluded from a filter miss: scan.
    Never,
    /// A candidate is a shredded `unmapped.*` / `ext.*` string column or may be in
    /// `unmapped_tail`. It can hold JSON text (`["system:masters"]`) whose elements are compared
    /// one by one, so the whole value and its trigrams prove nothing, but every token of a
    /// matching element is a token of the text.
    RawTokensOnly,
    /// Every candidate is a plain string column or absent: all checks are sound.
    Full,
}

impl FuseRefute {
    /// The plan that may be used for a field with this verdict (`None` = must scan).
    fn select<'a>(
        self,
        plan: &'a PruningPlan,
        json_text_plan: &'a PruningPlan,
    ) -> Option<&'a PruningPlan> {
        let chosen = match self {
            Self::Never => return None,
            Self::RawTokensOnly => json_text_plan,
            Self::Full => plan,
        };
        (!matches!(chosen, PruningPlan::AlwaysScan)).then_some(chosen)
    }
}

/// `true` when every fuse check is sound for `field` in this stripe.
#[cfg(test)]
fn compare_field_safe_for_fuse_refute(
    s_dir: &StripeDirectory,
    field: &str,
    segment_may_have_spilled_root: bool,
) -> bool {
    compare_field_fuse_refute(s_dir, field, segment_may_have_spilled_root) == FuseRefute::Full
}

/// Verify against `s_dir` (and segment-wide `segment_may_have_spilled_root`) that EVERY physical
/// candidate of `field` is a plain non-polymorphic `ColumnDtype::String` scalar (or provably
/// absent with no child columns, arrays, spilled `unmapped_tail`, or `_json_meta`), guaranteeing
/// 0% false-positive `BinaryFuse8`/`BinaryFuse16` refutation.
fn compare_field_fuse_refute(
    s_dir: &StripeDirectory,
    field: &str,
    segment_may_have_spilled_root: bool,
) -> FuseRefute {
    if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
        return if array_elem_field_safe_for_fuse_refute(s_dir, arr_path, sub_path) {
            FuseRefute::Full
        } else {
            FuseRefute::Never
        };
    }
    if is_non_string_or_transformed_field(field) {
        return FuseRefute::Never;
    }
    if field == "metadata.uid"
        && !s_dir.columns.contains_key("metadata.uid")
        && s_dir.columns.contains_key(COL_ID)
    {
        return FuseRefute::Never;
    }
    if matches!(field, "source_type" | "_source_type") {
        return if s_dir
            .columns
            .get("_source_type")
            .is_none_or(|m| m.dtype == ColumnDtype::String && !m.is_polymorphic)
        {
            FuseRefute::Full
        } else {
            FuseRefute::Never
        };
    }
    let (candidates, any_needs_unmapped_tail, any_transformed) = collect_compat_candidates(field);
    if any_transformed || candidates.is_empty() {
        return FuseRefute::Never;
    }
    let has_unmapped_tail = stripe_col_present_and_non_all_null(s_dir, UNMAPPED_TAIL_COLUMN);
    let has_json_meta = stripe_col_present_and_non_all_null(s_dir, COL_JSON_META);
    // A value in `unmapped_tail` is indexed by its tokens like every other string leaf (the
    // filters are built from the whole event), but not under a name the schema can vouch for.
    let mut verdict = if any_needs_unmapped_tail && has_unmapped_tail {
        FuseRefute::RawTokensOnly
    } else {
        FuseRefute::Full
    };
    for p in &candidates {
        let root_key = p.split('.').next().unwrap_or(p.as_str());
        // Shredded `unmapped` / `unmapped.*` / `ext` / `ext.*` columns can hold JSON-encoded
        // primitive arrays (e.g. `unmapped.user_groups = "[\"system:masters\"]"`) whose elements
        // are expanded during evaluation even when `unmapped_tail` is absent, so only the raw
        // tokens of such a column may refute (never its exact value or trigrams).
        if p == "unmapped" || p == "ext" {
            return FuseRefute::Never;
        }
        if p.starts_with("unmapped.") || p.starts_with("ext.") {
            verdict = FuseRefute::RawTokensOnly;
        }
        if (is_reserved_stripe_column(p) || is_reserved_stripe_column(root_key))
            && has_unmapped_tail
        {
            return FuseRefute::Never;
        }
        let p_dot = format!("{p}.");
        let p_bracket = format!("{p}[");
        if btree_has_prefix(&s_dir.columns, &p_dot)
            || s_dir.arrays.contains_key(p.as_str())
            || btree_has_prefix(&s_dir.arrays, &p_dot)
            || btree_has_prefix(&s_dir.arrays, &p_bracket)
        {
            return FuseRefute::Never;
        }
        if find_json_string_parent_col(p, |prefix| s_dir.columns.contains_key(prefix)).is_some() {
            return FuseRefute::Never;
        }
        let mut matched_array_leaf = false;
        for arr_key in s_dir.arrays.keys() {
            if let Some(sub) = p
                .strip_prefix(arr_key.as_str())
                .and_then(|rest| rest.strip_prefix('.'))
            {
                matched_array_leaf = true;
                if !array_elem_field_safe_for_fuse_refute(s_dir, arr_key, sub) {
                    return FuseRefute::Never;
                }
            }
        }
        match s_dir.columns.get(p.as_str()) {
            Some(meta) => {
                if meta.dtype != ColumnDtype::String || meta.is_polymorphic {
                    return FuseRefute::Never;
                }
                if has_json_meta && meta.null_count != Some(0) {
                    return FuseRefute::Never;
                }
            }
            None => {
                let may_be_in_tail = has_unmapped_tail
                    && (segment_may_have_spilled_root
                        || stripe_near_promoted_cap(s_dir)
                        || is_reserved_stripe_column(p)
                        || is_reserved_stripe_column(root_key));
                if !matched_array_leaf && (may_be_in_tail || has_json_meta) {
                    return FuseRefute::Never;
                }
            }
        }
    }
    verdict
}

impl NotFusePlan {
    fn can_ever_refute(&self) -> bool {
        match self {
            Self::AlwaysScan => false,
            Self::Keyword(p)
            | Self::CompareField { plan: p, .. }
            | Self::ArrayElemField { plan: p, .. } => !matches!(p, PruningPlan::AlwaysScan),
            Self::And(cs) => cs.iter().any(Self::can_ever_refute),
            Self::Or(cs) => !cs.is_empty() && cs.iter().all(Self::can_ever_refute),
        }
    }

    fn can_refute_in_stripe(
        &self,
        s_dir: &StripeDirectory,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        match self {
            Self::AlwaysScan => false,
            Self::Keyword(p) => !matches!(p, PruningPlan::AlwaysScan),
            Self::CompareField {
                field,
                plan,
                json_text_plan,
            } => compare_field_fuse_refute(s_dir, field, segment_may_have_spilled_root)
                .select(plan, json_text_plan)
                .is_some(),
            Self::ArrayElemField {
                array_path,
                sub,
                plan,
            } => {
                !matches!(plan, PruningPlan::AlwaysScan)
                    && array_elem_field_safe_for_fuse_refute(s_dir, array_path, sub)
            }
            Self::And(cs) => cs
                .iter()
                .any(|c| c.can_refute_in_stripe(s_dir, segment_may_have_spilled_root)),
            Self::Or(cs) => {
                !cs.is_empty()
                    && cs
                        .iter()
                        .all(|c| c.can_refute_in_stripe(s_dir, segment_may_have_spilled_root))
            }
        }
    }

    fn may_match_in_stripe(
        &self,
        s_dir: &StripeDirectory,
        filters: &StripeFilters,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        match self {
            Self::AlwaysScan => true,
            Self::Keyword(p) => p.may_match_full(
                &|tok| filters.may_contain_token(tok),
                &|val| filters.may_contain_value(val),
                &|tri| filters.trigram_filter.contains_hash(hash_trigram(*tri)),
            ),
            Self::CompareField {
                field,
                plan,
                json_text_plan,
            } => {
                let Some(plan) =
                    compare_field_fuse_refute(s_dir, field, segment_may_have_spilled_root)
                        .select(plan, json_text_plan)
                else {
                    return true;
                };
                plan.may_match_full(
                    &|tok| filters.may_contain_token(tok),
                    &|val| filters.may_contain_value(val),
                    &|tri| filters.trigram_filter.contains_hash(hash_trigram(*tri)),
                )
            }
            Self::ArrayElemField {
                array_path,
                sub,
                plan,
            } => {
                if !array_elem_field_safe_for_fuse_refute(s_dir, array_path, sub) {
                    return true;
                }
                plan.may_match_full(
                    &|tok| filters.may_contain_token(tok),
                    &|val| filters.may_contain_value(val),
                    &|tri| filters.trigram_filter.contains_hash(hash_trigram(*tri)),
                )
            }
            Self::And(cs) => cs
                .iter()
                .all(|c| c.may_match_in_stripe(s_dir, filters, segment_may_have_spilled_root)),
            Self::Or(cs) => {
                cs.is_empty()
                    || cs.iter().any(|c| {
                        c.may_match_in_stripe(s_dir, filters, segment_may_have_spilled_root)
                    })
            }
        }
    }

    fn can_prune_raw_tokens_in_segment(
        &self,
        stripes: &[StripeDirectory],
        segment_may_have_spilled_root: bool,
    ) -> bool {
        if stripes.is_empty() {
            return false;
        }
        match self {
            Self::AlwaysScan => false,
            Self::Keyword(p) => p.can_prune_with_raw_tokens_only(),
            Self::CompareField {
                field,
                plan,
                json_text_plan,
            } => stripes.iter().all(|s_dir| {
                compare_field_fuse_refute(s_dir, field, segment_may_have_spilled_root)
                    .select(plan, json_text_plan)
                    .is_some_and(PruningPlan::can_prune_with_raw_tokens_only)
            }),
            Self::ArrayElemField {
                array_path,
                sub,
                plan,
            } => {
                plan.can_prune_with_raw_tokens_only()
                    && stripes
                        .iter()
                        .all(|s_dir| array_elem_field_safe_for_fuse_refute(s_dir, array_path, sub))
            }
            Self::And(cs) => cs
                .iter()
                .any(|c| c.can_prune_raw_tokens_in_segment(stripes, segment_may_have_spilled_root)),
            Self::Or(cs) => {
                !cs.is_empty()
                    && cs.iter().all(|c| {
                        c.can_prune_raw_tokens_in_segment(stripes, segment_may_have_spilled_root)
                    })
            }
        }
    }

    fn may_match_raw_tokens_in_segment<FT, FV>(
        &self,
        stripes: &[StripeDirectory],
        segment_may_have_spilled_root: bool,
        has_token: &FT,
        has_exact_value: &FV,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
    {
        if stripes.is_empty() {
            return true;
        }
        match self {
            Self::AlwaysScan => true,
            Self::Keyword(p) => p.may_match_full(has_token, has_exact_value, &|_| true),
            Self::CompareField {
                field,
                plan,
                json_text_plan,
            } => stripes.iter().any(|s_dir| {
                compare_field_fuse_refute(s_dir, field, segment_may_have_spilled_root)
                    .select(plan, json_text_plan)
                    .is_none_or(|p| p.may_match_full(has_token, has_exact_value, &|_| true))
            }),
            Self::ArrayElemField {
                array_path,
                sub,
                plan,
            } => {
                if !stripes
                    .iter()
                    .all(|s_dir| array_elem_field_safe_for_fuse_refute(s_dir, array_path, sub))
                {
                    return true;
                }
                plan.may_match_full(has_token, has_exact_value, &|_| true)
            }
            Self::And(cs) => cs.iter().all(|c| {
                c.may_match_raw_tokens_in_segment(
                    stripes,
                    segment_may_have_spilled_root,
                    has_token,
                    has_exact_value,
                )
            }),
            Self::Or(cs) => {
                cs.is_empty()
                    || cs.iter().any(|c| {
                        c.may_match_raw_tokens_in_segment(
                            stripes,
                            segment_may_have_spilled_root,
                            has_token,
                            has_exact_value,
                        )
                    })
            }
        }
    }
}

impl ProvenTrueNode {
    fn can_possibly_prove_true(&self) -> bool {
        match self {
            Self::AlwaysTrue | Self::ZoneCompare => true,
            Self::Never => false,
            Self::Not {
                has_zone_refute,
                fuse_plan,
            } => *has_zone_refute || fuse_plan.can_ever_refute(),
            Self::And(cs) => !cs.is_empty() && cs.iter().all(Self::can_possibly_prove_true),
            Self::Or(cs) => cs.iter().any(Self::can_possibly_prove_true),
        }
    }

    fn needs_filters_for_proof(&self) -> bool {
        match self {
            Self::AlwaysTrue | Self::Never | Self::ZoneCompare => false,
            Self::Not { fuse_plan, .. } => fuse_plan.can_ever_refute(),
            Self::And(cs) => {
                !cs.is_empty()
                    && cs.iter().all(Self::can_possibly_prove_true)
                    && cs.iter().any(Self::needs_filters_for_proof)
            }
            Self::Or(cs) => cs.iter().any(Self::needs_filters_for_proof),
        }
    }
}

/// Build a schema-guarded positive `BinaryFuse8`/`BinaryFuse16` pruning plan (P1-21).
///
/// Mirrors `build_pruning_plan_with_version`, but retains the target field path on `Compare` and
/// `ArrayElemMatch` nodes so stripe/segment evaluators verify via `compare_field_safe_for_fuse_refute`
/// that the target field is a proven scalar string column before accepting a raw-token / trigram
/// rejection (0% FN on nested JSON object key matches such as `actor.process.file` or custom objects).
fn build_schema_pruning_plan_with_version(
    node: &CompiledFilterNode,
    trigram_index_version: u8,
) -> NotFusePlan {
    let v2 = trigram_index_version >= TRIGRAM_INDEX_VERSION_V2;
    match node {
        CompiledFilterNode::True | CompiledFilterNode::Not(_) => NotFusePlan::AlwaysScan,
        CompiledFilterNode::Keyword { glob_re, .. } => {
            if glob_re.is_some() {
                return NotFusePlan::AlwaysScan;
            }
            let p = build_pruning_plan_with_version(node, trigram_index_version);
            if matches!(p, PruningPlan::AlwaysScan) {
                NotFusePlan::AlwaysScan
            } else {
                NotFusePlan::Keyword(p)
            }
        }
        CompiledFilterNode::Compare { field, op } => {
            let clean_field = field.replace("[]", "");
            if is_non_string_or_transformed_field(&clean_field) {
                return NotFusePlan::AlwaysScan;
            }
            let trigram_ok = field_trigram_indexed_for_version(&clean_field, trigram_index_version);
            let plan = build_op_pruning_plan(op, trigram_ok);
            if matches!(plan, PruningPlan::AlwaysScan) {
                NotFusePlan::AlwaysScan
            } else {
                NotFusePlan::CompareField {
                    field: field.clone(),
                    plan,
                    // Object keys are not indexed, so only a compare with a whole value is safe
                    // (a substring could match the keys of a container).
                    json_text_plan: match op {
                        CompiledOp::Eq(_) | CompiledOp::InSet(_) => build_json_text_token_plan(op),
                        _ => PruningPlan::AlwaysScan,
                    },
                }
            }
        }
        CompiledFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let clean_arr = array_path.replace("[]", "");
            if array_elem_container_unsafe_for_pruning(&clean_arr) {
                return NotFusePlan::AlwaysScan;
            }
            let mut plans = Vec::new();
            for (sub, op) in predicates {
                if array_elem_leaf_unsafe_for_pruning(&clean_arr, sub) {
                    continue;
                }
                let plan = build_op_pruning_plan(op, v2);
                if !matches!(plan, PruningPlan::AlwaysScan) {
                    plans.push(NotFusePlan::ArrayElemField {
                        array_path: array_path.clone(),
                        sub: sub.clone(),
                        plan,
                    });
                }
            }
            if plans.is_empty() {
                NotFusePlan::AlwaysScan
            } else if plans.len() == 1 {
                plans.pop().unwrap()
            } else {
                NotFusePlan::And(plans)
            }
        }
        CompiledFilterNode::And(children) => {
            let plans: Vec<NotFusePlan> = children
                .iter()
                .map(|c| build_schema_pruning_plan_with_version(c, trigram_index_version))
                .filter(|p| p.can_ever_refute())
                .collect();
            if plans.is_empty() {
                NotFusePlan::AlwaysScan
            } else if plans.len() == 1 {
                plans.into_iter().next().unwrap()
            } else {
                NotFusePlan::And(plans)
            }
        }
        CompiledFilterNode::Or(children) => {
            if children.is_empty() || children.len() > MAX_PRUNABLE_IN_SET_LEN {
                return NotFusePlan::AlwaysScan;
            }
            let plans: Vec<NotFusePlan> = children
                .iter()
                .map(|c| build_schema_pruning_plan_with_version(c, trigram_index_version))
                .collect();
            if plans.iter().any(|p| !p.can_ever_refute()) {
                NotFusePlan::AlwaysScan
            } else {
                NotFusePlan::Or(plans)
            }
        }
    }
}

/// Build a schema-guarded `BinaryFuse8` refutation plan for the inner expression of `Not(inner)`
/// that is 100% sound (0% FN -> 0% FP after negation) under BOTH `CompiledFilter` AND
/// `CiCompiledFilter` (case-insensitive + implicit IPv4/IPv6 CIDR matching).
fn build_pruning_plan_for_not_proven_true(
    node: &CompiledFilterNode,
    trigram_index_version: u8,
) -> NotFusePlan {
    let v2 = trigram_index_version >= TRIGRAM_INDEX_VERSION_V2;
    match node {
        CompiledFilterNode::True | CompiledFilterNode::Not(_) => NotFusePlan::AlwaysScan,
        CompiledFilterNode::Keyword { glob_re, .. } => {
            if glob_re.is_some() {
                return NotFusePlan::AlwaysScan;
            }
            let p = build_pruning_plan_with_version(node, trigram_index_version);
            if matches!(p, PruningPlan::AlwaysScan) {
                NotFusePlan::AlwaysScan
            } else {
                NotFusePlan::Keyword(p)
            }
        }
        CompiledFilterNode::Compare { field, op } => {
            let clean_field = field.replace("[]", "");
            if is_non_string_or_transformed_field(&clean_field) {
                return NotFusePlan::AlwaysScan;
            }
            // Guard implicit CIDR equality (`src_endpoint.ip = "10.0.0.0/8"` or `IN ("10.0.0.0/8")`)
            // which matches IPs in `CiCompiledFilter` even when the CIDR string is absent from Fuse8!
            match op {
                CompiledOp::Eq(val) if val.contains('/') => return NotFusePlan::AlwaysScan,
                CompiledOp::InSet(set) if !set.slash_members.is_empty() => {
                    return NotFusePlan::AlwaysScan;
                }
                _ => {}
            }
            let trigram_ok = field_trigram_indexed_for_version(&clean_field, trigram_index_version);
            let plan = build_op_pruning_plan(op, trigram_ok);
            if matches!(plan, PruningPlan::AlwaysScan) {
                NotFusePlan::AlwaysScan
            } else {
                NotFusePlan::CompareField {
                    field: field.clone(),
                    plan,
                    // A NOT is never proven true from a column that may hold JSON text.
                    json_text_plan: PruningPlan::AlwaysScan,
                }
            }
        }
        CompiledFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let clean_arr = array_path.replace("[]", "");
            if array_elem_container_unsafe_for_pruning(&clean_arr) {
                return NotFusePlan::AlwaysScan;
            }
            let mut plans = Vec::new();
            for (sub, op) in predicates {
                if array_elem_leaf_unsafe_for_pruning(&clean_arr, sub) {
                    continue;
                }
                match op {
                    CompiledOp::Eq(val) if val.contains('/') => continue,
                    CompiledOp::InSet(set) if !set.slash_members.is_empty() => continue,
                    _ => {}
                }
                let plan = build_op_pruning_plan(op, v2);
                if !matches!(plan, PruningPlan::AlwaysScan) {
                    plans.push(NotFusePlan::ArrayElemField {
                        array_path: array_path.clone(),
                        sub: sub.clone(),
                        plan,
                    });
                }
            }
            if plans.is_empty() {
                NotFusePlan::AlwaysScan
            } else if plans.len() == 1 {
                plans.pop().unwrap()
            } else {
                NotFusePlan::And(plans)
            }
        }
        CompiledFilterNode::And(children) => {
            let plans: Vec<NotFusePlan> = children
                .iter()
                .map(|c| build_pruning_plan_for_not_proven_true(c, trigram_index_version))
                .filter(|p| p.can_ever_refute())
                .collect();
            if plans.is_empty() {
                NotFusePlan::AlwaysScan
            } else if plans.len() == 1 {
                plans.into_iter().next().unwrap()
            } else {
                NotFusePlan::And(plans)
            }
        }
        CompiledFilterNode::Or(children) => {
            if children.is_empty() || children.len() > MAX_PRUNABLE_IN_SET_LEN {
                return NotFusePlan::AlwaysScan;
            }
            let plans: Vec<NotFusePlan> = children
                .iter()
                .map(|c| build_pruning_plan_for_not_proven_true(c, trigram_index_version))
                .collect();
            if plans.iter().any(|p| !p.can_ever_refute()) {
                NotFusePlan::AlwaysScan
            } else {
                NotFusePlan::Or(plans)
            }
        }
    }
}

fn node_has_zone_refutable_compare(node: &CompiledFilterNode) -> bool {
    match node {
        CompiledFilterNode::Compare { op, .. } => matches!(
            op,
            CompiledOp::Eq(_)
                | CompiledOp::Neq(_)
                | CompiledOp::InSet(_)
                | CompiledOp::Gt { num: Some(_), .. }
                | CompiledOp::Gte { num: Some(_), .. }
                | CompiledOp::Lt { num: Some(_), .. }
                | CompiledOp::Lte { num: Some(_), .. }
        ),
        CompiledFilterNode::And(cs) => cs.iter().any(node_has_zone_refutable_compare),
        CompiledFilterNode::Or(cs) => {
            !cs.is_empty() && cs.iter().all(node_has_zone_refutable_compare)
        }
        CompiledFilterNode::Not(_)
        | CompiledFilterNode::True
        | CompiledFilterNode::Keyword { .. }
        | CompiledFilterNode::ArrayElemMatch { .. } => false,
    }
}

fn build_proven_true_plan(node: &CompiledFilterNode, trigram_index_version: u8) -> ProvenTrueNode {
    match node {
        CompiledFilterNode::True => ProvenTrueNode::AlwaysTrue,
        CompiledFilterNode::Compare { op, .. } => {
            if matches!(
                op,
                CompiledOp::Eq(_)
                    | CompiledOp::Neq(_)
                    | CompiledOp::InSet(_)
                    | CompiledOp::Gt { num: Some(_), .. }
                    | CompiledOp::Gte { num: Some(_), .. }
                    | CompiledOp::Lt { num: Some(_), .. }
                    | CompiledOp::Lte { num: Some(_), .. }
            ) {
                ProvenTrueNode::ZoneCompare
            } else {
                ProvenTrueNode::Never
            }
        }
        CompiledFilterNode::Not(inner) => ProvenTrueNode::Not {
            has_zone_refute: node_has_zone_refutable_compare(inner),
            fuse_plan: build_pruning_plan_for_not_proven_true(inner, trigram_index_version),
        },
        CompiledFilterNode::And(cs) => ProvenTrueNode::And(
            cs.iter()
                .map(|c| build_proven_true_plan(c, trigram_index_version))
                .collect(),
        ),
        CompiledFilterNode::Or(cs) => ProvenTrueNode::Or(
            cs.iter()
                .map(|c| build_proven_true_plan(c, trigram_index_version))
                .collect(),
        ),
        CompiledFilterNode::Keyword { .. } | CompiledFilterNode::ArrayElemMatch { .. } => {
            ProvenTrueNode::Never
        }
    }
}

/// Like [`node_zone_map_may_match`] but conservatively treats every `Not(_)` as `true`, ensuring
/// double-negation can never produce a false-positive proven-TRUE result.
fn node_zone_map_may_match_positive_only(
    s_dir: &StripeDirectory,
    node: &CompiledFilterNode,
    segment_may_have_spilled_root: bool,
) -> bool {
    match node {
        CompiledFilterNode::True
        | CompiledFilterNode::Keyword { .. }
        | CompiledFilterNode::ArrayElemMatch { .. }
        | CompiledFilterNode::Not(_) => true,
        CompiledFilterNode::And(children) => children.iter().all(|c| {
            node_zone_map_may_match_positive_only(s_dir, c, segment_may_have_spilled_root)
        }),
        CompiledFilterNode::Or(children) => {
            children.is_empty()
                || children.iter().any(|c| {
                    node_zone_map_may_match_positive_only(s_dir, c, segment_may_have_spilled_root)
                })
        }
        CompiledFilterNode::Compare { .. } => {
            node_zone_map_may_match(s_dir, node, segment_may_have_spilled_root)
        }
    }
}

#[inline]
fn int_eq_num_exact(val: i128, rhs: NumericLit) -> bool {
    match rhs {
        NumericLit::Int(ri) => val == ri,
        NumericLit::Float(rf) => rf.is_finite() && (val as f64) == rf,
    }
}

fn int_range_zone_proven_true(
    min_v: i128,
    max_v: i128,
    small_int_mask: Option<u64>,
    all_non_null: bool,
    op: &CompiledOp,
) -> bool {
    match op {
        CompiledOp::Eq(rhs) => {
            if !all_non_null || min_v != max_v || rhs.is_empty() {
                return false;
            }
            parse_numeric_lit(rhs).is_some_and(|n| int_eq_num_exact(min_v, n))
        }
        CompiledOp::Neq(rhs) => {
            if rhs.is_empty() {
                return all_non_null;
            }
            // If no integer in `[min_v, max_v]` can match `Eq(rhs)`, then non-null rows satisfy
            // `!= rhs` AND null rows (`""`) satisfy `"" != rhs` (since `!rhs.is_empty()`).
            !int_range_zone_may_match(
                min_v,
                max_v,
                small_int_mask,
                true,
                &CompiledOp::Eq(rhs.clone()),
            )
        }
        CompiledOp::InSet(set) => {
            if !all_non_null || min_v != max_v || set.nums.is_empty() || set.nums.len() > 256 {
                return false;
            }
            set.nums.iter().any(|&n| int_eq_num_exact(min_v, n))
        }
        CompiledOp::Gt { num, .. } => {
            if !all_non_null {
                return false;
            }
            match num {
                Some(NumericLit::Int(ri)) => min_v > *ri,
                Some(NumericLit::Float(rf))
                    if rf.is_finite()
                        && min_v.abs() < (1i128 << 53)
                        && max_v.abs() < (1i128 << 53) =>
                {
                    (min_v as f64) > *rf
                }
                _ => false,
            }
        }
        CompiledOp::Gte { num, .. } => {
            if !all_non_null {
                return false;
            }
            match num {
                Some(NumericLit::Int(ri)) => min_v >= *ri,
                Some(NumericLit::Float(rf))
                    if rf.is_finite()
                        && min_v.abs() < (1i128 << 53)
                        && max_v.abs() < (1i128 << 53) =>
                {
                    (min_v as f64) >= *rf
                }
                _ => false,
            }
        }
        CompiledOp::Lt { num, .. } => {
            if !all_non_null {
                return false;
            }
            match num {
                Some(NumericLit::Int(ri)) => max_v < *ri,
                Some(NumericLit::Float(rf))
                    if rf.is_finite()
                        && min_v.abs() < (1i128 << 53)
                        && max_v.abs() < (1i128 << 53) =>
                {
                    (max_v as f64) < *rf
                }
                _ => false,
            }
        }
        CompiledOp::Lte { num, .. } => {
            if !all_non_null {
                return false;
            }
            match num {
                Some(NumericLit::Int(ri)) => max_v <= *ri,
                Some(NumericLit::Float(rf))
                    if rf.is_finite()
                        && min_v.abs() < (1i128 << 53)
                        && max_v.abs() < (1i128 << 53) =>
                {
                    (max_v as f64) <= *rf
                }
                _ => false,
            }
        }
        CompiledOp::Contains { .. }
        | CompiledOp::ContainsIgnoreCase { .. }
        | CompiledOp::Regex(_) => false,
    }
}

fn compare_zone_map_proven_true(meta: &ColumnChunkMeta, op: &CompiledOp) -> bool {
    if meta.is_polymorphic {
        return false;
    }
    let (Some(min_u), Some(max_u)) = (meta.min_u64, meta.max_u64) else {
        return false;
    };
    if min_u > max_u {
        return false;
    }
    let all_non_null = meta.null_count == Some(0);
    match meta.dtype {
        ColumnDtype::Int64 => {
            let min_i = decode_i64_ordered(min_u) as i128;
            let max_i = decode_i64_ordered(max_u) as i128;
            int_range_zone_proven_true(min_i, max_i, meta.small_int_mask, all_non_null, op)
        }
        ColumnDtype::UInt64 => {
            let min_i = min_u as i128;
            let max_i = max_u as i128;
            int_range_zone_proven_true(min_i, max_i, meta.small_int_mask, all_non_null, op)
        }
        ColumnDtype::Bool => {
            if max_u > 1 {
                return false;
            }
            let has_false = min_u == 0;
            let has_true = max_u == 1;
            match op {
                CompiledOp::Eq(rhs) => {
                    all_non_null
                        && ((has_true && !has_false && rhs.eq_ignore_ascii_case("true"))
                            || (has_false && !has_true && rhs.eq_ignore_ascii_case("false")))
                }
                CompiledOp::Neq(rhs) => {
                    if rhs.is_empty() {
                        all_non_null
                    } else {
                        !bool_zone_may_match(has_false, has_true, true, &CompiledOp::Eq(rhs.clone()))
                    }
                }
                _ => false,
            }
        }
        ColumnDtype::String if is_pure_ipv4_zone_meta(meta) => {
            if max_u > u32::MAX as u64 {
                return false;
            }
            match op {
                CompiledOp::Eq(rhs) => {
                    all_non_null
                        && min_u == max_u
                        && parse_canonical_ipv4_u32(rhs).is_some_and(|ip| ip as u64 == min_u)
                }
                CompiledOp::Neq(rhs) => {
                    if rhs.is_empty() {
                        all_non_null
                    } else {
                        !ipv4_zone_may_match(min_u, max_u, true, &CompiledOp::Eq(rhs.clone()))
                    }
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn compare_node_zone_map_proven_true(
    s_dir: &StripeDirectory,
    field: &str,
    op: &CompiledOp,
    segment_may_have_spilled_root: bool,
) -> bool {
    if s_dir.row_count == 0 {
        return false;
    }
    if matches!(field, "time" | "event_time_ms" | "_event_time_ms") {
        if let Some(meta) = s_dir.columns.get("_event_time_ms") {
            if meta.min_u64.is_some() && meta.max_u64.is_some() {
                return compare_zone_map_proven_true(meta, op);
            }
        }
        if s_dir.min_event_time_ms <= s_dir.max_event_time_ms
            && (s_dir.min_event_time_ms != 0 || s_dir.max_event_time_ms != 0)
        {
            return int_range_zone_proven_true(
                s_dir.min_event_time_ms as i128,
                s_dir.max_event_time_ms as i128,
                None,
                true,
                op,
            );
        }
        return false;
    }
    let Some(meta) = resolve_zone_map_column(s_dir, field, segment_may_have_spilled_root) else {
        return false;
    };
    compare_zone_map_proven_true(meta, op)
}

fn eval_proven_true_zone_only(
    plan: &ProvenTrueNode,
    node: &CompiledFilterNode,
    s_dir: &StripeDirectory,
    segment_may_have_spilled_root: bool,
) -> bool {
    match (plan, node) {
        (ProvenTrueNode::AlwaysTrue, _) => true,
        (ProvenTrueNode::Never, _) => false,
        (ProvenTrueNode::ZoneCompare, CompiledFilterNode::Compare { field, op }) => {
            compare_node_zone_map_proven_true(s_dir, field, op, segment_may_have_spilled_root)
        }
        (
            ProvenTrueNode::Not {
                has_zone_refute: true,
                ..
            },
            CompiledFilterNode::Not(inner),
        ) => {
            s_dir.row_count > 0
                && !node_zone_map_may_match_positive_only(
                    s_dir,
                    inner,
                    segment_may_have_spilled_root,
                )
        }
        (ProvenTrueNode::Not { .. }, _) => false,
        (ProvenTrueNode::And(pcs), CompiledFilterNode::And(fcs)) => {
            pcs.len() == fcs.len()
                && pcs.iter().zip(fcs.iter()).all(|(p, f)| {
                    eval_proven_true_zone_only(p, f, s_dir, segment_may_have_spilled_root)
                })
        }
        (ProvenTrueNode::Or(pcs), CompiledFilterNode::Or(fcs)) => {
            pcs.len() == fcs.len()
                && pcs.iter().zip(fcs.iter()).any(|(p, f)| {
                    eval_proven_true_zone_only(p, f, s_dir, segment_may_have_spilled_root)
                })
        }
        _ => false,
    }
}

fn eval_proven_true_possible_with_filters(
    plan: &ProvenTrueNode,
    node: &CompiledFilterNode,
    s_dir: &StripeDirectory,
    segment_may_have_spilled_root: bool,
) -> bool {
    match (plan, node) {
        (ProvenTrueNode::AlwaysTrue, _) => true,
        (ProvenTrueNode::Never, _) => false,
        (ProvenTrueNode::ZoneCompare, CompiledFilterNode::Compare { field, op }) => {
            compare_node_zone_map_proven_true(s_dir, field, op, segment_may_have_spilled_root)
        }
        (
            ProvenTrueNode::Not {
                has_zone_refute,
                fuse_plan,
            },
            CompiledFilterNode::Not(inner),
        ) => {
            (*has_zone_refute
                && s_dir.row_count > 0
                && !node_zone_map_may_match_positive_only(
                    s_dir,
                    inner,
                    segment_may_have_spilled_root,
                ))
                || fuse_plan.can_refute_in_stripe(s_dir, segment_may_have_spilled_root)
        }
        (ProvenTrueNode::And(pcs), CompiledFilterNode::And(fcs)) => {
            pcs.len() == fcs.len()
                && pcs.iter().zip(fcs.iter()).all(|(p, f)| {
                    eval_proven_true_possible_with_filters(
                        p,
                        f,
                        s_dir,
                        segment_may_have_spilled_root,
                    )
                })
        }
        (ProvenTrueNode::Or(pcs), CompiledFilterNode::Or(fcs)) => {
            pcs.len() == fcs.len()
                && pcs.iter().zip(fcs.iter()).any(|(p, f)| {
                    eval_proven_true_possible_with_filters(
                        p,
                        f,
                        s_dir,
                        segment_may_have_spilled_root,
                    )
                })
        }
        _ => false,
    }
}

fn eval_proven_true_with_filters(
    plan: &ProvenTrueNode,
    node: &CompiledFilterNode,
    s_dir: &StripeDirectory,
    filters: &StripeFilters,
    segment_may_have_spilled_root: bool,
) -> bool {
    match (plan, node) {
        (ProvenTrueNode::AlwaysTrue, _) => true,
        (ProvenTrueNode::Never, _) => false,
        (ProvenTrueNode::ZoneCompare, CompiledFilterNode::Compare { field, op }) => {
            compare_node_zone_map_proven_true(s_dir, field, op, segment_may_have_spilled_root)
        }
        (
            ProvenTrueNode::Not {
                has_zone_refute,
                fuse_plan,
            },
            CompiledFilterNode::Not(inner),
        ) => {
            if *has_zone_refute
                && s_dir.row_count > 0
                && !node_zone_map_may_match_positive_only(
                    s_dir,
                    inner,
                    segment_may_have_spilled_root,
                )
            {
                return true;
            }
            if !fuse_plan.can_refute_in_stripe(s_dir, segment_may_have_spilled_root) {
                return false;
            }
            !fuse_plan.may_match_in_stripe(s_dir, filters, segment_may_have_spilled_root)
        }
        (ProvenTrueNode::And(pcs), CompiledFilterNode::And(fcs)) => {
            pcs.len() == fcs.len()
                && pcs.iter().zip(fcs.iter()).all(|(p, f)| {
                    eval_proven_true_with_filters(
                        p,
                        f,
                        s_dir,
                        filters,
                        segment_may_have_spilled_root,
                    )
                })
        }
        (ProvenTrueNode::Or(pcs), CompiledFilterNode::Or(fcs)) => {
            pcs.len() == fcs.len()
                && pcs.iter().zip(fcs.iter()).any(|(p, f)| {
                    eval_proven_true_with_filters(
                        p,
                        f,
                        s_dir,
                        filters,
                        segment_may_have_spilled_root,
                    )
                })
        }
        _ => false,
    }
}

// ============================================================================
// `.seg` v2 Additive Column Zone Maps + Enum Bitmask Pruning (0 I/O!)
// ============================================================================

/// Zero-I/O stripe pruning over `.seg` v2 additive `ColumnChunkMeta` zone maps
/// (`min_u64`, `max_u64`, `small_int_mask`, `null_count`).
///
/// Returns `true` iff the stripe MAY contain matching rows (`false` guarantees 0 matching rows).
/// Guaranteed **0% false negatives**:
/// - Returns `true` whenever a column is missing from `s_dir.columns`, polymorphic, or carries
///   `None` zone-map fields (legacy segments).
/// - Respects NanoSIEM's canonical `""` absent/null semantics: `Neq` and `Eq("")` ONLY prune when
///   `null_count == Some(0)` (never false-negative when nulls exist or are unknown).
/// - `Not(...)` always returns `true` (except trivially false `Not(True)` from empty `InSet`).
pub fn stripe_column_zone_map_may_match(s_dir: &StripeDirectory, filter: &CompiledFilter) -> bool {
    stripe_column_zone_map_may_match_for_segment(s_dir, filter, false)
}

/// Segment-aware counterpart to [`stripe_column_zone_map_may_match`] taking
/// `SegmentReader::may_have_spilled_root_columns()`.
pub fn stripe_column_zone_map_may_match_for_segment(
    s_dir: &StripeDirectory,
    filter: &CompiledFilter,
    segment_may_have_spilled_root: bool,
) -> bool {
    node_zone_map_may_match(s_dir, &filter.root, segment_may_have_spilled_root)
}

/// Zero-I/O IPv4 inclusive range `[min_ip..=max_ip]` check against an `Ipv4Zstd` column's zone map.
/// Returns `true` if the stripe MAY contain an IPv4 in `[min_ip..=max_ip]`, or if the column lacks
/// a valid IPv4 zone map.
pub fn ipv4_range_zone_may_match(meta: &ColumnChunkMeta, min_ip: u32, max_ip: u32) -> bool {
    if min_ip > max_ip || !is_pure_ipv4_zone_meta(meta) {
        return true;
    }
    let (Some(lo), Some(hi)) = (meta.min_u64, meta.max_u64) else {
        return true;
    };
    if lo > hi {
        return true;
    }
    (min_ip as u64) <= hi && (max_ip as u64) >= lo
}

#[inline]
fn is_pure_ipv4_zone_meta(meta: &ColumnChunkMeta) -> bool {
    !meta.is_polymorphic
        && meta.dtype == ColumnDtype::String
        && meta.codec == ColumnCodec::Ipv4Zstd
        && (meta.mini_chunks.is_empty()
            || meta
                .mini_chunks
                .iter()
                .all(|m| m.len == 0 || m.codec == ColumnCodec::Ipv4Zstd))
}

/// Resolve a logical scalar `field` to a unique physical `ColumnChunkMeta` in `s_dir.columns`,
/// handling OCSF 1.x <-> 2.0 `CompatAdapter` renames, prefix rewrites (`src_endpoint.*` <->
/// `network.src.*`, `dst_endpoint.*` <-> `network.dst.*`, `device.*` <-> `endpoint.host.*`),
/// parser-provenance `unmapped.*` aliases, and authoritative system-column aliases safely
/// (returns `None` when absent, ambiguous across multiple physical columns / `unmapped_tail`,
/// transformed, or colliding with a parent struct / array container).
fn resolve_zone_map_column<'a>(
    s_dir: &'a StripeDirectory,
    field: &str,
    segment_may_have_spilled_root: bool,
) -> Option<&'a ColumnChunkMeta> {
    if split_array_bracket_path(field).is_some()
        || CompatAdapter::is_transformed_field(field)
        || CompatAdapter::is_virtual_enrichment_field(field)
    {
        return None;
    }
    // Authoritative system columns MUST take precedence over payload fields of the same logical
    // name so divergent non-rewritten payload columns (e.g. payload `time` != `_event_time_ms`)
    // never cause false-negative stripe pruning (Fable P2).
    match field {
        "time" | "event_time_ms" | "_event_time_ms" => {
            return s_dir.columns.get("_event_time_ms");
        }
        "ingest_time_ms" | "_ingest_time_ms" => {
            return s_dir.columns.get("_ingest_time_ms");
        }
        "class_uid" | "_class_uid" => {
            return s_dir
                .columns
                .get("_class_uid")
                .or_else(|| s_dir.columns.get("class_uid"));
        }
        "source_type_id" | "_source_type_id" => {
            return s_dir
                .columns
                .get("_source_type_id")
                .or_else(|| s_dir.columns.get("source_type_id"));
        }
        _ => {}
    }
    let (candidates, any_needs_unmapped_tail, any_transformed) = collect_compat_candidates(field);
    if any_transformed || candidates.is_empty() {
        return None;
    }
    let has_unmapped_tail = stripe_col_present_and_non_all_null(s_dir, UNMAPPED_TAIL_COLUMN);
    if any_needs_unmapped_tail && has_unmapped_tail {
        return None;
    }
    let mut found: Option<&'a ColumnChunkMeta> = None;
    let mut found_count = 0usize;
    for p in &candidates {
        let p_dot = format!("{p}.");
        let p_bracket = format!("{p}[");
        if btree_has_prefix(&s_dir.columns, &p_dot)
            || s_dir.arrays.contains_key(p.as_str())
            || btree_has_prefix(&s_dir.arrays, &p_dot)
            || btree_has_prefix(&s_dir.arrays, &p_bracket)
            || s_dir
                .arrays
                .keys()
                .any(|arr| p.starts_with(arr.as_str()) && p.as_bytes().get(arr.len()) == Some(&b'.'))
            || find_json_string_parent_col(p, |prefix| s_dir.columns.contains_key(prefix)).is_some()
        {
            return None;
        }
        if let Some(meta) = s_dir.columns.get(p.as_str()) {
            found = Some(meta);
            found_count += 1;
            if found_count > 1 {
                return None;
            }
        }
    }
    let meta = found?;
    let has_json_meta = stripe_col_present_and_non_all_null(s_dir, COL_JSON_META);
    if has_json_meta && (candidates.len() > 1 || meta.null_count != Some(0)) {
        return None;
    }
    if has_unmapped_tail
        && (candidates.len() > 1 || meta.null_count != Some(0))
        && (segment_may_have_spilled_root || stripe_near_promoted_cap(s_dir))
    {
        return None;
    }
    Some(meta)
}

fn node_zone_map_may_match(
    s_dir: &StripeDirectory,
    node: &CompiledFilterNode,
    segment_may_have_spilled_root: bool,
) -> bool {
    match node {
        CompiledFilterNode::True
        | CompiledFilterNode::Keyword { .. }
        | CompiledFilterNode::ArrayElemMatch { .. } => true,
        CompiledFilterNode::Not(inner) => !matches!(inner.as_ref(), CompiledFilterNode::True),
        CompiledFilterNode::And(children) => children
            .iter()
            .all(|c| node_zone_map_may_match(s_dir, c, segment_may_have_spilled_root)),
        CompiledFilterNode::Or(children) => {
            children.is_empty()
                || children
                    .iter()
                    .any(|c| node_zone_map_may_match(s_dir, c, segment_may_have_spilled_root))
        }
        CompiledFilterNode::Compare { field, op } => {
            // Fable P2: For `time` / `event_time_ms` / `_event_time_ms`, use `_event_time_ms`
            // column zone map (when populated) or stripe header `min_event_time_ms..=max_event_time_ms`
            // instead of trusting payload `time` alone!
            if matches!(field.as_str(), "time" | "event_time_ms" | "_event_time_ms") {
                if let Some(meta) = s_dir.columns.get("_event_time_ms") {
                    if meta.min_u64.is_some() && meta.max_u64.is_some() {
                        return compare_zone_map_may_match(meta, op);
                    }
                }
                if s_dir.row_count > 0
                    && s_dir.min_event_time_ms <= s_dir.max_event_time_ms
                    && (s_dir.min_event_time_ms != 0 || s_dir.max_event_time_ms != 0)
                {
                    return int_range_zone_may_match(
                        s_dir.min_event_time_ms as i128,
                        s_dir.max_event_time_ms as i128,
                        None,
                        true,
                        op,
                    );
                }
                return true;
            }
            let Some(meta) = resolve_zone_map_column(s_dir, field, segment_may_have_spilled_root)
            else {
                return true;
            };
            compare_zone_map_may_match(meta, op)
        }
    }
}

fn compare_zone_map_may_match(meta: &ColumnChunkMeta, op: &CompiledOp) -> bool {
    if meta.is_polymorphic {
        return true;
    }
    let (Some(min_u), Some(max_u)) = (meta.min_u64, meta.max_u64) else {
        return true;
    };
    if min_u > max_u {
        return true;
    }
    let all_non_null = meta.null_count == Some(0);

    match meta.dtype {
        ColumnDtype::Int64 => {
            let min_i = decode_i64_ordered(min_u) as i128;
            let max_i = decode_i64_ordered(max_u) as i128;
            int_range_zone_may_match(min_i, max_i, meta.small_int_mask, all_non_null, op)
        }
        ColumnDtype::UInt64 => {
            let min_i = min_u as i128;
            let max_i = max_u as i128;
            int_range_zone_may_match(min_i, max_i, meta.small_int_mask, all_non_null, op)
        }
        ColumnDtype::Bool => {
            if max_u > 1 {
                return true;
            }
            bool_zone_may_match(min_u == 0, max_u == 1, all_non_null, op)
        }
        ColumnDtype::String if is_pure_ipv4_zone_meta(meta) => {
            if max_u > u32::MAX as u64 {
                return true;
            }
            ipv4_zone_may_match(min_u, max_u, all_non_null, op)
        }
        _ => true,
    }
}

fn int_eq_num_may_match(
    min_v: i128,
    max_v: i128,
    small_int_mask: Option<u64>,
    rhs: NumericLit,
) -> bool {
    match rhs {
        NumericLit::Int(ri) => {
            if ri < min_v || ri > max_v {
                return false;
            }
            if let Some(mask) = small_int_mask {
                if (0..64).contains(&ri) {
                    return (mask & (1u64 << (ri as u32))) != 0;
                }
                return false;
            }
            true
        }
        NumericLit::Float(rf) => {
            if rf.is_nan() {
                return false;
            }
            // Casting i128 (within i64/u64 range) to f64 is monotonically non-decreasing.
            let min_f = min_v as f64;
            let max_f = max_v as f64;
            if rf < min_f || rf > max_f {
                return false;
            }
            if let Some(mask) = small_int_mask {
                if rf.fract() != 0.0 || rf < 0.0 || rf >= 64.0 {
                    return false;
                }
                let bit = rf as u32;
                return (mask & (1u64 << bit)) != 0;
            }
            true
        }
    }
}

fn int_range_zone_may_match(
    min_v: i128,
    max_v: i128,
    small_int_mask: Option<u64>,
    all_non_null: bool,
    op: &CompiledOp,
) -> bool {
    match op {
        CompiledOp::Eq(rhs) => {
            if rhs.is_empty() {
                return !all_non_null;
            }
            let Some(num) = parse_numeric_lit(rhs) else {
                return false;
            };
            int_eq_num_may_match(min_v, max_v, small_int_mask, num)
        }
        CompiledOp::Neq(rhs) => {
            if !all_non_null {
                return true;
            }
            if min_v == max_v {
                let const_s = min_v.to_string();
                return !semantic_eq(&const_s, rhs, parse_numeric_lit(rhs));
            }
            true
        }
        CompiledOp::InSet(set) => {
            if set.is_empty() {
                return false;
            }
            if !all_non_null && set.lower.contains("") {
                return true;
            }
            if set.nums.is_empty() {
                return false;
            }
            if set.nums.len() > 256 {
                return true;
            }
            set.nums
                .iter()
                .any(|&n| int_eq_num_may_match(min_v, max_v, small_int_mask, n))
        }
        CompiledOp::Gt { num, .. } => match num {
            Some(NumericLit::Int(ri)) => max_v > *ri,
            Some(NumericLit::Float(rf)) => !rf.is_nan() && (max_v as f64) > *rf,
            // Non-numeric RHS falls back to lexicographic `eval_ord` -> unprunable numerically.
            None => true,
        },
        CompiledOp::Gte { num, .. } => match num {
            Some(NumericLit::Int(ri)) => max_v >= *ri,
            Some(NumericLit::Float(rf)) => !rf.is_nan() && (max_v as f64) >= *rf,
            None => true,
        },
        CompiledOp::Lt { num, .. } => match num {
            Some(NumericLit::Int(ri)) => min_v < *ri,
            Some(NumericLit::Float(rf)) => !rf.is_nan() && (min_v as f64) < *rf,
            None => true,
        },
        CompiledOp::Lte { num, .. } => match num {
            Some(NumericLit::Int(ri)) => min_v <= *ri,
            Some(NumericLit::Float(rf)) => !rf.is_nan() && (min_v as f64) <= *rf,
            None => true,
        },
        CompiledOp::Contains { .. }
        | CompiledOp::ContainsIgnoreCase { .. }
        | CompiledOp::Regex(_) => true,
    }
}

fn bool_zone_may_match(
    has_false: bool,
    has_true: bool,
    all_non_null: bool,
    op: &CompiledOp,
) -> bool {
    match op {
        CompiledOp::Eq(rhs) => {
            if rhs.is_empty() {
                !all_non_null
            } else if rhs.eq_ignore_ascii_case("true") {
                has_true
            } else if rhs.eq_ignore_ascii_case("false") {
                has_false
            } else {
                false
            }
        }
        CompiledOp::Neq(rhs) => {
            if !all_non_null {
                return true;
            }
            if has_true && !has_false {
                !rhs.eq_ignore_ascii_case("true")
            } else if has_false && !has_true {
                !rhs.eq_ignore_ascii_case("false")
            } else {
                true
            }
        }
        CompiledOp::InSet(set) => {
            if set.is_empty() {
                return false;
            }
            if !all_non_null && set.lower.contains("") {
                return true;
            }
            (has_true && set.lower.contains("true")) || (has_false && set.lower.contains("false"))
        }
        _ => true,
    }
}

/// Parse an exact canonical dotted-quad IPv4 string (no leading zeros / whitespace) into a big-endian `u32`.
fn parse_canonical_ipv4_u32(s: &str) -> Option<u32> {
    if s.len() < 7 || s.len() > 15 || !s.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let addr = Ipv4Addr::from_str(s).ok()?;
    if addr.to_string() == s {
        Some(u32::from(addr))
    } else {
        None
    }
}

/// Parse an IPv4 CIDR string (`"10.0.0.0/8"`) — or an IPv4-mapped IPv6 CIDR
/// (`"::ffff:10.0.0.0/8"` or `"::ffff:10.0.0.0/104"`) — into its inclusive big-endian
/// `(net_start, net_end)` IPv4 range (Fable P2).
fn parse_ipv4_cidr_range(s: &str) -> Option<(u64, u64)> {
    let (ip_str, prefix_str) = s.trim().split_once('/')?;
    let ip_trim = ip_str.trim();
    let prefix: u32 = prefix_str.trim().parse().ok()?;
    let (addr, v4_prefix) = if let Ok(v4) = Ipv4Addr::from_str(ip_trim) {
        if prefix > 32 {
            return None;
        }
        (v4, prefix)
    } else if let Ok(v6) = std::net::Ipv6Addr::from_str(ip_trim) {
        let v4 = v6.to_ipv4_mapped()?;
        if prefix <= 32 {
            (v4, prefix)
        } else if (96..=128).contains(&prefix) {
            (v4, prefix - 96)
        } else {
            return None;
        }
    } else {
        return None;
    };
    let ip = u32::from(addr);
    let mask = if v4_prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - v4_prefix)
    };
    let start = (ip & mask) as u64;
    let end = (ip | !mask) as u64;
    Some((start, end))
}

fn ipv4_zone_may_match(min_u: u64, max_u: u64, all_non_null: bool, op: &CompiledOp) -> bool {
    match op {
        CompiledOp::Eq(rhs) => {
            if rhs.is_empty() {
                return !all_non_null;
            }
            if let Some((net_start, net_end)) = parse_ipv4_cidr_range(rhs) {
                return net_start <= max_u && net_end >= min_u;
            }
            // Conservatively do not prune on un-normalized IPv6 CIDRs (e.g. `::/0`,
            // `::ffff:0:0/96`) that could still match IPv4-mapped addresses (0% FN).
            if rhs.contains(':') && rhs.contains('/') {
                return true;
            }
            if let Some(ip) = parse_canonical_ipv4_u32(rhs) {
                let u = ip as u64;
                return u >= min_u && u <= max_u;
            }
            // Non-canonical IPv4 / non-CIDR IPv6 / arbitrary string cannot equal any canonical IPv4 string.
            false
        }
        CompiledOp::Neq(rhs) => {
            if !all_non_null {
                return true;
            }
            // Only prune `Neq` on a constant exact IPv4 (100% sound for BOTH `CiOp` CIDR lowering
            // and raw `CompiledFilter::eval_json`/`eval_stripe` string equality).
            if min_u == max_u {
                if let Some(ip) = parse_canonical_ipv4_u32(rhs) {
                    return (ip as u64) != min_u;
                }
            }
            true
        }
        CompiledOp::InSet(set) => {
            if set.is_empty() {
                return false;
            }
            if !all_non_null && set.lower.contains("") {
                return true;
            }
            if set.len() > 256 {
                return true;
            }
            for member in &set.lower {
                if let Some((net_start, net_end)) = parse_ipv4_cidr_range(member) {
                    if net_start <= max_u && net_end >= min_u {
                        return true;
                    }
                } else if member.contains(':') && member.contains('/') {
                    return true;
                } else if let Some(ip) = parse_canonical_ipv4_u32(member) {
                    let u = ip as u64;
                    if u >= min_u && u <= max_u {
                        return true;
                    }
                }
            }
            false
        }
        // `Gt`/`Gte`/`Lt`/`Lte` on IPv4 strings evaluate lexicographically in `eval_ord`
        // (e.g. `"2.0.0.1" > "10.0.0.1"` is lexicographically true!), so never prune them with
        // numeric `u32` bounds. Use `ipv4_range_zone_may_match` for explicit numeric IP ranges!
        CompiledOp::Gt { .. }
        | CompiledOp::Gte { .. }
        | CompiledOp::Lt { .. }
        | CompiledOp::Lte { .. }
        | CompiledOp::Contains { .. }
        | CompiledOp::ContainsIgnoreCase { .. }
        | CompiledOp::Regex(_) => true,
    }
}

fn array_elem_container_unsafe_for_pruning(clean_arr: &str) -> bool {
    CompatAdapter::is_transformed_field(clean_arr)
        || clean_arr == "unmapped"
        || clean_arr.starts_with("unmapped.")
        || clean_arr == "ext"
        || clean_arr.starts_with("ext.")
        || CompatAdapter::is_bare_unmapped_fallback_eligible(clean_arr)
}

fn array_elem_leaf_unsafe_for_pruning(clean_arr: &str, sub: &str) -> bool {
    if sub.is_empty() {
        return is_non_string_or_transformed_field(clean_arr);
    }
    // Check relative leaf `sub` with `check_bare_unmapped = false` so promoted OCSF array
    // leaves (`observables[].value`, `file.hashes[].value`, `answers[].rdata`) do NOT get
    // misclassified as bare top-level vendor fields; `full` (`clean_arr.sub`) still checks
    // bare-unmapped eligibility at the container/root level!
    if is_non_string_or_transformed_field_inner(sub, false) {
        return true;
    }
    let full = format!("{clean_arr}.{sub}");
    is_non_string_or_transformed_field(&full)
}

fn is_non_string_or_transformed_field(field: &str) -> bool {
    is_non_string_or_transformed_field_inner(field, true)
}

fn is_non_string_or_transformed_field_inner(field: &str, check_bare_unmapped: bool) -> bool {
    CompatAdapter::is_transformed_field(field)
        // Fable P2: `unmapped` / `unmapped.*` (and bare vendor fields that resolve into
        // `unmapped.*`) may contain arbitrary JSON objects, arrays, or numeric leaves
        // serialized with JSON syntax delimiters (`{":,}`) not present in leaf token/trigram
        // filters — keep 0% FN!
        || field == "unmapped"
        || field.starts_with("unmapped.")
        || field == "ext"
        || field.starts_with("ext.")
        || (check_bare_unmapped && CompatAdapter::is_bare_unmapped_fallback_eligible(field))
        || matches!(
            field,
            "class_uid"
                | "_class_uid"
                | "category_uid"
                | "type_uid"
                | "activity_id"
                | "severity_id"
                | "status_id"
                | "disposition_id"
                | "action_id"
                | "logon_type_id"
                | "auth_factor.type_id"
                | "source_type_id"
                | "_source_type_id"
                | "_id"
                | "id"
                | "metadata.uid"
                | "ocsf_version"
                | "_ocsf_version"
                | "event_time_ms"
                | "_event_time_ms"
                | "ingest_time_ms"
                | "_ingest_time_ms"
                | "time"
                | "unmapped_tail"
                | "__unmapped_json"
                // Known OCSF object/array container roots (serialized as JSON when matched directly).
                | "metadata"
                | "actor"
                | "process"
                | "file"
                | "device"
                | "src_endpoint"
                | "dst_endpoint"
                | "network"
                | "endpoint"
                | "http_request"
                | "http_response"
                | "query"
                | "answers"
                | "user"
                | "cloud"
                | "api"
                | "traffic"
                | "connection_info"
                | "observables"
                | "enrichments"
                | "evidences"
                | "resources"
                | "findings"
                | "finding_info"
                | "attacks"
                | "malware"
                | "reg_key"
                | "reg_value"
                | "tls"
                | "email"
                | "dns"
                | "account"
                | "session"
                | "kerberos"
                | "actor.user"
                | "actor.process"
                | "actor.process.file"
                | "actor.process.file.hashes"
                | "actor.process.parent_process"
                | "actor.process.user"
                | "process.file"
                | "process.file.hashes"
                | "process.parent_process"
                | "process.user"
                | "http_request.url"
                | "http_request.headers"
                | "http_response.headers"
                | "metadata.product"
                | "metadata.loggers"
                | "metadata.extensions"
                | "src_endpoint.location"
                | "src_endpoint.os"
                | "dst_endpoint.location"
                | "dst_endpoint.os"
                | "device.os"
                | "device.location"
                | "device.network_interfaces"
                | "device.groups"
                | "cloud.account"
                | "file.hashes"
                | "tls.certificate"
                | "email.attachments"
        )
}

fn is_likely_json_number_or_bool(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("false") {
        return true;
    }
    // JSON numbers (ports, byte counts, enum IDs, including >20-char scientific/padded literals)
    // are not indexed in the string BinaryFuse8!
    parse_finite_f64(trimmed).is_some()
}

/// True if `s` could be a substring of a JSON number (or boolean literal), which is NOT indexed
/// in the string-only `BinaryFuse8` filters. Multi-dot strings like IPv4 (`10.0.0.1`) return
/// `false` and retain full BinaryFuse8 pruning!
fn could_be_json_number_substring(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return true;
    }
    let mut dots = 0usize;
    let mut exps = 0usize;
    let mut has_digit = false;
    for &c in b {
        match c {
            b'0'..=b'9' => has_digit = true,
            b'.' => {
                dots += 1;
                if dots > 1 {
                    return false;
                }
            }
            b'e' | b'E' => {
                exps += 1;
                if exps > 1 {
                    return false;
                }
            }
            b'+' | b'-' => {}
            _ => return false,
        }
    }
    has_digit || dots == 1
}

/// True iff `s` can occur as a contiguous substring of any canonical hyphenated 36-char UUID
/// (`8-4-4-4-12` lowercase hex, matching `COL_ID` / `_id` `Fixed16` values, which are NOT indexed
/// in stripe raw-token or trigram `BinaryFuse` filters).
///
/// Exact sliding check against the 36-char mask keeps SHA-256 (64 hex), SHA-1 (40 hex), MD5
/// (32 hex), and non-hex strings 100% prunable while preventing false negatives on bare UUIDv8
/// or UUID-fragment keyword searches.
fn could_be_uuid_substring(s: &str) -> bool {
    const MASK: &[u8; 36] = b"HHHHHHHH-HHHH-HHHH-HHHH-HHHHHHHHHHHH";
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MASK.len() {
        return false;
    }
    if !b
        .iter()
        .all(|&c| matches!(c, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b'-'))
    {
        return false;
    }
    for start in 0..=(MASK.len() - b.len()) {
        let mut ok = true;
        for (i, &c) in b.iter().enumerate() {
            if (c == b'-') != (MASK[start + i] == b'-') {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    false
}

/// Crate-visible alias of [`could_be_uuid_substring`] for Gear-1 parent-struct trigram guards.
#[inline]
pub(crate) fn could_be_uuid_substring_str(s: &str) -> bool {
    could_be_uuid_substring(s)
}

/// Parse a canonical 36-char hyphenated UUID (`8-4-4-4-12` ASCII hex, case-insensitive) into 16
/// raw bytes. Rejects non-hyphenated / braced / URN formats so `IdFilterPlan` matches the exact
/// canonical `format_uuid_canonical` representation of `COL_ID` and elided `metadata.uid`.
fn parse_canonical_hyphenated_uuid_16(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return None;
    }
    if !b
        .iter()
        .enumerate()
        .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
    {
        return None;
    }
    uuid::Uuid::parse_str(s).ok().map(|u| *u.as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataUidStripeMode {
    /// Every present `metadata.uid` equals `format_uuid_canonical(_id)` (or column is absent
    /// with only `_id` present) and no spill/`_json_meta`/nested children exist: prunable in 0 I/O
    /// via `id_filter` alone!
    ExclusiveEqId,
    /// Plain non-polymorphic `String` `metadata.uid` column that may hold BOTH elided `uid_eq_id`
    /// rows AND non-equal vendor `metadata.uid` strings (always indexed in `raw_token_filter`).
    MixedOrLegacyString,
    /// Spilled root, `_json_meta`, polymorphic/non-String, or nested object/array: cannot prune.
    Unsafe,
}

fn stripe_has_valid_fixed16_id(s_dir: &StripeDirectory) -> bool {
    s_dir
        .columns
        .get(COL_ID)
        .is_some_and(|m| m.dtype == ColumnDtype::Fixed16 && !m.is_polymorphic)
}

fn stripe_metadata_uid_mode(
    s_dir: &StripeDirectory,
    segment_may_have_spilled_root: bool,
) -> MetadataUidStripeMode {
    if !stripe_has_valid_fixed16_id(s_dir) {
        return MetadataUidStripeMode::Unsafe;
    }
    let has_unmapped_tail = stripe_col_present_and_non_all_null(s_dir, UNMAPPED_TAIL_COLUMN);
    let has_json_meta = stripe_col_present_and_non_all_null(s_dir, COL_JSON_META);
    if has_json_meta {
        return MetadataUidStripeMode::Unsafe;
    }
    if btree_has_prefix(&s_dir.columns, "metadata.uid.")
        || s_dir.arrays.contains_key("metadata.uid")
        || btree_has_prefix(&s_dir.arrays, "metadata.uid.")
        || btree_has_prefix(&s_dir.arrays, "metadata.uid[")
        || find_json_string_parent_col("metadata.uid", |prefix| s_dir.columns.contains_key(prefix))
            .is_some()
    {
        return MetadataUidStripeMode::Unsafe;
    }
    match s_dir.columns.get("metadata.uid") {
        None => {
            let may_be_in_tail = has_unmapped_tail
                && (segment_may_have_spilled_root || stripe_near_promoted_cap(s_dir));
            if may_be_in_tail {
                MetadataUidStripeMode::Unsafe
            } else {
                MetadataUidStripeMode::ExclusiveEqId
            }
        }
        Some(meta) => {
            if meta.dtype != ColumnDtype::String || meta.is_polymorphic {
                return MetadataUidStripeMode::Unsafe;
            }
            let may_be_in_tail = has_unmapped_tail
                && meta.null_count != Some(0)
                && (segment_may_have_spilled_root || stripe_near_promoted_cap(s_dir));
            if may_be_in_tail {
                return MetadataUidStripeMode::Unsafe;
            }
            if s_dir.all_metadata_uid_eq_id() {
                MetadataUidStripeMode::ExclusiveEqId
            } else {
                MetadataUidStripeMode::MixedOrLegacyString
            }
        }
    }
}

fn build_id_filter_plan(node: &CompiledFilterNode) -> IdFilterPlan {
    match node {
        CompiledFilterNode::True
        | CompiledFilterNode::Not(_)
        | CompiledFilterNode::Keyword { .. }
        | CompiledFilterNode::ArrayElemMatch { .. } => IdFilterPlan::AlwaysScan,
        CompiledFilterNode::Compare { field, op } => {
            let clean = field.replace("[]", "");
            if matches!(clean.as_str(), "_id" | "id") {
                match op {
                    CompiledOp::Eq(val) => {
                        if val.is_empty() || !val.is_ascii() {
                            return IdFilterPlan::AlwaysScan;
                        }
                        let uuids = parse_canonical_hyphenated_uuid_16(val).into_iter().collect();
                        IdFilterPlan::PureId(uuids)
                    }
                    CompiledOp::InSet(set) => {
                        if set.is_empty()
                            || set.len() > MAX_PRUNABLE_IN_SET_LEN
                            || set.pruning_values.len() != set.len()
                            || set
                                .pruning_values
                                .iter()
                                .any(|v| v.is_empty() || !v.is_ascii())
                        {
                            return IdFilterPlan::AlwaysScan;
                        }
                        let mut uuids: Vec<[u8; 16]> = set
                            .pruning_values
                            .iter()
                            .filter_map(|v| parse_canonical_hyphenated_uuid_16(v))
                            .collect();
                        uuids.sort_unstable();
                        uuids.dedup();
                        IdFilterPlan::PureId(uuids)
                    }
                    _ => IdFilterPlan::AlwaysScan,
                }
            } else if clean == "metadata.uid" {
                match op {
                    CompiledOp::Eq(val) => {
                        if val.is_empty() || !val.is_ascii() {
                            return IdFilterPlan::AlwaysScan;
                        }
                        IdFilterPlan::MetadataUid(vec![MetadataUidEntry {
                            uuid: parse_canonical_hyphenated_uuid_16(val),
                            vendor_plan: build_eq_value_pruning_plan(val, false),
                        }])
                    }
                    CompiledOp::InSet(set) => {
                        if set.is_empty()
                            || set.len() > MAX_PRUNABLE_IN_SET_LEN
                            || set.pruning_values.len() != set.len()
                            || set
                                .pruning_values
                                .iter()
                                .any(|v| v.is_empty() || !v.is_ascii())
                        {
                            return IdFilterPlan::AlwaysScan;
                        }
                        let entries = set
                            .pruning_values
                            .iter()
                            .map(|v| MetadataUidEntry {
                                uuid: parse_canonical_hyphenated_uuid_16(v),
                                vendor_plan: build_eq_value_pruning_plan(v, false),
                            })
                            .collect();
                        IdFilterPlan::MetadataUid(entries)
                    }
                    _ => IdFilterPlan::AlwaysScan,
                }
            } else {
                IdFilterPlan::AlwaysScan
            }
        }
        CompiledFilterNode::And(children) => {
            let plans: Vec<IdFilterPlan> = children
                .iter()
                .map(build_id_filter_plan)
                .filter(|p| !matches!(p, IdFilterPlan::AlwaysScan))
                .collect();
            if plans.is_empty() {
                IdFilterPlan::AlwaysScan
            } else if plans.len() == 1 {
                plans.into_iter().next().unwrap()
            } else {
                IdFilterPlan::And(plans)
            }
        }
        CompiledFilterNode::Or(children) => {
            if children.is_empty() || children.len() > MAX_PRUNABLE_IN_SET_LEN {
                return IdFilterPlan::AlwaysScan;
            }
            let plans: Vec<IdFilterPlan> = children.iter().map(build_id_filter_plan).collect();
            if plans.iter().any(|p| matches!(p, IdFilterPlan::AlwaysScan)) {
                IdFilterPlan::AlwaysScan
            } else {
                IdFilterPlan::Or(plans)
            }
        }
    }
}

impl IdFilterPlan {
    fn may_match_segment_zero_io(&self, seg: &SegmentReader) -> bool {
        let stripes = &seg.footer().stripes;
        if stripes.is_empty() {
            return true;
        }
        match self {
            Self::AlwaysScan => true,
            Self::PureId(uuids) => {
                if !stripes.iter().all(stripe_has_valid_fixed16_id) {
                    return true;
                }
                uuids.iter().any(|u| seg.may_contain_id(u))
            }
            Self::MetadataUid(entries) => {
                let seg_may_spill = seg.may_have_spilled_root_columns();
                if !stripes.iter().all(|s| {
                    stripe_metadata_uid_mode(s, seg_may_spill)
                        == MetadataUidStripeMode::ExclusiveEqId
                }) {
                    return true;
                }
                entries
                    .iter()
                    .any(|e| e.uuid.is_some_and(|u| seg.may_contain_id(&u)))
            }
            Self::And(cs) => cs.iter().all(|c| c.may_match_segment_zero_io(seg)),
            Self::Or(cs) => cs.is_empty() || cs.iter().any(|c| c.may_match_segment_zero_io(seg)),
        }
    }

    fn can_prune_segment_with_raw(&self, seg: &SegmentReader) -> bool {
        let stripes = &seg.footer().stripes;
        if stripes.is_empty() {
            return false;
        }
        match self {
            Self::AlwaysScan | Self::PureId(_) => false,
            Self::MetadataUid(entries) => {
                let seg_may_spill = seg.may_have_spilled_root_columns();
                let mut saw_mixed = false;
                for s in stripes {
                    match stripe_metadata_uid_mode(s, seg_may_spill) {
                        MetadataUidStripeMode::ExclusiveEqId => {}
                        MetadataUidStripeMode::MixedOrLegacyString => saw_mixed = true,
                        MetadataUidStripeMode::Unsafe => return false,
                    }
                }
                if !saw_mixed {
                    return false;
                }
                // If `id_filter` already matched any target UUID in this segment, we MUST scan
                // regardless of `seg_raw_filter` (avoid wasted range GET!).
                if entries
                    .iter()
                    .any(|e| e.uuid.is_some_and(|u| seg.may_contain_id(&u)))
                {
                    return false;
                }
                entries
                    .iter()
                    .all(|e| e.vendor_plan.can_prune_with_raw_tokens_only())
            }
            Self::And(cs) => cs.iter().any(|c| c.can_prune_segment_with_raw(seg)),
            Self::Or(cs) => {
                !cs.is_empty()
                    && cs.iter().all(|c| {
                        c.can_prune_segment_with_raw(seg) || !c.may_match_segment_zero_io(seg)
                    })
                    && cs.iter().any(|c| c.can_prune_segment_with_raw(seg))
            }
        }
    }

    fn may_match_segment_with_raw<FT, FV>(
        &self,
        seg: &SegmentReader,
        has_token: &FT,
        has_exact_value: &FV,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
    {
        let stripes = &seg.footer().stripes;
        if stripes.is_empty() {
            return true;
        }
        match self {
            Self::AlwaysScan => true,
            Self::PureId(_) => self.may_match_segment_zero_io(seg),
            Self::MetadataUid(entries) => {
                let seg_may_spill = seg.may_have_spilled_root_columns();
                let mut saw_mixed = false;
                for s in stripes {
                    match stripe_metadata_uid_mode(s, seg_may_spill) {
                        MetadataUidStripeMode::ExclusiveEqId => {}
                        MetadataUidStripeMode::MixedOrLegacyString => saw_mixed = true,
                        MetadataUidStripeMode::Unsafe => return true,
                    }
                }
                if entries
                    .iter()
                    .any(|e| e.uuid.is_some_and(|u| seg.may_contain_id(&u)))
                {
                    return true;
                }
                if !saw_mixed {
                    return false;
                }
                entries
                    .iter()
                    .any(|e| e.vendor_plan.may_match_full(has_token, has_exact_value, &|_| true))
            }
            Self::And(cs) => cs
                .iter()
                .all(|c| c.may_match_segment_with_raw(seg, has_token, has_exact_value)),
            Self::Or(cs) => {
                cs.is_empty()
                    || cs
                        .iter()
                        .any(|c| c.may_match_segment_with_raw(seg, has_token, has_exact_value))
            }
        }
    }

    fn may_match_stripe_zero_io(
        &self,
        seg: &SegmentReader,
        s_dir: &StripeDirectory,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        match self {
            Self::AlwaysScan => true,
            Self::PureId(uuids) => {
                if !stripe_has_valid_fixed16_id(s_dir) {
                    return true;
                }
                uuids
                    .iter()
                    .any(|u| seg.may_contain_id_in_stripe(s_dir.stripe_idx, u))
            }
            Self::MetadataUid(entries) => {
                if stripe_metadata_uid_mode(s_dir, segment_may_have_spilled_root)
                    != MetadataUidStripeMode::ExclusiveEqId
                {
                    return true;
                }
                entries.iter().any(|e| {
                    e.uuid
                        .is_some_and(|u| seg.may_contain_id_in_stripe(s_dir.stripe_idx, &u))
                })
            }
            Self::And(cs) => cs.iter().all(|c| {
                c.may_match_stripe_zero_io(seg, s_dir, segment_may_have_spilled_root)
            }),
            Self::Or(cs) => {
                cs.is_empty()
                    || cs.iter().any(|c| {
                        c.may_match_stripe_zero_io(seg, s_dir, segment_may_have_spilled_root)
                    })
            }
        }
    }

    fn can_prune_stripe_with_filters(
        &self,
        seg: &SegmentReader,
        s_dir: &StripeDirectory,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        match self {
            Self::AlwaysScan | Self::PureId(_) => false,
            Self::MetadataUid(entries) => {
                if stripe_metadata_uid_mode(s_dir, segment_may_have_spilled_root)
                    != MetadataUidStripeMode::MixedOrLegacyString
                {
                    return false;
                }
                // If `id_filter` hit on this stripe, the stripe must scan regardless of `StripeFilters`.
                if entries.iter().any(|e| {
                    e.uuid
                        .is_some_and(|u| seg.may_contain_id_in_stripe(s_dir.stripe_idx, &u))
                }) {
                    return false;
                }
                entries
                    .iter()
                    .all(|e| !matches!(e.vendor_plan, PruningPlan::AlwaysScan))
            }
            Self::And(cs) => cs.iter().any(|c| {
                c.can_prune_stripe_with_filters(seg, s_dir, segment_may_have_spilled_root)
            }),
            Self::Or(cs) => {
                !cs.is_empty()
                    && cs.iter().all(|c| {
                        c.can_prune_stripe_with_filters(seg, s_dir, segment_may_have_spilled_root)
                            || !c.may_match_stripe_zero_io(seg, s_dir, segment_may_have_spilled_root)
                    })
                    && cs.iter().any(|c| {
                        c.can_prune_stripe_with_filters(seg, s_dir, segment_may_have_spilled_root)
                    })
            }
        }
    }

    fn may_match_stripe_with_filters(
        &self,
        seg: &SegmentReader,
        s_dir: &StripeDirectory,
        filters: &StripeFilters,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        match self {
            Self::AlwaysScan => true,
            Self::PureId(_) => {
                self.may_match_stripe_zero_io(seg, s_dir, segment_may_have_spilled_root)
            }
            Self::MetadataUid(entries) => {
                match stripe_metadata_uid_mode(s_dir, segment_may_have_spilled_root) {
                    MetadataUidStripeMode::Unsafe => true,
                    MetadataUidStripeMode::ExclusiveEqId => entries.iter().any(|e| {
                        e.uuid
                            .is_some_and(|u| seg.may_contain_id_in_stripe(s_dir.stripe_idx, &u))
                    }),
                    MetadataUidStripeMode::MixedOrLegacyString => {
                        if entries.iter().any(|e| {
                            e.uuid
                                .is_some_and(|u| seg.may_contain_id_in_stripe(s_dir.stripe_idx, &u))
                        }) {
                            return true;
                        }
                        entries.iter().any(|e| {
                            e.vendor_plan.may_match_full(
                                &|tok| filters.may_contain_token(tok),
                                &|val| filters.may_contain_value(val),
                                &|_| true,
                            )
                        })
                    }
                }
            }
            Self::And(cs) => cs.iter().all(|c| {
                c.may_match_stripe_with_filters(seg, s_dir, filters, segment_may_have_spilled_root)
            }),
            Self::Or(cs) => {
                cs.is_empty()
                    || cs.iter().any(|c| {
                        c.may_match_stripe_with_filters(
                            seg,
                            s_dir,
                            filters,
                            segment_may_have_spilled_root,
                        )
                    })
            }
        }
    }
}

fn build_eq_value_pruning_plan(val: &str, trigram_indexed: bool) -> PruningPlan {
    // Non-ASCII strings use Unicode case folding on Eq/InSet while BinaryFuse8 is ASCII-lowercased.
    if val.is_empty() || !val.is_ascii() || is_likely_json_number_or_bool(val) {
        return PruningPlan::AlwaysScan;
    }
    let mut checks = Vec::new();
    if val.len() <= 128 && !val.bytes().any(|b| b.is_ascii_whitespace()) {
        checks.push(PruningPlan::ExactValue(val.to_string()));
    }
    let toks = extract_raw_tokens(val);
    if !toks.is_empty() {
        checks.push(PruningPlan::AllRawTokens(toks));
    }
    if trigram_indexed {
        let tris = extract_trigrams(val);
        if !tris.is_empty() {
            checks.push(PruningPlan::AllTrigrams(tris));
        }
    }
    if checks.is_empty() {
        PruningPlan::AlwaysScan
    } else if checks.len() == 1 {
        checks.pop().unwrap()
    } else {
        PruningPlan::And(checks)
    }
}

fn build_op_pruning_plan(op: &CompiledOp, trigram_indexed: bool) -> PruningPlan {
    match op {
        CompiledOp::Eq(val) => build_eq_value_pruning_plan(val, trigram_indexed),
        CompiledOp::InSet(set) => {
            if set.is_empty()
                || set.len() > MAX_PRUNABLE_IN_SET_LEN
                || set.pruning_values.is_empty()
            {
                return PruningPlan::AlwaysScan;
            }
            let mut branches = Vec::with_capacity(set.pruning_values.len());
            for val in &set.pruning_values {
                let p = build_eq_value_pruning_plan(val, trigram_indexed);
                if matches!(p, PruningPlan::AlwaysScan) {
                    return PruningPlan::AlwaysScan;
                }
                branches.push(p);
            }
            if branches.len() == 1 {
                branches.pop().unwrap()
            } else {
                PruningPlan::Or(branches)
            }
        }
        CompiledOp::Contains { needle, .. } => {
            if !needle.is_ascii() || could_be_json_number_substring(needle) {
                return PruningPlan::AlwaysScan;
            }
            let mut checks = Vec::new();
            if trigram_indexed {
                let tris = extract_trigrams(needle);
                if !tris.is_empty() {
                    checks.push(PruningPlan::AllTrigrams(tris));
                }
            }
            let bounded = extract_bounded_interior_tokens(needle);
            if !bounded.is_empty() {
                checks.push(PruningPlan::AllRawTokens(bounded));
            }
            if checks.is_empty() {
                PruningPlan::AlwaysScan
            } else if checks.len() == 1 {
                checks.pop().unwrap()
            } else {
                PruningPlan::And(checks)
            }
        }
        CompiledOp::ContainsIgnoreCase {
            needle_lower,
            is_ascii,
            ..
        } => {
            if !*is_ascii || could_be_json_number_substring(needle_lower) {
                return PruningPlan::AlwaysScan;
            }
            let mut checks = Vec::new();
            if trigram_indexed {
                let tris = extract_trigrams(needle_lower);
                if !tris.is_empty() {
                    checks.push(PruningPlan::AllTrigrams(tris));
                }
            }
            let bounded = extract_bounded_interior_tokens(needle_lower);
            if !bounded.is_empty() {
                checks.push(PruningPlan::AllRawTokens(bounded));
            }
            if checks.is_empty() {
                PruningPlan::AlwaysScan
            } else if checks.len() == 1 {
                checks.pop().unwrap()
            } else {
                PruningPlan::And(checks)
            }
        }
        CompiledOp::Regex(re) => re.pruning_plan(trigram_indexed),
        CompiledOp::Neq(_)
        | CompiledOp::Gt { .. }
        | CompiledOp::Gte { .. }
        | CompiledOp::Lt { .. }
        | CompiledOp::Lte { .. } => PruningPlan::AlwaysScan,
    }
}

fn eval_node_json(
    node: &CompiledFilterNode,
    doc: &Value,
    compat: Option<(OcsfVersion, u32, Option<&str>)>,
) -> bool {
    match node {
        CompiledFilterNode::True => true,
        CompiledFilterNode::Compare { field, op } => {
            // Support explicit `array[].sub` syntax in Compare
            if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                return eval_array_single_field_json(doc, arr_path, sub_path, op, compat);
            }
            let vals = match compat {
                Some((ver, cls, src)) => {
                    CompatAdapter::extract_values_from_json(doc, field, ver, cls, src)
                }
                None if CompatAdapter::is_virtual_enrichment_field(field)
                    || CompatAdapter::is_bare_unmapped_fallback_eligible(field)
                    || field == "unmapped"
                    || field.starts_with("unmapped.") =>
                {
                    CompatAdapter::extract_values_from_json(doc, field, OcsfVersion::V1_9, 0, None)
                }
                None => extract_json_leaf_strings(doc, field, field.starts_with("ext.")),
            };
            if vals.is_empty() {
                return op.eval_str("");
            }
            if matches!(op, CompiledOp::Neq(_)) {
                vals.iter().all(|v| op.eval_str(v))
            } else {
                vals.iter().any(|v| op.eval_str(v))
            }
        }
        CompiledFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let elems = extract_array_elems_owned(doc, array_path, compat);
            if elems.is_empty() {
                return false;
            }
            elems.iter().any(|elem| {
                predicates.iter().all(|(sub, op)| {
                    if sub.is_empty() {
                        op.eval_str(&json_value_to_canonical_string(elem))
                    } else {
                        let vals = extract_json_leaf_strings(elem, sub, false);
                        if vals.is_empty() {
                            op.eval_str("")
                        } else if matches!(op, CompiledOp::Neq(_)) {
                            vals.iter().all(|v| op.eval_str(v))
                        } else {
                            vals.iter().any(|v| op.eval_str(v))
                        }
                    }
                })
            })
        }
        CompiledFilterNode::Keyword {
            needle_lower,
            ac,
            glob_re,
        } => {
            if needle_lower.is_empty() {
                return true;
            }
            json_any_leaf_matches(doc, &|s| {
                if let Some(re) = glob_re {
                    re.is_match(s)
                } else {
                    match ac {
                        Some(a) if s.is_ascii() => a.is_match(s),
                        _ => s.to_lowercase().contains(needle_lower.as_str()),
                    }
                }
            })
        }
        CompiledFilterNode::And(children) => {
            children.iter().all(|c| eval_node_json(c, doc, compat))
        }
        CompiledFilterNode::Or(children) => {
            children.iter().any(|c| eval_node_json(c, doc, compat))
        }
        CompiledFilterNode::Not(inner) => !eval_node_json(inner, doc, compat),
    }
}

/// `true` when `op` may match an element of a JSON text whose raw bytes do not contain the
/// tokens of the compared value, so a raw-token miss would be a false negative: characters that
/// JSON writers escape. serde_json escapes only control characters, but the text comes from the
/// vendor: Go writes `<` as `\u003c`, Python writes `é` as `\u00e9`. (Values that can equal a
/// number, compared in parsed form, already have no plan: `is_likely_json_number_or_bool`.)
/// `{` and `[` start the text of a container, whose object keys are not indexed.
fn op_may_differ_from_json_text(op: &CompiledOp) -> bool {
    let differs = |s: &str| {
        s.bytes()
            .any(|b| b < 0x20 || b >= 0x7f || matches!(b, b'<' | b'>' | b'&' | b'\'' | b'"' | b'{' | b'['))
    };
    match op {
        CompiledOp::Eq(v) | CompiledOp::Neq(v) => differs(v),
        CompiledOp::InSet(set) => set.pruning_values.iter().any(|v| differs(v)),
        CompiledOp::Contains { needle, .. } => differs(needle),
        CompiledOp::ContainsIgnoreCase { needle_lower, .. } => differs(needle_lower),
        CompiledOp::Regex(_) => true,
        _ => false,
    }
}

/// Raw-token-only plan for a column that may hold JSON text.
fn build_json_text_token_plan(op: &CompiledOp) -> PruningPlan {
    if op_may_differ_from_json_text(op) {
        return PruningPlan::AlwaysScan;
    }
    strip_exact_values_and_trigrams(build_op_pruning_plan(op, false))
}

fn strip_exact_values_and_trigrams(plan: PruningPlan) -> PruningPlan {
    match plan {
        PruningPlan::AlwaysScan | PruningPlan::ExactValue(_) | PruningPlan::AllTrigrams(_) => {
            PruningPlan::AlwaysScan
        }
        PruningPlan::AllRawTokens(ts) => PruningPlan::AllRawTokens(ts),
        PruningPlan::And(children) => {
            let kept: Vec<PruningPlan> = children
                .into_iter()
                .map(strip_exact_values_and_trigrams)
                .filter(|p| !matches!(p, PruningPlan::AlwaysScan))
                .collect();
            if kept.is_empty() {
                PruningPlan::AlwaysScan
            } else if kept.len() == 1 {
                kept.into_iter().next().unwrap()
            } else {
                PruningPlan::And(kept)
            }
        }
        PruningPlan::Or(children) => {
            if children.is_empty() {
                return PruningPlan::AlwaysScan;
            }
            let kept: Vec<PruningPlan> = children
                .into_iter()
                .map(strip_exact_values_and_trigrams)
                .collect();
            if kept.iter().any(|p| matches!(p, PruningPlan::AlwaysScan)) {
                PruningPlan::AlwaysScan
            } else {
                PruningPlan::Or(kept)
            }
        }
    }
}

fn packfile_field_may_live_in_json_string(clean_field: &str) -> bool {
    clean_field == "unmapped"
        || clean_field.starts_with("unmapped.")
        || clean_field == "ext"
        || clean_field.starts_with("ext.")
        || CompatAdapter::is_bare_unmapped_fallback_eligible(clean_field)
        || clean_field.contains('.')
}

fn build_packfile_pruning_plan(node: &CompiledFilterNode) -> PruningPlan {
    match node {
        CompiledFilterNode::True | CompiledFilterNode::Not(_) => PruningPlan::AlwaysScan,
        CompiledFilterNode::Keyword { .. } => build_pruning_plan_with_version(node, 0),
        CompiledFilterNode::Compare { field, op } => {
            let clean_field = field.replace("[]", "");
            if is_non_string_or_transformed_field(&clean_field) {
                return PruningPlan::AlwaysScan;
            }
            if packfile_field_may_live_in_json_string(&clean_field) {
                return build_json_text_token_plan(op);
            }
            let trigram_ok = is_legacy_trigram_indexed(&clean_field);
            build_op_pruning_plan(op, trigram_ok)
        }
        CompiledFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let clean_arr = array_path.replace("[]", "");
            if array_elem_container_unsafe_for_pruning(&clean_arr) {
                return PruningPlan::AlwaysScan;
            }
            let mut plans = Vec::new();
            for (sub, op) in predicates {
                if array_elem_leaf_unsafe_for_pruning(&clean_arr, sub) {
                    continue;
                }
                let full = if sub.is_empty() {
                    clean_arr.clone()
                } else {
                    format!("{clean_arr}.{sub}")
                };
                let p = if packfile_field_may_live_in_json_string(&full) {
                    build_json_text_token_plan(op)
                } else {
                    build_op_pruning_plan(op, false)
                };
                if !matches!(p, PruningPlan::AlwaysScan) {
                    plans.push(p);
                }
            }
            if plans.is_empty() {
                PruningPlan::AlwaysScan
            } else if plans.len() == 1 {
                plans.pop().unwrap()
            } else {
                PruningPlan::And(plans)
            }
        }
        CompiledFilterNode::And(children) => {
            let plans: Vec<PruningPlan> = children
                .iter()
                .map(build_packfile_pruning_plan)
                .filter(|p| !matches!(p, PruningPlan::AlwaysScan))
                .collect();
            if plans.is_empty() {
                PruningPlan::AlwaysScan
            } else if plans.len() == 1 {
                plans.into_iter().next().unwrap()
            } else {
                PruningPlan::And(plans)
            }
        }
        CompiledFilterNode::Or(children) => {
            if children.is_empty() || children.len() > MAX_PRUNABLE_IN_SET_LEN {
                return PruningPlan::AlwaysScan;
            }
            let plans: Vec<PruningPlan> =
                children.iter().map(build_packfile_pruning_plan).collect();
            if plans.iter().any(|p| matches!(p, PruningPlan::AlwaysScan)) {
                PruningPlan::AlwaysScan
            } else {
                PruningPlan::Or(plans)
            }
        }
    }
}

fn eval_array_single_field_json(
    doc: &Value,
    arr_path: &str,
    sub_path: &str,
    op: &CompiledOp,
    compat: Option<(OcsfVersion, u32, Option<&str>)>,
) -> bool {
    let elems = extract_array_elems_owned(doc, arr_path, compat);
    if elems.is_empty() {
        // Missing / empty array materializes as "" for single-field Compare (consistent with DuckDB!)
        return op.eval_str("");
    }
    let eval_elem = |elem: &Value| {
        if sub_path.is_empty() {
            op.eval_str(&json_value_to_canonical_string(elem))
        } else {
            let vals = extract_json_leaf_strings(elem, sub_path, false);
            if vals.is_empty() {
                op.eval_str("")
            } else if matches!(op, CompiledOp::Neq(_)) {
                vals.iter().all(|v| op.eval_str(v))
            } else {
                vals.iter().any(|v| op.eval_str(v))
            }
        }
    };
    if matches!(op, CompiledOp::Neq(_)) {
        elems.iter().all(eval_elem)
    } else {
        elems.iter().any(eval_elem)
    }
}

fn json_any_leaf_matches(val: &Value, pred: &dyn Fn(&str) -> bool) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => pred(s),
        Value::Bool(b) => pred(if *b { "true" } else { "false" }),
        Value::Number(n) => pred(&n.to_string()),
        Value::Array(arr) => arr.iter().any(|e| json_any_leaf_matches(e, pred)),
        Value::Object(map) => map.values().any(|v| json_any_leaf_matches(v, pred)),
    }
}

fn eval_node_stripe(node: &CompiledFilterNode, view: &dyn StripeColumnView, row_idx: usize) -> bool {
    match node {
        CompiledFilterNode::True => true,
        CompiledFilterNode::Compare { field, op } => {
            if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                let len = view.array_len(arr_path, row_idx);
                if len == 0 {
                    return op.eval_str("");
                }
                if matches!(op, CompiledOp::Neq(_)) {
                    for elem_idx in 0..len {
                        let v = view.array_elem_value(arr_path, row_idx, elem_idx, sub_path);
                        if !op.eval_str(&v) {
                            return false;
                        }
                    }
                    return true;
                }
                for elem_idx in 0..len {
                    let v = view.array_elem_value(arr_path, row_idx, elem_idx, sub_path);
                    if op.eval_str(&v) {
                        return true;
                    }
                }
                return false;
            }
            if let Some(matched) = view.eval_array_leaf_compare(field, row_idx, op) {
                return matched;
            }
            let val = view.scalar_value_cow(field, row_idx);
            op.eval_str(&val)
        }
        CompiledFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let len = view.array_len(array_path, row_idx);
            for elem_idx in 0..len {
                let all_match = predicates.iter().all(|(sub, op)| {
                    let v = view.array_elem_value(array_path, row_idx, elem_idx, sub);
                    op.eval_str(&v)
                });
                if all_match {
                    return true;
                }
            }
            false
        }
        CompiledFilterNode::Keyword {
            needle_lower,
            ac,
            glob_re,
        } => {
            if needle_lower.is_empty() {
                return true;
            }
            view.row_matches_keyword(row_idx, &|s| {
                if let Some(re) = glob_re {
                    re.is_match(s)
                } else {
                    match ac {
                        Some(a) if s.is_ascii() => a.is_match(s),
                        _ => s.to_lowercase().contains(needle_lower.as_str()),
                    }
                }
            })
        }
        CompiledFilterNode::And(children) => {
            children.iter().all(|c| eval_node_stripe(c, view, row_idx))
        }
        CompiledFilterNode::Or(children) => {
            children.iter().any(|c| eval_node_stripe(c, view, row_idx))
        }
        CompiledFilterNode::Not(inner) => !eval_node_stripe(inner, view, row_idx),
    }
}

/// Split `"enrichments[].provider"` into `Some(("enrichments", "provider"))` or `"tags[]"` into
/// `Some(("tags", ""))`.
pub fn split_array_bracket_path(field: &str) -> Option<(&str, &str)> {
    let idx = field.find("[]")?;
    let arr = &field[..idx];
    let rest = &field[idx + 2..];
    let sub = rest.strip_prefix('.').unwrap_or(rest);
    Some((arr, sub))
}

fn collect_scalar_fields(expr: &FilterExpr, out: &mut BTreeSet<String>) {
    match expr {
        FilterExpr::Compare { field, .. } | FilterExpr::InSet { field, .. } => {
            if split_array_bracket_path(field).is_none() {
                out.insert(field.clone());
            }
        }
        FilterExpr::And(cs) | FilterExpr::Or(cs) => {
            for c in cs {
                collect_scalar_fields(c, out);
            }
        }
        FilterExpr::Not(inner) => collect_scalar_fields(inner, out),
        FilterExpr::ArrayElemMatch { .. } | FilterExpr::Keyword(_) | FilterExpr::True => {}
    }
}

fn collect_array_paths(expr: &FilterExpr, out: &mut BTreeSet<String>) {
    match expr {
        FilterExpr::Compare { field, .. } | FilterExpr::InSet { field, .. } => {
            if let Some((arr, _)) = split_array_bracket_path(field) {
                out.insert(arr.to_string());
            }
        }
        FilterExpr::ArrayElemMatch { array_path, .. } => {
            out.insert(array_path.clone());
        }
        FilterExpr::And(cs) | FilterExpr::Or(cs) => {
            for c in cs {
                collect_array_paths(c, out);
            }
        }
        FilterExpr::Not(inner) => collect_array_paths(inner, out),
        FilterExpr::Keyword(_) | FilterExpr::True => {}
    }
}

fn collect_array_columns(
    expr: &FilterExpr,
    out: &mut std::collections::BTreeMap<String, BTreeSet<String>>,
) {
    match expr {
        FilterExpr::Compare { field, .. } | FilterExpr::InSet { field, .. } => {
            if let Some((arr, sub)) = split_array_bracket_path(field) {
                out.entry(arr.to_string())
                    .or_default()
                    .insert(sub.to_string());
            }
        }
        FilterExpr::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let set = out.entry(array_path.clone()).or_default();
            for (sub, _, _) in predicates {
                set.insert(sub.clone());
            }
        }
        FilterExpr::And(cs) | FilterExpr::Or(cs) => {
            for c in cs {
                collect_array_columns(c, out);
            }
        }
        FilterExpr::Not(inner) => collect_array_columns(inner, out),
        FilterExpr::Keyword(_) | FilterExpr::True => {}
    }
}

fn has_keyword(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Keyword(_) => true,
        FilterExpr::And(cs) | FilterExpr::Or(cs) => cs.iter().any(has_keyword),
        FilterExpr::Not(inner) => has_keyword(inner),
        _ => false,
    }
}

/// Convenience in-memory columnar stripe view for unit tests & hybrid execution.
#[derive(Debug, Default)]
pub struct InMemoryStripeView {
    pub scalars: std::collections::HashMap<String, Vec<String>>,
    /// `array_path -> row_idx -> Vec<BTreeMap<sub_field, String>>`
    pub arrays: std::collections::HashMap<String, Vec<Vec<std::collections::BTreeMap<String, String>>>>,
    pub all_text_rows: Vec<Vec<String>>,
}

impl StripeColumnView for InMemoryStripeView {
    fn scalar_value(&self, field: &str, row_idx: usize) -> String {
        self.scalars
            .get(field)
            .and_then(|col| col.get(row_idx))
            .cloned()
            .unwrap_or_default()
    }

    fn array_len(&self, array_path: &str, row_idx: usize) -> usize {
        self.arrays
            .get(array_path)
            .and_then(|rows| rows.get(row_idx))
            .map(|v| v.len())
            .unwrap_or(0)
    }

    fn array_elem_value(
        &self,
        array_path: &str,
        row_idx: usize,
        elem_idx: usize,
        sub_field: &str,
    ) -> String {
        self.arrays
            .get(array_path)
            .and_then(|rows| rows.get(row_idx))
            .and_then(|elems| elems.get(elem_idx))
            .and_then(|map| map.get(sub_field))
            .cloned()
            .unwrap_or_default()
    }

    fn row_matches_keyword(&self, row_idx: usize, predicate: &dyn Fn(&str) -> bool) -> bool {
        if let Some(fields) = self.all_text_rows.get(row_idx) {
            if fields.iter().any(|s| predicate(s)) {
                return true;
            }
        }
        for col in self.scalars.values() {
            if let Some(s) = col.get(row_idx) {
                if predicate(s) {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn test_missing_field_empty_string_semantics() {
        let doc = json!({
            "process": { "name": "powershell.exe" },
            "device": { "hostname": null }
        });

        // Missing field materializes as "" -> NOT and != have 0 NULL surprises!
        let f_neq = CompiledFilter::compile(&FilterExpr::Compare {
            field: "actor.user.name".into(),
            op: CmpOp::Neq,
            value: "SYSTEM".into(),
        })
        .unwrap();
        assert!(f_neq.eval_json(&doc));

        let f_not_eq = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Compare {
            field: "actor.user.name".into(),
            op: CmpOp::Eq,
            value: "SYSTEM".into(),
        })))
        .unwrap();
        assert!(f_not_eq.eval_json(&doc));
        assert_eq!(f_neq.eval_json(&doc), f_not_eq.eval_json(&doc));

        // Explicit JSON null also materializes as ""
        let f_empty = CompiledFilter::compile(&FilterExpr::Compare {
            field: "device.hostname".into(),
            op: CmpOp::Eq,
            value: "".into(),
        })
        .unwrap();
        assert!(f_empty.eval_json(&doc));

        // Numeric ordering on missing field is FALSE (matching DuckDB COALESCE(TRY_CAST, FALSE))
        let f_lt = CompiledFilter::compile(&FilterExpr::Compare {
            field: "traffic.bytes_out".into(),
            op: CmpOp::Lt,
            value: "100".into(),
        })
        .unwrap();
        assert!(!f_lt.eval_json(&doc));
    }

    #[test]
    fn test_array_elem_match_zero_cross_element_false_positives() {
        let doc = json!({
            "enrichments": [
                { "name": "geo", "value": "RU" },
                { "name": "ioc", "provider": "misp", "value": "cobalt" }
            ]
        });

        // Cross-element combination MUST return false!
        let cross = CompiledFilter::compile(&FilterExpr::ArrayElemMatch {
            array_path: "enrichments".into(),
            predicates: vec![
                ("name".into(), CmpOp::Eq, "geo".into()),
                ("provider".into(), CmpOp::Eq, "misp".into()),
            ],
        })
        .unwrap();
        assert!(!cross.eval_json(&doc));

        // Same-element combination MUST return true!
        let same = CompiledFilter::compile(&FilterExpr::ArrayElemMatch {
            array_path: "enrichments".into(),
            predicates: vec![
                ("name".into(), CmpOp::Eq, "ioc".into()),
                ("provider".into(), CmpOp::Eq, "misp".into()),
            ],
        })
        .unwrap();
        assert!(same.eval_json(&doc));

        // Missing optional field `provider` on element 0 materializes as ""!
        let missing_sub = CompiledFilter::compile(&FilterExpr::ArrayElemMatch {
            array_path: "enrichments".into(),
            predicates: vec![
                ("name".into(), CmpOp::Eq, "geo".into()),
                ("provider".into(), CmpOp::Eq, "".into()),
            ],
        })
        .unwrap();
        assert!(missing_sub.eval_json(&doc));

        // Verify identical result on vectorized stripe view!
        let mut view = InMemoryStripeView::default();
        let mut e0 = BTreeMap::new();
        e0.insert("name".into(), "geo".into());
        e0.insert("value".into(), "RU".into());
        let mut e1 = BTreeMap::new();
        e1.insert("name".into(), "ioc".into());
        e1.insert("provider".into(), "misp".into());
        e1.insert("value".into(), "cobalt".into());
        view.arrays.insert("enrichments".into(), vec![vec![e0, e1]]);

        assert!(cross.eval_stripe(&view, 1, None).is_empty());
        assert_eq!(same.eval_stripe(&view, 1, None), vec![0]);
        assert_eq!(missing_sub.eval_stripe(&view, 1, None), vec![0]);
    }

    #[test]
    fn test_regex_hir_literal_extraction_and_trigram_pruning() {
        let h4 = CompiledFilter::compile(&FilterExpr::Compare {
            field: "process.cmd_line".into(),
            op: CmpOp::RegexIgnoreCase,
            value: r".*ExecutionPolicy\s+Bypass.*".into(),
        })
        .unwrap();

        let mut tris = BTreeSet::new();
        h4.pruning.collect_trigrams(&mut tris);
        assert!(tris.contains(b"exe"));
        assert!(tris.contains(b"byp"));
        assert!(tris.contains(b"ass"));

        // Stripe containing "powershell.exe -ExecutionPolicy Bypass -File a.ps1" MUST NOT prune!
        let matching_stripe_tris: BTreeSet<[u8; 3]> =
            extract_trigrams("powershell.exe -ExecutionPolicy Bypass -File a.ps1")
                .into_iter()
                .collect();
        assert!(h4.may_match_stripe(|_| true, |g| matching_stripe_tris.contains(g)));

        // Stripe containing only benign "ls -la /tmp" MUST be pruned!
        let benign_tris: BTreeSet<[u8; 3]> = extract_trigrams("ls -la /tmp").into_iter().collect();
        assert!(!h4.may_match_stripe(|_| true, |g| benign_tris.contains(g)));

        // Alternation regex: (powershell|pwsh).*encoded
        let alt_re = CompiledFilter::compile(&FilterExpr::Compare {
            field: "process.command_line".into(),
            op: CmpOp::RegexIgnoreCase,
            value: r"(powershell|pwsh).*-enc".into(),
        })
        .unwrap();
        let pwsh_tris: BTreeSet<[u8; 3]> = extract_trigrams("pwsh -enc AAAA").into_iter().collect();
        assert!(alt_re.may_match_stripe(|_| true, |g| pwsh_tris.contains(g)));
        assert!(!alt_re.may_match_stripe(|_| true, |g| benign_tris.contains(g)));
    }

    #[test]
    fn test_sha256_token_never_dropped() {
        let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let f = CompiledFilter::compile(&FilterExpr::Compare {
            field: "file.hash".into(),
            op: CmpOp::Eq,
            value: sha.into(),
        })
        .unwrap();
        let mut toks = BTreeSet::new();
        f.pruning.collect_tokens(&mut toks);
        assert!(toks.contains(sha));
        let mut vals = BTreeSet::new();
        f.pruning.collect_exact_values(&mut vals);
        assert!(vals.contains(sha));
        assert_eq!(sha.len(), 64);

        // P0 #3: Bare substring keywords ("powersh", "198.51.10") & non-indexed system cols
        // (`_id`, `id`, `ocsf_version`, `_ocsf_version`) MUST never false-negative prune!
        let kw_sub = CompiledFilter::compile(&FilterExpr::Keyword("powersh".into())).unwrap();
        assert!(matches!(kw_sub.pruning, PruningPlan::AlwaysScan));

        let kw_ip_prefix =
            CompiledFilter::compile(&FilterExpr::Keyword("198.51.10".into())).unwrap();
        let mut ip_toks = BTreeSet::new();
        kw_ip_prefix.pruning.collect_tokens(&mut ip_toks);
        assert_eq!(ip_toks, BTreeSet::from(["51".to_string()]));
        assert!(!ip_toks.contains("10"));
        assert!(!ip_toks.contains("198"));

        for sys_col in ["_id", "id", "ocsf_version", "_ocsf_version"] {
            let sf = CompiledFilter::compile(&FilterExpr::Compare {
                field: sys_col.into(),
                op: CmpOp::Eq,
                value: "1.9.0".into(),
            })
            .unwrap();
            assert!(
                matches!(sf.pruning, PruningPlan::AlwaysScan),
                "system col `{sys_col}` must not prune against string payload BinaryFuse8"
            );
        }
    }

    #[test]
    fn test_w9_3_in_list_10k_hashset_lowering_and_enum_normalization() {
        // 1. 10,000-branch OR of Eq on the same field lowers into ONE O(1) HashSet (`InSet`)
        //    with `PruningPlan::AlwaysScan` (never 10k wasted BinaryFuse8 probes!).
        let branches: Vec<FilterExpr> = (0..10_000)
            .map(|i| FilterExpr::Compare {
                field: "src_endpoint.ip".to_string(),
                op: CmpOp::Eq,
                value: format!("10.{}.{}.{}", (i / 65536) % 256, (i / 256) % 256, i % 256),
            })
            .collect();
        let compiled = CompiledFilter::compile(&FilterExpr::Or(branches)).unwrap();
        assert!(
            matches!(compiled.pruning, PruningPlan::AlwaysScan),
            "large 10k InSet MUST degrade pruning plan to AlwaysScan"
        );
        match &compiled.root {
            CompiledFilterNode::Compare {
                field,
                op: CompiledOp::InSet(set),
            } => {
                assert_eq!(field, "src_endpoint.ip");
                assert_eq!(set.len(), 10_000);
            }
            other => panic!("expected single collapsed CompiledOp::InSet, got {other:?}"),
        }

        let mut stripe = InMemoryStripeView::default();
        let mut ips = Vec::with_capacity(500);
        for i in 0..500 {
            if i % 50 == 0 {
                ips.push(format!("10.0.{}.{}", (i * 17) / 256, (i * 17) % 256));
            } else {
                ips.push(format!("192.168.1.{}", i % 250));
            }
        }
        stripe.scalars.insert("src_endpoint.ip".into(), ips);
        let hits = compiled.eval_stripe(&stripe, 500, None);
        assert_eq!(hits.len(), 10);
        assert_eq!(hits[0], 0);
        assert_eq!(hits[9], 450);

        // 2. Enum string normalization wired directly into `CompiledFilter` for both JSON & stripe!
        let enum_expr = FilterExpr::And(vec![
            FilterExpr::Compare {
                field: "status_id".into(),
                op: CmpOp::Eq,
                value: "Success".into(),
            },
            FilterExpr::Compare {
                field: "disposition_id".into(),
                op: CmpOp::Eq,
                value: "Blocked".into(),
            },
        ]);
        let enum_f = CompiledFilter::compile(&enum_expr).unwrap();
        let ok_doc = json!({ "status_id": 1, "disposition_id": 2 });
        let bad_doc = json!({ "status_id": 2, "disposition_id": 2 });
        assert!(enum_f.eval_json(&ok_doc));
        assert!(!enum_f.eval_json(&bad_doc));

        let mut estripe = InMemoryStripeView::default();
        estripe
            .scalars
            .insert("status_id".into(), vec!["1".into(), "2".into()]);
        estripe
            .scalars
            .insert("disposition_id".into(), vec!["2".into(), "2".into()]);
        assert_eq!(enum_f.eval_stripe(&estripe, 2, None), vec![0]);
    }

    #[test]
    fn carbon03_binary_fuse_pruning_soundness_numeric_and_unicode() {
        // 1. >20-char numeric Eq literal must AlwaysScan (unindexed JSON number 1e20).
        let big_num = CompiledFilter::compile(&FilterExpr::Compare {
            field: "unmapped.val".into(),
            op: CmpOp::Eq,
            value: "100000000000000000000".into(),
        })
        .unwrap();
        assert!(matches!(big_num.pruning, PruningPlan::AlwaysScan));

        // 2. Non-ASCII Eq literal ("CAFÉ") must AlwaysScan so "café" is never false-negative pruned.
        let non_ascii = CompiledFilter::compile(&FilterExpr::Compare {
            field: "user.name".into(),
            op: CmpOp::Eq,
            value: "CAFÉ".into(),
        })
        .unwrap();
        assert!(matches!(non_ascii.pruning, PruningPlan::AlwaysScan));

        // 3. Contains on JSON-number substring ("-42.") must AlwaysScan, while IPv4 ("10.0.0.1")
        // still retains pruning.
        let num_contains = CompiledFilter::compile(&FilterExpr::Compare {
            field: "unmapped.delta".into(),
            op: CmpOp::Contains,
            value: "-42.".into(),
        })
        .unwrap();
        assert!(matches!(num_contains.pruning, PruningPlan::AlwaysScan));

        let ip_contains = CompiledFilter::compile(&FilterExpr::Compare {
            field: "src_endpoint.ip".into(),
            op: CmpOp::Contains,
            value: "10.0.0.1".into(),
        })
        .unwrap();
        assert!(!matches!(ip_contains.pruning, PruningPlan::AlwaysScan));

        // 4. Unicode case-fold partner `\u{017f}` (`ſ`) indexed into StripeFilters matches `(?i)script`.
        let payload = json!({ "process": { "cmd_line": "\u{017f}cript.ps1" } });
        let rec = crate::types::OcsfRecord {
            id: [0u8; 16],
            event_time_ms: 1_700_000_000_000,
            ingest_time_ms: 1_700_000_000_000,
            class_uid: 1007,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "edr".to_string(),
            wire_bytes: 64,
            payload,
            matched_rule_ids: Vec::new(),
        };
        let sf = crate::storage::filter::StripeFilters::build_from_records(&[&rec]);
        let re_f = CompiledFilter::compile(&FilterExpr::Compare {
            field: "process.cmd_line".into(),
            op: CmpOp::RegexIgnoreCase,
            value: "script".into(),
        })
        .unwrap();
        assert!(
            re_f.may_match_stripe(
                |t| sf
                    .raw_token_filter
                    .contains_hash(crate::storage::filter::hash_token(t)),
                |g| sf
                    .trigram_filter
                    .contains_hash(crate::storage::filter::hash_trigram(*g)),
            ),
            "Unicode long-s stripe must not be false-negative pruned by (?i)script"
        );
    }

    fn f081_regex(i: usize, op: CmpOp) -> FilterExpr {
        FilterExpr::Compare {
            field: format!("f{i}"),
            op,
            value: format!("evil{i}.*x{{1,100}}"),
        }
    }

    #[test]
    fn f081_aggregate_regex_count_is_capped_per_filter() {
        let ok = FilterExpr::Or((0..MAX_REGEXES_PER_FILTER).map(|i| f081_regex(i, CmpOp::Regex)).collect());
        assert!(CompiledFilter::compile(&ok).is_ok());

        // Thousands of regex terms (nested and mixed case-sensitivity) fail fast, before compiling them.
        let many = FilterExpr::And(vec![
            FilterExpr::Not(Box::new(FilterExpr::Or(
                (0..2_000).map(|i| f081_regex(i, CmpOp::RegexIgnoreCase)).collect(),
            ))),
            f081_regex(9_999, CmpOp::Regex),
        ]);
        let t = std::time::Instant::now();
        let err = CompiledFilter::compile(&many).unwrap_err().to_string();
        assert!(err.contains("regular expressions"), "{err}");
        assert!(t.elapsed() < std::time::Duration::from_millis(500), "{:?}", t.elapsed());

        let over =
            FilterExpr::Or((0..=MAX_REGEXES_PER_FILTER).map(|i| f081_regex(i, CmpOp::Regex)).collect());
        assert!(CompiledFilter::compile(&over).is_err());
    }

    #[test]
    fn f081_array_element_regexes_count_toward_the_cap() {
        let preds: Vec<(String, CmpOp, String)> = (0..=MAX_REGEXES_PER_FILTER)
            .map(|i| (format!("s{i}"), CmpOp::Regex, format!("a{i}b")))
            .collect();
        let expr = FilterExpr::ArrayElemMatch { array_path: "observables".into(), predicates: preds };
        let err = CompiledFilter::compile(&expr).unwrap_err().to_string();
        assert!(err.contains("regular expressions"), "{err}");
        // Non-regex predicates are not charged.
        let eqs = FilterExpr::Or(
            (0..500)
                .map(|i| FilterExpr::Compare { field: "a".into(), op: CmpOp::Contains, value: format!("v{i}") })
                .collect(),
        );
        assert!(CompiledFilter::compile(&eqs).is_ok());
    }

    #[test]
    fn f081_total_regex_pattern_bytes_are_capped() {
        // Each pattern is under the per-pattern cap, but together they exceed the filter total.
        let n = MAX_REGEX_TOTAL_PATTERN_BYTES / (MAX_REGEX_PATTERN_BYTES - 1) + 1;
        let expr = FilterExpr::Or(
            (0..n)
                .map(|i| FilterExpr::Compare {
                    field: format!("f{i}"),
                    op: CmpOp::Regex,
                    value: "a".repeat(MAX_REGEX_PATTERN_BYTES - 1),
                })
                .collect(),
        );
        let err = CompiledFilter::compile(&expr).unwrap_err().to_string();
        assert!(err.contains("total more than"), "{err}");
    }

    fn make_zone_stripe(cols: Vec<(&str, ColumnChunkMeta)>) -> StripeDirectory {
        let mut columns = BTreeMap::new();
        for (k, v) in cols {
            columns.insert(k.to_string(), v);
        }
        StripeDirectory {
            stripe_idx: 0,
            row_start: 0,
            row_count: 100,
            min_event_time_ms: 1_700_000_000_000,
            max_event_time_ms: 1_700_000_100_000,
            source_type_ids: vec![1],
            data_offset: 0,
            data_len: 0,
            compact_offset: 0,
            compact_len: 0,
            zstd_dict_offset: 0,
            zstd_dict_len: 0,
            zstd_dict_uncomp_len: 0,
            mini_blocks: Vec::new(),
            super_blocks: Vec::new(),
            id_ranges: Vec::new(),
            id_filter_bytes: Vec::new(),
            columns,
            arrays: BTreeMap::new(),
            filter_offset: 0,
            filter_len: 0,
            xxh3_64: None,
            filter_xxh3_64: None,
        }
    }

    fn make_col_meta(
        codec: ColumnCodec,
        dtype: ColumnDtype,
        min_u64: Option<u64>,
        max_u64: Option<u64>,
        small_int_mask: Option<u64>,
        null_count: Option<u32>,
    ) -> ColumnChunkMeta {
        ColumnChunkMeta {
            codec,
            dtype,
            offset: 0,
            len: 10,
            uncompressed_len: 10,
            has_msg_eq_raw: false,
            has_uid_eq_id: false,
            has_time_eq_event_time: false,
            is_polymorphic: false,
            mini_chunks: Vec::new(),
            fsst_sym_table: Vec::new(),
            col_zstd_dict: Vec::new(),
            is_super_chunked: false,
            xxh3_64: None,
            min_u64,
            max_u64,
            small_int_mask,
            null_count,
            ref_columns: Vec::new(),
        }
    }

    #[test]
    fn rc17_zone_map_pruning_and_null_absent_legacy_neq_not_soundness() {
        use crate::storage::writer::encode_i64_ordered;

        let ip_lo = u32::from(Ipv4Addr::new(10, 0, 1, 1)) as u64;
        let ip_hi = u32::from(Ipv4Addr::new(10, 0, 1, 250)) as u64;

        let s_dir = make_zone_stripe(vec![
            // status_id in {1, 5} (all non-null): small_int_mask has a gap at 2, 3, 4!
            (
                "status_id",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(1)),
                    Some(encode_i64_ordered(5)),
                    Some((1u64 << 1) | (1u64 << 5)),
                    Some(0),
                ),
            ),
            // Constant all-non-null enum: activity_id == 1 on every row.
            (
                "activity_id",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(1)),
                    Some(encode_i64_ordered(1)),
                    Some(1u64 << 1),
                    Some(0),
                ),
            ),
            // Partial-null enum: severity_id == 1 on 50 rows, null on 50 rows.
            (
                "severity_id",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(1)),
                    Some(encode_i64_ordered(1)),
                    Some(1u64 << 1),
                    Some(50),
                ),
            ),
            // Negative i64 range [-500, -10], no small_int_mask.
            (
                "unmapped.delta",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(-500)),
                    Some(encode_i64_ordered(-10)),
                    None,
                    Some(0),
                ),
            ),
            // UInt64 bytes_out in [100, 40000].
            (
                "traffic.bytes_out",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::UInt64,
                    Some(100),
                    Some(40_000),
                    None,
                    Some(0),
                ),
            ),
            // Port in [80, 443] stored as OCSF 1.x `dst_endpoint.port`.
            (
                "dst_endpoint.port",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::UInt64,
                    Some(80),
                    Some(443),
                    None,
                    Some(0),
                ),
            ),
            // IPv4 column in 10.0.1.1..=10.0.1.250 (all non-null).
            (
                "src_endpoint.ip",
                make_col_meta(
                    ColumnCodec::Ipv4Zstd,
                    ColumnDtype::String,
                    Some(ip_lo),
                    Some(ip_hi),
                    None,
                    Some(0),
                ),
            ),
            // Bool column: all false, all non-null.
            (
                "is_alert",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Bool,
                    Some(0),
                    Some(0),
                    Some(1),
                    Some(0),
                ),
            ),
            // Legacy column with None zone-map metadata.
            (
                "legacy_port",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::UInt64,
                    None,
                    None,
                    None,
                    None,
                ),
            ),
        ]);

        let check = |expr: FilterExpr| -> bool {
            let cf = CompiledFilter::compile(&expr).unwrap();
            stripe_column_zone_map_may_match(&s_dir, &cf)
        };

        // 1. Exact bitset gap pruning via small_int_mask: {1, 5} prunes 2, 3, 4 even though 1 <= 3 <= 5!
        assert!(!check(FilterExpr::Compare { field: "status_id".into(), op: CmpOp::Eq, value: "2".into() }));
        assert!(!check(FilterExpr::Compare { field: "status_id".into(), op: CmpOp::Eq, value: "3".into() }));
        assert!(!check(FilterExpr::Compare { field: "status_id".into(), op: CmpOp::Eq, value: "Failure".into() }));
        assert!(check(FilterExpr::Compare { field: "status_id".into(), op: CmpOp::Eq, value: "1".into() }));
        assert!(check(FilterExpr::Compare { field: "status_id".into(), op: CmpOp::Eq, value: "5".into() }));
        assert!(!check(FilterExpr::InSet { field: "status_id".into(), values: Arc::new(vec!["2".into(), "3".into(), "4".into()]) }));
        assert!(check(FilterExpr::InSet { field: "status_id".into(), values: Arc::new(vec!["2".into(), "5".into()]) }));

        // 2. All-non-null constant vs partial-null Neq / Eq("") / Not soundness!
        assert!(!check(FilterExpr::Compare { field: "activity_id".into(), op: CmpOp::Neq, value: "1".into() }));
        assert!(!check(FilterExpr::Compare { field: "activity_id".into(), op: CmpOp::Eq, value: "".into() }));
        assert!(check(FilterExpr::Compare { field: "activity_id".into(), op: CmpOp::Neq, value: "2".into() }));
        // Partial nulls (`severity_id` has 50 nulls -> `""`): Neq(1) and Eq("") MUST NOT prune!
        assert!(check(FilterExpr::Compare { field: "severity_id".into(), op: CmpOp::Neq, value: "1".into() }));
        assert!(check(FilterExpr::Compare { field: "severity_id".into(), op: CmpOp::Eq, value: "".into() }));
        // Yet `severity_id = 2` CAN prune because neither `1` nor `""` equals `2`!
        assert!(!check(FilterExpr::Compare { field: "severity_id".into(), op: CmpOp::Eq, value: "2".into() }));
        // `Not(...)` MUST NEVER false-negative prune!
        assert!(check(FilterExpr::Not(Box::new(FilterExpr::Compare {
            field: "status_id".into(),
            op: CmpOp::Eq,
            value: "1".into(),
        }))));

        // 3. Negative i64 ranges.
        assert!(!check(FilterExpr::Compare { field: "unmapped.delta".into(), op: CmpOp::Gte, value: "0".into() }));
        assert!(!check(FilterExpr::Compare { field: "unmapped.delta".into(), op: CmpOp::Lt, value: "-500".into() }));
        assert!(check(FilterExpr::Compare { field: "unmapped.delta".into(), op: CmpOp::Lte, value: "-500".into() }));
        assert!(check(FilterExpr::Compare { field: "unmapped.delta".into(), op: CmpOp::Eq, value: "-50".into() }));
        assert!(!check(FilterExpr::Compare { field: "unmapped.delta".into(), op: CmpOp::Eq, value: "-9".into() }));

        // 4. UInt64 ranges & OCSF 1.x <-> 2.0 rename partner (`network.dst.port` -> `dst_endpoint.port`).
        assert!(!check(FilterExpr::Compare { field: "traffic.bytes_out".into(), op: CmpOp::Gt, value: "45000".into() }));
        assert!(check(FilterExpr::Compare { field: "traffic.bytes_out".into(), op: CmpOp::Gte, value: "40000".into() }));
        assert!(!check(FilterExpr::Compare { field: "network.dst.port".into(), op: CmpOp::Eq, value: "445".into() }));
        assert!(check(FilterExpr::Compare { field: "network.dst.port".into(), op: CmpOp::Eq, value: "443".into() }));

        // 5. IPv4 exact, CIDR, InSet, Neq CIDR, and lexicographic Gt safety!
        assert!(check(FilterExpr::Compare { field: "src_endpoint.ip".into(), op: CmpOp::Eq, value: "10.0.1.42".into() }));
        assert!(!check(FilterExpr::Compare { field: "src_endpoint.ip".into(), op: CmpOp::Eq, value: "192.168.1.1".into() }));
        assert!(check(FilterExpr::Compare { field: "src_endpoint.ip".into(), op: CmpOp::Eq, value: "10.0.0.0/8".into() }));
        assert!(!check(FilterExpr::Compare { field: "src_endpoint.ip".into(), op: CmpOp::Eq, value: "172.16.0.0/12".into() }));
        // `Neq` on CIDR conservatively returns `true` so raw `CompiledFilter` string semantics never FN.
        assert!(check(FilterExpr::Compare { field: "src_endpoint.ip".into(), op: CmpOp::Neq, value: "10.0.0.0/8".into() }));
        assert!(!check(FilterExpr::InSet {
            field: "src_endpoint.ip".into(),
            values: Arc::new(vec!["192.168.0.0/16".into(), "8.8.8.8".into()]),
        }));
        assert!(check(FilterExpr::InSet {
            field: "src_endpoint.ip".into(),
            values: Arc::new(vec!["192.168.0.0/16".into(), "10.0.1.0/24".into()]),
        }));
        // Lexicographic `Gt` on IPv4 must conservatively return `true` (0% FN).
        assert!(check(FilterExpr::Compare { field: "src_endpoint.ip".into(), op: CmpOp::Gt, value: "10.0.2.0".into() }));
        // Explicit numeric range helper prunes cleanly.
        assert!(!ipv4_range_zone_may_match(
            &s_dir.columns["src_endpoint.ip"],
            u32::from(Ipv4Addr::new(10, 0, 2, 0)),
            u32::from(Ipv4Addr::new(10, 0, 2, 255)),
        ));
        assert!(ipv4_range_zone_may_match(
            &s_dir.columns["src_endpoint.ip"],
            u32::from(Ipv4Addr::new(10, 0, 1, 100)),
            u32::from(Ipv4Addr::new(10, 0, 2, 255)),
        ));

        // 6. Bool zone map.
        assert!(!check(FilterExpr::Compare { field: "is_alert".into(), op: CmpOp::Eq, value: "true".into() }));
        assert!(check(FilterExpr::Compare { field: "is_alert".into(), op: CmpOp::Eq, value: "false".into() }));
        assert!(!check(FilterExpr::Compare { field: "is_alert".into(), op: CmpOp::Neq, value: "false".into() }));

        // 7. Absent column and legacy None metadata NEVER false-negative!
        for expr in [
            FilterExpr::Compare { field: "missing_col".into(), op: CmpOp::Eq, value: "2".into() },
            FilterExpr::Compare { field: "missing_col".into(), op: CmpOp::Neq, value: "2".into() },
            FilterExpr::Compare { field: "missing_col".into(), op: CmpOp::Eq, value: "".into() },
            FilterExpr::Compare { field: "legacy_port".into(), op: CmpOp::Eq, value: "445".into() },
            FilterExpr::Compare { field: "legacy_port".into(), op: CmpOp::Gt, value: "99999".into() },
        ] {
            assert!(check(expr.clone()), "absent/legacy metadata must never prune: {expr:?}");
        }

        // 8. And / Or composition.
        assert!(!check(FilterExpr::And(vec![
            FilterExpr::Compare { field: "status_id".into(), op: CmpOp::Eq, value: "1".into() },
            FilterExpr::Compare { field: "dst_endpoint.port".into(), op: CmpOp::Eq, value: "445".into() },
        ])));
        assert!(check(FilterExpr::Or(vec![
            FilterExpr::Compare { field: "dst_endpoint.port".into(), op: CmpOp::Eq, value: "445".into() },
            FilterExpr::Compare { field: "status_id".into(), op: CmpOp::Eq, value: "1".into() },
        ])));
        assert!(!check(FilterExpr::Or(vec![
            FilterExpr::Compare { field: "dst_endpoint.port".into(), op: CmpOp::Eq, value: "445".into() },
            FilterExpr::Compare { field: "status_id".into(), op: CmpOp::Eq, value: "2".into() },
        ])));
    }

    #[test]
    fn rc17_t1_4_version_aware_trigram_pruning_and_anchored_prefix_regex() {
        let mk_rec = |payload: Value| crate::types::OcsfRecord {
            id: [0u8; 16],
            event_time_ms: 1_700_000_000_000,
            ingest_time_ms: 1_700_000_000_000,
            class_uid: 4002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "apache_access".into(),
            wire_bytes: 128,
            payload,
            matched_rule_ids: Vec::new(),
        };

        let matching_rec = mk_rec(json!({
            "http_request": {
                "url": { "path": "/administrator/panel" },
                "user_agent": "EvilScanner/1.0"
            },
            "dst_endpoint": { "hostname": "c2-server.evil.test" },
            "raw_data": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        }));
        let benign_rec = mk_rec(json!({
            "http_request": {
                "url": { "path": "/healthz" },
                "user_agent": "curl/8.4.0"
            },
            "dst_endpoint": { "hostname": "api.internal.local" },
            "raw_data": "GET /healthz HTTP/1.1 200 OK"
        }));

        // Real v2 filters (all string leaves trigram-indexed).
        let sf_match_v2 = StripeFilters::build_from_records(&[&matching_rec]);
        let sf_benign_v2 = StripeFilters::build_from_records(&[&benign_rec]);

        // Simulated legacy v0 filters: trigram_filter is EMPTY (none of the 13 legacy paths exist
        // on `matching_rec`!), while raw_token_filter still has all raw tokens.
        let sf_match_legacy = StripeFilters {
            raw_token_filter: sf_match_v2.raw_token_filter.clone(),
            trigram_filter: crate::storage::filter::FuseFilter::Empty,
        };

        // 1. Bare `Keyword("CurrentVersion")`: prunes benign on v2, NEVER false-negatives on legacy v0!
        let kw_cv = CompiledFilter::compile(&FilterExpr::Keyword("CurrentVersion".into())).unwrap();
        assert!(matches!(kw_cv.pruning, PruningPlan::AlwaysScan));
        assert!(!matches!(kw_cv.pruning_v2, PruningPlan::AlwaysScan));
        assert!(eval_stripe_pruning_with_version(&kw_cv, &sf_match_v2, 2));
        assert!(!eval_stripe_pruning_with_version(&kw_cv, &sf_benign_v2, 2));
        assert!(
            eval_stripe_pruning_with_version(&kw_cv, &sf_match_legacy, 0),
            "legacy v0 segment MUST NOT false-negative on Keyword(\"CurrentVersion\")"
        );

        // 2. `http_request.url.path=/admin*` -> `RegexIgnoreCase("(?i)^/admin.*$")`:
        //    - Prunes benign on v2 via AllTrigrams.
        //    - Matches `/administrator/panel` on BOTH v0 AND v2 (0% FN — must NOT require whole token "admin"!).
        //    - Never false-negatives on legacy v0 segment!
        let url_admin_glob = CompiledFilter::compile(&FilterExpr::Compare {
            field: "http_request.url.path".into(),
            op: CmpOp::RegexIgnoreCase,
            value: "(?i)^/admin.*$".into(),
        })
        .unwrap();
        assert!(url_admin_glob.eval_json(&matching_rec.payload));
        assert!(eval_stripe_pruning_with_version(&url_admin_glob, &sf_match_v2, 2));
        assert!(!eval_stripe_pruning_with_version(&url_admin_glob, &sf_benign_v2, 2));
        assert!(
            eval_stripe_pruning_with_version(&url_admin_glob, &sf_match_legacy, 0),
            "legacy v0 segment with `/administrator/panel` must NEVER be pruned by `(?i)^/admin.*$`"
        );

        // 3. Extended hunt paths (`user_agent`, `dst_endpoint.hostname`): prune on v2, safe on legacy v0.
        for (field, needle) in [
            ("http_request.user_agent", "EvilScan"),
            ("dst_endpoint.hostname", "c2-server"),
        ] {
            let cf = CompiledFilter::compile(&FilterExpr::Compare {
                field: field.into(),
                op: CmpOp::ContainsIgnoreCase,
                value: needle.into(),
            })
            .unwrap();
            assert!(eval_stripe_pruning_with_version(&cf, &sf_match_v2, 2));
            assert!(!eval_stripe_pruning_with_version(&cf, &sf_benign_v2, 2));
            assert!(eval_stripe_pruning_with_version(&cf, &sf_match_legacy, 0));
        }

        // 4. Sound anchored regex raw-token extraction works EVEN on legacy v0 segments!
        for (pattern, expected_tok) in [
            ("(?i)^/admin/.*$", "admin"),
            ("(?i)^/admin$", "admin"),
            (r"(?i)^/admin\b.*$", "admin"),
            ("(?i)^admin/.*$", "admin"),
            (r"(?i)^powershell\.exe.*$", "powershell"),
            (r"(?i)^/admin(/|\?|$).*$", "admin"),
        ] {
            let cf = CompiledFilter::compile(&FilterExpr::Compare {
                field: "http_request.url.path".into(),
                op: CmpOp::RegexIgnoreCase,
                value: pattern.into(),
            })
            .unwrap();
            let mut toks = BTreeSet::new();
            cf.pruning.collect_tokens(&mut toks);
            assert!(
                toks.contains(expected_tok),
                "anchored regex `{pattern}` must extract raw token `{expected_tok}` even on legacy v0, got {toks:?}"
            );
            // Benign stripe has neither `"admin"` nor `"powershell"` -> pruned on legacy v0!
            assert!(
                !eval_stripe_pruning_with_version(&cf, &sf_benign_v2, 0),
                "anchored regex `{pattern}` must prune benign stripe even on legacy v0"
            );
        }

        // Alternation with anchored boundaries: `^/(admin|login)/.*` extracts disjunction on v0!
        let alt = CompiledFilter::compile(&FilterExpr::Compare {
            field: "http_request.url.path".into(),
            op: CmpOp::RegexIgnoreCase,
            value: "(?i)^/(admin|login)/.*$".into(),
        })
        .unwrap();
        assert!(!eval_stripe_pruning_with_version(&alt, &sf_benign_v2, 0));
        let login_rec = mk_rec(json!({ "http_request": { "url": { "path": "/login/oauth" } } }));
        let sf_login = StripeFilters::build_from_records(&[&login_rec]);
        assert!(eval_stripe_pruning_with_version(&alt, &sf_login, 0));
    }

    #[test]
    fn fable_p2_ipv4_mapped_ipv6_cidr_v2_trigrams_unmapped_and_time_zone_map() {
        use crate::storage::filter::StripeFilters;
        use crate::storage::writer::encode_i64_ordered;
        use crate::storage::{ColumnCodec, ColumnDtype};
        use crate::types::{OcsfRecord, OcsfVersion};
        use serde_json::json;

        // 1. IPv4-mapped IPv6 CIDRs on pure-IPv4 stripe `[10.0.1.1 .. 10.0.1.250]` (0% FN!).
        let ip_lo = u32::from(Ipv4Addr::new(10, 0, 1, 1)) as u64;
        let ip_hi = u32::from(Ipv4Addr::new(10, 0, 1, 250)) as u64;
        let mut s_dir = make_zone_stripe(vec![
            (
                "src_endpoint.ip",
                make_col_meta(
                    ColumnCodec::Ipv4Zstd,
                    ColumnDtype::String,
                    Some(ip_lo),
                    Some(ip_hi),
                    None,
                    Some(0),
                ),
            ),
            // Divergent payload `time` column [100..200] vs authoritative `_event_time_ms` [2M..3M]!
            (
                "time",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(100)),
                    Some(encode_i64_ordered(200)),
                    None,
                    Some(0),
                ),
            ),
            (
                "_event_time_ms",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(2_000_000)),
                    Some(encode_i64_ordered(3_000_000)),
                    None,
                    Some(0),
                ),
            ),
        ]);
        s_dir.min_event_time_ms = 2_000_000;
        s_dir.max_event_time_ms = 3_000_000;

        let check = |dir: &StripeDirectory, expr: FilterExpr| -> bool {
            let cf = CompiledFilter::compile(&expr).unwrap();
            stripe_column_zone_map_may_match(dir, &cf)
        };

        assert!(
            check(
                &s_dir,
                FilterExpr::Compare {
                    field: "src_endpoint.ip".into(),
                    op: CmpOp::Eq,
                    value: "::ffff:10.0.0.0/8".into(),
                }
            ),
            "::ffff:10.0.0.0/8 must NOT falsely prune IPv4 10.0.1.x stripe"
        );
        assert!(
            check(
                &s_dir,
                FilterExpr::Compare {
                    field: "src_endpoint.ip".into(),
                    op: CmpOp::Eq,
                    value: "::ffff:10.0.0.0/104".into(),
                }
            ),
            "::ffff:10.0.0.0/104 must NOT falsely prune IPv4 10.0.1.x stripe"
        );
        assert!(
            !check(
                &s_dir,
                FilterExpr::Compare {
                    field: "src_endpoint.ip".into(),
                    op: CmpOp::Eq,
                    value: "::ffff:192.168.0.0/16".into(),
                }
            ),
            "disjoint ::ffff:192.168.0.0/16 still prunes cleanly"
        );
        assert!(
            !check(
                &s_dir,
                FilterExpr::Compare {
                    field: "src_endpoint.ip".into(),
                    op: CmpOp::Eq,
                    value: "::ffff:192.168.0.0/112".into(),
                }
            ),
            "disjoint ::ffff:192.168.0.0/112 still prunes cleanly"
        );
        assert!(
            check(
                &s_dir,
                FilterExpr::Compare {
                    field: "src_endpoint.ip".into(),
                    op: CmpOp::Eq,
                    value: "::/0".into(),
                }
            ),
            "un-normalized IPv6 CIDR ::/0 must conservatively return true"
        );
        assert!(
            check(
                &s_dir,
                FilterExpr::InSet {
                    field: "src_endpoint.ip".into(),
                    values: Arc::new(vec![
                        "192.168.0.0/16".into(),
                        "::ffff:10.0.0.0/8".into(),
                    ]),
                }
            ),
            "InSet with ::ffff:10.0.0.0/8 must NOT falsely prune IPv4 10.0.1.x stripe"
        );

        // 2. Zone-map column for `time` MUST ignore divergent payload `time` [100..200] and use
        //    `_event_time_ms` / stripe header [2_000_000..3_000_000]!
        assert!(
            check(
                &s_dir,
                FilterExpr::Compare {
                    field: "time".into(),
                    op: CmpOp::Gte,
                    value: "2500000".into(),
                }
            ),
            "time >= 2500000 must NOT be pruned by divergent payload `time` [100..200]"
        );
        assert!(
            !check(
                &s_dir,
                FilterExpr::Compare {
                    field: "time".into(),
                    op: CmpOp::Lt,
                    value: "1000000".into(),
                }
            ),
            "time < 1000000 must prune via authoritative `_event_time_ms`"
        );
        // Even if `_event_time_ms` column metadata is absent (legacy stripe), header bounds apply
        // and divergent payload `time` is NEVER trusted!
        s_dir.columns.remove("_event_time_ms");
        assert!(
            check(
                &s_dir,
                FilterExpr::Compare {
                    field: "time".into(),
                    op: CmpOp::Gte,
                    value: "2500000".into(),
                }
            ),
            "legacy stripe header min/max_event_time_ms must be used over payload `time`"
        );

        // 3. v2 trigrams soundness: `unmapped.*` object-valued fields with JSON punctuation
        //    must stay 0% FN (AlwaysScan)!
        let obj_rec = OcsfRecord {
            id: [7u8; 16],
            event_time_ms: 2_500_000,
            ingest_time_ms: 2_500_000,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "net".to_string(),
            wire_bytes: 128,
            payload: json!({
                "unmapped": { "nested_obj": { "secret_key": 12345 } }
            }),
            matched_rule_ids: Vec::new(),
        };
        let sf_v2 = StripeFilters::build_from_records(&[&obj_rec]);
        let unmapped_obj_filter = CompiledFilter::compile(&FilterExpr::Compare {
            field: "unmapped.nested_obj".into(),
            op: CmpOp::ContainsIgnoreCase,
            value: "{\"secret_key\":12345}".into(),
        })
        .unwrap();
        assert!(
            matches!(unmapped_obj_filter.pruning_v2, PruningPlan::AlwaysScan),
            "unmapped.* target must not falsely prune JSON-serialized objects in v2"
        );
        assert!(eval_stripe_pruning_with_version(&unmapped_obj_filter, &sf_v2, 2));
    }

    #[test]
    fn rc5_fix3_proven_true_soundness_and_cidr_safety() {
        use crate::storage::writer::encode_i64_ordered;
        use crate::types::OcsfRecord;

        let recs = vec![
            OcsfRecord {
                id: [1u8; 16],
                event_time_ms: 2_000_000,
                ingest_time_ms: 2_000_000,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".into(),
                wire_bytes: 128,
                payload: json!({
                    "class_uid": 1007,
                    "status_id": 1,
                    "src_endpoint": { "ip": "10.1.2.3" },
                    "process": { "name": "cmd.exe" },
                    "message": "present_needle_only_here"
                }),
                matched_rule_ids: Vec::new(),
            },
        ];
        let rec_refs: Vec<&OcsfRecord> = recs.iter().collect();
        let filters = StripeFilters::build_from_records(&rec_refs);

        let mut s_dir = make_zone_stripe(vec![
            (
                "_event_time_ms",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(2_000_000)),
                    Some(encode_i64_ordered(2_500_000)),
                    None,
                    Some(0),
                ),
            ),
            (
                "status_id",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(1)),
                    Some(encode_i64_ordered(1)),
                    Some(1u64 << 1),
                    Some(0),
                ),
            ),
            (
                "src_endpoint.ip",
                make_col_meta(
                    ColumnCodec::Ipv4Zstd,
                    ColumnDtype::String,
                    Some(u32::from(Ipv4Addr::new(10, 1, 2, 3)) as u64),
                    Some(u32::from(Ipv4Addr::new(10, 1, 2, 3)) as u64),
                    None,
                    Some(0),
                ),
            ),
        ]);
        s_dir.min_event_time_ms = 2_000_000;
        s_dir.max_event_time_ms = 2_500_000;
        s_dir.filter_len = 64;

        // 1. `NOT definitely_absent_zzz_999` is proven TRUE via v2 BinaryFuse8 trigrams + tokens!
        let f_absent = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Keyword(
            "definitely_absent_zzz_999".into(),
        ))))
        .unwrap();
        assert!(f_absent.can_prove_true_from_filters(TRIGRAM_INDEX_VERSION_V2));
        assert!(f_absent.can_prove_true_stripe_with_filters(&s_dir, TRIGRAM_INDEX_VERSION_V2));
        assert!(f_absent.proven_true_stripe_with_version(&s_dir, &filters, TRIGRAM_INDEX_VERSION_V2));

        // 2. `NOT present_needle_only_here` MUST return false (token is in the stripe)!
        let f_present = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Keyword(
            "present_needle_only_here".into(),
        ))))
        .unwrap();
        assert!(!f_present.proven_true_stripe_with_version(
            &s_dir,
            &filters,
            TRIGRAM_INDEX_VERSION_V2
        ));

        // 3. Enclosed time range + `NOT absent` proves TRUE; straddling time range returns false!
        let f_enclosed = CompiledFilter::compile(&FilterExpr::And(vec![
            FilterExpr::Compare {
                field: "event_time_ms".into(),
                op: CmpOp::Gte,
                value: "1500000".into(),
            },
            FilterExpr::Compare {
                field: "event_time_ms".into(),
                op: CmpOp::Lte,
                value: "3000000".into(),
            },
            FilterExpr::Not(Box::new(FilterExpr::Keyword(
                "definitely_absent_zzz_999".into(),
            ))),
        ]))
        .unwrap();
        assert!(f_enclosed.can_prove_true_stripe_with_filters(&s_dir, TRIGRAM_INDEX_VERSION_V2));
        assert!(f_enclosed.proven_true_stripe_with_version(
            &s_dir,
            &filters,
            TRIGRAM_INDEX_VERSION_V2
        ));

        let f_straddling = CompiledFilter::compile(&FilterExpr::And(vec![
            FilterExpr::Compare {
                field: "event_time_ms".into(),
                op: CmpOp::Gte,
                value: "2100000".into(),
            },
            FilterExpr::Not(Box::new(FilterExpr::Keyword(
                "definitely_absent_zzz_999".into(),
            ))),
        ]))
        .unwrap();
        assert!(!f_straddling.can_prove_true_stripe_with_filters(&s_dir, TRIGRAM_INDEX_VERSION_V2));
        assert!(!f_straddling.proven_true_stripe_with_version(
            &s_dir,
            &filters,
            TRIGRAM_INDEX_VERSION_V2
        ));

        // 4. 0-I/O zone map proves `NOT (status_id = 2)` TRUE without reading StripeFilters!
        let f_not_status2 = CompiledFilter::compile(&FilterExpr::Not(Box::new(
            FilterExpr::Compare {
                field: "status_id".into(),
                op: CmpOp::Eq,
                value: "2".into(),
            },
        )))
        .unwrap();
        assert!(f_not_status2.proven_true_stripe_zone_map(&s_dir));

        // 5. CIDR soundness: `NOT (src_endpoint.ip = "10.0.0.0/8")` MUST NOT falsely prove true
        //    when `10.1.2.3` is present in the stripe, even though `"10.0.0.0/8"` is absent from Fuse8!
        let f_not_cidr = CompiledFilter::compile(&FilterExpr::Not(Box::new(
            FilterExpr::Compare {
                field: "src_endpoint.ip".into(),
                op: CmpOp::Eq,
                value: "10.0.0.0/8".into(),
            },
        )))
        .unwrap();
        assert!(!f_not_cidr.proven_true_stripe_zone_map(&s_dir));
        assert!(!f_not_cidr.proven_true_stripe_with_version(
            &s_dir,
            &filters,
            TRIGRAM_INDEX_VERSION_V2
        ));
        // Double negation `NOT (NOT (src_endpoint.ip = "192.168.0.0/16"))` MUST NOT falsely prove true!
        let f_double_not = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Not(
            Box::new(FilterExpr::Compare {
                field: "src_endpoint.ip".into(),
                op: CmpOp::Eq,
                value: "192.168.0.0/16".into(),
            }),
        ))))
        .unwrap();
        assert!(!f_double_not.proven_true_stripe_zone_map(&s_dir));
        assert!(!f_double_not.proven_true_stripe_with_version(
            &s_dir,
            &filters,
            TRIGRAM_INDEX_VERSION_V2
        ));
    }

    #[test]
    fn rc5_p0_1_bool_regex_and_nested_parent_struct_not_proven_true() {
        use crate::types::OcsfRecord;

        let recs = vec![OcsfRecord {
            id: [7u8; 16],
            event_time_ms: 2_000_000,
            ingest_time_ms: 2_000_000,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "sysmon".into(),
            wire_bytes: 192,
            payload: json!({
                "class_uid": 1007,
                "device": { "is_managed": true },
                "actor": { "user": { "name": "alice" } },
                "tls": { "version": "TLS 1.3" },
                "custom_nested": { "sub": { "leaf": "bob" } },
                "process": { "name": "cmd.exe" }
            }),
            matched_rule_ids: Vec::new(),
        }];
        let rec_refs: Vec<&OcsfRecord> = recs.iter().collect();
        let filters = StripeFilters::build_from_records(&rec_refs);
        // Confirm `Value::Bool(true)` is NEVER in `raw_token_filter`!
        assert!(!filters.may_contain_token("true"));

        let mut poly_meta = make_col_meta(
            ColumnCodec::ZstdStrings,
            ColumnDtype::String,
            None,
            None,
            None,
            Some(0),
        );
        poly_meta.is_polymorphic = true;

        let mut s_dir = make_zone_stripe(vec![
            (
                "device.is_managed",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Bool,
                    Some(1),
                    Some(1),
                    Some(1u64 << 1),
                    Some(0),
                ),
            ),
            (
                "actor.user.name",
                make_col_meta(
                    ColumnCodec::DictZstdStrings,
                    ColumnDtype::String,
                    None,
                    None,
                    None,
                    Some(0),
                ),
            ),
            (
                "tls.version",
                make_col_meta(
                    ColumnCodec::DictZstdStrings,
                    ColumnDtype::String,
                    None,
                    None,
                    None,
                    Some(0),
                ),
            ),
            (
                "custom_nested.sub.leaf",
                make_col_meta(
                    ColumnCodec::DictZstdStrings,
                    ColumnDtype::String,
                    None,
                    None,
                    None,
                    Some(0),
                ),
            ),
            (
                "process.name",
                make_col_meta(
                    ColumnCodec::DictZstdStrings,
                    ColumnDtype::String,
                    None,
                    None,
                    None,
                    Some(0),
                ),
            ),
            ("poly_col", poly_meta),
        ]);
        s_dir.filter_len = 64;

        // (a) Boolean regex: positive `device.is_managed = /^true$/` MUST NOT false-negative,
        // and `NOT (device.is_managed = /^true$/)` MUST NOT falsely prove stripe TRUE!
        let pos_bool_re = CompiledFilter::compile(&FilterExpr::Compare {
            field: "device.is_managed".into(),
            op: CmpOp::Regex,
            value: "^true$".into(),
        })
        .unwrap();
        let neg_bool_re = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Compare {
            field: "device.is_managed".into(),
            op: CmpOp::Regex,
            value: "^true$".into(),
        })))
        .unwrap();
        for ver in [0u8, TRIGRAM_INDEX_VERSION_V2] {
            assert!(
                eval_stripe_pruning_with_version(&pos_bool_re, &filters, ver),
                "positive `device.is_managed = /^true$/` must not false-negative on v{ver}"
            );
            assert!(
                !neg_bool_re.proven_true_stripe_zone_map(&s_dir),
                "NOT bool regex must not prove true via zone map on v{ver}"
            );
            assert!(
                !neg_bool_re.can_prove_true_stripe_with_filters(&s_dir, ver),
                "NOT bool regex must not claim fuse-refutable on Bool column on v{ver}"
            );
            assert!(
                !neg_bool_re.proven_true_stripe_with_version(&s_dir, &filters, ver),
                "NOT `device.is_managed = /^true$/` must not falsely prove stripe TRUE on v{ver}"
            );
        }

        // (b) Nested & unlisted parent-struct containers inside `Not(...)` MUST NOT prove TRUE!
        for (field, needle) in [
            ("actor.user", "\"name\""),
            ("tls", "\"version\""),
            ("custom_nested.sub", "\"leaf\""),
        ] {
            let neg = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Compare {
                field: field.into(),
                op: CmpOp::ContainsIgnoreCase,
                value: needle.into(),
            })))
            .unwrap();
            for ver in [0u8, TRIGRAM_INDEX_VERSION_V2] {
                assert!(
                    !neg.can_prove_true_stripe_with_filters(&s_dir, ver),
                    "NOT ({field} contains {needle}) must not gate fuse-refute on v{ver}"
                );
                assert!(
                    !neg.proven_true_stripe_with_version(&s_dir, &filters, ver),
                    "NOT ({field} contains {needle}) must not falsely prove stripe TRUE on v{ver}"
                );
            }
        }
        // Polymorphic scalar column MUST NOT be fuse-refuted inside `Not(...)`!
        let neg_poly = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Compare {
            field: "poly_col".into(),
            op: CmpOp::Eq,
            value: "definitely_absent_zzz".into(),
        })))
        .unwrap();
        assert!(!neg_poly.can_prove_true_stripe_with_filters(&s_dir, TRIGRAM_INDEX_VERSION_V2));
        assert!(!neg_poly.proven_true_stripe_with_version(
            &s_dir,
            &filters,
            TRIGRAM_INDEX_VERSION_V2
        ));

        // Plain non-polymorphic String column & bare Keyword STILL retain full proven-TRUE fast path!
        let neg_str = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Compare {
            field: "process.name".into(),
            op: CmpOp::Eq,
            value: "definitely_absent_zzz".into(),
        })))
        .unwrap();
        assert!(neg_str.can_prove_true_stripe_with_filters(&s_dir, TRIGRAM_INDEX_VERSION_V2));
        assert!(neg_str.proven_true_stripe_with_version(
            &s_dir,
            &filters,
            TRIGRAM_INDEX_VERSION_V2
        ));

        let neg_kw = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Keyword(
            "definitely_absent_zzz_999".into(),
        ))))
        .unwrap();
        // Even if `unmapped_tail` and `_json_meta` exist, `Not(Keyword)` keeps 100% fast-path speed!
        s_dir.columns.insert(
            UNMAPPED_TAIL_COLUMN.into(),
            make_col_meta(
                ColumnCodec::ZstdStrings,
                ColumnDtype::String,
                None,
                None,
                None,
                Some(0),
            ),
        );
        s_dir.columns.insert(
            COL_JSON_META.into(),
            make_col_meta(
                ColumnCodec::ZstdStrings,
                ColumnDtype::String,
                None,
                None,
                None,
                Some(0),
            ),
        );
        assert!(neg_kw.can_prove_true_stripe_with_filters(&s_dir, TRIGRAM_INDEX_VERSION_V2));
        assert!(neg_kw.proven_true_stripe_with_version(
            &s_dir,
            &filters,
            TRIGRAM_INDEX_VERSION_V2
        ));
        // Absent column with `unmapped_tail` present MUST NOT be fuse-refuted!
        let neg_absent = CompiledFilter::compile(&FilterExpr::Not(Box::new(FilterExpr::Compare {
            field: "maybe_spilled_obj".into(),
            op: CmpOp::ContainsIgnoreCase,
            value: "\"key\"".into(),
        })))
        .unwrap();
        assert!(!neg_absent.can_prove_true_stripe_with_filters(&s_dir, TRIGRAM_INDEX_VERSION_V2));
        assert!(!neg_absent.proven_true_stripe_with_version(
            &s_dir,
            &filters,
            TRIGRAM_INDEX_VERSION_V2
        ));
    }

    #[test]
    fn rc5_p0_2_resolve_zone_map_prefix_rewrites_and_provenance_aliases() {
        use crate::storage::writer::encode_i64_ordered;

        // 1. Prefix rewrite coalescing: stripe has BOTH `src_endpoint.vlan_uid = 1` (with nulls)
        //    AND `network.src.vlan_uid = 2` on the null rows!
        let s_mixed_prefix = make_zone_stripe(vec![
            (
                "src_endpoint.vlan_uid",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(1)),
                    Some(encode_i64_ordered(1)),
                    Some(1u64 << 1),
                    Some(50),
                ),
            ),
            (
                "network.src.vlan_uid",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(2)),
                    Some(encode_i64_ordered(2)),
                    Some(1u64 << 2),
                    Some(50),
                ),
            ),
        ]);
        let f_not_vlan2 = CompiledFilter::compile(&FilterExpr::Not(Box::new(
            FilterExpr::Compare {
                field: "src_endpoint.vlan_uid".into(),
                op: CmpOp::Eq,
                value: "2".into(),
            },
        )))
        .unwrap();
        let f_neq_vlan2 = CompiledFilter::compile(&FilterExpr::Compare {
            field: "src_endpoint.vlan_uid".into(),
            op: CmpOp::Neq,
            value: "2".into(),
        })
        .unwrap();
        let f_eq_vlan2 = CompiledFilter::compile(&FilterExpr::Compare {
            field: "src_endpoint.vlan_uid".into(),
            op: CmpOp::Eq,
            value: "2".into(),
        })
        .unwrap();
        assert!(
            !f_not_vlan2.proven_true_stripe_zone_map(&s_mixed_prefix),
            "NOT (src_endpoint.vlan_uid = 2) must NOT prove true when network.src.vlan_uid = 2 coexists"
        );
        assert!(
            !f_neq_vlan2.proven_true_stripe_zone_map(&s_mixed_prefix),
            "src_endpoint.vlan_uid != 2 must NOT prove true when network.src.vlan_uid = 2 coexists"
        );
        assert!(
            f_eq_vlan2.may_match_stripe_zone_map(&s_mixed_prefix),
            "src_endpoint.vlan_uid = 2 must NOT falsely prune when network.src.vlan_uid = 2 coexists"
        );

        // Pure OCSF 2.0 stripe with ONLY `network.src.vlan_uid = 1` STILL resolves & proves/prunes!
        let s_v2_only = make_zone_stripe(vec![(
            "network.src.vlan_uid",
            make_col_meta(
                ColumnCodec::ZstdBinary,
                ColumnDtype::Int64,
                Some(encode_i64_ordered(1)),
                Some(encode_i64_ordered(1)),
                Some(1u64 << 1),
                Some(0),
            ),
        )]);
        assert!(f_not_vlan2.proven_true_stripe_zone_map(&s_v2_only));
        assert!(f_neq_vlan2.proven_true_stripe_zone_map(&s_v2_only));
        assert!(!f_eq_vlan2.may_match_stripe_zone_map(&s_v2_only));

        // 2. Provenance alias: `kerberos.ticket_encryption_type != 23` when `unmapped.TicketEncryptionType = 23`
        //    (a) in `unmapped_tail` alongside `kerberos.ticket_encryption_type = 18`:
        let s_kerb_tail = make_zone_stripe(vec![
            (
                "kerberos.ticket_encryption_type",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(18)),
                    Some(encode_i64_ordered(18)),
                    Some(1u64 << 18),
                    Some(50),
                ),
            ),
            (
                UNMAPPED_TAIL_COLUMN,
                make_col_meta(
                    ColumnCodec::ZstdStrings,
                    ColumnDtype::String,
                    None,
                    None,
                    None,
                    Some(0),
                ),
            ),
        ]);
        let f_kerb_neq23 = CompiledFilter::compile(&FilterExpr::Compare {
            field: "kerberos.ticket_encryption_type".into(),
            op: CmpOp::Neq,
            value: "23".into(),
        })
        .unwrap();
        let f_kerb_not_eq23 = CompiledFilter::compile(&FilterExpr::Not(Box::new(
            FilterExpr::Compare {
                field: "kerberos.ticket_encryption_type".into(),
                op: CmpOp::Eq,
                value: "23".into(),
            },
        )))
        .unwrap();
        let f_kerb_eq23 = CompiledFilter::compile(&FilterExpr::Compare {
            field: "kerberos.ticket_encryption_type".into(),
            op: CmpOp::Eq,
            value: "23".into(),
        })
        .unwrap();
        assert!(
            !f_kerb_neq23.proven_true_stripe_zone_map(&s_kerb_tail),
            "kerberos.ticket_encryption_type != 23 must NOT prove true when unmapped_tail is non-null"
        );
        assert!(
            !f_kerb_not_eq23.proven_true_stripe_zone_map(&s_kerb_tail),
            "NOT (kerberos.ticket_encryption_type = 23) must NOT prove true when unmapped_tail is non-null"
        );
        assert!(
            f_kerb_eq23.may_match_stripe_zone_map(&s_kerb_tail),
            "kerberos.ticket_encryption_type = 23 must NOT prune when unmapped_tail is non-null"
        );

        //    (b) shredded `unmapped.TicketEncryptionType = 23` coexisting with `kerberos.ticket_encryption_type = 18`:
        let s_kerb_both = make_zone_stripe(vec![
            (
                "kerberos.ticket_encryption_type",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(18)),
                    Some(encode_i64_ordered(18)),
                    Some(1u64 << 18),
                    Some(50),
                ),
            ),
            (
                "unmapped.TicketEncryptionType",
                make_col_meta(
                    ColumnCodec::ZstdBinary,
                    ColumnDtype::Int64,
                    Some(encode_i64_ordered(23)),
                    Some(encode_i64_ordered(23)),
                    Some(1u64 << 23),
                    Some(50),
                ),
            ),
        ]);
        assert!(!f_kerb_neq23.proven_true_stripe_zone_map(&s_kerb_both));
        assert!(!f_kerb_not_eq23.proven_true_stripe_zone_map(&s_kerb_both));
        assert!(f_kerb_eq23.may_match_stripe_zone_map(&s_kerb_both));

        //    (c) ONLY shredded `unmapped.TicketEncryptionType = 23` (no `unmapped_tail`):
        let s_kerb_unmapped_only = make_zone_stripe(vec![(
            "unmapped.TicketEncryptionType",
            make_col_meta(
                ColumnCodec::ZstdBinary,
                ColumnDtype::Int64,
                Some(encode_i64_ordered(23)),
                Some(encode_i64_ordered(23)),
                Some(1u64 << 23),
                Some(0),
            ),
        )]);
        assert!(!f_kerb_neq23.proven_true_stripe_zone_map(&s_kerb_unmapped_only));
        assert!(!f_kerb_not_eq23.proven_true_stripe_zone_map(&s_kerb_unmapped_only));
        assert!(f_kerb_eq23.may_match_stripe_zone_map(&s_kerb_unmapped_only));
    }

    #[test]
    fn astra_p1_21_nested_object_key_search_never_pruned_by_raw_tokens() {
        use crate::storage::filter::{StripeFilters, TRIGRAM_INDEX_VERSION_V2};
        use crate::storage::{ColumnCodec, ColumnDtype};
        use crate::types::{OcsfRecord, OcsfVersion};
        use serde_json::json;

        // One-row record where:
        // - `actor.process.file` is a nested OCSF object `{"path": "/opt/runner"}`
        // - `custom_nested.alpha.beta` is an unknown nested object `{"secretkey": "/opt/runner"}`
        // Neither `"path"` nor `"secretkey"` appears in any string value or `source_type`!
        let rec = OcsfRecord {
            id: [42u8; 16],
            event_time_ms: 1_750_000_000_000,
            ingest_time_ms: 1_750_000_000_000,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "custom_src".to_string(),
            wire_bytes: 128,
            payload: json!({
                "class_uid": 1007,
                "actor": {
                    "process": {
                        "file": { "path": "/opt/runner" }
                    }
                },
                "custom_nested": {
                    "alpha": {
                        "beta": { "secretkey": "/opt/runner" }
                    }
                }
            }),
            matched_rule_ids: Vec::new(),
        };
        let sf = StripeFilters::build_from_records(&[&rec]);
        // Confirm the preconditions: raw-token postings omit JSON object keys!
        assert!(!sf.may_contain_token("path"));
        assert!(!sf.may_contain_token("secretkey"));

        let s_dir = make_zone_stripe(vec![
            (
                "actor.process.file.path",
                make_col_meta(
                    ColumnCodec::ZstdStrings,
                    ColumnDtype::String,
                    None,
                    None,
                    None,
                    Some(0),
                ),
            ),
            (
                "custom_nested.alpha.beta.secretkey",
                make_col_meta(
                    ColumnCodec::ZstdStrings,
                    ColumnDtype::String,
                    None,
                    None,
                    None,
                    Some(0),
                ),
            ),
        ]);
        let stripes = std::slice::from_ref(&s_dir);

        for (field, needle) in [
            ("actor.process.file", "\"path\""),
            ("custom_nested.alpha.beta", "\"secretkey\""),
        ] {
            let pos_expr = FilterExpr::Compare {
                field: field.into(),
                op: CmpOp::ContainsIgnoreCase,
                value: needle.into(),
            };
            let pos = CompiledFilter::compile(&pos_expr).unwrap();
            assert!(
                pos.eval_json(&rec.payload),
                "{field} contains {needle} must match serialized JSON object"
            );
            // Schema-guarded stripe AND segment raw-token pruning MUST NOT reject the match!
            for ver in [0u8, TRIGRAM_INDEX_VERSION_V2] {
                assert!(
                    eval_stripe_pruning_with_schema(&s_dir, &pos, &sf, ver),
                    "schema-guarded stripe pruning must NOT reject `{field} contains {needle}` (v{ver})"
                );
                assert!(
                    eval_stripe_pruning_full(&s_dir, &pos, &sf, ver),
                    "eval_stripe_pruning_full must NOT reject `{field} contains {needle}` (v{ver})"
                );
            }
            assert!(
                !pos.can_prune_segment_raw_tokens(stripes),
                "segment raw-token pruning must refuse object path `{field}`"
            );
            assert!(
                pos.may_match_segment_raw_tokens(
                    stripes,
                    |tok| sf.may_contain_token(tok),
                    |val| sf.may_contain_value(val),
                ),
                "segment raw-token probe must NOT reject object path `{field}`"
            );

            // Negated query MUST NOT be falsely proven true via BinaryFuse8 refutation!
            let neg = CompiledFilter::compile(&FilterExpr::Not(Box::new(pos_expr))).unwrap();
            assert!(!neg.eval_json(&rec.payload));
            for ver in [0u8, TRIGRAM_INDEX_VERSION_V2] {
                assert!(
                    !neg.proven_true_stripe_with_version(&s_dir, &sf, ver),
                    "NOT({field} contains {needle}) must NOT be falsely proven true (v{ver})"
                );
            }
        }

        // Control: proven scalar leaf `actor.process.file.path` STILL prunes absent tokens!
        let scalar_absent = CompiledFilter::compile(&FilterExpr::Compare {
            field: "actor.process.file.path".into(),
            op: CmpOp::ContainsIgnoreCase,
            value: "/absent_token/".into(),
        })
        .unwrap();
        assert!(scalar_absent.can_prune_segment_raw_tokens(stripes));
        assert!(!scalar_absent.may_match_segment_raw_tokens(
            stripes,
            |tok| sf.may_contain_token(tok),
            |val| sf.may_contain_value(val),
        ));
        assert!(!eval_stripe_pruning_with_schema(
            &s_dir,
            &scalar_absent,
            &sf,
            TRIGRAM_INDEX_VERSION_V2
        ));
    }

    #[test]
    fn rc4_compare_field_safe_for_fuse_refute_ocsf1x_with_unmapped_tail() {
        use crate::storage::{ColumnCodec, ColumnDtype};

        let str_meta = || {
            make_col_meta(
                ColumnCodec::ZstdStrings,
                ColumnDtype::String,
                None,
                None,
                None,
                Some(0),
            )
        };

        // OCSF 1.x stripe with `dst_endpoint.ip` + `unmapped_tail` (below promoted cap, no `_json_meta`,
        // segment_may_have_spilled_root = false):
        // absent OCSF 2.0 alias `network.dst.ip` CANNOT have spilled into `unmapped_tail`!
        let s_ocsf1x = make_zone_stripe(vec![
            ("dst_endpoint.ip", str_meta()),
            (UNMAPPED_TAIL_COLUMN, str_meta()),
        ]);
        assert!(
            !stripe_near_promoted_cap(&s_ocsf1x),
            "test fixture must stay below promoted cap"
        );
        assert!(
            compare_field_safe_for_fuse_refute(&s_ocsf1x, "dst_endpoint.ip", false),
            "OCSF 1.x dst_endpoint.ip + unmapped_tail below promoted cap must remain bloom-prunable"
        );

        // Same tiny stripe (`< 100` cols) inside a >512-col multi-stripe segment MUST return false!
        assert!(
            !compare_field_safe_for_fuse_refute(&s_ocsf1x, "dst_endpoint.ip", true),
            "segment_may_have_spilled_root + unmapped_tail must disable fuse refute even on small stripes"
        );

        // `unmapped.foo` MUST still return false when `unmapped_tail` is present.
        assert!(
            !compare_field_safe_for_fuse_refute(&s_ocsf1x, "unmapped.foo", false),
            "unmapped.* must NOT be bloom-refuted when unmapped_tail is present"
        );

        // Reserved stripe column payload keys (spilled via dremel.rs:2036 regardless of col count)
        // MUST return false whenever `unmapped_tail` is present!
        for reserved in ["_Json_Meta", "_ID", "Unmapped_Tail", "_ID.nested", "Unmapped_Tail.sub"] {
            assert!(
                !compare_field_safe_for_fuse_refute(&s_ocsf1x, reserved, false),
                "reserved stripe column key `{reserved}` must NOT be bloom-refuted when unmapped_tail is present"
            );
        }

        // `_json_meta` present MUST still return false (0% FN for spilled objects).
        let s_with_json_meta = make_zone_stripe(vec![
            ("dst_endpoint.ip", str_meta()),
            (UNMAPPED_TAIL_COLUMN, str_meta()),
            (COL_JSON_META, str_meta()),
        ]);
        assert!(
            !compare_field_safe_for_fuse_refute(&s_with_json_meta, "dst_endpoint.ip", false),
            "has_json_meta must still force compare_field_safe_for_fuse_refute == false"
        );

        // Stripe at/near promoted cap with `unmapped_tail` MUST still return false because an
        // absent non-`unmapped.*` alias could have spilled into `unmapped_tail`.
        let mut cap_cols: Vec<(String, ColumnChunkMeta)> = Vec::new();
        cap_cols.push(("dst_endpoint.ip".to_string(), str_meta()));
        cap_cols.push((UNMAPPED_TAIL_COLUMN.to_string(), str_meta()));
        for i in 0..MAX_PROMOTED_NON_UNMAPPED_COLS {
            cap_cols.push((format!("synth.col_{i}"), str_meta()));
        }
        let mut s_near_cap = make_zone_stripe(vec![]);
        for (name, meta) in cap_cols {
            s_near_cap.columns.insert(name, meta);
        }
        assert!(stripe_near_promoted_cap(&s_near_cap));
        assert!(
            !compare_field_safe_for_fuse_refute(&s_near_cap, "dst_endpoint.ip", false),
            "stripe_near_promoted_cap + unmapped_tail must conservatively disable fuse refute"
        );
    }

    #[test]
    fn rc4_multi_stripe_spilled_root_and_reserved_key_never_fuse_pruned() {
        use crate::storage::reader::SegmentReader;
        use crate::storage::writer::{SegmentWriter, WriterConfig};
        use crate::storage::MemoryByteReader;
        use crate::types::OcsfRecord;
        use serde_json::json;

        let base_ts: i64 = 1_750_000_000_000;

        // 1. Multi-stripe segment with >512 distinct non-unmapped paths across stripes where:
        //    - Stripe 0 has <100 local columns (`!stripe_near_promoted_cap`) AND carries a spilled
        //      numeric leaf (`spilled_metrics.code = 777`) and bool leaf (`spilled_metrics.flagged = true`)
        //      in `unmapped_tail["__spilled_root__"]`!
        //    - Stripe 1 carries 530 distinct non-unmapped columns (`zcol_0000..zcol_0529`) so
        //      segment-wide promoted paths hit `MAX_PROMOTED_NON_UNMAPPED_COLS` (512).
        let mut recs = Vec::with_capacity(20);
        for i in 0..20usize {
            let ts = base_ts + (i as i64) * 1_000;
            let mut map = serde_json::Map::new();
            map.insert("class_uid".into(), json!(1007));
            map.insert("device".into(), json!({ "hostname": format!("host-{i}") }));
            map.insert("dst_endpoint".into(), json!({ "ip": "10.0.0.1" }));
            if i < 10 {
                if i == 3 {
                    map.insert(
                        "spilled_metrics".into(),
                        json!({ "code": 777, "flagged": true }),
                    );
                }
            } else {
                for c in 0..530usize {
                    map.insert(format!("zcol_{c:04}"), json!(format!("val_{i}_{c}")));
                }
            }
            recs.push(OcsfRecord {
                id: crate::types::mint_uuidv8(ts, 1007, 1, i as u64 + 1),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".into(),
                payload: Value::Object(map),
                wire_bytes: 256,
                matched_rule_ids: Vec::new(),
            });
        }
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "rc4_fable_p1_1_multi_stripe_spill".into(),
                tenant_id: "default".into(),
                stripe_rows: 10,
                ..Default::default()
            },
        )
        .unwrap();
        let seg = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();
        assert_eq!(seg.footer().stripes.len(), 2);
        assert!(
            seg.may_have_spilled_root_columns(),
            "segment with >512 distinct paths across stripes must report may_have_spilled_root_columns == true"
        );
        assert!(stripes_may_have_spilled_root(&seg.footer().stripes));

        let s0 = &seg.footer().stripes[0];
        assert!(
            s0.columns.len() < 100,
            "Stripe 0 must stay well below 100 local columns (got {})",
            s0.columns.len()
        );
        assert!(!stripe_near_promoted_cap(s0));
        assert!(s0.columns.contains_key(UNMAPPED_TAIL_COLUMN));
        assert!(!s0.columns.contains_key("spilled_metrics.code"));
        assert!(!s0.columns.contains_key("spilled_metrics.flagged"));

        let sf0 = seg.read_stripe_filters(0).unwrap();
        let seg_rf = seg.read_segment_raw_token_filter().unwrap().unwrap();
        // Confirm preconditions: numeric/bool values inside `__spilled_root__` are absent from raw token filters!
        assert!(!sf0.may_contain_token("true"));
        assert!(!sf0.may_contain_token("777"));

        let ver = seg.trigram_index_version();
        let seg_spill = seg.may_have_spilled_root_columns();
        for (field, op, value) in [
            ("spilled_metrics.flagged", CmpOp::Eq, "true"),
            ("spilled_metrics.flagged", CmpOp::Regex, "^true$"),
            ("spilled_metrics.code", CmpOp::Eq, "777"),
            ("spilled_metrics.code", CmpOp::Regex, "^777$"),
        ] {
            assert!(
                !compare_field_safe_for_fuse_refute(s0, field, seg_spill),
                "Stripe 0 in spilled multi-stripe segment must return compare_field_safe_for_fuse_refute == false for `{field}`"
            );
            let pos_expr = FilterExpr::Compare {
                field: field.into(),
                op: op.clone(),
                value: value.into(),
            };
            let pos = CompiledFilter::compile(&pos_expr).unwrap();
            assert!(
                eval_stripe_pruning_with_schema_for_segment(s0, &pos, &sf0, ver, seg_spill),
                "positive compare `{field} {op:?} {value}` MUST NOT prune Stripe 0!"
            );
            assert!(
                !pos.can_prune_segment_raw_tokens(&seg.footer().stripes),
                "segment raw-token check must refuse spilled path `{field}`"
            );
            assert!(
                !pos.can_prune_segment_raw_tokens_for_segment(&seg.footer().stripes, seg_spill),
                "segment raw-token check (with spill flag) must refuse spilled path `{field}`"
            );
            assert!(
                pos.may_match_segment_raw_tokens_for_segment(
                    &seg.footer().stripes,
                    seg_spill,
                    |tok| seg_rf.may_contain_token(tok),
                    |val| seg_rf.may_contain_value(val),
                ),
                "segment raw-token probe MUST NOT prune spilled path `{field}`"
            );

            let neg = CompiledFilter::compile(&FilterExpr::Not(Box::new(pos_expr))).unwrap();
            assert!(
                !neg.proven_true_stripe_with_version_for_segment(s0, &sf0, ver, seg_spill),
                "NOT({field} {op:?} {value}) MUST NOT falsely prove Stripe 0 TRUE!"
            );
        }

        // 2. Small single-stripe segment (<10 cols, `may_have_spilled_root_columns() == false`)
        //    with reserved payload root keys (`_Json_Meta`, `_ID`) spilled via `dremel.rs:2036`.
        let reserved_rec = OcsfRecord {
            id: crate::types::mint_uuidv8(base_ts, 1007, 1, 999),
            event_time_ms: base_ts,
            ingest_time_ms: base_ts,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "sysmon".into(),
            payload: json!({
                "class_uid": 1007,
                "dst_endpoint": { "ip": "10.0.0.2" },
                "_Json_Meta": true,
                "_ID": 987654
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let (res_bytes, _) = SegmentWriter::write_to_vec(
            vec![reserved_rec],
            WriterConfig {
                segment_id: "rc4_reserved_key_spill".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let res_seg =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(res_bytes))).unwrap();
        assert!(!res_seg.may_have_spilled_root_columns());
        let s_res = &res_seg.footer().stripes[0];
        let sf_res = res_seg.read_stripe_filters(0).unwrap();
        assert!(s_res.columns.contains_key(UNMAPPED_TAIL_COLUMN));
        for (field, val) in [("_Json_Meta", "true"), ("_ID", "987654")] {
            assert!(!compare_field_safe_for_fuse_refute(s_res, field, false));
            let pos = CompiledFilter::compile(&FilterExpr::Compare {
                field: field.into(),
                op: CmpOp::Eq,
                value: val.into(),
            })
            .unwrap();
            assert!(
                eval_stripe_pruning_with_schema_for_segment(
                    s_res,
                    &pos,
                    &sf_res,
                    res_seg.trigram_index_version(),
                    false
                ),
                "reserved payload root key `{field}={val}` MUST NOT be pruned!"
            );
        }
        // Control: normal OCSF 1.x `dst_endpoint.ip` on the same <480-col segment WITH `unmapped_tail`
        // STILL remains bloom-prunable!
        assert!(compare_field_safe_for_fuse_refute(
            s_res,
            "dst_endpoint.ip",
            false
        ));
    }

    #[test]
    fn bare_vendor_array_leaf_pruning_preserves_promoted_ocsf_arrays_and_guards_vendor_arrays() {
        use crate::types::FilterExpr;

        // Promoted OCSF array leaves (`observables[].value`, `file.hashes[].value`, `answers[].rdata`)
        // MUST NOT be misclassified as bare top-level vendor fields -> pruning plan is NOT AlwaysScan!
        for (arr, sub, needle) in [
            ("observables", "value", "198.51.100.77"),
            ("file.hashes", "value", "deadbeefdeadbeefdeadbeefdeadbeef"),
            ("answers", "rdata", "203.0.113.42"),
        ] {
            assert!(
                !array_elem_container_unsafe_for_pruning(arr),
                "{arr} is a promoted OCSF array container"
            );
            assert!(
                !array_elem_leaf_unsafe_for_pruning(arr, sub),
                "{arr}[].{sub} must remain prunable"
            );
            let expr = FilterExpr::Compare {
                field: format!("{arr}[].{sub}"),
                op: CmpOp::Eq,
                value: needle.to_string(),
            };
            let cf = CompiledFilter::compile(&expr).unwrap();
            assert!(
                !matches!(cf.pruning, PruningPlan::AlwaysScan),
                "promoted OCSF array leaf {arr}[].{sub} must produce a non-AlwaysScan pruning plan"
            );
            assert!(
                !matches!(cf.pruning_v2, PruningPlan::AlwaysScan),
                "promoted OCSF array leaf {arr}[].{sub} must produce a non-AlwaysScan pruning_v2 plan"
            );
        }

        // Bare vendor array paths (`jsonPayload.items[].value`, `jsonPayload.items[].id`)
        // live inside `unmapped` and MUST stay AlwaysScan / unsafe-for-pruning (0% FN)!
        for (arr, sub, needle) in [
            ("jsonPayload.items", "value", "prod-bucket"),
            ("jsonPayload.items", "id", "item-42"),
        ] {
            assert!(
                array_elem_container_unsafe_for_pruning(arr),
                "{arr} is a bare vendor array container and must not be pruned"
            );
            assert!(
                array_elem_leaf_unsafe_for_pruning(arr, sub),
                "{arr}[].{sub} must stay unsafe for pruning"
            );
            let expr = FilterExpr::Compare {
                field: format!("{arr}[].{sub}"),
                op: CmpOp::Eq,
                value: needle.to_string(),
            };
            let cf = CompiledFilter::compile(&expr).unwrap();
            assert!(
                matches!(cf.pruning, PruningPlan::AlwaysScan),
                "bare vendor array leaf {arr}[].{sub} must keep PruningPlan::AlwaysScan"
            );
            assert!(
                matches!(cf.pruning_v2, PruningPlan::AlwaysScan),
                "bare vendor array leaf {arr}[].{sub} must keep PruningPlan::AlwaysScan (v2)"
            );
        }
    }

    #[test]
    fn regression_unmapped_ext_fuse_refute_not_proven_true_and_packfile_pruning() {
        let str_col = || make_col_meta(ColumnCodec::ZstdBinary, ColumnDtype::String, None, None, None, Some(0));

        // 1. Plain shredded `unmapped.user_groups` / `ext.user_groups` / `unmapped` / `ext` with
        //    NO `unmapped_tail` MUST NEVER allow BinaryFuse refutation or NOT proven-true!
        let s_dir = make_zone_stripe(vec![
            ("unmapped.user_groups", str_col()),
            ("unmapped", str_col()),
            ("ext.user_groups", str_col()),
            ("ext", str_col()),
            ("resource", str_col()),
            ("resource.name", str_col()),
            ("device.hostname", str_col()),
        ]);

        for field in [
            "unmapped.user_groups",
            "unmapped",
            "ext.user_groups",
            "ext",
            // Mixed-shape: both `resource` parent and `resource.name` child present!
            "resource.name",
        ] {
            assert!(
                !compare_field_safe_for_fuse_refute(&s_dir, field, false),
                "compare_field_safe_for_fuse_refute must return false for `{field}`"
            );
        }
        // Sanity: plain non-unmapped scalar column without a parent column stays prunable.
        assert!(
            compare_field_safe_for_fuse_refute(&s_dir, "device.hostname", false),
            "plain scalar `device.hostname` without parent must stay fuse-prunable"
        );

        // 2. `NOT unmapped.user_groups = "system:masters"` must NEVER prove true via BinaryFuse!
        let inner_node = CompiledFilterNode::Compare {
            field: "unmapped.user_groups".to_string(),
            op: CompiledOp::Eq("system:masters".to_string()),
        };
        assert!(
            !build_pruning_plan_for_not_proven_true(&inner_node, TRIGRAM_INDEX_VERSION_V2)
                .can_refute_in_stripe(&s_dir, false),
            "NOT unmapped.user_groups='system:masters' must never short-circuit to proven-true"
        );

        // 2b. A normalized field with `unmapped.*` fallbacks (`auth_factor.name` in OCSF 1.x) may
        //     be refuted by its raw tokens only: they are in the text of a JSON array too. The
        //     whole value and its trigrams, and values a JSON writer escapes, refute nothing.
        let auth_dir = make_zone_stripe(vec![
            ("unmapped.factor", str_col()),
            ("auth_factor.name", str_col()),
            ("unmapped_tail", str_col()),
        ]);
        assert_eq!(
            compare_field_fuse_refute(&auth_dir, "auth_factor.name", false),
            FuseRefute::RawTokensOnly
        );
        let auth_plan = |value: &str| {
            build_schema_pruning_plan_with_version(
                &CompiledFilterNode::Compare {
                    field: "auth_factor.name".to_string(),
                    op: CompiledOp::Eq(value.to_string()),
                },
                TRIGRAM_INDEX_VERSION_V2,
            )
        };
        let stripes = std::slice::from_ref(&auth_dir);
        let json_array_tokens = extract_raw_tokens(r#"["OKTA_VERIFY_PUSH","sms"]"#);
        let has_token = |t: &str| json_array_tokens.iter().any(|x| x == t);
        let no_value = |_: &str| false;
        let may_match = |value: &str| {
            auth_plan(value).may_match_raw_tokens_in_segment(stripes, false, &has_token, &no_value)
        };
        assert!(may_match("OKTA_VERIFY_PUSH"), "an element of a JSON array must not be pruned");
        assert!(!may_match("NO_SUCH_FACTOR_XYZ"), "an absent value must be pruned");
        assert!(may_match("no<such"), "Go writes `<` as \\u003c: never pruned");
        assert!(auth_plan("NO_SUCH_FACTOR_XYZ").can_refute_in_stripe(&auth_dir, false));
        assert!(!auth_plan("no\nsuch").can_refute_in_stripe(&auth_dir, false));

        // 3. `packfile_pruning_plan()` omits `ExactValue` and `AllTrigrams` for `unmapped.*`,
        //    `ext.*`, bare-unmapped-eligible names, and dotted paths that may live in JSON strings,
        //    while keeping `AllRawTokens` on safe dotted OCSF paths!
        fn has_exact_or_trigram(p: &PruningPlan) -> bool {
            match p {
                PruningPlan::ExactValue(_) | PruningPlan::AllTrigrams(_) => true,
                PruningPlan::And(cs) | PruningPlan::Or(cs) => cs.iter().any(has_exact_or_trigram),
                PruningPlan::AlwaysScan | PruningPlan::AllRawTokens(_) => false,
            }
        }
        fn has_raw_tokens(p: &PruningPlan) -> bool {
            match p {
                PruningPlan::AllRawTokens(t) => !t.is_empty(),
                PruningPlan::And(cs) | PruningPlan::Or(cs) => cs.iter().any(has_raw_tokens),
                _ => false,
            }
        }

        for always_scan_field in ["unmapped.user_groups", "ext.user_groups", "user_groups"] {
            let expr = FilterExpr::Compare {
                field: always_scan_field.to_string(),
                op: CmpOp::Eq,
                value: "system:masters".to_string(),
            };
            let plan = CompiledFilter::compile(&expr).unwrap().packfile_pruning_plan();
            assert!(
                matches!(plan, PruningPlan::AlwaysScan),
                "packfile plan for `{always_scan_field}` must be AlwaysScan, got {plan:?}"
            );
        }

        let dotted_expr = FilterExpr::Compare {
            field: "resource.name".to_string(),
            op: CmpOp::Eq,
            value: "prod-db-01".to_string(),
        };
        let dotted_plan = CompiledFilter::compile(&dotted_expr)
            .unwrap()
            .packfile_pruning_plan();
        assert!(
            !has_exact_or_trigram(&dotted_plan),
            "packfile plan for dotted path `resource.name` must not emit ExactValue/AllTrigrams: {dotted_plan:?}"
        );
        assert!(
            has_raw_tokens(&dotted_plan),
            "packfile plan for dotted path `resource.name` must preserve AllRawTokens: {dotted_plan:?}"
        );
    }

    /// f114: any keyword length is accepted, in memory proportional to its size.
    #[test]
    fn f114_literal_matcher_memory_is_linear_and_matching_is_unchanged() {
        let long = "Ab1-".repeat(64 * 1024);
        let ac = build_literal_matcher(true, &[&long]).unwrap();
        assert!(ac.memory_usage() < 64 * long.len(), "{} bytes", ac.memory_usage());
        assert!(ac.is_match(&format!("xx{}yy", long.to_uppercase())));
        assert!(!ac.is_match(&long[1..]));

        // A rule with 500 keywords of up to 60 characters.
        let many: Vec<String> = (0..500).map(|i| format!("keyword-{i:04}-{}", "z".repeat(i % 48))).collect();
        let ac = build_literal_matcher(true, &many).unwrap();
        for kw in &many {
            assert!(ac.is_match(&format!("cmd.exe /c {} end", kw.to_uppercase())), "{kw}");
        }
        assert!(!ac.is_match("cmd.exe /c keyword-end"));
    }

    /// NAN-6526 Fable P2-2: `could_be_uuid_substring_str` accepts BOTH lowercase and uppercase hex
    /// substrings so case-sensitive parent-struct trigram guards never falsely prune uppercase UUIDs.
    #[test]
    fn nan_6526_fable_p2_2_could_be_uuid_substring_handles_uppercase_hex() {
        assert!(could_be_uuid_substring_str("550e8400-e29b"));
        assert!(could_be_uuid_substring_str("550E8400-E29B"));
        assert!(could_be_uuid_substring_str("550E8400-e29b-41D4-A716-446655440000"));
        assert!(!could_be_uuid_substring_str("ZZZZ-1234"));
        assert!(!could_be_uuid_substring_str("550E8400--E29B"));
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Parser for piped query syntax using nom combinators
//!
//! Grammar (EBNF):
//! ```ebnf
//! query       = search_term { "|" command } ;
//! search_term = keyword_search | regex_filter | field_filter | "(" query ")" ;
//! keyword_search = word { word } ;
//! regex_filter = field_name ("=" | "!=") "/" regex_pattern "/" ;
//! field_filter = field_name comparator value ;
//! comparator  = "=" | "!=" | ">" | "<" | ">=" | "<=" ;
//! command     = stats_cmd | where_cmd | sort_cmd | head_cmd | tail_cmd | timechart_cmd | table_cmd ;
//! ```

mod commands_core;
#[doc(hidden)]
pub use commands_core::search_wildcards_to_like;
mod commands_enrichment;
mod commands_extended;
mod commands_security;
pub(crate) use commands_security::anomaly_aggregation_function;
mod error;
mod eval_expr;
mod search_expr;
mod values;
pub(crate) use values::{
    field_name, field_name_with_wildcard, filter_value, is_valid_quoted_search_field_name,
};

#[cfg(test)]
mod tests;

pub use error::ParseError;
use error::{convert_error, rewrite_spl_escaped_double_quote};

use nom::{
    bytes::complete::tag_no_case,
    character::complete::{char, multispace0, multispace1},
    combinator::{all_consuming, opt},
    multi::many0,
    sequence::{delimited, preceded, terminated},
    Finish, IResult, Parser,
};

use super::ast::*;
use commands_core::command;
use search_expr::search_expr;

type ParseResult<'a, T> = IResult<&'a str, T>;

/// Maximum nesting depth for expressions to prevent stack overflow (C3)
const MAX_NESTING_DEPTH: usize = 50;

/// Maximum number of pipe commands allowed in a single query to prevent DoS
/// via CTE explosion (each pipe generates a SQL CTE stage)
const MAX_PIPE_COMMANDS: usize = 25;

/// Maximum length of a single operator/term chain — AND/OR boolean chains and
/// eval arithmetic/logical/comparison chains. Each term becomes one level of a
/// LEFT-NESTED AST, and many recursive walks (in-memory eval/where evaluation,
/// `PrettyPrint`, the audit source-scope gate, command extraction) descend that
/// spine, so an unbounded chain stack-overflows the worker process — an
/// uncatchable abort. The parser builds these via `many0(...).fold(...)`, which
/// is iterative and therefore NOT bounded by `MAX_NESTING_DEPTH` (that guard
/// only covers parenthesis/subsearch recursion). NAN-2010 (D: F13/F14/F30/F31).
const MAX_CHAIN_LEN: usize = 1024;

/// Absolute raw-query length cap (bytes), enforced before parsing as a cheap DoS
/// backstop that bounds total work/AST size regardless of shape. Generous — far
/// above any legitimate query (large IN/IOC lists included). NAN-2010.
const MAX_QUERY_LEN: usize = 1_048_576;

/// Maximum operator-chain fold steps in one parse attempt (NAN-4917). Every
/// fold adds one level to a left-nested spine, so this bounds the depth of any
/// tree the parser can MATERIALIZE — including one that is later rejected or
/// abandoned on backtrack, whose compiler-generated (recursive) `Drop` would
/// otherwise overflow: 50 parenthesis levels × 1024-term chains at each of the
/// six eval precedence levels is a ~300k-deep spine. Generous for real queries
/// (sixteen full 1024-term chains); the post-parse `MAX_AST_DEPTH` budget is
/// the tighter admission limit.
const MAX_FOLD_STEPS: usize = 16 * 1024;

/// Maximum `query` (pipeline) parses in one parse attempt: the root plus every
/// `join`/`append`/`IN [ … ]` subsearch, re-parses on backtrack included
/// (f005). A linear parse enters `query` once per subsearch, so this is far
/// above any real query, but it bounds the total work if some grammar
/// ambiguity re-parses nested subsearches: without it that cost doubles per
/// nesting level and a short query pinned a worker for minutes.
const MAX_QUERY_PARSES: usize = 1024;

thread_local! {
    static NESTING_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Fold steps consumed by the current parse attempt (see MAX_FOLD_STEPS).
    static FOLD_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// `query` entries in the current parse attempt (see MAX_QUERY_PARSES).
    static QUERY_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Human-readable reason for the last limit `Failure` raised by the parser
    /// (pipe-stage / fold budget). Consumed by `parse_query` so the error says
    /// which limit tripped instead of the generic nesting message.
    static LIMIT_MESSAGE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Reset the per-attempt parser budgets.
fn reset_parse_budgets() {
    NESTING_DEPTH.with(|d| d.set(0));
    FOLD_STEPS.with(|d| d.set(0));
    QUERY_PARSES.with(|d| d.set(0));
    LIMIT_MESSAGE.with(|m| *m.borrow_mut() = None);
}

/// Read text a second time without charging it to the budgets again. The
/// limits still hold while it runs.
fn uncharged<T>(read: impl FnOnce() -> T) -> T {
    let (steps, parses) = (FOLD_STEPS.get(), QUERY_PARSES.get());
    let result = read();
    FOLD_STEPS.set(steps);
    QUERY_PARSES.set(parses);
    result
}

/// Raise a non-backtracking limit failure carrying `message`.
fn limit_failure(input: &str, message: String) -> nom::Err<nom::error::Error<&str>> {
    LIMIT_MESSAGE.with(|m| *m.borrow_mut() = Some(message));
    nom::Err::Failure(nom::error::Error::new(input, nom::error::ErrorKind::TooLarge))
}

/// Increment nesting depth and return error if exceeded.
/// Returns a guard that decrements on drop.
fn enter_nesting(input: &str) -> Result<NestingGuard, nom::Err<nom::error::Error<&str>>> {
    let depth = NESTING_DEPTH.with(|d| {
        let current = d.get();
        d.set(current + 1);
        current + 1
    });
    if depth > MAX_NESTING_DEPTH {
        NESTING_DEPTH.with(|d| d.set(d.get() - 1));
        return Err(nom::Err::Failure(nom::error::Error::new(
            input,
            nom::error::ErrorKind::TooLarge,
        )));
    }
    Ok(NestingGuard)
}

struct NestingGuard;

impl Drop for NestingGuard {
    fn drop(&mut self) {
        NESTING_DEPTH.with(|d| d.set(d.get() - 1));
    }
}

/// `s` starts with ASCII `prefix`, ignoring ASCII case, without allocating.
///
/// Security review 2026-11-08 (NAN-5024): lookahead checks used to call
/// `remaining.to_uppercase()` / `to_ascii_lowercase()` on the WHOLE rest of the
/// query to test a 3-7 byte keyword. Done once per term inside a `many0`
/// chain that is O(n^2) in query length. Equivalent for every input: only the
/// first `prefix.len()` bytes are compared, and a non-ASCII byte there can
/// never equal an ASCII prefix byte under either the old or the new test.
#[inline]
pub(super) fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Reject an over-long operator/term chain (see [`MAX_CHAIN_LEN`]) at parse time,
/// before the `many0(...).fold(...)` combinators build a deep left-nested AST
/// that a later recursive walk would stack-overflow on. Returns a nom `Failure`
/// (halts backtracking) so the query is rejected with a clean parse error.
fn check_chain_len(input: &str, len: usize) -> Result<(), nom::Err<nom::error::Error<&str>>> {
    let steps = FOLD_STEPS.with(|d| {
        let next = d.get().saturating_add(len);
        d.set(next);
        next
    });
    if steps > MAX_FOLD_STEPS {
        return Err(limit_failure(
            input,
            format!(
                "Query too complex: more than {MAX_FOLD_STEPS} chained operators in total. \
                 Use `field IN (...)` for long value lists or split the query."
            ),
        ));
    }
    if len > MAX_CHAIN_LEN {
        return Err(nom::Err::Failure(nom::error::Error::new(
            input,
            nom::error::ErrorKind::TooLarge,
        )));
    }
    Ok(())
}

/// Strip comments from query input
/// Handles:
/// - Single-line comments: // comment (to end of line)
/// - Block comments: /* comment */
///
/// A comment opener counts only at a token boundary: the start of the input
/// or after whitespace, outside quotes. So a bare URL (`http://x/y`, the
/// `//` follows `:`), a URL glob (`/path/*`) and an escaped-slash regex
/// literal (`/a\//`) are query text, not comments (lane A review, P2-6).
pub fn strip_comments(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    let mut in_string = false;
    let mut string_char = '"';
    // Last source character seen (None at the start of the input).
    let mut prev: Option<char> = None;
    // The end of the last `unmapped."…\"…"` key, which is copied whole.
    let mut key_end = 0usize;

    while let Some((at, c)) = chars.next() {
        if at < key_end {
            result.push(c);
            prev = Some(c);
            continue;
        }
        if !in_string {
            if let Some(len) = escaped_key_len(&input[at..], prev) {
                key_end = at + len;
                result.push(c);
                prev = Some(c);
                continue;
            }
        }
        let at_boundary = prev.is_none_or(char::is_whitespace);
        prev = Some(c);
        // Track string state to avoid stripping "comments" inside strings
        if !in_string && (c == '"' || c == '\'') {
            in_string = true;
            string_char = c;
            result.push(c);
            continue;
        }

        if in_string {
            result.push(c);
            // The matching quote always closes the string; a backslash is a
            // literal char and does NOT escape it (mirrors values.rs — so a
            // trailing `\` in a Windows path doesn't swallow the close). NAN-1157.
            if c == string_char {
                in_string = false;
            }
            continue;
        }

        // Check for comments
        if c == '/' && at_boundary {
            match chars.peek() {
                Some(&(_, '/')) => {
                    // Single-line comment: skip to end of line
                    chars.next(); // consume second /
                    while let Some(&(_, next)) = chars.peek() {
                        if next == '\n' || next == '\r' {
                            break;
                        }
                        chars.next();
                    }
                    // Add a space to separate tokens that were around the comment
                    result.push(' ');
                }
                Some(&(_, '*')) => {
                    // Block comment: skip to */
                    chars.next(); // consume *
                    while let Some((_, next)) = chars.next() {
                        if next == '*' {
                            if matches!(chars.peek(), Some((_, '/'))) {
                                chars.next(); // consume /
                                break;
                            }
                        }
                    }
                    // Add a space to separate tokens
                    result.push(' ');
                }
                _ => {
                    // Not a comment, just a regular /
                    result.push(c);
                }
            }
        } else {
            result.push(c);
        }
    }

    result
}

/// Length of an `unmapped."…"` field at the start of `rest` whose key holds a
/// backslash escape, or `None`.
///
/// Such a key is the one place where `\"` does not end a quoted text, so the
/// scanners that run before the parser (comments, time modifiers, subsearch
/// brackets) must step over it whole. Reading its `\"` as a closing quote
/// turned the rest of the query inside out (NAN-6307). The parser's own
/// `field_name` decides where the field ends.
fn escaped_key_len(rest: &str, prev: Option<char>) -> Option<usize> {
    /// No event key comes near this; it keeps the scan linear.
    const LONGEST_KEY: usize = 1024;
    if !rest.starts_with("unmapped.")
        || prev.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '~'))
    {
        return None;
    }
    let mut end = rest.len().min(LONGEST_KEY);
    while !rest.is_char_boundary(end) {
        end -= 1;
    }
    let (after, _) = values::field_name(&rest[..end]).ok()?;
    let field = &rest[..end - after.len()];
    (field.contains('"') && field.contains('\\')).then_some(field.len())
}

/// Parse one `where` filter that is the whole of `input`.
///
/// The printer calls this between parses, so it has budgets of its own: what an
/// earlier query used up must not change how this one is spelled.
pub(crate) fn where_filter(input: &str) -> Option<SearchExpr> {
    let (depth, steps, parses) = (NESTING_DEPTH.get(), FOLD_STEPS.get(), QUERY_PARSES.get());
    let message = LIMIT_MESSAGE.take();
    reset_parse_budgets();
    let filter = match search_expr::where_expr(input) {
        Ok(("", expr)) => Some(expr),
        _ => None,
    };
    NESTING_DEPTH.set(depth);
    FOLD_STEPS.set(steps);
    QUERY_PARSES.set(parses);
    LIMIT_MESSAGE.set(message);
    filter
}

/// Strip earliest/latest time modifiers from query input.
/// Removes `earliest=<value>` and `latest=<value>` tokens from the search expression —
/// these are time-range controls handled by the UI/API TimeRange parameter, not by the parser.
/// Values can be: -24h, -1d, -7d@d, now, @d, etc. (relative or snap-to time specs)
fn strip_time_modifiers(input: &str) -> String {
    split_time_modifiers(input).0
}

/// NAN-3337: the first `earliest=`/`latest=` token that sits inside a
/// `[...]` subsearch. Only the OUTER query's modifiers set the search time
/// range; a subsearch has no time range of its own, so a modifier there used
/// to be stripped silently (the subsearch ran over the outer range) while the
/// service applied it to the OUTER range. Both were wrong answers.
pub(crate) fn subsearch_time_modifier(input: &str) -> Option<String> {
    split_time_modifiers(input).2.into_iter().next()
}

/// Scan from an opening quote (`"` or `'`) at `bytes[open_idx]` and return the
/// byte index of the closing quote, or `bytes.len()` if the string is unterminated.
///
/// Mirrors nPL's NAN-1157 rule while remaining compatible with SPL-style `\"`
/// recovery (`rex field=message "\"name\":\"(?<v>[^\"]+)\"" | head 1`):
/// - Inside `'...'`, backslash is always literal and the first `'` closes.
/// - Inside `"..."`, a `"` preceded by an even run of backslashes always closes.
///   A `"` preceded by an odd run of backslashes (`\"`) closes when no earlier
///   interior `\"` has been seen in this literal AND the following byte is EOF,
///   whitespace, `|`, `)`, `,`, `;`, or `]` (at zero inner bracket depth) — so
///   Windows trailing-backslash paths like `"C:\Windows\System32\" earliest=-7d`
///   and `"C:\Windows\System32\" | stats count` close cleanly without swallowing
///   modifiers or pipes.
pub fn scan_npl_quoted_end(bytes: &[u8], open_idx: usize) -> usize {
    let Some(&q) = bytes.get(open_idx) else {
        return bytes.len();
    };
    if q == b'\'' {
        let mut i = open_idx + 1;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                return i;
            }
            i += 1;
        }
        return bytes.len();
    }

    let mut i = open_idx + 1;
    let mut slash_run = 0usize;
    let mut inner_brackets = 0usize;
    let mut saw_interior_escaped_quote = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => slash_run += 1,
            b'"' => {
                if slash_run.is_multiple_of(2) {
                    return i;
                }
                let after = bytes.get(i + 1).copied();
                let at_delim = after.is_none()
                    || matches!(
                        after,
                        Some(b' ' | b'\t' | b'\r' | b'\n' | b'|' | b')' | b',' | b';')
                    )
                    || (after == Some(b']') && inner_brackets == 0);
                if after.is_none() || (!saw_interior_escaped_quote && at_delim) {
                    return i;
                }
                saw_interior_escaped_quote = true;
                slash_run = 0;
            }
            b'[' => {
                inner_brackets += 1;
                slash_run = 0;
            }
            b']' => {
                inner_brackets = inner_brackets.saturating_sub(1);
                slash_run = 0;
            }
            _ => slash_run = 0,
        }
        i += 1;
    }
    bytes.len()
}

/// Effective `[...]` nesting depth at every byte of `input`, quote-aware.
/// A whole-query wrapper (`[search …]`, accepted by the parser as a standalone
/// subsearch) is not a subsearch and does not count.
pub(crate) fn subsearch_depths(input: &str) -> Vec<u32> {
    let bytes = input.as_bytes();
    let mut depths = vec![0u32; bytes.len()];
    let mut depth = 0u32;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        // Quote-aware scan honoring NAN-1157 trailing-backslash Windows paths.
        if b == b'"' || b == b'\'' {
            let close = scan_npl_quoted_end(bytes, i);
            let end = if close < bytes.len() { close + 1 } else { bytes.len() };
            for d in &mut depths[i..end] {
                *d = depth;
            }
            i = end;
            continue;
        }
        if b == b'u' {
            let prev = input[..i].chars().next_back();
            if let Some(len) = escaped_key_len(&input[i..], prev) {
                depths[i..i + len].fill(depth);
                i += len;
                continue;
            }
        }
        // Outside quotes, a backslash escapes the next byte (`\[`, `\"`).
        if b == b'\\' && i + 1 < bytes.len() {
            depths[i] = depth;
            depths[i + 1] = depth;
            i += 2;
            continue;
        }
        match b {
            b'[' => depth += 1,
            b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        depths[i] = depth;
        i += 1;
    }
    let start = input.len() - input.trim_start().len();
    let end = input.trim_end().len();
    let wrapped = end > start + 1
        && bytes[start] == b'['
        && bytes[end - 1] == b']'
        && depths[start..end - 1].iter().all(|d| *d >= 1);
    if wrapped {
        for d in &mut depths {
            *d = d.saturating_sub(1);
        }
    }
    depths
}

/// Extract the literal `earliest=`/`latest=` modifier tokens from query input,
/// preserving their original text (e.g. `earliest=-12h`).
///
/// Because `parse_query` strips these tokens (they are TimeRange controls, not
/// AST nodes), any rewrite that round-trips through `parse_query` +
/// `PrettyPrint` would silently drop them. Callers that rewrite a query but must
/// preserve the analyst's time window (e.g. access-control enforcement) re-append
/// these so the downstream search layer still sees them (NAN-1453).
#[doc(hidden)]
pub fn extract_time_modifier_tokens(input: &str) -> Vec<String> {
    split_time_modifiers(input).1
}

/// Split `earliest=`/`latest=` time modifiers out of the query input.
///
/// Returns `(query_without_modifiers, modifier_tokens)`. The scanner is
/// quote-aware so it never strips a modifier-looking substring that lives inside
/// a quoted value. Capture and strip share this single implementation so the two
/// can never drift out of sync.
///
/// Modifiers inside a `[...]` subsearch are NOT stripped: they are returned
/// in the third element and left in place, and `parse_query` rejects them
/// (NAN-3337).
#[doc(hidden)]
pub fn split_time_modifiers(input: &str) -> (String, Vec<String>, Vec<String>) {
    let mut result = String::with_capacity(input.len());
    let mut tokens = Vec::new();
    let mut nested = Vec::new();
    let depths = subsearch_depths(input);
    let mut remaining = input;

    while !remaining.is_empty() {
        // Check if we're inside a quoted string — don't strip there (NAN-1157 aware)
        if remaining.starts_with('"') || remaining.starts_with('\'') {
            let close = scan_npl_quoted_end(remaining.as_bytes(), 0);
            let end = if close < remaining.len() {
                close + 1
            } else {
                remaining.len()
            };
            result.push_str(&remaining[..end]);
            remaining = &remaining[end..];
            continue;
        }

        if let Some(len) = escaped_key_len(remaining, result.chars().next_back()) {
            result.push_str(&remaining[..len]);
            remaining = &remaining[len..];
            continue;
        }

        // A backslash escapes the next character outside quotes too (`\[`,
        // `\"`): it can neither open a quote nor start a modifier.
        if remaining.starts_with('\\') {
            let mut chars = remaining.chars();
            let escaped: String = chars.by_ref().take(2).collect();
            result.push_str(&escaped);
            remaining = chars.as_str();
            continue;
        }

        // Check for earliest= or latest= (case-insensitive), only at a word
        // boundary: `is_latest=true` / `x.earliest=1` are ordinary filters
        // (NAN-3340: the whole token is now validated, so a mid-word match
        // would turn a field filter into an "invalid time modifier" error).
        let at_boundary = result
            .chars()
            .next_back()
            .is_none_or(|prev| !(prev.is_alphanumeric() || prev == '_' || prev == '.'));
        let starts_modifier = |prefix: &str| {
            remaining
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        };
        if at_boundary && (starts_modifier("earliest=") || starts_modifier("latest=")) {
            let eq_pos = remaining.find('=').unwrap();
            let after_eq = &remaining[eq_pos + 1..];
            // Consume the value: everything up to the next whitespace, pipe, or closing bracket
            let value_end = after_eq
                .find(|c: char| c.is_whitespace() || c == '|' || c == ']')
                .unwrap_or(after_eq.len());
            let token = &remaining[..eq_pos + 1 + value_end];
            if depths[input.len() - remaining.len()] > 0 {
                nested.push(token.to_string());
                result.push_str(token);
                remaining = &after_eq[value_end..];
                continue;
            }
            // Capture the full literal token (`earliest=-12h`) before advancing.
            tokens.push(token.to_string());
            remaining = &after_eq[value_end..];
            // Add a space to keep tokens separated
            result.push(' ');
            continue;
        }

        // Regular character — pass through
        let c = remaining.chars().next().unwrap();
        result.push(c);
        remaining = &remaining[c.len_utf8()..];
    }

    (result, tokens, nested)
}

/// Parse a piped query string into an AST
pub fn parse_query(input: &str) -> Result<Query, ParseError> {
    // NAN-4917: guaranteed stack budget for the parse + post-parse validation.
    super::complexity::with_query_stack(|| parse_query_unguarded(input))
}

/// Default bounded entry capacity of the global [`CompiledQueryCache`] (`4,096` ASTs).
pub const COMPILED_QUERY_CACHE_CAPACITY: usize = 4_096;
/// Default number of lock-striped LRU shards in [`CompiledQueryCache`].
pub const COMPILED_QUERY_CACHE_SHARDS: usize = 16;
/// Maximum raw nPL input byte length eligible for [`CompiledQueryCache`] (`16 KiB`).
/// Queries larger than this bypass the cache so giant ad-hoc IOC lists never bloat RAM.
pub const COMPILED_QUERY_CACHE_MAX_INPUT_BYTES: usize = 16 * 1024;

/// Telemetry snapshot for a [`CompiledQueryCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompiledQueryCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub bypasses: u64,
    pub entries: usize,
    pub capacity: usize,
}

struct QueryLruNode {
    key: String,
    value: std::sync::Arc<Query>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Safe, zero-`unsafe` O(1) bounded LRU shard storing `String -> Arc<Query>`.
struct QueryLruShard {
    capacity: usize,
    map: std::collections::HashMap<String, usize>,
    nodes: Vec<Option<QueryLruNode>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl QueryLruShard {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: std::collections::HashMap::with_capacity(capacity.min(256)),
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
            let node = self.nodes[idx].as_mut().expect("query lru node present");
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
            let node = self.nodes[idx].as_mut().expect("query lru node present");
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

    fn get(&mut self, key: &str) -> Option<std::sync::Arc<Query>> {
        let &idx = self.map.get(key)?;
        self.touch(idx);
        self.nodes[idx]
            .as_ref()
            .map(|n| std::sync::Arc::clone(&n.value))
    }

    fn pop_lru(&mut self) -> bool {
        let Some(tail_idx) = self.tail else {
            return false;
        };
        self.unlink(tail_idx);
        if let Some(node) = self.nodes[tail_idx].take() {
            self.map.remove(&node.key);
            self.free.push(tail_idx);
            true
        } else {
            false
        }
    }

    /// Insert `key -> value` if not already present (returning the resident `Arc<Query>` and
    /// whether a single LRU entry was evicted).
    fn insert_or_get(
        &mut self,
        key: String,
        value: std::sync::Arc<Query>,
    ) -> (std::sync::Arc<Query>, bool) {
        if self.capacity == 0 {
            return (value, false);
        }
        if let Some(&idx) = self.map.get(&key) {
            self.touch(idx);
            let existing = self.nodes[idx]
                .as_ref()
                .map(|n| std::sync::Arc::clone(&n.value))
                .unwrap_or(value);
            return (existing, false);
        }
        let evicted = if self.map.len() >= self.capacity {
            self.pop_lru()
        } else {
            false
        };
        let slot = if let Some(s) = self.free.pop() {
            self.nodes[s] = Some(QueryLruNode {
                key: key.clone(),
                value: std::sync::Arc::clone(&value),
                prev: None,
                next: None,
            });
            s
        } else {
            let s = self.nodes.len();
            self.nodes.push(Some(QueryLruNode {
                key: key.clone(),
                value: std::sync::Arc::clone(&value),
                prev: None,
                next: None,
            }));
            s
        };
        self.map.insert(key, slot);
        self.push_front(slot);
        (value, evicted)
    }

    fn clear(&mut self) {
        self.map.clear();
        self.nodes.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
    }
}

/// Thread-safe, lock-striped bounded LRU cache mapping raw nPL query strings to parsed
/// `Arc<Query>` ASTs (NAN-6092).
///
/// - Bounded total capacity (default [`COMPILED_QUERY_CACHE_CAPACITY`] = `4,096`) split across
///   independent LRU shards to minimize lock contention across concurrent search threads.
/// - Queries larger than [`COMPILED_QUERY_CACHE_MAX_INPUT_BYTES`] (`16 KiB`) bypass the cache.
/// - Parse errors are never cached; parsing runs strictly outside shard locks.
pub struct CompiledQueryCache {
    shards: Vec<std::sync::Mutex<QueryLruShard>>,
    hasher: std::collections::hash_map::RandomState,
    capacity: usize,
    max_input_bytes: usize,
    hits: std::sync::atomic::AtomicU64,
    misses: std::sync::atomic::AtomicU64,
    evictions: std::sync::atomic::AtomicU64,
    bypasses: std::sync::atomic::AtomicU64,
}

impl Default for CompiledQueryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CompiledQueryCache {
    /// Construct a [`CompiledQueryCache`] with the production defaults (`4,096` entries across
    /// `16` shards, `16 KiB` max cached query length).
    pub fn new() -> Self {
        Self::with_config(
            COMPILED_QUERY_CACHE_CAPACITY,
            COMPILED_QUERY_CACHE_SHARDS,
            COMPILED_QUERY_CACHE_MAX_INPUT_BYTES,
        )
    }

    /// Construct a [`CompiledQueryCache`] with a custom total entry capacity (uses 1 shard for
    /// small capacities `< 256` to provide exact global LRU ordering, and 16 shards for `>= 256`).
    pub fn with_capacity(capacity: usize) -> Self {
        let shards = if capacity >= 256 {
            COMPILED_QUERY_CACHE_SHARDS
        } else {
            1
        };
        Self::with_config(capacity, shards, COMPILED_QUERY_CACHE_MAX_INPUT_BYTES)
    }

    /// Construct a [`CompiledQueryCache`] with explicit capacity, shard count, and max input bytes.
    pub fn with_config(capacity: usize, num_shards: usize, max_input_bytes: usize) -> Self {
        let shard_count = if capacity == 0 {
            1
        } else {
            num_shards.max(1).min(capacity)
        };
        let base = capacity / shard_count;
        let rem = capacity % shard_count;
        let mut shards = Vec::with_capacity(shard_count);
        for i in 0..shard_count {
            let cap = base + usize::from(i < rem);
            shards.push(std::sync::Mutex::new(QueryLruShard::new(cap)));
        }
        Self {
            shards,
            hasher: std::collections::hash_map::RandomState::new(),
            capacity,
            max_input_bytes,
            hits: std::sync::atomic::AtomicU64::new(0),
            misses: std::sync::atomic::AtomicU64::new(0),
            evictions: std::sync::atomic::AtomicU64::new(0),
            bypasses: std::sync::atomic::AtomicU64::new(0),
        }
    }

    #[inline]
    fn shard_index(&self, input: &str) -> usize {
        use std::hash::{BuildHasher, Hash, Hasher};
        if self.shards.len() == 1 {
            return 0;
        }
        let mut h = self.hasher.build_hasher();
        input.hash(&mut h);
        (h.finish() as usize) % self.shards.len()
    }

    /// Parse `input` into a shared `Arc<Query>`, serving cached ASTs in O(1) on hit and
    /// bypassing the cache for oversized inputs (`> max_input_bytes`) or parse errors.
    pub fn get_or_parse(&self, input: &str) -> Result<std::sync::Arc<Query>, ParseError> {
        use std::sync::atomic::Ordering;
        if self.capacity == 0 || input.len() > self.max_input_bytes {
            self.bypasses.fetch_add(1, Ordering::Relaxed);
            return parse_query(input).map(std::sync::Arc::new);
        }

        let shard_idx = self.shard_index(input);
        {
            let mut guard = self.shards[shard_idx]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(input) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(cached);
            }
        }

        // Parse strictly outside shard locks so heavy queries never block concurrent hits.
        let parsed = match parse_query(input) {
            Ok(q) => q,
            Err(err) => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };

        let ast = std::sync::Arc::new(parsed);
        let (resident, evicted) = {
            let mut guard = self.shards[shard_idx]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.insert_or_get(input.to_owned(), ast)
        };
        if evicted {
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        Ok(resident)
    }

    /// Total cached AST entries across all shards.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    /// Returns `true` when no ASTs are cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Configured maximum entry capacity across all shards.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Configured maximum raw input byte length eligible for caching.
    #[inline]
    pub fn max_input_bytes(&self) -> usize {
        self.max_input_bytes
    }

    /// Clear all cached AST entries across every shard.
    pub fn clear(&self) {
        for shard in &self.shards {
            shard.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    /// Return a relaxed telemetry snapshot of hits, misses, evictions, bypasses, and occupancy.
    pub fn stats(&self) -> CompiledQueryCacheStats {
        use std::sync::atomic::Ordering;
        CompiledQueryCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            bypasses: self.bypasses.load(Ordering::Relaxed),
            entries: self.len(),
            capacity: self.capacity,
        }
    }
}

static GLOBAL_COMPILED_QUERY_CACHE: std::sync::LazyLock<CompiledQueryCache> =
    std::sync::LazyLock::new(CompiledQueryCache::new);

/// Access the process-wide bounded sharded LRU [`CompiledQueryCache`].
pub fn global_compiled_query_cache() -> &'static CompiledQueryCache {
    &GLOBAL_COMPILED_QUERY_CACHE
}

/// Snapshot telemetry counters for the global [`CompiledQueryCache`].
pub fn compiled_query_cache_stats() -> CompiledQueryCacheStats {
    GLOBAL_COMPILED_QUERY_CACHE.stats()
}

/// Parse an nPL query string via the process-wide bounded sharded LRU [`CompiledQueryCache`].
///
/// Returns an `Arc<Query>` structurally identical to [`parse_query`], caching queries up to
/// [`COMPILED_QUERY_CACHE_MAX_INPUT_BYTES`] (`16 KiB`) in a `4,096`-entry sharded LRU cache
/// and bypassing the cache cleanly for oversized queries or syntax errors.
pub fn parse_query_cached(input: &str) -> Result<std::sync::Arc<Query>, ParseError> {
    GLOBAL_COMPILED_QUERY_CACHE.get_or_parse(input)
}

fn parse_query_unguarded(input: &str) -> Result<Query, ParseError> {
    // Reset nesting depth / fold / limit-message state at the start of each parse
    reset_parse_budgets();

    // NAN-2010: reject an absurdly long query before doing any work — a cheap
    // DoS backstop that bounds total AST size regardless of shape.
    if input.len() > MAX_QUERY_LEN {
        return Err(ParseError {
            message: format!(
                "Query too long: {} bytes exceeds limit of {}",
                input.len(),
                MAX_QUERY_LEN
            ),
            position: 0,
            line: 1,
            column: 1,
            token: None,
            context_before: None,
            expected: vec![],
            suggestions: vec![],
            full_query: None,
        });
    }

    // Strip comments before parsing
    // Handle // single-line comments and /* */ block comments
    let without_comments = strip_comments(input);

    // Normalize the input: replace newlines with spaces
    let normalized: String = without_comments
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    // Strip earliest=X / latest=X time modifiers — handled by the search UI/API
    // via TimeRange, not by the query parser.
    if let Some(token) = subsearch_time_modifier(&normalized) {
        return Err(ParseError {
            message: format!(
                "`{token}` inside a [ ... ] subsearch is not supported: a subsearch runs over the \
                 search's own time range. Remove it, or bound the subsearch with `where` stages such as \
                 `| where time >= now() - INTERVAL 3 HOUR | where time < now() - INTERVAL 2 HOUR`."
            ),
            position: 0,
            line: 1,
            column: 1,
            token: Some(token),
            context_before: None,
            expected: vec![],
            suggestions: vec![],
            full_query: Some(input.to_string()),
        });
    }
    // NAN-3340: validate each WHOLE modifier token. The search layer used to
    // read only a `-7d` prefix and leave `@d` behind as a search term, so a
    // snapped or malformed modifier silently searched the wrong window.
    for token in extract_time_modifier_tokens(&normalized) {
        if let Err(message) = super::time_modifiers::resolve(&token, chrono::Utc::now()) {
            return Err(ParseError {
                message,
                position: 0,
                line: 1,
                column: 1,
                token: Some(token),
                context_before: None,
                expected: vec![],
                suggestions: vec![],
                full_query: Some(input.to_string()),
            });
        }
    }
    let normalized = strip_time_modifiers(&normalized);
    let normalized = normalized.trim();

    if normalized.is_empty() {
        return Err(ParseError {
            message: "Empty query".to_string(),
            position: 0,
            line: 1,
            column: 1,
            token: None,
            context_before: None,
            expected: vec!["search expression".to_string()],
            suggestions: vec![],
            full_query: Some(input.to_string()),
        });
    }

    // Handle standalone subsearch: [search ...] — strip outer brackets.
    // This is a simple heuristic (not balanced-bracket matching) but safe because
    // all_consuming(query) will reject malformed inner content anyway.
    let normalized = if normalized.starts_with('[') && normalized.ends_with(']') {
        &normalized[1..normalized.len() - 1]
    } else {
        normalized
    };

    let parsed = match all_consuming(query).parse(normalized).finish() {
        Ok((_, parsed_query)) => validate_pipe_depth(parsed_query, input),
        Err(error) => {
            // SPL compatibility without regressing NAN-1157: valid historic nPL
            // (especially `file_path="C:\Windows\"`) already returned above.
            // Only a failed parse at the familiar `\"` trap gets bounded
            // retries after rewriting each affected literal to nPL's equivalent
            // delimiter. One retry was not enough for a normal SPL pipeline
            // containing two `rex` stages: the first pattern was repaired, the
            // second failed, and the whole original query was rejected.
            let original_error = error;
            // NAN-4917: keep the primary attempt's limit reason (a retry may
            // overwrite the thread-local).
            let limit_message = LIMIT_MESSAGE.with(|m| m.borrow_mut().take());
            let mut recovery_input = normalized.to_string();
            let mut position = normalized.len().saturating_sub(original_error.input.len());
            for _ in 0..MAX_PIPE_COMMANDS {
                let Some((rewritten, _)) =
                    rewrite_spl_escaped_double_quote(&recovery_input, position)
                else {
                    break;
                };
                if rewritten == recovery_input {
                    break;
                }
                reset_parse_budgets();
                let attempt = {
                    let mut recovery_parser = all_consuming(query);
                    recovery_parser.parse(rewritten.as_str()).finish()
                };
                match attempt {
                    Ok((_, parsed_query)) => return validate_pipe_depth(parsed_query, input),
                    Err(next_error) => {
                        position = rewritten.len().saturating_sub(next_error.input.len());
                        drop(next_error);
                        recovery_input = rewritten;
                    }
                }
            }
            // Recovery is invisible unless the complete query succeeds. If an
            // unrelated syntax problem remains, keep the original query and
            // its original SPL-quote guidance in the diagnostic.
            if original_error.code == nom::error::ErrorKind::TooLarge {
                if let Some(message) = limit_message {
                    return Err(ParseError {
                        message,
                        position: 0,
                        line: 1,
                        column: 1,
                        token: None,
                        context_before: None,
                        expected: vec![],
                        suggestions: vec![],
                        full_query: Some(input.to_string()),
                    });
                }
            }
            Err(convert_error(normalized, original_error))
        }
    };
    parsed
}

/// Enforce the CTE-depth bound identically for the primary parse and the one
/// SPL-compatibility retry.
fn validate_pipe_depth(parsed_query: Query, input: &str) -> Result<Query, ParseError> {
    let pipe_count = count_pipe_commands(&parsed_query);
    if pipe_count > MAX_PIPE_COMMANDS {
        return Err(ParseError {
            message: format!(
                "Query too complex: maximum {} pipe commands allowed (found {})",
                MAX_PIPE_COMMANDS, pipe_count
            ),
            position: 0,
            line: 1,
            column: 1,
            token: None,
            context_before: None,
            expected: vec![],
            suggestions: vec![],
            full_query: Some(input.to_string()),
        });
    }
    // NAN-4917: whole-query depth + alias-inlined size budget. Lives here so the
    // primary parse and the SPL-compat retry — and therefore every consumer of
    // `parse_query` (batch + stream search, explain, detection compilation) —
    // share one guard.
    if let Err(message) = super::complexity::check_query_complexity(&parsed_query) {
        return Err(ParseError {
            message,
            position: 0,
            line: 1,
            column: 1,
            token: None,
            context_before: None,
            expected: vec![],
            suggestions: vec![],
            full_query: Some(input.to_string()),
        });
    }
    Ok(parsed_query)
}

// ============================================================================
// Top-level parsers
// ============================================================================

/// Parse a complete query (search with optional piped commands)
/// Handles optional leading "search" keyword (PPL compatibility)
/// Also handles generating commands that start with | (e.g., | inputlookup ...)
/// and bare leading commands with no pipe (e.g., stats count by src_ip) — NAN-1843
fn query(input: &str) -> ParseResult<'_, Query> {
    // f005: bound total subsearch (re-)parsing per attempt.
    let parses = QUERY_PARSES.with(|d| {
        let n = d.get() + 1;
        d.set(n);
        n
    });
    if parses > MAX_QUERY_PARSES {
        return Err(limit_failure(
            input,
            format!(
                "Query too complex: subsearches were parsed more than {MAX_QUERY_PARSES} times \
                 (deeply nested join/append/IN [...] subsearches)"
            ),
        ));
    }
    // Optionally consume leading "search" keyword (common in subsearches)
    // e.g., [search status=500] or just [status=500]
    let (input, explicit_search) = opt(terminated(tag_no_case("search"), multispace1)).parse(input)?;

    // Three entry shapes:
    //   | stats ...   generating command, explicit leading pipe
    //   stats ...     bare leading command (NAN-1843), implicit `* |`
    //   status=500    search expression
    // The first two share an implicit `*` source.
    //
    // An explicit `search` keyword means the user asked for a keyword search, so
    // it suppresses bare-command recognition — `search top user` hunts for those
    // words, it does not run `| top user`.
    let leading = if explicit_search.is_some() {
        None
    } else {
        leading_command(input).ok()
    };

    let (input, search, mut commands) = if input.trim_start().starts_with('|') {
        (input, SearchExpr::Keyword("*".to_string()), Vec::new())
    } else if let Some((rest, cmd)) = leading {
        (rest, SearchExpr::Keyword("*".to_string()), vec![cmd])
    } else {
        let (rest, search) = search_expr(input)?;
        (rest, search, Vec::new())
    };

    let (input, piped) = many0(preceded(
        delimited(multispace0, char('|'), multispace0),
        command,
    ))
    .parse(input)?;
    commands.extend(piped);

    // NAN-4917: enforce the stage cap HERE, on the flat vector, so it applies
    // to the root pipeline and to every `append`/`join`/`IN [subsearch]`
    // pipeline (they call `query` directly) before a deep `Query::Piped`
    // spine is ever folded.
    if commands.len() > MAX_PIPE_COMMANDS {
        return Err(limit_failure(
            input,
            format!(
                "Query too complex: maximum {} pipe commands allowed (found {})",
                MAX_PIPE_COMMANDS,
                commands.len()
            ),
        ));
    }

    let query = commands
        .into_iter()
        .fold(Query::Search(search), |acc, cmd| Query::Piped {
            source: Box::new(acc),
            command: cmd,
        });

    Ok((input, query))
}

/// Parse a query-opening command that was written without a leading pipe, so
/// `stats count by src_ip` behaves like `* | stats count by src_ip` (NAN-1843).
///
/// Command names are ordinary English words, so this must not steal queries that
/// are really free-text searches. A keyword search silently reinterpreted as a
/// command is the same class of bug this change exists to kill, just pointed the
/// other way — so recognition is deliberately narrow. Three guards, and any
/// failure falls back to `search_expr`:
///
/// 1. **Only an aggregating or generating command may open a query**
///    ([`opens_a_query`]). Those are the ones analysts actually type bare, and
///    the ones with no sane keyword-search reading. Post-processors are excluded
///    precisely because their names are common words with real fields as
///    arguments: `sort timestamp`, `table message` and `head 10` are plausible
///    keyword searches, and they would otherwise parse as commands and *pass*
///    field validation — silently returning the wrong rows. Those still work one
///    pipe away (`| sort timestamp`).
/// 2. **The command must take arguments.** A lone command word is always a
///    keyword search. No allowlisted command parses with zero arguments today,
///    so this is belt-and-braces against one ever doing so and swallowing a
///    one-word hunt.
/// 3. **The command must consume the whole segment.** `top secret (classified)`
///    leaves `(classified)` dangling, which means the words were search terms;
///    falling back keeps the search working instead of hard-failing the parse.
///
/// What remains ambiguous is an allowlisted command whose arguments happen to be
/// real fields — `top user` is both a reasonable aggregation and a conceivable
/// keyword hunt, and no guard can tell them apart. It resolves to the command,
/// because in a query bar that is overwhelmingly the intent, and an aggregation
/// is unmistakably not a list of events, so a surprised user sees it instantly.
/// Two escapes force the search reading: quote it (`"top user"`) or say so
/// (`search top user`).
fn leading_command(input: &str) -> ParseResult<'_, Command> {
    let reject = || {
        nom::Err::Error(nom::error::Error::new(
            input,
            nom::error::ErrorKind::Verify,
        ))
    };

    // f005: decide from the first word BEFORE running the full command grammar.
    // `command` tried every command — `where a IN [ … ]`, `search …`,
    // `join … [ … ]`, `append [ … ]` — parsing all of its nested subsearches,
    // only for Guard 1 to throw the result away and `search_expr` to parse the
    // same text again. Each subsearch level re-entered `query`, so nesting
    // doubled the work per level (`O(2^depth)`).
    if !starts_with_opener_word(input) {
        return Err(reject());
    }

    let (rest, cmd) = command(input)?;

    // Guard 1: only aggregating/generating commands may open a query.
    if !opens_a_query(&cmd) {
        return Err(reject());
    }

    // Guard 2: the command must have consumed arguments, not just its own name.
    // `rest` is always a suffix of `input` (nom borrows it), but do the
    // arithmetic defensively — this parses untrusted input, and a panic here
    // would take the query path down.
    let consumed_len = input.len().checked_sub(rest.len()).ok_or_else(reject)?;
    let consumed = input.get(..consumed_len).ok_or_else(reject)?;
    if !consumed.trim().contains(char::is_whitespace) {
        return Err(reject());
    }

    // Guard 3: nothing may dangle before the next pipe / end of query.
    let remainder = rest.trim_start();
    if !remainder.is_empty() && !remainder.starts_with('|') {
        return Err(reject());
    }

    Ok((rest, cmd))
}

/// Command keywords whose commands pass [`opens_a_query`]. Keep in sync with it:
/// a keyword missing here only means the bare form is read as a search, and the
/// `leading_command` tests pin every opener.
const OPENER_WORDS: &[&str] = &[
    "stats",
    "streamstats",
    "eventstats",
    "chart",
    "timechart",
    "top",
    "rare",
    "inputlookup",
];

/// `true` when `input`'s first word (ASCII letters, digits, `_`) is one of
/// [`OPENER_WORDS`]; a constant-time peek, no parsing.
fn starts_with_opener_word(input: &str) -> bool {
    let word_len = input
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let word = &input[..word_len];
    OPENER_WORDS.iter().any(|w| w.eq_ignore_ascii_case(word))
}

/// Whether a command is meaningful as the *first* thing in a query, and so may
/// be written without a leading pipe (NAN-1843).
///
/// Aggregating and generating commands qualify: they produce their own result
/// set, and `stats count by src_ip` reads as a complete query on its own.
/// Everything else post-processes rows that some earlier stage produced, so as a
/// query opener it is far more likely to be a keyword search that happens to
/// start with a command word. Keep this list conservative — see
/// [`leading_command`] for why widening it is dangerous.
fn opens_a_query(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Stats { .. }
            | Command::Chart { .. }
            | Command::Timechart { .. }
            | Command::StreamStats { .. }
            | Command::EventStats { .. }
            | Command::Top { .. }
            | Command::Rare { .. }
            | Command::InputLookup { .. }
    )
}

/// Count the number of pipe commands in a parsed query tree.
fn count_pipe_commands(query: &Query) -> usize {
    // Iterative (NAN-4917): never recurse on a spine length.
    let mut count = 0;
    let mut cur = query;
    while let Query::Piped { source, .. } = cur {
        count += 1;
        cur = source;
    }
    count
}

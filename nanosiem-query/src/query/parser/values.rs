// SPDX-License-Identifier: AGPL-3.0-or-later

//! Value parsing utilities for the query parser

use nom::{
    branch::alt,
    bytes::complete::tag,
    bytes::complete::tag_no_case,
    bytes::complete::take_while,
    bytes::complete::take_while1,
    character::complete::{char, digit1, multispace1},
    combinator::{map, map_res, opt, recognize, value},
    sequence::{delimited, pair},
    IResult, Parser,
};
use std::net::IpAddr;
use std::time::Duration;

use crate::query::ast::{Comparator, IntervalUnit, Value};

type ParseResult<'a, T> = IResult<&'a str, T>;

/// Parse a filter value (IP, number, bool, interval, or string)
///
/// The typed parsers run first so `status=200` is a number rather than the
/// string `"200"`. But each of them matches a *prefix* and reports success, and
/// `alt` only backtracks on failure — so a typed parser that stops in the middle
/// of a longer token wins, and the caller then chokes on the remainder:
///
/// ```text
/// src_ip=2605:d580:…   number_value takes `2605`, leaves `:d580:…`  -> parse error
/// net=10.0.0.0/8       ip_value     takes `10.0.0.0`, leaves `/8`   -> parse error
/// user=123+a@nano.rs   number_value takes `123`,  leaves `+a@…`     -> parse error
/// ```
///
/// So a typed value only counts when the token genuinely *ends* there;
/// otherwise fall through to `unquoted_string`, which takes the whole thing.
///
/// The check lives here rather than inside `number_value` on purpose:
/// `number_value` is shared with eval arithmetic, where `1+2` must keep parsing
/// `1` even though `+` is a value character.
pub(crate) fn filter_value(input: &str) -> ParseResult<'_, Value> {
    for typed in [ip_value, bool_value, number_value, interval_value] {
        if let Ok((rest, parsed)) = typed(input) {
            if ends_value_token(rest) {
                return Ok((rest, parsed));
            }
        }
    }
    string_value(input)
}

/// True when a value token ended — i.e. what follows can't extend it.
fn ends_value_token(rest: &str) -> bool {
    rest.chars().next().is_none_or(|c| !is_unquoted_value_char(c))
}

/// Parse IP address value
pub(crate) fn ip_value(input: &str) -> ParseResult<'_, Value> {
    map_res(
        recognize((
            digit1,
            char('.'),
            digit1,
            char('.'),
            digit1,
            char('.'),
            digit1,
        )),
        |s: &str| s.parse::<IpAddr>().map(Value::Ip),
    )
    .parse(input)
}

/// Parse interval value: INTERVAL 1 DAY, INTERVAL 2 HOUR, etc.
pub(crate) fn interval_value(input: &str) -> ParseResult<'_, Value> {
    let (input, _) = tag_no_case("INTERVAL").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, num) = map_res(digit1, |s: &str| s.parse::<u64>()).parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, unit) = interval_unit(input)?;

    let duration = Duration::from_secs(unit.to_seconds(num));
    Ok((input, Value::Interval(duration, unit)))
}

/// Parse interval unit (DAY, HOUR, MINUTE, etc.)
fn interval_unit(input: &str) -> ParseResult<'_, IntervalUnit> {
    alt((
        // Plural forms
        value(IntervalUnit::Microsecond, tag_no_case("MICROSECONDS")),
        value(IntervalUnit::Millisecond, tag_no_case("MILLISECONDS")),
        value(IntervalUnit::Second, tag_no_case("SECONDS")),
        value(IntervalUnit::Minute, tag_no_case("MINUTES")),
        value(IntervalUnit::Hour, tag_no_case("HOURS")),
        value(IntervalUnit::Day, tag_no_case("DAYS")),
        value(IntervalUnit::Week, tag_no_case("WEEKS")),
        value(IntervalUnit::Month, tag_no_case("MONTHS")),
        value(IntervalUnit::Year, tag_no_case("YEARS")),
        // Singular forms
        value(IntervalUnit::Microsecond, tag_no_case("MICROSECOND")),
        value(IntervalUnit::Millisecond, tag_no_case("MILLISECOND")),
        value(IntervalUnit::Second, tag_no_case("SECOND")),
        value(IntervalUnit::Minute, tag_no_case("MINUTE")),
        value(IntervalUnit::Hour, tag_no_case("HOUR")),
        value(IntervalUnit::Day, tag_no_case("DAY")),
        value(IntervalUnit::Week, tag_no_case("WEEK")),
        value(IntervalUnit::Month, tag_no_case("MONTH")),
        value(IntervalUnit::Year, tag_no_case("YEAR")),
    ))
    .parse(input)
}

/// Parse boolean value
pub(crate) fn bool_value(input: &str) -> ParseResult<'_, Value> {
    alt((
        value(Value::Bool(true), tag_no_case("true")),
        value(Value::Bool(false), tag_no_case("false")),
    ))
    .parse(input)
}

/// Parse number value (integer or float)
pub(crate) fn number_value(input: &str) -> ParseResult<'_, Value> {
    map_res(
        recognize((opt(char('-')), digit1, opt(pair(char('.'), digit1)))),
        |s: &str| s.parse::<f64>().map(Value::Number),
    )
    .parse(input)
}

/// Parse string value (quoted or unquoted)
pub(crate) fn string_value(input: &str) -> ParseResult<'_, Value> {
    map(alt((quoted_string, unquoted_string)), Value::String).parse(input)
}

/// Parse quoted string with escape sequences (handles both double and single quotes)
pub(crate) fn quoted_string(input: &str) -> ParseResult<'_, String> {
    alt((double_quoted_string, single_quoted_string)).parse(input)
}

/// Returns `true` iff `s` contains at least one backslash and every contiguous
/// run of backslashes has even length (indicating the string was produced by
/// backslash-doubling such as `nplQuotedBody`/`npl_quoted_literal`/`sql_to_npl`,
/// rather than pasted verbatim as a raw Windows/UNC path like `\\fileserver\share\a.dll`).
pub(crate) fn has_only_even_backslash_runs(s: &str) -> bool {
    let mut run = 0usize;
    let mut saw_any = false;
    for b in s.bytes() {
        if b == b'\\' {
            run += 1;
            saw_any = true;
        } else {
            if run % 2 == 1 {
                return false;
            }
            run = 0;
        }
    }
    saw_any && run.is_multiple_of(2)
}

/// Parse a strictly verbatim single-quoted string without collapsing `\\` -> `\`.
/// Used inside `raw_quoted_string` (`=~ '...'`, `!~ '...'`, `| regex '...'`) and
/// `spl_double_layer_quoted_string` (`| rex '...'`) so regex literal-backslash escapes
/// reach the regex engine intact.
fn raw_single_quoted_string(input: &str) -> ParseResult<'_, String> {
    delimited(
        char('\''),
        map(take_while(|c: char| c != '\''), |s: &str| s.to_string()),
        char('\''),
    )
    .parse(input)
}

/// Parse a raw quoted string (double or single quotes) without collapsing `\\` -> `\`.
/// Used for regex RHS (`=~ "..."`, `!~ "..."`, `| regex "..."`) where `\\` is a regex
/// literal-backslash escape and must reach the regex engine intact.
pub(crate) fn raw_quoted_string(input: &str) -> ParseResult<'_, String> {
    alt((
        delimited(
            char('"'),
            map(take_while(|c: char| c != '"'), |s: &str| s.to_string()),
            char('"'),
        ),
        raw_single_quoted_string,
    ))
    .parse(input)
}

/// Parse a quoted string with Splunk-compatible double-layer escaping for `| rex "..."`:
/// double-quoted patterns collapse `\\` -> `\` unconditionally before regex compilation,
/// while single-quoted patterns remain strictly verbatim.
pub(crate) fn spl_double_layer_quoted_string(input: &str) -> ParseResult<'_, String> {
    alt((
        delimited(
            char('"'),
            map(take_while(|c: char| c != '"'), |s: &str| {
                s.replace("\\\\", "\\")
            }),
            char('"'),
        ),
        raw_single_quoted_string,
    ))
    .parse(input)
}

/// Parse double-quoted string. The closing `"` always terminates — a backslash
/// is a literal character and does NOT escape the quote. This is what a SIEM
/// wants: Windows paths like `"C:\Windows\System32\"` (note the trailing `\`)
/// parse correctly instead of the `\"` being read as an escaped quote that
/// leaves the string unterminated (NAN-1157). `\\` collapses to `\` ONLY when
/// every backslash run in the literal is even-length (preserving back-compat
/// with backslash-doubling serializers like `nplQuotedBody` and `"\\\\fileserver\\share"`),
/// while raw analyst-pasted UNC paths (`"\\fileserver\share\payload.dll"`) stay intact.
/// To match a literal `"`, use a single-quoted string.
pub(crate) fn double_quoted_string(input: &str) -> ParseResult<'_, String> {
    delimited(
        char('"'),
        map(take_while(|c: char| c != '"'), |s: &str| {
            if has_only_even_backslash_runs(s) || s.contains("\\\\\\\\") {
                s.replace("\\\\", "\\")
            } else {
                s.to_string()
            }
        }),
        char('"'),
    )
    .parse(input)
}

/// Parse single-quoted string — mirrors `double_quoted_string`: the closing `'`
/// always terminates (backslash is literal, never an escape), and `\\` collapses
/// to `\` ONLY when every backslash run is even-length (preserving exact round-trip
/// compatibility with backslash-doubling callers such as web `nplLiteral` and SOAR
/// `soar/flow/search.rs`, while keeping raw Windows paths `'C:\Windows\cmd.exe'`
/// and raw UNC paths `'\\fileserver\share\a.dll'` verbatim). Regex RHS uses
/// `raw_single_quoted_string` instead so `\\` always reaches regex engines intact.
fn single_quoted_string(input: &str) -> ParseResult<'_, String> {
    delimited(
        char('\''),
        map(take_while(|c: char| c != '\''), |s: &str| {
            if has_only_even_backslash_runs(s) || s.contains("\\\\\\\\") {
                s.replace("\\\\", "\\")
            } else {
                s.to_string()
            }
        }),
        char('\''),
    )
    .parse(input)
}

/// Characters that can appear inside an unquoted value.
///
/// Shared by `unquoted_string` (which consumes them) and `filter_value` (which
/// uses it to tell whether a typed value really ended). Keep it one function —
/// when the two drifted, `src_ip=2605:d580:…` matched the *number* `2605` and
/// the rest of the address was left dangling.
pub(crate) fn is_unquoted_value_char(c: char) -> bool {
    c.is_alphanumeric()
        || c == '_'
        || c == '-'
        || c == '.'
        || c == '*'
        || c == '?'
        || c == '/'  // Allow forward slashes for paths
        || c == ':' // Allow colons for URLs/protocols
        // Emails are a first-class SIEM search term — an account name, a
        // phishing sender, an OAuth grantee. `dan@nano.rs` bare failed to
        // parse ("Unexpected token '@'") while `admin.reports.audit.readonly`
        // worked, because `.` was allowed and `@` was not. `@` has no other
        // meaning in the grammar, so allowing it costs nothing.
        || c == '@'
        // Same set as the bare-keyword tokenizer, so `src_ip=2605:d580:…`
        // and `path=C:\\Windows` behave like their keyword equivalents.
        || c == '\\'
        || c == '+'
}

/// Parse unquoted string value (includes wildcards, paths, and common chars)
pub(crate) fn unquoted_string(input: &str) -> ParseResult<'_, String> {
    map(take_while1(is_unquoted_value_char), |s: &str| {
        s.to_string()
    })
    .parse(input)
}

/// The length of the field-name segment at the start of `s`: letters,
/// digits, `_`, and the RFC 6901 escapes `~0` / `~1`. NAN-5849: when one
/// event spells a stored path twice (`{"a.b": 1, "a": {"b": 2}}`), the
/// ingest lane stores the flat key as `a~1b`; `unmapped.a~1b` must parse so
/// a displaced value can be filtered on. A lone `~` (or `~` before anything
/// but `0`/`1`) ends the segment, so the `=~` / `!~` operators are untouched.
pub(crate) fn escaped_segment_len(s: &str) -> usize {
    let mut len = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c.is_alphanumeric() || c == '_' {
            len = i + c.len_utf8();
        } else if c == '~' && matches!(chars.peek(), Some((_, '0' | '1'))) {
            chars.next();
            len = i + 2;
        } else {
            break;
        }
    }
    len
}

/// Like [`escaped_segment_len`], for a segment under `unmapped.`: vendor keys there keep their
/// own spelling, and Kubernetes labels carry `/` and `-` (`unmapped.kubernetes.labels.
/// app.kubernetes.io/managed-by`). A `/` or `-` belongs to the key only when a letter or `_`
/// follows it, so `unmapped.a / 2` and `unmapped.a-1` still read as arithmetic (R3-a4-10).
pub(crate) fn unmapped_segment_len(s: &str) -> usize {
    let mut len = escaped_segment_len(s);
    while len > 0 {
        let rest = &s[len..];
        let mut chars = rest.chars();
        match (chars.next(), chars.next()) {
            // `unmapped.a-unmapped.b` stays a subtraction of two fields.
            (Some('/' | '-'), Some(c))
                if (c.is_alphabetic() || c == '_') && !rest[1..].starts_with("unmapped.") =>
            {
                let more = escaped_segment_len(&rest[1..]);
                if more == 0 {
                    break;
                }
                len += 1 + more;
            }
            _ => break,
        }
    }
    len
}

/// Parse a double-quoted path segment directly glued after a dot under `unmapped.`
/// (e.g. `unmapped.kubernetes.labels."app.kubernetes.io/name"`), mirroring
/// `nano-spool/src/query/npl.rs` (R3-a4-10).
///
/// The caller MUST ensure `input` starts directly with `"` (no whitespace between `.` and `"`)
/// so string concatenation (`unmapped.host . " suffix"`) is never misparsed as a field segment.
fn parse_glued_quoted_unmapped_segment(input: &str) -> Option<(String, &str)> {
    let mut chars = input.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    let mut seg = String::new();
    while let Some((idx, c)) = chars.next() {
        match c {
            '"' => {
                if seg.is_empty() {
                    return None;
                }
                return Some((seg, &input[idx + 1..]));
            }
            '\\' => {
                let (_, esc) = chars.next()?;
                match esc {
                    'n' => seg.push('\n'),
                    't' => seg.push('\t'),
                    'r' => seg.push('\r'),
                    other => seg.push(other),
                }
            }
            other => seg.push(other),
        }
    }
    None
}

/// Parse field name (supports dot notation and metadata_ prefix)
pub(crate) fn field_name(input: &str) -> ParseResult<'_, String> {
    // Parse initial field name (letters/underscore, then alphanumeric/underscore)
    let (mut remaining, base) = recognize(pair(
        alt((
            // Handle metadata_ prefix
            recognize(pair(
                tag("metadata_"),
                take_while1(|c: char| c.is_alphanumeric() || c == '_'),
            )),
            // Regular field name
            take_while1(|c: char| c.is_alphabetic() || c == '_'),
        )),
        take_while(|c: char| c.is_alphanumeric() || c == '_'),
    ))
    .parse(input)?;

    let mut field = base.to_string();
    // NAN-5849: a stored key whose dots were escaped (`a.b` -> `a~1b`).
    let more = escaped_segment_len(remaining);
    if more > 0 {
        field.push_str(&remaining[..more]);
        remaining = &remaining[more..];
    }

    // Handle dots for nested fields (e.g., user.name)
    // But stop if dot is followed by a quote (string concatenation), EXCEPT for a
    // glued double-quoted key segment under `unmapped.` (`unmapped.labels."app.kubernetes.io/name"`).
    loop {
        // Check if we have a dot
        if remaining.starts_with('.') {
            // Peek at what comes after the dot
            let after_dot = &remaining[1..];
            let is_unmapped = field == "unmapped" || field.starts_with("unmapped.");

            if is_unmapped && after_dot.starts_with('"') {
                if let Some((seg, rest_after)) = parse_glued_quoted_unmapped_segment(after_dot) {
                    // Fable P2 #7: Do NOT fold a glued `."..."` into the field path when another
                    // `.` concatenation operator follows it (e.g.
                    // `eval key = unmapped.vendor.":".unmapped.product` or `unmapped.vendor."x"."y"`).
                    // Keep `unmapped."a.b".sub` (direct unquoted child key under root `unmapped`)
                    // and leaf quoted segments (`unmapped."foo.bar"`, `unmapped.vendor."foo/bar"`,
                    // `unmapped."a:b"=1`) working cleanly.
                    let rest_trimmed = rest_after.trim_start();
                    let followed_by_concat = rest_trimmed.starts_with('.')
                        && (field != "unmapped"
                            || !rest_after.starts_with('.')
                            || rest_after[1..].trim_start().starts_with('"')
                            || rest_after[1..].trim_start().starts_with('\'')
                            || rest_after[1..].starts_with("unmapped."));
                    if !followed_by_concat {
                        field.push('.');
                        field.push_str(&seg);
                        remaining = rest_after;
                        continue;
                    }
                }
                break;
            }

            let trimmed = after_dot.trim_start();

            // Stop if dot is followed by a quote (concatenation operator)
            if trimmed.starts_with('"') || trimmed.starts_with('\'') {
                break;
            }

            // Try to parse the next field segment
            let len = if is_unmapped {
                unmapped_segment_len(after_dot)
            } else {
                escaped_segment_len(after_dot)
            };
            if len > 0 {
                field.push('.');
                field.push_str(&after_dot[..len]);
                remaining = &after_dot[len..];
            } else {
                // Dot not followed by valid field chars, stop
                break;
            }
        } else {
            // No more dots
            break;
        }
    }

    Ok((remaining, field))
}

/// Parse field name with wildcard support (for table/fields commands)
/// Supports patterns like: src_*, *_time, dest_*, _*, *
pub(crate) fn field_name_with_wildcard(input: &str) -> ParseResult<'_, String> {
    let (rest, head) = map(
        recognize(pair(
            alt((
                // Handle metadata_ prefix with optional wildcard
                recognize(pair(
                    tag("metadata_"),
                    take_while1(|c: char| c.is_alphanumeric() || c == '_' || c == '*'),
                )),
                // Wildcard at start: *_time, *
                recognize(pair(
                    char('*'),
                    take_while(|c: char| c.is_alphanumeric() || c == '_'),
                )),
                // Regular start: src_*, field, field*
                take_while1(|c: char| c.is_alphabetic() || c == '_'),
            )),
            take_while(|c: char| c.is_alphanumeric() || c == '_' || c == '.' || c == '*'),
        )),
        |s: &str| s.to_string(),
    )
    .parse(input)?;
    // NAN-5849: `~0` / `~1` escapes, see `escaped_segment_len`.
    // Also supports glued quoted segments under `unmapped.` (`unmapped.labels."app.kubernetes.io/name"`).
    let mut field = head;
    let mut rest = rest;
    loop {
        if field.starts_with("unmapped.") && field.ends_with('.') && rest.starts_with('"') {
            if let Some((seg, rest_after)) = parse_glued_quoted_unmapped_segment(rest) {
                field.push_str(&seg);
                rest = rest_after;
                continue;
            }
            break;
        }
        if (field == "unmapped" || field.starts_with("unmapped."))
            && !field.ends_with('.')
            && rest.starts_with(".\"")
        {
            if let Some((seg, rest_after)) = parse_glued_quoted_unmapped_segment(&rest[1..]) {
                field.push('.');
                field.push_str(&seg);
                rest = rest_after;
                continue;
            }
            break;
        }
        let len = if field == "unmapped" || field.starts_with("unmapped.") {
            unmapped_segment_len(rest)
        } else {
            escaped_segment_len(rest)
        };
        let tail = rest[len..]
            .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == '*'))
            .unwrap_or(rest.len() - len);
        if len == 0 && tail == 0 {
            break;
        }
        field.push_str(&rest[..len + tail]);
        rest = &rest[len + tail..];
    }
    Ok((rest, field))
}

/// Returns `true` when `s` (the unquoted body of a double-quoted LHS string in a
/// search comparison, e.g. `"actor.user.email_addr"="alice@example.com"`) is a valid
/// nPL field name rather than a free-text phrase or parameter literal (NAN-6244).
///
/// Aligned strictly with `validate_field_name_format`:
/// - Standard OCSF / dotted / single-segment field names (`actor.user.email_addr`,
///   `src_endpoint.ip`, `source_type`, `class_uid`, `a~1b`, `unmapped.a~1b`)
/// - Vendor JSON paths under `unmapped.` / `ext.` (e.g. `"unmapped.labels.k8s-pod/app"`,
///   `"unmapped.User Agent"`, `"ext.User Agent"`, `"unmapped.aws:SourceIp"`)
///
/// Rejects empty strings, spaces/punctuation (`-`, `/`, etc.) outside `unmapped.`/`ext.`,
/// parameter literals (`"$user"`), numeric literals (`"123"`), leading/trailing/empty
/// dots, reserved boolean keywords (`AND`/`OR`/`NOT`/`TRUE`/`FALSE`), and query/SQL
/// metacharacters so `"has spaces"="foo"`, `"app.us-east-1"="app.us-east-1"`, and
/// `"$user"="*"` never silently turn into invalid field filters.
pub(crate) fn is_valid_quoted_search_field_name(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if let Some(tail) = s
        .strip_prefix("unmapped.")
        .or_else(|| s.strip_prefix("ext."))
    {
        if tail.trim().is_empty()
            || tail.starts_with('.')
            || tail.ends_with('.')
            || tail.contains("..")
        {
            return false;
        }
        let mut chars = tail.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '~' && matches!(chars.peek(), Some('0' | '1')) {
                chars.next();
                continue;
            }
            if !ch.is_ascii_alphanumeric()
                && !matches!(ch, '_' | '.' | '-' | '/' | ':' | '@' | '$' | ' ')
            {
                return false;
            }
        }
        return true;
    }

    if matches!(
        s.to_ascii_uppercase().as_str(),
        "AND" | "OR" | "NOT" | "TRUE" | "FALSE"
    ) {
        return false;
    }

    let mut segments = s.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    let mut first_chars = first.chars().peekable();
    match first_chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    while let Some(ch) = first_chars.next() {
        if ch == '~' && matches!(first_chars.peek(), Some('0' | '1')) {
            first_chars.next();
            continue;
        }
        if !ch.is_ascii_alphanumeric() && ch != '_' {
            return false;
        }
    }

    for seg in segments {
        let mut chars = seg.chars().peekable();
        match chars.next() {
            Some(c) if c.is_ascii_alphanumeric() || c == '_' => {}
            _ => return false,
        }
        while let Some(ch) = chars.next() {
            if ch == '~' && matches!(chars.peek(), Some('0' | '1')) {
                chars.next();
                continue;
            }
            if !ch.is_ascii_alphanumeric() && ch != '_' {
                return false;
            }
        }
    }

    true
}

/// Parse comparison operator (excludes regex which uses /pattern/ syntax)
///
/// NAN-4276: `==` is equality, as the nPL reference documents for eval/where
/// (`| where user=="bob"` was a syntax error). It is tried before `=` so the
/// second `=` is never read as part of the value.
pub(crate) fn comparator(input: &str) -> ParseResult<'_, Comparator> {
    alt((
        value(Comparator::Ne, tag("!=")),
        value(Comparator::Ne, tag("<>")),
        value(Comparator::Gte, tag(">=")),
        value(Comparator::Lte, tag("<=")),
        value(Comparator::Eq, tag("==")),
        value(Comparator::Eq, tag("=")),
        value(Comparator::Gt, tag(">")),
        value(Comparator::Lt, tag("<")),
    ))
    .parse(input)
}

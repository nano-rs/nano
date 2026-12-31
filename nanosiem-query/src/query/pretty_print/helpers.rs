// SPDX-License-Identifier: AGPL-3.0-or-later

//! Helper functions for pretty-printing.

/// Serialize `s` as a COMPLETE nPL string literal — delimiters included —
/// choosing the quote style that carries the value without altering it.
///
/// Every attacker-controlled string the pretty-printer emits (keyword, field
/// name, filter value, `rex` pattern, eval literal) is written as a quoted
/// literal. nPL has TWO interchangeable literal forms and the parser accepts
/// either everywhere it accepts a quoted string (`values::quoted_string` is
/// `alt((double_quoted_string, single_quoted_string))`):
///
///  * `"…"` — `take_while(|c| c != '"')`, so `"` is the ONLY terminator;
///  * `'…'` — `take_while(|c| c != '\'')`, so `'` is the ONLY terminator.
///
/// Neither has a working backslash escape (deliberate — NAN-1157: `\"` is not
/// an escape, which is what lets `"C:\Windows\System32\"` parse). Every other
/// character (`|`, `(`, `)`, backtick, `[`, `]`, newline, and the *other* quote
/// character) is inert INSIDE the literal.
///
/// So the delimiter is picked from the content:
///
///  * no `"` in the value → `"…"`. This is the overwhelmingly common case and
///    is byte-identical to what this helper has always emitted.
///  * value contains `"` but no `'` → `'…'`. The `"` is inert inside a
///    single-quoted literal, so it survives VERBATIM and still cannot break
///    out. This is NAN-2241: the previous unconditional `"`-strip silently
///    rewrote a user's `rex` pattern — `[^"]+` became `[^]+`, a different
///    regex that matches nothing — and the query then ran and returned empty
///    results with no error.
///  * value contains BOTH `"` and `'` → not representable as an nPL string.
///    No parsed STRING holds both: it comes from `quoted_string` (one
///    delimiter, so the other quote can appear but never the delimiter
///    itself) or from an unquoted form (no quote characters at all). A NAME
///    can, through a key escape (`unmapped."a\"b'c"`); [`npl_name`] prints
///    that one back as a key. Handled as the pre-NAN-2241 behaviour —
///    double-quote and drop the `"` — which is safe (no breakout) though
///    lossy. See the `both_quote_kinds_*` tests.
///
/// Keeping `|`, backtick and parentheses — unlike the unquoted-context
/// [`crate::query::sanitize_npl_quoted_value`] — is what lets legitimate values
/// (`cmd|powershell`) and `rex` regexes (`(foo|bar)`) round-trip faithfully.
/// Structure preservation across `parse(pretty_print(x))` is the property that
/// closes the source-scope round-trip bypass (NAN-2006 / F1,F2,F4,F5,F6,F7,F9);
/// `enforce_source_scope`'s fail-closed structural re-check is the backstop.
///
/// Newlines are dropped so the serialized query stays a single line (they are
/// inert inside a literal, so this is presentational, not a security measure).
///
/// Backslashes are doubled (NAN-2184). The parser collapses `\\` → `\` after
/// taking the literal, so a value carrying CONSECUTIVE backslashes otherwise
/// loses one on the way back in: `\\fileserver\share` re-parsed as
/// `\fileserver\share`, and a `rex` pattern matching a literal backslash
/// (`\\.`) re-parsed as `\.`. A lone backslash is unaffected either way —
/// which is why Windows paths looked fine and this went unnoticed.
///
/// Callers must NOT add their own quotes — the result already carries them.
#[doc(hidden)]
pub fn npl_quoted_literal(s: &str) -> String {
    let delimiter = if !s.contains('"') {
        '"'
    } else if !s.contains('\'') {
        '\''
    } else {
        // Unrepresentable (see the doc comment) — keep the historical shape.
        '"'
    };

    let mut out = String::with_capacity(s.len() + 2);
    out.push(delimiter);
    for c in s.chars() {
        match c {
            // The chosen delimiter is absent from `s` except in the
            // unrepresentable both-quote-kinds case, where dropping it is the
            // pre-existing behaviour and keeps the literal un-breakable-out-of.
            c if c == delimiter => {}
            '\n' | '\r' => {}
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out.push(delimiter);
    out
}

/// Serialize a `| rex` pattern (extract or sed) matching `spl_double_layer_quoted_string`:
/// double-quoted patterns double backslashes (which the parser collapses back to `\`), while
/// single-quoted patterns (`'"name":"(?<v>\w+)"'`, `'s/"\d+"/X/'`) preserve backslashes
/// strictly verbatim so `parse(pretty_print(q))` is lossless for JSON/quoted `rex` patterns.
pub(crate) fn npl_rex_quoted_literal(s: &str) -> String {
    let delimiter = if !s.contains('"') {
        '"'
    } else if !s.contains('\'') {
        '\''
    } else {
        '"'
    };

    let mut out = String::with_capacity(s.len() + 2);
    out.push(delimiter);
    for c in s.chars() {
        match c {
            c if c == delimiter => {}
            '\n' | '\r' => {}
            '\\' if delimiter == '"' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out.push(delimiter);
    out
}

/// Canonical `dataset=` selector string for a cross-dataset subsearch (NAN-1562).
/// Round-trips through [`Dataset::from_selector`].
pub(crate) fn dataset_selector_str(
    ds: crate::query::clickhouse_sql_gen::otel::Dataset,
) -> &'static str {
    use crate::query::clickhouse_sql_gen::otel::Dataset;
    match ds {
        Dataset::Logs => "logs",
        Dataset::Spans => "spans",
        Dataset::Metrics => "metrics",
        Dataset::Risk => "risk",
        Dataset::Signals => "signals",
        Dataset::Deviations => "deviations",
    }
}

/// Format duration as a human-readable string (1h, 5m, 30s, etc.)
pub(crate) fn format_duration(duration: std::time::Duration) -> String {
    let secs = duration.as_secs();
    if secs % 86400 == 0 {
        format!("{}d", secs / 86400)
    } else if secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else if secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{}s", secs)
    }
}

// ---- Name slots (NAN-6307) --------------------------------------------------
//
// A name in the AST is not always an identifier. Most name slots in the
// grammar are `alt((quoted_string, field_name))`, so `stats count by "x | y"`
// puts arbitrary text in the AST. Printing that text bare turned it into query
// structure on the re-parse (`| join … [dataset=signals …]`), after the
// dataset permission check had already passed on the original text. Every name
// the printer emits goes through one of the helpers below. Each one asks the
// parser itself whether the bare spelling reads back, so the two cannot drift.

/// True when `field_name` reads `name` back unchanged and in full.
pub(crate) fn is_plain_field_name(name: &str) -> bool {
    matches!(
        crate::query::parser::field_name(name),
        Ok(("", ref read)) if read == name
    )
}

/// A slot that takes `alt((quoted_string, field_name))`: bare when it reads
/// back unchanged, else a quoted literal (NAN-5021, NAN-6307).
pub(crate) fn npl_name(name: &str) -> String {
    if is_plain_field_name(name) {
        name.to_string()
    } else {
        npl_quoted_name(name)
    }
}

/// A name that is not bare: a string literal, or a vendor key when only an
/// escape can write it.
pub(crate) fn npl_quoted_name(name: &str) -> String {
    needs_key_escapes(name)
        .then(|| npl_vendor_key(name))
        .flatten()
        .unwrap_or_else(|| npl_quoted_literal(name))
}

/// A key under `unmapped.` that no string literal can hold: it has a line
/// break, or both kinds of quote. Only an escape in `unmapped."…"` writes it.
fn needs_key_escapes(name: &str) -> bool {
    name.starts_with("unmapped.")
        && (name.contains(['\n', '\r']) || (name.contains('"') && name.contains('\'')))
}

/// [`npl_name`] over a comma-separated list.
pub(crate) fn npl_name_list(names: &[String]) -> String {
    join(names, ", ", npl_name)
}

/// A `table` / `fields` slot, which also takes bare `*` wildcards.
///
/// A name that STARTS with `*` is quoted: `table *_time` reads the leading `*`
/// as "all columns" and then rejects the rest.
pub(crate) fn npl_wildcard_name(name: &str) -> String {
    let bare = !name.starts_with('*')
        && !name.contains("..")
        && !name.ends_with('.')
        && matches!(
            crate::query::parser::field_name_with_wildcard(name),
            Ok(("", ref read)) if read == name
        );
    if bare {
        name.to_string()
    } else {
        // Not `npl_name`: `field_name` takes `b-é`, and this slot does not.
        npl_quoted_name(name)
    }
}

/// `unmapped."…"` for a name under `unmapped.`, when that reads back as `name`.
pub(crate) fn npl_vendor_key(name: &str) -> Option<String> {
    let key = name.strip_prefix("unmapped.")?;
    let mut glued = String::with_capacity(name.len() + 4);
    glued.push_str("unmapped.\"");
    for c in key.chars() {
        match c {
            // The comment and time-modifier scanners skip a key with
            // escapes as one unit (`parser::escaped_key_len`).
            '"' => glued.push_str("\\\""),
            '\\' => glued.push_str("\\\\"),
            '\n' => glued.push_str("\\n"),
            '\r' => glued.push_str("\\r"),
            '\t' => glued.push_str("\\t"),
            _ => glued.push(c),
        }
    }
    glued.push('"');
    matches!(crate::query::parser::field_name(&glued), Ok(("", ref read)) if read == name)
        .then_some(glued)
}

/// A slot that takes ONLY `field_name`, with no quoted form (`join`, `bin`,
/// `mvexpand`, `risk entity=`, …) and every field inside an eval expression.
///
/// The one way such a slot can hold special characters is a quoted key under
/// `unmapped.` (`unmapped.labels."app.kubernetes.io/name"`), so that is how it
/// is printed back. Any other name cannot have come from the parser; it is
/// reduced to identifier characters so it can never become query structure.
pub(crate) fn npl_field_only(name: &str) -> String {
    if is_plain_field_name(name) {
        return name.to_string();
    }
    if let Some(key) = npl_vendor_key(name) {
        return key;
    }
    let inert: String = name
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    if is_plain_field_name(&inert) {
        inert
    } else {
        format!("_{inert}")
    }
}

/// [`npl_field_only`] over a list.
pub(crate) fn npl_field_only_list(names: &[String], separator: &str) -> String {
    join(names, separator, npl_field_only)
}

/// `func(field)` / `func()` / `func(*)` stored as one string, as `sort` and
/// `anomaly` do. True when it reads back unchanged.
fn is_plain_call(name: &str) -> bool {
    let Some((func, rest)) = name.split_once('(') else {
        return false;
    };
    let Some(arg) = rest.strip_suffix(')') else {
        return false;
    };
    !func.is_empty()
        && func.chars().all(|c| c.is_alphanumeric() || c == '_')
        && (arg.is_empty() || arg == "*" || is_plain_field_name(arg))
}

/// `max(unmapped."…")` for a key that no string literal can hold.
fn vendor_key_call(name: &str) -> Option<String> {
    let (func, rest) = name.split_once('(')?;
    let arg = rest.strip_suffix(')')?;
    let is_func = !func.is_empty() && func.chars().all(|c| c.is_alphanumeric() || c == '_');
    (is_func && needs_key_escapes(arg)).then(|| npl_vendor_key(arg))?.map(|key| format!("{func}({key})"))
}

/// A sort key: `field`, `func(field)`, or a quoted name.
pub(crate) fn npl_sort_key(name: &str) -> String {
    // `sort` has no bare `func()` / `func(*)`, so those stay quoted.
    let call = is_plain_call(name) && !name.ends_with("()") && !name.ends_with("(*)");
    if call {
        name.to_string()
    } else if let Some(call) = vendor_key_call(name) {
        call
    } else {
        npl_name(name)
    }
}

/// The `anomaly` target: `func(field)`, `func()`, or a field with no quoted form.
pub(crate) fn npl_call_or_field_only(name: &str) -> String {
    if is_plain_call(name) {
        return name.to_string();
    }
    // `sum(unmapped."a b")` is stored as written; keep it if it reads back.
    if let Some((func, rest)) = name.split_once('(') {
        if let Some(arg) = rest.strip_suffix(')') {
            let arg = arg.trim();
            if func.chars().all(|c| c.is_alphanumeric() || c == '_')
                && !func.is_empty()
                && matches!(crate::query::parser::field_name(arg), Ok(("", _)))
            {
                return format!("{func}({arg})");
            }
        }
    }
    npl_field_only(name)
}

/// A value slot that takes `alt((quoted_string, unquoted_string))`
/// (`service`, `trace`, `metric`): bare for a simple word, else quoted.
pub(crate) fn npl_word(value: &str) -> String {
    let bare = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if bare {
        value.to_string()
    } else {
        npl_quoted_literal(value)
    }
}

fn join(names: &[String], separator: &str, print: fn(&str) -> String) -> String {
    names
        .iter()
        .map(|n| print(n))
        .collect::<Vec<_>>()
        .join(separator)
}

/// Replace the quote characters of a regex by their hex escapes, which match
/// the same text. `\"` is the same character as `"`.
fn regex_without(pattern: &str, quotes: &[char]) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut chars = pattern.chars().peekable();
    // Inside `\Q…\E` a backslash is a literal character.
    let mut verbatim = false;
    while let Some(c) = chars.next() {
        if c == '\\' && !verbatim {
            match chars.next() {
                Some(q) if quotes.contains(&q) => out.push_str(&hex_escape(q)),
                Some(other) => {
                    verbatim = other == 'Q';
                    out.push(c);
                    out.push(other);
                }
                None => out.push(c),
            }
        } else if quotes.contains(&c) {
            if verbatim {
                out.push_str(&format!("\\E{}\\Q", hex_escape(c)));
            } else {
                out.push_str(&hex_escape(c));
            }
        } else {
            if c == '\\' && chars.peek() == Some(&'E') {
                verbatim = false;
            }
            out.push(c);
        }
    }
    out
}

fn hex_escape(c: char) -> String {
    format!("\\x{:02x}", c as u32)
}

/// A regex in an eval expression, where `/…/` is the only spelling. The
/// scanners that look for quotes and brackets do not know `/…/`, so no quote
/// may appear in it: one would hide the rest of the query from them.
pub(crate) fn npl_regex_literal(pattern: &str) -> String {
    if pattern.is_empty() {
        return "//".to_string();
    }
    let mut safe = without_time_modifiers(&regex_without(pattern, &['"', '\'']));
    // The bracket scanner takes a `/` after a space or `=` as the START of a
    // regex, so the last character may not be one of those.
    if let Some(last) = safe.pop() {
        if matches!(last, ' ' | '=') && !safe.contains("\\Q") {
            if safe.len() - safe.trim_end_matches('\\').len() & 1 == 1 {
                safe.pop();
            }
            safe.push_str(&hex_escape(last));
        } else {
            safe.push(last);
        }
    }
    crate::query::ast::Value::Regex(safe).to_string()
}

/// `earliest=` inside `/…/` would be taken out as a time modifier.
fn without_time_modifiers(pattern: &str) -> String {
    if has_time_modifier(pattern) {
        regex_without(pattern, &['='])
    } else {
        pattern.to_string()
    }
}

fn has_time_modifier(pattern: &str) -> bool {
    let lower = pattern.to_ascii_lowercase();
    lower.contains("earliest=") || lower.contains("latest=")
}

/// The right side of a regex filter: `None` to print `=/…/`, or the quoted
/// spelling of `=~ "…"` for the patterns `/…/` cannot carry.
///
/// Inside a quoted literal nothing is syntax to any scanner. `/…/` is only
/// used for a pattern that is inert without quotes: no quote character, no
/// `earliest=`, balanced brackets, and no lone backslash before the last `/`.
pub(crate) fn npl_quoted_regex(pattern: &str) -> Option<String> {
    let mut depth = 0i32;
    let mut balanced = true;
    let mut chars = pattern.chars();
    let mut lone_backslash = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => lone_backslash = chars.next().is_none(),
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                balanced &= depth >= 0;
            }
            _ => {}
        }
    }
    // `/…/` has to write a slash as `\/`, which `\Q…\E` would take literally.
    let quoted_slash = pattern.contains("\\Q") && pattern.contains('/');
    let inert = !pattern.is_empty()
        && !quoted_slash
        && !pattern.contains(['"', '\''])
        && !has_time_modifier(pattern)
        && balanced
        && depth == 0
        && !lone_backslash;
    if inert {
        return None;
    }
    // `raw_quoted_string` takes the text verbatim, with no backslash
    // collapse. `'…'` ends at the next `'` for every scanner; `"…\"` depends
    // on what follows, so it is only used when it has to be.
    Some(if !pattern.contains('\'') && (pattern.contains('"') || lone_backslash) {
        format!("'{pattern}'")
    } else if !pattern.contains('"') {
        format!("\"{pattern}\"")
    } else {
        format!("\"{}\"", regex_without(pattern, &['"']))
    })
}

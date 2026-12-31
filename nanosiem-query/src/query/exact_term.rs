// SPDX-License-Identifier: AGPL-3.0-or-later

//! Build nPL that matches one exact, untrusted value.
//!
//! Text taken from logs (a host name, a user, a command line) must never be
//! pasted into a query. nPL has no backslash escape for quotes, and `=` reads
//! `*` and `?` as wildcards, so `format!("f=\"{}\"", v.replace('"', "\\\""))`
//! is both an injection and a wildcard. On an IP field `=` and `IN` also read
//! `0.0.0.0/0` as a range, which matches every address. This is the Rust twin of the web's
//! `nplExactEquals` (`nanosiem-web/src/lib/npl-quote.ts`).

use std::net::IpAddr;

use super::ast::{Comparator, Query, SearchExpr, Value};
use super::{parse_query, pretty_print::npl_quoted_literal};

/// The longest regex the query validators accept, in UTF-8 bytes.
const MAX_EXACT_REGEX_BYTES: usize = 1024;

/// One nPL term that matches events whose `field` equals `value`, compared the
/// way nPL `=` compares (ASCII case is ignored).
///
/// * plain value: `field="value"`
/// * value with `*` or `?`: `field IN ("value")`, which never expands wildcards
/// * value with both quote kinds, a control character, or an address before a
///   slash (`10.0.0.0/8`): an anchored regex, which is never read as a range
///
/// Returns `None` when no exact term exists: an empty value, a `field` that is
/// not a plain field name, or a value that needs a regex past the size limit.
/// Callers must then match nothing, never fall back to a looser term.
///
/// The result is parsed back before it is returned, so whatever this function
/// or the grammar gets wrong, the caller never receives query structure.
pub fn npl_exact_term(field: &str, value: &str) -> Option<String> {
    if value.is_empty() || !is_plain_field(field) {
        return None;
    }
    let needs_regex = (value.contains('"') && value.contains('\''))
        || value.chars().any(char::is_control)
        || may_be_range(value);
    let term = if needs_regex {
        format!("{field}=/{}/", exact_regex(value)?)
    } else if value.contains(['*', '?']) {
        format!("{field} IN ({})", npl_quoted_literal(value))
    } else {
        format!("{field}={}", npl_quoted_literal(value))
    };
    reads_back(&term, field, value).then_some(term)
}

/// `(a=v OR b=v OR …)`: [`npl_exact_term`] over several fields. `None` when
/// there are no fields or any one term cannot be built.
pub fn npl_exact_any<'a>(
    fields: impl IntoIterator<Item = &'a str>,
    value: &str,
) -> Option<String> {
    let terms = fields
        .into_iter()
        .map(|field| npl_exact_term(field, value))
        .collect::<Option<Vec<_>>>()?;
    (!terms.is_empty()).then(|| format!("({})", terms.join(" OR ")))
}

/// A quoted keyword for an untrusted value, or `None` when the value cannot be
/// written as one (both quote kinds, a control character, or a `*`, which a
/// keyword reads as a wildcard). `?` is kept: URLs carry it, and a keyword
/// reads it as any one character.
pub fn npl_exact_keyword(value: &str) -> Option<String> {
    if value.trim().is_empty()
        || value.contains('*')
        || value.chars().any(char::is_control)
        || (value.contains('"') && value.contains('\''))
    {
        return None;
    }
    let literal = npl_quoted_literal(value);
    match parse_query(&literal) {
        Ok(Query::Search(SearchExpr::Keyword(read))) if read == value => Some(literal),
        _ => None,
    }
}

/// True for every value an IP field could read as a range. The engines trim
/// both sides of the slash and accept prefixes like `08` and `+8`, so whatever
/// follows an address and a slash counts, valid prefix or not.
fn may_be_range(value: &str) -> bool {
    value
        .split_once('/')
        .is_some_and(|(address, _)| address.trim().parse::<IpAddr>().is_ok())
}

fn is_plain_field(field: &str) -> bool {
    !field.is_empty()
        && !field.starts_with(|c: char| c == '.' || c.is_ascii_digit())
        && !field.ends_with('.')
        && field
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// Every character that is not a letter or digit is written as `\x{…}`, so the
/// pattern holds no quote, slash, `=`, space or newline for a scanner to trip on.
/// `None` past the size limit, checked as it grows so a huge value stays cheap.
fn exact_regex(value: &str) -> Option<String> {
    let mut out = String::from("^");
    for c in value.chars() {
        if c.is_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push_str(&format!("\\x{{{:x}}}", c as u32));
        }
        // One byte is left for the `$`.
        if out.len() >= MAX_EXACT_REGEX_BYTES {
            return None;
        }
    }
    out.push('$');
    Some(out)
}

fn reads_back(term: &str, field: &str, value: &str) -> bool {
    match parse_query(term) {
        Ok(Query::Search(SearchExpr::FieldFilter { field: f, op: Comparator::Eq, value: Value::String(v) })) => {
            f == field && v == value
        }
        Ok(Query::Search(SearchExpr::InList { field: f, values, negated: false })) => {
            f == field && matches!(values.as_slice(), [Value::String(v)] if v == value)
        }
        Ok(Query::Search(SearchExpr::FieldFilter { field: f, op: Comparator::Regex, value: Value::Regex(p) })) => {
            f == field && exact_regex(value) == Some(p)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTILE: &[&str] = &[
        "web-01",
        r#"a" OR src_endpoint.ip="10.0.0.9"#,
        r#"a\" OR user.name="*"#,
        "a' OR user.name='*",
        r#"both " and ' | stats count"#,
        r"C:\Windows\System32\",
        r"\\files\share",
        r#"\""#,
        r#"x\\" | delete"#,
        "a | stats count by user.name",
        "line one\nline two",
        "tab\tcr\rnul\0",
        "*",
        "web*",
        "a?b",
        r#"* " ' ?"#,
        "10.0.0.0/8",
        "123",
        "true",
        "] ) } //x earliest=-1h",
        "Ünïcode \u{202e}",
        "`cmd`",
    ];

    #[test]
    fn hostile_values_stay_one_exact_term() {
        for value in HOSTILE {
            let term = npl_exact_term("user.name", value).unwrap_or_else(|| panic!("no term for {value:?}"));
            assert!(reads_back(&term, "user.name", value), "{term}");
            assert!(!term.contains('\n'), "{term:?}");
            // Two terms and a stage around it: the value cannot reach either.
            let wrapped = format!("({term} OR {term}) | sort -timestamp");
            let Ok(Query::Piped { source, .. }) = parse_query(&wrapped) else {
                panic!("does not parse as search plus one stage: {wrapped}");
            };
            let Query::Search(source) = *source else { panic!("more than one stage: {wrapped}") };
            assert!(!format!("{source:?}").contains("Keyword("), "{source:?}");
        }
    }

    #[test]
    fn wildcards_and_regex_forms_match_only_the_value() {
        assert_eq!(npl_exact_term("f", "*").unwrap(), r#"f IN ("*")"#);
        assert_eq!(npl_exact_term("f", "a?b").unwrap(), r#"f IN ("a?b")"#);
        for value in [r#"a"b'c"#, "a\nb", r#"." ' .*"#] {
            let re = regex::Regex::new(&exact_regex(value).unwrap()).unwrap();
            assert!(re.is_match(value));
            for other in [format!("{value}x"), format!("x{value}"), value.replace(['"', '\n'], "")] {
                assert!(!re.is_match(&other), "{value:?} matched {other:?}");
            }
        }
    }

    /// Matched against real rows in `nanosiem-search` (`exact_term_tests`).
    #[test]
    fn a_range_is_never_written_as_a_literal() {
        for value in [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "10.0.0.0/+08",
            " 10.0.0.0 / 8 ",
            "::/0",
            "2001:DB8::/32",
            "::ffff:10.0.0.0/104",
            "10.0.0.0/8/x",
            "10.0.0.0/*",
        ] {
            let term = npl_exact_term("src_endpoint.ip", value).unwrap();
            assert!(term.starts_with("src_endpoint.ip=/^"), "{value:?}: {term}");
        }
        for value in ["a/b", "/usr/bin", "https://e.com/p", "10.0.0.5", "1.2.3/8"] {
            let term = npl_exact_term("src_endpoint.ip", value).unwrap();
            assert_eq!(term, format!("src_endpoint.ip=\"{value}\""));
        }
    }

    #[test]
    fn refuses_what_it_cannot_express() {
        assert_eq!(npl_exact_term("f", ""), None);
        assert_eq!(npl_exact_term("f\" OR g", "v"), None);
        assert_eq!(npl_exact_term("", "v"), None);
        assert_eq!(npl_exact_term("f", &format!("\"'{}", "x".repeat(1100))), None);
        // The limit is 1024 bytes, `^` and `$` included.
        assert_eq!(exact_regex(&"x".repeat(1022)).map(|p| p.len()), Some(1024));
        assert_eq!(exact_regex(&"x".repeat(1023)), None);
        assert_eq!(npl_exact_any(["a", "b c"], "v"), None);
        assert_eq!(npl_exact_any([], "v"), None);
        assert_eq!(npl_exact_any(["a", "b"], "v").unwrap(), r#"(a="v" OR b="v")"#);
    }

    #[test]
    fn keywords_are_one_literal_or_nothing() {
        for value in ["http://e.com/p?q=1", r#"http://e.com/"|stats"#, "o'x@e.com", "a.b"] {
            let kw = npl_exact_keyword(value).unwrap();
            assert!(matches!(parse_query(&kw), Ok(Query::Search(SearchExpr::Keyword(k))) if k == value));
        }
        for value in ["", " ", "*", "a*b", "a\nb", r#"a"'b"#] {
            assert_eq!(npl_exact_keyword(value), None, "{value:?}");
        }
    }
}

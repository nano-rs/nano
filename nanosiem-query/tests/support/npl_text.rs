// SPDX-License-Identifier: AGPL-3.0-or-later

//! Random nPL text for round-trip tests (NAN-6307).
//!
//! The strategies write TEXT, in every spelling the grammar has, and then
//! damage some of it. The tests keep what the parser accepts, so they cover
//! what a person can type rather than what a printer is known to handle.

use nanosiem_query::query::Query;
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

/// `cases` from a fixed seed, so a normal run gives the same answer each time.
/// `PROPTEST_CASES=20000` looks for new failures, with a new seed per run.
pub fn config(cases: u32) -> ProptestConfig {
    let wanted = std::env::var("PROPTEST_CASES").ok().and_then(|n| n.parse().ok());
    ProptestConfig {
        cases: wanted.unwrap_or(cases),
        rng_seed: match wanted {
            Some(_) => RngSeed::Random,
            None => RngSeed::Fixed(6307),
        },
        failure_persistence: None,
        max_shrink_iters: 20_000,
        ..ProptestConfig::default()
    }
}

/// Text with the characters that are syntax somewhere.
fn messy() -> impl Strategy<Value = String> {
    let piece = prop::sample::select(vec![
        "a", "b", "x1", "k v", " ", "[", "]", "(", ")", "|", "+", ",", "*", "#", "=", "-", "/", "//",
        " // ", "/*", " /* ", "\\", "\\\\", "\"", "'", ".", ":", "~", "~1", "$", "@", "?", "`", "{", "é",
        "earliest=-1h", " latest=now", " OR ", " AND ", "NOT ", " by ", "unmapped.", "\\d+", "\\Q", "\\E",
    ]);
    prop::collection::vec(piece, 1..6).prop_map(|p| p.concat())
}

fn quoted() -> impl Strategy<Value = String> {
    (messy(), any::<bool>()).prop_map(|(text, double)| {
        let quote = if double { '"' } else { '\'' };
        format!("{quote}{}{quote}", text.replace(quote, ""))
    })
}

/// `unmapped."…"` with any key, spelled with the escapes the parser reads.
fn vendor_key() -> impl Strategy<Value = String> {
    (messy(), prop::sample::select(vec!["unmapped.", "unmapped.v.", "unmapped.a-b."])).prop_map(
        |(key, root)| format!("{root}\"{}\"", key.replace('\\', "\\\\").replace('"', "\\\"")),
    )
}

pub fn name() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => prop::sample::select(vec![
            "a", "b.c", "src_endpoint.ip", "metadata_x", "a~1b", "unmapped.a", "unmapped.a-b",
            "unmapped.a.b/c", "unmapped.\"k v\"", "unmapped.\"a.b\".c", "true1", "interval_x", "note",
            "eval_x", "\"unmapped.User Agent\"", "\"ext.User Agent\"", "\"b.c\"", "\"p95 latency\"",
            "\"ioc\"", "\"latest\"", "'a'", "AND", "OR", "not", "in", "by", "count", "ünï",
        ]).prop_map(str::to_string),
        2 => vendor_key(),
        1 => quoted(),
    ]
}

fn regex_body() -> impl Strategy<Value = String> {
    messy().prop_map(|t| t.replace('/', "\\/"))
}

fn value() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => prop::sample::select(vec![
            "1", "-2.5", "007", "1e5", "10.0.0.1", "10.0.0.0/8", "true", "falsey", "foo", "foo-bar",
            "a*", "*", "C:\\x\\", "http://h/p", "2605:d580::1", "x@y.z", "INTERVAL 5 MINUTES",
            "INTERVAL 5000 MILLISECONDS", "interval_x", "\"\"", "'it\"s'", "\"a\\\"", "\"\\\\srv\\x\"",
        ]).prop_map(str::to_string),
        2 => quoted(),
        1 => name(),
    ]
}

/// An eval expression.
pub fn eval_text() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        3 => prop::sample::select(vec![
            "a", "b.c", "7", "-2.5", "true", "\"s | x\"", "unmapped.\"k v\"", "unmapped.a", "now()",
            "INTERVAL 2 HOURS", "10.0.0.1", "interval_x", "/a\\/b/i",
        ]).prop_map(str::to_string),
        1 => vendor_key(),
        1 => quoted(),
        // Brackets that do not pair up are a regex no engine takes, and they
        // would hide the end of a `[…]` subsearch.
        1 => regex_body().prop_map(|r| {
            let r = r.replace(['[', ']', '(', ')'], "");
            format!("/{r}/")
        }),
    ];
    leaf.prop_recursive(5, 40, 3, |inner| {
        let op = prop::sample::select(vec![
            "+", "-", "*", "/", "%", ".", "=", "!=", "<", ">=", "AND", "OR", "CONTAINS", "LIKE",
        ]);
        prop_oneof![
            3 => (inner.clone(), op.clone(), inner.clone()).prop_map(|(l, o, r)| format!("({l}) {o} ({r})")),
            3 => (inner.clone(), op, inner.clone()).prop_map(|(l, o, r)| format!("{l} {o} {r}")),
            1 => inner.clone().prop_map(|e| format!("NOT ({e})")),
            1 => inner.clone().prop_map(|e| format!("not({e})")),
            1 => inner.clone().prop_map(|e| format!("lower({e})")),
            1 => (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("{a} NOT IN ({b}, 2)")),
            1 => (inner.clone(), inner.clone(), inner).prop_map(|(a, b, c)| format!("if({a}, {b}, {c})")),
        ]
    })
}

/// A search or `where` condition.
pub fn condition() -> impl Strategy<Value = String> {
    let op = prop::sample::select(vec!["=", "!=", ">", "<=", "==", "<>", " = ", " > "]);
    let word = prop::sample::select(vec!["LIKE", "NOT LIKE", "CONTAINS", "NOT CONTAINS", "STARTSWITH", "ENDSWITH"]);
    let func = prop::sample::select(vec!["lower", "len", "isnull", "cidr_match", "like", "match", "not", "in"]);
    let term = prop_oneof![
        4 => (name(), op.clone(), value()).prop_map(|(n, o, v)| format!("{n}{o}{v}")),
        2 => (name(), word.clone(), value()).prop_map(|(n, o, v)| format!("{n} {o} {v}")),
        2 => (name(), any::<bool>(), quoted())
            .prop_map(|(n, not, r)| format!("{n} {} {r}", if not { "!~" } else { "=~" })),
        2 => (name(), any::<bool>(), regex_body())
            .prop_map(|(n, not, r)| format!("{n}{}/{r}/", if not { "!=" } else { "=" })),
        1 => (name(), value(), value()).prop_map(|(n, a, b)| format!("{n} NOT IN ({a}, {b})")),
        1 => (name(), value()).prop_map(|(n, a)| format!("{n} IN CIDR({a}, \"10.0.0.0/8\")")),
        1 => (name(), name(), value()).prop_map(|(n, f, v)| format!("{n} IN [{f}={v} | table {f}]")),
        1 => (func.clone(), name(), value()).prop_map(|(f, n, v)| format!("{f}({n}, {v})")),
        1 => (func.clone(), name(), op.clone(), value()).prop_map(|(f, n, o, v)| format!("{f}({n}){o}{v}")),
        1 => (func, name(), word, value()).prop_map(|(f, n, o, v)| format!("{f}({n}) {o} {v}")),
        2 => value(),
        1 => value().prop_map(|v| format!("ioc={v}")),
        1 => (value(), value()).prop_map(|(a, b)| format!("ioc in [{a}, {b}]")),
        2 => (name(), op, eval_text()).prop_map(|(n, o, e)| format!("{n}{o}{e}")),
        1 => eval_text(),
    ];
    term.prop_recursive(3, 8, 2, |inner| {
        let join = prop::sample::select(vec![" ", " AND ", " OR ", " && ", " || "]);
        prop_oneof![
            3 => (inner.clone(), join, inner.clone()).prop_map(|(l, j, r)| format!("{l}{j}{r}")),
            1 => inner.clone().prop_map(|e| format!("NOT {e}")),
            1 => inner.prop_map(|e| format!("({e})")),
        ]
    })
}

/// A whole query: conditions in every place that takes one, and every slot
/// template with a random spelling in place of `zzq`.
pub fn query(slots: &'static [&'static str]) -> impl Strategy<Value = String> {
    let text = prop_oneof![
        4 => condition(),
        2 => condition().prop_map(|c| format!("* | where {c}")),
        2 => condition().prop_map(|c| format!("a=1 | search {c}")),
        1 => (condition(), condition()).prop_map(|(a, b)| format!("{a} | append [{b} | head 5]")),
        1 => condition().prop_map(|c| format!("* | transaction a startswith=({c}) endswith=(b=1)")),
        1 => condition().prop_map(|c| format!("* | sequence by a maxspan=60s [{c}] [b=1]")),
        1 => eval_text().prop_map(|e| format!("* | eval x={e}, y=1 | stats sum({e}) as s by x")),
        3 => (prop::sample::select(slots), name()).prop_map(|(s, n)| {
            s.replace("\"zzq\"", &n).replace("zzq", &n)
        }),
    ];
    // A third of the texts lose or repeat a piece.
    (text, 0usize..3, any::<prop::sample::Index>(), 1usize..4, any::<bool>()).prop_map(
        |(text, damage, at, len, repeat)| {
            if damage != 0 {
                return text;
            }
            let chars: Vec<char> = text.chars().collect();
            let start = at.index(chars.len().max(1));
            let end = (start + len).min(chars.len());
            let mut out: String = chars[..start].iter().collect();
            if repeat {
                out.extend(chars[start..end].iter().chain(&chars[start..end]));
            }
            out.extend(&chars[end..]);
            out
        },
    )
}

/// The AST without the spelling differences that mean the same:
/// `((a + 1 > 2))` keeps a `Group` that `(a + 1 > 2)` does not, and a quote in
/// a regex may be written `\x22`, as a slash may be written `\/`.
pub fn normalized(query: &Query) -> serde_json::Value {
    fn regex_text(pattern: &str) -> String {
        // Inside `\Q…\E` a backslash is a literal character.
        if pattern.contains("\\Q") {
            let mut text = pattern.to_string();
            for (escaped, plain) in [("x22", "\""), ("x27", "'"), ("x3d", "="), ("x20", " ")] {
                text = text.replace(&format!("\\E\\{escaped}\\Q"), plain);
                text = text.replace(&format!("\\{escaped}"), plain).replace(&format!("\\{plain}"), plain);
            }
            return text.replace("\\E\"\\Q", "\"").replace("\\E'\\Q", "'").replace("\\/", "/");
        }
        let (mut out, mut chars) = (String::new(), pattern.chars());
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            let rest = chars.as_str();
            let hex = [("x22", '"'), ("x27", '\''), ("x3d", '='), ("x20", ' ')];
            if let Some((code, plain)) = hex.iter().find(|(code, _)| rest.starts_with(code)) {
                out.push(*plain);
                chars = rest[code.len()..].chars();
                continue;
            }
            match chars.next() {
                Some(plain @ ('/' | '"' | '\'' | '=' | ' ')) => out.push(plain),
                Some(other) => out.extend([c, other]),
                None => out.push(c),
            }
        }
        out
    }
    fn walk(value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => {
                let map: serde_json::Map<_, _> = map
                    .into_iter()
                    .map(|(k, v)| match (k.as_str(), v) {
                        ("Regex", serde_json::Value::String(p)) => (k, regex_text(&p).into()),
                        (_, v) => (k, walk(v)),
                    })
                    .collect();
                match map.get("Group") {
                    Some(inner) if inner.get("EvalPredicate").is_some() => inner.clone(),
                    _ => serde_json::Value::Object(map),
                }
            }
            serde_json::Value::Array(items) => items.into_iter().map(walk).collect(),
            other => other,
        }
    }
    walk(serde_json::to_value(query).unwrap())
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6307: a source-restricted user gets the rows an unrestricted user
//! gets, minus the denied sources. Never fewer, and never an error for a query
//! that runs unrestricted.
//!
//! The rewritten text must therefore parse to the original query plus the
//! exclusion, and must carry the same time range.

use super::*;
use crate::query::{extract_time_modifier_tokens, parse_query, strip_comments};
use proptest::prelude::*;

#[path = "../../../../../nanosiem-query/tests/support/npl_text.rs"]
mod npl_text;

const SLOTS: &[&str] = &[
    "zzq",
    "* | stats count(zzq) as zzq by zzq",
    "* | table zzq, b",
    "* | sort -zzq",
    "* | rename zzq as b",
    "* | dedup zzq",
    "* | bin zzq span=5m",
    "* | join zzq [zzq=1 | table zzq]",
    "* | where lower(zzq)=\"zzq\"",
    "* | rex field=zzq \"(?<a>x)\"",
];

/// `Err` when the rewrite of `text` is not the original plus the exclusion.
fn check(text: &str) -> Result<bool, String> {
    let Ok(original) = parse_query(text) else {
        return Ok(false);
    };
    for deny in [&["audit"][..], &["audit", "hr_system"][..]] {
        let deny: BTreeSet<String> = deny.iter().map(|s| s.to_string()).collect();
        let scoped = enforce_source_scope(text, &deny).map_err(|e| format!("{text}\n refused: {e}"))?;
        let expected = inject_source_type_exclusion_recursive(&original, &deny);
        let actual = parse_query(&scoped).map_err(|e| format!("{text}\n became {scoped}\n {e}"))?;
        if npl_text::normalized(&expected) != npl_text::normalized(&actual) {
            return Err(format!("{text}\n became {scoped}, a different query"));
        }
        let (before, after) = (extract_time_modifier_tokens(&strip_comments(text)), extract_time_modifier_tokens(&scoped));
        if before != after {
            return Err(format!("{text}\n became {scoped}\n time range {before:?} became {after:?}"));
        }
    }
    Ok(true)
}

#[test]
fn reported_queries_mean_the_same_when_scoped() {
    for q in [
        r#"unmapped."a[0]"=1"#,
        r#"unmapped."a[0]"="foo" earliest=-1h"#,
        r#"unmapped."a\"b"="foo" c="x // y" earliest=-1h"#,
        r#"unmapped."a+b"="foo" | where unmapped."a,b"="foo""#,
        r#"a =~ 'foo"\' b=" // note""#,
        r#"a =~ 'foo"\' earliest=-1h"#,
        r#"a =~ "[[]" earliest=-1h latest=now"#,
        "* | where a = not(b)",
        // The commented-out time range must stay out.
        "base // earliest=-30d was too slow",
        "base /* latest=now */ earliest=-1h",
        r#"* | sequence by a maxspan=60s [a=NOT ('k v' >= / OR /) AND 'a'<=1] [b=1]"#,
        // The parentheses the rewrite adds must not change the filter.
        "total > a + b",
        "a>((a) + (a)) + (a)",
        "a=not((a) + (a))",
        r#"a=if((a) + (a),not(unmapped."a"), -2.5)"#,
        r#"* | where "p95 latency"=x"#,
        // The word must stay a word next to `in(…)`.
        "error* in(status, 200)=0",
        "error* OR in(status, 200)=0",
        "a- in(status, 200)=0",
        "a/ in(status, 200)=0",
        "a* in(a)=1",
        "error* in(status, 200)=false",
        "error* NOT in(status, 200)=true",
        "auth- in(status, 200)=false",
        r#"* | where a==1 'k v'!=/ OR \/"#,
        r#"* | where  ('k v'!=/k v\/) lower(a)=1 a=1"#,
        r#"* | where a=1 a=1 "ioc">/a/ AND 'a' a==1 OR a=1"#,
        // A filter that also enriches.
        "* | prevalence hash_prevalence < 5 enrich=true",
        "* | prevalence domain_first_seen > now() - 24h enrich=true window=7d",
        "* | prevalence hash_prevalence < 5 window=7d",
        "* | prevalence enrich=false",
        // A path, and a `\/` somewhere after it.
        r#"* | where "http.path"=/api/v1 AND message=/foo\/bar/"#,
        r#"* | where "file.path"=/var/log/auth.log | rex field=message "(?<p>a\/b)""#,
    ] {
        assert_eq!(check(q), Ok(true), "{q}");
    }
}

proptest! {
    #![proptest_config(npl_text::config(1500))]

    #[test]
    fn prop_scoped_text_is_the_original_plus_the_exclusion(
        text in npl_text::query(SLOTS),
        window in prop::sample::select(vec!["", " earliest=-1h", " earliest=-7d latest=now"]),
    ) {
        if let Err(problem) = check(&format!("{text}{window}")) {
            prop_assert!(false, "{}", problem);
        }
    }
}

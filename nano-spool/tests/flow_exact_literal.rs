// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6319: a SOAR flow binds event values containing nPL wildcards as an
//! escaped `/^...$/` equality. This engine must read that form as one exact
//! value (without regard to case, as equality is).

use nano_spool::query::npl::{parse_npl, CiCompiledFilter};
use serde_json::json;

fn hit(query: &str, user: &str) -> bool {
    let plan = parse_npl(query).unwrap_or_else(|e| panic!("{query}: {e}"));
    CiCompiledFilter::compile(&plan.search).unwrap().eval_json(&json!({"actor.user.name": user}))
}

#[test]
fn an_escaped_equality_matches_one_value_only() {
    assert!(hit(r#"actor.user.name = "svc*""#, "svc-backup"), "control: a plain wildcard is a pattern");
    let star = r"actor.user.name = /^svc\x2A$/";
    assert!(hit(star, "svc*"));
    assert!(hit(star, "SVC*"));
    assert!(!hit(star, "svc-backup"));
    assert!(!hit(star, "xsvc*"));
    let not_star = r"actor.user.name != /^svc\x2A$/";
    assert!(hit(not_star, "svc-backup"));
    assert!(!hit(not_star, "svc*"));
    assert!(hit(r"actor.user.name = /^a\x27b\x22c$/", "a'b\"c"));
    assert!(hit(r"actor.user.name = /^10\x2E0\x2E0\x2E0\x2F8$/", "10.0.0.0/8"));
    assert!(!hit(r"actor.user.name = /^10\x2E0\x2E0\x2E0\x2F8$/", "10.1.2.3"));
}

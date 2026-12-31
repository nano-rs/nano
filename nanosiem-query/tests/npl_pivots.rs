// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6321: queries the web and desktop apps build when an analyst clicks a
//! value, run through the real parser. The apps' own tests check that they emit
//! these strings; this checks that each one means what the analyst clicked.

use nanosiem_query::query::{parse_query, Query, SearchExpr, Value};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    accepted_fields: Vec<Accepted>,
    refused_fields: Vec<String>,
    queries: Vec<Case>,
}

#[derive(Deserialize)]
struct Accepted {
    field: String,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    query: String,
    terms: Vec<Vec<String>>,
    stages: usize,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("fixtures/npl_pivots.json")).expect("fixture")
}

fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Regex(r) => format!("/{r}/"),
        other => format!("{other:?}"),
    }
}

fn collect(expr: &SearchExpr, out: &mut Vec<Vec<String>>) {
    match expr {
        SearchExpr::And(a, b) | SearchExpr::Or(a, b) => {
            collect(a, out);
            collect(b, out);
        }
        SearchExpr::Group(inner) => collect(inner, out),
        SearchExpr::Keyword(k) => out.push(vec!["keyword".into(), k.clone()]),
        SearchExpr::FieldFilter { field, op, value } => {
            out.push(vec![field.clone(), format!("{op:?}"), text(value)]);
        }
        SearchExpr::InList {
            field,
            values,
            negated,
        } => {
            let mut term = vec![
                field.clone(),
                if *negated { "NOT IN" } else { "IN" }.to_string(),
            ];
            term.extend(values.iter().map(text));
            out.push(term);
        }
        other => out.push(vec![format!("{other:?}")]),
    }
}

fn read(input: &str) -> (Vec<Vec<String>>, usize) {
    let mut query = parse_query(input).unwrap_or_else(|e| panic!("{input:?}: {e:?}"));
    let mut stages = 0;
    while let Query::Piped { source, .. } = query {
        stages += 1;
        query = *source;
    }
    let mut terms = Vec::new();
    if let Query::Search(expr) = &query {
        collect(expr, &mut terms);
    }
    (terms, stages)
}

#[test]
fn clicked_values_parse_to_the_filter_the_analyst_chose() {
    for case in fixture().queries {
        let (terms, stages) = read(&case.query);
        assert_eq!(terms, case.terms, "{}: {:?}", case.name, case.query);
        assert_eq!(stages, case.stages, "{}: {:?}", case.name, case.query);
    }
}

#[test]
fn accepted_field_names_stay_fields() {
    for Accepted { field, reference } in fixture().accepted_fields {
        for (op, name) in [("=", "Eq"), ("!=", "Ne")] {
            let query = format!("{reference}{op}\"v\"");
            let term = vec![field.clone(), name.to_string(), "v".to_string()];
            assert_eq!(read(&query), (vec![term.clone()], 0), "{query:?}");
            let after = format!("a=1 {query}");
            let base = ["a", "Eq", "1"].map(String::from).to_vec();
            assert_eq!(read(&after), (vec![base, term], 0), "{after:?}");
        }
        let query = format!("{reference} IN (\"*\")");
        assert_eq!(
            read(&query).0,
            vec![vec![field.clone(), "IN".to_string(), "*".to_string()]],
            "{query:?}"
        );
    }
}

/// The apps refuse these names because no spelling is a plain field filter in
/// every form they build: `=` and `IN`, alone and after another term.
#[test]
fn refused_field_names_have_no_working_spelling() {
    let last_term = |query: &str| {
        let mut terms = Vec::new();
        if let Ok(Query::Search(expr)) = parse_query(query) {
            collect(&expr, &mut terms);
        }
        terms.pop()
    };
    for field in fixture().refused_fields {
        for reference in [field.clone(), format!("\"{field}\"")] {
            let works = ["", "a=1 "].iter().all(|before| {
                [("=\"v\"", "Eq"), (" IN (\"v\")", "IN")]
                    .iter()
                    .all(|(filter, op)| {
                        let want = vec![field.clone(), op.to_string(), "v".to_string()];
                        last_term(&format!("{before}{reference}{filter}")) == Some(want)
                    })
            });
            assert!(
                !works,
                "{reference:?} works, so the apps should not refuse it"
            );
        }
    }
}

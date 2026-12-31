// SPDX-License-Identifier: AGPL-3.0-or-later
//! Runs filters on true/false values on a real ClickHouse with the nano schema.
//!
//! A comparison (`eval same = (a = b)`) is a UInt8 there, so its text is '0' or '1' and a filter
//! on the text 'false' never matches: rules such as "domain fronting" were silent.
//!
//! Run it against a disposable ClickHouse only (it writes events):
//! `CLICKHOUSE_TEST_URL=http://127.0.0.1:58123 cargo test -p nanosiem-core --lib -- \
//!  --ignored true_and_false_filters_on_a_real_clickhouse`

use super::npl_golden_corpus_tests::sql_only_service;
use crate::auth::ScopeSet;
use crate::search::TimeRangeInput;
use serde_json::{json, Value};

async fn run(url: &str, sql: String) -> String {
    let mut request = reqwest::Client::new()
        .post(format!("{url}/?database=nanosiem&date_time_input_format=best_effort"))
        .body(sql.clone());
    if let Some(user) = nanosiem_test_db::ch_user() {
        request = request.basic_auth(user, nanosiem_test_db::ch_password());
    }
    let response = request.send().await.unwrap();
    let ok = response.status().is_success();
    let text = response.text().await.unwrap();
    assert!(ok, "{text}\n{sql}");
    text
}

fn events(source: &str) -> Vec<Value> {
    let web = |host: &str, url: &str| {
        json!({
            "class_uid": 4002, "src_endpoint": { "hostname": host, "ip": "10.0.0.5" },
            "dst_endpoint": { "hostname": "d1.cloudfront.net" },
            "http_request": { "url": { "hostname": url, "url_string": format!("https://{url}/x") } },
        })
    };
    let word = |host: &str, value: &str| {
        json!({ "class_uid": 6003, "device": { "hostname": host }, "unmapped": { "word": value } })
    };
    let logon = |host: &str, session: Value| {
        json!({ "class_uid": 3002, "device": { "hostname": host }, "actor": { "session": session } })
    };
    [
        web("web-same", "d1.cloudfront.net"),
        web("web-differ", "bank.example"),
        word("word-true", "true"),
        word("word-false", "false"),
        word("word-5", "5"),
        word("word-6", "6"),
        logon("mfa-true", json!({ "is_mfa": true })),
        logon("mfa-false", json!({ "is_mfa": false })),
        logon("mfa-one", json!({ "is_mfa": 1 })),
        logon("mfa-zero", json!({ "is_mfa": 0 })),
        logon("mfa-missing", json!({ "uid": "s-1" })),
    ]
    .into_iter()
    .map(|mut e| {
        e["time"] = json!(chrono::Utc::now().timestamp_millis() - 60_000);
        e["activity_id"] = json!(1);
        e["metadata"] = json!({ "log_source": source, "version": "1.10.0" });
        e
    })
    .collect()
}

#[tokio::test]
#[ignore = "needs a disposable ClickHouse with the nano schema: CLICKHOUSE_TEST_URL"]
async fn true_and_false_filters_on_a_real_clickhouse() {
    let url = nanosiem_test_db::ch_url().expect("CLICKHOUSE_TEST_URL");
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let rows: Vec<String> =
        events(&run_id).into_iter().map(|e| json!({ "event": e }).to_string()).collect();
    run(&url, format!("INSERT INTO ocsf_logs_raw (event) FORMAT JSONEachRow\n{}", rows.join("\n"))).await;

    let own = |class: u32, rest: &str| {
        format!(r#"metadata.log_source="{run_id}" class_uid={class} | {rest} | table device.hostname, src_endpoint.hostname"#)
    };
    let same = |filter: &str| {
        own(4002, &format!("eval same = (http_request.url.hostname = dst_endpoint.hostname) | where {filter}"))
    };
    // `nullif` makes the comparison NULL for "word-true": neither filter returns that event.
    let five = |filter: &str| {
        own(6003, &format!(r#"eval five = (nullif(unmapped.word, "true") = "5") | where {filter}"#))
    };
    let word = |filter: &str| own(6003, &format!("eval w = unmapped.word | where {filter}"));
    let mfa = |filter: &str| own(3002, &format!("where {filter}"));
    let mut cases = vec![
        (same("same = false"), vec!["web-differ"]),
        (same("same = true"), vec!["web-same"]),
        (same("same != false"), vec!["web-same"]),
        (same("same != true"), vec!["web-differ"]),
        (five("five = true"), vec!["word-5"]),
        (five("five = false"), vec!["word-6", "word-false"]),
        (five("five != true"), vec!["word-6", "word-false"]),
        (five("five != false"), vec!["word-5"]),
        (word("w = true"), vec!["word-true"]),
        (word("w = false"), vec!["word-false"]),
        (word("w != true"), vec!["word-5", "word-6", "word-false"]),
        (mfa("actor.session.is_mfa = true"), vec!["mfa-one", "mfa-true"]),
        (mfa("actor.session.is_mfa = false"), vec!["mfa-false", "mfa-zero"]),
        (mfa(r#"actor.session.is_mfa = "true""#), vec!["mfa-one", "mfa-true"]),
        (mfa("actor.session.is_mfa = 1"), vec!["mfa-one", "mfa-true"]),
        (mfa("actor.session.is_mfa != true"), vec!["mfa-false", "mfa-missing", "mfa-zero"]),
        (mfa("actor.session.is_mfa IN (true)"), vec!["mfa-one", "mfa-true"]),
        (own(3002, "eval x=1 | where actor.session.is_mfa = 0"), vec!["mfa-false", "mfa-zero"]),
        (mfa("is_mfa=true OR actor.session.is_mfa=true"), vec!["mfa-one", "mfa-true"]),
    ];
    let shipped = super::npl_golden_corpus_tests::load_corpus()
        .into_iter()
        .find(|row| row.src == "rules:command_control-ocsf/domain_fronting.yml")
        .expect("the shipped rule is in the corpus")
        .q;
    // Without the prevalence stages: their dictionaries need a separate refresh.
    let rule = shipped.split("\n| prevalence").next().unwrap();
    let rule = rule.replacen("class_uid=4002", &format!(r#"metadata.log_source="{run_id}" class_uid=4002"#), 1);
    cases.push((rule, vec!["web-differ"]));

    let service = sql_only_service("ocsf");
    let now = chrono::Utc::now();
    let range = TimeRangeInput::new(now - chrono::Duration::minutes(30), now + chrono::Duration::minutes(5));
    let hosts: Vec<String> = events("").iter().map(|e| {
        let host = &e["device"]["hostname"];
        host.as_str().or(e["src_endpoint"]["hostname"].as_str()).unwrap().to_string()
    }).collect();
    let mut wrong = Vec::new();
    for (query, expected) in cases {
        let sql = service
            .explain(&query, &range, false, None, &ScopeSet::unrestricted())
            .await
            .unwrap();
        let sql = sql.split("\n\n-- Note").next().unwrap();
        let found = run(&url, format!("SELECT * FROM (\n{sql}\n) FORMAT JSONEachRow")).await;
        let mut got: Vec<&str> = hosts
            .iter()
            .map(String::as_str)
            .filter(|h| found.contains(&format!("\"{h}\"")))
            .collect();
        got.sort_unstable();
        println!("{} got {got:?}: {}", if got == expected { "right" } else { "WRONG" }, query.replace('\n', " "));
        if got != expected {
            wrong.push(format!("{query}\n  got {got:?}, expected {expected:?}\n{sql}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

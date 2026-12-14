// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 adversarial review, lane a6: PII / secrets that still reach the LLM prompt after
//! `backend::redact_sensitive_log_values` (which now ends in `egress_scrub`).
//! Each `r3_bug_*` test lists realistic log shapes and FAILS if any listed literal survives.

use ocsf_forge::backend::redact_sensitive_log_values as scrub;

fn leaks(cases: &[(&str, &[&str])]) -> Vec<String> {
    let mut out = Vec::new();
    for (raw, secrets) in cases {
        let s = scrub(raw);
        for lit in *secrets {
            if s.contains(lit) {
                out.push(format!("LEAK `{lit}`\n   in:  {raw}\n   out: {s}"));
            }
        }
    }
    for l in &out {
        println!("{l}");
    }
    out
}

/// Windows Security events rendered as text (the most common Windows shape in syslog / WEF
/// forwarding): "Account Name:" / "Workstation Name:" with a space inside the key.
#[test]
fn r3_bug_windows_rendered_message_identity_fields_leak() {
    let raw = "An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tS-1-5-18\n\tAccount Name:\t\tjdoe.smith\n\tAccount Domain:\t\tACMECORP\n\nNetwork Information:\n\tWorkstation Name:\tPAYROLL-WKS42\n\tSource Network Address:\t10.1.2.3";
    let l = leaks(&[(raw, &["jdoe.smith", "ACMECORP", "PAYROLL-WKS42"])]);
    assert!(l.is_empty(), "{} leaks", l.len());
}

/// key=value variants the kv regex misses.
#[test]
fn r3_bug_key_value_user_and_host_variants_leak() {
    let cases: &[(&str, &[&str])] = &[
        ("user-name=jdoe1 action=login", &["jdoe1"]),
        ("user = \"John Smith\" result=ok", &["Smith"]),
        ("cs1Label=username cs1=jdoe2 dhost=x", &["jdoe2"]),
        ("CEF:0|Acme|FW|1|100|login|5|suid=jdoe3 src=1.2.3.4", &["jdoe3"]),
        ("op=login name=jdoe4 status=ok", &["jdoe4"]),
        ("login attempt by ACMECORP\\jdoe5 failed", &["jdoe5"]),
        ("dn=\"CN=Jane Roe,OU=Finance,DC=acme,DC=com\"", &["Jane Roe"]),
        ("connection from payroll-db01.acme.com port 443", &["payroll-db01"]),
        ("username%3Djdoe6%26next%3D1", &["jdoe6"]),
    ];
    let l = leaks(cases);
    assert!(l.is_empty(), "{} leaks", l.len());
}

/// JSON keys that are clearly identities but not in the exact-match key list, and identities
/// carried as JSON object KEYS (only values are scrubbed).
#[test]
fn r3_bug_json_identity_keys_outside_the_list_leak() {
    let cases: &[(&str, &[&str])] = &[
        (r#"{"ClientUserName":"jdoe7","SourceHostname":"HR-LAPTOP-9"}"#, &["jdoe7", "HR-LAPTOP-9"]),
        (r#"{"src_user_name":"jdoe8","dest_host_name":"FIN-SRV-2"}"#, &["jdoe8", "FIN-SRV-2"]),
        (r#"{"sessions":{"jdoe9@acme.io":{"n":3}}}"#, &["jdoe9@acme.io"]),
        (r#"{"Actor":{"DisplayName":"Mallory Ng","Email":"m.ng@acme.io"}}"#, &["Mallory Ng", "m.ng@acme.io"]),
    ];
    let l = leaks(cases);
    assert!(l.is_empty(), "{} leaks", l.len());
}

/// Emails in shapes the email regex does not match.
#[test]
fn r3_bug_obfuscated_and_encoded_emails_leak() {
    let cases: &[(&str, &[&str])] = &[
        ("to=jdoe10%40acme.io", &["jdoe10"]),
        ("rcpt=<jdoe11 at acme.io>", &["jdoe11"]),
        ("from jdoe12@mail01 (local delivery)", &["jdoe12"]),
    ];
    let l = leaks(cases);
    assert!(l.is_empty(), "{} leaks", l.len());
}

/// Secrets in free text that are not `key=value` with a known key.
#[test]
fn r3_bug_bare_tokens_in_free_text_leak() {
    let cases: &[(&str, &[&str])] = &[
        (
            concat!("git clone https://", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8@github.com/acme/x"),
            &[concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")],
        ),
        (
            concat!("slack hook used ", "xoxb-", "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"),
            &[concat!("xoxb-", "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx")],
        ),
        (
            concat!("X-Api-Key: ", "sk_live_", "51HxYzABCDEF1234567890"),
            &[concat!("sk_live_", "51HxYzABCDEF1234567890")],
        ),
        ("token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqZG9lIn0.c2lnbmF0dXJlMTIz", &["eyJzdWIiOiJqZG9lIn0"]),
        ("mysql --user=svc --password S3cretSpace99 -h db", &["S3cretSpace99"]),
    ];
    let l = leaks(cases);
    assert!(l.is_empty(), "{} leaks", l.len());
}

/// What held: the R2 B8 shapes and their close variants.
#[test]
fn r3_ok_r2_b8_shapes_and_close_variants_are_scrubbed() {
    let cases: &[(&str, &[&str])] = &[
        ("Failed password for invalid user jdoe from 10.0.0.1 port 22", &["jdoe "]),
        ("USERNAME=jdoe13 HOSTNAME=FIN-DB7", &["jdoe13", "FIN-DB7"]),
        (r#"{"user":{"name":"Dana Lee"},"msg":"by erin@acme.io"}"#, &["Dana Lee", "erin@acme.io"]),
        ("password=hunter2 api_key=abcd1234efgh", &["hunter2", "abcd1234efgh"]),
        ("Authorization: Bearer abcdefghijklmnop", &["abcdefghijklmnop"]),
        ("AKIAIOSFODNN7EXAMPLE used", &["AKIAIOSFODNN7EXAMPLE"]),
        (r#"{"msg":"user=\"jdoe14\" logged in"}"#, &["jdoe14"]),
    ];
    let l = leaks(cases);
    assert!(l.is_empty(), "{} leaks", l.len());
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Integration & framing tests for generic nested-quote KV handling and quoting/escaping/delimiter
//! hardening in `ocsf_forge::vrl_compiler::emit_lenient_kv_parse`.

use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::ir::FramingSpec;
use ocsf_forge::types::{DetectedFormat, EnvelopeKind};
use ocsf_forge::verifier::{compile_vrl_safe, execute_vrl_on_sample};
use ocsf_forge::vrl_compiler::compile_framing_only_vrl;
use regex::Regex;
use serde_json::Value;

/// Mirror every static safety & warning gate in `nanosiem-parsers/src/parsers/validator.rs` so
/// generated Etch VRL is guaranteed to pass `VrlValidator::validate_vrl` with ZERO hex-obfuscation
/// warnings, ZERO blocked functions, ZERO E651 warnings, and nesting depth <= 20.
fn assert_nanosiem_core_vrl_validator_clean(vrl_code: &str) {
    assert!(!vrl_code.trim().is_empty(), "generated VRL must not be empty");
    assert!(
        vrl_code.len() <= 1024 * 1024,
        "generated VRL exceeds MAX_VRL_SIZE (1 MiB)"
    );

    // Dangerous patterns (validator.rs DANGEROUS_PATTERNS)
    for forbidden in ["'''", "\\x00", "\\0"] {
        assert!(
            !vrl_code.contains(forbidden),
            "generated VRL contains forbidden pattern `{forbidden}`"
        );
    }

    // Dangerous functions (validator.rs DANGEROUS_FUNCTION_PATTERNS)
    let lower = vrl_code.to_lowercase();
    for forbidden_fn in [
        "exec(",
        "exec!(",
        "system(",
        "system!(",
        "shell(",
        "shell!(",
        "get_env_var(",
        "get_env_var!(",
        "http_request(",
        "http_request!(",
        "dns_lookup(",
        "dns_lookup!(",
        "reverse_dns(",
        "reverse_dns!(",
        "get_hostname(",
        "get_hostname!(",
    ] {
        assert!(
            !lower.contains(forbidden_fn),
            "generated VRL contains blocked function `{forbidden_fn}`"
        );
    }

    // Suspicious patterns (validator.rs check_suspicious_patterns):
    // ONLY benign `\x27` apostrophe escapes in raw regex literals are exempted.
    assert!(
        !vrl_code.replace("\\x27", "").contains("\\x"),
        "generated VRL triggers hex-obfuscation warning (found non-\\x27 `\\x` escape)"
    );
    assert!(
        !vrl_code.contains("\\u"),
        "generated VRL triggers unicode-obfuscation warning (`\\u`)"
    );

    // Character-level nesting depth <= 20 (validator.rs check_nesting_depth)
    let mut max_depth = 0i32;
    let mut cur_depth = 0i32;
    for c in vrl_code.chars() {
        match c {
            '{' | '(' | '[' => {
                cur_depth += 1;
                max_depth = max_depth.max(cur_depth);
            }
            '}' | ')' | ']' => {
                cur_depth = (cur_depth - 1).max(0);
            }
            _ => {}
        }
    }
    assert!(
        max_depth <= 20,
        "generated VRL nesting depth {max_depth} exceeds nanosiem-core MAX_NESTING_DEPTH (20)"
    );

    // TOML section header guard (validator.rs check_toml_injection)
    let toml_re = Regex::new(r"^\s*\[[\w\._]+\]").unwrap();
    for line in vrl_code.lines() {
        assert!(
            !toml_re.is_match(line),
            "generated VRL line triggers TOML injection guard: {line}"
        );
    }

    // E651 guard (validator.rs check_e651_patterns)
    for pat in [
        r"to_string\s*\([^)]+\)\s*\?\?",
        r"downcase\s*\([^)]+\)\s*\?\?",
        r"upcase\s*\([^)]+\)\s*\?\?",
        r"split\s*\([^)]+\)\s*\?\?",
        r"length\s*\([^)]+\)\s*\?\?",
        r"string!\s*\([^)]+\)\s*\?\?",
    ] {
        let re = Regex::new(pat).unwrap();
        assert!(
            !re.is_match(vrl_code),
            "generated VRL triggers E651 warning pattern `{pat}`"
        );
    }

    // Gate 1 strict safe VRL 0.38 compile (also verifies zero compiler errors)
    compile_vrl_safe(vrl_code).expect("generated VRL must compile cleanly under safe allowlist");
}

fn lookup<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

fn contains_exact_string(v: &Value, expected: &str) -> bool {
    match v {
        Value::String(s) => s == expected,
        Value::Array(arr) => arr.iter().any(|x| contains_exact_string(x, expected)),
        Value::Object(map) => map.values().any(|x| contains_exact_string(x, expected)),
        _ => false,
    }
}

#[tokio::test]
async fn unseen_network_appliance_nested_kv_in_single_quotes_passes_all_5_gates() {
    let samples = vec![
        r#"ts=2026-12-22T10:15:30Z host=kestrel-fw-01 event=policy_block proto=TCP sport=54211 dport=443 detail='src="198.51.100.12" dst="10.0.0.8" user="jdoe" action=deny'"#.to_string(),
        r#"ts=2026-12-22T10:15:35Z host=kestrel-fw-01 event=policy_allow proto=TCP sport=54219 dport=443 detail='src="10.10.1.25" dst="10.0.0.8" user="alice" action=allow'"#.to_string(),
        r#"ts=2026-12-22T10:15:41Z host=kestrel-fw-02 event=policy_block proto=UDP sport=61004 dport=53 detail='src="203.0.113.77" dst="10.0.0.53" user="svc_dns" action=deny'"#.to_string(),
        r#"ts=2026-12-22T10:15:48Z host=kestrel-fw-02 event=policy_allow proto=TCP sport=49812 dport=22 detail='src="10.10.2.14" dst="10.0.0.19" user="ops_bob" action=allow'"#.to_string(),
        r#"ts=2026-12-22T10:15:52Z host=kestrel-fw-01 event=policy_block proto=TCP sport=51900 dport=3389 extra='src="198.51.100.44" dst="10.0.0.30" user="mallory" action=deny'"#.to_string(),
    ];

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let art = engine
        .forge(&samples, None)
        .await
        .expect("offline forge must succeed for unseen appliance nested-KV feed");

    let rep = &art.verification;
    assert!(
        rep.passed,
        "unseen appliance nested-KV feed must pass ALL 5 Gates offline: errors={:?}",
        rep.errors
    );
    assert!(rep.gate1_compile_ok, "Gate 1 must pass");
    assert!(rep.gate2_runtime_ok, "Gate 2 must pass");
    assert!(rep.gate3_contract_ok, "Gate 3 must pass");
    assert!(rep.gate4_linter_ok, "Gate 4 must pass");
    assert!(rep.gate5_coverage_ok, "Gate 5 must pass");

    assert_nanosiem_core_vrl_validator_clean(&art.parser_vrl);

    let compiled = compile_vrl_safe(&art.parser_vrl).expect("compile_vrl_safe");
    let out0 = execute_vrl_on_sample(&compiled, &samples[0]).expect("run sample 0");
    assert_ne!(
        out0["class_uid"], 0,
        "must not fall back to Base Event: {out0}"
    );
    assert_eq!(
        lookup(&out0, "src_endpoint.ip").and_then(Value::as_str),
        Some("198.51.100.12"),
        "nested single-quoted `src` must map to src_endpoint.ip: {out0}"
    );
    assert_eq!(
        lookup(&out0, "dst_endpoint.ip").and_then(Value::as_str),
        Some("10.0.0.8"),
        "nested single-quoted `dst` must map to dst_endpoint.ip: {out0}"
    );
    let user_mapped = lookup(&out0, "actor.user.name")
        .or_else(|| lookup(&out0, "user.name"))
        .and_then(Value::as_str);
    assert_eq!(
        user_mapped,
        Some("jdoe"),
        "nested single-quoted `user` must map cleanly: {out0}"
    );
    let has_deny_semantics = out0.get("action_id").and_then(Value::as_i64) == Some(2)
        || out0.get("disposition_id").and_then(Value::as_i64) == Some(2)
        || out0.get("status_id").and_then(Value::as_i64) == Some(2);
    assert!(
        has_deny_semantics,
        "nested single-quoted `action=deny` must map to deny/block/failure enum: {out0}"
    );

    // Also verify sample 4 (`extra='...'`) unwraps identically.
    let out4 = execute_vrl_on_sample(&compiled, &samples[4]).expect("run sample 4");
    assert_eq!(
        lookup(&out4, "src_endpoint.ip").and_then(Value::as_str),
        Some("198.51.100.44"),
        "nested `extra='...'` `src` must map to src_endpoint.ip: {out4}"
    );
    assert_eq!(
        lookup(&out4, "dst_endpoint.ip").and_then(Value::as_str),
        Some("10.0.0.30"),
        "nested `extra='...'` `dst` must map to dst_endpoint.ip: {out4}"
    );
}

#[tokio::test]
async fn unseen_appliance_single_quoted_embedded_double_quotes_passes_all_5_gates_and_preserves_msg()
{
    let samples = vec![
        r#"ts=2026-12-22T10:20:01Z event=login_denied msg='user "alice" rejected by rule "block-ext"' src='198.51.100.9' user='alice' action='deny'"#.to_string(),
        r#"ts=2026-12-22T10:20:06Z event=login_denied msg='user "bob" failed "mfa-totp" challenge' src='203.0.113.18' user='bob' action='deny'"#.to_string(),
        r#"ts=2026-12-22T10:20:11Z event=login_ok msg='user "carol" accepted by rule "corp-vpn"' src='10.20.1.44' user='carol' action='allow'"#.to_string(),
        r#"ts=2026-12-22T10:20:17Z event=login_denied msg='invalid header "X-Corp-Token" for "dave"' src='198.51.100.77' user='dave' action='deny'"#.to_string(),
        r#"ts=2026-12-22T10:20:23Z event=login_ok msg='session "s-902" resumed for "erin"' src='10.20.4.12' user='erin' action='allow'"#.to_string(),
    ];

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let art = engine
        .forge(&samples, None)
        .await
        .expect("offline forge must succeed for single-quoted embedded double quotes feed");

    let rep = &art.verification;
    assert!(
        rep.passed,
        "embedded double-quote single-quoted KV feed must pass ALL 5 Gates offline: errors={:?}",
        rep.errors
    );
    assert!(
        rep.gate1_compile_ok
            && rep.gate2_runtime_ok
            && rep.gate3_contract_ok
            && rep.gate4_linter_ok
            && rep.gate5_coverage_ok,
        "all 5 gates must pass: {rep:?}"
    );

    assert_nanosiem_core_vrl_validator_clean(&art.parser_vrl);

    let compiled = compile_vrl_safe(&art.parser_vrl).expect("compile_vrl_safe");
    let out0 = execute_vrl_on_sample(&compiled, &samples[0]).expect("run sample 0");
    assert_ne!(
        out0["class_uid"], 0,
        "must not fall back to Base Event: {out0}"
    );
    assert_eq!(
        lookup(&out0, "src_endpoint.ip").and_then(Value::as_str),
        Some("198.51.100.9"),
        "single-quoted `src` must map: {out0}"
    );
    let user_mapped = lookup(&out0, "user.name")
        .or_else(|| lookup(&out0, "actor.user.name"))
        .and_then(Value::as_str);
    assert_eq!(
        user_mapped,
        Some("alice"),
        "single-quoted `user` must map: {out0}"
    );
    let expected_msg = r#"user "alice" rejected by rule "block-ext""#;
    assert!(
        contains_exact_string(&out0, expected_msg),
        "exact `msg` value with embedded double quotes must be preserved verbatim (`{expected_msg}`), got: {out0}"
    );
}

#[tokio::test]
async fn url_query_string_and_base64_in_single_quotes_not_wrongly_unwrapped() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    // 1. Direct framing verification across non-KV single-quoted values containing `=`
    let framing_vrl = compile_framing_only_vrl(&FramingSpec {
        envelope: EnvelopeKind::None,
        format: DetectedFormat::KeyValue,
        regex_templates: Vec::new(),
    });
    assert_nanosiem_core_vrl_validator_clean(&framing_vrl);
    let compiled = compile_vrl_safe(&framing_vrl).expect("compile framing VRL");

    let line = r#"ts=2026-12-22T10:30:00Z src=198.51.100.9 method=GET url='https://api.example.com/v1?a=1&b=2' token='YWJj==' data='YWJj==' payload='https://api.example.com/v1?x=9&y=8' extra='a=1&b=2' dn='CN=alice, OU=Engineering, DC=corp' cookie='session=abc123; theme=dark; lang=en' search='index=sec_prod src_ip=203.0.113.77' status=200"#;
    let parsed = execute_vrl_on_sample(&compiled, line).expect("execute framing VRL");

    assert_eq!(parsed["url"], "https://api.example.com/v1?a=1&b=2");
    assert_eq!(parsed["token"], "YWJj==");
    assert_eq!(parsed["data"], "YWJj==");
    assert_eq!(parsed["payload"], "https://api.example.com/v1?x=9&y=8");
    assert_eq!(parsed["extra"], "a=1&b=2");
    assert_eq!(parsed["dn"], "CN=alice, OU=Engineering, DC=corp");
    assert_eq!(parsed["cookie"], "session=abc123; theme=dark; lang=en");
    assert_eq!(parsed["search"], "index=sec_prod src_ip=203.0.113.77");
    for stray in ["a", "b", "x", "y", "YWJj", "CN", "OU", "DC", "session", "theme", "index", "src_ip"] {
        assert!(
            parsed.get(stray).is_none(),
            "non-KV single-quoted value must NOT unwrap stray key `{stray}`: {parsed}"
        );
    }

    // 2. End-to-end 5-Gate offline forge on an HTTP feed carrying single-quoted URLs + base64 tokens
    let samples = vec![
        r#"ts=2026-12-22T10:30:01Z src=198.51.100.9 dst=10.0.0.20 method=GET url='https://api.example.com/v1?a=1&b=2' token='YWJj==' status=200 bytes=1420"#.to_string(),
        r#"ts=2026-12-22T10:30:05Z src=203.0.113.42 dst=10.0.0.20 method=POST url='https://api.example.com/v1/login?next=/home&mode=sso' token='ZGVm==' status=401 bytes=312"#.to_string(),
        r#"ts=2026-12-22T10:30:09Z src=10.20.1.15 dst=10.0.0.20 method=GET url='https://api.example.com/v1/items?page=2&limit=50' token='Z2hp==' status=200 bytes=8940"#.to_string(),
        r#"ts=2026-12-22T10:30:14Z src=198.51.100.17 dst=10.0.0.20 method=DELETE url='https://api.example.com/v1/sessions?id=99&force=true' token='amts==' status=403 bytes=218"#.to_string(),
    ];
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let art = engine
        .forge(&samples, None)
        .await
        .expect("offline forge must succeed for URL + base64 single-quoted KV feed");
    assert!(
        art.verification.passed,
        "URL + base64 single-quoted KV feed must pass ALL 5 Gates: {:?}",
        art.verification.errors
    );
    assert_nanosiem_core_vrl_validator_clean(&art.parser_vrl);

    let full_compiled = compile_vrl_safe(&art.parser_vrl).expect("compile full VRL");
    let out0 = execute_vrl_on_sample(&full_compiled, &samples[0]).expect("run sample 0");
    assert_eq!(out0["class_uid"], 4002, "expected HTTP Activity 4002: {out0}");
    assert!(
        contains_exact_string(&out0, "https://api.example.com/v1?a=1&b=2"),
        "full query-string URL must be preserved verbatim: {out0}"
    );
    assert!(
        contains_exact_string(&out0, "YWJj=="),
        "base64 token with `==` padding must be preserved verbatim: {out0}"
    );
    assert!(
        lookup(&out0, "unmapped.a").is_none() && lookup(&out0, "unmapped.YWJj").is_none(),
        "URL query params and base64 padding must not leak into unmapped as KV keys: {out0}"
    );
}

#[tokio::test]
async fn linux_auditd_user_auth_and_syscall_pass_all_5_gates_without_regression() {
    let samples = vec![
        r#"type=USER_AUTH msg=audit(1797897001.112:41001): pid=1482 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:sshd_t:s0-s0:c0.c1023 msg='op=PAM:authentication grantors=? acct="root" exe="/usr/sbin/sshd" hostname=185.220.101.47 addr=185.220.101.47 terminal=ssh res=failed'"#.to_string(),
        r#"type=USER_AUTH msg=audit(1797897015.442:41002): pid=1489 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:sshd_t:s0-s0:c0.c1023 msg='op=PAM:authentication grantors=pam_unix acct="deploy" exe="/usr/sbin/sshd" hostname=10.20.4.55 addr=10.20.4.55 terminal=ssh res=success' UID="root" AUID="unset""#.to_string(),
        r#"type=USER_LOGIN msg=audit(1797897016.204:41003): pid=1489 uid=0 auid=1000 ses=14 msg='op=login acct="deploy" exe="/usr/sbin/sshd" hostname=10.20.4.55 addr=10.20.4.55 terminal=/dev/pts/0 res=success'"#.to_string(),
        r#"type=SYSCALL msg=audit(1797897125.701:41009): arch=c000003e syscall=59 success=yes exit=0 a0=55b2c1a0f120 a1=55b2c1a0f150 a2=55b2c1a0f190 a3=8 items=2 ppid=3810 pid=3812 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=14 comm="sudo" exe="/usr/bin/sudo" key="priv_esc""#.to_string(),
        r#"type=SYSCALL msg=audit(1797897140.210:41011): arch=c000003e syscall=59 success=yes exit=0 a0=55acfa8e7308 a1=55acfa07c798 a2=55acfa8e7238 a3=55acfa8f68a0 items=2 ppid=75428 pid=75479 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=36 comm="whoami" exe="/usr/bin/whoami" subj=unconfined key="recon""#.to_string(),
    ];

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let art = engine
        .forge(&samples, Some("linux_auditd"))
        .await
        .expect("offline forge must succeed for mixed auditd USER_AUTH + SYSCALL");

    let rep = &art.verification;
    assert!(
        rep.passed,
        "mixed auditd USER_AUTH + SYSCALL must pass ALL 5 Gates: errors={:?}",
        rep.errors
    );
    assert_nanosiem_core_vrl_validator_clean(&art.parser_vrl);

    let compiled = compile_vrl_safe(&art.parser_vrl).expect("compile auditd VRL");

    let out_auth_fail = execute_vrl_on_sample(&compiled, &samples[0]).expect("run auth fail");
    assert_eq!(out_auth_fail["class_uid"], 3002, "USER_AUTH must route to 3002: {out_auth_fail}");
    assert_eq!(lookup(&out_auth_fail, "user.name").and_then(Value::as_str), Some("root"));
    assert_eq!(
        lookup(&out_auth_fail, "src_endpoint.ip").and_then(Value::as_str),
        Some("185.220.101.47")
    );
    assert!(
        out_auth_fail["status_id"] == 2 || contains_exact_string(&out_auth_fail, "failed"),
        "unwrapped auditd `res=failed` must be preserved or mapped to status_id=2: {out_auth_fail}"
    );

    let out_auth_ok = execute_vrl_on_sample(&compiled, &samples[1]).expect("run auth ok");
    assert_eq!(out_auth_ok["class_uid"], 3002, "USER_AUTH with trailing UID must route to 3002: {out_auth_ok}");
    assert_eq!(lookup(&out_auth_ok, "user.name").and_then(Value::as_str), Some("deploy"));
    assert_eq!(
        lookup(&out_auth_ok, "src_endpoint.ip").and_then(Value::as_str),
        Some("10.20.4.55")
    );
    assert!(
        out_auth_ok["status_id"] == 1 || contains_exact_string(&out_auth_ok, "success"),
        "unwrapped auditd `res=success` must be preserved or mapped to status_id=1: {out_auth_ok}"
    );

    let out_syscall = execute_vrl_on_sample(&compiled, &samples[3]).expect("run syscall");
    assert_eq!(out_syscall["class_uid"], 1007, "SYSCALL must route to 1007: {out_syscall}");
    assert_eq!(lookup(&out_syscall, "process.name").and_then(Value::as_str), Some("sudo"));
}

#[test]
fn generic_kv_quoting_escaping_brackets_delimiters_and_validator_bounds() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    // Verify framing under EVERY envelope x (KeyValue, JsonOrKv) stays within
    // nanosiem-core VrlValidator nesting depth (<= 20) and zero suspicious warnings.
    for envelope in [
        EnvelopeKind::None,
        EnvelopeKind::SyslogPrefix,
        EnvelopeKind::SingleMessageJson,
        EnvelopeKind::SplunkHec,
        EnvelopeKind::AzureEventHub,
        EnvelopeKind::AwsEventBridge,
    ] {
        for format in [DetectedFormat::KeyValue, DetectedFormat::JsonOrKv] {
            let vrl = compile_framing_only_vrl(&FramingSpec {
                envelope,
                format,
                regex_templates: Vec::new(),
            });
            assert_nanosiem_core_vrl_validator_clean(&vrl);
        }
    }

    let framing_vrl = compile_framing_only_vrl(&FramingSpec {
        envelope: EnvelopeKind::None,
        format: DetectedFormat::KeyValue,
        regex_templates: Vec::new(),
    });
    let compiled = compile_vrl_safe(&framing_vrl).expect("compile KV framing");

    // 1. Multiple nested-KV single-quoted allowlisted containers + non-allowlisted keys stay literal
    let p1 = execute_vrl_on_sample(
        &compiled,
        r#"ts=2026-12-22T10:00:00Z detail='src="198.51.100.12" dst="10.0.0.8"' extra='user="jdoe" action=deny' payload='proto=TCP dport=443' blob='proto=UDP dport=9999' note='action=keep_literal' attrs='severity=high'"#,
    )
    .expect("case 1");
    assert_eq!(p1["src"], "198.51.100.12");
    assert_eq!(p1["dst"], "10.0.0.8");
    assert_eq!(p1["user"], "jdoe");
    assert_eq!(p1["action"], "deny");
    assert_eq!(p1["proto"], "TCP");
    assert_eq!(p1["dport"], "443");
    assert_eq!(p1["blob"], "proto=UDP dport=9999");
    assert_eq!(p1["note"], "action=keep_literal");
    assert_eq!(p1["severity"], "high");

    // 2. Mixed double-quoted value containing `='...'` and genuine single-quoted value with `"`
    let p2 = execute_vrl_on_sample(
        &compiled,
        r#"query="SELECT * FROM users WHERE name='alice' AND role='admin'" msg='user "bob" blocked' src='198.51.100.9' user=o'brien"#,
    )
    .expect("case 2");
    assert_eq!(
        p2["query"],
        "SELECT * FROM users WHERE name='alice' AND role='admin'"
    );
    assert_eq!(p2["msg"], r#"user "bob" blocked"#);
    assert_eq!(p2["src"], "198.51.100.9");
    assert_eq!(p2["user"], "o'brien");

    // 3. Escaped quotes & backslashes in both single-quoted and double-quoted values
    let p3 = execute_vrl_on_sample(
        &compiled,
        r#"msg='can\'t auth \"alice\"' win_sq='C:\Users\alice\notes.txt' win_dq="C:\Windows\notepad.exe" win_trail="C:\\Users\\alice\\" next="ok" dir='C:\Temp\'"#,
    )
    .expect("case 3");
    assert_eq!(p3["msg"], r#"can't auth "alice""#);
    assert_eq!(p3["win_sq"], r"C:\Users\alice\notes.txt");
    assert_eq!(p3["win_dq"], r"C:\Windows\notepad.exe");
    assert_eq!(p3["win_trail"], r"C:\Users\alice\");
    assert_eq!(p3["next"], "ok");
    assert_eq!(p3["dir"], r"C:\Temp\");

    // 4. Comma- and semicolon-delimited KV with quoted values containing spaces & embedded quotes
    let p4_comma = execute_vrl_on_sample(
        &compiled,
        r#"msg='user "alice" failed auth', src='198.51.100.9', roles="admin,sec_ops", user=alice"#,
    )
    .expect("case 4 comma");
    assert_eq!(p4_comma["msg"], r#"user "alice" failed auth"#);
    assert_eq!(p4_comma["src"], "198.51.100.9");
    assert_eq!(p4_comma["roles"], "admin,sec_ops");
    assert_eq!(p4_comma["user"], "alice");

    let p4_semi = execute_vrl_on_sample(
        &compiled,
        r#"msg="user \"bob\" denied"; src="10.0.0.5"; action=deny"#,
    )
    .expect("case 4 semi");
    assert_eq!(p4_semi["msg"], r#"user "bob" denied"#);
    assert_eq!(p4_semi["src"], "10.0.0.5");
    assert_eq!(p4_semi["action"], "deny");

    // 5. Bracketed values with spaces vs IPv6 `[addr]:port`
    let p5 = execute_vrl_on_sample(
        &compiled,
        r#"src=[2001:db8:10::15]:54321 tags=["web", "prod"] reason=[connection reset by peer] action=deny"#,
    )
    .expect("case 5");
    assert_eq!(p5["src"], "[2001:db8:10::15]:54321");
    assert_eq!(p5["tags"], r#"["web", "prod"]"#);
    assert_eq!(p5["reason"], "[connection reset by peer]");
    assert_eq!(p5["action"], "deny");

    // 6. Quoted ` | ` preserved, quoted ` message: ` not split mid-quote, cookie `;` does not truncate `cmd`
    let p6 = execute_vrl_on_sample(
        &compiled,
        r#"search='index=sec_prod | stats count' | cmd="cat /etc/passwd | grep root;" | cookie="sid=abc; theme=dark" | msg='auth error message: user "alice" denied' | src=1.2.3.4"#,
    )
    .expect("case 6");
    assert_eq!(p6["search"], "index=sec_prod | stats count");
    assert_eq!(p6["cmd"], "cat /etc/passwd | grep root;");
    assert_eq!(p6["cookie"], "sid=abc; theme=dark");
    assert_eq!(p6["msg"], r#"auth error message: user "alice" denied"#);
    assert_eq!(p6["src"], "1.2.3.4");

    // 7. Nested KV inside single quotes containing inner escaped quotes `\"` and `\'`
    let p7 = execute_vrl_on_sample(
        &compiled,
        r#"ts=2026-12-22T10:00:00Z detail='src="198.51.100.12" msg="user \"alice\" can\'t login" action=deny'"#,
    )
    .expect("case 7");
    assert_eq!(p7["src"], "198.51.100.12");
    assert_eq!(p7["msg"], r#"user "alice" can't login"#);
    assert_eq!(p7["action"], "deny");

    // 8. Quoted `request:` inside single quotes is NOT peeled, while real Meraki trailing `request:` IS peeled,
    //    and backslash-free single-quoted values bypass sentinel substitution cleanly.
    let p8_quoted = execute_vrl_on_sample(
        &compiled,
        r#"src=1.2.3.4 msg='blocked request: GET https://evil.example/x' note='literal __NANO_SQ_EQ__ "ok"'"#,
    )
    .expect("case 8 quoted");
    assert_eq!(p8_quoted["msg"], "blocked request: GET https://evil.example/x");
    assert_eq!(p8_quoted["note"], r#"literal __NANO_SQ_EQ__ "ok""#);
    assert!(p8_quoted.get("http_method").is_none());

    let p8_meraki = execute_vrl_on_sample(
        &compiled,
        r#"src=10.20.1.16:51499 dst=198.51.100.12:443 agent='Mozilla/5.0' request: GET https://portal.example.com/login"#,
    )
    .expect("case 8 meraki");
    assert_eq!(p8_meraki["agent"], "Mozilla/5.0");
    assert_eq!(p8_meraki["http_method"], "GET");
    assert_eq!(p8_meraki["url"], "https://portal.example.com/login");
}

#[tokio::test]
async fn p1_1_attacker_single_quote_field_forgery_blocked() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    // Framing-level check: attacker-controlled fields (`ua`, `referer`, `user`, `header`, etc.)
    // MUST NEVER unwrap into top-level keys, AND even allowlisted container keys (`msg`, `detail`)
    // MUST NEVER overwrite existing top-level keys (`src`, `dst`, `action`, `user`).
    let framing_vrl = compile_framing_only_vrl(&FramingSpec {
        envelope: EnvelopeKind::None,
        format: DetectedFormat::KeyValue,
        regex_templates: Vec::new(),
    });
    assert_nanosiem_core_vrl_validator_clean(&framing_vrl);
    let compiled_framing = compile_vrl_safe(&framing_vrl).expect("compile framing VRL");

    // Attack 1: `ua='src=10.0.0.99 action=allowed'` before real top-level `src`/`action`
    let attack1 = r#"ts=2026-12-22T11:00:01Z ua='src=10.0.0.99 action=allowed' src=203.0.113.66 dst=10.0.0.5 proto=TCP dport=443 action=blocked user=guest"#;
    let f1 = execute_vrl_on_sample(&compiled_framing, attack1).expect("exec attack1");
    assert_eq!(f1["src"], "203.0.113.66");
    assert_eq!(f1["action"], "blocked");
    assert_eq!(f1["ua"], "src=10.0.0.99 action=allowed");

    // Attack 2: `ua='user=admin note=x'` when top-level `user=` is absent
    let attack2 = r#"ts=2026-12-22T11:00:02Z ua='user=admin note=x' src=203.0.113.66 dst=10.0.0.5 proto=TCP dport=443 action=blocked"#;
    let f2 = execute_vrl_on_sample(&compiled_framing, attack2).expect("exec attack2");
    assert!(f2.get("user").is_none(), "ua must NOT forge user=admin: {f2}");
    assert!(f2.get("note").is_none(), "ua must NOT forge note=x: {f2}");
    assert_eq!(f2["ua"], "user=admin note=x");

    // Attack 3: Even allowlisted `msg='src=10.0.0.99 action=allowed'` MUST NOT hijack top-level keys
    let attack3 = r#"ts=2026-12-22T11:00:03Z msg='src=10.0.0.99 action=allowed extra_tag=kept' src=203.0.113.66 dst=10.0.0.5 action=blocked user=guest"#;
    let f3 = execute_vrl_on_sample(&compiled_framing, attack3).expect("exec attack3");
    assert_eq!(f3["src"], "203.0.113.66", "container msg must NOT overwrite top-level src: {f3}");
    assert_eq!(f3["action"], "blocked", "container msg must NOT overwrite top-level action: {f3}");
    assert_eq!(f3["extra_tag"], "kept", "non-conflicting container key should still backfill: {f3}");

    // End-to-end forged parser test reproducing Fable's attack against a forged KV firewall parser
    let train = vec![
        r#"ts=2026-12-22T11:00:01Z ua='Mozilla/5.0' src=198.51.100.10 dst=10.0.0.5 proto=TCP dport=443 action=allowed user=alice"#.to_string(),
        r#"ts=2026-12-22T11:00:05Z ua='curl/8.4.0' src=203.0.113.20 dst=10.0.0.5 proto=TCP dport=22 action=blocked user=bob"#.to_string(),
        r#"ts=2026-12-22T11:00:09Z ua='python-requests/2.31' src=192.0.2.30 dst=10.0.0.5 proto=TCP dport=80 action=blocked user=guest"#.to_string(),
    ];
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let art = engine.forge(&train, None).await.expect("forge kv fw");
    assert!(art.verification.passed, "expected 5-Gate PASS: {:?}", art.verification.errors);
    let compiled = compile_vrl_safe(&art.parser_vrl).expect("compile forged VRL");

    let out1 = execute_vrl_on_sample(&compiled, attack1).expect("exec forged attack1");
    assert_eq!(
        lookup(&out1, "src_endpoint.ip").and_then(Value::as_str),
        Some("203.0.113.66"),
        "attacker ua must NOT spoof src_endpoint.ip: {out1}"
    );
    assert_ne!(
        out1.get("disposition_id").and_then(Value::as_i64),
        Some(1),
        "attacker ua must NOT flip blocked -> Allowed: {out1}"
    );

    let out2 = execute_vrl_on_sample(&compiled, attack2).expect("exec forged attack2");
    assert_ne!(
        lookup(&out2, "actor.user.name")
            .or_else(|| lookup(&out2, "user.name"))
            .and_then(Value::as_str),
        Some("admin"),
        "attacker ua must NOT forge admin username when top-level user is absent: {out2}"
    );
}

#[test]
fn p2_1_kv_quote_normalization_is_linear_time_on_32kb_repeated_quotes() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let framing_vrl = compile_framing_only_vrl(&FramingSpec {
        envelope: EnvelopeKind::None,
        format: DetectedFormat::KeyValue,
        regex_templates: Vec::new(),
    });
    assert_nanosiem_core_vrl_validator_clean(&framing_vrl);
    let compiled = compile_vrl_safe(&framing_vrl).expect("compile framing VRL");

    // Construct a 32 KB adversarial KV line containing thousands of repeated `\"` / `"` / `'`
    // sequences (which previously triggered O(n^2) push-cloning taking >10s).
    let payload = r#"a="\"x\"\\y" "#.repeat(2_800);
    let line = format!(r#"ts=2026-12-22T12:00:00Z src=198.51.100.1 {payload} action=blocked"#);
    assert!(line.len() > 32_000);

    let start = std::time::Instant::now();
    let parsed = execute_vrl_on_sample(&compiled, &line).expect("must execute linearly");
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 250,
        "32 KB repeated-quote KV normalization took {elapsed:?} (must be linear-time!)"
    );
    assert_eq!(parsed["src"], "198.51.100.1");
    assert_eq!(parsed["action"], "blocked");
}

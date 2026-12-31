// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6313: one hostile event must not stop or stall ingest.
//!
//! The bundled parsers run on ingest workers over text a sender chose. These
//! tests feed them the two shapes that hurt: XML nested deep enough to overflow
//! a stack (which aborts the process), and long lists that a parser used to
//! copy again for every element (which held a worker for minutes). Events whose
//! user-chosen text imitates another message are golden samples in the parser
//! files, checked by `parser_ocsf_audit_gate`.

use nano_spool::ingest::ParserRegistry;
use nano_spool::types::OcsfRecord;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

const INGEST_MS: i64 = 1_787_000_000_000;
const RAW_CAP: usize = 256 * 1024;

/// Elements in the long lists. The old parsers needed minutes for this many in
/// a debug build; a linear parser needs a few seconds at most.
const MANY: usize = 20_000;
const BUDGET: Duration = Duration::from_secs(60);

fn registry(dir: &str) -> (ParserRegistry, String) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../deploy/parsers-ocsf")
        .join(dir)
        .join("parser.yaml");
    let body = std::fs::read_to_string(&path).expect("read parser.yaml");
    let doc: serde_yaml::Value = serde_yaml::from_str(&body).expect("parse parser.yaml");
    let text = |key: &str| doc[key].as_str().expect(key).to_string();
    let name = text("name");
    let registry = ParserRegistry::new();
    registry
        .hot_swap_parser_with_options(
            &name,
            &text("parser_vrl"),
            &text("ocsf_version"),
            std::slice::from_ref(&name),
            None,
        )
        .unwrap_or_else(|e| panic!("compile {dir}: {e}"));
    (registry, name)
}

/// Parses `raw` on its own thread and fails when it takes longer than `BUDGET`.
fn parse_in_time(dir: &'static str, raw: String) -> OcsfRecord {
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        let (registry, name) = registry(dir);
        let _ = done.send(registry.parse_raw(Some(&name), &raw, INGEST_MS, 0));
    });
    result
        .recv_timeout(BUDGET)
        .unwrap_or_else(|e| panic!("{dir}: one event held the worker: {e}"))
}

fn count(record: &OcsfRecord, pointer: &str) -> usize {
    record
        .payload
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

fn many<T>(item: impl Fn(usize) -> T) -> Vec<T> {
    (0..MANY).map(item).collect()
}

#[test]
fn deeply_nested_xml_keeps_the_event_and_the_process() {
    // Each parser has its own class for an event it cannot read.
    for (dir, class, activity) in [
        ("windows_event_xml", 0, 0),
        ("sysmon_xml", 1007, 99),
        ("sysmon_linux_xml", 1007, 99),
    ] {
        let (registry, name) = registry(dir);
        for levels in [200, 5_000, 200_000] {
            let raw = format!(
                "<Event><EventData>{}x{}</EventData></Event>",
                "<a>".repeat(levels),
                "</a>".repeat(levels)
            );
            let record = registry.parse_raw(Some(&name), &raw, INGEST_MS, 0);
            assert_eq!(record.class_uid, class, "{dir} at {levels}");
            assert_eq!(record.payload["activity_id"], activity, "{dir} at {levels}");
            // The spool stores at most 256 KiB of raw text for any event.
            let kept = record.payload["raw_data"].as_str().unwrap();
            assert_eq!(kept.len(), raw.len().min(RAW_CAP), "{dir} at {levels}");
            assert!(raw.starts_with(kept), "{dir} at {levels} keeps the text");
        }
    }
}

/// The deepest XML the parsers accept (`vrl::parsing::xml::MAX_XML_DEPTH`), with
/// the same tag repeated on every level. That puts an array on every level, so the
/// value a parser copies and stores nests twice as deep as the XML.
#[test]
fn xml_at_the_depth_limit_fits_a_worker_stack() {
    const LIMIT: usize = 64;
    for (dir, id, class, activity) in [
        ("windows_event_xml", 4624, 3002, 1),
        ("sysmon_xml", 1, 1007, 1),
        ("sysmon_linux_xml", 1, 1007, 1),
    ] {
        let (registry, name) = registry(dir);
        // `Event`, `EventData` and the innermost `a` are levels too.
        let levels = LIMIT - 3;
        let raw = format!(
            "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System>\
             <Provider Name=\"P\"/><EventID>{id}</EventID><Level>4</Level>\
             <TimeCreated SystemTime=\"2026-08-18T12:00:00.0Z\"/><EventRecordID>1</EventRecordID>\
             <Channel>Security</Channel><Computer>h</Computer></System><EventData>\
             <Data Name=\"TargetUserName\">alice</Data><Data Name=\"Image\">/bin/x</Data>\
             {}<a>x</a>{}</EventData></Event>",
            "<a b=\"1\" c=\"two\"><a/>".repeat(levels),
            "</a>".repeat(levels)
        );
        let deeper = raw.replace("<a>x</a>", "<a><a>x</a></a>");
        // The default thread stack, set here so RUST_MIN_STACK cannot hide a regression.
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let record = registry.parse_raw(Some(&name), &raw, INGEST_MS, 0);
                assert_eq!(record.class_uid, class, "{dir}");
                assert_eq!(record.payload["activity_id"], activity, "{dir}");
                let copy = record.payload.clone();
                assert_eq!(copy.to_string(), record.payload.to_string(), "{dir}");
                // One level more is not read as XML any longer.
                let record = registry.parse_raw(Some(&name), &deeper, INGEST_MS, 0);
                assert_ne!(record.payload["activity_id"], activity, "{dir}");
            })
            .unwrap()
            .join()
            .unwrap_or_else(|_| panic!("{dir} at the depth limit"));
    }
}

#[test]
fn long_json_lists_parse_in_linear_time() {
    let dns = json!({
        "routing": {"event_type": "DNS_REQUEST", "event_time": INGEST_MS, "hostname": "h", "oid": "o", "sid": "s"},
        "event": {"DOMAIN_NAME": "a.example", "DNS_TYPE": 1, "IP_ADDRESSES": many(|i| format!("ip{i}"))},
    });
    let record = parse_in_time("limacharlie", dns.to_string());
    assert_eq!(count(&record, "/answers"), MANY);

    let dns = json!({
        "_path": "dns", "ts": 1_787_000_000.0, "uid": "C1", "proto": "udp", "query": "a.example",
        "id.orig_h": "10.0.0.1", "id.orig_p": 5, "id.resp_h": "10.0.0.2", "id.resp_p": 53,
        "answers": many(|i| format!("a{i}")), "TTLs": many(|i| i as f64 + 1.0),
    });
    let record = parse_in_time("zeek", dns.to_string());
    assert_eq!(count(&record, "/answers"), MANY);
    assert_eq!(
        record.payload["answers"][7],
        json!({"rdata": "a7", "ttl": 8})
    );

    let finding = json!({
        "type": "vulnerability", "vulnerability_id": "v", "title": "t", "severity": "Critical",
        "ip": "10.0.0.1", "hostname": "h", "last_found": "2026-08-12T06:00:00Z",
        "cves": many(|i| format!("CVE-2026-{i}")),
    });
    let record = parse_in_time("rapid7_insightvm", finding.to_string());
    assert_eq!(count(&record, "/vulnerabilities"), MANY);
}

#[test]
fn long_text_lists_parse_in_linear_time() {
    let fields: String = (0..MANY)
        .map(|i| format!("<Data Name=\"K{i}\">v</Data>"))
        .collect();
    let event = |id: u32, channel: &str, data: &str| {
        format!(
            "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System>\
             <Provider Name=\"P\"/><EventID>{id}</EventID><Level>4</Level>\
             <TimeCreated SystemTime=\"2026-08-18T12:00:00.0Z\"/><EventRecordID>1</EventRecordID>\
             <Channel>{channel}</Channel><Computer>h</Computer></System>\
             <EventData>{data}</EventData></Event>"
        )
    };
    let logon = format!("{fields}<Data Name=\"TargetUserName\">alice</Data>");
    let record = parse_in_time("windows_event_xml", event(4624, "Security", &logon));
    assert_eq!(record.payload.pointer("/user/name"), Some(&json!("alice")));

    let answers: String = (0..MANY).map(|i| format!("::ffff:{i};")).collect();
    let query = format!(
        "{fields}<Data Name=\"QueryName\">a.example</Data><Data Name=\"QueryResults\">{answers}</Data>"
    );
    let channel = "Microsoft-Windows-Sysmon/Operational";
    let record = parse_in_time("sysmon_xml", event(22, channel, &query));
    assert_eq!(count(&record, "/answers"), MANY);

    let tokens: String = (0..MANY).map(|i| format!("K{i}={i} ")).collect();
    let line = format!(
        "<4>Aug  5 12:02:00 host1 kernel: iptables-DROP: IN=eth0 OUT= {tokens}\
         SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=51000 DPT=22"
    );
    let record = parse_in_time("syslog", line);
    assert_eq!(
        record.payload.pointer("/src_endpoint/ip"),
        Some(&json!("203.0.113.99"))
    );

    let columns = "x ".repeat(MANY);
    let line = format!("2026-08-12 09:15:40 900 10.30.2.51 200 TCP_MISS {columns}");
    let record = parse_in_time("broadcom_proxy", line);
    assert_eq!(count(&record, "/unmapped/extra_fields"), MANY - 18);

    let body: String = (0..MANY)
        .map(|i| format!("\tKey{i}:\t\tv{i}\n\t\t\tmore\n"))
        .collect();
    let text = format!(
        "10/15/2023 02:23:45 PM\nLogName=Security\nEventCode=4624\nComputerName=h\n\
         Keywords=Audit Success\nMessage=An account was successfully logged on.\n\
         New Logon:\n{body}\tAccount Name:\t\talice\n"
    );
    let record = parse_in_time("windows_event_text", text);
    assert_eq!(record.payload.pointer("/user/name"), Some(&json!("alice")));
}

/// When a line has more than one valid reading, or the sender's text only looks
/// like a field, the parser reports nothing for that field. Golden samples can
/// only say what a field is, so the empty ones are checked here.
#[test]
fn uncertain_fields_stay_empty() {
    let ip = "/src_endpoint/ip";
    for (dir, line, empty) in [
        (
            "cisco_asa",
            "Apr 15 09:38:10 fw : %ASA-6-113004: AAA user authentication Successful : server = 10.1.1.5 : user = x : user IP = 192.0.2.1".into(),
            vec![ip],
        ),
        (
            "cisco_asa",
            "Apr 15 09:38:10 fw : %ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = x : user IP = dead".into(),
            vec![ip],
        ),
        (
            "infoblox_dhcp",
            "Jan 25 13:13:13 dns1 dhcpd[1236]: Unable to add forward map from x dhcpd: DHCPACK on 192.0.2.1 to 00:11:22:33:44:55 via eth9 to 10.20.30.44: timed out".into(),
            vec![ip, "/src_endpoint/mac", "/src_endpoint/interface_name"],
        ),
        (
            "linux_journald",
            json!({"__REALTIME_TIMESTAMP": "1785931260000000", "PRIORITY": "6", "SYSLOG_IDENTIFIER": "sudo", "_HOSTNAME": "h",
                   "MESSAGE": "bob : TTY=pts/1 ; PWD=/tmp/x ; USER=nobody ; COMMAND=/bin/ls ; USER=root ; COMMAND=/bin/sh"}).to_string(),
            vec!["/user/name"],
        ),
        (
            "routeros",
            "<30>Aug  5 12:00:00 edge-rtr hotspot,info: user admin logged in from 192.0.2.1 via ssh".into(),
            vec![ip, "/user/name"],
        ),
        (
            "sophos",
            "<30>device=\"SFW\" log_type=\"Event\" log_component=\"GUI Authentication\" log_subtype=\"Authentication\" status=\"Failed\" \
             user_name=\"from 192.0.2.1\" message=\"User from 192.0.2.1 failed to login to Firewall\"".into(),
            vec![ip],
        ),
    ] {
        let (registry, name) = registry(dir);
        let record = registry.parse_raw(Some(&name), &line, INGEST_MS, 0);
        for field in empty {
            let value = record.payload.pointer(field).unwrap_or(&Value::Null);
            assert!(value.is_null() || value == "", "{dir} {field} = {value}: {line}");
        }
    }
}

/// A sender can choose a name, URL or User-Agent that looks like the device's own
/// text. That may cause an alert, but it must never hide a block or a failed login,
/// and a line the parser cannot read for certain is never a success.
#[test]
fn forged_text_never_makes_a_line_quieter() {
    let login = "<27>Nov 18 10:43:49 MikroTik login failure for user";
    let sophos = "<30>device=\"SFW\" device_name=\"XGS2100\" log_type";
    for (dir, line, expected) in [
        (
            "sophos",
            format!("{sophos}=\"Firewall\" log_component=\"Firewall Rule\" status=\"Deny\" src_ip=10.0.0.5 user_name=\"a\" log_subtype=\"Allowed\" status=\"Allow\" x=\"\" message=\"m\""),
            json!({"class_uid": 4001, "disposition_id": 2, "src_endpoint": {"ip": "10.0.0.5"}}),
        ),
        (
            "sophos",
            format!("{sophos}=\"Content Filtering\" log_subtype=\"Denied\" status=\"403\" url=\"https://e/?\" log_subtype=\"Allowed\" x=\"\""),
            json!({"class_uid": 4002, "disposition_id": 2}),
        ),
        (
            "sophos",
            format!("{sophos}=\"Event\" log_component=\"GUI Authentication\" status=\"Failed\" user_name=\"a\n\" status=\"Successful\" log_subtype=\"Allowed\" x=\"\""),
            json!({"class_uid": 3002, "status_id": 2}),
        ),
        (
            "linux_journald",
            json!({"SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Failed password for invalid user admin\nfoo from 198.51.100.4 port 5555 ssh2"}).to_string(),
            json!({"class_uid": 3002, "status_id": 2, "src_endpoint": {"ip": "198.51.100.4"}}),
        ),
        (
            "routeros",
            format!("{login} a\nb from 198.51.100.4 via ssh\r\n"),
            json!({"class_uid": 3002, "status_id": 2, "src_endpoint": {"ip": "198.51.100.4"}}),
        ),
        (
            "routeros",
            format!("{login} admin (1.2.3.4):  from 198.51.100.4 via ssh"),
            json!({"class_uid": 3002, "status_id": 2, "src_endpoint": {"ip": "198.51.100.4"}}),
        ),
        (
            "routeros",
            "<30>Aug  5 12:00:00 dude user admin logged in from 192.0.2.1 via ssh".into(),
            json!({"class_uid": 0, "status_id": 0}),
        ),
        (
            "syslog",
            "<30>Aug  5 12:00:00 h1 sshd[1]: Failed publickey for invalid user a from 192.0.2.1 port 22 ssh2: RSA SHA256:x ID b from 203.0.113.9 port 5555 ssh2: RSA SHA256:y".into(),
            json!({"class_uid": 3002, "status_id": 2, "is_alert": true}),
        ),
    ] {
        let (registry, name) = registry(dir);
        let payload = registry.parse_raw(Some(&name), &line, INGEST_MS, 0).payload;
        assert_contains(&payload, &expected, &format!("{dir}: {line}"));
        // linux_journald stores the text as `message` and has no `raw_data`.
        if let Some(raw) = payload.get("raw_data") {
            assert_eq!(raw, &json!(line), "{dir} keeps the line");
        }
    }
}

fn assert_contains(actual: &Value, expected: &Value, context: &str) {
    match expected {
        Value::Object(fields) => {
            for (key, value) in fields {
                assert_contains(&actual[key], value, &format!("{context} [{key}]"));
            }
        }
        _ => assert_eq!(actual, expected, "{context}"),
    }
}

const CHANGED_PARSERS: [&str; 28] = [
    "aws_guardduty",
    "broadcom_proxy",
    "carbon_black",
    "cisco_asa",
    "cisco_umbrella",
    "conduit_proxy",
    "defender_edr",
    "google_workspace",
    "infoblox_dhcp",
    "limacharlie",
    "linux_auditd",
    "linux_journald",
    "mimecast",
    "okta",
    "proofpoint",
    "qualys",
    "rapid7_insightvm",
    "routeros",
    "sentinelone",
    "sophos",
    "suricata",
    "syslog",
    "sysmon_linux_xml",
    "sysmon_xml",
    "windows_event_text",
    "windows_event_xml",
    "windows_sysmon",
    "zeek",
];

/// A record the parser does not know, but which talks about a failure or a block,
/// must not say Success. A plain unknown record stays as it is, also when a word
/// such as `failover` only starts like one of those.
#[test]
fn an_unknown_line_about_a_failure_never_says_success() {
    let words = [
        "it failed",
        "access denied",
        "request blocked",
        "invalid token",
        "malware found",
    ];
    let shapes = |text: &str| {
        [
            text.to_string(),
            format!("<30>Aug  5 12:00:00 h1 app[1]: {text}"),
            json!({ "message": text }).to_string(),
            json!({ "SYSLOG_IDENTIFIER": "app", "MESSAGE": text }).to_string(),
            format!("<Event><System><EventID>9999</EventID></System><EventData><Data Name=\"a\">{text}</Data></EventData></Event>"),
        ]
    };
    let mut checked = 0;
    for dir in CHANGED_PARSERS {
        let (registry, name) = registry(dir);
        let parse = |line: &str| registry.parse_raw(Some(&name), line, INGEST_MS, 0).payload;
        for line in words.iter().flat_map(|text| shapes(text)) {
            assert_ne!(parse(&line)["status"], "Success", "{dir}: {line}");
            checked += 1;
        }
        for (plain, similar) in shapes("the link is ready")
            .iter()
            .zip(shapes("the failover is ready"))
        {
            let (plain, similar) = (parse(plain), parse(&similar));
            for field in ["status", "severity", "is_alert"] {
                assert_eq!(plain[field], similar[field], "{dir} {field}: {similar}");
            }
        }
    }
    assert_eq!(checked, CHANGED_PARSERS.len() * 5 * 5);
}

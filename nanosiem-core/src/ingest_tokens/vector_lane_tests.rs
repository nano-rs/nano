// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-4907 (port of main's NAN-3806 lane tests): the shipped Vector lanes
//! route on the token, not on what the sender declares. Runs the real
//! `source_type_extract` (HTTP, 00-base.toml), `hec_normalize` (HEC,
//! 02-hec-source.toml) and `otlp_logs_prep` (03-otlp-source.toml) VRL with the
//! metadata the nano-rs/vector fork stamps for a matched `valid_tokens_file`
//! entry.

use std::time::Duration;

use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    file_extra_entries, BindableSource, IngestTokenSettings, InstallTokenMode, TokenFileEntry,
    INSTALL_CREDENTIAL_ID, MULTIPLEX_ROUTE, PLATFORM_PULL_CREDENTIAL_ID,
};

const BASE: &str = include_str!("../../../config/vector/00-base.toml");
const HEC: &str = include_str!("../../../config/vector/02-hec-source.toml");
const OTLP: &str = include_str!("../../../config/vector/03-otlp-source.toml");

/// Parses a shipped config after Vector's `${VAR:-default}` substitution
/// (quoted since Vector 0.62, NAN-5810; a substituted number stays a string).
fn parse(config: &str) -> toml::Table {
    let substituted = regex::Regex::new(r"\$\{[A-Z0-9_]+:-([^}]*)\}")
        .unwrap()
        .replace_all(config, "$1");
    substituted.parse().expect("config parses")
}

pub(super) fn transform_source(config: &str, name: &str) -> String {
    let table = parse(config);
    table["transforms"][name]["source"]
        .as_str()
        .unwrap_or_else(|| panic!("{name} has a VRL source"))
        .to_string()
}

/// `program` with `get_env_var(NAME) ?? ""` resolved to `value` (the tests
/// substitute env lookups instead of mutating the process environment).
fn with_env(program: &str, name: &str, value: &str) -> String {
    let lookup = format!(r#"get_env_var("{name}") ?? """#);
    assert!(program.contains(&lookup), "program reads {name}");
    program.replace(&lookup, &format!("{value:?}"))
}

pub(super) enum Outcome {
    Kept { event: Value, metadata: Value },
    Aborted,
}

/// Runs `program` over `event` with the fork's credential stamp in metadata.
pub(super) fn run(program: &str, event: Value, stamp: Option<(&str, &str)>) -> Outcome {
    let mut metadata = serde_json::Map::new();
    if let Some((id, route)) = stamp {
        metadata.insert("nano_credential_id".into(), json!(id));
        metadata.insert("nano_credential_name".into(), json!(route));
    }
    run_with_metadata(program, event, Value::Object(metadata))
}

/// Runs `program` over `event` with exactly this event metadata (`%`).
fn run_with_metadata(program: &str, event: Value, metadata: Value) -> Outcome {
    let compiled = vrl::compiler::compile(program, &vrl::stdlib::all())
        .unwrap_or_else(|diagnostics| panic!("VRL compiles: {diagnostics:?}"))
        .program;
    let mut target = vrl::compiler::TargetValue {
        value: vrl::value::Value::from(event),
        metadata: vrl::value::Value::from(metadata),
        secrets: vrl::value::Secrets::new(),
    };
    match vrl::compiler::runtime::Runtime::new(vrl::compiler::state::RuntimeState::default())
        .resolve(&mut target, &compiled, &vrl::compiler::TimeZone::Local)
    {
        Ok(_) => Outcome::Kept {
            event: target.value.try_into().expect("event is JSON"),
            metadata: target.metadata.try_into().expect("metadata is JSON"),
        },
        Err(vrl::compiler::runtime::Terminate::Abort(_)) => Outcome::Aborted,
        Err(error) => panic!("VRL runtime error: {error:?}"),
    }
}

pub(super) fn kept(outcome: Outcome) -> (Value, Value) {
    match outcome {
        Outcome::Kept { event, metadata } => (event, metadata),
        Outcome::Aborted => panic!("event was refused"),
    }
}

pub(super) const TOKEN: &str = "0b9a3c34-4cbb-4c1e-9d0f-6a3bd1f0f7e1";

/// The route the fork stamps is what nano renders into the file.
pub(super) fn stamped_route(route: &str) -> String {
    let entry = TokenFileEntry {
        sha256: "0".repeat(64),
        id: Uuid::parse_str(TOKEN).unwrap(),
        route: route.into(),
        policy: Default::default(),
    };
    let rendered: Value =
        serde_json::from_str(&super::render_tokens_file(&[entry], false)).unwrap();
    rendered["tokens"][0]["name"].as_str().unwrap().to_string()
}

#[test]
fn http_spoofed_source_type_lands_in_the_tokens_source() {
    let program = transform_source(BASE, "source_type_extract");
    let route = stamped_route("apache_access");
    // Every way an HTTP sender can declare a type: the X-Source-Type header,
    // a body `source_type` (merged to `.source_type` by parse_content), and
    // `metadata.source_type`. A body `claimed_source_type` is never trusted.
    for event in [
        json!({"message": "x", "X-Source-Type": "windows_sysmon", "source_type": "unknown"}),
        json!({"message": "x", "source_type": "windows_sysmon", "claimed_source_type": "forged"}),
        json!({"message": "x", "source_type": "unknown", "metadata": {"source_type": "windows_sysmon"}}),
    ] {
        let (event, metadata) = kept(run(&program, event, Some((TOKEN, &route))));
        assert_eq!(event["source_type"], "apache_access", "{event}");
        assert_eq!(metadata["source_type"], "apache_access");
        assert_eq!(event["claimed_source_type"], "windows_sysmon", "raw claim kept");
    }
    // No claim, or the right one: no claimed_source_type noise.
    for event in [
        json!({"message": "x", "source_type": "unknown"}),
        json!({"message": "x", "source_type": "apache_access", "claimed_source_type": "forged"}),
    ] {
        let (event, _) = kept(run(&program, event, Some((TOKEN, &route))));
        assert_eq!(event["source_type"], "apache_access");
        assert!(event.get("claimed_source_type").is_none(), "{event}");
    }
}

#[test]
fn http_listed_token_without_a_route_is_refused() {
    let program = transform_source(BASE, "source_type_extract");
    assert!(matches!(
        run(&program, json!({"message": "x", "source_type": "apache_access"}), Some((TOKEN, ""))),
        Outcome::Aborted
    ));
}

/// The platform pull credential and the install token in legacy multiplex
/// mode are listed with the multiplex route: their declared type routes.
#[test]
fn multiplex_credentials_keep_their_declared_type() {
    for id in [PLATFORM_PULL_CREDENTIAL_ID, INSTALL_CREDENTIAL_ID] {
        let id = id.to_string();
        let (event, _) = kept(run(
            &transform_source(BASE, "source_type_extract"),
            json!({"message": "x", "source_type": "okta"}),
            Some((&id, MULTIPLEX_ROUTE)),
        ));
        assert_eq!(event["source_type"], "okta");
        assert!(event.get("claimed_source_type").is_none());
        let (event, _) = kept(run(
            &transform_source(HEC, "hec_normalize"),
            json!({"message": "{\"a\":1}", "splunk_sourcetype": "okta"}),
            Some((&id, MULTIPLEX_ROUTE)),
        ));
        assert_eq!(event["source_type"], "okta");
    }
}

/// No credential stamp = the static install-token fallback (tokens file
/// missing). It fails closed unless the deployment explicitly opted in with
/// NANO_INGEST_STATIC_FALLBACK=true; then it is today's multiplex behaviour.
#[test]
fn unstamped_events_fail_closed_unless_the_static_fallback_is_explicit() {
    const FLAG: &str = "NANO_INGEST_STATIC_FALLBACK";
    let auth = with_env(&transform_source(BASE, "auth_check"), "VECTOR_AUTH_TOKEN", "install");
    let hec = transform_source(HEC, "hec_normalize");
    let event = json!({"message": "x", "X-Source-Type": "okta"});
    let hec_event = json!({"message": "raw", "splunk_sourcetype": "apache_access"});
    for off in ["", "false", "1"] {
        assert!(matches!(run(&with_env(&auth, FLAG, off), event.clone(), None), Outcome::Aborted), "{off:?}");
        assert!(matches!(run(&with_env(&hec, FLAG, off), hec_event.clone(), None), Outcome::Aborted), "{off:?}");
    }
    let (e, _) = kept(run(&with_env(&auth, FLAG, "true"), event.clone(), None));
    assert_eq!(e["source_type"], "okta");
    assert_eq!(e["auth_status"], "authenticated");
    let (e, _) = kept(run(&with_env(&hec, FLAG, "true"), hec_event, None));
    assert_eq!(e["source_type"], "apache_access");
    // A stamped event never depends on the flag.
    let (e, _) = kept(run(&with_env(&auth, FLAG, ""), event, Some((TOKEN, "apache_access"))));
    assert_eq!(e["auth_status"], "authenticated");
    // The source's static check accepts the install token only with the flag.
    let base = parse(BASE);
    let source = base["sources"]["http_ingest"]["auth"]["source"].as_str().unwrap();
    assert!(source.contains("static_fallback && auth_header == \"Bearer \" + expected_token"), "{source}");
}

/// NAN-4907 P1: the unauthenticated Vector-native listener never selects a
/// parser route; a declared type is kept only as `claimed_source_type`.
#[test]
fn vector_native_events_get_a_fixed_route() {
    const FLAG: &str = "NANO_VECTOR_NATIVE_TRUST_SOURCE_TYPE";
    let program = transform_source(include_str!("../../../config/vector/01-vector-source.toml"), "vector_auth");
    let event = json!({"message": "x", "source_type": "Windows_Sysmon", "claimed_source_type": "forged"});
    let (e, _) = kept(run(&with_env(&program, FLAG, ""), event.clone(), None));
    assert_eq!(e["source_type"], "vector_native");
    assert_eq!(e["claimed_source_type"], "windows_sysmon");
    let (e, _) = kept(run(&with_env(&program, FLAG, ""), json!({"message": "x"}), None));
    assert_eq!(e["source_type"], "vector_native");
    assert!(e.get("claimed_source_type").is_none());
    // Explicit opt-in for a trusted network: the declared type routes.
    let (e, _) = kept(run(&with_env(&program, FLAG, "true"), event, None));
    assert_eq!(e["source_type"], "windows_sysmon");
    assert!(e.get("claimed_source_type").is_none());
}

/// NAN-6313: the Vector protocol carries the sender's event metadata. nano's own
/// transforms keep their decisions there, so none of it may survive the lane.
/// The event itself must come through unchanged: forwarders that worked before
/// an upgrade keep working, with either setting of the trust switch.
#[test]
fn vector_native_drops_metadata_the_sender_set() {
    const FLAG: &str = "NANO_VECTOR_NATIVE_TRUST_SOURCE_TYPE";
    let program = transform_source(
        include_str!("../../../config/vector/01-vector-source.toml"),
        "vector_auth",
    );
    let event = json!({"message": "x", "source_type": "Windows_Sysmon", "host": "h1", "n": 1});
    let forged = json!({
        "source_type": "windows_sysmon",
        "nano_credential_id": TOKEN,
        "nano_credential_name": "windows_sysmon",
        "nano_claimed_source_type": "forged",
        "nano_ingest_client_ip": "192.0.2.1",
        "nano_ingest_peer": "192.0.2.1",
        "nano_hec": true,
        "nano_hec_record": {"text": "forged"},
        "nano_durable_ingest": true,
        "nano_reserved_spill": true,
        "nano_source_timezone": "Asia/Tokyo",
        "splunk_hec": {"event_kind": "raw"},
    });
    for (flag, route, claimed) in [
        ("", "vector_native", Some("windows_sysmon")),
        ("true", "windows_sysmon", None),
    ] {
        let program = with_env(&program, FLAG, flag);
        let (mut plain, plain_meta) = kept(run(&program, event.clone(), None));
        let (mut attacked, metadata) =
            kept(run_with_metadata(&program, event.clone(), forged.clone()));
        let expected = match claimed {
            Some(name) => json!({"nano_claimed_source_type": name}),
            None => json!({}),
        };
        assert_eq!(metadata, expected, "trust switch {flag:?}");
        assert_eq!(plain_meta, expected, "trust switch {flag:?}");
        for event in [&mut plain, &mut attacked] {
            event.as_object_mut().unwrap().remove("routing_timestamp");
        }
        assert_eq!(attacked, plain, "the event does not depend on the metadata");
        assert_eq!(plain["source_type"], route);
        assert_eq!(plain["message"], "x");
        assert_eq!(plain["host"], "h1");
        assert_eq!(plain["n"], 1);
    }
}

/// The lane has to name each key it drops (Vector keeps `%vector` read-only, so
/// `% = {}` does not compile there). A key added to any nano transform later
/// must be added to the lane too.
#[test]
fn vector_native_drops_every_metadata_key_nano_reads() {
    let lane = transform_source(
        include_str!("../../../config/vector/01-vector-source.toml"),
        "vector_auth",
    );
    assert!(
        !lane.contains("% = "),
        "Vector refuses to replace all metadata"
    );
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let key = regex::Regex::new(r"%(?:nano_[a-z0-9_]+|splunk_hec|source_type)\b").unwrap();
    let mut pending = vec![
        root.join("config/vector"),
        root.join("nanosiem-parsers/src/parsers"),
        root.join("nanosiem-parsers/src/source_configs"),
        root.join("nanosiem-core/src/ingest_tokens"),
    ];
    let mut keys = std::collections::BTreeSet::new();
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            pending.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        } else if path
            .extension()
            .is_some_and(|ext| ["toml", "rs", "vrl"].iter().any(|known| ext == *known))
        {
            let text = std::fs::read_to_string(&path).unwrap();
            keys.extend(key.find_iter(&text).map(|m| m.as_str().to_string()));
        }
    }
    assert!(keys.len() > 10, "found the pipeline sources: {keys:?}");
    // The warning names what the lane drops.
    for rule in [
        "starts_with(name, \"nano_\")",
        "name == \"source_type\"",
        "name == \"splunk_hec\"",
    ] {
        assert!(lane.contains(rule), "the warning misses {rule}");
    }
    let missing: Vec<_> = keys
        .iter()
        .filter(|key| !lane.contains(&format!("del({key})\n")))
        .collect();
    assert!(
        missing.is_empty(),
        "vector_auth keeps {missing:?} from the sender"
    );
}

#[test]
fn hec_spoofed_sourcetype_lands_in_the_tokens_source() {
    let program = transform_source(HEC, "hec_normalize");
    let route = stamped_route("pan_traffic");
    for event in [
        json!({"message": "{\"msg\":\"x\"}", "splunk_sourcetype": "windows_sysmon"}),
        json!({"message": "raw line", "sourcetype": "windows_sysmon"}),
        // A payload key cannot smuggle a routing field back in.
        json!({"event": {"source_type": "windows_sysmon", "claimed_source_type": "y"}, "splunk_sourcetype": "windows_sysmon"}),
    ] {
        let (event, metadata) = kept(run(&program, event, Some((TOKEN, &route))));
        assert_eq!(event["source_type"], "pan_traffic", "{event}");
        assert_eq!(event["claimed_source_type"], "windows_sysmon");
        assert_eq!(event["auth_status"], "authenticated");
        assert_eq!(metadata["nano_credential_id"], TOKEN);
    }
    // No sourcetype at all: still the token's source.
    let (event, _) = kept(run(&program, json!({"message": "raw"}), Some((TOKEN, &route))));
    assert_eq!(event["source_type"], "pan_traffic");
    assert!(event.get("claimed_source_type").is_none());
}

#[test]
fn hec_listed_token_without_a_route_is_refused() {
    let program = transform_source(HEC, "hec_normalize");
    let event = json!({"message": "raw", "splunk_sourcetype": "apache_access"});
    assert!(matches!(run(&program, event, Some((TOKEN, ""))), Outcome::Aborted));
}

/// The sources read the hashed tokens file, and the HTTP source's static
/// fallback accepts only the install token (or the explicit unauthenticated
/// opt-in), never a literal placeholder.
#[test]
fn sources_read_the_tokens_file() {
    let base = parse(BASE);
    let http = &base["sources"]["http_ingest"];
    assert_eq!(
        http["valid_tokens_file"]["path"].as_str(),
        Some(super::DEFAULT_TOKENS_FILE)
    );
    let http_reload_secs = http["valid_tokens_file"]["reload_interval_secs"]
        .as_integer()
        .expect("HTTP token reload interval") as u64;
    assert_eq!(http_reload_secs, 2);
    assert!(
        super::service::SHARED_VOLUME_REMOVAL_SETTLE > Duration::from_secs(http_reload_secs),
        "the destructive API response must settle longer than Vector's HTTP token cache"
    );
    let auth = http["auth"]["source"].as_str().unwrap();
    assert!(auth.contains("auth_header == \"Bearer \" + expected_token"), "{auth}");
    assert!(auth.contains("allow_unauthenticated"), "{auth}");
    // The Authorization header is read by the source, never copied into events.
    let headers: Vec<&str> = http["headers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|h| h.as_str())
        .collect();
    assert!(!headers.iter().any(|h| h.eq_ignore_ascii_case("authorization")), "{headers:?}");

    let hec = parse(HEC);
    let source = &hec["sources"]["splunk_hec_ingest"];
    assert_eq!(
        source["valid_tokens_file"]["path"].as_str(),
        Some(super::DEFAULT_TOKENS_FILE)
    );
    let hec_reload_secs = source["valid_tokens_file"]["reload_interval_secs"]
        .as_integer()
        .expect("HEC token reload interval") as u64;
    assert_eq!(hec_reload_secs, 2);
    assert!(
        super::service::SHARED_VOLUME_REMOVAL_SETTLE > Duration::from_secs(hec_reload_secs),
        "the destructive API response must settle longer than Vector's HEC token cache"
    );
    assert_eq!(
        source["valid_tokens"][0].as_str(),
        Some("${VECTOR_AUTH_TOKEN}")
    );
}

/// NAN-3646 (ported): `.message` is never left empty for a HEC payload.
#[test]
fn hec_normalize_message_for_string_object_and_missing_events() {
    let program = transform_source(HEC, "hec_normalize");
    let normalize = |log: Value| kept(run(&program, log, Some((TOKEN, "okta")))).0;
    let as_json = |event: &Value| -> Value {
        serde_json::from_str(event["message"].as_str().expect("message is a string")).unwrap()
    };

    assert_eq!(normalize(json!({"event": "raw line", "splunk_sourcetype": "okta"}))["message"], "raw line");

    // Object event with an explicit `message`: that message wins.
    let event = normalize(json!({"event": {"message": "m", "user": "a"}, "splunk_sourcetype": "okta"}));
    assert_eq!(event["message"], "m");

    // Object event still nested under `.event`: serialized whole.
    let payload = json!({"user": "alice", "action": "login", "nested": {"id": 7}});
    let event = normalize(json!({"event": payload, "splunk_sourcetype": "okta"}));
    assert_eq!(as_json(&event), payload);

    // Object event spread over the root: rebuilt from the root without the
    // HEC envelope, deterministically (key-sorted).
    let spread = json!({
        "user": "alice", "action": "login", "nested": {"id": 7},
        "splunk_sourcetype": "okta", "splunk_source": "s", "splunk_index": "main",
        "splunk_channel": "c", "host": "fwd-1", "source_type": "splunk_hec",
        "timestamp": "2026-10-18T00:00:00Z",
    });
    let event = normalize(spread.clone());
    assert_eq!(as_json(&event), payload);
    assert_eq!(
        event["message"],
        r#"{"action":"login","nested":{"id":7},"user":"alice"}"#,
        "key-sorted, byte-stable serialization"
    );
    let event = normalize(json!({"message": "", "user": "alice", "splunk_sourcetype": "okta"}));
    assert_eq!(as_json(&event), json!({"user": "alice"}));

    // A non-string `.message` is serialized, never dropped.
    let event = normalize(json!({"message": {"user": "alice"}, "splunk_sourcetype": "okta"}));
    assert_eq!(as_json(&event), json!({"user": "alice"}));

    // Missing event: only envelope fields, so the message stays empty.
    let event = normalize(json!({"splunk_sourcetype": "okta", "host": "fwd-1"}));
    assert_eq!(event["message"], "");
    assert_eq!(event["source_type"], "okta");
}

fn otlp_program(key: &str) -> String {
    with_env(&transform_source(OTLP, "otlp_logs_prep"), "NANO_OTLP_EDGE_KEY", key)
}

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

#[test]
fn otlp_logs_use_edge_identity_and_bound_route() {
    let key = "edge-key";
    let program = otlp_program(key);
    let id = Uuid::parse_str(TOKEN).unwrap();
    let fresh = now_secs() + super::OTLP_ASSERTION_TTL_SECS;
    let assertion = super::otlp_identity_assertion(key, &id, "otlp_log", fresh).unwrap();
    let send = |route: &str, assertion: &str, program: &str| {
        kept(run(
            program,
            json!({"message": "x", "x-nano-credential-id": TOKEN,
                   "x-nano-source-route": route, "x-nano-identity-assertion": assertion,
                   "attributes": {"source_type": "forged"}}),
            None,
        ))
    };
    let (event, metadata) = send("otlp_log", &assertion, &program);
    assert_eq!(event["auth_status"], "authenticated");
    assert_eq!(event["source_type"], "otlp_log");
    assert_eq!(metadata["nano_credential_id"], TOKEN);
    assert!(event.get("x-nano-credential-id").is_none());
    assert!(event.get("x-nano-identity-assertion").is_none());

    // Forged / replayed identities keep honest provenance: no assertion, one
    // for another route, under another key, expired, too far in the future,
    // or malformed.
    let other_route = super::otlp_identity_assertion(key, &id, "apache_access", fresh).unwrap();
    let other_key = super::otlp_identity_assertion("install-token", &id, "otlp_log", fresh).unwrap();
    let expired = super::otlp_identity_assertion(key, &id, "otlp_log", now_secs() - 1).unwrap();
    let future = super::otlp_identity_assertion(key, &id, "otlp_log", now_secs() + 3600).unwrap();
    let mac_only = assertion.split_once('.').unwrap().1.to_string();
    for forged in ["", other_route.as_str(), other_key.as_str(), expired.as_str(), future.as_str(), mac_only.as_str(), "x.y"] {
        let (event, metadata) = send("otlp_log", forged, &program);
        assert_eq!(event["auth_status"], "otlp", "{forged}");
        assert_eq!(event["source_type"], "otlp_log");
        assert!(metadata.get("nano_credential_id").is_none());
    }
    // A valid assertion does not carry over to another route.
    let (event, _) = send("apache_access", &assertion, &program);
    assert_eq!(event["source_type"], "otlp_log");
    // Without an edge key nothing can be verified.
    let (event, _) = send("otlp_log", &assertion, &otlp_program(""));
    assert_eq!(event["auth_status"], "otlp");
}

pub(super) fn source(route: &str) -> BindableSource {
    BindableSource {
        source_id: Uuid::from_u128(7),
        name: "Apache".into(),
        source_type: "routed".into(),
        route_key: route.into(),
        enabled: true,
        deployed: false,
        may_receive: true,
    }
}

pub(super) fn settings(enabled: bool, mode: InstallTokenMode) -> IngestTokenSettings {
    IngestTokenSettings {
        install_token_enabled: enabled,
        install_token_mode: mode,
        ..IngestTokenSettings::default()
    }
}

/// Which install-token entry nano renders in each mode.
#[test]
fn install_token_entries_by_mode() {
    let bound = source("apache_access");
    let sha = super::sha256_hex("install");

    // Legacy multiplex: listed as a multiplex credential (bound or not).
    for install_source in [None, Some(&bound)] {
        let entries = file_extra_entries(
            Some("install"),
            Some("platform"),
            &settings(true, InstallTokenMode::LegacyMultiplex),
            install_source,
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, INSTALL_CREDENTIAL_ID);
        assert_eq!(entries[0].sha256, sha);
        assert_eq!(entries[0].route, MULTIPLEX_ROUTE);
    }

    // Strict and bound: routed on the bound source.
    let entries = file_extra_entries(
        Some("install"),
        Some("platform"),
        &settings(true, InstallTokenMode::Strict),
        Some(&bound),
    );
    assert_eq!(entries[0].id, INSTALL_CREDENTIAL_ID);
    assert_eq!(entries[0].route, "apache_access");
    assert_eq!(entries[1].id, PLATFORM_PULL_CREDENTIAL_ID);
    assert_eq!(entries[1].route, MULTIPLEX_ROUTE);
    assert_eq!(entries[1].sha256, super::sha256_hex("platform"));

    // Strict and unbound, or disabled in any mode: refused (not listed); the
    // platform pull credential stays.
    for entries in [
        file_extra_entries(Some("install"), Some("platform"), &settings(true, InstallTokenMode::Strict), None),
        file_extra_entries(Some("install"), Some("platform"), &settings(false, InstallTokenMode::Strict), Some(&bound)),
        file_extra_entries(Some("install"), Some("platform"), &settings(false, InstallTokenMode::LegacyMultiplex), None),
    ] {
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, PLATFORM_PULL_CREDENTIAL_ID);
    }
    // No install token and no platform credential: nothing to list.
    assert!(file_extra_entries(None, None, &settings(true, InstallTokenMode::LegacyMultiplex), Some(&bound)).is_empty());
    // NAN-4907 P1: the platform credential is its own secret. Without one
    // nothing is derived from the install token; one equal to the install
    // token is refused (it would hand legacy senders the multiplex route).
    let entries = file_extra_entries(Some("install"), None, &settings(true, InstallTokenMode::Strict), None);
    assert!(entries.is_empty());
    let entries = file_extra_entries(Some("install"), Some("install"), &settings(false, InstallTokenMode::Strict), None);
    assert!(entries.is_empty());
}

/// NAN-6309 (f031): what nanostore is told about an install token that Vector's file does not list.
#[test]
fn f031_install_token_on_nanostore_by_installation_and_state() {
    use super::service::{install_token_on_nanostore, InstallTokenOnNanostore as Told, InstallTokenProblem::*};
    use InstallTokenMode::{LegacyMultiplex, Strict};
    const PUBLIC: &str = "nanosiem-default-token";
    let bound = source("apache_access");
    let switched_off = BindableSource { may_receive: false, ..source("apache_access") };
    let told = |upgraded, token: &str, enabled, mode, src: Option<&BindableSource>, own: &[Option<&str>]| {
        let settings = IngestTokenSettings { install_token_upgrade_grace: upgraded, ..settings(enabled, mode) };
        let entries = file_extra_entries(Some(token), Some("platform"), &settings, src);
        install_token_on_nanostore(Some(token), own, &entries, &settings, src)
    };
    let own = [Some("platform"), Some("nanostore")];
    let refused = |token: &str| Told::Refused(super::sha256_hex(token));

    // A new installation refuses a public or unbound token; an upgraded one keeps it and warns.
    for (token, mode, src, problem) in [
        ("install", Strict, None, Unbound),
        (PUBLIC, Strict, None, PubliclyKnown),
        (PUBLIC, Strict, Some(&bound), PubliclyKnown),
        (PUBLIC, LegacyMultiplex, None, PubliclyKnown),
        (" nanosiem-default-token ", LegacyMultiplex, None, PubliclyKnown),
    ] {
        assert_eq!(told(false, token, true, mode, src, &own), refused(token.trim()), "{token} {mode:?}");
        assert_eq!(told(true, token, true, mode, src, &own), Told::KeptAfterUpgrade(problem), "{token} {mode:?}");
    }
    for upgraded in [false, true] {
        // Switched off by an admin, or its source is: refused at once everywhere.
        for token in ["install", PUBLIC] {
            for (mode, src) in [(Strict, None), (Strict, Some(&bound)), (LegacyMultiplex, None)] {
                assert_eq!(told(upgraded, token, false, mode, src, &own), refused(token));
            }
            assert_eq!(told(upgraded, token, true, Strict, Some(&switched_off), &own), refused(token));
        }
        // Bound, or a private token in legacy mode: accepted, nothing to warn about.
        assert_eq!(told(upgraded, "install", true, Strict, Some(&bound), &own), Told::Accepted);
        assert_eq!(told(upgraded, "install", true, LegacyMultiplex, None, &own), Told::Accepted);
        // Refusing it would lock out nano's own services.
        assert_eq!(told(upgraded, "install", false, Strict, None, &[None, Some("install")]), Told::SharedWithPlatform);
    }
    assert_eq!(install_token_on_nanostore(None, &own, &[], &IngestTokenSettings::default(), None), Told::Accepted);
}

/// The warning says what to do and never holds the token or its hash.
#[test]
fn f031_kept_install_token_warning_says_what_to_do_without_the_token() {
    use super::service::InstallTokenProblem;
    for (problem, advice) in [
        (InstallTokenProblem::PubliclyKnown, "new random value"),
        (InstallTokenProblem::Unbound, "Bind the install token"),
    ] {
        let event = problem.health_event();
        assert!(event.remediation.as_deref().unwrap().contains(advice));
        assert!(event.summary.contains("A later release will refuse it"));
        let all = format!("{event:?}");
        for token in crate::known_public_secrets::known_public_values(
            crate::known_public_secrets::SecretKind::VectorInstallToken,
        ) {
            assert!(!all.contains(token) && !all.contains(&super::sha256_hex(token)));
        }
    }
}

/// NAN-5013: a publicly known install token is never listed, in any mode or
/// binding state, so Vector refuses it (the static fallback is off whenever an
/// install token is set). The platform credential is unaffected, and one equal
/// to the public install token is still refused.
#[test]
fn public_install_token_is_never_listed() {
    let bound = source("apache_access");
    for public in ["nanosiem-default-token", "your-secret-token", "CHANGE_ME_GENERATED", " nanosiem-default-token "] {
        for (mode, install_source) in [
            (InstallTokenMode::LegacyMultiplex, None),
            (InstallTokenMode::LegacyMultiplex, Some(&bound)),
            (InstallTokenMode::Strict, Some(&bound)),
        ] {
            let entries = file_extra_entries(Some(public), Some("platform"), &settings(true, mode), install_source);
            assert_eq!(entries.len(), 1, "{public:?} {mode:?}");
            assert_eq!(entries[0].id, PLATFORM_PULL_CREDENTIAL_ID);
            assert!(entries.iter().all(|e| e.id != INSTALL_CREDENTIAL_ID));
        }
        let entries = file_extra_entries(
            Some(public),
            Some(public),
            &settings(true, InstallTokenMode::LegacyMultiplex),
            None,
        );
        assert!(entries.is_empty(), "{public:?}: platform equal to the public install token");
    }
    // A generated (rotated) install token keeps working exactly as before.
    let entries = file_extra_entries(
        Some("4f9a0c1d2e3b"),
        Some("platform"),
        &settings(true, InstallTokenMode::LegacyMultiplex),
        None,
    );
    assert_eq!(entries[0].id, INSTALL_CREDENTIAL_ID);
    assert_eq!(entries[0].route, MULTIPLEX_ROUTE);
}

/// Line numbers of every bare `$name` Vector would env-interpolate in `text`.
fn bare_env_refs(text: &str) -> Vec<(usize, String)> {
    let mut hits = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'$' {
                i += 1;
                continue;
            }
            match bytes.get(i + 1) {
                Some(b'$') => i += 2,
                Some(c) if c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.' => {
                    hits.push((index + 1, line.trim().to_string()));
                    break;
                }
                _ => i += 1,
            }
        }
    }
    hits
}

/// The configs this change edits never gain a bare `$name` (Vector would
/// env-interpolate it, even in a comment, and refuse to start).
#[test]
fn edited_vector_configs_have_no_bare_env_refs() {
    for (name, text) in [("00-base", BASE), ("02-hec", HEC), ("03-otlp", OTLP)] {
        let hits = bare_env_refs(text);
        assert!(hits.is_empty(), "{name}: {hits:?}");
    }
}

/// The install token follows its bound source, by the rule the named tokens use.
#[test]
fn install_token_is_not_listed_for_a_switched_off_source() {
    for listed in [true, false] {
        let bound = BindableSource { may_receive: listed, ..source("apache") };
        let entries =
            file_extra_entries(Some("install"), None, &settings(true, InstallTokenMode::Strict), Some(&bound));
        assert_eq!(!entries.is_empty(), listed);
    }
}

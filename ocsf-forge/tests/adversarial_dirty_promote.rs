// SPDX-License-Identifier: AGPL-3.0-or-later

//! Adversarial Dirty-Feed & Full `forge -> render_parser_yaml -> parse_parser_yaml` CI Harness.
//!
//! Catches the real-world edge cases missed by textbook single-dialect corpora:
//! 1. Mixed 3-dialect Windows AV syslog KV (`[LOW][PUP]`, RFC5424, `ALERT | k=v`, raw `\` paths, garbage)
//! 2. LLM-quirk IR torture (`ObjectArray`-in-`ObjectArray`, `TransformOp::Object`, `[0]` paths,
//!    title-cased `parser_name`, missing `hashes.algorithm_id`, unlisted OCSF 1.10.0 objects
//!    `database`/`scan`/`win/reg_key`/`vulnerabilities`, Gate-3 unwrap-and-continue, deep 2004 card)
//! 3. Sparse partial sub-objects (Tier-2 pruning vs Gate-4 `SEM006_SILENT_NULL` dead-binding guard)
//! 4. Multiplexed PAN-OS dirty CSV (variable-width `TRAFFIC`/`THREAT` + mid-batch header row)
//! 5. Syslog-wrapped CEF (`\|` escape) + LEEF 2.0 custom delimiters + Stage-1/Stage-3 framing parity
//! 6. 4th-dialect schema-drift repair (`v1 -> v2` golden regression + >=90% field retention gate)

use ocsf_forge::cegis::{parse_parser_yaml, ForgeConfig, ForgeEngine};
use ocsf_forge::contract::OcsfContract;
use ocsf_forge::ir::{
    ActivityRule, BranchSpec, FieldBinding, FramingSpec, OcsfParserIr, RouterSpec, TransformOp,
};
use ocsf_forge::ir_normalize::{is_valid_parser_slug, normalize_ir};
use ocsf_forge::types::{DetectedFormat, EnvelopeKind};
use ocsf_forge::verifier::{
    compile_vrl_safe, execute_vrl_on_sample, verify_parser_with_contract,
};
use ocsf_forge::vrl_compiler::{
    compile_framing_only_vrl, compile_ir_to_vrl_with_contract, render_parser_yaml,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn mixed_3dialect_win_av_samples() -> Vec<String> {
    vec![
        r#"<134>Nov 28 16:40:00 wkst-sec-001.corp.local sentinelfang-av[6400]: [LOW][PUP] id=SF-300001 sig="PUP.HackTool.Mimikatz.Test" action=DETECTED_ONLY host=wkst-sec-001.corp.local ip=10.24.99.1 os="Windows 11 Enterprise" user="CORP\redteam" file="C:\Tools\RedTeam\mimi64.exe" sha256=b39a3f7ae8b602cd9710b905ed108b46899c7e45017b22d7c836ae3358cb0c13 proc=cmd.exe pid=6400 c2=10.24.99.254:8000"#.to_string(),
        r#"<130>1 2026-11-28T16:39:58Z srv-print-01.corp.local SentinelFangAV 1744 SF-300002 - category=MALWARE severity=CRITICAL threat="Exploit.PrintNightmare.CVE-2021-34527" disposition=BLOCKED endpoint_ip=10.24.1.15 endpoint_name=srv-print-01.corp.local account="SYSTEM" target_path="C:\Windows\System32\spool\drivers\x64\3\evil.dll" hash_sha256=39f733ddc03765a3de9f2018d063d66ebc955bd711692dfcd5fb6c7b4287bbbb parent_proc=spoolsv.exe remote_dst=185.174.136.88:443"#.to_string(),
        r#"<131>Nov 28 16:39:56 wkst-fin-055.corp.local sf-engine: ALERT | type=TROJAN | sev=HIGH | rule=Trojan.Banker.TrickBot | outcome=QUARANTINED | ep=wkst-fin-055.corp.local(10.24.12.55) | usr=CORP\ewilson | path="C:\Users\ewilson\AppData\Roaming\winapp\trick.exe" | sha256=ae2d7df1280eae96c1dc79a1a7743685cdb521082fd5dbde228983ac7d4461a6 | proc=wscript.exe:4018 | net=91.219.236.166:443"#.to_string(),
        r#"<134>Nov 28 16:40:05 wkst-eng-014.corp.local sentinelfang-av[4210]: [HIGH][RANSOMWARE] id=SF-300004 sig="Ransom.LockBit.Gen" action=BLOCKED host=wkst-eng-014.corp.local ip=10.24.4.14 os="Windows 10 Pro" user="CORP\jdoe" file="C:\Program Files\Common\enc.exe" sha256=1111111111111111111111111111111111111111111111111111111111111111 proc=powershell.exe pid=4210 c2=198.51.100.44:443"#.to_string(),
        r#"<130>1 2026-11-28T16:40:10Z dc-01.corp.local SentinelFangAV 882 SF-300005 - category=SPYWARE severity=HIGH threat="Spyware.AgentTesla" disposition=QUARANTINED endpoint_ip=10.24.0.10 endpoint_name=dc-01.corp.local account="CORP\svc_backup" target_path="C:\ProgramData\Cache\agent.bin" hash_sha256=2222222222222222222222222222222222222222222222222222222222222222 parent_proc=svchost.exe remote_dst=203.0.113.77:8443"#.to_string(),
        r#"<131>Nov 28 16:40:12 wkst-hr-009.corp.local sf-engine: ALERT | type=MALWARE | sev=MEDIUM | rule=Trojan.Dropper.Emotet | outcome=BLOCKED | ep=wkst-hr-009.corp.local(10.24.9.9) | usr=CORP\mchen | path="C:\Users\mchen\Downloads\invoice.docm" | sha256=3333333333333333333333333333333333333333333333333333333333333333 | proc=winword.exe:2901 | net=192.0.2.55:80"#.to_string(),
        r#"<134>Nov 28 16:40:15 wkst-ops-021.corp.local sentinelfang-av[7102]: [CRITICAL][EXPLOIT] id=SF-300007 sig="Exploit.EternalBlue" action=BLOCKED host=wkst-ops-021.corp.local ip=10.24.5.21 os="Windows Server 2022" user="CORP\kpatel" file="C:\Windows\Tasks\audiodrv.dll" sha256=4444444444444444444444444444444444444444444444444444444444444444 proc=rundll32.exe pid=7102 c2=198.51.100.99:445"#.to_string(),
        r#"<130>1 2026-11-28T16:40:20Z srv-app-03.corp.local SentinelFangAV 991 SF-300008 - category=TROJAN severity=CRITICAL threat="Backdoor.CobaltStrike" disposition=BLOCKED endpoint_ip=10.24.3.30 endpoint_name=srv-app-03.corp.local account="NT AUTHORITY\SYSTEM" target_path="C:\Windows\Temp\beacon.exe" hash_sha256=5555555555555555555555555555555555555555555555555555555555555555 parent_proc=services.exe remote_dst=203.0.113.18:443"#.to_string(),
        r#"<131>Nov 28 16:40:25 wkst-dev-088.corp.local sf-engine: ALERT | type=PUP | sev=LOW | rule=HackTool.SharpHound | outcome=DETECTED_ONLY | ep=wkst-dev-088.corp.local(10.24.8.88) | usr=CORP\dev1 | path="C:\Dev\tools\SharpHound.exe" | sha256=6666666666666666666666666666666666666666666666666666666666666666 | proc=pwsh.exe:8812 | net=10.24.0.1:389"#.to_string(),
        "### CORRUPTED GARBAGE LINE WITH NO KV STRUCTURE ###".to_string(),
    ]
}

#[tokio::test]
async fn fixture1_mixed_3dialect_win_av_kv_forges_validates_and_parses_yaml() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let samples = mixed_3dialect_win_av_samples();
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&samples, Some("SentinelFang AV (Live)"))
        .await
        .expect("offline forge must succeed on mixed 3-dialect Windows AV KV");

    assert!(
        artifact.verification.passed,
        "all 5 gates must pass: {:?}",
        artifact.verification.errors
    );
    assert!(
        is_valid_parser_slug(&artifact.parser_name),
        "parser_name must be safe lowercase slug for /promote: {:?}",
        artifact.parser_name
    );
    assert!(
        is_valid_parser_slug(&artifact.source_type),
        "source_type must be safe lowercase slug: {:?}",
        artifact.source_type
    );

    // Round-trip `render_parser_yaml -> parse_parser_yaml`
    let parsed_yaml = parse_parser_yaml(&artifact.parser_yaml).expect("parse rendered parser.yaml");
    assert_eq!(parsed_yaml.name, artifact.parser_name);
    assert!(!parsed_yaml.parser_vrl.is_empty());

    let contract = OcsfContract::v1_10_0();
    let prog = compile_vrl_safe(&parsed_yaml.parser_vrl).expect("compile VRL");
    let mut class_2004 = 0usize;
    let mut backslash_intact = false;
    for (idx, line) in samples.iter().enumerate() {
        let out = execute_vrl_on_sample(&prog, line).expect("execute VRL");
        let val = contract.validate_event(&out);
        assert!(val.valid, "sample {idx} failed Gate 3: {:?}\nout={out}", val.errors);
        if idx == samples.len() - 1 {
            assert_eq!(out["class_uid"], 0, "garbage line must degrade to Base Event");
        } else {
            assert_eq!(out["class_uid"], 2004, "sample {idx} must route to 2004");
            assert!(
                out["time"].as_i64().unwrap_or(0) > 0,
                "sample {idx} must preserve positive syslog/event time: {out}"
            );
            class_2004 += 1;
            let raw_str = out.to_string();
            if raw_str.contains(r"C:\\Tools\\RedTeam\\mimi64.exe")
                || raw_str.contains(r"C:\\Windows\\System32\\spool\\drivers\\x64\\3\\evil.dll")
            {
                backslash_intact = true;
            }
        }
    }
    assert!(class_2004 >= 9, "expected all 9 structured samples in class 2004, got {class_2004}");
    assert!(backslash_intact, "Windows backslash paths must survive KV framing intact");
}

#[test]
fn fixture2_llm_quirk_ir_torture_normalize_contract_guards_and_deep_grounding() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let contract = OcsfContract::v1_10_0();

    // A. Deep Round-1 Grounding Card for 2004 must include `evidences.*` paths AND nested rules
    let card_2004 = contract.grounding_card(2004).expect("2004 grounding card");
    let key_paths: Vec<&str> = card_2004.key_object_paths.iter().map(|(p, _)| p.as_str()).collect();
    assert!(
        key_paths.contains(&"evidences.file.path") && key_paths.contains(&"evidences.device.os.name"),
        "2004 grounding card must expose evidences.* paths: {key_paths:?}"
    );
    let rule_text = &card_2004.compact_prompt_text;
    for expected_obj in ["device(", "os(", "file(", "fingerprint("] {
        assert!(
            rule_text.contains(expected_obj),
            "2004 grounding card must include nested object rule `{expected_obj}`: {rule_text}"
        );
    }

    // B. Gate-3 unwrap-and-continue: `[obj]` on scalar object must emit BOTH wrong_type AND nested error in Round 1
    let wrapped_event = json!({
        "activity_id": 1,
        "activity_name": "Create",
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "type_uid": 200401,
        "severity_id": 2,
        "time": 1700000000000_i64,
        "metadata": { "version": "1.10.0", "product": { "name": "Test", "vendor_name": "Test" } },
        "finding_info": { "uid": "f-1", "title": "Test" },
        "evidences": [{
            "device": [{
                "hostname": "host-1",
                "type_id": 0,
                "os": { "name": "Windows 11" }
            }]
        }]
    });
    let val_wrapped = contract.validate_event(&wrapped_event);
    assert!(!val_wrapped.valid);
    assert!(
        val_wrapped.errors.iter().any(|e| e.code == "attribute_wrong_type" && e.attribute_path == "evidences[0].device"),
        "expected attribute_wrong_type on evidences[0].device: {:?}",
        val_wrapped.errors
    );
    assert!(
        val_wrapped.errors.iter().any(|e| e.code == "attribute_required_missing" && e.attribute_path == "evidences[0].device.os.type_id"),
        "unwrap-and-continue must surface nested missing os.type_id in the SAME round: {:?}",
        val_wrapped.errors
    );

    // C. Adversarial IR with ObjectArray-in-ObjectArray, TransformOp::Object, `[0]` brackets,
    //    title-cased parser_name, bare hashes, AND unlisted OCSF 1.10.0 objects (`database`, `win/reg_key`, `vulnerabilities` just_one)
    let mut os_fields = BTreeMap::new();
    os_fields.insert("name".into(), TransformOp::Path { segments: vec!["os".into()] });
    let mut dev_fields = BTreeMap::new();
    dev_fields.insert("hostname".into(), TransformOp::Path { segments: vec!["host".into()] });
    dev_fields.insert("os".into(), TransformOp::Object { fields: os_fields });

    let mut hash_fields = BTreeMap::new();
    hash_fields.insert("algorithm".into(), TransformOp::Constant { value: Value::String("SHA-256".into()) });
    hash_fields.insert("value".into(), TransformOp::Path { segments: vec!["sha256".into()] });
    let mut file_fields = BTreeMap::new();
    file_fields.insert("path".into(), TransformOp::Path { segments: vec!["file_path".into()] });
    file_fields.insert("hashes".into(), TransformOp::ObjectArray { fields: hash_fields });

    let mut db_fields = BTreeMap::new();
    db_fields.insert("name".into(), TransformOp::Path { segments: vec!["db_name".into()] });

    let mut reg_fields = BTreeMap::new();
    reg_fields.insert("path".into(), TransformOp::Path { segments: vec!["reg_path".into()] });
    reg_fields.insert("is_modified".into(), TransformOp::Constant { value: Value::Bool(true) });

    let mut ev_fields = BTreeMap::new();
    ev_fields.insert("device".into(), TransformOp::ObjectArray { fields: dev_fields });
    ev_fields.insert("file".into(), TransformOp::Object { fields: file_fields });
    ev_fields.insert("database".into(), TransformOp::Object { fields: db_fields });
    ev_fields.insert("reg_key".into(), TransformOp::Object { fields: reg_fields });

    let mut ir = OcsfParserIr {
        parser_name: "SentinelFang AV Parser (v1)".into(),
        source_type: "SentinelFang AV".into(),
        vendor_name: "SentinelFang".into(),
        product_name: "SentinelFang".into(),
        ocsf_version: "1.10.0".into(),
        framing: FramingSpec {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::Json,
            regex_templates: Vec::new(),
        },
        router: RouterSpec {
            discriminator_path: None,
            discriminator_normalize: None,
            branches: vec![BranchSpec {
                name: "av".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 2004,
                class_name: "Wrong".into(),
                category_uid: 99,
                category_name: "Wrong".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Wrong".into(),
                },
                time: Some(TransformOp::ParseTimestamp {
                    input: Box::new(TransformOp::Path { segments: vec!["ts".into()] }),
                    format_hint: None,
                }),
                status: None,
                severity_source: None,
                bindings: vec![
                    FieldBinding {
                        target_path: "finding_info.title".into(),
                        transform: TransformOp::Path { segments: vec!["sig".into()] },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "evidences[0].process.name".into(),
                        transform: TransformOp::Path { segments: vec!["proc".into()] },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "evidences".into(),
                        transform: TransformOp::ObjectArray { fields: ev_fields },
                        omit_if_empty: true,
                    },
                ],
                explicit_profiles: Vec::new(),
            }],
        },
        golden_samples: Vec::new(),
    };

    normalize_ir(&mut ir, contract, Some("SentinelFang AV"));
    assert!(is_valid_parser_slug(&ir.parser_name), "got {}", ir.parser_name);
    assert!(ir.validate_static().is_ok(), "static validate: {:?}", ir.validate_static());
    let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile normalized IR");
    let yaml = render_parser_yaml(&ir, &vrl).expect("render yaml");
    parse_parser_yaml(&yaml).expect("parse rendered yaml");

    let prog = compile_vrl_safe(&vrl).expect("compile VRL");
    // Row 1: `db_name` present -> unlisted `database` object gets generic Tier-1 `type_id = 0`;
    // `reg_path` absent -> unlisted `win/reg_key` object gets Tier-2 pruned even though `is_modified = true`!
    let row = r#"{"ts":"2026-11-28T16:40:00Z","sig":"Trojan.Test","host":"wkst-1","os":"Windows 11","file_path":"C:\\Tools\\evil.exe","sha256":"b39a3f7ae8b602cd9710b905ed108b46899c7e45017b22d7c836ae3358cb0c13","proc":"spoolsv.exe","db_name":"prod_db"}"#;
    let out = execute_vrl_on_sample(&prog, row).expect("exec row");
    let val = contract.validate_event(&out);
    assert!(val.valid, "normalized torture IR must validate: {:?}\nout={out}", val.errors);
    let ev0 = &out["evidences"][0];
    assert!(ev0["device"].is_object(), "device must be object");
    assert_eq!(ev0["device"]["os"]["type_id"], 0);
    assert_eq!(ev0["file"]["name"], "evil.exe");
    assert_eq!(ev0["file"]["hashes"][0]["algorithm_id"], 3);
    assert_eq!(ev0["process"]["pid"], 0);
    assert_eq!(ev0["database"]["type_id"], 0, "unlisted OCSF database must get Tier-1 zero-enum default");
    assert!(ev0.get("reg_key").is_none(), "unlisted reg_key missing required path must be Tier-2 pruned");
}

#[test]
fn fixture3_sparse_partial_subobjects_prune_while_dead_bindings_trigger_sem006() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let contract = OcsfContract::v1_10_0();
    let samples: Vec<String> = (0..8)
        .map(|i| {
            format!(
                r#"{{"ts":"2026-11-28T16:40:{i:02}Z","qname":"api{i}.example.com","rdata":"198.51.100.{i}","src_ip":"10.0.0.{i}","ttl":300}}"#
            )
        })
        .chain(vec![
            r#"{"ts":"2026-11-28T16:40:10Z","qname":"nx.example.com","rdata":"","src_ip":"10.0.0.9","ttl":0}"#.to_string(),
            r#"{"ts":"2026-11-28T16:40:11Z","qname":"nx2.example.com","rdata":"-","src_ip":"10.0.0.10","ttl":0}"#.to_string(),
        ])
        .collect();

    let mut ir = OcsfParserIr {
        parser_name: "dns_sparse_ocsf".into(),
        source_type: "dns_sparse".into(),
        vendor_name: "Acme".into(),
        product_name: "DNS".into(),
        ocsf_version: "1.10.0".into(),
        framing: FramingSpec {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::Json,
            regex_templates: Vec::new(),
        },
        router: RouterSpec {
            discriminator_path: None,
            discriminator_normalize: None,
            branches: vec![BranchSpec {
                name: "dns".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 4003,
                class_name: "DNS Activity".into(),
                category_uid: 4,
                category_name: "Network Activity".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Query".into(),
                },
                time: Some(TransformOp::ParseTimestamp {
                    input: Box::new(TransformOp::Path { segments: vec!["ts".into()] }),
                    format_hint: None,
                }),
                status: None,
                severity_source: None,
                bindings: vec![
                    FieldBinding {
                        target_path: "query.hostname".into(),
                        transform: TransformOp::Path { segments: vec!["qname".into()] },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "src_endpoint.ip".into(),
                        transform: TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path { segments: vec!["src_ip".into()] }),
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "answers.rdata".into(),
                        transform: TransformOp::Path { segments: vec!["rdata".into()] },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "answers.ttl".into(),
                        transform: TransformOp::ToInt {
                            input: Box::new(TransformOp::Path { segments: vec!["ttl".into()] }),
                        },
                        omit_if_empty: true,
                    },
                ],
                explicit_profiles: Vec::new(),
            }],
        },
        golden_samples: Vec::new(),
    };

    let profile = ocsf_forge::profiler::profile_samples(&samples);
    normalize_ir(&mut ir, contract, None);
    let vrl = compile_ir_to_vrl_with_contract(&ir, contract).expect("compile sparse DNS IR");
    let report = verify_parser_with_contract(&profile, &ir, &vrl, &samples, 0.55, contract);
    assert!(report.gate3_contract_ok, "sparse rows must prune cleanly with 0 Gate-3 errors: {:?}", report.errors);
    let prog = compile_vrl_safe(&vrl).expect("compile sparse DNS VRL");
    let out0 = execute_vrl_on_sample(&prog, &samples[0]).expect("exec row 0");
    let out8 = execute_vrl_on_sample(&prog, &samples[8]).expect("exec row 8");
    assert!(out8.get("answers").is_none(), "empty rdata row must prune answers");
    assert!(out0.get("answers").is_some(), "complete row must keep answers");

    // Now point `dst_endpoint.ip` at a 100%-dead source field (`qname` through IpGuard) — Gate 4 SEM006 must fire!
    let mut dead_ir = ir.clone();
    dead_ir.router.branches[0].bindings.push(FieldBinding {
        target_path: "dst_endpoint.ip".into(),
        transform: TransformOp::IpGuard {
            input: Box::new(TransformOp::Path { segments: vec!["qname".into()] }),
        },
        omit_if_empty: true,
    });
    let dead_vrl = compile_ir_to_vrl_with_contract(&dead_ir, contract).expect("compile dead IR");
    let dead_report =
        verify_parser_with_contract(&profile, &dead_ir, &dead_vrl, &samples, 0.55, contract);
    assert!(
        dead_report.errors.iter().any(|e| e.code == "SEM006_SILENT_NULL"),
        "100% pruned/dead binding must trigger SEM006_SILENT_NULL: {:?}",
        dead_report.errors
    );
}

#[tokio::test]
async fn fixture4_multiplexed_panos_dirty_csv_with_midbatch_header() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let mut samples = vec![
        "1,2026/11/28 16:00:01,001801001,TRAFFIC,end,2561,2026/11/28 16:00:01,10.1.1.10,198.51.100.20,0.0.0.0,0.0.0.0,allow-web,corp\\alice,,ssl,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-fwd,2026/11/28 16:00:01,1001,1,51234,443,0,0,0x19,tcp,allow,4096,1024,3072,12,2026/11/28 16:00:00,1,any,0,1001,0x0,US,US,0,5,7,tcp-fin".to_string(),
        "1,2026/11/28 16:00:02,001801001,TRAFFIC,end,2561,2026/11/28 16:00:02,10.1.1.11,198.51.100.21,0.0.0.0,0.0.0.0,allow-web,corp\\bob,,dns,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-fwd,2026/11/28 16:00:02,1002,1,51235,53,0,0,0x19,udp,allow,512,256,256,2,2026/11/28 16:00:01,1,any,0,1002,0x0,US,US,0,1,1,aged-out".to_string(),
        "1,2026/11/28 16:00:03,001801001,THREAT,vulnerability,2561,2026/11/28 16:00:03,198.51.100.99,10.1.1.50,0.0.0.0,0.0.0.0,block-ids,corp\\charlie,,web-browsing,vsys1,untrust,trust,ethernet1/2,ethernet1/1,log-fwd,2026/11/28 16:00:03,1003,1,42222,80,0,0,0x0,tcp,reset-both,\"/admin\",SQLi(12345),any,high,client-to-server,1003,0x0,RU,US,0,,0,,,,,,,,,,,,,,,0,0,0,0".to_string(),
        "1,2026/11/28 16:00:04,001801001,THREAT,spyware,2561,2026/11/28 16:00:04,10.1.1.51,203.0.113.88,0.0.0.0,0.0.0.0,block-c2,corp\\dana,,ssl,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-fwd,2026/11/28 16:00:04,1004,1,55210,443,0,0,0x0,tcp,drop,\"c2.bad.example\",CobaltStrike(99999),any,critical,client-to-server,1004,0x0,US,DE,0,,0,,,,,,,,,,,,,,,0,0,0,0".to_string(),
    ];
    // Duplicate + inject a repeated header row mid-batch
    samples.push("FUTURE_USE,Receive Time,Serial Number,Type,Threat/Content Type,Config Version,Generate Time,Source address,Destination address".to_string());
    samples.push(samples[0].clone());
    samples.push(samples[2].clone());

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&samples, Some("panos_dirty_csv"))
        .await
        .expect("offline forge must succeed on dirty multiplexed PAN-OS CSV");
    assert!(artifact.verification.gate1_compile_ok && artifact.verification.gate2_runtime_ok && artifact.verification.gate3_contract_ok);
    assert!(is_valid_parser_slug(&artifact.parser_name));
}

#[test]
fn fixture5_syslog_cef_leef2_and_stage1_stage3_framing_parity() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    // Verify Stage-1 `compile_framing_only_vrl` executes identically for KV, SyslogPrefix+KV, CEF (`\|`), and LEEF 2.0 (`^` & `|`)
    let kv_prog = compile_vrl_safe(&compile_framing_only_vrl(&FramingSpec {
        envelope: EnvelopeKind::SyslogPrefix,
        format: DetectedFormat::KeyValue,
        regex_templates: Vec::new(),
    }))
    .expect("compile SyslogPrefix+KV framing");
    let kv_line = r#"<131>Nov 28 16:39:56 host1 sf-engine: ALERT | type=TROJAN | path="C:\Users\ewilson\trick.exe" | usr=CORP\ewilson"#;
    let kv_out = execute_vrl_on_sample(&kv_prog, kv_line).expect("exec KV framing");
    assert_eq!(kv_out["type"], "TROJAN");
    assert_eq!(kv_out["path"], r"C:\Users\ewilson\trick.exe");
    assert_eq!(kv_out["usr"], r"CORP\ewilson");
    assert_eq!(kv_out["_syslog_ts"], "Nov 28 16:39:56");

    let cef_prog = compile_vrl_safe(&compile_framing_only_vrl(&FramingSpec {
        envelope: EnvelopeKind::SyslogPrefix,
        format: DetectedFormat::Cef,
        regex_templates: Vec::new(),
    }))
    .expect("compile SyslogPrefix+CEF framing");
    let cef_line = r#"<134>Nov 28 16:40:00 fw01 CEF:0|Acme|Edge\|FW|1.0|100|Blocked\|Traffic|7|src=10.1.1.1 dst=198.51.100.2 dpt=443 act=blocked"#;
    let cef_out = execute_vrl_on_sample(&cef_prog, cef_line).expect("exec CEF framing");
    assert_eq!(cef_out["src"], "10.1.1.1");
    assert_eq!(cef_out["dst"], "198.51.100.2");

    let leef_prog = compile_vrl_safe(&compile_framing_only_vrl(&FramingSpec {
        envelope: EnvelopeKind::SyslogPrefix,
        format: DetectedFormat::Leef,
        regex_templates: Vec::new(),
    }))
    .expect("compile SyslogPrefix+LEEF framing");
    let leef_caret = "<134>Nov 28 16:40:00 gw01 LEEF:2.0|Vendor|Prod|1.0|ALLOW|^|src=10.2.2.2^dst=203.0.113.5^dstPort=8443^usrName=alice";
    let leef_pipe = "<134>Nov 28 16:40:00 gw01 LEEF:2.0|Vendor|Prod|1.0|DENY|||src=10.2.2.3|dst=203.0.113.6|dstPort=22|usrName=bob";
    let out_c = execute_vrl_on_sample(&leef_prog, leef_caret).expect("exec LEEF caret");
    let out_p = execute_vrl_on_sample(&leef_prog, leef_pipe).expect("exec LEEF pipe");
    assert_eq!(out_c["src"], "10.2.2.2");
    assert_eq!(out_c["usrName"], "alice");
    assert_eq!(out_p["src"], "10.2.2.3");
    assert_eq!(out_p["usrName"], "bob");
}

#[tokio::test]
async fn fixture6_dialect4_drift_repair_preserves_v1_goldens_and_field_retention() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let v1_samples = mixed_3dialect_win_av_samples();
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let v1_artifact = engine
        .forge(&v1_samples, Some("sentinelfang_drift"))
        .await
        .expect("forge v1");
    assert!(v1_artifact.verification.passed);

    // Inject a 4th dialect (syslog-wrapped KV with an additional vendor key) into drift repair
    let mut drifted = v1_samples.clone();
    drifted.push(r#"<134>Nov 28 16:45:00 wkst-new-01.corp.local sentinelfang-av[9001]: [HIGH][MALWARE] id=SF-300099 sig="Trojan.NewWave" action=BLOCKED host=wkst-new-01.corp.local ip=10.24.77.1 os="Windows 11 Pro" user="CORP\newuser" file="C:\Temp\drop.exe" sha256=7777777777777777777777777777777777777777777777777777777777777777 proc=cmd.exe pid=9001 c2=198.51.100.77:443 sensor_ver=4.2.1"#.to_string());

    let repair = engine
        .repair_on_drift(&v1_artifact.parser_yaml, &drifted)
        .await
        .expect("repair_on_drift must succeed");
    assert!(
        repair.promotion_allowed,
        "v2 drift repair must allow promotion; regression_errors={:?}, verif_errors={:?}",
        repair.regression_errors,
        repair.artifact.verification.errors
    );
    assert_eq!(repair.golden_passed, repair.golden_total);
    assert!(
        repair.v1_field_retention_ratio >= 0.90,
        "v1 retention ratio {} < 0.90 (dropped: {:?})",
        repair.v1_field_retention_ratio,
        repair.dropped_v1_fields
    );
    assert!(is_valid_parser_slug(&repair.artifact.parser_name));
}

#[tokio::test]
async fn fixture7_multiplexed_nested_sase_json_passes_offline_5_gates() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let samples = vec![
        r#"{"event_kind":"ztna_auth","event_id":"tt-auth-5000","observed_at":"2026-11-28T18:10:00.120Z","severity":"info","outcome":"ALLOW","reason":"","principal":{"email":"alice.chen@acme.io","user_id":"u-1042"},"client":{"ip":"198.51.100.14","geo_city":"New York","geo_country":"US"},"endpoint":{"hostname":"mbp-alice.corp.local","os_name":"macOS 15.2"},"auth":{"protocol":"OIDC","mfa_verified":true,"target_app":"github-enterprise"}}"#.to_string(),
        r#"{"event_kind":"ztna_auth","event_id":"tt-auth-5001","observed_at":"2026-11-28T18:10:06.120Z","severity":"high","outcome":"DENY","reason":"invalid_mfa_challenge","principal":{"email":"admin@acme.io","user_id":"u-0001"},"client":{"ip":"185.220.101.33","geo_city":"","geo_country":""},"endpoint":{"hostname":"","os_name":""},"auth":{"protocol":"Password","mfa_verified":false,"target_app":"okta-admin"}}"#.to_string(),
        r#"{"event_kind":"ztna_auth","event_id":"tt-auth-5002","observed_at":"2026-11-28T18:10:12.120Z","severity":"info","outcome":"ALLOW","reason":"","principal":{"email":"svc-ci@acme.io","user_id":"u-9002"},"client":{"ip":"10.40.2.19","geo_city":"-","geo_country":"-"},"endpoint":{"hostname":"runner-04.prod.internal","os_name":"Ubuntu 24.04 LTS"},"auth":{"protocol":"OAuth2","mfa_verified":false,"target_app":"artifact-registry"}}"#.to_string(),
        r#"{"event_kind":"ztna_auth","event_id":"tt-auth-5003","observed_at":"2026-11-28T18:10:18.120Z","severity":"high","outcome":"DENY","reason":"account_not_found","principal":{"email":"unknown-scanner","user_id":""},"client":{"ip":"178.16.53.92","geo_city":"-","geo_country":"-"},"endpoint":{"hostname":"","os_name":""},"auth":{"protocol":"Password","mfa_verified":false,"target_app":"vpn-gateway"}}"#.to_string(),
        r#"{"event_kind":"edge_http","event_id":"tt-http-7000","observed_at":"2026-11-28T18:10:03.120Z","severity":"info","action":"ALLOW","waf_rule":"-","actor_email":"alice.chen@acme.io","client":{"ip":"198.51.100.14","port":54122},"server":{"hostname":"api.github.com","ip":"140.82.114.6","port":443},"http":{"method":"GET","url":"https://api.github.com/orgs/acme/repos","path":"/orgs/acme/repos","status_code":200,"bytes_out":14820,"bytes_in":612,"user_agent":"Mozilla/5.0 Chrome/131.0","tls_version":"TLSv1.3"}}"#.to_string(),
        r#"{"event_kind":"edge_http","event_id":"tt-http-7001","observed_at":"2026-11-28T18:10:09.120Z","severity":"high","action":"BLOCK","waf_rule":"waf-lfi-path-traversal","actor_email":"elena.novak@acme.io","client":{"ip":"45.141.84.201","port":39111},"server":{"hostname":"files.acme.io","ip":"104.18.22.11","port":443},"http":{"method":"GET","url":"https://files.acme.io/../../etc/passwd","path":"/../../etc/passwd","status_code":403,"bytes_out":210,"bytes_in":310,"user_agent":"curl/8.7.1","tls_version":"TLSv1.2"}}"#.to_string(),
        r#"{"event_kind":"edge_http","event_id":"tt-http-7002","observed_at":"2026-11-28T18:10:15.120Z","severity":"high","action":"BLOCK","waf_rule":"waf-sqli-probe-942100","actor_email":"","client":{"ip":"185.220.101.33","port":41990},"server":{"hostname":"login.acme.io","ip":"104.18.22.10","port":443},"http":{"method":"POST","url":"https://login.acme.io/wp-login.php","path":"/wp-login.php","status_code":403,"bytes_out":290,"bytes_in":480,"user_agent":"sqlmap/1.8","tls_version":"TLSv1.2"}}"#.to_string(),
        r#"{"event_kind":"edge_http","event_id":"tt-http-7003","observed_at":"2026-11-28T18:10:21.120Z","severity":"info","action":"ALLOW","waf_rule":"-","actor_email":"ops-oncall@acme.io","client":{"ip":"198.51.100.205","port":44910},"server":{"hostname":"k8s.prod.acme.internal","ip":"10.40.0.10","port":6443},"http":{"method":"GET","url":"https://k8s.prod.acme.internal/api/v1/namespaces/sec/pods","path":"/api/v1/namespaces/sec/pods","status_code":200,"bytes_out":24110,"bytes_in":410,"user_agent":"kubectl/v1.31.2","tls_version":"TLSv1.3"}}"#.to_string(),
    ];

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&samples, Some("turntable"))
        .await
        .expect("offline forge must succeed on nested multiplexed SASE JSON");

    let v = &artifact.verification;
    assert!(
        v.passed,
        "offline 5-gate must pass on nested SASE JSON! errors={:?}\ncov={:.3}, parsed={}/{}, dist={:?}\nvrl=\n{}",
        v.errors,
        v.entity_coverage_score,
        v.samples_parsed_ok,
        v.samples_tested,
        v.class_uid_distribution,
        artifact.parser_vrl
    );
    assert_eq!(v.samples_parsed_ok, samples.len(), "every auth & http event must parse cleanly");
    assert_eq!(v.class_uid_distribution.get(&3002), Some(&4), "all 4 ztna_auth -> 3002");
    assert_eq!(v.class_uid_distribution.get(&4002), Some(&4), "all 4 edge_http -> 4002");
    assert!(
        v.entity_coverage_score >= 0.70,
        "expected >= 0.70 coverage on nested JSON, got {:.3}",
        v.entity_coverage_score
    );
    assert!(
        !v.errors.iter().any(|e| e.code == "SEM006_SILENT_NULL"),
        "client.port must never bind to dst_endpoint.port"
    );

    // Verify client.ip/port -> src_endpoint and server.ip/port/hostname -> dst_endpoint
    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile generated VRL");
    let http_out = execute_vrl_on_sample(&compiled, &samples[5]).expect("exec http sample");
    assert_eq!(http_out["src_endpoint"]["ip"], "45.141.84.201");
    assert_eq!(http_out["src_endpoint"]["port"], 39111);
    assert_eq!(http_out["dst_endpoint"]["ip"], "104.18.22.11");
    assert_eq!(http_out["dst_endpoint"]["port"], 443);
    assert_eq!(http_out["dst_endpoint"]["hostname"], "files.acme.io");
    assert_eq!(http_out["actor"]["user"]["email_addr"], "elena.novak@acme.io");

    let auth_out = execute_vrl_on_sample(&compiled, &samples[0]).expect("exec auth sample");
    assert_eq!(auth_out["class_uid"], 3002);
    assert_eq!(auth_out["src_endpoint"]["ip"], "198.51.100.14");
    assert_eq!(auth_out["user"]["email_addr"], "alice.chen@acme.io");
    assert_eq!(auth_out["is_mfa"], true);
}

#[tokio::test]
async fn fixture8_classic_multiline_wineventlog_section_kv_passes_offline_5_gates() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let base = vec![
        "11/28/2026 02:54:32 PM\n\
LogName=Security\n\
EventCode=4624\n\
EventType=0\n\
ComputerName=dc01.corp.local\n\
SourceName=Microsoft Windows security auditing.\n\
Type=Information\n\
RecordNumber=881265691\n\
Keywords=Audit Success\n\
TaskCategory=Logon\n\
OpCode=Info\n\
Message=An account was successfully logged on.\n\
\n\
Subject:\n\
\tSecurity ID:\t\tNULL SID\n\
\tAccount Name:\t\t-\n\
\tAccount Domain:\t\t-\n\
\tLogon ID:\t\t0x0\n\
\n\
Logon Type:\t\t3\n\
\n\
Impersonation Level:\tImpersonation\n\
\n\
New Logon:\n\
\tSecurity ID:\t\tCORP\\john.doe\n\
\tAccount Name:\t\tjohn.doe\n\
\tAccount Domain:\t\tCORP\n\
\tLogon ID:\t\t0x135F601B51\n\
\tLogon GUID:\t\t{12C0DD76-F92B-07E1-88A5-914C43F7D3D5}\n\
\n\
Process Information:\n\
\tProcess ID:\t\t0x0\n\
\tProcess Name:\t\t-\n\
\n\
Network Information:\n\
\tWorkstation Name:\tWKST-FIN-01\n\
\tSource Network Address:\t10.24.1.50\n\
\tSource Port:\t\t51234\n\
\n\
Detailed Authentication Information:\n\
\tLogon Process:\t\tNtLmSsp\n\
\tAuthentication Package:\tNTLM\n\
\tKey Length:\t\t128"
            .to_string(),
        "11/28/2026 02:55:10 PM\n\
LogName=Security\n\
EventCode=4625\n\
EventType=0\n\
ComputerName=dc01.corp.local\n\
SourceName=Microsoft Windows security auditing.\n\
Type=Information\n\
RecordNumber=881265702\n\
Keywords=Audit Failure\n\
TaskCategory=Logon\n\
OpCode=Info\n\
Message=An account failed to log on.\n\
\n\
Subject:\n\
\tSecurity ID:\t\tCORP\\DC01$\n\
\tAccount Name:\t\tDC01$\n\
\tAccount Domain:\t\tCORP\n\
\tLogon ID:\t\t0x3e7\n\
\n\
Logon Type:\t\t3\n\
\n\
Account For Which Logon Failed:\n\
\tSecurity ID:\t\tNULL SID\n\
\tAccount Name:\t\tadministrator\n\
\tAccount Domain:\t\tCORP\n\
\n\
Failure Information:\n\
\tFailure Reason:\t\tUnknown user name or bad password.\n\
\tStatus:\t\t\t0xC000006D\n\
\tSub Status:\t\t0xC000006A\n\
\n\
Network Information:\n\
\tWorkstation Name:\tKALI-ATK\n\
\tSource Network Address:\t185.220.101.33\n\
\tSource Port:\t\t49812\n\
\n\
Detailed Authentication Information:\n\
\tLogon Process:\t\tNtLmSsp\n\
\tAuthentication Package:\tNTLM"
            .to_string(),
        "11/28/2026 02:56:04 PM\n\
LogName=Security\n\
EventCode=4688\n\
EventType=0\n\
ComputerName=wkst-fin-01.corp.local\n\
SourceName=Microsoft Windows security auditing.\n\
Type=Information\n\
RecordNumber=60854906\n\
Keywords=Audit Success\n\
TaskCategory=Process Creation\n\
OpCode=Info\n\
Message=A new process has been created.\n\
\n\
Subject:\n\
\tSecurity ID:\t\tCORP\\john.doe\n\
\tAccount Name:\t\tjohn.doe\n\
\tAccount Domain:\t\tCORP\n\
\tLogon ID:\t\t0x3e7\n\
\n\
Process Information:\n\
\tNew Process ID:\t\t0x808\n\
\tNew Process Name:\tC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n\
\tToken Elevation Type:\tTokenElevationTypeLimited (3)\n\
\tCreator Process ID:\t0x45c\n\
\tCreator Process Name:\tC:\\Windows\\System32\\cmd.exe\n\
\tProcess Command Line:\tpowershell.exe -nop -w hidden -enc SQBFAFgA"
            .to_string(),
        "11/28/2026 02:57:18 PM\n\
LogName=Security\n\
EventCode=4688\n\
EventType=0\n\
ComputerName=srv-app-02.corp.local\n\
SourceName=Microsoft Windows security auditing.\n\
Type=Information\n\
RecordNumber=60854912\n\
Keywords=Audit Success\n\
TaskCategory=Process Creation\n\
OpCode=Info\n\
Message=A new process has been created.\n\
\n\
Subject:\n\
\tSecurity ID:\t\tNT AUTHORITY\\SYSTEM\n\
\tAccount Name:\t\tSRV-APP-02$\n\
\tAccount Domain:\t\tCORP\n\
\tLogon ID:\t\t0x3e7\n\
\n\
Process Information:\n\
\tNew Process ID:\t\t0x1a20\n\
\tNew Process Name:\tC:\\Windows\\System32\\net1.exe\n\
\tToken Elevation Type:\tTokenElevationTypeDefault (1)\n\
\tCreator Process ID:\t0x910\n\
\tCreator Process Name:\tC:\\Windows\\System32\\services.exe\n\
\tProcess Command Line:\tnet1.exe user backdoor P@ssw0rd! /add"
            .to_string(),
    ];
    let mut samples = base.clone();
    samples.extend(base);

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&samples, Some("wineventlog_classic_text"))
        .await
        .expect("offline forge must succeed on classic multi-line WinEventLog text");

    let v = &artifact.verification;
    assert!(
        v.passed,
        "offline 5-gate must pass on classic WinEventLog text! errors={:?}\ncov={:.3}, parsed={}/{}, dist={:?}\nvrl=\n{}",
        v.errors,
        v.entity_coverage_score,
        v.samples_parsed_ok,
        v.samples_tested,
        v.class_uid_distribution,
        artifact.parser_vrl
    );
    assert_eq!(
        v.samples_parsed_ok,
        8,
        "expected 8/8 parsed on O365 UAL; dist={:?}, disc={:?}, branches={:?}",
        v.class_uid_distribution,
        artifact.ir.router.discriminator_path,
        artifact
            .ir
            .router
            .branches
            .iter()
            .map(|b| (&b.name, &b.match_values, b.class_uid))
            .collect::<Vec<_>>()
    );
    assert_eq!(v.class_uid_distribution.get(&3002), Some(&4));
    assert_eq!(v.class_uid_distribution.get(&1007), Some(&4));
    assert!(v.class_uid_distribution.get(&0).is_none());

    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile SectionKv VRL");
    let logon_ok = execute_vrl_on_sample(&compiled, &samples[0]).expect("exec 4624");
    assert_eq!(logon_ok["class_uid"], 3002);
    assert_eq!(logon_ok["user"]["name"], "john.doe");
    assert_eq!(logon_ok["src_endpoint"]["ip"], "10.24.1.50");
    assert_eq!(logon_ok["src_endpoint"]["port"], 51234);
    assert_eq!(logon_ok["status_id"], 1);
    assert!(logon_ok["time"].as_i64().is_some_and(|t| t > 1_700_000_000_000));

    let logon_fail = execute_vrl_on_sample(&compiled, &samples[1]).expect("exec 4625");
    assert_eq!(logon_fail["class_uid"], 3002);
    assert_eq!(logon_fail["user"]["name"], "administrator");
    assert_eq!(logon_fail["actor"]["user"]["name"], "DC01$");
    assert_eq!(logon_fail["status_id"], 2);

    let proc_ev = execute_vrl_on_sample(&compiled, &samples[2]).expect("exec 4688");
    assert_eq!(proc_ev["class_uid"], 1007);
    assert_eq!(proc_ev["process"]["pid"], 0x808);
    assert_eq!(proc_ev["process"]["parent_process"]["pid"], 0x45c);
    assert_eq!(proc_ev["process"]["name"], "powershell.exe");
    assert_eq!(proc_ev["process"]["parent_process"]["name"], "cmd.exe");
    assert_eq!(proc_ev["actor"]["user"]["name"], "john.doe");
}

#[tokio::test]
async fn fixture9_proofpoint_pod_deep_email_json_passes_offline_5_gates() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let base = vec![
        r#"{"guid":"aOH73jx-Jt3cX8BzsgT0mtadA3boGiIG","ts":"2026-11-28T10:15:32.124586-0500","connection":{"protocol":"smtp:smtp","ip":"40.107.215.72","host":"mail-sgaapc01on2072.outbound.protection.outlook.com","sid":"3j6jew035h","resolveStatus":"ok","helo":"apc01-sg2.outbound.protection.outlook.com","country":"us","tls":{"inbound":{"version":"TLSv1.2","cipher":"ECDHE-RSA-AES256-GCM-SHA384","cipherBits":256}}},"envelope":{"from":"billing@vendor-evil.example","rcpts":["cfo@acme.io"]},"msg":{"sizeBytes":48210,"header":{"from":["Billing <billing@vendor-evil.example>"],"to":["cfo@acme.io"],"subject":["URGENT: Overdue Wire Invoice #98234"],"message_id":["<20261128101530.98234@vendor-evil.example>"]},"normalizedHeader":{"from":"billing@vendor-evil.example","to":"cfo@acme.io","subject":"URGENT: Overdue Wire Invoice #98234","message_id":"<20261128101530.98234@vendor-evil.example>"}},"msgParts":[{"structureId":"1","labeledMime":"text/plain","detectedExt":"txt","sizeDecodedBytes":412,"md5":"d41d8cd98f00b204e9800998ecf8427e","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"structureId":"2","labeledMime":"application/pdf","labeledName":"Invoice_98234.pdf","detectedExt":"pdf","sizeDecodedBytes":34120,"md5":"5d41402abc4b2a76b9719d911017c592","sha256":"cf23df2207d99a74fbe169e3eba035e633b65d9471040e82f0eb3e1b88ba828b","urls":[{"url":"http://evil-track.example/login","domain":"evil-track.example"}]}],"filter":{"disposition":"quarantine","qid":"27PNO8ta032355","routes":["Inbound_Default"],"modules":{"spam":{"disposition":"spam","score":85},"phish":{"disposition":"phish","triggeredRule":"CredentialHarvesting_Gen","score":95},"spf":{"result":"fail","domain":"vendor-evil.example"},"dkimv":{"result":"none","domain":""},"dmarc":{"filterdResult":"reject"}},"quarantine":{"folder":"Phish","module":"phish","rule":"CredentialHarvesting_Gen"}},"pps":{"cid":"acme_hosted","agent":"m0169160.ppops.net"}}"#.to_string(),
        r#"{"guid":"bPI84ky-Ku4dY9CatgU1nubeB4cpHjJH","ts":"2026-11-28T10:18:11.004210-0500","connection":{"protocol":"smtp:smtp","ip":"198.51.100.45","host":"mail-relay.partner.example","sid":"3j6jew099k","resolveStatus":"ok","helo":"mail-relay.partner.example","country":"gb","tls":{"inbound":{"version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384","cipherBits":256}}},"envelope":{"from":"alice@partner.example","rcpts":["bob@acme.io","carol@acme.io"]},"msg":{"sizeBytes":4820,"header":{"from":["alice@partner.example"],"to":["bob@acme.io","carol@acme.io"],"subject":["Q4 Contract Redlines"],"message_id":["<20261128101810.redline@partner.example>"]},"normalizedHeader":{"from":"alice@partner.example","to":"bob@acme.io","subject":"Q4 Contract Redlines","message_id":"<20261128101810.redline@partner.example>"}},"msgParts":[{"structureId":"1","labeledMime":"text/html","detectedExt":"html","sizeDecodedBytes":1200,"md5":"098f6bcd4621d373cade4e832627b4f6","sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}],"filter":{"disposition":"continue","qid":"27PNO8ta032401","routes":["Inbound_Default"],"modules":{"spam":{"disposition":"notspam","score":0},"spf":{"result":"pass","domain":"partner.example"},"dkimv":{"result":"pass","domain":"partner.example"},"dmarc":{"filterdResult":"pass"}},"quarantine":{"folder":"","module":"","rule":""}},"pps":{"cid":"acme_hosted","agent":"m0169160.ppops.net"}}"#.to_string(),
        r#"{"guid":"cQJ95lz-Lv5eZ0DbuhV2ovcfC5dqIkKI","ts":"2026-11-28T10:21:05.881000-0500","connection":{"protocol":"smtp:smtp","ip":"185.220.101.33","host":"unknown","sid":"3j6jew142m","resolveStatus":"nxdomain","helo":"mailer.ru-spam.example","country":"de","tls":{"inbound":{"version":"TLSv1.2","cipher":"ECDHE-RSA-AES128-GCM-SHA256","cipherBits":128}}},"envelope":{"from":"hr-payroll@spoofed.example","rcpts":["payroll@acme.io"]},"msg":{"sizeBytes":128900,"header":{"from":["HR <hr-payroll@spoofed.example>"],"to":["payroll@acme.io"],"subject":["Direct Deposit Update Required"],"message_id":["<20261128102104.dd@spoofed.example>"]},"normalizedHeader":{"from":"hr-payroll@spoofed.example","to":"payroll@acme.io","subject":"Direct Deposit Update Required","message_id":"<20261128102104.dd@spoofed.example>"}},"msgParts":[{"structureId":"1","labeledMime":"application/zip","labeledName":"bonus_2026.zip","detectedExt":"zip","sizeDecodedBytes":115000,"md5":"5eb63bbbe01eeed093cb22bb8f5acdc3","sha256":"b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"}],"filter":{"disposition":"discard","qid":"27PNO8ta032488","routes":["Inbound_Malware"],"modules":{"av":{"disposition":"infected","virus":"Trojan.Downloader.DocDrop"},"spf":{"result":"softfail","domain":"spoofed.example"},"dmarc":{"filterdResult":"reject"}},"quarantine":{"folder":"Malware","module":"av","rule":"virus_discard"}},"pps":{"cid":"acme_hosted","agent":"m0169161.ppops.net"}}"#.to_string(),
    ];
    let mut samples = base.clone();
    samples.extend(base);

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&samples, Some("proofpoint_pod_email"))
        .await
        .expect("offline forge must succeed on Proofpoint PoD email JSON");

    let v = &artifact.verification;
    assert!(
        v.passed,
        "offline 5-gate must pass on Proofpoint PoD email JSON! errors={:?}\ncov={:.3}, parsed={}/{}, dist={:?}\nvrl=\n{}",
        v.errors,
        v.entity_coverage_score,
        v.samples_parsed_ok,
        v.samples_tested,
        v.class_uid_distribution,
        artifact.parser_vrl
    );
    assert_eq!(v.samples_parsed_ok, 6);
    assert_eq!(v.class_uid_distribution.get(&4009), Some(&6));
    assert!(
        v.entity_coverage_score >= 0.70,
        "expected >= 0.70 coverage on Proofpoint PoD 4009, got {:.3}",
        v.entity_coverage_score
    );

    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile 4009 VRL");
    let out = execute_vrl_on_sample(&compiled, &samples[0]).expect("exec pod sample 0");
    assert_eq!(out["class_uid"], 4009);
    assert_eq!(out["email"]["from"], "billing@vendor-evil.example");
    assert_eq!(out["email"]["subject"], "URGENT: Overdue Wire Invoice #98234");
    assert_eq!(out["email_auth"]["spf"], "fail");
    assert_eq!(out["email_auth"]["dmarc"], "reject");
    assert_eq!(out["src_endpoint"]["ip"], "40.107.215.72");
    assert_eq!(out["smtp_hello"], "apc01-sg2.outbound.protection.outlook.com");
    assert!(out["email"]["files"].as_array().is_some_and(|a| !a.is_empty()));
    assert!(out["email"]["urls"].as_array().is_some_and(|a| !a.is_empty()));
    assert!(out["time"].as_i64().is_some_and(|t| t > 1_700_000_000_000));
}

#[tokio::test]
async fn fixture10_proofpoint_dlp_itm_nested_finding_passes_offline_5_gates() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let base = vec![
        r#"{"header":{"eventId":"18f9b4c0-7e12-4a3b-91d4-8c8f5e2a1b9c","timestamp":"2026-11-28T14:32:10.123Z","tenantId":"pp-corp-9921","product":"Proofpoint Enterprise DLP","version":"v2"},"actor":{"userId":"jdoe@acme.io","username":"jdoe","domain":"CORP","endpointIp":"10.24.10.45","hostname":"CORP-LAPTOP-042"},"activity":{"action":"FILE_COPY","category":"Data Exfiltration","trigger":"it:fs:file:copy","detector":{"detectorId":"det_dlp_usb_01","detectorName":"USB File Exfiltration Detector","detectorType":"Endpoint DLP"},"policy":{"policyId":"pol_98231","policyName":"Block Sensitive Data to Removable Media","enforcementAction":"BLOCK","matchedRule":"PCI-DSS and PII Protection"}},"file":{"fileName":"Q4_Financial_Records_2026.xlsx","filePath":"C:\\Users\\jdoe\\Documents\\Finance\\Q4_Financial_Records_2026.xlsx","fileSize":2048576,"fileExtension":"xlsx","fileHash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","classification":{"labels":["Confidential","PCI-DSS"],"source":"MIP"},"destination":{"type":"Removable Media","deviceName":"Kingston DataTraveler 3.0","driveLetter":"E:\\"}},"signals":[{"kind":"it:signal:dlp","severity":"High","confidence":"Confirmed"}]}"#.to_string(),
        r#"{"header":{"eventId":"29a0c5d1-8f23-4b4c-82e5-9d906f3b2c0d","timestamp":"2026-11-28T14:35:44.456Z","tenantId":"pp-corp-9921","product":"Proofpoint Enterprise DLP","version":"v2"},"actor":{"userId":"mchen@acme.io","username":"mchen","domain":"CORP","endpointIp":"10.24.12.88","hostname":"MBP-MCHEN-019"},"activity":{"action":"CLOUD_UPLOAD","category":"Data Exfiltration","trigger":"it:web:file:upload","detector":{"detectorId":"det_dlp_web_04","detectorName":"Personal Cloud Upload Detector","detectorType":"Cloud DLP"},"policy":{"policyId":"pol_98245","policyName":"Prevent Source Code Upload to Unmanaged Cloud","enforcementAction":"ALERT","matchedRule":"Proprietary_Source_Code"}},"file":{"fileName":"core_crypto_keys.tar.gz","filePath":"/Users/mchen/src/core_crypto_keys.tar.gz","fileSize":512000,"fileExtension":"gz","fileHash":"cf23df2207d99a74fbe169e3eba035e633b65d9471040e82f0eb3e1b88ba828b","classification":{"labels":["Restricted","IP"],"source":"Proofpoint Classifier"},"destination":{"type":"Cloud Storage","url":"https://drive.google.com/upload","domain":"drive.google.com"}},"signals":[{"kind":"it:signal:dlp","severity":"Critical","confidence":"Confirmed"}]}"#.to_string(),
        r#"{"header":{"eventId":"3ab1d6e2-9034-4c5d-93f6-ae01704c3d1e","timestamp":"2026-11-28T14:39:12.789Z","tenantId":"pp-corp-9921","product":"Proofpoint Enterprise DLP","version":"v2"},"actor":{"userId":"ewilson@acme.io","username":"ewilson","domain":"CORP","endpointIp":"10.24.18.101","hostname":"WKST-FIN-055"},"activity":{"action":"EMAIL_SEND","category":"Policy Violation","trigger":"it:email:send","detector":{"detectorId":"det_dlp_mail_02","detectorName":"SSN External Email Detector","detectorType":"Email DLP"},"policy":{"policyId":"pol_98210","policyName":"Block Unencrypted PII External Email","enforcementAction":"QUARANTINE","matchedRule":"US_SSN_Count_GT_5"}},"file":{"fileName":"employee_w2_export.csv","filePath":"C:\\Users\\ewilson\\Downloads\\employee_w2_export.csv","fileSize":194560,"fileExtension":"csv","fileHash":"b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9","classification":{"labels":["PII","HR-Confidential"],"source":"MIP"},"destination":{"type":"External Email","recipient":"personal@gmail.com"}},"signals":[{"kind":"it:signal:dlp","severity":"High","confidence":"Confirmed"}]}"#.to_string(),
    ];
    let mut samples = base.clone();
    samples.extend(base);

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&samples, Some("proofpoint_dlp_itm"))
        .await
        .expect("offline forge must succeed on Proofpoint DLP/ITM JSON");

    let v = &artifact.verification;
    assert!(
        v.passed,
        "offline 5-gate must pass on Proofpoint DLP/ITM JSON! errors={:?}\ncov={:.3}, parsed={}/{}, dist={:?}\nvrl=\n{}",
        v.errors,
        v.entity_coverage_score,
        v.samples_parsed_ok,
        v.samples_tested,
        v.class_uid_distribution,
        artifact.parser_vrl
    );
    assert_eq!(v.samples_parsed_ok, 6);
    assert_eq!(v.class_uid_distribution.get(&2004), Some(&6));
    assert!(
        v.entity_coverage_score >= 0.70,
        "expected >= 0.70 coverage on Proofpoint DLP 2004, got {:.3}",
        v.entity_coverage_score
    );

    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile 2004 VRL");
    let out = execute_vrl_on_sample(&compiled, &samples[0]).expect("exec dlp sample 0");
    assert_eq!(out["class_uid"], 2004);
    assert_eq!(out["policy"]["name"], "Block Sensitive Data to Removable Media");
    assert_eq!(out["device"]["hostname"], "CORP-LAPTOP-042");
    assert_eq!(out["device"]["ip"], "10.24.10.45");
    assert!(out["disposition_id"].as_i64().is_some_and(|d| d > 0));
    assert_eq!(out["evidences"][0]["actor"]["user"]["name"], "jdoe");
    assert_eq!(out["evidences"][0]["actor"]["user"]["email_addr"], "jdoe@acme.io");
    assert_eq!(out["evidences"][0]["file"]["name"], "Q4_Financial_Records_2026.xlsx");
}

#[tokio::test]
async fn fixture11_o365_ual_multiplexed_kv_arrays_passes_offline_5_gates() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let base = vec![
        r#"{"CreationTime":"2026-11-28T14:32:10Z","Id":"11aa22bb-cc33-dd44-ee55-ff6677889900","Operation":"Set-Mailbox","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":1,"ResultStatus":"Success","UserKey":"admin@contoso.com","UserType":0,"Version":1,"Workload":"Exchange","ObjectId":"contoso.com/Users/cfo","UserId":"admin@contoso.com","ClientIP":"203.0.113.50:54321","Parameters":[{"Name":"ForwardingSmtpAddress","Value":"smtp:exfil@attacker.example"},{"Name":"DeliverToMailboxAndForward","Value":"True"}],"DeviceProperties":[{"Name":"OS","Value":"Windows11"},{"Name":"BrowserType","Value":"Chrome"}],"ExtendedProperties":[{"Name":"AppId","Value":"edef2345-6789-abcd-ef01-23456789abcd"},{"Name":"IsAdminSession","Value":"True"}]}"#.to_string(),
        r#"{"CreationTime":"2026-11-28T14:35:01Z","Id":"c9281a4b-8e3f-4211-9a72-68b329f109bc","Operation":"Update user.","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":8,"ResultStatus":"Success","UserKey":"100300008A1A2B3C","UserType":0,"Version":1,"Workload":"AzureActiveDirectory","ClientIP":"198.51.100.14","ObjectId":"target-user@contoso.com","UserId":"secadmin@contoso.com","Actor":[{"ID":"secadmin@contoso.com","Type":5},{"ID":"100300008A1A2B3C","Type":3}],"ActorIpAddress":"198.51.100.14","Target":[{"ID":"target-user@contoso.com","Type":5}],"ModifiedProperties":[{"Name":"StrongAuthenticationMethod","NewValue":"[{\"MethodType\":6,\"Default\":true}]","OldValue":"[]"},{"Name":"UserPrincipalName","NewValue":"target-user@contoso.com","OldValue":"target-user@contoso.com"}],"ExtendedProperties":[{"Name":"ClientAppId","Value":"11111111-2222-3333-4444-555555555555"}]}"#.to_string(),
        r#"{"CreationTime":"2026-11-28T14:37:44Z","Id":"d1029384-7a6b-4c5d-8e9f-0123456789ab","Operation":"UserLoggedIn","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":15,"ResultStatus":"Success","UserKey":"10032000AA11BB22","UserType":0,"Version":1,"Workload":"AzureActiveDirectory","ClientIP":"185.220.101.33","ObjectId":"00000003-0000-0ff1-ce00-000000000000","UserId":"alice@contoso.com","Actor":[{"ID":"alice@contoso.com","Type":5}],"ActorIpAddress":"185.220.101.33","DeviceProperties":[{"Name":"OS","Value":"Linux"},{"Name":"BrowserType","Value":"PythonRequests"}],"ExtendedProperties":[{"Name":"UserAgent","Value":"python-requests/2.32.3"},{"Name":"RequestType","Value":"OAuth2:Token"},{"Name":"ResultStatusDetail","Value":"Success"}]}"#.to_string(),
        r#"{"CreationTime":"2026-11-28T14:40:22Z","Id":"e4455667-8899-40aa-bbcc-ddeeff001122","Operation":"FileDownloaded","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":6,"ResultStatus":"Succeeded","UserKey":"i:0#.f|membership|bob@contoso.com","UserType":0,"Version":1,"Workload":"SharePoint","ClientIP":"192.0.2.77","ObjectId":"https://contoso.sharepoint.com/sites/Finance/Shared Documents/M&A_Targets.xlsx","UserId":"bob@contoso.com","SiteUrl":"https://contoso.sharepoint.com/sites/Finance/","SourceFileName":"M&A_Targets.xlsx","SourceFileExtension":"xlsx","UserAgent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"}"#.to_string(),
    ];
    let mut samples = base.clone();
    samples.extend(base);

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&samples, Some("o365_ual_nested"))
        .await
        .expect("offline forge must succeed on multiplexed O365 UAL JSON");

    let v = &artifact.verification;
    assert!(
        v.passed,
        "offline 5-gate must pass on O365 UAL JSON! errors={:?}\ncov={:.3}, parsed={}/{}, dist={:?}\nvrl=\n{}",
        v.errors,
        v.entity_coverage_score,
        v.samples_parsed_ok,
        v.samples_tested,
        v.class_uid_distribution,
        artifact.parser_vrl
    );
    assert_eq!(
        v.samples_parsed_ok,
        8,
        "expected 8/8 parsed on O365 UAL; dist={:?}, disc={:?}, branches={:?}",
        v.class_uid_distribution,
        artifact.ir.router.discriminator_path,
        artifact
            .ir
            .router
            .branches
            .iter()
            .map(|b| (&b.name, &b.match_values, b.class_uid))
            .collect::<Vec<_>>()
    );
    assert_eq!(v.class_uid_distribution.get(&4009), Some(&2), "Exchange Set-Mailbox -> 4009");
    assert_eq!(v.class_uid_distribution.get(&3002), Some(&2), "AzureAD UserLoggedIn -> 3002");
    assert_eq!(v.class_uid_distribution.get(&6003), Some(&4), "AzureAD Update user + SharePoint FileDownloaded -> 6003");
    assert!(v.class_uid_distribution.get(&0).is_none());
    assert!(v.class_uid_distribution.get(&4001).is_none());
    assert!(v.class_uid_distribution.get(&4002).is_none());

    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile O365 UAL VRL");
    let exch = execute_vrl_on_sample(&compiled, &samples[0]).expect("exec Exchange");
    assert_eq!(exch["class_uid"], 4009);
    assert_eq!(exch["src_endpoint"]["ip"], "203.0.113.50");
    assert_eq!(exch["src_endpoint"]["port"], 54321);

    let logon = execute_vrl_on_sample(&compiled, &samples[2]).expect("exec AzureAD logon");
    assert_eq!(logon["class_uid"], 3002);
    assert_eq!(logon["user"]["email_addr"], "alice@contoso.com");
    assert_eq!(logon["http_request"]["user_agent"], "python-requests/2.32.3");
}

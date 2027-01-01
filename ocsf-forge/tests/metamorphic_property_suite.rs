// SPDX-License-Identifier: AGPL-3.0-or-later

//! Metamorphic & Property-Based Regression Suite for `ocsf-forge`.
//!
//! Targets the systemic blind spots uncovered during live unseen-vendor testing:
//! 1. Nested single-element array wrapping (`metadata[0].request[0].headers[0]`) — asserts
//!    linear `O(F)` field discovery (no `2^d` path explosion) and preserved MI clustering.
//! 2. Long spaceless discriminator identifiers (37–54 chars, e.g. osquery packs) — asserts
//!    `is_prose` does not suppress valid discriminators.
//! 3. Non-GCP SaaS distractor injection (`project.id`, `config.id`, `actor.type`, `workplace.id`)
//!    across real corpus feeds — asserts semantic invariants (`cloud.provider != "GCP"|"Unknown"`,
//!    `api.operation != "user"`, `metadata.original_event_uid != "cfg_*"`, `metadata.event_code != "user"`).
//! 4. Top-level `"source"` stream discriminator + lowercase `"https"` protocol — asserts
//!    `"source"` is allowed when high-MI and `"https"` never triggers DNS `4003` false positives.
//! 5. API `6003` CRUD verb inference across naming conventions (dotted, CamelCase, hyphenated,
//!    and compound false friends like `access_token.revoked` / `read_replica.created`) — asserts
//!    accurate `1/2/3/4` activities with zero `SEM004` and zero `FAB-001`.
//! 6. Polymorphic sharding threshold invariants (`> 4` clusters bounded to `<= 3` per shard).
//! 7. Alphabetical `BTreeMap` adversarial key ordering (`a_actor.type`, `a_config.id`) — asserts
//!    top-level event keys always beat nested entity sub-fields.
//! 8. LLM-style `ActivityRule::Constant` on a multi-operation API `6003` branch (blind gauntlet
//!    `01_doppler_audit`, `SEM004`) — asserts the profile-aware IR post-normalization maps the
//!    same CRUD activities whatever the operation key is named and however samples are ordered.

use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::deterministic_synth::synthesize_ir_deterministic;
use ocsf_forge::profiler::profile_samples;
use ocsf_forge::verifier::{compile_vrl_safe, execute_vrl_on_sample, verify_parser};
use ocsf_forge::vrl_compiler::compile_ir_to_vrl;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

fn load_corpus_samples(file_name: &str) -> Vec<String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("benchmarks")
        .join("corpus")
        .join(file_name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read corpus fixture {}: {e}", path.display()));
    let doc: Value = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()));
    doc["samples"]
        .as_array()
        .expect("corpus fixture must have samples array")
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

fn run_vrl_all(vrl: &str, samples: &[String]) -> Vec<Value> {
    let compiled = compile_vrl_safe(vrl).expect("VRL must compile cleanly");
    samples
        .iter()
        .map(|s| execute_vrl_on_sample(&compiled, s).expect("VRL execution must succeed"))
        .collect()
}

fn wrap_in_nested_single_elem_arrays(raw: &str, depth: usize) -> String {
    let parsed: Value = serde_json::from_str(raw).expect("valid JSON sample");
    let ts = parsed
        .get("timestamp")
        .cloned()
        .unwrap_or_else(|| json!("2026-11-30T21:50:24.914Z"));
    let mut inner = parsed;
    for lvl in (0..depth).rev() {
        let mut obj = Map::new();
        obj.insert(format!("lvl_{lvl}"), Value::Array(vec![inner]));
        inner = Value::Object(obj);
    }
    json!({
        "timestamp": ts,
        "metadata": [inner]
    })
    .to_string()
}

#[test]
fn prop_nested_single_element_array_no_path_explosion_and_mi_preserved() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    // 1) Metamorphic array-nesting invariance on real corpus feeds (d = 1, 2, 3)
    for (fixture, hint) in [
        ("102_panther_wiz_audit.json", "wiz_wrapped"),
        ("103_panther_openai_audit.json", "openai_wrapped"),
    ] {
        let base_samples = load_corpus_samples(fixture);
        assert!(base_samples.len() >= 4, "{fixture} must have >= 4 samples");
        let base_profile = profile_samples(&base_samples);
        let base_fields: usize = base_profile
            .sub_clusters
            .iter()
            .map(|c| c.fields.len())
            .max()
            .unwrap_or(0);

        for depth in [1usize, 2, 3] {
            let wrapped: Vec<String> = base_samples
                .iter()
                .map(|s| wrap_in_nested_single_elem_arrays(s, depth))
                .collect();
            let prof = profile_samples(&wrapped);
            let max_fields: usize = prof
                .sub_clusters
                .iter()
                .map(|c| c.fields.len())
                .max()
                .unwrap_or(0);
            // If path expansion is exponential (2^d), depth=3 yields ~8x base_fields.
            // Linear discovery stays strictly within base_fields + small wrapper overhead.
            let upper_bound = base_fields + 12;
            assert!(
                max_fields <= upper_bound,
                "{fixture} at array depth {depth} exploded fields from {base_fields} to {max_fields} (limit {upper_bound})"
            );

            let ir = synthesize_ir_deterministic(&prof, Some(hint), None, &[])
                .expect("synth wrapped feed");
            let vrl = compile_ir_to_vrl(&ir).expect("compile wrapped feed");
            let rep = verify_parser(&prof, &ir, &vrl, &wrapped);
            assert!(
                rep.passed,
                "{fixture} at depth {depth} failed 5 Gates: {:?}",
                rep.errors
            );
        }
    }

    // 2) Polymorphic 3-stream triple-nested single-element array feed (Logflare/Supabase shape)
    let poly_samples = vec![
        json!({"id":"e1","timestamp":"2026-11-30T20:00:01Z","source":"edge_logs","metadata":[{"request":[{"method":"GET","path":"/rest/v1/items","protocol":"https","headers":[{"cf_connecting_ip":"203.0.113.10","user_agent":"curl/8.7"}]}],"response":[{"status_code":200}]}]}).to_string(),
        json!({"id":"e2","timestamp":"2026-11-30T20:00:02Z","source":"edge_logs","metadata":[{"request":[{"method":"POST","path":"/rest/v1/items","protocol":"https","headers":[{"cf_connecting_ip":"203.0.113.11","user_agent":"curl/8.7"}]}],"response":[{"status_code":201}]}]}).to_string(),
        json!({"id":"a1","timestamp":"2026-11-30T20:00:03Z","source":"auth_logs","metadata":[{"auth_event":[{"action":"login","actor_username":"alice@example.com","actor_id":"usr_1","traits":{"provider":"email"}}],"remote_addr":"198.51.100.5:51234"}]}).to_string(),
        json!({"id":"a2","timestamp":"2026-11-30T20:00:04Z","source":"auth_logs","metadata":[{"auth_event":[{"action":"logout","actor_username":"bob@example.com","actor_id":"usr_2","traits":{"provider":"sso"}}],"remote_addr":"198.51.100.6:51235"}]}).to_string(),
        json!({"id":"p1","timestamp":"2026-11-30T20:00:05Z","source":"postgres_logs","metadata":[{"parsed":[{"user_name":"authenticator","database_name":"postgres","command_tag":"SELECT","error_severity":"LOG","session_id":"sess_1"}]}]}).to_string(),
        json!({"id":"p2","timestamp":"2026-11-30T20:00:06Z","source":"postgres_logs","metadata":[{"parsed":[{"user_name":"postgres","database_name":"postgres","command_tag":"ALTER ROLE","error_severity":"LOG","session_id":"sess_2"}]}]}).to_string(),
    ];
    let prof = profile_samples(&poly_samples);
    assert_eq!(
        prof.discriminator_path,
        Some(vec!["source".to_string()]),
        "MI must select top-level `source` across nested single-element arrays"
    );
    assert_eq!(prof.sub_clusters.len(), 3, "must recover all 3 stream clusters");
    for cluster in &prof.sub_clusters {
        assert!(
            cluster.fields.len() < 40,
            "cluster {} had {} fields — array path explosion detected",
            cluster.cluster_id,
            cluster.fields.len()
        );
    }
    let ir = synthesize_ir_deterministic(&prof, Some("supa_prop"), None, &[])
        .expect("synth polymorphic nested-array feed");
    let vrl = compile_ir_to_vrl(&ir).expect("compile polymorphic nested-array feed");
    let rep = verify_parser(&prof, &ir, &vrl, &poly_samples);
    assert!(
        rep.passed,
        "polymorphic nested-array feed failed 5 Gates: {:?}",
        rep.errors
    );
    let outputs = run_vrl_all(&vrl, &poly_samples);
    assert_eq!(
        outputs[0]["class_uid"], 4002,
        "edge_logs with lowercase protocol=https must classify as 4002 HTTP, not 4003 DNS: {}",
        outputs[0]
    );
    assert_eq!(outputs[2]["class_uid"], 3002);
}

#[test]
fn prop_long_spaceless_discriminators_not_misclassified_as_prose() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    for target_len in [24usize, 37, 45, 52] {
        let pad = |prefix: &str| {
            let mut s = prefix.to_string();
            while s.len() < target_len {
                s.push_str("_x");
            }
            s.truncate(target_len);
            s
        };
        let d_proc = pad("pack_incident_response_process_exec_audit");
        let d_sock = pad("pack_incident_response_socket_conn_audit");
        let d_file = pad("pack_incident_response_file_integrity_mon");
        let d_auth = pad("pack_incident_response_logged_in_users_ev");

        let samples = vec![
            json!({"name": d_proc, "calendarTime":"2026-11-30T20:00:01Z", "hostIdentifier":"srv-01", "columns":{"pid":"4102","parent":"1","path":"/usr/bin/curl","cmdline":"curl -s https://example.com","uid":"1000","username":"ops"}}).to_string(),
            json!({"name": d_proc, "calendarTime":"2026-11-30T20:00:02Z", "hostIdentifier":"srv-02", "columns":{"pid":"4103","parent":"1","path":"/usr/bin/bash","cmdline":"bash -c id","uid":"0","username":"root"}}).to_string(),
            json!({"name": d_sock, "calendarTime":"2026-11-30T20:00:03Z", "hostIdentifier":"srv-01", "columns":{"pid":"4102","local_address":"10.0.1.5","local_port":"51422","remote_address":"93.184.216.34","remote_port":"443","protocol":"6"}}).to_string(),
            json!({"name": d_sock, "calendarTime":"2026-11-30T20:00:04Z", "hostIdentifier":"srv-02", "columns":{"pid":"4109","local_address":"10.0.1.6","local_port":"51423","remote_address":"198.51.100.20","remote_port":"8443","protocol":"6"}}).to_string(),
            json!({"name": d_file, "calendarTime":"2026-11-30T20:00:05Z", "hostIdentifier":"srv-01", "columns":{"target_path":"/etc/sudoers.d/ops","action":"UPDATED","md5":"d41d8cd98f00b204e9800998ecf8427e","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","size":"412"}}).to_string(),
            json!({"name": d_file, "calendarTime":"2026-11-30T20:00:06Z", "hostIdentifier":"srv-02", "columns":{"target_path":"/etc/cron.d/backup","action":"CREATED","md5":"0cc175b9c0f1b6a831c399e269772661","sha256":"ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb","size":"128"}}).to_string(),
            json!({"name": d_auth, "calendarTime":"2026-11-30T20:00:07Z", "hostIdentifier":"srv-01", "columns":{"user":"alice","host":"203.0.113.55","tty":"pts/0","auth_status":"success","login_type":"ssh"}}).to_string(),
            json!({"name": d_auth, "calendarTime":"2026-11-30T20:00:08Z", "hostIdentifier":"srv-02", "columns":{"user":"bob","host":"203.0.113.56","tty":"pts/1","auth_status":"failure","login_type":"ssh"}}).to_string(),
        ];

        let prof = profile_samples(&samples);
        assert_eq!(
            prof.discriminator_path,
            Some(vec!["name".to_string()]),
            "spaceless discriminator of len={target_len} must not be rejected as prose"
        );
        assert_eq!(
            prof.sub_clusters.len(),
            4,
            "must preserve all 4 sub-clusters at discriminator len={target_len}"
        );
        let ir = synthesize_ir_deterministic(&prof, Some("fleet_prop"), None, &[])
            .expect("synth long-discriminator feed");
        let vrl = compile_ir_to_vrl(&ir).expect("compile long-discriminator feed");
        let rep = verify_parser(&prof, &ir, &vrl, &samples);
        assert!(
            rep.passed,
            "long-discriminator feed (len={target_len}) failed 5 Gates: {:?}",
            rep.errors
        );
    }
}

#[test]
fn prop_non_gcp_saas_distractor_injection_across_real_corpus_feeds() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    for (fixture, hint) in [
        ("102_panther_wiz_audit.json", "wiz_audit"),
        ("103_panther_openai_audit.json", "openai_audit"),
        ("104_panther_anthropic_activity.json", "anthropic_audit"),
        ("100_panther_netskope_audit.json", "netskope_audit"),
    ] {
        let base_samples = load_corpus_samples(fixture);
        let mutated: Vec<String> = base_samples
            .iter()
            .enumerate()
            .map(|(i, raw)| {
                let mut v: Value = serde_json::from_str(raw).expect("valid corpus JSON");
                if let Some(obj) = v.as_object_mut() {
                    obj.entry("project").or_insert_with(|| {
                        json!({"id": format!("proj_acme_{i}")})
                    });
                    obj.entry("config").or_insert_with(|| {
                        json!({"id": "cfg_prd_us", "environment": "production"})
                    });
                    obj.entry("workplace").or_insert_with(|| {
                        json!({"id": "wp_acme_sec"})
                    });
                    obj.entry("actor").or_insert_with(|| {
                        json!({"id": "usr_distract_1", "type": "user", "email": "jane@acme.example"})
                    });
                }
                v.to_string()
            })
            .collect();

        let prof = profile_samples(&mutated);
        let ir = synthesize_ir_deterministic(&prof, Some(hint), None, &[])
            .unwrap_or_else(|e| panic!("synth mutated {fixture} failed: {e}"));
        let vrl = compile_ir_to_vrl(&ir)
            .unwrap_or_else(|e| panic!("compile mutated {fixture} failed: {e}"));
        let rep = verify_parser(&prof, &ir, &vrl, &mutated);
        assert!(
            rep.passed,
            "mutated {fixture} failed 5 Gates: {:?}",
            rep.errors
        );
        assert!(
            !rep.warnings
                .iter()
                .any(|w| w.code == "FAB-001" && w.attribute_path == "cloud.provider"),
            "mutated {fixture} emitted FAB-001 placeholder warning on cloud.provider: {:?}",
            rep.warnings
        );

        let outputs = run_vrl_all(&vrl, &mutated);
        for (idx, out) in outputs.iter().enumerate() {
            if let Some(prov) = out
                .get("cloud")
                .and_then(|c| c.get("provider"))
                .and_then(Value::as_str)
            {
                assert_ne!(
                    prov, "GCP",
                    "{fixture}[{idx}] mislabeled non-GCP SaaS with project.id as GCP: {out}"
                );
                assert_ne!(
                    prov, "Unknown",
                    "{fixture}[{idx}] emitted Unknown cloud.provider instead of vendor: {out}"
                );
            }
            if let Some(op) = out
                .get("api")
                .and_then(|a| a.get("operation"))
                .and_then(Value::as_str)
            {
                assert!(
                    !matches!(op, "user" | "service_account" | "bot"),
                    "{fixture}[{idx}] stole actor.type ({op:?}) into api.operation: {out}"
                );
            }
            if let Some(oid) = out
                .get("metadata")
                .and_then(|m| m.get("original_event_uid"))
                .and_then(Value::as_str)
            {
                assert_ne!(
                    oid, "cfg_prd_us",
                    "{fixture}[{idx}] stole config.id into metadata.original_event_uid: {out}"
                );
            }
            if let Some(ec) = out
                .get("metadata")
                .and_then(|m| m.get("event_code"))
                .and_then(Value::as_str)
            {
                assert_ne!(
                    ec, "user",
                    "{fixture}[{idx}] stole actor.type into metadata.event_code: {out}"
                );
            }
        }
    }
}

#[test]
fn prop_api_crud_operations_produce_mapped_activities_without_sem004() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let suites: Vec<(&str, Vec<(&str, u64)>)> = vec![
        (
            "dotted_snake",
            vec![
                ("service_token.created", 1),
                ("security.secret_read", 2),
                ("config.secrets.update", 3),
                ("service_token.revoked", 4),
            ],
        ),
        (
            "camel_case",
            vec![
                ("CreateAccessKey", 1),
                ("GetSecretValue", 2),
                ("UpdateRolePolicy", 3),
                ("DeleteBucket", 4),
            ],
        ),
        (
            "hyphenated_verb_last",
            vec![
                ("webhook-added", 1),
                ("audit-log-exported", 2),
                ("member-role-changed", 3),
                ("api-key-destroyed", 4),
            ],
        ),
        (
            "compound_false_friends",
            vec![
                ("read_replica.created", 1),
                ("create_audit.read", 2),
                ("delete_protection.updated", 3),
                ("access_token.revoked", 4),
            ],
        ),
    ];

    for (suite_name, cases) in suites {
        let samples: Vec<String> = cases
            .iter()
            .enumerate()
            .map(|(i, (op, _))| {
                json!({
                    "id": format!("evt_{suite_name}_{i}"),
                    "type": op,
                    "timestamp": format!("2026-11-30T21:50:{:02}.100Z", 10 + i),
                    "actor": {"id": "usr_1", "type": "user", "name": "Alice", "email": "alice@example.com"},
                    "project": {"id": "proj_core", "name": "core"},
                    "config": {"id": "cfg_prod", "environment": "production"},
                    "source": {"ip": "203.0.113.18", "user_agent": "acme-cli/1.2"}
                })
                .to_string()
            })
            .collect();

        let prof = profile_samples(&samples);
        let ir = synthesize_ir_deterministic(&prof, Some("acme_saas"), None, &[])
            .unwrap_or_else(|e| panic!("synth {suite_name}: {e}"));
        let vrl = compile_ir_to_vrl(&ir).unwrap_or_else(|e| panic!("compile {suite_name}: {e}"));
        let rep = verify_parser(&prof, &ir, &vrl, &samples);
        assert!(
            rep.passed,
            "{suite_name} failed 5 Gates: {:?}",
            rep.errors
        );
        assert!(
            !rep.warnings.iter().any(|w| w.code == "SEM004"),
            "{suite_name} emitted SEM004 warning: {:?}",
            rep.warnings
        );
        assert!(
            !rep.warnings.iter().any(|w| w.code == "FAB-001"),
            "{suite_name} emitted FAB-001 warning: {:?}",
            rep.warnings
        );

        let outputs = run_vrl_all(&vrl, &samples);
        for ((op, expected_act), out) in cases.iter().zip(outputs.iter()) {
            assert_eq!(out["class_uid"], 6003, "{suite_name}/{op}: {out}");
            assert_eq!(out["api"]["operation"], *op, "{suite_name}/{op}: {out}");
            assert_eq!(
                out["activity_id"], *expected_act,
                "{suite_name}/{op} expected activity_id={expected_act}, got {}",
                out["activity_id"]
            );
            assert_eq!(out["cloud"]["provider"], "Acme");
        }
    }
}

#[test]
fn prop_alphabetical_entity_subfields_never_beat_top_level_event_keys() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let api_samples = vec![
        json!({
            "a_actor": {"id": "usr_a1", "type": "bot", "name": "deploy-bot", "email": "bot@example.com"},
            "a_config": {"id": "cfg_a1", "type": "secret_store"},
            "a_project": {"id": "proj_a1"},
            "id": "evt_real_01",
            "type": "secret_store.rotated",
            "timestamp": "2026-11-30T21:50:10Z",
            "source": {"ip": "198.51.100.10", "user_agent": "cli/1.0"}
        })
        .to_string(),
        json!({
            "a_actor": {"id": "usr_a2", "type": "bot", "name": "ci-bot", "email": "ci@example.com"},
            "a_config": {"id": "cfg_a2", "type": "secret_store"},
            "a_project": {"id": "proj_a1"},
            "id": "evt_real_02",
            "type": "secret_store.deleted",
            "timestamp": "2026-11-30T21:50:11Z",
            "source": {"ip": "198.51.100.11", "user_agent": "cli/1.0"}
        })
        .to_string(),
    ];
    let prof = profile_samples(&api_samples);
    let ir = synthesize_ir_deterministic(&prof, Some("vaulty"), None, &[]).expect("synth");
    let vrl = compile_ir_to_vrl(&ir).expect("compile");
    let outs = run_vrl_all(&vrl, &api_samples);
    assert_eq!(outs[0]["api"]["operation"], "secret_store.rotated");
    assert_eq!(outs[0]["activity_id"], 3);
    assert_eq!(outs[1]["activity_id"], 4);
    assert_ne!(
        outs[0]["metadata"].get("original_event_uid").and_then(Value::as_str),
        Some("cfg_a1")
    );

    let auth_samples = vec![
        json!({
            "a_actor": {"id": "usr_a1", "type": "human_member", "email": "alice@example.com"},
            "a_device": {"id": "dev_a1", "type": "laptop"},
            "id": "evt_auth_01",
            "type": "auth.login",
            "timestamp": "2026-11-30T21:50:12Z",
            "source": {"ip": "203.0.113.10"},
            "auth": {"provider": "okta", "mfa_verified": true, "outcome": "success"}
        })
        .to_string(),
        json!({
            "a_actor": {"id": "usr_a2", "type": "human_member", "email": "bob@example.com"},
            "a_device": {"id": "dev_a2", "type": "laptop"},
            "id": "evt_auth_02",
            "type": "auth.logout",
            "timestamp": "2026-11-30T21:50:13Z",
            "source": {"ip": "203.0.113.11"},
            "auth": {"provider": "okta", "mfa_verified": true, "outcome": "success"}
        })
        .to_string(),
    ];
    let auth_prof = profile_samples(&auth_samples);
    let auth_ir = synthesize_ir_deterministic(&auth_prof, Some("vaulty"), None, &[]).expect("synth");
    let auth_vrl = compile_ir_to_vrl(&auth_ir).expect("compile");
    let auth_outs = run_vrl_all(&auth_vrl, &auth_samples);
    assert_eq!(auth_outs[0]["class_uid"], 3002);
    assert_eq!(
        auth_outs[0]["metadata"].get("event_code").and_then(Value::as_str),
        Some("auth.login"),
        "top-level `type` must beat alphabetically-earlier `a_actor.type`: {}",
        auth_outs[0]
    );
    assert_eq!(
        auth_outs[0]["metadata"].get("original_event_uid").and_then(Value::as_str),
        Some("evt_auth_01"),
        "top-level `id` must beat alphabetically-earlier `a_device.id`: {}",
        auth_outs[0]
    );
}

#[tokio::test]
async fn prop_polymorphic_8_cluster_feed_triggers_bounded_sharding_and_passes_cleanly() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let cfg = ForgeConfig::default();
    assert_eq!(
        cfg.shard_subcluster_threshold, 4,
        "sharding threshold must remain <= 4 so 5-8 cluster SaaS feeds shard automatically"
    );
    assert_eq!(
        cfg.shard_batch_size, 3,
        "shard batch size must remain <= 3 so per-shard output stays under LLM latency limits"
    );

    // 8 distinct sub-clusters (3 Auth + 5 API), 2 samples each = 16 events
    let mut samples = Vec::new();
    for i in 0..2 {
        samples.push(json!({"id":format!("e_l_{i}"),"type":"auth.login","timestamp":format!("2026-11-30T21:50:0{i}Z"),"actor":{"id":"usr_1","type":"user","email":"a@ex.com"},"source":{"ip":"203.0.113.1"},"auth":{"provider":"okta","mfa_verified":true,"outcome":"success"}}).to_string());
        samples.push(json!({"id":format!("e_f_{i}"),"type":"auth.login_failed","timestamp":format!("2026-11-30T21:50:1{i}Z"),"actor":{"id":"usr_2","type":"user","email":"b@ex.com"},"source":{"ip":"203.0.113.2"},"auth":{"provider":"password","mfa_verified":false,"outcome":"failure","reason":"bad_otp"}}).to_string());
        samples.push(json!({"id":format!("e_o_{i}"),"type":"auth.logout","timestamp":format!("2026-11-30T21:50:2{i}Z"),"actor":{"id":"usr_1","type":"user","email":"a@ex.com"},"source":{"ip":"203.0.113.1"},"auth":{"provider":"okta","mfa_verified":true,"outcome":"success"}}).to_string());
        samples.push(json!({"id":format!("e_u_{i}"),"type":"config.secrets.update","timestamp":format!("2026-11-30T21:50:3{i}Z"),"actor":{"id":"usr_1","type":"user","email":"a@ex.com"},"project":{"id":"proj_1"},"config":{"id":"cfg_1","environment":"prod"},"source":{"ip":"203.0.113.3","user_agent":"cli/1"}}).to_string());
        samples.push(json!({"id":format!("e_r_{i}"),"type":"security.secret_read","timestamp":format!("2026-11-30T21:50:4{i}Z"),"actor":{"id":"sa_1","type":"service_account","name":"ci"},"project":{"id":"proj_1"},"config":{"id":"cfg_1","environment":"prod"},"source":{"ip":"203.0.113.4","user_agent":"cli/1"},"data":{"secret_count":3}}).to_string());
        samples.push(json!({"id":format!("e_c_{i}"),"type":"service_token.created","timestamp":format!("2026-11-30T21:50:5{i}Z"),"actor":{"id":"usr_1","type":"user","email":"a@ex.com"},"project":{"id":"proj_1"},"config":{"id":"cfg_1","environment":"prod"},"source":{"ip":"203.0.113.5","user_agent":"cli/1"},"token":{"id":"tok_1","name":"ro"}}).to_string());
        samples.push(json!({"id":format!("e_d_{i}"),"type":"service_token.revoked","timestamp":format!("2026-11-30T21:51:0{i}Z"),"actor":{"id":"usr_1","type":"user","email":"a@ex.com"},"project":{"id":"proj_1"},"config":{"id":"cfg_1","environment":"prod"},"source":{"ip":"203.0.113.6","user_agent":"cli/1"},"token":{"id":"tok_2","name":"old"}}).to_string());
        samples.push(json!({"id":format!("e_m_{i}"),"type":"workplace.member.role_updated","timestamp":format!("2026-11-30T21:51:1{i}Z"),"actor":{"id":"usr_1","type":"user","email":"a@ex.com"},"workplace":{"id":"wp_1"},"source":{"ip":"203.0.113.7","user_agent":"web/1"},"target_user":{"id":"usr_2","email":"b@ex.com"},"role_change":{"previous_role":"viewer","new_role":"admin"}}).to_string());
    }

    let prof = profile_samples(&samples);
    assert_eq!(prof.sub_clusters.len(), 8, "must discover all 8 sub-clusters");
    assert!(
        prof.sub_clusters.len() > cfg.shard_subcluster_threshold,
        "8 sub-clusters must exceed sharding threshold"
    );

    let engine = ForgeEngine::offline(cfg);
    let artifact = engine
        .forge(&samples, Some("doppler_sharded"))
        .await
        .expect("sharded forge must succeed");
    assert!(
        artifact.verification.passed,
        "sharded 8-cluster feed failed 5 Gates: {:?}",
        artifact.verification.errors
    );
    assert!(
        !artifact.verification.warnings.iter().any(|w| w.code == "FAB-001"),
        "sharded 8-cluster feed emitted FAB-001: {:?}",
        artifact.verification.warnings
    );
    assert!(
        !artifact.verification.warnings.iter().any(|w| w.code == "SEM004"),
        "sharded 8-cluster feed emitted SEM004: {:?}",
        artifact.verification.warnings
    );
    let outs = run_vrl_all(&artifact.parser_vrl, &samples);
    // Spot-check CRUD & Auth routing across all 8 event types
    assert_eq!(outs[0]["class_uid"], 3002);
    assert_eq!(outs[0]["metadata"]["event_code"], "auth.login");
    assert_eq!(outs[3]["activity_id"], 3, "config.secrets.update -> Update (3)");
    assert_eq!(outs[4]["activity_id"], 2, "security.secret_read -> Read (2)");
    assert_eq!(outs[5]["activity_id"], 1, "service_token.created -> Create (1)");
    assert_eq!(outs[6]["activity_id"], 4, "service_token.revoked -> Delete (4)");
    assert_eq!(outs[7]["activity_id"], 3, "workplace.member.role_updated -> Update (3)");
}

/// Property 8: an LLM-style IR whose one 6003 branch hardcodes `Constant(3)` over several
/// operations is upgraded to the CRUD activities those operations name, independently of the
/// operation key's name and of sample order, and leaves no `SEM004` behind.
#[test]
fn prop_llm_constant_api_activity_upgrade_is_key_and_order_invariant() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let ops = [
        ("config.secrets.update", 3u64),
        ("security.secret_read", 2),
        ("service_token.created", 1),
        ("service_token.revoked", 4),
        ("workplace.member.role_updated", 3),
    ];
    for key in ["type", "event_kind", "op"] {
        for reverse in [false, true] {
            let mut samples: Vec<String> = ops
                .iter()
                .enumerate()
                .map(|(i, (op, _))| {
                    let mut obj = Map::new();
                    obj.insert(key.to_string(), json!(op));
                    obj.insert("id".to_string(), json!(format!("evt_{i}")));
                    obj.insert("timestamp".to_string(), json!(format!("2026-11-30T21:50:{:02}.000Z", 10 + i)));
                    obj.insert("actor".to_string(), json!({"id": format!("usr_{i}"), "name": "Dana"}));
                    obj.insert("source".to_string(), json!({"ip": "203.0.113.18", "method": if i % 2 == 0 { "API" } else { "Dashboard" }}));
                    Value::Object(obj).to_string()
                })
                .collect();
            if reverse {
                samples.reverse();
            }
            let ir_json = json!({
                "parser_name": "llm_api_ocsf",
                "source_type": "llm_api",
                "vendor_name": "Example",
                "product_name": "Example Audit",
                "ocsf_version": "1.10.0",
                "framing": {"envelope": "none", "format": {"kind": "json"}},
                "router": {"discriminator_path": null, "branches": [{
                    "name": "branch_api_6003",
                    "class_uid": 6003,
                    "class_name": "API Activity",
                    "category_uid": 6,
                    "category_name": "Application Activity",
                    "activity": {"kind": "constant", "activity_id": 3, "activity_name": "Update"},
                    "time": {"op": "path", "segments": ["timestamp"]},
                    "bindings": [
                        {"target_path": "api.operation", "transform": {"op": "path", "segments": [key]}},
                        {"target_path": "metadata.uid", "transform": {"op": "path", "segments": ["id"]}},
                        {"target_path": "actor.user.uid", "transform": {"op": "path", "segments": ["actor", "id"]}},
                        {"target_path": "src_endpoint.ip", "transform": {"op": "path", "segments": ["source", "ip"]}}
                    ]
                }]}
            });
            let mut ir: ocsf_forge::ir::OcsfParserIr = serde_json::from_value(ir_json).expect("IR JSON");
            let profile = profile_samples(&samples);
            ocsf_forge::ir_normalize::normalize_ir_with_profile(
                &mut ir,
                ocsf_forge::contract::OcsfContract::global(),
                Some("llm_api"),
                &profile,
            );
            let vrl = compile_ir_to_vrl(&ir).expect("compile");
            let report = verify_parser(&profile, &ir, &vrl, &samples);
            assert!(
                !report.warnings.iter().chain(report.errors.iter()).any(|d| d.code == "SEM004"),
                "key={key} reverse={reverse}: SEM004 left after upgrade"
            );
            for (raw, out) in samples.iter().zip(run_vrl_all(&vrl, &samples)) {
                let want = ops.iter().find(|(op, _)| raw.contains(op)).unwrap().1;
                assert_eq!(out["activity_id"], json!(want), "key={key} reverse={reverse} raw={raw}");
            }
        }
    }
}

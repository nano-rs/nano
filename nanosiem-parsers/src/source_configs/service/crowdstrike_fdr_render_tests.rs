// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-5005: a CrowdStrike FDR source config renders a `crowdstrike_fdr`
//! source whose events route to the CrowdStrike Falcon parser by default,
//! and whose `lookups` output is left unconsumed (dropped by design).

use super::*;
use super::super::types::{RoutingRule, SourceConfiguration, SourceConfigurationWithRules};
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

fn fdr_config(rules: Vec<RoutingRule>, default_source_type: Option<&str>) -> SourceConfigurationWithRules {
    let now = Utc::now();
    SourceConfigurationWithRules {
        config: SourceConfiguration {
            id: Uuid::new_v4(),
            name: "Falcon FDR".to_string(),
            description: None,
            config_type: "crowdstrike_fdr".to_string(),
            connection_config: json!({
                "queue_url": "https://sqs.us-west-2.amazonaws.com/123456789012/cs-mav-cannon-queue"
            }),
            credential_id: None,
            enabled: true,
            deployed: false,
            deployed_at: None,
            created_at: now,
            updated_at: now,
            default_source_type: default_source_type.map(str::to_string),
            events_24h: None,
            bytes_per_day_24h: None,
            last_event_at: None,
            last_deployment: None,
        },
        routing_rules: rules,
    }
}

fn rule(match_field: &str, match_type: &str, value: Option<&str>, target: &str) -> RoutingRule {
    RoutingRule {
        id: Uuid::new_v4(),
        source_configuration_id: Uuid::nil(),
        priority: 10,
        match_field: match_field.to_string(),
        match_type: match_type.to_string(),
        match_value: value.map(str::to_string),
        target_source_type: target.to_string(),
        created_at: Utc::now(),
        fires_24h: None,
        last_fired_at: None,
    }
}

#[test]
fn routes_to_the_falcon_parser_without_rules() {
    let vrl = SourceConfigService::generate_routing_transform(&fdr_config(vec![], None), "src", "route", false);
    assert!(vrl.contains(".source_type = \"crowdstrike_falcon\""), "{vrl}");
    assert!(vrl.contains("crowdstrike_fdr"), "forwarded_via is stamped:\n{vrl}");
}

#[test]
fn an_explicit_default_or_rule_wins_over_the_falcon_fallback() {
    let seeded = fdr_config(vec![], Some("falcon_custom"));
    let vrl = SourceConfigService::generate_routing_transform(&seeded, "src", "route", false);
    assert!(vrl.contains(".source_type = \"falcon_custom\""), "{vrl}");
    assert!(!vrl.contains("crowdstrike_falcon"), "{vrl}");

    let ruled = fdr_config(vec![rule("message", "default", None, "falcon_other")], None);
    let vrl = SourceConfigService::generate_routing_transform(&ruled, "src", "route", false);
    assert!(vrl.contains(".source_type = \"falcon_other\""), "{vrl}");
}

#[test]
fn other_pull_drivers_keep_the_unknown_fallback() {
    let mut config = fdr_config(vec![], None);
    config.config.config_type = "aws_sqs".to_string();
    let vrl = SourceConfigService::generate_routing_transform(&config, "src", "route", false);
    assert!(vrl.contains(".source_type = \"unknown\""), "{vrl}");
}

#[test]
fn validate_connection_config_dispatches_to_the_fdr_driver() {
    let error = SourceConfigService::validate_connection_config(
        "crowdstrike_fdr",
        &json!({"queue_url": "https://sqs.us-west-2.amazonaws.com/1/q", "checksum": "sha1"}),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("checksum"), "{error}");
    // NAN-4936: no Vector env interpolation in tenant values.
    let error = SourceConfigService::validate_connection_config(
        "crowdstrike_fdr",
        &json!({"queue_url": "https://sqs.us-west-2.amazonaws.com/1/${AWS_SECRET_ACCESS_KEY}"}),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("connection_config"), "{error}");
    SourceConfigService::validate_connection_config("crowdstrike_fdr", &json!({})).unwrap();
}

#[test]
fn fdr_is_a_pull_source_reading_with_aws_credentials() {
    use super::super::types::SourceConfigType;
    let t = SourceConfigType::from_str("crowdstrike_fdr").unwrap();
    assert_eq!(SourceConfigType::from_str("fdr"), Some(t));
    assert!(t.is_pull_source());
    assert!(t.requires_credentials());
    assert_eq!(t.label(), "CrowdStrike FDR");
    assert!(SourceConfigType::all_types().contains(&t));
    assert_eq!(SourceConfigService::forwarded_via_for_pull_source("crowdstrike_fdr"), Some("crowdstrike_fdr"));
}

#[test]
fn fdr_lookups_url_resolution_follows_ingest_precedence_and_never_defaults_to_dead_port() {
    use crate::source_configs::crowdstrike_fdr::resolve_lookups_base_url_from;
    use std::collections::HashMap;

    let empty: HashMap<&str, &str> = HashMap::new();
    assert_eq!(
        resolve_lookups_base_url_from(&|k| empty.get(k).map(|v| (*v).to_string())),
        None,
        "must not emit a lookups sink or default to dead port 8085 when unset"
    );

    let with_urls = HashMap::from([
        (
            "NANO_OCSF_INGEST_URLS",
            "http://nano-ocsf-ingest-1:18080/services/collector/event, http://nano-ocsf-ingest-2:18080",
        ),
        ("NANO_OCSF_URL", "http://fallback:18080"),
    ]);
    assert_eq!(
        resolve_lookups_base_url_from(&|k| with_urls.get(k).map(|v| (*v).to_string())),
        Some("http://nano-ocsf-ingest-1:18080".to_string())
    );

    let with_single = HashMap::from([("NANO_OCSF_INGEST_URL", "https://spool.internal:18080/ingest/")]);
    assert_eq!(
        resolve_lookups_base_url_from(&|k| with_single.get(k).map(|v| (*v).to_string())),
        Some("https://spool.internal:18080".to_string())
    );

    let with_legacy = HashMap::from([("NANO_OCSF_URL", "http://nano-spool:18080/")]);
    assert_eq!(
        resolve_lookups_base_url_from(&|k| with_legacy.get(k).map(|v| (*v).to_string())),
        Some("http://nano-spool:18080".to_string())
    );

    let with_explicit = HashMap::from([
        ("NANO_FDR_LOOKUPS_URL", "https://lookups.internal:18080/internal/entity-directory/fdr-lookups"),
        ("NANO_OCSF_INGEST_URLS", "http://other:18080"),
    ]);
    assert_eq!(
        resolve_lookups_base_url_from(&|k| with_explicit.get(k).map(|v| (*v).to_string())),
        Some("https://lookups.internal:18080".to_string())
    );
}

#[test]
fn fdr_lookups_pipeline_renders_separate_platform_file_with_valid_vrl_and_non_blocking_sink() {
    let toml_snippet = crate::source_configs::crowdstrike_fdr::render_lookups_pipeline(
        "falcon_fdr",
        "falcon_fdr_source",
        "http://nano-spool:18080",
    );
    assert!(
        toml_snippet.starts_with(crate::source_configs::crowdstrike_fdr::FDR_LOOKUPS_PLATFORM_HEADER),
        "separate platform file must start with platform header"
    );

    // 0. TOML + VRL compile cleanly against the pinned VRL compiler & parser allowlist (P1-14).
    SourceConfigService::validate_generated_config(&toml_snippet)
        .expect("FDR lookups VRL must compile cleanly");

    let doc: toml::Table = toml::from_str(&toml_snippet).expect("valid TOML");
    assert!(
        doc.get("sources").is_none(),
        "platform lookups file must have NO [sources.*] table so cold-start env -i guard skips it"
    );

    // 1. Remap transform consumes `<source>.lookups`, preserves aidmaster Time/FirstSeen (P2-23),
    //    avoids deprecated to_timestamp! / infallible object(.) ?? {} (P1-14), and drops public `aip` (P2-13).
    let prep = &doc["transforms"]["falcon_fdr_fdr_lookups_prep"];
    assert_eq!(prep["type"].as_str(), Some("remap"));
    assert_eq!(prep["inputs"][0].as_str(), Some("falcon_fdr_source.lookups"));
    assert_eq!(prep["drop_on_abort"].as_bool(), Some(true));
    let vrl = prep["source"].as_str().expect("remap VRL source");
    for needle in [
        "aidmaster",
        "managedassets",
        "userinfo",
        "ComputerName",
        "LocalAddressIP4",
        "UserSid_readable",
        "rec.Time",
        "rec.FirstSeen",
        "to_unix_timestamp(ts, unit: \"milliseconds\")",
    ] {
        assert!(vrl.contains(needle), "VRL missing {needle}:\n{vrl}");
    }
    assert!(!vrl.contains("to_timestamp!"), "deprecated to_timestamp! must not appear:\n{vrl}");
    assert!(!vrl.contains("object(.) ??"), "redundant ?? on infallible object(.) must not appear:\n{vrl}");
    assert!(!vrl.contains("\"aip\""), "public NAT egress `aip` must not be projected:\n{vrl}");

    // 2. Non-blocking HTTP sink passes `deploy.rs` backpressure audit (`drop_newest` + `acks=false`),
    //    uses explicit resolved base URL (never dead port 8085), narrow-scope token, and 100k buffer.
    let sink = &doc["sinks"]["falcon_fdr_fdr_lookups"];
    assert_eq!(sink["type"].as_str(), Some("http"));
    assert_eq!(sink["inputs"][0].as_str(), Some("falcon_fdr_fdr_lookups_prep"));
    assert_eq!(sink["compression"].as_str(), Some("gzip"));
    assert_eq!(sink["encoding"]["codec"].as_str(), Some("json"));
    assert_eq!(sink["batch"]["max_events"].as_integer(), Some(2000));
    assert_eq!(sink["batch"]["max_bytes"].as_integer(), Some(1_048_576));
    assert_eq!(sink["batch"]["timeout_secs"].as_integer(), Some(5));
    assert_eq!(sink["buffer"]["type"].as_str(), Some("memory"));
    assert_eq!(sink["buffer"]["max_events"].as_integer(), Some(100_000));
    assert_eq!(sink["buffer"]["when_full"].as_str(), Some("drop_newest"));
    assert_eq!(sink["acknowledgements"]["enabled"].as_bool(), Some(false));
    assert_eq!(
        sink["uri"].as_str(),
        Some("http://nano-spool:18080/internal/entity-directory/fdr-lookups"),
    );
    assert_eq!(
        sink["request"]["headers"]["X-Nano-Internal-Token"].as_str(),
        Some("${NANO_FDR_LOOKUPS_TOKEN:-}")
    );
    assert!(sink["request"]["headers"]["X-Tenant-Id"].as_str().is_some());

    // 3. `isolation_files` continues to handle both source-only TOML (normal path) and any
    //    combined TOML carrying `FDR_LOOKUPS_SINK_MARKER`.
    let source_only = "# nano-env-escaped: v1\n[sources.falcon_fdr_source]\ntype = \"crowdstrike_fdr\"\n";
    let iso_plain = crate::source_configs::isolation::isolation_files(source_only, "falcon_fdr_route");
    assert_eq!(iso_plain.len(), 2);
    assert!(!iso_plain[0].1.contains("${"), "source file must contain zero live env interpolations");

    let full = format!("{source_only}\n{toml_snippet}");
    let files = crate::source_configs::isolation::isolation_files(&full, "falcon_fdr_route");
    assert_eq!(files.len(), 2);
    let iso_source: toml::Table = toml::from_str(&files[0].1).expect("isolation source TOML");
    assert!(iso_source.get("sinks").is_none(), "platform sink stripped in isolation");
    assert!(
        iso_source["transforms"]
            .as_table()
            .unwrap()
            .contains_key("falcon_fdr_fdr_lookups_prep"),
        "prep transform stays validated in isolation"
    );
    let iso_sink: toml::Table = toml::from_str(&files[1].1).expect("isolation sink TOML");
    let sink_inputs = iso_sink["sinks"][crate::source_configs::isolation::ISOLATION_SINK]["inputs"]
        .as_array()
        .unwrap();
    let input_strs: Vec<&str> = sink_inputs.iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(input_strs, vec!["falcon_fdr_route", "falcon_fdr_fdr_lookups_prep"]);
}

#[test]
fn r2_16_validate_name_rejects_fdr_lookups_companion_prefix_collisions() {
    for bad in [
        "_fdr_lookups_prod",
        "-fdr-lookups-prod",
        "_FDR_LOOKUPS_Prod",
        " fdr lookups prod",
    ] {
        let err = SourceConfigService::validate_name(bad)
            .expect_err(&format!("reserved companion prefix name {bad:?} must be rejected"))
            .to_string();
        assert!(
            err.contains("_fdr_lookups_"),
            "error for {bad:?} should mention reserved prefix: {err}"
        );
    }
    for ok in ["Falcon FDR", "fdr_lookups_prod", "prod_fdr_lookups"] {
        SourceConfigService::validate_name(ok)
            .unwrap_or_else(|e| panic!("legitimate name {ok:?} should pass validation: {e}"));
    }
}

#[tokio::test]
async fn p2_6_fdr_lookups_reconcile_respects_empty_token_quarantine_sentinel_and_restores() {
    let dir = std::env::temp_dir().join(format!("p2-6-fdr-sync-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    // Live CrowdStrike FDR source on disk + an unrelated user-owned `_fdr_lookups_` file.
    std::fs::write(
        dir.join("falcon_fdr.toml"),
        "[sources.falcon_fdr_source]\ntype = \"crowdstrike_fdr\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("_fdr_lookups_user_owned.toml"),
        "# user-owned custom file\n[transforms.user_t]\ntype = \"remap\"\n",
    )
    .unwrap();

    let deployed = vec!["Falcon FDR".to_string()];
    let base_url = Some("http://nano-spool:18080");
    let lookups_path = dir.join("_fdr_lookups_falcon_fdr.toml");
    let sentinel_path = dir.join(crate::source_configs::crowdstrike_fdr::FDR_LOOKUPS_DISABLED_SENTINEL);

    // 1. With token present (or unset in nano-api when Vector has NOT written sentinel),
    //    reconcile emits `_fdr_lookups_falcon_fdr.toml`.
    SourceConfigService::reconcile_fdr_lookups_files_in_dir(
        &dir,
        &deployed,
        base_url,
        Some(Some("narrow-fdr-token")),
    )
    .await
    .unwrap();
    assert!(lookups_path.exists(), "expected companion file when token is active");

    // 2. Simulate Vector blank-token quarantine (companion removed + `.nano-fdr-lookups-disabled`
    //    written) followed by a dynamic router update in nano-api (even when nano-api itself has
    //    no NANO_FDR_LOOKUPS_TOKEN env var set, matching compose). Companion MUST stay absent!
    std::fs::remove_file(&lookups_path).unwrap();
    std::fs::write(&sentinel_path, "disabled: NANO_FDR_LOOKUPS_TOKEN is unset or empty\n").unwrap();
    SourceConfigService::reconcile_fdr_lookups_files_in_dir(&dir, &deployed, base_url, Some(None))
        .await
        .unwrap();
    assert!(
        !lookups_path.exists(),
        "P2-6: dynamic router update must NOT re-create quarantined _fdr_lookups_*.toml while sentinel is present"
    );
    assert!(
        dir.join("_fdr_lookups_user_owned.toml").exists(),
        "non-platform user file must remain untouched"
    );

    // 3. Explicit blank NANO_FDR_LOOKUPS_TOKEN env var also suppresses/removes platform companion
    //    even without sentinel.
    std::fs::remove_file(&sentinel_path).unwrap();
    SourceConfigService::reconcile_fdr_lookups_files_in_dir(
        &dir,
        &deployed,
        base_url,
        Some(Some("non-empty")),
    )
    .await
    .unwrap();
    assert!(lookups_path.exists());
    SourceConfigService::reconcile_fdr_lookups_files_in_dir(
        &dir,
        &deployed,
        base_url,
        Some(Some("   ")),
    )
    .await
    .unwrap();
    assert!(
        !lookups_path.exists(),
        "P2-6: explicit blank NANO_FDR_LOOKUPS_TOKEN env var must remove platform companion"
    );
    assert!(dir.join("_fdr_lookups_user_owned.toml").exists());

    // 4. Once token is set (and sentinel absent), next reconcile restores companion cleanly.
    SourceConfigService::reconcile_fdr_lookups_files_in_dir(
        &dir,
        &deployed,
        base_url,
        Some(Some("valid-token-now")),
    )
    .await
    .unwrap();
    assert!(
        lookups_path.exists(),
        "P2-6: companion must restore cleanly once token is configured"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The rendered source plus its routing transform AND separate platform-owned lookups
/// pipeline must pass `vector validate` on the pinned image. Ignored by default (needs
/// docker); run with
/// `NANOSIEM_TEST_VECTOR_IMAGE=ghcr.io/nano-rs/vector:0.61.0-nano.8-debian
///  cargo test -p nanosiem-parsers --lib fdr_generated_config_passes_vector_validate -- --ignored`.
/// `NANOSIEM_TEST_VECTOR_BIN=<path to a fork vector binary>` runs it without docker.
#[test]
#[ignore = "requires the pinned Vector image (docker) or NANOSIEM_TEST_VECTOR_BIN"]
fn fdr_generated_config_passes_vector_validate() {
    let config = fdr_config(vec![], None);
    let creds = json!({"access_key_id": "AKIAEXAMPLE", "secret_access_key": "example-secret"});
    let source = SourceConfigService::wrap_source_table(
        "falcon_fdr_source",
        crate::source_configs::crowdstrike_fdr::source_table(
            "falcon_fdr_source",
            &config.config.connection_config,
            Some(&creds),
        )
        .unwrap(),
    );
    let route = SourceConfigService::generate_routing_transform(&config, "falcon_fdr_source", "falcon_fdr_route", false);
    let lookups = crate::source_configs::crowdstrike_fdr::render_lookups_pipeline(
        "falcon_fdr",
        "falcon_fdr_source",
        "http://127.0.0.1:18080",
    );
    let dir = std::env::temp_dir().join(format!("nan5005-vector-validate-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("falcon_fdr.toml"),
        format!("{source}\n{route}\n[sinks.out]\ntype = \"blackhole\"\ninputs = [\"falcon_fdr_route\"]\n"),
    )
    .unwrap();
    std::fs::write(dir.join("_fdr_lookups_falcon_fdr.toml"), &lookups).unwrap();
    let output = if let Ok(bin) = std::env::var("NANOSIEM_TEST_VECTOR_BIN") {
        std::process::Command::new(bin)
            .args([
                "validate",
                "--no-environment",
                "--dangerously-allow-env-var-interpolation",
                "--config-dir",
            ])
            .arg(&dir)
            .output()
            .expect("vector binary must be runnable")
    } else {
        let image = std::env::var("NANOSIEM_TEST_VECTOR_IMAGE")
            .expect("NANOSIEM_TEST_VECTOR_IMAGE must name the pinned Vector image");
        std::process::Command::new("docker")
            .args(["run", "--rm", "-v"])
            .arg(format!("{}:/etc/vector:ro", dir.display()))
            .args([
                image.as_str(),
                "validate",
                "--no-environment",
                "--dangerously-allow-env-var-interpolation",
                "--config-dir",
                "/etc/vector",
            ])
            .output()
            .expect("docker must be runnable")
    };
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "crowdstrike_fdr config failed vector validate:\n{source}\n{route}\n{lookups}\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

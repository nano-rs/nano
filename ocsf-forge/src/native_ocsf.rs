// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic native already-OCSF JSON payload detection & pass-through IR synthesis (`NAN-6222`).
//!
//! Feeds such as `ops_platform_audit`, Amazon Security Lake, and OCSF-native partner telemetry
//! already arrive as valid OCSF JSON (`class_uid > 0`, `category_uid > 0`, `type_uid > 0`,
//! valid `time`, and `metadata` object). Rather than letting an LLM invent brittle hardcoded
//! `_disc_routes` on a handful of observed `api.operation` values, `ocsf-forge` deterministically
//! compiles a clean native-OCSF pass-through normalizer (`DetectedFormat::NativeOcsf`) that
//! preserves every native OCSF field across all unseen operations/classes.

use crate::contract::OcsfContract;
use crate::ir::{ActivityRule, BranchSpec, FramingSpec, OcsfParserIr, RouterSpec};
use crate::types::{DetectedFormat, EnvelopeKind};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Parse a positive integer (> 0) from a JSON integer value (never booleans or strings).
fn positive_json_int(val: Option<&Value>) -> Option<i64> {
    match val? {
        Value::Number(n) => n.as_i64().filter(|&i| i > 0),
        _ => None,
    }
}

/// Minimum valid epoch timestamp in seconds (2001-09-09T01:46:40Z). Rejects bogus small
/// numeric values like `"time": 5` so they cannot masquerade as real OCSF timestamps.
const MIN_VALID_EPOCH_SECS: i64 = 1_000_000_000;

/// Reserved NanoSIEM internal deviation class_uid (`DEVIATION_CLASS_UID`).
const RESERVED_DEVIATION_CLASS_UID: i64 = 2099;

/// Returns `true` when `val` is a plausible positive epoch timestamp (>= 1e9 sec) or a
/// parseable RFC3339 / ISO-8601 or plausible numeric timestamp string.
fn has_valid_ocsf_time(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Number(n)) => {
            n.as_i64().is_some_and(|i| i >= MIN_VALID_EPOCH_SECS)
                || n.as_u64().is_some_and(|u| u >= MIN_VALID_EPOCH_SECS as u64)
                || n.as_f64()
                    .is_some_and(|f| f.is_finite() && f >= MIN_VALID_EPOCH_SECS as f64)
        }
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return false;
            }
            if trimmed
                .parse::<i64>()
                .is_ok_and(|i| i >= MIN_VALID_EPOCH_SECS)
            {
                return true;
            }
            chrono::DateTime::parse_from_rfc3339(trimmed).is_ok()
                || chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f").is_ok()
                || chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S").is_ok()
        }
        _ => false,
    }
}

/// Returns `true` when a parsed JSON object ALREADY carries a valid native OCSF envelope:
/// - `class_uid`: integer in `1..=999_999` and `!= 2099` (reserved internal deviation class)
/// - `category_uid`: integer > 0
/// - `type_uid`: integer > 0
/// - `time`: plausible epoch timestamp (>= 1e9) or parseable timestamp string
/// - `metadata`: JSON object
pub fn is_native_ocsf_json_object(obj: &Map<String, Value>) -> bool {
    let Some(class_uid) = positive_json_int(obj.get("class_uid")) else {
        return false;
    };
    if class_uid > 999_999 || class_uid == RESERVED_DEVIATION_CLASS_UID {
        return false;
    }
    if positive_json_int(obj.get("category_uid")).is_none() {
        return false;
    }
    if positive_json_int(obj.get("type_uid")).is_none() {
        return false;
    }
    if !has_valid_ocsf_time(obj.get("time")) {
        return false;
    }
    obj.get("metadata").is_some_and(Value::is_object)
}

/// Convenience helper checking whether a single raw sample string parses as a native OCSF JSON object.
pub fn is_native_ocsf_sample_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') {
        return false;
    }
    matches!(serde_json::from_str::<Value>(trimmed), Ok(Value::Object(obj)) if is_native_ocsf_json_object(&obj))
}

/// Deterministically detect whether `samples` are already native OCSF JSON payloads.
///
/// Returns `true` when:
/// - At least 1 non-empty valid JSON object sample exists,
/// - At least 50% of non-empty samples are valid JSON objects (prevents text feeds with 1 random
///   JSON line from tripping), AND
/// - `>= 80%` of valid JSON object samples (and at least 1 sample) carry valid native OCSF
///   envelope fields (`class_uid > 0`, `category_uid > 0`, `type_uid > 0`, `time`, `metadata` object).
pub fn detect_native_ocsf_samples(samples: &[String]) -> bool {
    let mut non_empty = 0usize;
    let mut valid_json_objects = 0usize;
    let mut native_ocsf_hits = 0usize;

    for raw in samples {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        non_empty += 1;
        if !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
            valid_json_objects += 1;
            if is_native_ocsf_json_object(&obj) {
                native_ocsf_hits += 1;
            }
        }
    }

    if non_empty == 0 || valid_json_objects == 0 || native_ocsf_hits == 0 {
        return false;
    }
    if valid_json_objects * 2 < non_empty {
        return false;
    }
    // >= 80% of valid JSON objects (integer arithmetic avoids floating-point rounding drift)
    native_ocsf_hits * 5 >= valid_json_objects * 4
}

/// Sanitize a source hint into a safe lowercase slug.
fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_us = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    out.trim_end_matches('_').to_string()
}

/// Deterministically construct a clean [`OcsfParserIr`] using [`DetectedFormat::NativeOcsf`]
/// (zero hardcoded discriminator routes) for a native-OCSF feed.
pub fn build_native_ocsf_passthrough_ir(
    samples: &[String],
    source_hint: Option<&str>,
    contract: &OcsfContract,
) -> OcsfParserIr {
    let mut class_counts: BTreeMap<u32, usize> = BTreeMap::new();
    let mut observed_vendor: Option<String> = None;
    let mut observed_product: Option<String> = None;
    let mut observed_log_source: Option<String> = None;
    let mut observed_activity: BTreeMap<u32, (u32, String)> = BTreeMap::new();

    for raw in samples {
        let trimmed = raw.trim();
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if !is_native_ocsf_json_object(&obj) {
            continue;
        }
        let Some(class_uid) = positive_json_int(obj.get("class_uid"))
            .and_then(|v| u32::try_from(v).ok())
        else {
            continue;
        };
        *class_counts.entry(class_uid).or_insert(0) += 1;

        let act_id = obj
            .get("activity_id")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(99);
        let act_name = obj
            .get("activity_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| contract.activity_enum_name(class_uid, act_id))
            .unwrap_or_else(|| "Other".to_string());
        observed_activity.entry(class_uid).or_insert((act_id, act_name));

        if let Some(meta) = obj.get("metadata").and_then(Value::as_object) {
            if observed_log_source.is_none() {
                observed_log_source = meta
                    .get("log_source")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
            if let Some(prod) = meta.get("product").and_then(Value::as_object) {
                if observed_vendor.is_none() {
                    observed_vendor = prod
                        .get("vendor_name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
                if observed_product.is_none() {
                    observed_product = prod
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
            }
        }
    }

    let dominant_class_uid = class_counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .map(|(uid, _)| uid)
        .unwrap_or(6003);

    let (class_name, category_uid, category_name) = contract
        .class_metadata(dominant_class_uid)
        .unwrap_or_else(|| {
            (
                "API Activity".to_string(),
                dominant_class_uid / 1000,
                "Application Activity".to_string(),
            )
        });
    let (activity_id, activity_name) = observed_activity
        .get(&dominant_class_uid)
        .cloned()
        .unwrap_or_else(|| (99, "Other".to_string()));

    let raw_slug = source_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(observed_log_source.as_deref())
        .unwrap_or("native_ocsf");
    let stripped = raw_slug
        .strip_suffix("_ocsf")
        .unwrap_or(raw_slug);
    let source_type = {
        let s = sanitize_slug(stripped);
        if s.is_empty() {
            "native_ocsf".to_string()
        } else {
            s
        }
    };
    let parser_name = format!("{source_type}_ocsf");
    let vendor_name = observed_vendor.unwrap_or_else(|| "OCSF".to_string());
    let product_name = observed_product.unwrap_or_else(|| source_type.clone());

    OcsfParserIr {
        parser_name,
        source_type,
        vendor_name,
        product_name,
        ocsf_version: contract.version().to_string(),
        framing: FramingSpec {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::NativeOcsf,
            regex_templates: Vec::new(),
        },
        router: RouterSpec {
            discriminator_path: None,
            discriminator_normalize: None,
            branches: vec![BranchSpec {
                name: "native_ocsf_passthrough".to_string(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: dominant_class_uid,
                class_name,
                category_uid,
                category_name,
                activity: ActivityRule::Constant {
                    activity_id,
                    activity_name,
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            }],
        },
        golden_samples: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{compact_sample_for_llm_prompt, SynthesisRequest, SynthesizerBackend};
    use crate::cegis::{ForgeConfig, ForgeEngine};
    use crate::ir::{FieldBinding, TransformOp};
    use crate::verifier::{compile_vrl_safe, execute_vrl_on_sample, verify_parser};
    use async_trait::async_trait;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    fn ops_platform_audit_sample(op: &str, time_ms: i64) -> String {
        json!({
            "activity_id": 99,
            "activity_name": "Other",
            "actor": {
                "user": {
                    "name": "ops@nano.rs",
                    "uid": "usr_01k2x"
                }
            },
            "api": {
                "operation": op,
                "service": { "name": "nano-platform-api" }
            },
            "category_uid": 6,
            "category_name": "Application Activity",
            "class_name": "API Activity",
            "class_uid": 6003,
            "metadata": {
                "version": "1.9.0",
                "product": {
                    "name": "Nano Platform",
                    "vendor_name": "Nano"
                }
            },
            "severity_id": 1,
            "severity": "Informational",
            "status_id": 1,
            "status": "Success",
            "src_endpoint": { "ip": "203.0.113.14" },
            "time": time_ms,
            "type_uid": 600399
        })
        .to_string()
    }

    #[tokio::test]
    async fn nan6222_ops_platform_audit_native_ocsf_passthrough_handles_unseen_operations() {
        let samples = vec![
            ops_platform_audit_sample("admin.step_up", 1797866818386),
            ops_platform_audit_sample("auth.login", 1797866819386),
            ops_platform_audit_sample("policy.update", 1797866820386),
        ];
        assert!(detect_native_ocsf_samples(&samples));
        assert!(!detect_native_ocsf_samples(&[
            r#"{"ScriptName":"edge","Outcome":"ok"}"#.to_string(),
        ]));

        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&samples, Some("ops_platform_audit"))
            .await
            .expect("forge native ocsf");

        assert_eq!(artifact.backend_used, "deterministic-native-ocsf");
        assert_eq!(artifact.ir.framing.format, DetectedFormat::NativeOcsf);
        assert!(
            artifact.verification.passed,
            "5-Gate verification must pass for native OCSF pass-through: errors={:?}",
            artifact.verification.errors
        );
        assert!(
            !artifact.parser_vrl.contains("_disc_routes"),
            "native OCSF pass-through must NOT emit brittle hardcoded _disc_routes"
        );

        let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile native OCSF VRL");
        for unseen_op in ["tenant.delete_key", "alert.triage", "billing.export_csv"] {
            let unseen = ops_platform_audit_sample(unseen_op, 1797866999000);
            let out = execute_vrl_on_sample(&compiled.program, &unseen).expect("exec unseen op");
            assert_eq!(out["class_uid"], json!(6003));
            assert_eq!(out["api"]["operation"], json!(unseen_op));
            assert_eq!(out["metadata"]["log_source"], json!("ops_platform_audit"));
            assert!(out["metadata"]["uid"].as_str().is_some_and(|s| !s.is_empty()));
            assert_eq!(out["time"], json!(1797866999000_i64));
            assert_eq!(out["raw_data"], json!(unseen));
        }

        // Also handles another native OCSF class (3002 Authentication) seamlessly.
        let auth_native = json!({
            "class_uid": 3002,
            "class_name": "Authentication",
            "category_uid": 3,
            "category_name": "Identity & Access Management",
            "activity_id": 1,
            "activity_name": "Logon",
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 1,
            "time": 1797867000000_i64,
            "user": { "name": "alice@nano.rs" },
            "metadata": { "version": "1.9.0", "product": { "name": "Nano Platform", "vendor_name": "Nano" } }
        })
        .to_string();
        let auth_out = execute_vrl_on_sample(&compiled.program, &auth_native).expect("exec 3002");
        assert_eq!(auth_out["class_uid"], json!(3002));
        assert_eq!(auth_out["user"]["name"], json!("alice@nano.rs"));
    }

    #[tokio::test]
    async fn nan6222_repair_upgrades_degraded_hardcoded_disc_routes_to_native_ocsf_passthrough() {
        let contract = OcsfContract::global();
        let golden_sample = ops_platform_audit_sample("admin.step_up", 1797866818386);
        let mk_branch = |name: &str, op: &str| BranchSpec {
            name: name.to_string(),
            match_values: vec![op.to_string()],
            match_conditions: Vec::new(),
            class_uid: 6003,
            class_name: "API Activity".to_string(),
            category_uid: 6,
            category_name: "Application Activity".to_string(),
            activity: ActivityRule::Constant {
                activity_id: 99,
                activity_name: "Other".to_string(),
            },
            time: Some(TransformOp::ParseTimestamp {
                input: Box::new(TransformOp::Path {
                    segments: vec!["time".to_string()],
                }),
                format_hint: None,
            }),
            status: None,
            severity_source: None,
            bindings: vec![
                FieldBinding {
                    target_path: "api.operation".to_string(),
                    transform: TransformOp::Path {
                        segments: vec!["api".to_string(), "operation".to_string()],
                    },
                    omit_if_empty: false,
                },
                FieldBinding {
                    target_path: "actor.user.name".to_string(),
                    transform: TransformOp::Path {
                        segments: vec![
                            "actor".to_string(),
                            "user".to_string(),
                            "name".to_string(),
                        ],
                    },
                    omit_if_empty: false,
                },
                FieldBinding {
                    target_path: "src_endpoint.ip".to_string(),
                    transform: TransformOp::IpGuard {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["src_endpoint".to_string(), "ip".to_string()],
                        }),
                    },
                    omit_if_empty: false,
                },
            ],
            explicit_profiles: Vec::new(),
        };
        let broken_ir = OcsfParserIr {
            parser_name: "ops_platform_audit_ocsf".to_string(),
            source_type: "ops_platform_audit".to_string(),
            vendor_name: "Nano".to_string(),
            product_name: "Nano Platform".to_string(),
            ocsf_version: contract.version().to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["api".to_string(), "operation".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    mk_branch("branch_admin_step_up", "admin.step_up"),
                    mk_branch("branch_auth_login", "auth.login"),
                ],
            },
            golden_samples: vec![crate::ir::GoldenSample {
                raw: golden_sample.clone(),
                expect_class_uid: 6003,
                expect_activity_id: Some(99),
            }],
        };
        let broken_vrl =
            crate::vrl_compiler::compile_ir_to_vrl_with_contract(&broken_ir, contract)
                .expect("compile broken v1");
        assert!(
            broken_vrl.contains("_disc_routes"),
            "broken v1 fixture must reproduce hardcoded _disc_routes"
        );
        let broken_yaml =
            crate::vrl_compiler::render_parser_yaml(&broken_ir, &broken_vrl).expect("render v1");

        // Unseen operations drop to class_uid=0 under broken v1 (< 80% parsed).
        let drifted = vec![
            ops_platform_audit_sample("tenant.rotate_secret", 1797866830000),
            ops_platform_audit_sample("detection.create", 1797866831000),
            ops_platform_audit_sample("playbook.run", 1797866832000),
            ops_platform_audit_sample("user.invite", 1797866833000),
        ];

        let engine = ForgeEngine::offline(ForgeConfig::default());
        let repair = engine
            .repair_on_drift(&broken_yaml, &drifted)
            .await
            .expect("repair degraded native OCSF");

        assert!(
            repair.promotion_allowed,
            "degraded native OCSF upgrade must be allowed to promote; regressions={:?}, verif_errors={:?}",
            repair.regression_errors,
            repair.artifact.verification.errors
        );
        assert_eq!(repair.artifact.ir.framing.format, DetectedFormat::NativeOcsf);
        assert!(!repair.artifact.parser_vrl.contains("_disc_routes"));

        let compiled = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile upgraded v2");
        for raw in std::iter::once(&golden_sample).chain(drifted.iter()) {
            let out = execute_vrl_on_sample(&compiled.program, raw).expect("exec v2");
            assert_eq!(out["class_uid"], json!(6003));
        }
    }

    #[tokio::test]
    async fn nan6222_ops_cf_workers_scheduled_trace_maps_to_6002_and_rejects_class_0() {
        let samples = vec![
            r#"{"CPUTimeMs":16,"DispatchNamespace":"","Entrypoint":"default","EventTimestampMs":1797913501129,"EventType":"scheduled","Exceptions":[],"Outcome":"ok","ScriptName":"nano-dogfood-edge-relay","WallTimeMs":2643}"#.to_string(),
            r#"{"CPUTimeMs":22,"DispatchNamespace":"","Entrypoint":"default","EventTimestampMs":1797913561129,"EventType":"scheduled","Exceptions":[],"Outcome":"ok","ScriptName":"nano-dogfood-edge-relay","WallTimeMs":1910}"#.to_string(),
            r#"{"CPUTimeMs":48,"DispatchNamespace":"","Entrypoint":"default","EventTimestampMs":1797913621129,"EventType":"fetch","Exceptions":[],"Outcome":"exception","ScriptName":"nano-dogfood-edge-relay","WallTimeMs":3120}"#.to_string(),
        ];

        // 1. Fresh offline synthesis must map to concrete OCSF 6002 (NOT class_uid=0).
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&samples, Some("ops_cf_workers"))
            .await
            .expect("forge ops_cf_workers");
        assert!(
            artifact.verification.passed,
            "ops_cf_workers must pass 5-Gate verification: errors={:?}",
            artifact.verification.errors
        );
        let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile ops_cf_workers");
        for raw in &samples {
            let out = execute_vrl_on_sample(&compiled.program, raw).expect("exec worker trace");
            assert_eq!(out["class_uid"], json!(6002), "got output: {out}");
            assert_eq!(out["application"]["name"], json!("nano-dogfood-edge-relay"));
            assert!(out["time"].as_i64().is_some_and(|t| t > 1_700_000_000_000));
        }

        // 2. A parser mapping ops_cf_workers to class_uid=0 MUST fail Gate 5 with concrete critique.
        let contract = OcsfContract::global();
        let bad_base_ir = OcsfParserIr {
            parser_name: "ops_cf_workers_ocsf".to_string(),
            source_type: "ops_cf_workers".to_string(),
            vendor_name: "Cloudflare".to_string(),
            product_name: "Workers".to_string(),
            ocsf_version: contract.version().to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "base_only".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 0,
                    class_name: "Base Event".to_string(),
                    category_uid: 0,
                    category_name: "Uncategorized".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 0,
                        activity_name: "Unknown".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["EventTimestampMs".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![FieldBinding {
                        target_path: "message".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["ScriptName".to_string()],
                        },
                        omit_if_empty: false,
                    }],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: vec![crate::ir::GoldenSample {
                raw: samples[0].clone(),
                expect_class_uid: 0,
                expect_activity_id: Some(0),
            }],
        };
        let bad_vrl =
            crate::vrl_compiler::compile_ir_to_vrl_with_contract(&bad_base_ir, contract)
                .expect("compile bad base vrl");
        let profile = crate::profiler::profile_samples(&samples);
        let bad_report = verify_parser(&profile, &bad_base_ir, &bad_vrl, &samples);
        assert!(!bad_report.passed, "class_uid=0 on ops_cf_workers must fail Gate 5");
        assert!(
            bad_report
                .errors
                .iter()
                .any(|d| d.code == "STRUCTURED_APP_MAPPED_TO_BASE"),
            "expected STRUCTURED_APP_MAPPED_TO_BASE diagnostic, got {:?}",
            bad_report.errors
        );

        // 3. Drift repair on the class_uid=0 parser must upgrade it cleanly to class_uid=6002.
        let bad_yaml =
            crate::vrl_compiler::render_parser_yaml(&bad_base_ir, &bad_vrl).expect("render bad");
        let repair = engine
            .repair_on_drift(&bad_yaml, &samples)
            .await
            .expect("repair class_uid=0 worker parser");
        assert!(
            repair.promotion_allowed,
            "repair must upgrade class_uid=0 ops_cf_workers to 6002; regressions={:?}, errors={:?}",
            repair.regression_errors,
            repair.artifact.verification.errors
        );
        let upgraded = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile upgraded");
        let out0 = execute_vrl_on_sample(&upgraded.program, &samples[0]).expect("exec upgraded");
        assert_eq!(out0["class_uid"], json!(6002));
    }

    #[tokio::test]
    async fn nan6222_gcp_logging_k8s_container_stdout_maps_to_non_zero_ocsf_6002() {
        let samples = vec![
            json!({
                "insertId": "abc123",
                "logName": "projects/nano-prod/logs/stdout",
                "receiveTimestamp": "2026-12-26T20:10:01.123456Z",
                "timestamp": "2026-12-26T20:10:00.900000Z",
                "severity": "INFO",
                "resource": {
                    "type": "k8s_container",
                    "labels": {
                        "cluster_name": "kestrel-gke",
                        "container_name": "nano-api",
                        "location": "us-central1",
                        "namespace_name": "nano",
                        "pod_name": "nano-api-7f8b9c-x2k9p",
                        "project_id": "nano-prod"
                    }
                },
                "textPayload": "2026-12-26T20:10:00Z INFO health check ok"
            })
            .to_string(),
            json!({
                "insertId": "abc124",
                "logName": "projects/nano-prod/logs/stdout",
                "receiveTimestamp": "2026-12-26T20:10:06.123456Z",
                "timestamp": "2026-12-26T20:10:05.900000Z",
                "severity": "WARNING",
                "resource": {
                    "type": "k8s_container",
                    "labels": {
                        "cluster_name": "kestrel-gke",
                        "container_name": "nano-jobs",
                        "location": "us-central1",
                        "namespace_name": "nano",
                        "pod_name": "nano-jobs-6b4d2a-m1n2q",
                        "project_id": "nano-prod"
                    }
                },
                "textPayload": "2026-12-26T20:10:05Z WARN retrying upstream call"
            })
            .to_string(),
        ];

        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&samples, Some("gcp_logging"))
            .await
            .expect("forge gcp_logging stdout");
        assert!(
            artifact.verification.passed,
            "gcp_logging k8s_container stdout must pass 5-Gate verification: errors={:?}",
            artifact.verification.errors
        );
        let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile gcp stdout");
        for raw in &samples {
            let out = execute_vrl_on_sample(&compiled.program, raw).expect("exec gcp stdout");
            assert_eq!(out["class_uid"], json!(6002), "got output: {out}");
        }
    }

    #[tokio::test]
    async fn nan6222_github_webhook_30kb_compaction_shrinks_prompt_preserving_security_fields_and_raw_verify() {
        let mut repo = Map::new();
        repo.insert("id".into(), json!(987654321));
        repo.insert("full_name".into(), json!("nano-rs/nanosiem"));
        repo.insert("html_url".into(), json!("https://github.com/nano-rs/nanosiem"));
        repo.insert("url".into(), json!("https://api.github.com/repos/nano-rs/nanosiem"));
        repo.insert("private".into(), json!(true));
        repo.insert("description".into(), json!("x".repeat(600)));
        for suffix in [
            "forks_url", "keys_url", "collaborators_url", "teams_url", "hooks_url",
            "issue_events_url", "events_url", "assignees_url", "branches_url", "tags_url",
            "blobs_url", "git_tags_url", "git_refs_url", "trees_url", "statuses_url",
            "languages_url", "stargazers_url", "contributors_url", "subscribers_url",
            "subscription_url", "commits_url", "git_commits_url", "comments_url",
            "issue_comment_url", "contents_url", "compare_url", "merges_url", "archive_url",
            "downloads_url", "issues_url", "pulls_url", "milestones_url", "notifications_url",
            "labels_url", "releases_url", "deployments_url",
        ] {
            repo.insert(
                suffix.to_string(),
                json!(format!(
                    "https://api.github.com/repos/nano-rs/nanosiem/{suffix}{{/sha}}/padding/{}",
                    "a".repeat(250)
                )),
            );
        }
        let mut sender = Map::new();
        sender.insert("login".into(), json!("dan-nano"));
        sender.insert("id".into(), json!(42));
        sender.insert("html_url".into(), json!("https://github.com/dan-nano"));
        for suffix in [
            "avatar_url", "followers_url", "following_url", "gists_url", "starred_url",
            "subscriptions_url", "organizations_url", "repos_url", "events_url",
            "received_events_url",
        ] {
            sender.insert(
                suffix.to_string(),
                json!(format!(
                    "https://api.github.com/users/dan-nano/{suffix}{{/other_user}}/{}",
                    "b".repeat(250)
                )),
            );
        }
        let mut wf = Map::new();
        wf.insert("id".into(), json!(11223344));
        wf.insert("name".into(), json!("CI Release Build"));
        wf.insert("conclusion".into(), json!("success"));
        wf.insert("status".into(), json!("completed"));
        wf.insert("head_branch".into(), json!("main"));
        wf.insert("head_sha".into(), json!("d5522ddd8b1234567890abcdef1234567890abcd"));
        wf.insert("created_at".into(), json!("2026-12-26T20:00:00Z"));
        wf.insert("updated_at".into(), json!("2026-12-26T20:05:00Z"));
        wf.insert("html_url".into(), json!("https://github.com/nano-rs/nanosiem/actions/runs/11223344"));
        for suffix in [
            "jobs_url", "logs_url", "check_suite_url", "artifacts_url", "cancel_url",
            "rerun_url", "workflow_url", "previous_attempt_url",
        ] {
            wf.insert(
                suffix.to_string(),
                json!(format!(
                    "https://api.github.com/repos/nano-rs/nanosiem/actions/runs/11223344/{suffix}/{}",
                    "c".repeat(250)
                )),
            );
        }
        wf.insert(
            "referenced_workflows".into(),
            Value::Array((0..25).map(|i| json!({"path": format!(".github/workflows/w{i}.yml"), "ref": "main"})).collect()),
        );

        let payload = json!({
            "github_event": "workflow_run",
            "github_delivery": "7b2a9d10-1234-5678-9abc-def012345678",
            "action": "completed",
            "workflow_run": Value::Object(wf),
            "repository": Value::Object(repo.clone()),
            "organization": Value::Object(repo),
            "sender": Value::Object(sender),
        })
        .to_string();
        assert!(payload.len() > 25_000, "test payload should be ~30KB, got {}", payload.len());

        let compacted = compact_sample_for_llm_prompt(&payload);
        assert!(
            compacted.len() * 5 < payload.len(),
            "compaction must shrink >= 5x: raw={} compacted={}",
            payload.len(),
            compacted.len()
        );
        let parsed: Value = serde_json::from_str(&compacted).expect("compacted must remain valid JSON");
        assert_eq!(parsed["github_event"], json!("workflow_run"));
        assert_eq!(parsed["github_delivery"], json!("7b2a9d10-1234-5678-9abc-def012345678"));
        assert_eq!(parsed["action"], json!("completed"));
        assert_eq!(parsed["workflow_run"]["name"], json!("CI Release Build"));
        assert_eq!(parsed["workflow_run"]["conclusion"], json!("success"));
        assert_eq!(parsed["workflow_run"]["head_branch"], json!("main"));
        assert_eq!(parsed["repository"]["full_name"], json!("nano-rs/nanosiem"));
        assert_eq!(parsed["sender"]["login"], json!("dan-nano"));
        assert_eq!(parsed["repository"]["html_url"], json!("https://github.com/nano-rs/nanosiem"));
        assert!(parsed["repository"].get("stargazers_url").is_none());
        assert_eq!(parsed["workflow_run"]["referenced_workflows"].as_array().unwrap().len(), 2);

        // Batch compaction across 12 copies must stay 100% syntactically valid JSON for every item
        // so `profile_samples` never loses schema structure to mid-object string truncation.
        let batch_raw: Vec<String> = (0..12).map(|_| payload.clone()).collect();
        let batch_compacted = crate::backend::compact_samples_for_llm_prompt(&batch_raw);
        assert!(!batch_compacted.is_empty());
        for (idx, item) in batch_compacted.iter().enumerate() {
            assert!(
                serde_json::from_str::<serde_json::Value>(item).is_ok(),
                "compacted batch item {idx} must remain valid JSON (len={})",
                item.len()
            );
        }

        // Verify CEGIS LLM path passes compacted profile to LLM while verifying against full raw payload.
        struct CapturingLlmBackend {
            seen_prompt_len: Arc<Mutex<usize>>,
        }
        #[async_trait]
        impl SynthesizerBackend for CapturingLlmBackend {
            fn name(&self) -> &'static str {
                "mock-llm"
            }
            fn is_llm_backend(&self) -> bool {
                true
            }
            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> anyhow::Result<OcsfParserIr> {
                let (_sys, user) = crate::backend::build_synthesis_prompt(req);
                *self.seen_prompt_len.lock().unwrap() = user.len();
                assert!(
                    !user.contains("stargazers_url"),
                    "hypermedia boilerplate must be pruned from LLM prompt"
                );
                crate::deterministic_synth::synthesize_ir_deterministic(
                    req.profile,
                    req.source_hint,
                    req.prior_ir,
                    req.prior_diagnostics,
                )
            }
        }

        let captured = Arc::new(Mutex::new(0usize));
        let backend = Arc::new(CapturingLlmBackend {
            seen_prompt_len: Arc::clone(&captured),
        });
        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                seed_with_offline: false,
                ..ForgeConfig::default()
            },
            backend,
        );
        let samples = vec![payload.clone()];
        let artifact = engine
            .forge(&samples, Some("github_webhook"))
            .await
            .expect("forge github_webhook");
        assert!(*captured.lock().unwrap() > 0);
        // Original uncompacted raw sample must be preserved in artifact profile!
        assert_eq!(artifact.profile.raw_samples[0].len(), payload.len());
    }

    #[tokio::test]
    async fn nan6222_fable_r1_p1_native_ocsf_vrl_security_timestamps_and_preparsed_prose() {
        let seed_samples = vec![
            json!({
                "activity_id": 99,
                "category_uid": 6,
                "class_uid": 6003,
                "metadata": {"version": "1.9.0", "product": {"name": "Platform", "vendor_name": "Nano"}},
                "severity_id": 1,
                "status_id": 1,
                "time": 1797866818386_i64,
                "type_uid": 600399,
                "api": {"operation": "admin.step_up"},
                "actor": {"user": {"name": "dan@nano.rs"}},
                "src_endpoint": {"ip": "10.0.0.1"}
            })
            .to_string(),
        ];
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&seed_samples, Some("ops_platform_audit"))
            .await
            .expect("forge native ocsf");
        let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile hardened native vrl");

        // 1. Reserved internal field scrubbing + unconditional `metadata.log_source` overwrite
        let malicious = json!({
            "activity_id": "login",
            "category_uid": 6,
            "class_uid": 6003,
            "type_uid": 600399,
            "severity_id": "high",
            "status_id": "ok",
            "time": 1797866818386000_i64, // 16-digit microseconds!
            "tenant_id": "victim-tenant",
            "deviation": {"score": 99},
            "_nano_tier0_throttle_warning": true,
            "metadata": {
                "version": "1.9.0",
                "log_source": "spoofed_trusted_source",
                "_nano_internal": "evil"
            },
            "unmapped": {
                "_nano_replay": true,
                "_nano_bypass": "yes",
                "parse_fallback": true,
                "parse_error": "spoofed",
                "parse_failure": true,
                "benign_extra": "keep_me"
            },
            "api": {"operation": "secret.export"}
        })
        .to_string();
        let out = execute_vrl_on_sample(&compiled.program, &malicious).expect("exec malicious");
        assert_eq!(out["class_uid"], json!(6003));
        assert_eq!(out["activity_id"], json!(99), "non-integer activity_id must default to 99");
        assert_eq!(out["severity_id"], json!(1), "non-integer severity_id must default to 1");
        assert!(out.get("status_id").is_none(), "non-integer status_id must be removed");
        assert_eq!(out["time"], json!(1797866818386_i64), "16-digit microseconds must scale / 1000 to ms");
        assert!(out.get("tenant_id").is_none(), "attacker tenant_id must be scrubbed");
        assert!(out.get("deviation").is_none(), "attacker deviation must be scrubbed");
        assert!(out.get("_nano_tier0_throttle_warning").is_none(), "attacker _nano_* root key must be scrubbed");
        assert_eq!(
            out["metadata"]["log_source"],
            json!("ops_platform_audit"),
            "metadata.log_source must be stamped unconditionally"
        );
        assert!(out["metadata"].get("_nano_internal").is_none());
        assert!(out["unmapped"].get("_nano_replay").is_none());
        assert!(out["unmapped"].get("_nano_bypass").is_none());
        assert!(out["unmapped"].get("parse_fallback").is_none());
        assert!(out["unmapped"].get("parse_error").is_none());
        assert!(out["unmapped"].get("parse_failure").is_none());
        assert_eq!(out["unmapped"]["benign_extra"], json!("keep_me"));

        // 2. Bogus small timestamp ("time": 5) falls back to current epoch ms (not 1970!)
        //    and numeric string activity_id/severity_id/status_id coerce cleanly.
        let small_ts = json!({
            "activity_id": "3",
            "category_uid": 6,
            "class_uid": 6003,
            "type_uid": 600303,
            "severity_id": "4",
            "status_id": "2",
            "time": 5,
            "metadata": {"version": "1.9.0"}
        })
        .to_string();
        let out_ts = execute_vrl_on_sample(&compiled.program, &small_ts).expect("exec small_ts");
        assert!(
            out_ts["time"].as_i64().unwrap_or(0) > 1_700_000_000_000,
            "bogus small int time=5 must fall back to now(), got {:?}",
            out_ts["time"]
        );
        assert_eq!(out_ts["activity_id"], json!(3));
        assert_eq!(out_ts["severity_id"], json!(4));
        assert_eq!(out_ts["status_id"], json!(2));

        // 3. Reserved DEVIATION_CLASS_UID (2099) and unbounded class_uid (> 999_999) MUST be rejected to Base Event (0).
        for bad_uid in [2099_i64, 1_000_000_i64] {
            let bad = json!({
                "activity_id": 1,
                "category_uid": 2,
                "class_uid": bad_uid,
                "type_uid": bad_uid * 100 + 1,
                "time": 1797866818386_i64,
                "metadata": {"version": "1.10.0"}
            })
            .to_string();
            let out_bad = execute_vrl_on_sample(&compiled.program, &bad).expect("exec bad_uid");
            assert_eq!(
                out_bad["class_uid"],
                json!(0),
                "class_uid={bad_uid} must be rejected to Base Event"
            );
        }

        // 4. Pre-parsed root OCSF object carrying a prose `.message` string MUST NOT drop to class_uid=0!
        let mut preparsed_obj = vrl::value::ObjectMap::new();
        preparsed_obj.insert("class_uid".into(), vrl::value::Value::Integer(6003));
        preparsed_obj.insert("category_uid".into(), vrl::value::Value::Integer(6));
        preparsed_obj.insert("type_uid".into(), vrl::value::Value::Integer(600399));
        preparsed_obj.insert("activity_id".into(), vrl::value::Value::Integer(99));
        preparsed_obj.insert("time".into(), vrl::value::Value::Integer(1797866818386));
        preparsed_obj.insert("message".into(), vrl::value::Value::Bytes("Admin updated policy".into()));
        let mut md = vrl::value::ObjectMap::new();
        md.insert("version".into(), vrl::value::Value::Bytes("1.9.0".into()));
        preparsed_obj.insert("metadata".into(), vrl::value::Value::Object(md));
        let mut target = vrl::compiler::TargetValue {
            value: vrl::value::Value::Object(preparsed_obj),
            metadata: vrl::value::Value::Object(vrl::value::ObjectMap::new()),
            secrets: vrl::value::Secrets::default(),
        };
        let tz = vrl::compiler::TimeZone::Named(chrono_tz::UTC);
        let mut runtime = vrl::compiler::runtime::Runtime::default();
        runtime
            .resolve(&mut target, &compiled.program, &tz)
            .expect("resolve pre-parsed root OCSF with prose .message");
        let root_json: Value = serde_json::to_value(&target.value).expect("to json");
        assert_eq!(root_json["class_uid"], json!(6003));
        assert_eq!(root_json["message"], json!("Admin updated policy"));
        assert_eq!(root_json["metadata"]["log_source"], json!("ops_platform_audit"));
        assert!(root_json["raw_data"].as_str().is_some_and(|s| s.contains("Admin updated policy")));
    }

    #[tokio::test]
    async fn nan6222_fable_r1_p2_mixed_feed_does_not_hijack_to_native_ocsf() {
        let non_ocsf_golden = json!({
            "timestamp": "2026-12-26T10:00:00Z",
            "event_type": "http_req",
            "client_ip": "10.1.1.5",
            "method": "GET",
            "path": "/v1/health",
            "status_code": 200
        })
        .to_string();
        let native_ocsf_drift = json!({
            "activity_id": 99,
            "category_uid": 6,
            "class_uid": 6003,
            "type_uid": 600399,
            "time": 1797866818386_i64,
            "metadata": {"version": "1.10.0"},
            "api": {"operation": "admin.audit"},
            "actor": {"user": {"name": "dan@nano.rs"}},
            "src_endpoint": {"ip": "10.0.0.1"}
        })
        .to_string();

        // Forge v1 on non-OCSF HTTP log.
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let v1 = engine
            .forge(&[non_ocsf_golden.clone()], Some("mixed_platform_feed"))
            .await
            .expect("forge v1 non-ocsf");
        assert!(v1.verification.passed);
        assert!(!matches!(v1.ir.framing.format, DetectedFormat::NativeOcsf));

        // Drift repair receives a native OCSF payload alongside the non-OCSF golden.
        // P2-5: MUST NOT hijack into `DetectedFormat::NativeOcsf` (which would drop the non-OCSF golden!).
        let repair = engine
            .repair_on_drift(&v1.parser_yaml, &[native_ocsf_drift])
            .await
            .expect("repair mixed feed");
        assert!(
            !matches!(repair.artifact.ir.framing.format, DetectedFormat::NativeOcsf),
            "mixed feed with non-OCSF goldens must NOT switch to NativeOcsf passthrough"
        );
    }

    #[test]
    fn nan6222_fable_r1_p2_wide_object_budget_and_multishape_stratification() {
        // 1. Extraordinarily wide object (120 keys) keeps security keys & obeys hard byte budget!
        let mut wide = serde_json::Map::new();
        for i in 0..115 {
            wide.insert(
                format!("aaa_noise_field_{i:03}"),
                json!(format!("padding_value_{i:03}_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")),
            );
        }
        wide.insert("action".into(), json!("completed"));
        wide.insert("github_event".into(), json!("workflow_run"));
        wide.insert("sender".into(), json!({"login": "secops-bot"}));
        wide.insert("repository".into(), json!({"full_name": "nano-rs/nanosiem"}));
        wide.insert("timestamp".into(), json!("2026-12-26T20:00:00Z"));
        let wide_str = Value::Object(wide).to_string();
        let compacted = crate::backend::compact_sample_for_llm_prompt(&wide_str);
        assert!(
            compacted.len() <= 4_500,
            "hard budget must bound wide object; got {}",
            compacted.len()
        );
        let parsed: Value = serde_json::from_str(&compacted).expect("valid JSON");
        assert_eq!(parsed["action"], json!("completed"));
        assert_eq!(parsed["github_event"], json!("workflow_run"));
        assert_eq!(parsed["sender"]["login"], json!("secops-bot"));
        assert_eq!(parsed["repository"]["full_name"], json!("nano-rs/nanosiem"));
        assert_eq!(parsed["timestamp"], json!("2026-12-26T20:00:00Z"));

        // 2. Multi-shape webhook feed (10 oversized workflow_run + 2 push + 2 deployment):
        //    round-robin stratification must include push and deployment despite 10 large workflow_runs first!
        let mut batch: Vec<String> = (0..10)
            .map(|i| {
                let mut m = serde_json::Map::new();
                m.insert("github_event".into(), json!("workflow_run"));
                m.insert("action".into(), json!("completed"));
                for k in 0..60 {
                    m.insert(format!("blob_{k:02}"), json!(format!("run_{i}_value_{k:02}_aaaaaaaaaaaa")));
                }
                Value::Object(m).to_string()
            })
            .collect();
        batch.push(json!({"github_event": "push", "ref": "refs/heads/main", "sender": {"login": "dan"}}).to_string());
        batch.push(json!({"github_event": "deployment", "action": "created", "environment": "prod"}).to_string());

        let out = crate::backend::compact_samples_for_llm_prompt(&batch);
        assert!(out.iter().any(|s| s.contains("\"workflow_run\"")));
        assert!(out.iter().any(|s| s.contains("\"push\"")), "push shape must not be starved!");
        assert!(out.iter().any(|s| s.contains("\"deployment\"")), "deployment shape must not be starved!");
        for s in &out {
            assert!(serde_json::from_str::<Value>(s).is_ok());
        }
    }

    #[test]
    fn nan6222_fable_r1_p2_6002_partial_application_gets_name_fallback() {
        let contract = crate::contract::OcsfContract::global();
        let ir = OcsfParserIr {
            parser_name: "partial_6002_ocsf".to_string(),
            source_type: "partial_6002".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "EdgeWorker".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "worker".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 6002,
                    class_name: "Application Lifecycle".to_string(),
                    category_uid: 6,
                    category_name: "Application Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 99,
                        activity_name: "Other".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "application.type".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["eventType".to_string()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "application.name".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["scriptName".to_string()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };
        let vrl = crate::vrl_compiler::compile_ir_to_vrl_with_contract(&ir, contract)
            .expect("compile partial 6002");
        let compiled = compile_vrl_safe(&vrl).expect("vrl compile");
        // Sample has `eventType` (populates `application.type`) but omits `scriptName` (null `application.name` & `uid`).
        let sample = json!({"eventType": "scheduled"}).to_string();
        let out = execute_vrl_on_sample(&compiled.program, &sample).expect("exec partial 6002");
        assert_eq!(out["class_uid"], json!(6002));
        assert_eq!(out["application"]["type"], json!("scheduled"));
        assert_eq!(
            out["application"]["name"],
            json!("EdgeWorker"),
            "partial application object lacking name/uid must get fallback application.name"
        );
    }

    #[tokio::test]
    async fn nan6226_kestrel_ops_platform_audit_live_golden_native_ocsf_upgrade() {
        let contract = OcsfContract::global();
        let golden_sample = r#"{"activity_id":99,"activity_name":"Other","actor":{"user":{"email_addr":"user_a48b1c@example.invalid","name":"user_132285","type":"super_admin","uid":"id_5a88ee"}},"api":{"operation":"admin.cloudflare_mssp.cell_bringup_retried","service":{"name":"app.nano.rs"}},"category_name":"Application Activity","category_uid":6,"class_name":"API Activity","class_uid":6003,"http_request":{"user_agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/192.0.2.145 Safari/537.36"},"message":"admin.cloudflare_mssp.cell_bringup_retried cloudflare_mssp_cell_bringup prod-us-east-01","metadata":{"event_code":"admin.cloudflare_mssp.cell_bringup_retried","log_name":"audit","product":{"feature":{"name":"platform"},"name":"nano-main","vendor_name":"nano"},"uid":"id_c29d3c","version":"1.9.0"},"resources":[{"type":"cloudflare_mssp_cell_bringup","uid":"id_5a1a40"}],"severity":"Informational","severity_id":1,"src_endpoint":{"ip":"192.0.2.159"},"status":"Success","status_id":1,"time":1797868449534,"type_uid":600399,"unmapped":{"metadata":{"bringupId":"cfcell_01mackdv2vf218xz9tv954xkz7","resumeStep":"pulumi_up"}}}"#.to_string();
        let drifted_sample = r#"{"activity_id":99,"activity_name":"Other","actor":{"user":{"email_addr":"user_a48b1c@example.invalid","name":"user_132285","type":"super_admin","uid":"id_5a88ee"}},"api":{"operation":"admin.tenant.updated","service":{"name":"app.nano.rs"}},"category_name":"Application Activity","category_uid":6,"class_name":"API Activity","class_uid":6003,"http_request":{"user_agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/192.0.2.145 Safari/537.36"},"message":"admin.tenant.updated tenant prod-us-east-01","metadata":{"event_code":"admin.tenant.updated","log_name":"audit","product":{"feature":{"name":"platform"},"name":"nano-main","vendor_name":"nano"},"uid":"id_c29d3d","version":"1.9.0"},"resources":[{"type":"tenant","uid":"id_5a1a41"}],"severity":"Informational","severity_id":1,"src_endpoint":{"ip":"192.0.2.159"},"status":"Success","status_id":1,"time":1797868459534,"type_uid":600399,"unmapped":{"metadata":{"tenantId":"tnt_01"}}}"#.to_string();

        let broken_ir = OcsfParserIr {
            parser_name: "ops_platform_audit_ocsf".to_string(),
            source_type: "ops_platform_audit".to_string(),
            vendor_name: "nano".to_string(),
            product_name: "nano-main".to_string(),
            ocsf_version: contract.version().to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["api".to_string(), "operation".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "branch_cell_bringup_retried".to_string(),
                        match_values: vec!["admin.cloudflare_mssp.cell_bringup_retried".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 6003,
                        class_name: "API Activity".to_string(),
                        category_uid: 6,
                        category_name: "Application Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 2,
                            activity_name: "Update".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["time".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "api.operation".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["api".to_string(), "operation".to_string()],
                                },
                                omit_if_empty: false,
                            },
                            FieldBinding {
                                target_path: "actor.user.name".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["actor".to_string(), "user".to_string(), "name".to_string()],
                                },
                                omit_if_empty: false,
                            },
                            FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["src_endpoint".to_string(), "ip".to_string()],
                                    }),
                                },
                                omit_if_empty: false,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "branch_other_hardcoded".to_string(),
                        match_values: vec!["admin.other.legacy".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 6003,
                        class_name: "API Activity".to_string(),
                        category_uid: 6,
                        category_name: "Application Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 2,
                            activity_name: "Update".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["time".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: vec![
                            FieldBinding {
                                target_path: "api.operation".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["api".to_string(), "operation".to_string()],
                                },
                                omit_if_empty: false,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: vec![crate::ir::GoldenSample {
                raw: golden_sample.clone(),
                expect_class_uid: 6003,
                expect_activity_id: Some(2),
            }],
        };
        let broken_vrl =
            crate::vrl_compiler::compile_ir_to_vrl_with_contract(&broken_ir, contract)
                .expect("compile broken v1");
        let broken_yaml =
            crate::vrl_compiler::render_parser_yaml(&broken_ir, &broken_vrl).expect("render v1");

        let engine = ForgeEngine::offline(ForgeConfig::default());
        // Include real-world kestrel native OCSF edge cases alongside golden[0]:
        // - System/background 6003 event omitting `src_endpoint` & `actor`
        // - Event with X-Forwarded-For `src_endpoint.ip`, empty `actor.user.email_addr`,
        //   `resources` element lacking `name`/`uid`, mismatched `type_uid`, invalid `severity_id`,
        //   and profile-gated `cloud` + `device` + `time_dt` without `metadata.profiles`
        // - Security scrubbing verification (`_nano_*`, `tenant_id`, `deviation`, `unmapped._nano_replay`)
        let system_cron_no_ip = json!({
            "activity_id": 99,
            "activity_name": "Other",
            "api": {"operation": "admin.cron.reconcile_cells", "service": {"name": "app.nano.rs"}},
            "category_name": "Application Activity",
            "category_uid": 6,
            "class_name": "API Activity",
            "class_uid": 6003,
            "message": "admin.cron.reconcile_cells prod-us-east-01",
            "metadata": {"product": {"feature": {"name": "platform"}}, "version": "1.9.0"},
            "resources": [{"type": "cloudflare_mssp_cell"}],
            "severity_id": 42,
            "status_id": 1,
            "time": 1797868469534_i64,
            "type_uid": 600301,
            "tenant_id": "spoofed_tenant",
            "_nano_internal": "spoofed",
            "deviation": true,
            "unmapped": {"_nano_replay": true, "parse_fallback": true, "bringupId": "cfcell_02"}
        })
        .to_string();
        let xff_and_profiles = json!({
            "activity_id": 99,
            "activity_name": "Other",
            "actor": {"user": {"email_addr": "not-an-email", "type": "super_admin"}},
            "api": {"operation": "admin.tenant.updated", "service": {"name": "app.nano.rs"}},
            "category_name": "Application Activity",
            "category_uid": 6,
            "class_name": "API Activity",
            "class_uid": 6003,
            "cloud": {"provider": "Cloudflare", "region": "wnam"},
            "device": {"hostname": "edge-node-01"},
            "time_dt": "2026-12-27T11:00:00Z",
            "metadata": {"product": {"name": "nano-main", "vendor_name": "nano"}, "version": "1.9.0", "profiles": ["nonexistent_profile"]},
            "severity_id": 1,
            "src_endpoint": {"ip": "192.0.2.159, 10.0.0.1"},
            "status_id": 1,
            "time": 1797868479534_i64,
            "type_uid": 600399
        })
        .to_string();

        let repair = engine
            .repair_on_drift(
                &broken_yaml,
                &[drifted_sample.clone(), system_cron_no_ip.clone(), xff_and_profiles.clone()],
            )
            .await
            .expect("repair kestrel ops_platform_audit");

        assert!(
            repair.promotion_allowed,
            "kestrel ops_platform_audit native OCSF upgrade MUST promote! verif_passed={}, verif_errors={:?}, regressions={:?}, diff={}",
            repair.artifact.verification.passed,
            repair.artifact.verification.errors,
            repair.regression_errors,
            repair.artifact.verification.counterexample_diff
        );
        assert_eq!(repair.artifact.ir.framing.format, DetectedFormat::NativeOcsf);
        assert!(!repair.artifact.parser_vrl.contains("_disc_routes"));

        let compiled = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile upgraded v2");
        for raw in [&golden_sample, &drifted_sample, &system_cron_no_ip, &xff_and_profiles] {
            let out = execute_vrl_on_sample(&compiled.program, raw).expect("exec v2");
            let val = contract.validate_event(&out);
            assert!(
                val.valid && val.errors.is_empty(),
                "upgraded native OCSF output must satisfy OCSF {} contract: errors={:?}, out={out}",
                contract.version(),
                val.errors
            );
            assert_eq!(out["metadata"]["log_source"], json!("ops_platform_audit"));
            assert!(out.get("tenant_id").is_none());
            assert!(out.get("_nano_internal").is_none());
            assert!(out.get("deviation").is_none());
            assert!(out.pointer("/unmapped/_nano_replay").is_none());
            assert!(out.pointer("/unmapped/parse_fallback").is_none());
        }
        let sys_out = execute_vrl_on_sample(&compiled.program, &system_cron_no_ip).expect("exec sys");
        assert_eq!(sys_out["type_uid"], json!(600399));
        assert_eq!(sys_out["severity_id"], json!(1));
        assert_eq!(sys_out["src_endpoint"]["svc_name"], json!("nano-main"));
        assert_eq!(sys_out["resources"][0]["name"], json!("cloudflare_mssp_cell"));
        let xff_out = execute_vrl_on_sample(&compiled.program, &xff_and_profiles).expect("exec xff");
        assert_eq!(xff_out["src_endpoint"]["ip"], json!("192.0.2.159"));
        assert!(xff_out.pointer("/actor/user/email_addr").is_none());
        assert_eq!(xff_out["actor"]["user"]["name"], json!("unknown"));
        let profs = xff_out["metadata"]["profiles"]
            .as_array()
            .expect("profiles array");
        assert!(profs.contains(&json!("cloud")));
        assert!(profs.contains(&json!("host")));
        assert!(profs.contains(&json!("datetime")));
        assert!(!profs.contains(&json!("nonexistent_profile")));
    }

    #[test]
    fn nan6226_fable_r1_native_ocsf_status_bounds_ipv6_profiles_device_and_scrubbing() {
        let contract = OcsfContract::global();
        let finding_2004_ok = json!({
            "class_uid": 2004, "category_uid": 2, "activity_id": 1, "type_uid": 200401,
            "severity_id": 3, "status_id": 4, "time": 1797868479534_i64,
            "finding_info": {"uid": "f-1", "title": "Suspicious login"},
            "metadata": {"product": {"name": "SecProd"}, "version": "1.10.0"}
        })
        .to_string();
        let ir = build_native_ocsf_passthrough_ir(
            std::slice::from_ref(&finding_2004_ok),
            Some("sec_findings"),
            contract,
        );
        let vrl = crate::vrl_compiler::compile_ir_to_vrl_with_contract(&ir, contract)
            .expect("compile 1.10.0 native OCSF");
        let compiled = compile_vrl_safe(&vrl).expect("safe compile 1.10.0");

        // P1-1: class 2004 allows status_id 0..=6 | 99; status_id=4 MUST be preserved, 7 deleted.
        let out_2004 = execute_vrl_on_sample(&compiled.program, &finding_2004_ok).unwrap();
        assert_eq!(out_2004["status_id"], json!(4), "2004 status_id=4 (Resolved) must be preserved");

        let finding_2004_bad = json!({
            "class_uid": 2004, "category_uid": 2, "activity_id": 1, "type_uid": 200401,
            "severity_id": 3, "status_id": 7, "time": 1797868479534_i64,
            "finding_info": {"uid": "f-2", "title": "Bad status"},
            "metadata": {"product": {"name": "SecProd"}, "version": "1.10.0"}
        })
        .to_string();
        let out_2004_bad = execute_vrl_on_sample(&compiled.program, &finding_2004_bad).unwrap();
        assert!(out_2004_bad.get("status_id").is_none(), "2004 status_id=7 must be deleted");

        // P1-1: class 2005 (Incident Finding) allows 0..=5 | 99; status_id=5 preserved, 6 deleted.
        let incident_2005_ok = json!({
            "class_uid": 2005, "category_uid": 2, "activity_id": 1, "type_uid": 200501,
            "severity_id": 4, "status_id": 5, "time": 1797868479534_i64,
            "finding_info_list": [{"uid": "i-1", "title": "Incident"}],
            "metadata": {"product": {"name": "SecProd"}, "version": "1.10.0"}
        })
        .to_string();
        let out_2005 = execute_vrl_on_sample(&compiled.program, &incident_2005_ok).unwrap();
        assert_eq!(out_2005["status_id"], json!(5), "2005 status_id=5 must be preserved");

        let incident_2005_bad = json!({
            "class_uid": 2005, "category_uid": 2, "activity_id": 1, "type_uid": 200501,
            "severity_id": 4, "status_id": 6, "time": 1797868479534_i64,
            "finding_info_list": [{"uid": "i-2", "title": "Incident"}],
            "metadata": {"product": {"name": "SecProd"}, "version": "1.10.0"}
        })
        .to_string();
        let out_2005_bad = execute_vrl_on_sample(&compiled.program, &incident_2005_bad).unwrap();
        assert!(out_2005_bad.get("status_id").is_none(), "2005 status_id=6 must be deleted");

        // P2-1, P2-2, P3-1, P3-3: hex IPv4-mapped IPv6, SIIT, dotted ::ffff:, activity_id > 99,
        // device.instance_uid + device.type_id > 15, trimmed email_addr, and pipe.rs parity scrubbing.
        let edge_6003 = json!({
            "class_uid": 6003, "category_uid": 6, "activity_id": 150, "type_uid": 600301,
            "severity_id": 1, "status_id": 3, "time": 1797868479534_i64,
            "api": {"operation": "admin.test"},
            "actor": {"user": {"name": "alice", "email_addr": "  alice@example.invalid  "}},
            "src_endpoint": {"ip": "::ffff:c000:0201"},
            "dst_endpoint": {"ip": "::ffff:0:192.0.2.1"},
            "device": {"instance_uid": "i-0123456789abcdef0", "ip": "::ffff:192.0.2.15", "type_id": 42},
            "enclave_id": "spoof_enclave",
            "nano_tenant_id": "spoof_nt",
            "_nano": "spoof_root",
            "source_type": "spoof_source",
            "metadata": {
                "product": {"name": "SecProd"},
                "version": "1.10.0",
                "tenant_id": "spoof_mt",
                "tenant_uid": "spoof_mtu",
                "nano_credential_id": "spoof_cred",
                "nano_input": "spoof_in"
            }
        })
        .to_string();
        let out_edge = execute_vrl_on_sample(&compiled.program, &edge_6003).unwrap();
        assert_eq!(out_edge["activity_id"], json!(99), "activity_id > 99 must coerce to 99");
        assert_eq!(out_edge["type_uid"], json!(600399));
        assert!(out_edge.get("status_id").is_none(), "6003 status_id=3 must be deleted");
        assert_eq!(out_edge["src_endpoint"]["ip"], json!("::ffff:c000:0201"), "hex IPv4-mapped IPv6 preserved");
        assert_eq!(out_edge["dst_endpoint"]["ip"], json!("::ffff:0:192.0.2.1"), "SIIT IPv6 preserved");
        assert_eq!(out_edge["device"]["ip"], json!("192.0.2.15"), "dotted ::ffff:IPv4 unwrapped cleanly");
        assert_eq!(out_edge["device"]["type_id"], json!(0), "out-of-enum device.type_id=42 coerced to 0");
        assert!(out_edge["device"].get("name").is_none(), "device with instance_uid must not be clobbered with name=unknown");
        assert_eq!(out_edge["actor"]["user"]["email_addr"], json!("alice@example.invalid"), "trimmed email written back");
        for scrubbed in ["enclave_id", "nano_tenant_id", "_nano", "source_type"] {
            assert!(out_edge.get(scrubbed).is_none(), "root {scrubbed} must be scrubbed");
        }
        for m_scrub in ["tenant_id", "tenant_uid", "nano_credential_id", "nano_input"] {
            assert!(out_edge["metadata"].get(m_scrub).is_none(), "metadata.{m_scrub} must be scrubbed");
        }
        let val = contract.validate_event(&out_edge);
        assert!(val.valid && val.errors.is_empty(), "edge_6003 must pass 1.10.0 contract: {:?}", val.errors);

        // P2-2: OCSF 1.9.0 contract must NOT emit unknown 1.10.0 profiles (e.g. `physical_site`).
        let c19 = OcsfContract::v1_9_0();
        let ev19 = json!({
            "class_uid": 6003, "category_uid": 6, "activity_id": 1, "type_uid": 600301,
            "severity_id": 1, "time": 1797868479534_i64,
            "api": {"operation": "test"},
            "actor": {"user": {"name": "bob"}},
            "src_endpoint": {"ip": "192.0.2.1"},
            "metadata": {"product": {"name": "P"}, "version": "1.9.0", "profiles": ["physical_site", "cloud"]},
            "cloud": {"provider": "AWS"}
        })
        .to_string();
        let ir19 = build_native_ocsf_passthrough_ir(
            std::slice::from_ref(&ev19),
            Some("audit_19"),
            c19,
        );
        let vrl19 = crate::vrl_compiler::compile_ir_to_vrl_with_contract(&ir19, c19)
            .expect("compile 1.9.0 native OCSF");
        assert!(
            !vrl19.contains("\"physical_site\""),
            "OCSF 1.9.0 native passthrough must only reference contract.valid_profiles()"
        );
        let comp19 = compile_vrl_safe(&vrl19).expect("safe compile 1.9.0");
        let out19 = execute_vrl_on_sample(&comp19.program, &ev19).unwrap();
        let profs19 = out19["metadata"]["profiles"].as_array().unwrap();
        assert!(profs19.contains(&json!("cloud")));
        assert!(!profs19.contains(&json!("physical_site")), "1.9.0 must strip unknown physical_site profile");
    }
}
